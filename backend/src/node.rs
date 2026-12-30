use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

#[cfg(unix)]
fn set_mode(path: &Path, mode: u32) -> std::io::Result<()> {
    fs::set_permissions(path, fs::Permissions::from_mode(mode))
}

#[cfg(not(unix))]
fn set_mode(_path: &Path, _mode: u32) -> std::io::Result<()> {
    Ok(())
}
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::Request;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use rand::{Rng, RngCore};
use rustls::pki_types::CertificateDer;
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use tokio::net::TcpStream;
use tokio_util::sync::CancellationToken;
use url::Url;

use crate::buildinfo;
use crate::config::Config;
use crate::control::{
    EnrollRequest, EnrollResponse, EventsRequest, EventsResponse, PullRequest, TrafficBytesPayload,
    PATH_ENROLL, PATH_EVENTS, PATH_PULL,
};
use crate::tunnel::xhttp::DEFAULT_USER_AGENT;
use crate::logring::Ring;
use crate::model::{LocalTLS, Snapshot};
use crate::tunnel::Runtime;

pub const ERR_CREDENTIAL_REJECTED: &str =
    "node credential rejected; local state wiped; administrator must re-enroll";

#[derive(Debug, thiserror::Error)]
pub enum NodeError {
    #[error("{ERR_CREDENTIAL_REJECTED}")]
    CredentialRejected,
    #[error("{0}")]
    Other(String),
}

#[derive(Debug, thiserror::Error)]
pub enum ControlError {
    #[error("credential rejected")]
    Rejected,
    #[error("invalid request: {0}")]
    Invalid(String),
    #[error("transport error: {0}")]
    Transport(String),
}

impl ControlError {
    fn is_bad_request(&self) -> bool {
        matches!(self, Self::Invalid(msg) if msg == "bad request")
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DiskState {
    pub node_id: String,
    pub master: String,
    pub credential: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshot: Option<Snapshot>,
}

pub fn save_disk_state(path: &Path, state: &DiskState) -> Result<(), String> {
    let bytes = serde_json::to_vec(state).map_err(|e| e.to_string())?;
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let tmp_name = format!(".state-{}", rand::rng().random::<u64>());
    let tmp_path = parent.join(tmp_name);

    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    opts.mode(0o600);
    let mut file = opts.open(&tmp_path).map_err(|e| e.to_string())?;
    if let Err(e) = set_mode(&tmp_path, 0o600)
        .and_then(|_| file.write_all(&bytes))
        .and_then(|_| file.sync_all())
    {
        let _ = fs::remove_file(&tmp_path);
        return Err(e.to_string());
    }
    drop(file);
    if let Err(e) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(e.to_string());
    }
    if let Ok(dir) = File::open(parent) {
        let _ = dir.sync_all();
    }
    Ok(())
}

fn wipe_state(path: &Path, st: &mut DiskState) -> Result<(), String> {
    st.credential.clear();
    st.snapshot = None;
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(_) => Err("credential rejected; local state removal failed".to_string()),
    }
}

pub fn configuration_quiesced(snap: Option<&Snapshot>) -> bool {
    let Some(s) = snap else {
        return false;
    };
    if s.node.disabled {
        return true;
    }
    if !s.bindings.is_empty() {
        return false;
    }
    !s.mappings.iter().any(|m| m.enabled)
}

enum PooledConn {
    Http1(hyper::client::conn::http1::SendRequest<Full<Bytes>>),
    Http2(hyper::client::conn::http2::SendRequest<Full<Bytes>>),
}

impl PooledConn {
    async fn ready(&mut self) -> Result<(), ControlError> {
        match self {
            PooledConn::Http1(s) => s
                .ready()
                .await
                .map_err(|e| ControlError::Transport(e.to_string())),
            PooledConn::Http2(s) => s
                .ready()
                .await
                .map_err(|e| ControlError::Transport(e.to_string())),
        }
    }
}

#[derive(Clone)]
pub struct HttpControlClient {
    scheme: String,
    connect_addr: String,
    host_header: String,
    server_name: String,
    base_path: String,
    tls_verifier: Option<Arc<dyn rustls::client::danger::ServerCertVerifier>>,
    conn_pool: Arc<tokio::sync::Mutex<Option<PooledConn>>>,
}

impl HttpControlClient {
    pub fn new(c: &Config) -> Result<Self, String> {
        let raw = c.master_addr.trim();
        let (scheme, connect_addr, host_header, default_sni, base_path) =
            if raw.starts_with("http://") || raw.starts_with("https://") {
                let u = Url::parse(raw).map_err(|e| format!("invalid master_addr: {}", e))?;
                let sch = u.scheme().to_string();
                let host = u
                    .host_str()
                    .ok_or_else(|| "missing host in master_addr".to_string())?
                    .to_string();
                let port = u.port_or_known_default().unwrap_or(80);
                let connect = crate::config::join_host_port(&host, port);
                let hdr_host = if !c.control_server_name.trim().is_empty() {
                    c.control_server_name.trim().to_string()
                } else {
                    host.clone()
                };
                let host_hdr = match u.port() {
                    Some(p) => crate::config::join_host_port(&hdr_host, p),
                    None => {
                        let clean = crate::config::normalize_ip_host(&hdr_host);
                        if clean.contains(':') {
                            format!("[{}]", clean)
                        } else {
                            clean
                        }
                    }
                };
                let sni = crate::config::normalize_ip_host(&host);
                let bp = u.path().trim_end_matches('/').to_string();
                (sch, connect, host_hdr, sni, bp)
            } else {
                let sch = if c.control_ca.is_empty() && c.control_server_name.is_empty() {
                    "http".to_string()
                } else {
                    "https".to_string()
                };
                let (host_only, port_only) = split_host_port_opt(raw);
                let host_hdr = if !c.control_server_name.is_empty() {
                    let sni_host = c.control_server_name.trim();
                    match port_only.as_deref() {
                        Some(p) if !p.is_empty() && p != "443" && p != "80" => {
                            crate::config::join_host_port(sni_host, p)
                        }
                        _ => {
                            let clean = crate::config::normalize_ip_host(sni_host);
                            if clean.contains(':') {
                                format!("[{}]", clean)
                            } else {
                                clean
                            }
                        }
                    }
                } else {
                    raw.to_string()
                };
                (
                    sch,
                    raw.to_string(),
                    host_hdr,
                    crate::config::normalize_ip_host(&host_only),
                    String::new(),
                )
            };

        let server_name = if !c.control_server_name.is_empty() {
            crate::config::normalize_ip_host(&c.control_server_name)
        } else {
            default_sni
        };

        let tls_verifier = if scheme == "https" {
            let mut root_store = rustls::RootCertStore::empty();
            if !c.control_ca.is_empty() {
                let pem_bytes =
                    fs::read(&c.control_ca).map_err(|e| format!("read control_ca: {}", e))?;
                let mut reader = std::io::BufReader::new(&pem_bytes[..]);
                let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut reader)
                    .collect::<Result<Vec<_>, _>>()
                    .map_err(|_| "invalid control CA".to_string())?;
                if certs.is_empty() {
                    return Err("invalid control CA".to_string());
                }
                let (added, _) = root_store.add_parsable_certificates(certs);
                if added == 0 {
                    return Err("invalid control CA".to_string());
                }
            } else {
                root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
                for sys_ca in ["/etc/ssl/certs/ca-certificates.crt", "/etc/ssl/cert.pem"] {
                    if let Ok(pem_bytes) = fs::read(sys_ca) {
                        let mut reader = std::io::BufReader::new(&pem_bytes[..]);
                        let certs: Vec<CertificateDer<'static>> =
                            rustls_pemfile::certs(&mut reader)
                                .filter_map(Result::ok)
                                .collect();
                        if !certs.is_empty() {
                            let _ = root_store.add_parsable_certificates(certs);
                        }
                    }
                }
            }
            let verifier = rustls::client::WebPkiServerVerifier::builder_with_provider(
                Arc::new(root_store),
                crate::tunnel::fast_crypto_provider(),
            )
            .build()
            .map_err(|e| format!("build control TLS verifier: {}", e))?;
            Some(verifier as Arc<dyn rustls::client::danger::ServerCertVerifier>)
        } else {
            None
        };

        Ok(Self {
            scheme,
            connect_addr,
            host_header,
            server_name,
            base_path,
            tls_verifier,
            conn_pool: Arc::new(tokio::sync::Mutex::new(None)),
        })
    }

    pub async fn post_json<Req: Serialize, Resp: DeserializeOwned>(
        &self,
        path: &str,
        payload: &Req,
        timeout_dur: Duration,
    ) -> Result<Resp, ControlError> {
        let body_bytes =
            serde_json::to_vec(payload).map_err(|e| ControlError::Invalid(e.to_string()))?;
        if body_bytes.len() > (64 << 10) {
            return Err(ControlError::Invalid(
                "request exceeds 64KiB limit".to_string(),
            ));
        }
        let full_path = if self.base_path.is_empty() {
            path.to_string()
        } else {
            format!("{}{}", self.base_path, path)
        };

        let fut = async {
            let mut pool_guard = self.conn_pool.lock().await;
            let mut outcome = None;

            if let Some(mut pooled) = pool_guard.take() {
                if pooled.ready().await.is_ok() {
                    if let Ok(res) = self
                        .send_on_conn(&mut pooled, &full_path, &body_bytes)
                        .await
                    {
                        *pool_guard = Some(pooled);
                        outcome = Some(res);
                    }
                }
            }

            let (status, auth_rejected, resp_bytes) = match outcome {
                Some(res) => res,
                None => {
                    let mut last_err =
                        ControlError::Transport("control connection failed".to_string());
                    let mut connected_res = None;
                    for attempt in 0..3 {
                        let force_h1 = attempt == 2;
                        match self.open_pooled_conn(force_h1).await {
                            Ok(mut pooled) => {
                                match self
                                    .send_on_conn(&mut pooled, &full_path, &body_bytes)
                                    .await
                                {
                                    Ok(res) => {
                                        *pool_guard = Some(pooled);
                                        connected_res = Some(res);
                                        break;
                                    }
                                    Err(e) => {
                                        last_err = e;
                                    }
                                }
                            }
                            Err(e) => {
                                last_err = e;
                            }
                        }
                        if attempt + 1 < 3 {
                            tokio::time::sleep(Duration::from_millis(150 * (attempt as u64 + 1)))
                                .await;
                        }
                    }
                    match connected_res {
                        Some(res) => res,
                        None => return Err(last_err),
                    }
                }
            };

            match status.as_u16() {
                200 => serde_json::from_slice::<Resp>(&resp_bytes)
                    .map_err(|e| ControlError::Invalid(e.to_string())),
                401 if auth_rejected || is_master_auth_error(&resp_bytes) => {
                    Err(ControlError::Rejected)
                }
                400 => Err(ControlError::Invalid("bad request".to_string())),
                code => Err(ControlError::Transport(format!("HTTP {}", code))),
            }
        };

        tokio::time::timeout(timeout_dur, fut)
            .await
            .map_err(|_| ControlError::Transport("request timeout".to_string()))?
    }

    async fn connect_tcp(&self) -> Result<TcpStream, ControlError> {
        let mut addrs: Vec<SocketAddr> = if let Ok(sa) = self.connect_addr.parse::<SocketAddr>() {
            vec![sa]
        } else {
            match tokio::time::timeout(
                Duration::from_secs(5),
                tokio::net::lookup_host(&self.connect_addr),
            )
            .await
            {
                Ok(Ok(iter)) => {
                    let v: Vec<SocketAddr> = iter.collect();
                    if v.is_empty() {
                        udp_dns_lookup_addrs(&self.connect_addr).await?
                    } else {
                        v
                    }
                }
                _ => udp_dns_lookup_addrs(&self.connect_addr).await?,
            }
        };
        if addrs.is_empty() {
            return Err(ControlError::Transport(
                "no resolved control addresses".to_string(),
            ));
        }
        addrs.sort_by_key(|a| if a.is_ipv4() { 0 } else { 1 });
        let mut last_err = None;
        for addr in addrs {
            match tokio::time::timeout(Duration::from_secs(5), TcpStream::connect(addr)).await {
                Ok(Ok(tcp)) => {
                    let _ = tcp.set_nodelay(true);
                    let sock_ref = socket2::SockRef::from(&tcp);
                    let ka = socket2::TcpKeepalive::new()
                        .with_time(Duration::from_secs(30))
                        .with_interval(Duration::from_secs(10));
                    let _ = sock_ref.set_tcp_keepalive(&ka);
                    return Ok(tcp);
                }
                Ok(Err(e)) => last_err = Some(ControlError::Transport(e.to_string())),
                Err(_) => {
                    last_err = Some(ControlError::Transport("tcp connect timeout".to_string()))
                }
            }
        }
        Err(last_err.unwrap_or_else(|| ControlError::Transport("tcp connect failed".to_string())))
    }

    async fn open_pooled_conn(&self, force_h1: bool) -> Result<PooledConn, ControlError> {
        let tcp = self.connect_tcp().await?;
        if let Some(ref verifier) = self.tls_verifier {
            let alpn = if force_h1 {
                vec!["http/1.1".to_string()]
            } else {
                vec!["h2".to_string(), "http/1.1".to_string()]
            };
            let bcfg = crate::tunnel::reality::BrowserTlsClientConfig {
                server_name: self.server_name.clone(),
                fingerprint: "chrome".to_string(),
                alpn,
                verifier: Arc::clone(verifier),
            };
            let tls_stream = tokio::time::timeout(
                Duration::from_secs(30),
                crate::tunnel::reality::browser_tls_connect_stream(tcp, &bcfg),
            )
            .await
            .map_err(|_| ControlError::Transport("tls handshake timeout".to_string()))?
            .map_err(|e| ControlError::Transport(e.to_string()))?;
            let is_h2 = tls_stream.alpn_protocol() == Some(b"h2");
            let io = TokioIo::new(tls_stream);
            if is_h2 {
                let mut builder = hyper::client::conn::http2::Builder::new(TokioExecutor::new());
                builder
                    .timer(TokioTimer::new())
                    .keep_alive_interval(Some(Duration::from_secs(20)))
                    .keep_alive_timeout(Duration::from_secs(10))
                    .keep_alive_while_idle(true);
                let (sender, conn) = builder
                    .handshake(io)
                    .await
                    .map_err(|e| ControlError::Transport(e.to_string()))?;
                tokio::spawn(async move {
                    let _ = conn.await;
                });
                Ok(PooledConn::Http2(sender))
            } else {
                let (sender, conn) = hyper::client::conn::http1::handshake(io)
                    .await
                    .map_err(|e| ControlError::Transport(e.to_string()))?;
                tokio::spawn(async move {
                    let _ = conn.await;
                });
                Ok(PooledConn::Http1(sender))
            }
        } else {
            let io = TokioIo::new(tcp);
            let (sender, conn) = hyper::client::conn::http1::handshake(io)
                .await
                .map_err(|e| ControlError::Transport(e.to_string()))?;
            tokio::spawn(async move {
                let _ = conn.await;
            });
            Ok(PooledConn::Http1(sender))
        }
    }

    async fn send_on_conn(
        &self,
        conn: &mut PooledConn,
        full_path: &str,
        body_bytes: &[u8],
    ) -> Result<(hyper::StatusCode, bool, Vec<u8>), ControlError> {
        let res = match conn {
            PooledConn::Http2(sender) => {
                let uri = format!("{}://{}{}", self.scheme, self.host_header, full_path);
                let req = Request::builder()
                    .method("POST")
                    .uri(&uri)
                    .header("Content-Type", "application/json")
                    .header("Accept", "application/json")
                    .header("User-Agent", DEFAULT_USER_AGENT)
                    .header("Content-Length", body_bytes.len().to_string())
                    .body(Full::new(Bytes::copy_from_slice(body_bytes)))
                    .map_err(|e| ControlError::Transport(e.to_string()))?;
                sender
                    .send_request(req)
                    .await
                    .map_err(|e| ControlError::Transport(e.to_string()))?
            }
            PooledConn::Http1(sender) => {
                let req = Request::builder()
                    .method("POST")
                    .uri(full_path)
                    .header("Host", &self.host_header)
                    .header("Content-Type", "application/json")
                    .header("Accept", "application/json")
                    .header("User-Agent", DEFAULT_USER_AGENT)
                    .header("Connection", "keep-alive")
                    .header("Content-Length", body_bytes.len().to_string())
                    .body(Full::new(Bytes::copy_from_slice(body_bytes)))
                    .map_err(|e| ControlError::Transport(e.to_string()))?;
                sender
                    .send_request(req)
                    .await
                    .map_err(|e| ControlError::Transport(e.to_string()))?
            }
        };
        let status = res.status();
        let auth_rejected = res
            .headers()
            .get("x-veilink-auth-rejected")
            .and_then(|v| v.to_str().ok())
            == Some("1");
        let limited = http_body_util::Limited::new(res.into_body(), 4 << 20);
        let collected = limited
            .collect()
            .await
            .map_err(|e| ControlError::Transport(e.to_string()))?
            .to_bytes();
        Ok((status, auth_rejected, collected.to_vec()))
    }
}

pub(crate) fn is_master_auth_error(bytes: &[u8]) -> bool {
    if let Ok(v) = serde_json::from_slice::<serde_json::Value>(bytes) {
        if let Some(err) = v.get("error").and_then(|e| e.as_str()) {
            return err == "authentication required" || err == "credential_rejected";
        }
    }
    false
}

fn split_host_port_opt(addr: &str) -> (String, Option<String>) {
    if let Some(rest) = addr.strip_prefix('[') {
        if let Some((h, after)) = rest.split_once(']') {
            let port = after.strip_prefix(':').map(|p| p.to_string());
            return (h.to_string(), port);
        }
    }
    if let Some((h, p)) = addr.rsplit_once(':') {
        return (h.to_string(), Some(p.to_string()));
    }
    (addr.to_string(), None)
}

fn is_private_or_single_label_host(host: &str) -> bool {
    let h = host.trim_end_matches('.').to_ascii_lowercase();
    !h.contains('.')
        || h == "localhost"
        || h.ends_with(".local")
        || h.ends_with(".lan")
        || h.ends_with(".internal")
        || h.ends_with(".home.arpa")
        || h.ends_with(".corp")
}

pub(crate) async fn udp_dns_lookup_addrs(host_port: &str) -> Result<Vec<SocketAddr>, ControlError> {
    let (host, port_opt) = split_host_port_opt(host_port);
    let port: u16 = port_opt
        .as_deref()
        .unwrap_or("443")
        .parse()
        .map_err(|_| ControlError::Transport("invalid port".to_string()))?;
    if let Some(ip) = crate::config::parse_ip_host(&host) {
        return Ok(vec![SocketAddr::new(ip, port)]);
    }
    if is_private_or_single_label_host(&host) {
        return Err(ControlError::Transport(
            "refusing to query public DNS resolvers for internal hostname".to_string(),
        ));
    }
    let mut tx_bytes = [0u8; 4];
    rand::rng().fill_bytes(&mut tx_bytes);
    let txid_a = [tx_bytes[0], tx_bytes[1]];
    let txid_aaaa = [tx_bytes[2], tx_bytes[3]];
    let query_a = build_dns_query_with_txid(&host, 1, txid_a)
        .ok_or_else(|| ControlError::Transport("invalid dns host".to_string()))?;
    let query_aaaa = build_dns_query_with_txid(&host, 28, txid_aaaa)
        .ok_or_else(|| ControlError::Transport("invalid dns host".to_string()))?;
    let mut found: Vec<SocketAddr> = Vec::new();
    for (bind_addr, dns_srv) in [
        ("0.0.0.0:0", "119.29.29.29:53"),
        ("0.0.0.0:0", "180.76.76.76:53"),
        ("0.0.0.0:0", "1.1.1.1:53"),
        ("[::]:0", "[2606:4700:4700::1111]:53"),
        ("[::]:0", "[2400:3200::1]:53"),
    ] {
        let Ok(sock) = tokio::net::UdpSocket::bind(bind_addr).await else {
            continue;
        };
        if sock.connect(dns_srv).await.is_err() {
            continue;
        }
        for (query, expected_txid) in [(&query_a, txid_a), (&query_aaaa, txid_aaaa)] {
            if sock.send(query).await.is_err() {
                continue;
            }
            let mut buf = [0u8; 512];
            if let Ok(Ok(n)) =
                tokio::time::timeout(Duration::from_secs(2), sock.recv(&mut buf)).await
            {
                for ip in parse_dns_ip_response_checked(&buf[..n], Some(expected_txid)) {
                    let sa = SocketAddr::new(ip, port);
                    if !found.contains(&sa) {
                        found.push(sa);
                    }
                }
            }
        }
        if !found.is_empty() {
            return Ok(found);
        }
    }
    Err(ControlError::Transport(
        "dns lookup failed across all resolvers".to_string(),
    ))
}

#[cfg(test)]
fn build_dns_query(domain: &str, qtype: u16) -> Option<Vec<u8>> {
    let mut txid = [0u8; 2];
    rand::rng().fill_bytes(&mut txid);
    build_dns_query_with_txid(domain, qtype, txid)
}

fn build_dns_query_with_txid(domain: &str, qtype: u16, txid: [u8; 2]) -> Option<Vec<u8>> {
    let domain = domain.trim_end_matches('.');
    if domain.is_empty() {
        return None;
    }
    let mut pkt = Vec::with_capacity(64);
    pkt.extend_from_slice(&[
        txid[0], txid[1], 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ]);
    for label in domain.split('.') {
        let b = label.as_bytes();
        if b.is_empty() || b.len() > 63 {
            return None;
        }
        pkt.push(b.len() as u8);
        pkt.extend_from_slice(b);
    }
    pkt.push(0);
    pkt.extend_from_slice(&qtype.to_be_bytes());
    pkt.extend_from_slice(&[0x00, 0x01]);
    Some(pkt)
}

#[cfg(test)]
fn build_dns_a_query(domain: &str) -> Option<Vec<u8>> {
    build_dns_query(domain, 1)
}

#[cfg(test)]
fn parse_dns_a_response(buf: &[u8]) -> Vec<std::net::Ipv4Addr> {
    parse_dns_ip_response(buf)
        .into_iter()
        .filter_map(|ip| match ip {
            std::net::IpAddr::V4(v4) => Some(v4),
            std::net::IpAddr::V6(_) => None,
        })
        .collect()
}

fn skip_dns_name(buf: &[u8], mut pos: usize) -> Option<usize> {
    let mut jumps = 0;
    loop {
        let b = *buf.get(pos)?;
        if b == 0 {
            return Some(pos + 1);
        }
        if (b & 0xC0) == 0xC0 {
            let _ = *buf.get(pos + 1)?;
            return Some(pos + 2);
        }
        if (b & 0xC0) != 0 {
            return None;
        }
        pos = pos.checked_add(1 + b as usize)?;
        jumps += 1;
        if jumps > 64 || pos > buf.len() {
            return None;
        }
    }
}

#[cfg(test)]
fn parse_dns_ip_response(buf: &[u8]) -> Vec<std::net::IpAddr> {
    parse_dns_ip_response_checked(buf, None)
}

fn parse_dns_ip_response_checked(
    buf: &[u8],
    expected_txid: Option<[u8; 2]>,
) -> Vec<std::net::IpAddr> {
    // Require full DNS header, QR == 1 (response, not query), and RCODE == 0
    if buf.len() < 12 || (buf[2] & 0x80) == 0 || (buf[3] & 0x0F) != 0 {
        return Vec::new();
    }
    if let Some(txid) = expected_txid {
        if buf[0] != txid[0] || buf[1] != txid[1] {
            return Vec::new();
        }
    }
    let qdcount = u16::from_be_bytes([buf[4], buf[5]]) as usize;
    let ancount = u16::from_be_bytes([buf[6], buf[7]]) as usize;
    let mut pos = 12;
    for _ in 0..qdcount {
        let Some(next) = skip_dns_name(buf, pos) else {
            return Vec::new();
        };
        pos = next + 4;
        if pos > buf.len() {
            return Vec::new();
        }
    }
    let mut out = Vec::new();
    for _ in 0..ancount {
        let Some(next) = skip_dns_name(buf, pos) else {
            break;
        };
        pos = next;
        if pos + 10 > buf.len() {
            break;
        }
        let rtype = u16::from_be_bytes([buf[pos], buf[pos + 1]]);
        let rclass = u16::from_be_bytes([buf[pos + 2], buf[pos + 3]]);
        let rdlen = u16::from_be_bytes([buf[pos + 8], buf[pos + 9]]) as usize;
        pos += 10;
        if pos + rdlen > buf.len() {
            break;
        }
        if rclass == 1 && rtype == 1 && rdlen == 4 {
            out.push(std::net::IpAddr::V4(std::net::Ipv4Addr::new(
                buf[pos],
                buf[pos + 1],
                buf[pos + 2],
                buf[pos + 3],
            )));
        } else if rclass == 1 && rtype == 28 && rdlen == 16 {
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&buf[pos..pos + 16]);
            out.push(std::net::IpAddr::V6(std::net::Ipv6Addr::from(octets)));
        }
        pos += rdlen;
    }
    out
}
pub fn build_heartbeat_request(
    node_id: &str,
    credential: &str,
    revision: i64,
    failed: bool,
    ring: Option<&Ring>,
    links: Option<Vec<String>>,
    traffic: Option<(String, u64, HashMap<String, TrafficBytesPayload>)>,
) -> Result<EventsRequest, String> {
    build_heartbeat_request_with_failures(node_id, credential, revision, failed, ring, links, traffic, Vec::new())
}

#[allow(clippy::too_many_arguments)]
pub fn build_heartbeat_request_with_failures(
    node_id: &str,
    credential: &str,
    revision: i64,
    failed: bool,
    ring: Option<&Ring>,
    links: Option<Vec<String>>,
    traffic: Option<(String, u64, HashMap<String, TrafficBytesPayload>)>,
    failed_mappings: Vec<String>,
) -> Result<EventsRequest, String> {
    build_heartbeat_request_with_telemetry(
        node_id,
        credential,
        revision,
        failed,
        ring,
        links,
        traffic,
        failed_mappings,
        None,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
fn build_heartbeat_request_with_telemetry(
    node_id: &str,
    credential: &str,
    revision: i64,
    failed: bool,
    ring: Option<&Ring>,
    links: Option<Vec<String>>,
    traffic: Option<(String, u64, HashMap<String, TrafficBytesPayload>)>,
    mut failed_mappings: Vec<String>,
    host_facts: Option<crate::sysmetrics::HostFacts>,
    host_metrics: Option<crate::sysmetrics::HostMetrics>,
) -> Result<EventsRequest, String> {
    failed_mappings.truncate(64);
    let applied_revision = if revision < 0 { 0 } else { revision };
    let error = if failed {
        "apply failed".to_string()
    } else {
        String::new()
    };
    let (traffic_epoch, traffic_seq, traffic_map) = match traffic {
        Some((epoch, seq, map)) if map.len() <= 128 => (epoch, seq, Some(map)),
        _ => (String::new(), 0, None),
    };
    let mut req = EventsRequest {
        node_id: node_id.to_string(),
        credential: credential.to_string(),
        applied_revision,
        error,
        software_version: buildinfo::version().to_string(),
        software_commit: buildinfo::commit().to_string(),
        links,
        traffic: traffic_map,
        traffic_epoch,
        traffic_seq,
        logs: Vec::new(),
        failed_mappings,
        host_facts,
        host_metrics,
    };
    let base_len = serde_json::to_vec(&req)
        .map_err(|e| e.to_string())?
        .len();
    if base_len > (64 << 10) {
        return Err("heartbeat identity exceeds size limit".to_string());
    }
    if let Some(r) = ring {
        let budget = (60usize << 10).saturating_sub(base_len);
        if budget > 256 {
            req.logs = r.drain_batch(100, budget);
            while !req.logs.is_empty()
                && serde_json::to_vec(&req)
                    .map(|v| v.len())
                    .unwrap_or(usize::MAX)
                    > (60 << 10)
            {
                if let Some(overflow_entry) = req.logs.pop() {
                    r.append(overflow_entry);
                }
            }
        }
    }
    Ok(req)
}

pub async fn run(cancel: CancellationToken, c: Config, role: &str) -> Result<(), NodeError> {
    run_with_ring(cancel, c, role, None).await
}

pub fn parse_bootstrap_state(raw: &str) -> Result<DiskState, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("empty bootstrap state".to_string());
    }
    let bytes = if trimmed.starts_with('{') {
        trimmed.as_bytes().to_vec()
    } else if Path::new(trimmed).is_file() {
        let file_bytes =
            fs::read(trimmed).map_err(|e| format!("read bootstrap state file: {}", e))?;
        let file_str = String::from_utf8_lossy(&file_bytes);
        let ft = file_str.trim();
        if ft.starts_with('{') {
            ft.as_bytes().to_vec()
        } else {
            decode_base64_flexible(ft)?
        }
    } else {
        decode_base64_flexible(trimmed)?
    };
    if let Ok(mut ds) = serde_json::from_slice::<DiskState>(&bytes) {
        if ds.node_id.is_empty() {
            if let Some(ref snap) = ds.snapshot {
                ds.node_id = snap.node.id.clone();
            }
        }
        if !ds.node_id.is_empty() && ds.snapshot.is_some() {
            return Ok(ds);
        }
    }
    if let Ok(snap) = serde_json::from_slice::<Snapshot>(&bytes) {
        if !snap.node.id.is_empty() {
            return Ok(DiskState {
                node_id: snap.node.id.clone(),
                master: String::new(),
                credential: String::new(),
                snapshot: Some(snap),
            });
        }
    }
    Err("invalid bootstrap state payload".to_string())
}

fn decode_base64_flexible(s: &str) -> Result<Vec<u8>, String> {
    let compact: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(&compact)
        .or_else(|_| base64::engine::general_purpose::URL_SAFE.decode(&compact))
        .or_else(|_| base64::engine::general_purpose::STANDARD_NO_PAD.decode(&compact))
        .or_else(|_| base64::engine::general_purpose::STANDARD.decode(&compact))
        .map_err(|e| format!("invalid base64 bootstrap state: {}", e))
}

pub async fn run_with_ring(
    cancel: CancellationToken,
    mut c: Config,
    role: &str,
    external_ring: Option<Arc<Ring>>,
) -> Result<(), NodeError> {
    c.validate(role).map_err(NodeError::Other)?;
    let boot_opt = if !c.bootstrap_state.trim().is_empty() {
        let b = parse_bootstrap_state(&c.bootstrap_state).map_err(NodeError::Other)?;
        if c.node_id.is_empty() {
            c.node_id = b.node_id.clone();
        } else if !b.node_id.is_empty() && b.node_id != c.node_id {
            return Err(NodeError::Other(
                "bootstrap state node_id mismatch".to_string(),
            ));
        }
        if c.master_addr.is_empty() && !b.master.is_empty() {
            c.master_addr = b.master.clone();
        }
        Some(b)
    } else {
        None
    };
    if c.node_id.is_empty() {
        return Err(NodeError::Other("node_id required".to_string()));
    }

    let is_embedded = external_ring.is_some();
    let ring = external_ring.unwrap_or_else(|| Arc::new(Ring::new(1000)));
    ring.push_entry(
        "node",
        &c.node_id,
        "INFO",
        format!("node starting role={} node_id={}", role, c.node_id),
    );

    let offline_master = c.master_addr.trim().is_empty()
        || c.master_addr.trim().eq_ignore_ascii_case("offline")
        || c.master_addr.trim().eq_ignore_ascii_case("none");
    let client_opt = if offline_master {
        None
    } else {
        Some(HttpControlClient::new(&c).map_err(NodeError::Other)?)
    };

    fs::create_dir_all(&c.state_dir).map_err(|e| NodeError::Other(e.to_string()))?;
    set_mode(Path::new(&c.state_dir), 0o700)
        .map_err(|e| NodeError::Other(e.to_string()))?;

    let state_path = PathBuf::from(&c.state_dir).join("state.json");
    let mut st = DiskState {
        node_id: c.node_id.clone(),
        master: c.master_addr.clone(),
        credential: String::new(),
        snapshot: None,
    };
    if let Ok(bytes) = fs::read(&state_path) {
        let mut parsed: DiskState = serde_json::from_slice(&bytes)
            .map_err(|_| NodeError::Other("local state identity mismatch or corruption".to_string()))?;
        if parsed.node_id != c.node_id
            || (boot_opt.is_none() && !offline_master && parsed.master != c.master_addr)
        {
            return Err(NodeError::Other(
                "local state identity mismatch or corruption".to_string(),
            ));
        }
        if !c.master_addr.is_empty() {
            parsed.master = c.master_addr.clone();
        }
        set_mode(&state_path, 0o600)
            .map_err(|e| NodeError::Other(e.to_string()))?;
        st = parsed;
    }
    if let Some(boot) = boot_opt {
        let mut updated = !state_path.exists();
        if !boot.credential.is_empty() && st.credential.is_empty() {
            st.credential = boot.credential;
            updated = true;
        }
        if let Some(boot_snap) = boot.snapshot {
            let should_apply_boot = match st.snapshot.as_ref() {
                Some(cur) => boot_snap.revision >= cur.revision,
                None => true,
            };
            if should_apply_boot {
                if st.snapshot.as_ref() != Some(&boot_snap) {
                    updated = true;
                }
                st.snapshot = Some(boot_snap);
            }
        }
        if !c.master_addr.is_empty() && st.master != c.master_addr {
            st.master = c.master_addr.clone();
            updated = true;
        }
        if updated {
            save_disk_state(&state_path, &st).map_err(NodeError::Other)?;
        }
    }

    let runtime = Arc::new(Runtime::new(LocalTLS::default()));
    runtime.set_logger(Arc::clone(&ring), c.node_id.clone(), role.to_string());

    let applied_revision = Arc::new(AtomicI64::new(-1));
    let apply_failed = Arc::new(AtomicBool::new(false));
    let connected = Arc::new(AtomicBool::new(false));
    let traffic_seq = Arc::new(AtomicU64::new(0));
    let traffic_epoch = {
        let mut ep = [0u8; 16];
        rand::rng().fill_bytes(&mut ep);
        hex::encode(ep)
    };

    if let Some(ref snap) = st.snapshot {
        if snap.node.id != c.node_id || !crate::model::Node::is_valid_role(&snap.node.role) {
            let _ = runtime.close();
            return Err(NodeError::Other(
                "cached node identity mismatch".to_string(),
            ));
        }
        match runtime.apply(snap.clone()) {
            Ok(()) => {
                applied_revision.store(runtime.revision(), Ordering::SeqCst);
                apply_failed.store(false, Ordering::SeqCst);
                if configuration_quiesced(Some(snap)) {
                    ring.push_entry(
                        "node",
                        &c.node_id,
                        "INFO",
                        format!(
                            "tunnel stopped; configuration sync idle until the node is enabled role={} revision={}",
                            role, snap.revision
                        ),
                    );
                } else {
                    ring.push_entry(
                        "node",
                        &c.node_id,
                        "INFO",
                        format!(
                            "runtime configuration applied role={} revision={}",
                            role, snap.revision
                        ),
                    );
                }
            }
            Err(err) => {
                apply_failed.store(true, Ordering::SeqCst);
                ring.push_entry(
                    "node",
                    &c.node_id,
                    "WARN",
                    format!(
                        "runtime configuration apply failed role={} revision={} err={}",
                        role, snap.revision, err
                    ),
                );
            }
        }
    }

    let mut backoff = Duration::from_secs(1);

    let Some(client) = client_opt else {
        if st.snapshot.is_none() {
            let _ = runtime.close();
            return Err(NodeError::Other(
                "offline mode requires bootstrap_state or cached snapshot".to_string(),
            ));
        }
        ring.push_entry(
            "node",
            &c.node_id,
            "INFO",
            format!(
                "running in standalone offline mode with exported runtime configuration role={} node_id={}",
                role, c.node_id
            ),
        );
        cancel.cancelled().await;
        let _ = runtime.close();
        return Ok(());
    };

    while !cancel.is_cancelled() {
        if st.credential.is_empty() {
            if c.enroll_token.is_empty() {
                if st.snapshot.is_some() {
                    ring.push_entry(
                        "node",
                        &c.node_id,
                        "INFO",
                        format!(
                            "running with exported snapshot without control credential role={} node_id={}",
                            role, c.node_id
                        ),
                    );
                    cancel.cancelled().await;
                    break;
                }
                let _ = runtime.close();
                return Err(NodeError::Other(
                    "enrollment token required for first start".to_string(),
                ));
            }
            let enroll_req = EnrollRequest {
                node_id: c.node_id.clone(),
                token: c.enroll_token.clone(),
            };
            match client
                .post_json::<_, EnrollResponse>(PATH_ENROLL, &enroll_req, Duration::from_secs(10))
                .await
            {
                Ok(resp) => {
                    if resp.credential.is_empty() {
                        let _ = runtime.close();
                        return Err(NodeError::Other(
                            "empty enrollment credential".to_string(),
                        ));
                    }
                    st.credential = resp.credential;
                    if save_disk_state(&state_path, &st).is_err() {
                        let _ = runtime.close();
                        return Err(NodeError::Other(
                            "cannot persist node credential".to_string(),
                        ));
                    }
                    ring.push_entry(
                        "node",
                        &c.node_id,
                        "INFO",
                        format!("node enrolled; credential saved role={} node_id={}", role, c.node_id),
                    );
                }
                Err(ControlError::Rejected) => {
                    let _ = runtime.close();
                    wipe_state(&state_path, &mut st).map_err(NodeError::Other)?;
                    return Err(NodeError::CredentialRejected);
                }
                Err(e) => {
                    if wait_backoff(&cancel, &mut backoff, &ring, &c.node_id, role, st.snapshot.as_ref(), &e.to_string()).await {
                        break;
                    }
                    continue;
                }
            }
        }

        let cycle_res = run_control_cycle(
            &cancel,
            &client,
            &c,
            role,
            is_embedded,
            &mut st,
            &state_path,
            &runtime,
            &ring,
            &applied_revision,
            &apply_failed,
            &connected,
            &traffic_epoch,
            &traffic_seq,
        )
        .await;

        match cycle_res {
            Ok(()) => {
                backoff = Duration::from_secs(1);
            }
            Err(ControlError::Rejected) => {
                let _ = runtime.close();
                wipe_state(&state_path, &mut st).map_err(NodeError::Other)?;
                return Err(NodeError::CredentialRejected);
            }
            Err(e) => {
                if cancel.is_cancelled() {
                    break;
                }
                connected.store(false, Ordering::SeqCst);
                if wait_backoff(
                    &cancel,
                    &mut backoff,
                    &ring,
                    &c.node_id,
                    role,
                    st.snapshot.as_ref(),
                    &e.to_string(),
                )
                .await
                {
                    break;
                }
            }
        }
    }

    let _ = runtime.close();
    Ok(())
}

const CONTROL_LONG_POLL_MS: u64 = 15_000;
const FAILED_RETRY_INTERVAL: Duration = Duration::from_secs(5);
const HOST_FACTS_REFRESH_INTERVAL: Duration = Duration::from_secs(60);

#[allow(clippy::too_many_arguments)]
async fn run_control_cycle(
    cancel: &CancellationToken,
    client: &HttpControlClient,
    c: &Config,
    role: &str,
    is_embedded: bool,
    st: &mut DiskState,
    state_path: &Path,
    runtime: &Arc<Runtime>,
    ring: &Arc<Ring>,
    applied_revision: &AtomicI64,
    apply_failed: &AtomicBool,
    connected: &AtomicBool,
    traffic_epoch: &str,
    traffic_seq: &AtomicU64,
) -> Result<(), ControlError> {
    let mut first = true;
    let mut wait_ms = 0u64;
    let mut master_supports_telemetry = false;
    let mut host_collector = crate::sysmetrics::HostCollector::new();
    let _ = host_collector.collect_metrics();
    let mut latest_facts: Option<crate::sysmetrics::HostFacts> = None;
    let mut last_sent_facts: Option<crate::sysmetrics::HostFacts> = None;
    let mut last_facts_refresh = std::time::Instant::now();
    let mut post_apply_watch = false;
    let mut expected_bindings = 0usize;
    let mut last_failed_pull = std::time::Instant::now() - FAILED_RETRY_INTERVAL;
    let mut last_mapping_retry = std::time::Instant::now();
    let drain_ring = if is_embedded { None } else { Some(ring.as_ref()) };

    while !cancel.is_cancelled() {
        // Isolated mapping bind failures (e.g. a port held by another process) are retried
        // on a fixed cadence without re-pulling or rolling back the rest of the gateway.
        if last_mapping_retry.elapsed() >= FAILED_RETRY_INTERVAL {
            last_mapping_retry = std::time::Instant::now();
            if runtime.retry_failed_mappings() {
                wait_ms = 0;
            }
        }
        let failed_mappings = runtime.failed_mappings();
        if (!failed_mappings.is_empty() || apply_failed.load(Ordering::SeqCst)) && wait_ms > 0 {
            wait_ms = wait_ms.min(FAILED_RETRY_INTERVAL.as_millis() as u64);
        }

        let state_notified = runtime.state_notified();
        tokio::pin!(state_notified);
        let log_notified = ring.notified();
        tokio::pin!(log_notified);

        let current_links = runtime.linked_bindings();
        let links = Some(current_links.clone());
        let traffic_payload = {
            let snap = runtime.traffic().snapshot();
            let should_report_traffic = role == "server"
                || !snap.is_empty()
                || traffic_seq.load(Ordering::Relaxed) > 0;
            if should_report_traffic && snap.len() <= 128 {
                let mut map = HashMap::with_capacity(snap.len());
                for (k, v) in snap {
                    map.insert(
                        k,
                        TrafficBytesPayload {
                            up: v.up,
                            down: v.down,
                        },
                    );
                }
                let seq = traffic_seq.fetch_add(1, Ordering::Relaxed) + 1;
                Some((traffic_epoch.to_string(), seq, map))
            } else {
                None
            }
        };

        let (host_facts, host_metrics) = if master_supports_telemetry {
            if latest_facts.is_none()
                || last_facts_refresh.elapsed() >= HOST_FACTS_REFRESH_INTERVAL
            {
                latest_facts = Some(host_collector.collect_facts());
                last_facts_refresh = std::time::Instant::now();
            }
            let delta_facts = match (&latest_facts, &last_sent_facts) {
                (Some(cur), Some(sent)) if cur == sent => None,
                (Some(cur), _) => Some(cur.clone()),
                (None, _) => None,
            };
            (delta_facts, Some(host_collector.collect_metrics()))
        } else {
            (None, None)
        };
        let mut sent_facts_this_beat = host_facts.clone();

        let hb_req = build_heartbeat_request_with_telemetry(
            &c.node_id,
            &st.credential,
            applied_revision.load(Ordering::SeqCst),
            apply_failed.load(Ordering::SeqCst),
            drain_ring,
            links,
            traffic_payload,
            failed_mappings,
            host_facts,
            host_metrics,
        )
        .map_err(ControlError::Invalid)?;

        let events_path = if wait_ms > 0 {
            format!("{}?telemetry=1&wait_ms={}&peer=1", PATH_EVENTS, wait_ms)
        } else {
            format!("{}?telemetry=1&peer=1", PATH_EVENTS)
        };
        let timeout_dur = Duration::from_millis(wait_ms + 10_000);
        let allow_local_wakeup = wait_ms >= 2_000;

        let ev_resp: EventsResponse = tokio::select! {
            _ = cancel.cancelled() => {
                if !hb_req.logs.is_empty() {
                    ring.append_batch(&hb_req.logs);
                }
                return Ok(());
            }
            _ = async {
                if !allow_local_wakeup {
                    std::future::pending::<()>().await;
                }
                loop {
                    state_notified.as_mut().await;
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    if runtime.linked_bindings() != current_links {
                        break;
                    }
                    state_notified.set(runtime.state_notified());
                }
            } => {
                if !hb_req.logs.is_empty() {
                    ring.append_batch(&hb_req.logs);
                }
                wait_ms = 0;
                continue;
            }
            _ = async {
                if !allow_local_wakeup || is_embedded {
                    std::future::pending::<()>().await;
                }
                log_notified.await;
                tokio::time::sleep(Duration::from_millis(350)).await;
            } => {
                if !hb_req.logs.is_empty() {
                    ring.append_batch(&hb_req.logs);
                }
                wait_ms = 0;
                continue;
            }
            res = client.post_json(&events_path, &hb_req, timeout_dur) => {
                match res {
                    Ok(v) => v,
                    Err(e)
                        if e.is_bad_request()
                            && (hb_req.host_facts.is_some() || hb_req.host_metrics.is_some()) =>
                    {
                        master_supports_telemetry = false;
                        latest_facts = None;
                        last_sent_facts = None;
                        sent_facts_this_beat = None;
                        let mut legacy_req = hb_req;
                        legacy_req.host_facts = None;
                        legacy_req.host_metrics = None;
                        tokio::select! {
                            _ = cancel.cancelled() => {
                                if !legacy_req.logs.is_empty() {
                                    ring.append_batch(&legacy_req.logs);
                                }
                                return Ok(());
                            }
                            retry_res = client.post_json(&events_path, &legacy_req, timeout_dur) => {
                                match retry_res {
                                    Ok(v) => v,
                                    Err(e2) => {
                                        if !legacy_req.logs.is_empty() {
                                            ring.append_batch(&legacy_req.logs);
                                        }
                                        return Err(e2);
                                    }
                                }
                            }
                        }
                    }
                    Err(e) => {
                        if !hb_req.logs.is_empty() {
                            ring.append_batch(&hb_req.logs);
                        }
                        return Err(e);
                    }
                }
            }
        };

        if let Some(sent_facts) = sent_facts_this_beat {
            last_sent_facts = Some(sent_facts);
        }
        let mut immediate_telemetry_followup = false;
        let target_wait_ms = if ev_resp.report_interval_ms > 0 {
            if !master_supports_telemetry {
                master_supports_telemetry = true;
                immediate_telemetry_followup = true;
            }
            ev_resp.report_interval_ms.clamp(1_000, 60_000)
        } else {
            master_supports_telemetry = false;
            latest_facts = None;
            last_sent_facts = None;
            CONTROL_LONG_POLL_MS
        };

        if ev_resp.revision < 0 || ev_resp.revision > 9_007_199_254_740_991 {
            return Err(ControlError::Invalid("invalid desired revision".to_string()));
        }

        let current_rev = applied_revision.load(Ordering::SeqCst);
        // A failed apply is retried at most every FAILED_RETRY_INTERVAL instead of re-pulling
        // the snapshot on every loop iteration (which hammered the master in a tight loop).
        let retry_failed_apply = apply_failed.load(Ordering::SeqCst)
            && last_failed_pull.elapsed() >= FAILED_RETRY_INTERVAL;
        let need_pull = first || ev_resp.revision > current_rev || retry_failed_apply;

        if need_pull {
            first = false;
            last_failed_pull = std::time::Instant::now();
            let pull_req = PullRequest {
                node_id: c.node_id.clone(),
                credential: st.credential.clone(),
            };
            let pull_path = format!("{}?peer=1", PATH_PULL);
            let snap: Snapshot = tokio::select! {
                _ = cancel.cancelled() => return Ok(()),
                res = client.post_json(&pull_path, &pull_req, Duration::from_secs(10)) => res?,
            };
            if snap.node.id != c.node_id
                || !crate::model::Node::is_valid_role(&snap.node.role)
                || snap.node.revoked
            {
                return Err(ControlError::Rejected);
            }
            if snap.revision < current_rev {
                return Err(ControlError::Invalid("stale snapshot".to_string()));
            }
            if !connected.swap(true, Ordering::SeqCst) {
                ring.push_entry(
                    "node",
                    &c.node_id,
                    "INFO",
                    format!("control connection established role={} node_id={}", role, c.node_id),
                );
            }
            let prev_rev = current_rev;
            let was_failed = apply_failed.load(Ordering::SeqCst);
            match runtime.apply(snap.clone()) {
                Ok(()) => {
                    let new_rev = runtime.revision();
                    applied_revision.store(new_rev, Ordering::SeqCst);
                    apply_failed.store(false, Ordering::SeqCst);
                    expected_bindings = snap.bindings.len();
                    post_apply_watch = expected_bindings > 0;
                    let snapshot_changed = st.snapshot.as_ref() != Some(&snap) || !state_path.exists();
                    st.snapshot = Some(snap.clone());
                    if snapshot_changed && save_disk_state(state_path, st).is_err() {
                        apply_failed.store(true, Ordering::SeqCst);
                        return Err(ControlError::Transport(
                            "cannot persist runtime cache".to_string(),
                        ));
                    }
                    if prev_rev != new_rev || was_failed {
                        if configuration_quiesced(Some(&snap)) {
                            ring.push_entry(
                                "node",
                                &c.node_id,
                                "INFO",
                                format!(
                                    "tunnel stopped; configuration sync idle until the node is enabled role={} revision={}",
                                    role, snap.revision
                                ),
                            );
                        } else {
                            ring.push_entry(
                                "node",
                                &c.node_id,
                                "INFO",
                                format!(
                                    "runtime configuration applied role={} revision={}",
                                    role, snap.revision
                                ),
                            );
                        }
                    }
                }
                Err(err) => {
                    applied_revision.store(runtime.revision(), Ordering::SeqCst);
                    apply_failed.store(true, Ordering::SeqCst);
                    expected_bindings = 0;
                    post_apply_watch = false;
                    ring.push_entry(
                        "node",
                        &c.node_id,
                        "WARN",
                        format!(
                            "runtime configuration apply failed role={} revision={} err={}",
                            role, snap.revision, err
                        ),
                    );
                }
            }
            // Immediately report updated applied_revision & link state on next iteration while keeping long-poll active
            wait_ms = 0;
        } else if ev_resp.refresh {
            wait_ms = 0;
        } else if immediate_telemetry_followup {
            wait_ms = 50;
        } else if post_apply_watch {
            post_apply_watch = false;
            if runtime.linked_bindings().len() < expected_bindings {
                tokio::select! {
                    _ = cancel.cancelled() => return Ok(()),
                    _ = runtime.state_notified() => {
                        tokio::time::sleep(Duration::from_millis(15)).await;
                    }
                    _ = tokio::time::sleep(Duration::from_millis(250)) => {}
                }
            }
            wait_ms = if runtime.linked_bindings() != current_links
                || (!is_embedded && !ring.is_empty())
            {
                0
            } else {
                target_wait_ms
            };
        } else if runtime.linked_bindings() != current_links
            || (!is_embedded && !ring.is_empty())
        {
            wait_ms = 0;
        } else {
            wait_ms = target_wait_ms;
        }
    }

    Ok(())
}

async fn wait_backoff(
    cancel: &CancellationToken,
    backoff: &mut Duration,
    ring: &Ring,
    node_id: &str,
    role: &str,
    snapshot: Option<&Snapshot>,
    err_msg: &str,
) -> bool {
    if configuration_quiesced(snapshot) {
        ring.push_entry(
            "node",
            node_id,
            "WARN",
            format!(
                "control connection unavailable; tunnel remains stopped role={} err={}",
                role, err_msg
            ),
        );
    } else {
        ring.push_entry(
            "node",
            node_id,
            "WARN",
            format!(
                "control connection unavailable; retaining last successful configuration role={} err={}",
                role, err_msg
            ),
        );
    }
    let jitter_ms = rand::rng().random_range(0..=(backoff.as_millis() as u64 / 2 + 1));
    let delay = *backoff + Duration::from_millis(jitter_ms);
    tokio::select! {
        _ = cancel.cancelled() => return true,
        _ = tokio::time::sleep(delay) => {}
    }
    if *backoff < Duration::from_secs(30) {
        *backoff = (*backoff * 2).min(Duration::from_secs(30));
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[test]
    fn test_parse_dns_cname_and_a_response() {
        let mut pkt = build_dns_a_query("vl.vekt.cc.cd").unwrap();
        // Turn query into response: QR=1, RCODE=0, QDCOUNT=1, ANCOUNT=2
        pkt[2] = 0x81;
        pkt[3] = 0x80;
        pkt[6] = 0x00;
        pkt[7] = 0x02;
        // Answer 1: CNAME (type 5) pointing to tfa.vekt.cc.cd
        pkt.extend_from_slice(&[
            0xC0, 0x0C, // name pointer
            0x00, 0x05, // TYPE CNAME
            0x00, 0x01, // CLASS IN
            0x00, 0x00, 0x01, 0x2C, // TTL
            0x00, 0x06, // RDLENGTH
            3, b't', b'f', b'a', 0xC0, 0x0F, // tfa.vekt.cc.cd
        ]);
        // Answer 2: A (type 1) = 36.138.249.195
        pkt.extend_from_slice(&[
            0xC0, 0x0C, // name pointer
            0x00, 0x01, // TYPE A
            0x00, 0x01, // CLASS IN
            0x00, 0x00, 0x01, 0x2C, // TTL
            0x00, 0x04, // RDLENGTH 4
            36, 138, 249, 195,
        ]);
        let ips = parse_dns_a_response(&pkt);
        assert_eq!(ips, vec![std::net::Ipv4Addr::new(36, 138, 249, 195)]);
    }

    #[tokio::test]
    async fn test_control_client_uses_browser_tls_and_never_strips_sni() {
        let cert = rcgen::generate_simple_self_signed(vec![
            "*.vekt.cc.cd".to_string(),
            "vekt.cc.cd".to_string(),
        ])
        .unwrap();
        let cert_pem = cert.cert.pem();
        let key_pem = cert.key_pair.serialize_pem();
        let tmp = tempfile::tempdir().unwrap();
        let ca_path = tmp.path().join("ca.pem");
        std::fs::write(&ca_path, &cert_pem).unwrap();

        let certs: Vec<CertificateDer<'static>> =
            rustls_pemfile::certs(&mut std::io::BufReader::new(cert_pem.as_bytes()))
                .collect::<Result<Vec<_>, _>>()
                .unwrap();
        let key = rustls_pemfile::private_key(&mut std::io::BufReader::new(key_pem.as_bytes()))
            .unwrap()
            .unwrap();
        let mut srv_cfg = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .unwrap();
        srv_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(srv_cfg));

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let attempts = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let no_sni_attempts = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let saw_grease = Arc::new(AtomicBool::new(false));

        let attempts_c = Arc::clone(&attempts);
        let no_sni_c = Arc::clone(&no_sni_attempts);
        let grease_c = Arc::clone(&saw_grease);

        tokio::spawn(async move {
            loop {
                let Ok((tcp, _)) = listener.accept().await else {
                    break;
                };
                let mut peek_buf = [0u8; 2048];
                let n = tcp.peek(&mut peek_buf).await.unwrap_or(0);
                let has_sni = peek_buf[..n]
                    .windows(b"vl.vekt.cc.cd".len())
                    .any(|w| w == b"vl.vekt.cc.cd");
                if !has_sni {
                    no_sni_c.fetch_add(1, Ordering::SeqCst);
                }
                if n > 45 && peek_buf[5] == 0x01 {
                    let sid_len = peek_buf[43] as usize;
                    if 44 + sid_len + 4 <= n {
                        let first_cipher = u16::from_be_bytes([
                            peek_buf[44 + sid_len + 2],
                            peek_buf[44 + sid_len + 3],
                        ]);
                        if (first_cipher & 0x0f0f) == 0x0a0a
                            && ((first_cipher >> 8) == (first_cipher & 0xff))
                        {
                            grease_c.store(true, Ordering::SeqCst);
                        }
                    }
                }
                let prev = attempts_c.fetch_add(1, Ordering::SeqCst);
                if prev == 0 {
                    // Simulate transient TCP RST on attempt 0: client must retry WITH SNI, never stripping SNI!
                    let sock_ref = socket2::SockRef::from(&tcp);
                    let _ = sock_ref.set_linger(Some(Duration::ZERO));
                    drop(tcp);
                    continue;
                }
                let acc = acceptor.clone();
                tokio::spawn(async move {
                    if let Ok(mut tls) = acc.accept(tcp).await {
                        let mut req_buf = vec![0u8; 4096];
                        let n = tls.read(&mut req_buf).await.unwrap_or(0);
                        let req_str = String::from_utf8_lossy(&req_buf[..n]);
                        assert!(
                            req_str
                                .to_ascii_lowercase()
                                .contains(&format!("host: vl.vekt.cc.cd:{}", addr.port()))
                        );
                        let body = r#"{"revision":42,"refresh":false}"#;
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                            body.len(),
                            body
                        );
                        let _ = tls.write_all(resp.as_bytes()).await;
                        let _ = tls.flush().await;
                    }
                });
            }
        });

        let cfg = Config {
            master_addr: format!("https://{}", addr),
            node_id: "node-1".to_string(),
            state_dir: tmp.path().to_string_lossy().to_string(),
            control_ca: ca_path.to_string_lossy().to_string(),
            control_server_name: "vl.vekt.cc.cd".to_string(),
            ..Config::default()
        };
        let client = HttpControlClient::new(&cfg).unwrap();
        let req = serde_json::json!({"hello": "world"});
        let resp: EventsResponse = client
            .post_json("/api/v1/node/events", &req, Duration::from_secs(5))
            .await
            .unwrap();
        assert_eq!(resp.revision, 42);
        assert_eq!(
            no_sni_attempts.load(Ordering::SeqCst),
            0,
            "HttpControlClient must never emit fingerprintable SNI-stripped fallback ClientHellos"
        );
        assert!(
            saw_grease.load(Ordering::SeqCst),
            "HttpControlClient must emit Chrome browser-parroted TLS 1.3 ClientHello with GREASE"
        );
    }

    #[tokio::test]
    async fn test_offline_bootstrap_state_runs_tunnel_when_hub_unreachable() {
        let tmp = tempfile::tempdir().unwrap();
        let db_path = tmp.path().join("veilink.db");
        let key_path = tmp.path().join("veilink.key");
        let store = crate::store::Store::open(
            db_path.to_str().unwrap(),
            key_path.to_str().unwrap(),
        )
        .unwrap();

        // Pick free ports for tunnel server, mapping listen, and target echo server
        let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_port = echo_listener.local_addr().unwrap().port() as i64;
        tokio::spawn(async move {
            while let Ok((mut s, _)) = echo_listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    if let Ok(n) = s.read(&mut buf).await {
                        let _ = s.write_all(&buf[..n]).await;
                    }
                });
            }
        });

        let tun_port = {
            let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            l.local_addr().unwrap().port() as i64
        };
        let map_port = {
            let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            l.local_addr().unwrap().port() as i64
        };

        let (dec_str, _, _, _) = crate::tunnel::generate_vless_enc().unwrap();
        let srv_tunnel = LocalTLS {
            listen_host: "127.0.0.1".to_string(),
            listen_port: tun_port,
            transport_security: "plain".to_string(),
            decryption: dec_str,
            ..Default::default()
        };

        store
            .save_node(crate::model::Node {
                id: "srv-offline".to_string(),
                name: "srv-offline".to_string(),
                role: "server".to_string(),
                address: "127.0.0.1".to_string(),
                port: tun_port,
                connect_endpoints: vec![crate::model::ConnectEndpoint {
                    id: "ep-1".to_string(),
                    name: "local".to_string(),
                    host: "127.0.0.1".to_string(),
                    port: tun_port,
                    enabled: true,
                }],
                tunnel: srv_tunnel,
                ..Default::default()
            })
            .unwrap();
        store
            .save_node(crate::model::Node {
                id: "cli-offline".to_string(),
                name: "cli-offline".to_string(),
                role: "client".to_string(),
                ..Default::default()
            })
            .unwrap();
        store
            .save_mapping(crate::model::Mapping {
                id: "map-offline".to_string(),
                name: "map-offline".to_string(),
                server_id: "srv-offline".to_string(),
                client_id: "cli-offline".to_string(),
                connect_endpoint_id: "ep-1".to_string(),
                listen_host: "127.0.0.1".to_string(),
                listen_port: map_port,
                target_host: "127.0.0.1".to_string(),
                target_port: echo_port,
                network: "tcp".to_string(),
                pool: 1,
                enabled: true,
                ..Default::default()
            })
            .unwrap();

        // Export offline bootstrap states from Hub while Hub itself will NOT be reachable by nodes
        let (srv_cred, srv_snap) = store.ensure_credential_and_snapshot("srv-offline").unwrap();
        let (cli_cred, cli_snap) = store.ensure_credential_and_snapshot("cli-offline").unwrap();

        let srv_boot = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(
            serde_json::to_vec(&DiskState {
                node_id: "srv-offline".to_string(),
                master: "http://127.0.0.1:9".to_string(),
                credential: srv_cred,
                snapshot: Some(srv_snap),
            })
            .unwrap(),
        );
        let cli_boot = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(
            serde_json::to_vec(&DiskState {
                node_id: "cli-offline".to_string(),
                master: "http://127.0.0.1:9".to_string(),
                credential: cli_cred,
                snapshot: Some(cli_snap),
            })
            .unwrap(),
        );

        let cancel = CancellationToken::new();
        let srv_cfg = Config {
            master_addr: "http://127.0.0.1:9".to_string(),
            node_id: "srv-offline".to_string(),
            state_dir: tmp.path().join("srv-state").to_string_lossy().to_string(),
            bootstrap_state: srv_boot,
            ..Config::default()
        };
        let cli_cfg = Config {
            master_addr: "http://127.0.0.1:9".to_string(),
            node_id: "cli-offline".to_string(),
            state_dir: tmp.path().join("cli-state").to_string_lossy().to_string(),
            bootstrap_state: cli_boot,
            ..Config::default()
        };

        let c1 = cancel.clone();
        let srv_jh = tokio::spawn(async move { run(c1, srv_cfg, "server").await });
        let c2 = cancel.clone();
        let cli_jh = tokio::spawn(async move { run(c2, cli_cfg, "client").await });

        // Wait until tunnel links up and mapped port responds
        let mut ok = false;
        for _ in 0..40 {
            tokio::time::sleep(Duration::from_millis(100)).await;
            if let Ok(mut s) = TcpStream::connect(("127.0.0.1", map_port as u16)).await {
                if s.write_all(b"offline-bootstrap-ping").await.is_ok() {
                    let mut buf = [0u8; 64];
                    if let Ok(Ok(n)) =
                        tokio::time::timeout(Duration::from_secs(2), s.read(&mut buf)).await
                    {
                        if &buf[..n] == b"offline-bootstrap-ping" {
                            ok = true;
                            break;
                        }
                    }
                }
            }
        }
        cancel.cancel();
        let _ = srv_jh.await;
        let _ = cli_jh.await;
        assert!(ok, "tunnel should work via exported bootstrap_state even when hub is unreachable");
    }

    #[test]
    fn test_parse_dns_aaaa_ipv6_response() {
        // Minimal DNS response for `v6.example.com` with 1 AAAA answer = `fd00:17::6`
        let q = build_dns_query("v6.example.com", 28).unwrap();
        let mut resp = q.clone();
        resp[2] = 0x81;
        resp[3] = 0x80;
        resp[6] = 0x00;
        resp[7] = 0x01; // ANCOUNT = 1
        // Answer: pointer to offset 12 (0xC0, 0x0C), TYPE=AAAA (28), CLASS=IN (1), TTL=60, RDLENGTH=16
        resp.extend_from_slice(&[0xC0, 0x0C, 0x00, 0x1C, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3C, 0x00, 0x10]);
        let expected: std::net::Ipv6Addr = "fd00:17::6".parse().unwrap();
        resp.extend_from_slice(&expected.octets());
        let ips = parse_dns_ip_response(&resp);
        assert_eq!(ips, vec![std::net::IpAddr::V6(expected)]);
    }

    #[tokio::test]
    async fn new_node_against_legacy_deny_unknown_fields_master_omits_telemetry_and_recovers_on_400() {
        tokio::time::timeout(Duration::from_secs(10), async {
            use std::sync::atomic::AtomicU8;
            use axum::extract::State as AxumState;
            use axum::http::{StatusCode, Uri};
            use axum::response::IntoResponse;
            use axum::routing::post;

            #[derive(Debug, Deserialize)]
            #[serde(deny_unknown_fields)]
            #[allow(dead_code)]
            struct LegacyStrictEventsRequest {
                #[serde(default)]
                node_id: String,
                #[serde(default)]
                credential: String,
                #[serde(default)]
                applied_revision: i64,
                #[serde(default)]
                error: String,
                #[serde(default)]
                software_version: String,
                #[serde(default)]
                software_commit: String,
                #[serde(default)]
                links: Option<Vec<String>>,
                #[serde(default)]
                traffic: Option<HashMap<String, TrafficBytesPayload>>,
                #[serde(default)]
                traffic_epoch: String,
                #[serde(default)]
                traffic_seq: u64,
                #[serde(default)]
                logs: Vec<crate::logring::Entry>,
                #[serde(default)]
                failed_mappings: Vec<String>,
            }

            #[derive(Clone)]
            struct MockMaster {
                // 0 = legacy strict (rev 1, no report_interval_ms)
                // 1 = new master (rev 1, report_interval_ms = 1000)
                // 2 = new master bumping rev -> 2 (triggers pull + log entry) before rollback
                // 3 = rolled-back legacy strict (HTTP 400 on unknown fields, rev 2)
                phase: Arc<AtomicU8>,
                pull_rev: Arc<AtomicI64>,
                tx: tokio::sync::mpsc::UnboundedSender<(String, serde_json::Value, StatusCode)>,
            }

            let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
            let mock = MockMaster {
                phase: Arc::new(AtomicU8::new(0)),
                pull_rev: Arc::new(AtomicI64::new(1)),
                tx,
            };

            let app = axum::Router::new()
                .route(
                    PATH_PULL,
                    post(|AxumState(m): AxumState<MockMaster>, body: Bytes| async move {
                        let req: PullRequest = serde_json::from_slice(&body).unwrap();
                        let rev = m.pull_rev.load(Ordering::SeqCst);
                        let snap = Snapshot {
                            revision: rev,
                            node: crate::model::Node {
                                id: req.node_id,
                                name: "cli-mixed".to_string(),
                                role: "client".to_string(),
                                desired_revision: rev,
                                ..Default::default()
                            },
                            ..Default::default()
                        };
                        (StatusCode::OK, axum::Json(snap))
                    }),
                )
                .route(
                    PATH_EVENTS,
                    post(
                        |AxumState(m): AxumState<MockMaster>, uri: Uri, body: Bytes| async move {
                            let query = uri.query().unwrap_or("").to_string();
                            let raw_json: serde_json::Value =
                                serde_json::from_slice(&body).unwrap();
                            let phase = m.phase.load(Ordering::SeqCst);
                            if query.contains("wait_ms=") {
                                tokio::time::sleep(Duration::from_millis(40)).await;
                            }
                            match phase {
                                0 => {
                                    if serde_json::from_slice::<LegacyStrictEventsRequest>(&body)
                                        .is_err()
                                    {
                                        let _ = m.tx.send((
                                            query,
                                            raw_json,
                                            StatusCode::BAD_REQUEST,
                                        ));
                                        return (
                                            StatusCode::BAD_REQUEST,
                                            r#"{"error":"invalid request"}"#.to_string(),
                                        )
                                            .into_response();
                                    }
                                    let _ = m.tx.send((query, raw_json, StatusCode::OK));
                                    (StatusCode::OK, r#"{"revision":1}"#.to_string())
                                        .into_response()
                                }
                                1 => {
                                    let _ = m.tx.send((query, raw_json, StatusCode::OK));
                                    (
                                        StatusCode::OK,
                                        r#"{"revision":1,"report_interval_ms":1000}"#.to_string(),
                                    )
                                        .into_response()
                                }
                                2 => {
                                    m.pull_rev.store(2, Ordering::SeqCst);
                                    m.phase.store(3, Ordering::SeqCst);
                                    let _ = m.tx.send((query, raw_json, StatusCode::OK));
                                    (
                                        StatusCode::OK,
                                        r#"{"revision":2,"report_interval_ms":1000}"#.to_string(),
                                    )
                                        .into_response()
                                }
                                _ => {
                                    if serde_json::from_slice::<LegacyStrictEventsRequest>(&body)
                                        .is_err()
                                    {
                                        let _ = m.tx.send((
                                            query,
                                            raw_json,
                                            StatusCode::BAD_REQUEST,
                                        ));
                                        return (
                                            StatusCode::BAD_REQUEST,
                                            r#"{"error":"unknown field"}"#.to_string(),
                                        )
                                            .into_response();
                                    }
                                    let _ = m.tx.send((query, raw_json, StatusCode::OK));
                                    (StatusCode::OK, r#"{"revision":2}"#.to_string())
                                        .into_response()
                                }
                            }
                        },
                    ),
                )
                .with_state(mock.clone());

            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let srv_cancel = CancellationToken::new();
            let srv_cancel_c = srv_cancel.clone();
            let srv_handle = tokio::spawn(async move {
                let _ = axum::serve(listener, app)
                    .with_graceful_shutdown(async move { srv_cancel_c.cancelled().await })
                    .await;
            });

            let tmp = tempfile::tempdir().unwrap();
            let state_dir = tmp.path().join("state");
            std::fs::create_dir_all(&state_dir).unwrap();
            let master_url = format!("http://{}", addr);
            save_disk_state(
                &state_dir.join("state.json"),
                &DiskState {
                    node_id: "cli-mixed".to_string(),
                    master: master_url.clone(),
                    credential: "cred-mixed".to_string(),
                    snapshot: None,
                },
            )
            .unwrap();

            let cancel = CancellationToken::new();
            let node_cancel = cancel.clone();
            let cfg = Config {
                master_addr: master_url,
                node_id: "cli-mixed".to_string(),
                state_dir: state_dir.to_string_lossy().to_string(),
                ..Default::default()
            };
            let node_handle = tokio::spawn(async move { run(node_cancel, cfg, "client").await });

            // Phase 0: Against Legacy Master (#[serde(deny_unknown_fields)]), first beats omit telemetry JSON fields while advertising out-of-band telemetry=1
            let (ev1_q, ev1_json, st1) = rx.recv().await.unwrap();
            assert_eq!(st1, StatusCode::OK);
            assert_eq!(ev1_q, "telemetry=1&peer=1");
            assert!(ev1_json.get("host_facts").is_none());
            assert!(ev1_json.get("host_metrics").is_none());

            let (_, ev2_json, st2) = rx.recv().await.unwrap();
            assert_eq!(st2, StatusCode::OK);
            assert!(ev2_json.get("host_facts").is_none());
            assert!(ev2_json.get("host_metrics").is_none());

            // Phase 1: Upgrade mock master to New Master (report_interval_ms = 1000)
            mock.phase.store(1, Ordering::SeqCst);
            let mut saw_initial_facts_and_metrics = false;
            let mut saw_delta_metrics_without_facts = false;
            for _ in 0..8 {
                let (q, j, st) = rx.recv().await.unwrap();
                assert_eq!(st, StatusCode::OK);
                if j.get("host_facts").is_some() && j.get("host_metrics").is_some() {
                    saw_initial_facts_and_metrics = true;
                } else if saw_initial_facts_and_metrics
                    && j.get("host_facts").is_none()
                    && j.get("host_metrics").is_some()
                {
                    assert_eq!(q, "telemetry=1&wait_ms=1000&peer=1");
                    saw_delta_metrics_without_facts = true;
                    break;
                }
            }
            assert!(
                saw_initial_facts_and_metrics,
                "node must send host_facts + host_metrics once master advertises report_interval_ms > 0"
            );
            assert!(
                saw_delta_metrics_without_facts,
                "steady-state telemetry beats must omit unchanged host_facts and use wait_ms=1000"
            );

            // Phase 2 -> 3: Bump revision to 2 (so node pulls & logs revision=2) and roll master back to strict legacy (400 on telemetry)
            mock.phase.store(2, Ordering::SeqCst);
            let mut saw_400_on_telemetry = false;
            let mut saw_200_fallback_with_preserved_log = false;
            let mut saw_clean_followup_beat = false;
            for _ in 0..10 {
                let (q, j, st) = rx.recv().await.unwrap();
                if st == StatusCode::BAD_REQUEST {
                    assert!(j.get("host_metrics").is_some());
                    saw_400_on_telemetry = true;
                } else if saw_400_on_telemetry && !saw_200_fallback_with_preserved_log {
                    assert_eq!(st, StatusCode::OK);
                    assert!(j.get("host_facts").is_none());
                    assert!(j.get("host_metrics").is_none());
                    let logs = j["logs"].as_array().unwrap();
                    assert!(
                        logs.iter().any(|l| l["message"]
                            .as_str()
                            .unwrap_or("")
                            .contains("revision=2")),
                        "logs drained on the 400 request must be preserved on immediate legacy retry, got: {logs:?}"
                    );
                    saw_200_fallback_with_preserved_log = true;
                } else if saw_200_fallback_with_preserved_log {
                    assert_eq!(st, StatusCode::OK);
                    assert!(j.get("host_facts").is_none());
                    assert!(j.get("host_metrics").is_none());
                    assert_eq!(q, "telemetry=1&wait_ms=15000&peer=1");
                    saw_clean_followup_beat = true;
                    break;
                }
            }
            assert!(saw_400_on_telemetry, "expected HTTP 400 when master rolled back");
            assert!(
                saw_200_fallback_with_preserved_log,
                "expected immediate HTTP 200 retry omitting telemetry while preserving logs"
            );
            assert!(
                saw_clean_followup_beat,
                "expected subsequent beats to stay legacy-clean at 15s cadence"
            );

            cancel.cancel();
            srv_cancel.cancel();
            let _ = node_handle.await;
            let _ = srv_handle.await;
        })
        .await
        .expect("mixed-version fallback test timed out");
    }
}

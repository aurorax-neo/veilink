use std::collections::HashMap;
use std::io::{self, IoSliceMut};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use blake2::digest::consts::U32;
use blake2::{Blake2b, Digest};
use bytes::{Bytes, BytesMut};
use quinn::crypto::rustls::QuicServerConfig;
use rand::RngCore;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use subtle::ConstantTimeEq;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};

use super::BoxStream;
use crate::model::{Binding, LocalTLS};

const H3_STREAM_TYPE_CONTROL: u64 = 0x00;
const H3_FRAME_DATA: u64 = 0x00;
const H3_FRAME_HEADERS: u64 = 0x01;
const H3_FRAME_CANCEL_PUSH: u64 = 0x03;
const H3_FRAME_SETTINGS: u64 = 0x04;
const H3_FRAME_PUSH_PROMISE: u64 = 0x05;
const H3_FRAME_GOAWAY: u64 = 0x07;
const H3_FRAME_MAX_PUSH_ID: u64 = 0x0d;
const H3_NO_ERROR: u32 = 0x100;
const H3_FRAME_UNEXPECTED: u32 = 0x105;
const H3_REQUEST_CANCELLED: u32 = 0x10c;
const H3_MAX_UNI_STREAM_DRAIN: usize = 64 * 1024;

const HY2_FRAME_TCP_REQUEST: u64 = 0x401;
const HY2_FRAME_REV_TCP_REQUEST: u64 = 0x403;
const HY2_MAX_PADDING_LEN: usize = 4096;
const HY2_MAX_DATAGRAM_FRAME_SIZE: usize = 1200;
const HY2_PADDING_CHARS: &[u8] =
    b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";

const SALAMANDER_PSK_MIN_LEN: usize = 4;
const SALAMANDER_SALT_LEN: usize = 8;
const SALAMANDER_KEY_LEN: usize = 32;

const QUIC_STREAM_RWND: u32 = 8 * 1024 * 1024;
const QUIC_CONN_RWND: u32 = 20 * 1024 * 1024;
const QUIC_SEND_WND: u64 = 20 * 1024 * 1024;
const QUIC_DGRAM_BUF: usize = 1200 * 1024;

const H3_MASQUERADE_404_HTML: &[u8] = b"<html>\r\n<head><title>404 Not Found</title></head>\r\n<body>\r\n<center><h1>404 Not Found</h1></center>\r\n<hr><center>nginx</center>\r\n</body>\r\n</html>\r\n";

pub(crate) fn configure_udp_socket_buffers(sock: &socket2::Socket) {
    for &sz in &[4 * 1024 * 1024, 2 * 1024 * 1024, 1024 * 1024, 512 * 1024] {
        if sock.set_recv_buffer_size(sz).is_ok() {
            break;
        }
    }
    for &sz in &[4 * 1024 * 1024, 2 * 1024 * 1024, 1024 * 1024, 512 * 1024] {
        if sock.set_send_buffer_size(sz).is_ok() {
            break;
        }
    }
}

pub fn format_hy2_addr(host: &str, port: u16) -> String {
    let h = host.trim();
    if h.contains(':') && !h.starts_with('[') {
        format!("[{}]:{}", h, port)
    } else {
        format!("{}:{}", h, port)
    }
}

pub fn parse_hy2_addr(addr: &str) -> Result<(String, u16), String> {
    let trimmed = addr.trim();
    if let Some(rest) = trimmed.strip_prefix('[') {
        let (host, after) = rest
            .split_once(']')
            .ok_or_else(|| "invalid bracketed IPv6 address".to_string())?;
        let port_str = after
            .strip_prefix(':')
            .ok_or_else(|| "missing port in bracketed IPv6 address".to_string())?;
        let port = port_str
            .parse::<u16>()
            .map_err(|_| "invalid port in address".to_string())?;
        return Ok((host.to_string(), port));
    }
    let (host, port_str) = trimmed
        .rsplit_once(':')
        .ok_or_else(|| "missing port in hysteria2 address".to_string())?;
    let port = port_str
        .parse::<u16>()
        .map_err(|_| "invalid port in hysteria2 address".to_string())?;
    Ok((host.to_string(), port))
}

struct QuicConnOwner {
    conn: quinn::Connection,
    endpoint: Option<quinn::Endpoint>,
    uni_abort: Option<tokio::task::AbortHandle>,
    _keep: Option<Arc<dyn Send + Sync>>,
    owns_conn: bool,
}

impl Drop for QuicConnOwner {
    fn drop(&mut self) {
        if self.owns_conn {
            let conn = self.conn.clone();
            let ep = self.endpoint.take();
            let uni = self.uni_abort.take();
            if let Ok(rt) = tokio::runtime::Handle::try_current() {
                rt.spawn(async move {
                    tokio::time::sleep(Duration::from_millis(150)).await;
                    if let Some(ab) = uni {
                        ab.abort();
                    }
                    conn.close(H3_NO_ERROR.into(), b"");
                    if let Some(e) = ep {
                        e.close(H3_NO_ERROR.into(), b"");
                    }
                });
            } else {
                if let Some(ab) = uni {
                    ab.abort();
                }
                conn.close(H3_NO_ERROR.into(), b"");
                if let Some(e) = ep {
                    e.close(H3_NO_ERROR.into(), b"");
                }
            }
        }
    }
}

pub struct QuicBidiStream {
    send: Option<quinn::SendStream>,
    recv: Option<quinn::RecvStream>,
    conn: quinn::Connection,
    endpoint: Option<quinn::Endpoint>,
    uni_abort: Option<tokio::task::AbortHandle>,
    keep: Option<Arc<dyn Send + Sync>>,
    owns_conn: bool,
}

pub struct QuicBidiReadHalf {
    recv: quinn::RecvStream,
    _owner: Arc<QuicConnOwner>,
}

pub struct QuicBidiWriteHalf {
    send: quinn::SendStream,
    _owner: Arc<QuicConnOwner>,
}

impl Drop for QuicBidiWriteHalf {
    fn drop(&mut self) {
        let _ = self.send.finish();
    }
}

impl AsyncRead for QuicBidiReadHalf {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.recv).poll_read(cx, buf)
    }
}

impl AsyncWrite for QuicBidiWriteHalf {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.send)
            .poll_write(cx, buf)
            .map_err(io::Error::from)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.send)
            .poll_flush(cx)
            .map_err(io::Error::from)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let _ = self.send.finish();
        Pin::new(&mut self.send)
            .poll_shutdown(cx)
            .map_err(io::Error::from)
    }
}

impl Drop for QuicBidiStream {
    fn drop(&mut self) {
        if let Some(ref mut send) = self.send {
            let _ = send.finish();
        }
        if self.owns_conn {
            let conn = self.conn.clone();
            let ep = self.endpoint.take();
            let uni = self.uni_abort.take();
            if let Ok(rt) = tokio::runtime::Handle::try_current() {
                rt.spawn(async move {
                    tokio::time::sleep(Duration::from_millis(150)).await;
                    if let Some(ab) = uni {
                        ab.abort();
                    }
                    conn.close(H3_NO_ERROR.into(), b"");
                    if let Some(e) = ep {
                        e.close(H3_NO_ERROR.into(), b"");
                    }
                });
            } else {
                if let Some(ab) = uni {
                    ab.abort();
                }
                conn.close(H3_NO_ERROR.into(), b"");
                if let Some(e) = ep {
                    e.close(H3_NO_ERROR.into(), b"");
                }
            }
        }
        let _ = self.keep.take();
    }
}

impl AsyncRead for QuicBidiStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let Some(ref mut recv) = self.recv else {
            return Poll::Ready(Ok(()));
        };
        Pin::new(recv).poll_read(cx, buf)
    }
}

impl AsyncWrite for QuicBidiStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let Some(ref mut send) = self.send else {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "QUIC stream split",
            )));
        };
        Pin::new(send).poll_write(cx, buf).map_err(io::Error::from)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let Some(ref mut send) = self.send else {
            return Poll::Ready(Ok(()));
        };
        Pin::new(send).poll_flush(cx).map_err(io::Error::from)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let Some(ref mut send) = self.send else {
            return Poll::Ready(Ok(()));
        };
        let _ = send.finish();
        Pin::new(send).poll_shutdown(cx).map_err(io::Error::from)
    }
}

impl QuicBidiStream {
    pub fn abort_reset(mut self) {
        if let Some(ref mut send) = self.send {
            let _ = send.reset(H3_REQUEST_CANCELLED.into());
        }
        if let Some(ref mut recv) = self.recv {
            let _ = recv.stop(H3_REQUEST_CANCELLED.into());
        }
    }

    pub fn into_box_stream(self) -> BoxStream {
        Box::new(self)
    }

    pub fn into_split(mut self) -> (QuicBidiReadHalf, QuicBidiWriteHalf) {
        let send = self.send.take().expect("QuicBidiStream send present");
        let recv = self.recv.take().expect("QuicBidiStream recv present");
        let owns_conn = std::mem::replace(&mut self.owns_conn, false);
        let owner = Arc::new(QuicConnOwner {
            conn: self.conn.clone(),
            endpoint: self.endpoint.take(),
            uni_abort: self.uni_abort.take(),
            _keep: self.keep.take(),
            owns_conn,
        });
        (
            QuicBidiReadHalf {
                recv,
                _owner: owner.clone(),
            },
            QuicBidiWriteHalf {
                send,
                _owner: owner,
            },
        )
    }
}

fn build_quic_transport_config(
    allow_inbound_bidi: bool,
    keep_alive: Option<Duration>,
    obfs_enabled: bool,
) -> quinn::TransportConfig {
    let mut transport = quinn::TransportConfig::default();
    transport.congestion_controller_factory(Arc::new(super::quic_cc::Hy2CongestionConfig::new(0)));
    transport.initial_rtt(Duration::from_millis(100));
    transport.time_threshold(1.125);
    let max_bidi: u32 = if allow_inbound_bidi { 256 } else { 0 };
    transport.max_concurrent_bidi_streams(max_bidi.into());
    transport.max_concurrent_uni_streams(100u32.into());
    transport.stream_receive_window(QUIC_STREAM_RWND.into());
    transport.receive_window(QUIC_CONN_RWND.into());
    transport.send_window(QUIC_SEND_WND);
    transport.datagram_receive_buffer_size(Some(QUIC_DGRAM_BUF));
    transport.datagram_send_buffer_size(QUIC_DGRAM_BUF);
    if let Ok(idle) = Duration::from_secs(30).try_into() {
        transport.max_idle_timeout(Some(idle));
    }
    if obfs_enabled {
        let mut mtud = quinn::MtuDiscoveryConfig::default();
        mtud.upper_bound(1452 - SALAMANDER_SALT_LEN as u16);
        transport.mtu_discovery_config(Some(mtud));
    }
    transport.keep_alive_interval(keep_alive);
    transport
}

pub fn build_quic_server_config(local: &LocalTLS) -> Result<quinn::ServerConfig, String> {
    let (certs, key) = load_cert_and_key(&local.cert_pem, &local.key_pem)?;
    let provider = super::fast_crypto_provider();
    let mut tls_cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| e.to_string())?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| e.to_string())?;
    tls_cfg.alpn_protocols = vec![b"h3".to_vec()];
    tls_cfg.max_early_data_size = u32::MAX;
    tls_cfg.send_tls13_tickets = 1;

    let quic_tls = QuicServerConfig::try_from(tls_cfg).map_err(|e| e.to_string())?;
    let mut server_cfg = quinn::ServerConfig::with_crypto(Arc::new(quic_tls));
    let obfs_enabled = !local.hysteria2.obfs.is_empty();
    // Upstream Hysteria2 server never sets QUIC keep_alive_interval (`keep_alive = None`).
    server_cfg.transport_config(Arc::new(build_quic_transport_config(
        true,
        None,
        obfs_enabled,
    )));
    Ok(server_cfg)
}

#[inline]
fn salamander_key(psk: &[u8], salt: &[u8; SALAMANDER_SALT_LEN]) -> [u8; SALAMANDER_KEY_LEN] {
    let mut hasher = Blake2b::<U32>::new();
    hasher.update(psk);
    hasher.update(salt);
    let digest = hasher.finalize();
    let mut key = [0u8; SALAMANDER_KEY_LEN];
    key.copy_from_slice(&digest);
    key
}

pub fn salamander_obfuscate_with_salt(
    psk: &[u8],
    salt: &[u8; SALAMANDER_SALT_LEN],
    plain: &[u8],
) -> Vec<u8> {
    let key = salamander_key(psk, salt);
    let mut out = Vec::with_capacity(SALAMANDER_SALT_LEN + plain.len());
    out.extend_from_slice(salt);
    for (i, &c) in plain.iter().enumerate() {
        out.push(c ^ key[i & (SALAMANDER_KEY_LEN - 1)]);
    }
    out
}

pub fn salamander_deobfuscate(psk: &[u8], wire: &[u8]) -> Option<Vec<u8>> {
    if wire.len() <= SALAMANDER_SALT_LEN {
        return None;
    }
    let mut salt = [0u8; SALAMANDER_SALT_LEN];
    salt.copy_from_slice(&wire[..SALAMANDER_SALT_LEN]);
    let key = salamander_key(psk, &salt);
    let body = &wire[SALAMANDER_SALT_LEN..];
    let mut out = Vec::with_capacity(body.len());
    for (i, &c) in body.iter().enumerate() {
        out.push(c ^ key[i & (SALAMANDER_KEY_LEN - 1)]);
    }
    Some(out)
}

#[derive(Debug)]
struct SalamanderUdpSocket {
    inner: Arc<dyn quinn::AsyncUdpSocket>,
    psk: Box<[u8]>,
}

impl SalamanderUdpSocket {
    fn new(inner: Arc<dyn quinn::AsyncUdpSocket>, psk: &[u8]) -> Result<Self, String> {
        if psk.len() < SALAMANDER_PSK_MIN_LEN {
            return Err(format!(
                "Hysteria2 Salamander obfs PSK must be at least {} bytes",
                SALAMANDER_PSK_MIN_LEN
            ));
        }
        Ok(Self {
            inner,
            psk: psk.to_vec().into_boxed_slice(),
        })
    }
}

impl quinn::AsyncUdpSocket for SalamanderUdpSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn quinn::UdpPoller>> {
        self.inner.clone().create_io_poller()
    }

    fn try_send(&self, transmit: &quinn::udp::Transmit) -> io::Result<()> {
        if let Some(seg_size) = transmit.segment_size {
            if transmit.contents.len() > seg_size && seg_size > 0 {
                let n_segs = transmit.contents.len().div_ceil(seg_size);
                let mut obfs_all =
                    Vec::with_capacity(transmit.contents.len() + n_segs * SALAMANDER_SALT_LEN);
                for chunk in transmit.contents.chunks(seg_size) {
                    let mut salt = [0u8; SALAMANDER_SALT_LEN];
                    rand::rng().fill_bytes(&mut salt);
                    let key = salamander_key(&self.psk, &salt);
                    obfs_all.extend_from_slice(&salt);
                    for (i, &c) in chunk.iter().enumerate() {
                        obfs_all.push(c ^ key[i & (SALAMANDER_KEY_LEN - 1)]);
                    }
                }
                let wrapped = quinn::udp::Transmit {
                    destination: transmit.destination,
                    ecn: transmit.ecn,
                    contents: &obfs_all,
                    segment_size: Some(seg_size + SALAMANDER_SALT_LEN),
                    src_ip: transmit.src_ip,
                };
                return self.inner.try_send(&wrapped);
            }
        }

        let out_len = SALAMANDER_SALT_LEN + transmit.contents.len();
        let mut salt = [0u8; SALAMANDER_SALT_LEN];
        rand::rng().fill_bytes(&mut salt);
        let key = salamander_key(&self.psk, &salt);

        if out_len <= 2048 {
            let mut stack_buf = [0u8; 2048];
            stack_buf[..SALAMANDER_SALT_LEN].copy_from_slice(&salt);
            for (i, &c) in transmit.contents.iter().enumerate() {
                stack_buf[SALAMANDER_SALT_LEN + i] = c ^ key[i & (SALAMANDER_KEY_LEN - 1)];
            }
            let wrapped = quinn::udp::Transmit {
                destination: transmit.destination,
                ecn: transmit.ecn,
                contents: &stack_buf[..out_len],
                segment_size: None,
                src_ip: transmit.src_ip,
            };
            self.inner.try_send(&wrapped)
        } else {
            let mut heap_buf = Vec::with_capacity(out_len);
            heap_buf.extend_from_slice(&salt);
            for (i, &c) in transmit.contents.iter().enumerate() {
                heap_buf.push(c ^ key[i & (SALAMANDER_KEY_LEN - 1)]);
            }
            let wrapped = quinn::udp::Transmit {
                destination: transmit.destination,
                ecn: transmit.ecn,
                contents: &heap_buf,
                segment_size: None,
                src_ip: transmit.src_ip,
            };
            self.inner.try_send(&wrapped)
        }
    }

    fn poll_recv(
        &self,
        cx: &mut Context,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [quinn::udp::RecvMeta],
    ) -> Poll<io::Result<usize>> {
        loop {
            let count = std::task::ready!(self.inner.poll_recv(cx, bufs, meta))?;
            if count == 0 {
                return Poll::Ready(Ok(0));
            }
            let mut out_idx = 0usize;
            for i in 0..count {
                let raw_len = meta[i].len;
                let raw_stride = meta[i].stride;
                if raw_stride > SALAMANDER_SALT_LEN && raw_len > raw_stride {
                    // GRO multi-segment buffer: deobfuscate each segment in-place first
                    let buf_slice = &mut bufs[i][..raw_len];
                    let mut write_off = 0usize;
                    let mut read_off = 0usize;
                    while read_off < raw_len {
                        let seg_end = (read_off + raw_stride).min(raw_len);
                        let seg_len = seg_end - read_off;
                        if seg_len > SALAMANDER_SALT_LEN {
                            let mut salt = [0u8; SALAMANDER_SALT_LEN];
                            salt.copy_from_slice(&buf_slice[read_off..read_off + SALAMANDER_SALT_LEN]);
                            let key = salamander_key(&self.psk, &salt);
                            let plain_len = seg_len - SALAMANDER_SALT_LEN;
                            for j in 0..plain_len {
                                buf_slice[write_off + j] = buf_slice
                                    [read_off + SALAMANDER_SALT_LEN + j]
                                    ^ key[j & (SALAMANDER_KEY_LEN - 1)];
                            }
                            write_off += plain_len;
                        }
                        read_off = seg_end;
                    }
                    if write_off > 0 {
                        let new_stride = raw_stride - SALAMANDER_SALT_LEN;
                        if out_idx != i {
                            let (left, right) = bufs.split_at_mut(i);
                            left[out_idx][..write_off].copy_from_slice(&right[0][..write_off]);
                        }
                        let mut m = meta[i];
                        m.len = write_off;
                        m.stride = new_stride.min(write_off);
                        meta[out_idx] = m;
                        out_idx += 1;
                    }
                } else if raw_len > SALAMANDER_SALT_LEN {
                    let mut salt = [0u8; SALAMANDER_SALT_LEN];
                    salt.copy_from_slice(&bufs[i][..SALAMANDER_SALT_LEN]);
                    let key = salamander_key(&self.psk, &salt);
                    let plain_len = raw_len - SALAMANDER_SALT_LEN;
                    if out_idx == i {
                        let buf_slice = &mut bufs[i][..raw_len];
                        for j in 0..plain_len {
                            buf_slice[j] = buf_slice[SALAMANDER_SALT_LEN + j]
                                ^ key[j & (SALAMANDER_KEY_LEN - 1)];
                        }
                    } else {
                        let (left, right) = bufs.split_at_mut(i);
                        let dst = &mut left[out_idx][..plain_len];
                        let src = &right[0][SALAMANDER_SALT_LEN..raw_len];
                        for j in 0..plain_len {
                            dst[j] = src[j] ^ key[j & (SALAMANDER_KEY_LEN - 1)];
                        }
                    }
                    let mut m = meta[i];
                    m.len = plain_len;
                    m.stride = plain_len;
                    meta[out_idx] = m;
                    out_idx += 1;
                }
            }
            if out_idx > 0 {
                return Poll::Ready(Ok(out_idx));
            }
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.local_addr()
    }

    fn max_transmit_segments(&self) -> usize {
        1
    }

    fn max_receive_segments(&self) -> usize {
        self.inner.max_receive_segments().saturating_add(1)
    }

    fn may_fragment(&self) -> bool {
        self.inner.may_fragment()
    }
}

fn wrap_optional_salamander_socket(
    runtime: &Arc<dyn quinn::Runtime>,
    udp_sock: std::net::UdpSocket,
    obfs_psk: &str,
) -> Result<Arc<dyn quinn::AsyncUdpSocket>, String> {
    let base_sock = runtime
        .wrap_udp_socket(udp_sock)
        .map_err(|e| e.to_string())?;
    if obfs_psk.is_empty() {
        Ok(base_sock)
    } else {
        Ok(Arc::new(SalamanderUdpSocket::new(
            base_sock,
            obfs_psk.as_bytes(),
        )?))
    }
}

pub fn create_hy2_quic_server_endpoint(
    local: &LocalTLS,
    std_udp: std::net::UdpSocket,
) -> Result<quinn::Endpoint, String> {
    let server_cfg = build_quic_server_config(local)?;
    let mut ep_cfg = quinn::EndpointConfig::default();
    if !local.hysteria2.obfs.is_empty() {
        let _ = ep_cfg.max_udp_payload_size(1472 - SALAMANDER_SALT_LEN as u16);
    }
    let runtime: Arc<dyn quinn::Runtime> = Arc::new(quinn::TokioRuntime);
    let abstract_sock =
        wrap_optional_salamander_socket(&runtime, std_udp, &local.hysteria2.obfs)?;
    quinn::Endpoint::new_with_abstract_socket(ep_cfg, Some(server_cfg), abstract_sock, runtime)
        .map_err(|e| e.to_string())
}

pub fn build_quic_client_config(local: &LocalTLS) -> Result<quinn::ClientConfig, String> {
    let roots: Arc<rustls::RootCertStore> = if !local.ca_pem.trim().is_empty() {
        let mut roots = rustls::RootCertStore::empty();
        let mut reader = io::BufReader::new(local.ca_pem.as_bytes());
        for cert in rustls_pemfile::certs(&mut reader) {
            let cert = cert.map_err(|e| e.to_string())?;
            roots.add(cert).map_err(|e| e.to_string())?;
        }
        if roots.is_empty() {
            return Err("no valid CA certificates found in ca_pem".to_string());
        }
        Arc::new(roots)
    } else {
        static DEFAULT_ROOTS: OnceLock<Arc<rustls::RootCertStore>> = OnceLock::new();
        DEFAULT_ROOTS
            .get_or_init(|| {
                let mut store = rustls::RootCertStore::empty();
                store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
                Arc::new(store)
            })
            .clone()
    };
    let omit_datagram_tp = !local.hysteria2.enabled();
    let crypto = super::quic_parrot::build_chrome_quic_client_crypto(
        roots,
        vec![b"h3".to_vec()],
        omit_datagram_tp,
    );
    let mut client_cfg = quinn::ClientConfig::new(crypto);
    client_cfg.initial_dst_cid_provider(super::quic_parrot::random_8byte_cid_provider());
    let allow_inbound_bidi = local.hysteria2.enabled();
    let ka_dur = if local.xhttp.xmux.keep_alive_period > 0 {
        Duration::from_secs((local.xhttp.xmux.keep_alive_period as u64).clamp(5, 45))
    } else {
        Duration::from_secs(10)
    };
    let obfs_enabled = !local.hysteria2.obfs.is_empty();
    client_cfg.transport_config(Arc::new(build_quic_transport_config(
        allow_inbound_bidi,
        Some(ka_dur),
        obfs_enabled,
    )));
    Ok(client_cfg)
}

pub fn load_cert_and_key(
    cert_pem: &str,
    key_pem: &str,
) -> Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>), String> {
    let mut cert_reader = io::BufReader::new(cert_pem.as_bytes());
    let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut cert_reader)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("parse cert pem: {}", e))?;
    if certs.is_empty() {
        return Err("no certificates found in cert_pem".to_string());
    }
    let mut key_reader = io::BufReader::new(key_pem.as_bytes());
    let key = rustls_pemfile::private_key(&mut key_reader)
        .map_err(|e| format!("parse key pem: {}", e))?
        .ok_or_else(|| "no private key found in key_pem".to_string())?;
    Ok((certs, key))
}

fn create_quic_client_endpoint(
    remote_addr: SocketAddr,
    local: &LocalTLS,
) -> Result<quinn::Endpoint, String> {
    let client_cfg = build_quic_client_config(local)?;
    let bind_addr: SocketAddr = if remote_addr.is_ipv6() {
        "[::]:0".parse().unwrap()
    } else {
        "0.0.0.0:0".parse().unwrap()
    };
    let udp_sock = {
        let sock = socket2::Socket::new(
            socket2::Domain::for_address(bind_addr),
            socket2::Type::DGRAM,
            Some(socket2::Protocol::UDP),
        )
        .map_err(|e| e.to_string())?;
        configure_udp_socket_buffers(&sock);
        sock.bind(&bind_addr.into()).map_err(|e| e.to_string())?;
        sock.set_nonblocking(true).map_err(|e| e.to_string())?;
        std::net::UdpSocket::from(sock)
    };
    let mut ep_cfg = quinn::EndpointConfig::default();
    // Chrome and upstream Hysteria2 use a zero-length source connection ID (`0x00` SCID len)
    // on client QUIC transports.
    ep_cfg.cid_generator(|| Box::new(quinn_proto::RandomConnectionIdGenerator::new(0)));
    if !local.hysteria2.obfs.is_empty() {
        let _ = ep_cfg.max_udp_payload_size(1472 - SALAMANDER_SALT_LEN as u16);
    }
    let runtime: Arc<dyn quinn::Runtime> = Arc::new(quinn::TokioRuntime);
    let abstract_sock =
        wrap_optional_salamander_socket(&runtime, udp_sock, &local.hysteria2.obfs)?;
    let mut quic_ep =
        quinn::Endpoint::new_with_abstract_socket(ep_cfg, None, abstract_sock, runtime)
            .map_err(|e| e.to_string())?;
    quic_ep.set_default_client_config(client_cfg);
    Ok(quic_ep)
}

pub async fn init_h3_connection(
    conn: &quinn::Connection,
) -> Result<tokio::task::AbortHandle, String> {
    start_h3_control_streams(conn)
        .await
        .map_err(|(maybe_ab, e)| {
            if let Some(ab) = maybe_ab {
                ab.abort();
            }
            e
        })
}

struct PooledH3Entry {
    conn: quinn::Connection,
    endpoint: quinn::Endpoint,
    uni_abort: tokio::task::AbortHandle,
    created_at: Instant,
    requests: AtomicU64,
    active_streams: Arc<AtomicUsize>,
}

impl PooledH3Entry {
    fn is_usable(&self, local: &LocalTLS) -> bool {
        if self.conn.close_reason().is_some() {
            return false;
        }
        let m = &local.xhttp.xmux;
        if m.h_max_reusable_secs > 0
            && self.created_at.elapsed() >= Duration::from_secs(m.h_max_reusable_secs as u64)
        {
            return false;
        }
        let max_reqs = if m.h_max_request_times > 0 {
            m.h_max_request_times as u64
        } else if m.c_max_reuse_times > 0 {
            m.c_max_reuse_times as u64
        } else {
            0
        };
        if max_reqs > 0 && self.requests.load(Ordering::Relaxed) >= max_reqs {
            return false;
        }
        if m.max_concurrency > 0
            && self.active_streams.load(Ordering::Relaxed) >= m.max_concurrency as usize
        {
            return false;
        }
        true
    }

    fn shutdown(&self) {
        self.uni_abort.abort();
        self.conn.close(H3_NO_ERROR.into(), b"");
        self.endpoint.close(H3_NO_ERROR.into(), b"");
    }
}

pub struct ActiveStreamGuard(pub Arc<AtomicUsize>);

impl Drop for ActiveStreamGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

pub async fn xhttp_h3_open_bi(
    remote_addr: SocketAddr,
    local: &LocalTLS,
    sni: &str,
) -> Result<
    (
        quinn::SendStream,
        quinn::RecvStream,
        quinn::Connection,
        ActiveStreamGuard,
    ),
    String,
> {
    type PoolKey = (SocketAddr, String, [u8; 32]);
    type Slot = Arc<tokio::sync::Mutex<Vec<Arc<PooledH3Entry>>>>;
    static H3_POOL: OnceLock<parking_lot::Mutex<HashMap<PoolKey, Slot>>> = OnceLock::new();

    let ca_hash: [u8; 32] = *blake3::hash(local.ca_pem.trim().as_bytes()).as_bytes();
    let key: PoolKey = (remote_addr, sni.to_string(), ca_hash);
    let pool = H3_POOL.get_or_init(|| parking_lot::Mutex::new(HashMap::new()));

    let slot: Slot = {
        let mut g = pool.lock();
        if g.len() >= 128 && !g.contains_key(&key) {
            g.retain(|_, sl| {
                if let Ok(mut guard) = sl.try_lock() {
                    guard.retain(|e| {
                        if e.conn.close_reason().is_some() {
                            e.shutdown();
                            false
                        } else {
                            true
                        }
                    });
                    !guard.is_empty()
                } else {
                    true
                }
            });
        }
        g.entry(key)
            .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(Vec::new())))
            .clone()
    };

    let max_conns = if local.xhttp.xmux.max_connections > 0 {
        (local.xhttp.xmux.max_connections as usize).clamp(1, 32)
    } else {
        4
    };

    let mut list = slot.lock().await;
    let mut kept = Vec::with_capacity(list.len());
    let mut opened = None;
    for entry in list.drain(..) {
        if entry.conn.close_reason().is_some() {
            entry.shutdown();
            continue;
        }
        if opened.is_none() && entry.is_usable(local) {
            if let Ok(Ok((send, recv))) =
                tokio::time::timeout(Duration::from_secs(5), entry.conn.open_bi()).await
            {
                entry.requests.fetch_add(1, Ordering::Relaxed);
                entry.active_streams.fetch_add(1, Ordering::Relaxed);
                let guard = ActiveStreamGuard(entry.active_streams.clone());
                let conn = entry.conn.clone();
                kept.push(entry);
                opened = Some((send, recv, conn, guard));
                continue;
            }
            // Never murder active SSH/H3 streams if `open_bi` momentarily timed out!
            if entry.active_streams.load(Ordering::Relaxed) > 0 {
                kept.push(entry);
            } else {
                entry.shutdown();
            }
        } else if entry.is_usable(local) || entry.active_streams.load(Ordering::Relaxed) > 0 {
            kept.push(entry);
        } else {
            entry.shutdown();
        }
    }
    *list = kept;
    if let Some(res) = opened {
        return Ok(res);
    }

    let quic_ep = create_quic_client_endpoint(remote_addr, local)?;
    let connecting = quic_ep.connect(remote_addr, sni).map_err(|e| {
        quic_ep.close(H3_NO_ERROR.into(), b"");
        e.to_string()
    })?;
    let conn = match tokio::time::timeout(Duration::from_secs(8), connecting).await {
        Ok(Ok(c)) => c,
        Ok(Err(e)) => {
            quic_ep.close(H3_NO_ERROR.into(), b"");
            return Err(format!("xhttp h3 connect: {}", e));
        }
        Err(_) => {
            quic_ep.close(H3_NO_ERROR.into(), b"");
            return Err("xhttp h3 connect timeout".to_string());
        }
    };
    let uni_abort = match tokio::time::timeout(Duration::from_secs(5), init_h3_connection(&conn))
        .await
    {
        Ok(Ok(ab)) => ab,
        Ok(Err(e)) => {
            conn.close(H3_NO_ERROR.into(), b"");
            quic_ep.close(H3_NO_ERROR.into(), b"");
            return Err(format!("xhttp h3 control stream: {}", e));
        }
        Err(_) => {
            conn.close(H3_NO_ERROR.into(), b"");
            quic_ep.close(H3_NO_ERROR.into(), b"");
            return Err("xhttp h3 control stream timeout".to_string());
        }
    };
    let (send, recv) = match tokio::time::timeout(Duration::from_secs(5), conn.open_bi()).await {
        Ok(Ok(pair)) => pair,
        Ok(Err(e)) => {
            uni_abort.abort();
            conn.close(H3_NO_ERROR.into(), b"");
            quic_ep.close(H3_NO_ERROR.into(), b"");
            return Err(e.to_string());
        }
        Err(_) => {
            uni_abort.abort();
            conn.close(H3_NO_ERROR.into(), b"");
            quic_ep.close(H3_NO_ERROR.into(), b"");
            return Err("xhttp h3 open_bi timeout".to_string());
        }
    };
    let active_streams = Arc::new(AtomicUsize::new(1));
    let guard = ActiveStreamGuard(active_streams.clone());
    let entry = Arc::new(PooledH3Entry {
        conn: conn.clone(),
        endpoint: quic_ep,
        uni_abort,
        created_at: Instant::now(),
        requests: AtomicU64::new(1),
        active_streams,
    });
    while list.len() >= max_conns {
        if let Some(idle_idx) = list
            .iter()
            .position(|e| e.active_streams.load(Ordering::Relaxed) == 0)
        {
            let evicted = list.remove(idle_idx);
            evicted.shutdown();
        } else {
            list.remove(0);
        }
    }
    list.push(entry);
    Ok((send, recv, conn, guard))
}

/// Authenticated multi-stream + UDP-datagram Hysteria2 client QUIC session.
pub struct Hy2ClientSession {
    pub conn: quinn::Connection,
    endpoint: quinn::Endpoint,
    uni_abort: tokio::task::AbortHandle,
    pub udp_supported: bool,
    pub rev_bi_supported: bool,
}

impl Drop for Hy2ClientSession {
    fn drop(&mut self) {
        self.uni_abort.abort();
        self.conn.close(H3_NO_ERROR.into(), b"");
        self.endpoint.close(H3_NO_ERROR.into(), b"");
    }
}

impl Hy2ClientSession {
    pub fn is_closed(&self) -> bool {
        self.conn.close_reason().is_some()
    }

    pub fn max_datagram_size(&self) -> usize {
        self.conn
            .max_datagram_size()
            .unwrap_or(HY2_MAX_DATAGRAM_FRAME_SIZE)
            .min(HY2_MAX_DATAGRAM_FRAME_SIZE)
    }

    pub async fn open_tcp_stream(
        self: &Arc<Self>,
        host: &str,
        port: u16,
    ) -> Result<BoxStream, String> {
        let (mut send, mut recv) = tokio::time::timeout(Duration::from_secs(8), self.conn.open_bi())
            .await
            .map_err(|_| "hy2 open_bi timeout".to_string())?
            .map_err(|e| e.to_string())?;
        let addr = format_hy2_addr(host, port);
        let req_pad = random_padding(64, 512);
        let mut req_buf = Vec::with_capacity(16 + addr.len() + req_pad.len());
        append_varint(&mut req_buf, HY2_FRAME_TCP_REQUEST);
        append_varint(&mut req_buf, addr.len() as u64);
        req_buf.extend_from_slice(addr.as_bytes());
        append_varint(&mut req_buf, req_pad.len() as u64);
        req_buf.extend_from_slice(req_pad.as_bytes());
        send.write_all(&req_buf)
            .await
            .map_err(|e| e.to_string())?;

        let hs = tokio::time::timeout(Duration::from_secs(8), async {
            let mut status_byte = [0u8; 1];
            recv.read_exact(&mut status_byte)
                .await
                .map_err(|e| e.to_string())?;
            let msg_len = read_varint(&mut recv).await? as usize;
            if msg_len > 4096 {
                return Err("hy2 response message too long".to_string());
            }
            let mut msg_buf = vec![0u8; msg_len];
            if msg_len > 0 {
                recv.read_exact(&mut msg_buf)
                    .await
                    .map_err(|e| e.to_string())?;
            }
            let pad_len = read_varint(&mut recv).await? as usize;
            if pad_len > HY2_MAX_PADDING_LEN {
                return Err("hy2 response padding too long".to_string());
            }
            if pad_len > 0 {
                let mut pad_buf = vec![0u8; pad_len];
                recv.read_exact(&mut pad_buf)
                    .await
                    .map_err(|e| e.to_string())?;
            }
            if status_byte[0] != 0x00 {
                return Err(format!(
                    "hy2 tcp request rejected: {}",
                    String::from_utf8_lossy(&msg_buf)
                ));
            }
            Ok(())
        })
        .await
        .map_err(|_| "hy2 tcp response timeout".to_string())?;
        hs?;

        let keep: Arc<dyn Send + Sync> = Arc::clone(self) as Arc<dyn Send + Sync>;
        Ok(Box::new(QuicBidiStream {
            send: Some(send),
            recv: Some(recv),
            conn: self.conn.clone(),
            endpoint: None,
            uni_abort: None,
            keep: Some(keep),
            owns_conn: false,
        }))
    }

    /// Accepts a 0-RTT server-initiated reverse TCP stream (`HY2_FRAME_REV_TCP_REQUEST`).
    /// No response frame is sent on the wire: the server already coalesced the target
    /// address and any initial visitor bytes (e.g. TLS ClientHello) into Flight 1!
    pub async fn accept_reverse_tcp_stream(
        self: &Arc<Self>,
    ) -> Result<(QuicBidiStream, String, u16), String> {
        let (send, mut recv) = self.conn.accept_bi().await.map_err(|e| e.to_string())?;
        let hs = tokio::time::timeout(Duration::from_secs(8), async {
            let req_type = read_varint(&mut recv).await?;
            if req_type != HY2_FRAME_REV_TCP_REQUEST {
                return Err(format!(
                    "unexpected hy2 reverse stream type 0x{:x}",
                    req_type
                ));
            }
            let addr_len = read_varint(&mut recv).await? as usize;
            if addr_len == 0 || addr_len > 2048 {
                return Err("invalid hy2 reverse address length".to_string());
            }
            let mut addr_buf = vec![0u8; addr_len];
            recv.read_exact(&mut addr_buf)
                .await
                .map_err(|e| e.to_string())?;
            let pad_len = read_varint(&mut recv).await? as usize;
            if pad_len > HY2_MAX_PADDING_LEN {
                return Err("hy2 reverse padding too long".to_string());
            }
            if pad_len > 0 {
                let mut pad_buf = vec![0u8; pad_len];
                recv.read_exact(&mut pad_buf)
                    .await
                    .map_err(|e| e.to_string())?;
            }
            let addr_str = String::from_utf8_lossy(&addr_buf);
            parse_hy2_addr(&addr_str)
        })
        .await
        .map_err(|_| "hy2 reverse stream header timeout".to_string())?;
        let (host, port) = match hs {
            Ok(v) => v,
            Err(e) => {
                let tmp = QuicBidiStream {
                    send: Some(send),
                    recv: Some(recv),
                    conn: self.conn.clone(),
                    endpoint: None,
                    uni_abort: None,
                    keep: None,
                    owns_conn: false,
                };
                tmp.abort_reset();
                return Err(e);
            }
        };

        let keep: Arc<dyn Send + Sync> = Arc::clone(self) as Arc<dyn Send + Sync>;
        Ok((
            QuicBidiStream {
                send: Some(send),
                recv: Some(recv),
                conn: self.conn.clone(),
                endpoint: None,
                uni_abort: None,
                keep: Some(keep),
                owns_conn: false,
            },
            host,
            port,
        ))
    }
}

fn compute_hy2_auth_token(uuid: &str, password: &str) -> String {
    use base64::Engine as _;
    use hmac::{Hmac, Mac};
    use sha2::Sha256;
    let uid = uuid.trim();
    let pwd = password.trim();
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(pwd.as_bytes())
        .expect("HMAC accepts any key length");
    mac.update(b"veilink-hy2-auth-v1:");
    mac.update(uid.as_bytes());
    let tag = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes());
    format!("{uid}:{tag}")
}

pub async fn hy2_connect_session(
    remote_addr: SocketAddr,
    local: &LocalTLS,
    binding: &Binding,
    gw_addr: &str,
) -> Result<Arc<Hy2ClientSession>, String> {
    let quic_ep = create_quic_client_endpoint(remote_addr, local)?;

    let sni = if !gw_addr.trim().is_empty() {
        crate::config::normalize_ip_host(gw_addr)
    } else if !binding.domain.trim().is_empty() {
        crate::config::normalize_ip_host(&binding.domain)
    } else {
        "localhost".to_string()
    };

    let connecting = quic_ep.connect(remote_addr, &sni).map_err(|e| {
        quic_ep.close(H3_NO_ERROR.into(), b"");
        e.to_string()
    })?;
    let conn = match tokio::time::timeout(Duration::from_secs(8), connecting).await {
        Ok(Ok(c)) => c,
        Ok(Err(e)) => {
            quic_ep.close(H3_NO_ERROR.into(), b"");
            return Err(format!("hy2 connect: {}", e));
        }
        Err(_) => {
            quic_ep.close(H3_NO_ERROR.into(), b"");
            return Err("hy2 connect timeout".to_string());
        }
    };

    let hs_res = tokio::time::timeout(Duration::from_secs(10), async {
        let uni_abort = start_h3_control_streams(&conn).await?;

        let (mut auth_send, mut auth_recv) = conn
            .open_bi()
            .await
            .map_err(|e| (Some(uni_abort.clone()), e.to_string()))?;
        let pad = random_padding(256, 2048);
        let auth_hdr = compute_hy2_auth_token(&binding.uuid, &local.hysteria2.password);
        let client_rx_str = local.hysteria2.down_bps().to_string();
        let req_headers = encode_qpack_field_section(&[
            (":method", "POST"),
            (":scheme", "https"),
            (":path", "/auth"),
            (":authority", "hysteria"),
            ("hysteria-auth", &auth_hdr),
            ("hysteria-cc-rx", &client_rx_str),
            ("hysteria-rev", "1"),
            ("hysteria-padding", &pad),
        ]);
        if let Err(e) = write_h3_frame(&mut auth_send, H3_FRAME_HEADERS, &req_headers).await {
            return Err((Some(uni_abort), e));
        }
        let _ = auth_send.finish();

        let fpayload = match read_h3_headers_frame(&mut auth_recv).await {
            Ok(p) => p,
            Err(e) => return Err((Some(uni_abort), e)),
        };
        let resp_headers = match decode_qpack_field_section(&fpayload) {
            Ok(h) => h,
            Err(e) => return Err((Some(uni_abort), e)),
        };
        let status = resp_headers
            .iter()
            .find(|(k, _)| k == ":status")
            .map(|(_, v)| v.as_str())
            .unwrap_or("");
        if status != "233" {
            return Err((
                Some(uni_abort),
                format!("hysteria2 auth rejected with status {:?}", status),
            ));
        }
        let udp_supported = resp_headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("hysteria-udp"))
            .map(|(_, v)| v.eq_ignore_ascii_case("true"))
            .unwrap_or(false);
        let rev_bi_supported = resp_headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("hysteria-rev"))
            .map(|(_, v)| v == "1")
            .unwrap_or(false);
        let cc_rx_hdr = resp_headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("hysteria-cc-rx"))
            .map(|(_, v)| v.trim())
            .unwrap_or("0");
        if !cc_rx_hdr.eq_ignore_ascii_case("auto") {
            let server_rx_bps = cc_rx_hdr.parse::<u64>().unwrap_or(0);
            let client_max_tx = local.hysteria2.up_bps();
            let actual_tx_bps = if client_max_tx == 0 {
                0
            } else if server_rx_bps == 0 || server_rx_bps > client_max_tx {
                client_max_tx
            } else {
                server_rx_bps
            };
            if actual_tx_bps > 0 {
                super::quic_cc::set_connection_brutal_bps(&conn, actual_tx_bps);
            }
        }
        Ok((uni_abort, udp_supported, rev_bi_supported))
    })
    .await;

    match hs_res {
        Ok(Ok((uni_abort, udp_supported, rev_bi_supported))) => Ok(Arc::new(Hy2ClientSession {
            conn,
            endpoint: quic_ep,
            uni_abort,
            udp_supported,
            rev_bi_supported,
        })),
        Ok(Err((maybe_abort, err))) => {
            if let Some(ab) = maybe_abort {
                ab.abort();
            }
            conn.close(H3_NO_ERROR.into(), b"");
            quic_ep.close(H3_NO_ERROR.into(), b"");
            Err(err)
        }
        Err(_) => {
            conn.close(H3_NO_ERROR.into(), b"");
            quic_ep.close(H3_NO_ERROR.into(), b"");
            Err("hy2 protocol handshake timeout".to_string())
        }
    }
}

pub async fn hy2_connect(
    remote_addr: SocketAddr,
    local: &LocalTLS,
    binding: &Binding,
    gw_addr: &str,
) -> Result<BoxStream, String> {
    let sess = hy2_connect_session(remote_addr, local, binding, gw_addr).await?;
    sess.open_tcp_stream(binding.domain.trim(), 0).await
}

struct SharedAbortGuard(tokio::task::AbortHandle);

impl Drop for SharedAbortGuard {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Authenticated multi-stream + UDP-datagram Hysteria2 server QUIC session.
pub struct Hy2ServerSession {
    pub conn: quinn::Connection,
    pub binding: Binding,
    pub rev_bi_supported: bool,
    pub active_streams: Arc<AtomicUsize>,
    pub last_data_ms: AtomicU64,
    inbound_tcp_rx: tokio::sync::Mutex<
        tokio::sync::mpsc::Receiver<(quinn::SendStream, quinn::RecvStream, String, u16)>,
    >,
    _uni_guard: Arc<SharedAbortGuard>,
    _loop_guard: Arc<SharedAbortGuard>,
}

impl Hy2ServerSession {
    /// Opens a 0-RTT server-initiated QUIC bidi stream directly to the client and coalesces
    /// the target header + `initial_payload` (e.g. visitor TLS ClientHello) into Flight 1.
    pub async fn open_reverse_tcp_stream(
        self: &Arc<Self>,
        target_host: &str,
        target_port: u16,
        initial_payload: &[u8],
    ) -> Result<BoxStream, String> {
        let (mut send, recv) =
            tokio::time::timeout(Duration::from_secs(5), self.conn.open_bi())
                .await
                .map_err(|_| "hy2 reverse open_bi timeout".to_string())?
                .map_err(|e| e.to_string())?;
        let addr = format_hy2_addr(target_host, target_port);
        // Randomize padding length just like upstream Hysteria2 TCP requests while keeping
        // `[header + padding + TLS ClientHello]` inside a single QUIC packet.
        let req_pad = if initial_payload.is_empty() {
            random_padding(64, 256)
        } else {
            random_padding(32, 128)
        };
        let mut first_flight =
            Vec::with_capacity(16 + addr.len() + req_pad.len() + initial_payload.len());
        append_varint(&mut first_flight, HY2_FRAME_REV_TCP_REQUEST);
        append_varint(&mut first_flight, addr.len() as u64);
        first_flight.extend_from_slice(addr.as_bytes());
        append_varint(&mut first_flight, req_pad.len() as u64);
        first_flight.extend_from_slice(req_pad.as_bytes());
        if !initial_payload.is_empty() {
            first_flight.extend_from_slice(initial_payload);
        }
        send.write_all(&first_flight)
            .await
            .map_err(|e| e.to_string())?;

        self.last_data_ms
            .store(super::mono_now_ms(), Ordering::Relaxed);
        self.active_streams.fetch_add(1, Ordering::Relaxed);
        let guard = ActiveStreamGuard(self.active_streams.clone());
        let keep: Arc<dyn Send + Sync> =
            Arc::new((Arc::clone(self), guard)) as Arc<dyn Send + Sync>;
        Ok(Box::new(QuicBidiStream {
            send: Some(send),
            recv: Some(recv),
            conn: self.conn.clone(),
            endpoint: None,
            uni_abort: None,
            keep: Some(keep),
            owns_conn: false,
        }))
    }
}

fn format_http_date_gmt() -> String {
    chrono::Utc::now()
        .format("%a, %d %b %Y %H:%M:%S GMT")
        .to_string()
}

async fn serve_h3_masquerade_response(
    send: &mut quinn::SendStream,
    recv: &mut quinn::RecvStream,
    method: &str,
) {
    let _ = recv.stop(H3_NO_ERROR.into());
    let len_str = H3_MASQUERADE_404_HTML.len().to_string();
    let date_str = format_http_date_gmt();
    let resp = encode_qpack_field_section(&[
        (":status", "404"),
        ("server", "nginx"),
        ("date", &date_str),
        ("content-type", "text/html; charset=utf-8"),
        ("content-length", &len_str),
    ]);
    let _ = write_h3_frame(send, H3_FRAME_HEADERS, &resp).await;
    if !method.eq_ignore_ascii_case("HEAD") {
        let _ = write_h3_data_frame(send, H3_MASQUERADE_404_HTML).await;
    }
    let _ = send.finish();
}

async fn write_hy2_tcp_response(
    send: &mut quinn::SendStream,
    ok: bool,
    msg: &str,
) -> Result<(), String> {
    let pad = random_padding(128, 1024);
    let msg_bytes = msg.as_bytes();
    let mut buf = Vec::with_capacity(16 + msg_bytes.len() + pad.len());
    buf.push(if ok { 0x00 } else { 0x01 });
    append_varint(&mut buf, msg_bytes.len() as u64);
    buf.extend_from_slice(msg_bytes);
    append_varint(&mut buf, pad.len() as u64);
    buf.extend_from_slice(pad.as_bytes());
    send.write_all(&buf).await.map_err(|e| e.to_string())
}

async fn read_h3_headers_frame_after_type(
    recv: &mut quinn::RecvStream,
    first_type: u64,
) -> Result<Vec<u8>, String> {
    let mut cur_type = first_type;
    for idx in 0..16 {
        if idx > 0 {
            cur_type = read_varint(recv).await?;
        }
        let length = read_varint(recv).await? as usize;
        if length > 64 * 1024 {
            return Err(format!("H3 frame too large: {}", length));
        }
        let mut payload = vec![0u8; length];
        if length > 0 {
            recv.read_exact(&mut payload)
                .await
                .map_err(|e| e.to_string())?;
        }
        match cur_type {
            H3_FRAME_HEADERS => return Ok(payload),
            f if is_forbidden_h3_request_frame(f) || f == H3_FRAME_DATA => {
                return Err(format!("unexpected H3 frame 0x{:x} before HEADERS", f));
            }
            _ => {
                // RFC 9114 §7.2.8: ignore unknown extension / GREASE frames.
            }
        }
    }
    Err("too many extension frames before H3 HEADERS".to_string())
}

struct Hy2ServerConnState {
    conn: quinn::Connection,
    local: LocalTLS,
    bindings: Arc<Vec<Binding>>,
    auth_mutex: tokio::sync::Mutex<bool>,
    authenticated_binding: parking_lot::RwLock<Option<(Binding, bool)>>,
    inbound_tcp_tx: tokio::sync::mpsc::Sender<(quinn::SendStream, quinn::RecvStream, String, u16)>,
    auth_ready_tx: parking_lot::Mutex<Option<tokio::sync::oneshot::Sender<(Binding, bool)>>>,
}

async fn handle_hy2_server_bidi_stream(
    state: Arc<Hy2ServerConnState>,
    mut send: quinn::SendStream,
    mut recv: quinn::RecvStream,
) {
    let Ok(Ok(first_type)) =
        tokio::time::timeout(Duration::from_secs(15), read_varint(&mut recv)).await
    else {
        let _ = send.reset(H3_REQUEST_CANCELLED.into());
        let _ = recv.stop(H3_REQUEST_CANCELLED.into());
        return;
    };

    if first_type == HY2_FRAME_TCP_REQUEST {
        let Some((binding, _)) = state.authenticated_binding.read().clone() else {
            let _ = send.reset(H3_FRAME_UNEXPECTED.into());
            let _ = recv.stop(H3_FRAME_UNEXPECTED.into());
            return;
        };
        let hs = tokio::time::timeout(Duration::from_secs(8), async {
            let addr_len = read_varint(&mut recv).await? as usize;
            if addr_len == 0 || addr_len > 2048 {
                return Err("invalid hy2 address length".to_string());
            }
            let mut addr_buf = vec![0u8; addr_len];
            recv.read_exact(&mut addr_buf)
                .await
                .map_err(|e| e.to_string())?;
            let pad_len = read_varint(&mut recv).await? as usize;
            if pad_len > HY2_MAX_PADDING_LEN {
                return Err("hy2 request padding too long".to_string());
            }
            if pad_len > 0 {
                let mut pad_buf = vec![0u8; pad_len];
                recv.read_exact(&mut pad_buf)
                    .await
                    .map_err(|e| e.to_string())?;
            }
            let addr_str = String::from_utf8_lossy(&addr_buf);
            let (host, port) = parse_hy2_addr(&addr_str)?;
            if !host.eq_ignore_ascii_case(binding.domain.trim()) {
                let _ = write_hy2_tcp_response(&mut send, false, "domain mismatch").await;
                let _ = send.finish();
                return Err(format!("hy2 domain mismatch: got {}", host));
            }
            write_hy2_tcp_response(&mut send, true, "Connected").await?;
            Ok((host, port))
        })
        .await;
        match hs {
            Ok(Ok((host, port))) => {
                let _ = state.inbound_tcp_tx.send((send, recv, host, port)).await;
            }
            _ => {
                let _ = send.reset(H3_REQUEST_CANCELLED.into());
                let _ = recv.stop(H3_REQUEST_CANCELLED.into());
            }
        }
        return;
    }

    // Standard HTTP/3 request stream (or auth request)
    let Ok(Ok(fpayload)) = tokio::time::timeout(
        Duration::from_secs(10),
        read_h3_headers_frame_after_type(&mut recv, first_type),
    )
    .await
    else {
        let _ = send.reset(H3_REQUEST_CANCELLED.into());
        let _ = recv.stop(H3_REQUEST_CANCELLED.into());
        return;
    };
    let Ok(headers) = decode_qpack_field_section(&fpayload) else {
        let _ = send.reset(H3_REQUEST_CANCELLED.into());
        let _ = recv.stop(H3_REQUEST_CANCELLED.into());
        return;
    };

    let method = headers
        .iter()
        .find(|(k, _)| k == ":method")
        .map(|(_, v)| v.as_str())
        .unwrap_or("");
    let path = headers
        .iter()
        .find(|(k, _)| k == ":path")
        .map(|(_, v)| v.as_str())
        .unwrap_or("");
    let authority = headers
        .iter()
        .find(|(k, _)| k == ":authority")
        .map(|(_, v)| v.as_str())
        .unwrap_or("");
    let auth_val = headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("hysteria-auth"))
        .map(|(_, v)| v.as_str())
        .unwrap_or("");
    let cc_rx_val = headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("hysteria-cc-rx"))
        .map(|(_, v)| v.as_str())
        .unwrap_or("0");
    let rev_bi_supported = headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("hysteria-rev"))
        .map(|(_, v)| v == "1")
        .unwrap_or(false);

    if method != "POST"
        || path != "/auth"
        || !authority.eq_ignore_ascii_case("hysteria")
        || auth_val.is_empty()
    {
        serve_h3_masquerade_response(&mut send, &mut recv, method).await;
        return;
    }

    let mut auth_done = state.auth_mutex.lock().await;
    if *auth_done {
        let server_rx_str = state.local.hysteria2.up_bps().to_string();
        let resp_pad = random_padding(256, 2048);
        let resp_headers = encode_qpack_field_section(&[
            (":status", "233"),
            ("hysteria-udp", "true"),
            ("hysteria-cc-rx", &server_rx_str),
            ("hysteria-rev", "1"),
            ("hysteria-padding", &resp_pad),
        ]);
        let _ = write_h3_frame(&mut send, H3_FRAME_HEADERS, &resp_headers).await;
        let _ = send.finish();
        return;
    }

    let server_pw = &state.local.hysteria2.password;
    let got = auth_val.trim().as_bytes();
    let mut matched_binding: Option<Binding> = None;
    for b in state.bindings.iter() {
        let expected = compute_hy2_auth_token(&b.uuid, server_pw);
        let cand = expected.as_bytes();
        if cand.len() == got.len() && cand.ct_eq(got).unwrap_u8() == 1 {
            matched_binding = Some(b.clone());
            break;
        }
    }
    let Some(binding) = matched_binding else {
        drop(auth_done);
        serve_h3_masquerade_response(&mut send, &mut recv, method).await;
        return;
    };

    *auth_done = true;
    *state.authenticated_binding.write() = Some((binding.clone(), rev_bi_supported));

    let server_rx_str = state.local.hysteria2.up_bps().to_string();
    let resp_pad = random_padding(256, 2048);
    let resp_headers = encode_qpack_field_section(&[
        (":status", "233"),
        ("hysteria-udp", "true"),
        ("hysteria-cc-rx", &server_rx_str),
        ("hysteria-rev", "1"),
        ("hysteria-padding", &resp_pad),
    ]);
    if write_h3_frame(&mut send, H3_FRAME_HEADERS, &resp_headers)
        .await
        .is_err()
    {
        *state.authenticated_binding.write() = None;
        *auth_done = false;
        return;
    }

    let client_rx_bps = cc_rx_val.trim().parse::<u64>().unwrap_or(0);
    let server_max_tx = state.local.hysteria2.down_bps();
    let actual_tx_bps = if client_rx_bps == 0 {
        0
    } else if server_max_tx > 0 {
        client_rx_bps.min(server_max_tx)
    } else {
        client_rx_bps
    };
    if actual_tx_bps > 0 {
        super::quic_cc::set_connection_brutal_bps(&state.conn, actual_tx_bps);
    }

    let _ = send.finish();
    if let Some(tx) = state.auth_ready_tx.lock().take() {
        let _ = tx.send((binding, rev_bi_supported));
    }
}

pub async fn hy2_accept_authenticated(
    conn: quinn::Connection,
    local: &LocalTLS,
    bindings: &[Binding],
) -> Result<Arc<Hy2ServerSession>, String> {
    let uni_abort = start_h3_control_streams(&conn).await.map_err(|(maybe_ab, e)| {
        if let Some(ab) = maybe_ab {
            ab.abort();
        }
        e
    })?;
    let uni_guard = Arc::new(SharedAbortGuard(uni_abort));
    let (inbound_tcp_tx, inbound_tcp_rx) = tokio::sync::mpsc::channel(256);
    let (auth_ready_tx, auth_ready_rx) = tokio::sync::oneshot::channel();

    let state = Arc::new(Hy2ServerConnState {
        conn: conn.clone(),
        local: local.clone(),
        bindings: Arc::new(bindings.to_vec()),
        auth_mutex: tokio::sync::Mutex::new(false),
        authenticated_binding: parking_lot::RwLock::new(None),
        inbound_tcp_tx,
        auth_ready_tx: parking_lot::Mutex::new(Some(auth_ready_tx)),
    });

    // Persistent multi-stream HTTP/3 + HY2 dispatcher loop: handles arbitrary concurrent
    // unauthenticated H3 masquerade streams without any 250ms close or 10s hard kill, governed
    // naturally by QUIC's 30s `max_idle_timeout`.
    let state_loop = state.clone();
    let loop_jh = tokio::spawn(async move {
        while let Ok((send, recv)) = state_loop.conn.accept_bi().await {
            let st = state_loop.clone();
            tokio::spawn(async move {
                handle_hy2_server_bidi_stream(st, send, recv).await;
            });
        }
    });
    let loop_guard = Arc::new(SharedAbortGuard(loop_jh.abort_handle()));

    match auth_ready_rx.await {
        Ok((binding, rev_bi_supported)) => Ok(Arc::new(Hy2ServerSession {
            conn,
            binding,
            rev_bi_supported,
            active_streams: Arc::new(AtomicUsize::new(0)),
            last_data_ms: AtomicU64::new(0),
            inbound_tcp_rx: tokio::sync::Mutex::new(inbound_tcp_rx),
            _uni_guard: uni_guard,
            _loop_guard: loop_guard,
        })),
        Err(_) => Err("hy2 connection closed without authenticating".to_string()),
    }
}

pub async fn hy2_accept_tcp_stream(
    sess: &Arc<Hy2ServerSession>,
) -> Result<(BoxStream, String, u16), String> {
    let mut rx = sess.inbound_tcp_rx.lock().await;
    let Some((send, recv, host, port)) = rx.recv().await else {
        return Err("hy2 session closed".to_string());
    };
    let keep: Arc<dyn Send + Sync> = Arc::clone(sess) as Arc<dyn Send + Sync>;
    let stream: BoxStream = Box::new(QuicBidiStream {
        send: Some(send),
        recv: Some(recv),
        conn: sess.conn.clone(),
        endpoint: None,
        uni_abort: None,
        keep: Some(keep),
        owns_conn: false,
    });
    Ok((stream, host, port))
}

pub async fn hy2_accept_connection(
    conn: quinn::Connection,
    local: &LocalTLS,
    bindings: &[Binding],
) -> Result<(BoxStream, Binding), String> {
    let sess = hy2_accept_authenticated(conn, local, bindings).await?;
    let binding = sess.binding.clone();
    let (stream, _, _) = hy2_accept_tcp_stream(&sess).await?;
    Ok((stream, binding))
}

// ============================================================================
// Hysteria2 Native QUIC UDP Datagram Framing & Fragmentation (RFC 9221 + HY2)
// Wire: [SessionID:4B BE][PacketID:2B BE][FragID:1B][FragCount:1B][AddrLen:varint][Addr][Data]
// ============================================================================

fn varint_encoded_len(v: u64) -> usize {
    if v <= 63 {
        1
    } else if v <= 16383 {
        2
    } else if v <= 1073741823 {
        4
    } else {
        8
    }
}

fn read_varint_slice(buf: &[u8]) -> Option<(u64, usize)> {
    let first = *buf.first()?;
    let len = 1usize << (first >> 6);
    if buf.len() < len {
        return None;
    }
    let mut val = (first & 0x3f) as u64;
    for &b in &buf[1..len] {
        val = (val << 8) | (b as u64);
    }
    Some((val, len))
}

#[inline]
fn append_varint_bytes_mut(out: &mut BytesMut, v: u64) {
    if v <= 63 {
        out.extend_from_slice(&[v as u8]);
    } else if v <= 16383 {
        out.extend_from_slice(&((v as u16) | 0x4000).to_be_bytes());
    } else if v <= 1073741823 {
        out.extend_from_slice(&((v as u32) | 0x80000000).to_be_bytes());
    } else {
        out.extend_from_slice(&(v | 0xc000000000000000).to_be_bytes());
    }
}

pub fn encode_hy2_udp_datagrams(
    session_id: u32,
    packet_id: u16,
    addr: &str,
    payload: &[u8],
    max_dgram_size: usize,
) -> Vec<Bytes> {
    if payload.is_empty() {
        return Vec::new();
    }
    let addr_bytes = addr.as_bytes();
    let hdr_len = 4 + 2 + 1 + 1 + varint_encoded_len(addr_bytes.len() as u64) + addr_bytes.len();
    let eff_max = max_dgram_size.min(HY2_MAX_DATAGRAM_FRAME_SIZE);
    if eff_max <= hdr_len {
        return Vec::new();
    }
    let max_chunk = eff_max - hdr_len;

    if payload.len() <= max_chunk {
        // Unfragmented fast path (`frag_count == 1`): upstream `udp.go` always sets `packet_id = 0`
        // and uses a single `BytesMut` allocation frozen in-place.
        let mut out = BytesMut::with_capacity(hdr_len + payload.len());
        out.extend_from_slice(&session_id.to_be_bytes());
        out.extend_from_slice(&0u16.to_be_bytes());
        out.extend_from_slice(&[0u8, 1u8]);
        append_varint_bytes_mut(&mut out, addr_bytes.len() as u64);
        out.extend_from_slice(addr_bytes);
        out.extend_from_slice(payload);
        return vec![out.freeze()];
    }

    let frag_count = payload.len().div_ceil(max_chunk);
    if frag_count > 255 {
        return Vec::new();
    }
    let wire_packet_id = if packet_id != 0 {
        packet_id
    } else {
        (rand::rng().next_u32() as u16).max(1)
    };
    let mut dgrams = Vec::with_capacity(frag_count);
    for (frag_id, chunk) in payload.chunks(max_chunk).enumerate() {
        let mut out = BytesMut::with_capacity(hdr_len + chunk.len());
        out.extend_from_slice(&session_id.to_be_bytes());
        out.extend_from_slice(&wire_packet_id.to_be_bytes());
        out.extend_from_slice(&[frag_id as u8, frag_count as u8]);
        append_varint_bytes_mut(&mut out, addr_bytes.len() as u64);
        out.extend_from_slice(addr_bytes);
        out.extend_from_slice(chunk);
        dgrams.push(out.freeze());
    }
    dgrams
}

struct PartialHy2Udp {
    addr: String,
    frag_count: u8,
    received: usize,
    total_bytes: usize,
    frags: Vec<Option<Bytes>>,
    created_at: Instant,
}

#[derive(Default)]
pub struct Hy2UdpDefragmenter {
    pending: HashMap<(u32, u16), PartialHy2Udp>,
    last_addr: String,
}

impl Hy2UdpDefragmenter {
    pub fn new() -> Self {
        Self::default()
    }

    /// Zero-copy / minimal-allocation UDP datagram parser & defragmenter:
    /// - Reuses cached `last_addr` string (matching upstream `ParseUDPMessageReuseAddr`).
    /// - Slices `Bytes` directly without intermediate `Vec<u8>` allocations.
    pub fn push_zero_copy(&mut self, dgram: &Bytes) -> Option<(u32, &str, Bytes)> {
        if dgram.len() < 9 {
            return None;
        }
        let session_id = u32::from_be_bytes([dgram[0], dgram[1], dgram[2], dgram[3]]);
        let packet_id = u16::from_be_bytes([dgram[4], dgram[5]]);
        let frag_id = dgram[6];
        let frag_count = dgram[7];
        if frag_count == 0 || frag_id >= frag_count {
            return None;
        }
        let (addr_len_u64, vlen) = read_varint_slice(&dgram[8..])?;
        let addr_len = addr_len_u64 as usize;
        let addr_start = 8 + vlen;
        let data_start = addr_start.checked_add(addr_len)?;
        if addr_len > 2048 || dgram.len() <= data_start {
            // Reject truncated headers AND 0-byte empty UDP payloads (`udp.go:205-210`).
            return None;
        }
        let addr_raw = &dgram[addr_start..data_start];
        if addr_raw != self.last_addr.as_bytes() {
            let parsed = std::str::from_utf8(addr_raw).ok()?;
            self.last_addr.clear();
            self.last_addr.push_str(parsed);
        }

        if frag_count == 1 {
            return Some((session_id, &self.last_addr, dgram.slice(data_start..)));
        }

        let now = Instant::now();
        if self.pending.len() >= 128 {
            self.pending
                .retain(|_, p| now.saturating_duration_since(p.created_at) < Duration::from_secs(5));
            if self.pending.len() >= 256 {
                self.pending.clear();
            }
        }

        let key = (session_id, packet_id);
        let cached_addr = &self.last_addr;
        let entry = self.pending.entry(key).or_insert_with(|| PartialHy2Udp {
            addr: cached_addr.clone(),
            frag_count,
            received: 0,
            total_bytes: 0,
            frags: vec![None; frag_count as usize],
            created_at: now,
        });
        if entry.frag_count != frag_count {
            self.pending.remove(&key);
            return None;
        }
        let frag_len = dgram.len() - data_start;
        let slot = &mut entry.frags[frag_id as usize];
        if slot.is_none() {
            if entry.total_bytes.saturating_add(frag_len) > 65535 {
                self.pending.remove(&key);
                return None;
            }
            entry.total_bytes += frag_len;
            entry.received += 1;
            *slot = Some(dgram.slice(data_start..));
        }
        if entry.received == frag_count as usize {
            let done = self.pending.remove(&key)?;
            let mut full = BytesMut::with_capacity(done.total_bytes);
            for f in done.frags.into_iter().flatten() {
                full.extend_from_slice(&f);
            }
            if self.last_addr != done.addr {
                self.last_addr = done.addr;
            }
            return Some((session_id, &self.last_addr, full.freeze()));
        }
        None
    }

    pub fn push(&mut self, dgram: &[u8]) -> Option<(u32, String, Vec<u8>)> {
        let bytes = Bytes::copy_from_slice(dgram);
        let (sid, addr, payload) = self.push_zero_copy(&bytes)?;
        Some((sid, addr.to_string(), payload.to_vec()))
    }
}

async fn start_h3_control_streams(
    conn: &quinn::Connection,
) -> Result<tokio::task::AbortHandle, (Option<tokio::task::AbortHandle>, String)> {
    let mut uni = conn.open_uni().await.map_err(|e| (None, e.to_string()))?;
    // Align RFC 9114 + RFC 9221 HTTP/3 SETTINGS with standard `quic-go/http3` defaults:
    // `QPACK_MAX_TABLE_CAPACITY=0`, `MAX_FIELD_SECTION_SIZE=65536`, `QPACK_BLOCKED_STREAMS=0`,
    // `ENABLE_CONNECT_PROTOCOL=1`, `H3_DATAGRAM=1`.
    let mut settings = Vec::with_capacity(18);
    append_varint(&mut settings, 0x01);
    append_varint(&mut settings, 0);
    append_varint(&mut settings, 0x06);
    append_varint(&mut settings, 65536);
    append_varint(&mut settings, 0x07);
    append_varint(&mut settings, 0);
    append_varint(&mut settings, 0x08);
    append_varint(&mut settings, 1);
    append_varint(&mut settings, 0x33);
    append_varint(&mut settings, 1);
    let mut buf = Vec::with_capacity(8 + settings.len());
    append_varint(&mut buf, H3_STREAM_TYPE_CONTROL);
    append_varint(&mut buf, H3_FRAME_SETTINGS);
    append_varint(&mut buf, settings.len() as u64);
    buf.extend_from_slice(&settings);
    uni.write_all(&buf).await.map_err(|e| (None, e.to_string()))?;

    let conn_clone = conn.clone();
    let jh = tokio::spawn(async move {
        while let Ok(mut recv) = conn_clone.accept_uni().await {
            tokio::spawn(async move {
                let mut discard = [0u8; 1024];
                let mut drained = 0usize;
                while let Ok(Some(n)) = recv.read(&mut discard).await {
                    if n == 0 {
                        break;
                    }
                    drained = drained.saturating_add(n);
                    if drained >= H3_MAX_UNI_STREAM_DRAIN {
                        let _ = recv.stop(H3_NO_ERROR.into());
                        break;
                    }
                }
            });
        }
    });
    Ok(jh.abort_handle())
}

pub async fn write_h3_headers_frame(
    send: &mut quinn::SendStream,
    headers: &[(&str, &str)],
) -> Result<(), String> {
    let encoded = encode_qpack_field_section(headers);
    write_h3_frame(send, H3_FRAME_HEADERS, &encoded).await
}

pub async fn read_h3_headers_decoded(
    recv: &mut quinn::RecvStream,
) -> Result<Vec<(String, String)>, String> {
    let payload = read_h3_headers_frame(recv).await?;
    decode_qpack_field_section(&payload)
}

pub async fn write_h3_data_frame(send: &mut quinn::SendStream, data: &[u8]) -> io::Result<()> {
    if data.is_empty() {
        return Ok(());
    }
    if data.len() <= 16384 {
        let mut combined = Vec::with_capacity(10 + data.len());
        append_varint(&mut combined, H3_FRAME_DATA);
        append_varint(&mut combined, data.len() as u64);
        combined.extend_from_slice(data);
        return send.write_all(&combined).await.map_err(io::Error::from);
    }
    let mut hdr = Vec::with_capacity(16);
    append_varint(&mut hdr, H3_FRAME_DATA);
    append_varint(&mut hdr, data.len() as u64);
    send.write_all(&hdr).await.map_err(io::Error::from)?;
    send.write_all(data).await.map_err(io::Error::from)
}

fn is_forbidden_h3_request_frame(ftype: u64) -> bool {
    matches!(
        ftype,
        0x02 | H3_FRAME_CANCEL_PUSH
            | H3_FRAME_SETTINGS
            | H3_FRAME_PUSH_PROMISE
            | 0x06
            | H3_FRAME_GOAWAY
            | 0x08
            | 0x09
            | H3_FRAME_MAX_PUSH_ID
    )
}

pub async fn read_h3_data_frame(recv: &mut quinn::RecvStream) -> io::Result<Option<Vec<u8>>> {
    loop {
        let mut first = [0u8; 1];
        match recv.read(&mut first).await.map_err(io::Error::from)? {
            None | Some(0) => return Ok(None),
            Some(_) => {}
        }
        let type_len = 1usize << (first[0] >> 6);
        let mut ftype = (first[0] & 0x3f) as u64;
        if type_len > 1 {
            let mut rest = [0u8; 7];
            recv.read_exact(&mut rest[..type_len - 1])
                .await
                .map_err(|e| io::Error::new(io::ErrorKind::UnexpectedEof, e))?;
            for &b in &rest[..type_len - 1] {
                ftype = (ftype << 8) | (b as u64);
            }
        }
        let flen = read_varint(recv)
            .await
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))? as usize;
        if is_forbidden_h3_request_frame(ftype) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("forbidden H3 frame 0x{:x} on request stream", ftype),
            ));
        }
        if ftype == H3_FRAME_DATA {
            if flen > 16 * 1024 * 1024 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "H3 DATA frame exceeds 16 MiB",
                ));
            }
            if flen == 0 {
                continue;
            }
            let mut data = vec![0u8; flen];
            recv.read_exact(&mut data)
                .await
                .map_err(|e| io::Error::new(io::ErrorKind::UnexpectedEof, e))?;
            return Ok(Some(data));
        }
        if flen > 65536 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "H3 non-DATA frame too large",
            ));
        }
        if flen > 0 {
            let mut skip = vec![0u8; flen];
            recv.read_exact(&mut skip)
                .await
                .map_err(|e| io::Error::new(io::ErrorKind::UnexpectedEof, e))?;
        }
    }
}

pub struct H3BodyStream {
    send: Option<quinn::SendStream>,
    recv: quinn::RecvStream,
    _conn: quinn::Connection,
    _keep: Option<Box<dyn Send + Sync>>,
    hdr_buf: [u8; 16],
    hdr_len: usize,
    rem_payload: usize,
    skip_mode: bool,
    eof: bool,
    write_buf: Vec<u8>,
    write_pos: usize,
    pending_write_len: usize,
}

impl H3BodyStream {
    pub fn new(
        send: Option<quinn::SendStream>,
        recv: quinn::RecvStream,
        conn: quinn::Connection,
        keep: Option<Box<dyn Send + Sync>>,
    ) -> Self {
        Self {
            send,
            recv,
            _conn: conn,
            _keep: keep,
            hdr_buf: [0u8; 16],
            hdr_len: 0,
            rem_payload: 0,
            skip_mode: false,
            eof: false,
            write_buf: Vec::with_capacity(65536),
            write_pos: 0,
            pending_write_len: 0,
        }
    }

    fn poll_drain_write(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let Some(ref mut send) = self.send else {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "H3 stream is read-only",
            )));
        };
        while self.write_pos < self.write_buf.len() {
            match Pin::new(&mut *send)
                .poll_write(cx, &self.write_buf[self.write_pos..])
                .map_err(io::Error::from)
            {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "H3 send stream write zero",
                    )));
                }
                Poll::Ready(Ok(n)) => self.write_pos += n,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        self.write_buf.clear();
        self.write_pos = 0;
        Poll::Ready(Ok(()))
    }
}

impl Drop for H3BodyStream {
    fn drop(&mut self) {
        if self.write_pos == self.write_buf.len() {
            if let Some(ref mut send) = self.send {
                let _ = send.finish();
            }
        }
    }
}

fn decode_varint_bytes(b: &[u8]) -> u64 {
    let mut val = (b[0] & 0x3f) as u64;
    for &x in &b[1..] {
        val = (val << 8) | (x as u64);
    }
    val
}

impl AsyncRead for H3BodyStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let this = self.get_mut();
        loop {
            if this.eof {
                return Poll::Ready(Ok(()));
            }
            if this.rem_payload > 0 {
                if this.skip_mode {
                    let mut discard = [0u8; 4096];
                    let cap = this.rem_payload.min(discard.len());
                    let mut rbuf = ReadBuf::new(&mut discard[..cap]);
                    match Pin::new(&mut this.recv).poll_read(cx, &mut rbuf) {
                        Poll::Ready(Ok(())) => {
                            let n = rbuf.filled().len();
                            if n == 0 {
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::UnexpectedEof,
                                    "EOF skipping H3 extension frame",
                                )));
                            }
                            this.rem_payload -= n;
                            continue;
                        }
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Pending => return Poll::Pending,
                    }
                } else {
                    let mut sub = buf.take(this.rem_payload);
                    match Pin::new(&mut this.recv).poll_read(cx, &mut sub) {
                        Poll::Ready(Ok(())) => {
                            let n = sub.filled().len();
                            if n == 0 {
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::UnexpectedEof,
                                    "EOF inside H3 DATA frame",
                                )));
                            }
                            // SAFETY: `sub` is a `Take` view over `buf`'s unfilled region and just initialized `n` bytes.
                            unsafe {
                                buf.assume_init(n);
                            }
                            buf.advance(n);
                            this.rem_payload -= n;
                            return Poll::Ready(Ok(()));
                        }
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Pending => return Poll::Pending,
                    }
                }
            }

            let type_vlen = if this.hdr_len == 0 {
                1
            } else {
                1usize << (this.hdr_buf[0] >> 6)
            };
            if this.hdr_len < type_vlen {
                let mut rbuf = ReadBuf::new(&mut this.hdr_buf[this.hdr_len..type_vlen]);
                match Pin::new(&mut this.recv).poll_read(cx, &mut rbuf) {
                    Poll::Ready(Ok(())) => {
                        let n = rbuf.filled().len();
                        if n == 0 {
                            if this.hdr_len == 0 {
                                this.eof = true;
                                return Poll::Ready(Ok(()));
                            }
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                "truncated H3 frame type varint",
                            )));
                        }
                        this.hdr_len += n;
                        continue;
                    }
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Pending => return Poll::Pending,
                }
            }
            let total_hdr = if this.hdr_len == type_vlen {
                type_vlen + 1
            } else {
                type_vlen + (1usize << (this.hdr_buf[type_vlen] >> 6))
            };
            if this.hdr_len < total_hdr {
                let mut rbuf = ReadBuf::new(&mut this.hdr_buf[this.hdr_len..total_hdr]);
                match Pin::new(&mut this.recv).poll_read(cx, &mut rbuf) {
                    Poll::Ready(Ok(())) => {
                        let n = rbuf.filled().len();
                        if n == 0 {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                "truncated H3 frame length varint",
                            )));
                        }
                        this.hdr_len += n;
                        continue;
                    }
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Pending => return Poll::Pending,
                }
            }

            let ftype = decode_varint_bytes(&this.hdr_buf[..type_vlen]);
            let flen_u64 = decode_varint_bytes(&this.hdr_buf[type_vlen..total_hdr]);
            this.hdr_len = 0;

            if is_forbidden_h3_request_frame(ftype) {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("unexpected H3 frame 0x{:x} on request stream", ftype),
                )));
            }
            if ftype == H3_FRAME_DATA {
                if flen_u64 > 16 * 1024 * 1024 {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "H3 DATA frame exceeds 16 MiB",
                    )));
                }
                this.rem_payload = flen_u64 as usize;
                this.skip_mode = false;
            } else {
                if flen_u64 > 65536 {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "H3 extension/trailer frame exceeds 64 KiB",
                    )));
                }
                this.rem_payload = flen_u64 as usize;
                this.skip_mode = true;
            }
        }
    }
}

impl AsyncWrite for H3BodyStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.write_pos < this.write_buf.len() {
            match this.poll_drain_write(cx) {
                Poll::Ready(Ok(())) => {
                    if this.pending_write_len > 0 {
                        let written = std::mem::replace(&mut this.pending_write_len, 0);
                        return Poll::Ready(Ok(written));
                    }
                }
                Poll::Ready(Err(e)) => {
                    this.pending_write_len = 0;
                    return Poll::Ready(Err(e));
                }
                Poll::Pending => return Poll::Pending,
            }
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let n = buf.len().min(65520);
        this.write_buf.clear();
        this.write_pos = 0;
        this.pending_write_len = n;
        append_varint(&mut this.write_buf, H3_FRAME_DATA);
        append_varint(&mut this.write_buf, n as u64);
        this.write_buf.extend_from_slice(&buf[..n]);
        match this.poll_drain_write(cx) {
            Poll::Ready(Ok(())) => {
                let written = std::mem::replace(&mut this.pending_write_len, 0);
                Poll::Ready(Ok(written))
            }
            Poll::Ready(Err(e)) => {
                this.pending_write_len = 0;
                Poll::Ready(Err(e))
            }
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        match this.poll_drain_write(cx) {
            Poll::Ready(Ok(())) => {}
            Poll::Ready(Err(e)) => {
                this.pending_write_len = 0;
                return Poll::Ready(Err(e));
            }
            Poll::Pending => return Poll::Pending,
        }
        this.pending_write_len = 0;
        let Some(ref mut send) = this.send else {
            return Poll::Ready(Ok(()));
        };
        Pin::new(send).poll_flush(cx).map_err(io::Error::from)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        match this.poll_drain_write(cx) {
            Poll::Ready(Ok(())) => {}
            Poll::Ready(Err(e)) => {
                this.pending_write_len = 0;
                return Poll::Ready(Err(e));
            }
            Poll::Pending => return Poll::Pending,
        }
        this.pending_write_len = 0;
        if let Some(ref mut send) = this.send {
            let _ = send.finish();
        }
        Poll::Ready(Ok(()))
    }
}

pub struct H3BodyReadHalf {
    inner: H3BodyStream,
    _shared: Arc<(quinn::Connection, Option<Box<dyn Send + Sync>>)>,
}

pub struct H3BodyWriteHalf {
    send: Option<quinn::SendStream>,
    write_buf: Vec<u8>,
    write_pos: usize,
    pending_write_len: usize,
    _shared: Arc<(quinn::Connection, Option<Box<dyn Send + Sync>>)>,
}

impl H3BodyStream {
    pub fn into_split(mut self) -> (H3BodyReadHalf, H3BodyWriteHalf) {
        let send = self.send.take();
        let write_buf = std::mem::take(&mut self.write_buf);
        let write_pos = std::mem::replace(&mut self.write_pos, 0);
        let pending_write_len = std::mem::replace(&mut self.pending_write_len, 0);
        let keep = self._keep.take();
        let shared = Arc::new((self._conn.clone(), keep));
        (
            H3BodyReadHalf {
                inner: self,
                _shared: shared.clone(),
            },
            H3BodyWriteHalf {
                send,
                write_buf,
                write_pos,
                pending_write_len,
                _shared: shared,
            },
        )
    }
}

impl AsyncRead for H3BodyReadHalf {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl H3BodyWriteHalf {
    fn poll_drain_write(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let Some(ref mut send) = self.send else {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "H3 stream is read-only",
            )));
        };
        while self.write_pos < self.write_buf.len() {
            match Pin::new(&mut *send)
                .poll_write(cx, &self.write_buf[self.write_pos..])
                .map_err(io::Error::from)
            {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "H3 send stream write zero",
                    )));
                }
                Poll::Ready(Ok(n)) => self.write_pos += n,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        self.write_buf.clear();
        self.write_pos = 0;
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for H3BodyWriteHalf {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.write_pos < this.write_buf.len() {
            match this.poll_drain_write(cx) {
                Poll::Ready(Ok(())) => {
                    if this.pending_write_len > 0 {
                        let written = std::mem::replace(&mut this.pending_write_len, 0);
                        return Poll::Ready(Ok(written));
                    }
                }
                Poll::Ready(Err(e)) => {
                    this.pending_write_len = 0;
                    return Poll::Ready(Err(e));
                }
                Poll::Pending => return Poll::Pending,
            }
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let n = buf.len().min(65520);
        this.write_buf.clear();
        this.write_pos = 0;
        this.pending_write_len = n;
        append_varint(&mut this.write_buf, H3_FRAME_DATA);
        append_varint(&mut this.write_buf, n as u64);
        this.write_buf.extend_from_slice(&buf[..n]);
        match this.poll_drain_write(cx) {
            Poll::Ready(Ok(())) => {
                let written = std::mem::replace(&mut this.pending_write_len, 0);
                Poll::Ready(Ok(written))
            }
            Poll::Ready(Err(e)) => {
                this.pending_write_len = 0;
                Poll::Ready(Err(e))
            }
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        match this.poll_drain_write(cx) {
            Poll::Ready(Ok(())) => {}
            Poll::Ready(Err(e)) => {
                this.pending_write_len = 0;
                return Poll::Ready(Err(e));
            }
            Poll::Pending => return Poll::Pending,
        }
        this.pending_write_len = 0;
        let Some(ref mut send) = this.send else {
            return Poll::Ready(Ok(()));
        };
        Pin::new(send).poll_flush(cx).map_err(io::Error::from)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        match this.poll_drain_write(cx) {
            Poll::Ready(Ok(())) => {}
            Poll::Ready(Err(e)) => {
                this.pending_write_len = 0;
                return Poll::Ready(Err(e));
            }
            Poll::Pending => return Poll::Pending,
        }
        this.pending_write_len = 0;
        if let Some(ref mut send) = this.send {
            let _ = send.finish();
        }
        Poll::Ready(Ok(()))
    }
}

async fn write_h3_frame(
    send: &mut quinn::SendStream,
    frame_type: u64,
    payload: &[u8],
) -> Result<(), String> {
    let mut buf = Vec::with_capacity(16 + payload.len());
    append_varint(&mut buf, frame_type);
    append_varint(&mut buf, payload.len() as u64);
    buf.extend_from_slice(payload);
    send.write_all(&buf).await.map_err(|e| e.to_string())
}

async fn read_h3_headers_frame(recv: &mut quinn::RecvStream) -> Result<Vec<u8>, String> {
    for _ in 0..16 {
        let (ftype, payload) = read_h3_frame(recv).await?;
        match ftype {
            H3_FRAME_HEADERS => return Ok(payload),
            f if is_forbidden_h3_request_frame(f) || f == H3_FRAME_DATA => {
                return Err(format!("unexpected H3 frame 0x{:x} before HEADERS", ftype));
            }
            _ => {
                // RFC 9114 §7.2.8: unknown extension / GREASE frames must be ignored.
            }
        }
    }
    Err("too many extension frames before H3 HEADERS".to_string())
}

async fn read_h3_frame(recv: &mut quinn::RecvStream) -> Result<(u64, Vec<u8>), String> {
    let frame_type = read_varint(recv).await?;
    let length = read_varint(recv).await? as usize;
    if length > 64 * 1024 {
        return Err(format!("H3 frame too large: {}", length));
    }
    let mut payload = vec![0u8; length];
    if length > 0 {
        recv.read_exact(&mut payload)
            .await
            .map_err(|e| e.to_string())?;
    }
    Ok((frame_type, payload))
}

const QPACK_STATIC_TABLE: [(&str, &str); 99] = [
    (":authority", ""),
    (":path", "/"),
    ("age", "0"),
    ("content-disposition", ""),
    ("content-length", "0"),
    ("cookie", ""),
    ("date", ""),
    ("etag", ""),
    ("if-modified-since", ""),
    ("if-none-match", ""),
    ("last-modified", ""),
    ("link", ""),
    ("location", ""),
    ("referer", ""),
    ("set-cookie", ""),
    (":method", "CONNECT"),
    (":method", "DELETE"),
    (":method", "GET"),
    (":method", "HEAD"),
    (":method", "OPTIONS"),
    (":method", "POST"),
    (":method", "PUT"),
    (":scheme", "http"),
    (":scheme", "https"),
    (":status", "103"),
    (":status", "200"),
    (":status", "304"),
    (":status", "404"),
    (":status", "503"),
    ("accept", "*/*"),
    ("accept", "application/dns-message"),
    ("accept-encoding", "gzip, deflate, br"),
    ("accept-ranges", "bytes"),
    ("access-control-allow-headers", "cache-control"),
    ("access-control-allow-headers", "content-type"),
    ("access-control-allow-origin", "*"),
    ("cache-control", "max-age=0"),
    ("cache-control", "max-age=2592000"),
    ("cache-control", "max-age=604800"),
    ("cache-control", "no-cache"),
    ("cache-control", "no-store"),
    ("cache-control", "public, max-age=31536000"),
    ("content-encoding", "br"),
    ("content-encoding", "gzip"),
    ("content-type", "application/dns-message"),
    ("content-type", "application/javascript"),
    ("content-type", "application/json"),
    ("content-type", "application/x-www-form-urlencoded"),
    ("content-type", "image/gif"),
    ("content-type", "image/jpeg"),
    ("content-type", "image/png"),
    ("content-type", "text/css"),
    ("content-type", "text/html; charset=utf-8"),
    ("content-type", "text/plain"),
    ("content-type", "text/plain;charset=utf-8"),
    ("range", "bytes=0-"),
    ("strict-transport-security", "max-age=31536000"),
    ("strict-transport-security", "max-age=31536000; includesubdomains"),
    ("strict-transport-security", "max-age=31536000; includesubdomains; preload"),
    ("vary", "accept-encoding"),
    ("vary", "origin"),
    ("x-content-type-options", "nosniff"),
    ("x-xss-protection", "1; mode=block"),
    (":status", "100"),
    (":status", "204"),
    (":status", "206"),
    (":status", "302"),
    (":status", "400"),
    (":status", "403"),
    (":status", "421"),
    (":status", "425"),
    (":status", "500"),
    ("accept-language", ""),
    ("access-control-allow-credentials", "FALSE"),
    ("access-control-allow-credentials", "TRUE"),
    ("access-control-allow-headers", "*"),
    ("access-control-allow-methods", "get"),
    ("access-control-allow-methods", "get, post, options"),
    ("access-control-allow-methods", "options"),
    ("access-control-expose-headers", "content-length"),
    ("access-control-request-headers", "content-type"),
    ("access-control-request-method", "get"),
    ("access-control-request-method", "post"),
    ("alt-svc", "clear"),
    ("authorization", ""),
    ("content-security-policy", "script-src 'none'; object-src 'none'; base-uri 'none'"),
    ("early-data", "1"),
    ("expect-ct", ""),
    ("forwarded", ""),
    ("if-range", ""),
    ("origin", ""),
    ("purpose", "prefetch"),
    ("server", ""),
    ("timing-allow-origin", "*"),
    ("upgrade-insecure-requests", "1"),
    ("user-agent", ""),
    ("x-forwarded-for", ""),
    ("x-frame-options", "deny"),
    ("x-frame-options", "sameorigin"),
];

const HUFFMAN_CODES: [u32; 256] = [
    0x1ff8, 0x7fffd8, 0xfffffe2, 0xfffffe3, 0xfffffe4, 0xfffffe5, 0xfffffe6, 0xfffffe7, 0xfffffe8,
    0xffffea, 0x3ffffffc, 0xfffffe9, 0xfffffea, 0x3ffffffd, 0xfffffeb, 0xfffffec, 0xfffffed,
    0xfffffee, 0xfffffef, 0xffffff0, 0xffffff1, 0xffffff2, 0x3ffffffe, 0xffffff3, 0xffffff4,
    0xffffff5, 0xffffff6, 0xffffff7, 0xffffff8, 0xffffff9, 0xffffffa, 0xffffffb, 0x14, 0x3f8,
    0x3f9, 0xffa, 0x1ff9, 0x15, 0xf8, 0x7fa, 0x3fa, 0x3fb, 0xf9, 0x7fb, 0xfa, 0x16, 0x17, 0x18,
    0x0, 0x1, 0x2, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f, 0x5c, 0xfb, 0x7ffc, 0x20, 0xffb,
    0x3fc, 0x1ffa, 0x21, 0x5d, 0x5e, 0x5f, 0x60, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66, 0x67, 0x68,
    0x69, 0x6a, 0x6b, 0x6c, 0x6d, 0x6e, 0x6f, 0x70, 0x71, 0x72, 0xfc, 0x73, 0xfd, 0x1ffb, 0x7fff0,
    0x1ffc, 0x3ffc, 0x22, 0x7ffd, 0x3, 0x23, 0x4, 0x24, 0x5, 0x25, 0x26, 0x27, 0x6, 0x74, 0x75,
    0x28, 0x29, 0x2a, 0x7, 0x2b, 0x76, 0x2c, 0x8, 0x9, 0x2d, 0x77, 0x78, 0x79, 0x7a, 0x7b, 0x7ffe,
    0x7fc, 0x3ffd, 0x1ffd, 0xffffffc, 0xfffe6, 0x3fffd2, 0xfffe7, 0xfffe8, 0x3fffd3, 0x3fffd4,
    0x3fffd5, 0x7fffd9, 0x3fffd6, 0x7fffda, 0x7fffdb, 0x7fffdc, 0x7fffdd, 0x7fffde, 0xffffeb,
    0x7fffdf, 0xffffec, 0xffffed, 0x3fffd7, 0x7fffe0, 0xffffee, 0x7fffe1, 0x7fffe2, 0x7fffe3,
    0x7fffe4, 0x1fffdc, 0x3fffd8, 0x7fffe5, 0x3fffd9, 0x7fffe6, 0x7fffe7, 0xffffef, 0x3fffda,
    0x1fffdd, 0xfffe9, 0x3fffdb, 0x3fffdc, 0x7fffe8, 0x7fffe9, 0x1fffde, 0x7fffea, 0x3fffdd,
    0x3fffde, 0xfffff0, 0x1fffdf, 0x3fffdf, 0x7fffeb, 0x7fffec, 0x1fffe0, 0x1fffe1, 0x3fffe0,
    0x1fffe2, 0x7fffed, 0x3fffe1, 0x7fffee, 0x7fffef, 0xfffea, 0x3fffe2, 0x3fffe3, 0x3fffe4,
    0x7ffff0, 0x3fffe5, 0x3fffe6, 0x7ffff1, 0x3ffffe0, 0x3ffffe1, 0xfffeb, 0x7fff1, 0x3fffe7,
    0x7ffff2, 0x3fffe8, 0x1ffffec, 0x3ffffe2, 0x3ffffe3, 0x3ffffe4, 0x7ffffde, 0x7ffffdf,
    0x3ffffe5, 0xfffff1, 0x1ffffed, 0x7fff2, 0x1fffe3, 0x3ffffe6, 0x7ffffe0, 0x7ffffe1, 0x3ffffe7,
    0x7ffffe2, 0xfffff2, 0x1fffe4, 0x1fffe5, 0x3ffffe8, 0x3ffffe9, 0xffffffd, 0x7ffffe3, 0x7ffffe4,
    0x7ffffe5, 0xfffec, 0xfffff3, 0xfffed, 0x1fffe6, 0x3fffe9, 0x1fffe7, 0x1fffe8, 0x7ffff3,
    0x3fffea, 0x3fffeb, 0x1ffffee, 0x1ffffef, 0xfffff4, 0xfffff5, 0x3ffffea, 0x7ffff4, 0x3ffffeb,
    0x7ffffe6, 0x3ffffec, 0x3ffffed, 0x7ffffe7, 0x7ffffe8, 0x7ffffe9, 0x7ffffea, 0x7ffffeb,
    0xffffffe, 0x7ffffec, 0x7ffffed, 0x7ffffee, 0x7ffffef, 0x7fffff0, 0x3ffffee,
];

const HUFFMAN_LENS: [u8; 256] = [
    13, 23, 28, 28, 28, 28, 28, 28, 28, 24, 30, 28, 28, 30, 28, 28, 28, 28, 28, 28, 28, 28, 30, 28,
    28, 28, 28, 28, 28, 28, 28, 28, 6, 10, 10, 12, 13, 6, 8, 11, 10, 10, 8, 11, 8, 6, 6, 6, 5, 5,
    5, 6, 6, 6, 6, 6, 6, 6, 7, 8, 15, 6, 12, 10, 13, 6, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7,
    7, 7, 7, 7, 7, 7, 7, 7, 8, 7, 8, 13, 19, 13, 14, 6, 15, 5, 6, 5, 6, 5, 6, 6, 6, 5, 7, 7, 6, 6,
    6, 5, 6, 7, 6, 5, 5, 6, 7, 7, 7, 7, 7, 15, 11, 14, 13, 28, 20, 22, 20, 20, 22, 22, 22, 23, 22,
    23, 23, 23, 23, 23, 24, 23, 24, 24, 22, 23, 24, 23, 23, 23, 23, 21, 22, 23, 22, 23, 23, 24, 22,
    21, 20, 22, 22, 23, 23, 21, 23, 22, 22, 24, 21, 22, 23, 23, 21, 21, 22, 21, 23, 22, 23, 23, 20,
    22, 22, 22, 23, 22, 22, 23, 26, 26, 20, 19, 22, 23, 22, 25, 26, 26, 26, 27, 27, 26, 24, 25, 19,
    21, 26, 27, 27, 26, 27, 24, 21, 21, 26, 26, 28, 27, 27, 27, 20, 24, 20, 21, 22, 21, 21, 23, 22,
    22, 25, 25, 24, 24, 26, 23, 26, 27, 26, 26, 27, 27, 27, 27, 27, 28, 27, 27, 27, 27, 27, 26,
];

#[derive(Clone, Copy)]
struct HuffNode {
    children: [u16; 2],
    sym: Option<u8>,
}

fn huffman_trie() -> &'static [HuffNode] {
    static TRIE: OnceLock<Vec<HuffNode>> = OnceLock::new();
    TRIE.get_or_init(|| {
        let mut nodes = vec![HuffNode {
            children: [0, 0],
            sym: None,
        }];
        for sym in 0..256usize {
            let code = HUFFMAN_CODES[sym];
            let len = HUFFMAN_LENS[sym];
            let mut cur = 0usize;
            for bit_pos in (0..len).rev() {
                let bit = ((code >> bit_pos) & 1) as usize;
                let next = nodes[cur].children[bit] as usize;
                if next == 0 {
                    let idx = nodes.len();
                    nodes.push(HuffNode {
                        children: [0, 0],
                        sym: None,
                    });
                    nodes[cur].children[bit] = idx as u16;
                    cur = idx;
                } else {
                    cur = next;
                }
            }
            nodes[cur].sym = Some(sym as u8);
        }
        nodes
    })
}

pub(crate) fn decode_qpack_huffman(src: &[u8]) -> Result<Vec<u8>, String> {
    let trie = huffman_trie();
    let mut out = Vec::with_capacity(src.len().saturating_mul(2).min(65536));
    let mut cur = 0usize;
    let mut pad_bits = 0u8;
    let mut all_ones = true;
    for &byte in src {
        for shift in (0..8).rev() {
            let bit = ((byte >> shift) & 1) as usize;
            let next = trie[cur].children[bit] as usize;
            if next == 0 {
                return Err("invalid QPACK Huffman sequence".to_string());
            }
            if let Some(sym) = trie[next].sym {
                if out.len() >= 65536 {
                    return Err("QPACK Huffman string too long".to_string());
                }
                out.push(sym);
                cur = 0;
                pad_bits = 0;
                all_ones = true;
            } else {
                cur = next;
                pad_bits = pad_bits.saturating_add(1);
                if bit == 0 {
                    all_ones = false;
                }
            }
        }
    }
    if cur != 0 && (!all_ones || pad_bits > 7) {
        return Err("invalid QPACK Huffman EOS padding".to_string());
    }
    Ok(out)
}

fn decode_qpack_string(
    data: &[u8],
    pos: &mut usize,
    prefix_bits: u8,
    huff_mask: u8,
) -> Result<String, String> {
    if *pos >= data.len() {
        return Err("truncated QPACK string".to_string());
    }
    let is_huff = (data[*pos] & huff_mask) != 0;
    let (slen, used) = decode_prefixed_int(&data[*pos..], prefix_bits)?;
    *pos += used;
    if slen > 65536 || *pos + slen > data.len() {
        return Err("QPACK string truncated or too long".to_string());
    }
    let raw = &data[*pos..*pos + slen];
    *pos += slen;
    let bytes = if is_huff {
        decode_qpack_huffman(raw)?
    } else {
        raw.to_vec()
    };
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

pub(crate) fn encode_qpack_field_section(headers: &[(&str, &str)]) -> Vec<u8> {
    let mut out = vec![0x00, 0x00];
    for &(name, value) in headers {
        let lower_cow = name.to_ascii_lowercase();
        let nb_str = lower_cow.as_str();
        if let Some(exact_idx) = QPACK_STATIC_TABLE
            .iter()
            .position(|&(k, v)| k == nb_str && v == value)
        {
            encode_prefixed_int(&mut out, 0xc0, 6, exact_idx);
            continue;
        }
        if let Some(name_idx) = QPACK_STATIC_TABLE.iter().position(|&(k, _)| k == nb_str) {
            let vb = value.as_bytes();
            encode_prefixed_int(&mut out, 0x50, 4, name_idx);
            encode_prefixed_int(&mut out, 0x00, 7, vb.len());
            out.extend_from_slice(vb);
            continue;
        }
        let nb = nb_str.as_bytes();
        let vb = value.as_bytes();
        encode_prefixed_int(&mut out, 0x20, 3, nb.len());
        out.extend_from_slice(nb);
        encode_prefixed_int(&mut out, 0x00, 7, vb.len());
        out.extend_from_slice(vb);
    }
    out
}

pub(crate) fn decode_qpack_field_section(data: &[u8]) -> Result<Vec<(String, String)>, String> {
    if data.len() < 2 {
        return Err("QPACK field section too short".to_string());
    }
    let mut pos = 0usize;
    let (ric, n1) = decode_prefixed_int(&data[pos..], 8)?;
    pos += n1;
    if ric != 0 {
        return Err(
            "QPACK dynamic table references not allowed (MAX_TABLE_CAPACITY=0)".to_string(),
        );
    }
    let (_, n2) = decode_prefixed_int(&data[pos..], 7)?;
    pos += n2;

    let mut out = Vec::new();
    while pos < data.len() {
        if out.len() >= 256 {
            return Err("too many QPACK header fields".to_string());
        }
        let b = data[pos];
        if (b & 0x80) != 0 {
            if (b & 0x40) == 0 {
                return Err("QPACK dynamic indexed field not allowed".to_string());
            }
            let (idx, used) = decode_prefixed_int(&data[pos..], 6)?;
            pos += used;
            let &(k, v) = QPACK_STATIC_TABLE
                .get(idx)
                .ok_or_else(|| format!("QPACK static index {} out of range", idx))?;
            out.push((k.to_string(), v.to_string()));
        } else if (b & 0xc0) == 0x40 {
            if (b & 0x10) == 0 {
                return Err("QPACK dynamic name reference not allowed".to_string());
            }
            let (idx, used) = decode_prefixed_int(&data[pos..], 4)?;
            pos += used;
            let &(k, _) = QPACK_STATIC_TABLE
                .get(idx)
                .ok_or_else(|| format!("QPACK static name index {} out of range", idx))?;
            let val = decode_qpack_string(data, &mut pos, 7, 0x80)?;
            out.push((k.to_string(), val));
        } else if (b & 0xe0) == 0x20 {
            let name = decode_qpack_string(data, &mut pos, 3, 0x08)?.to_ascii_lowercase();
            let val = decode_qpack_string(data, &mut pos, 7, 0x80)?;
            out.push((name, val));
        } else {
            return Err(format!("unsupported QPACK representation 0x{:02x}", b));
        }
    }
    Ok(out)
}

fn encode_prefixed_int(out: &mut Vec<u8>, mask: u8, prefix_bits: u8, mut val: usize) {
    let max_prefix = (1usize << prefix_bits) - 1;
    if val < max_prefix {
        out.push(mask | (val as u8));
        return;
    }
    out.push(mask | (max_prefix as u8));
    val -= max_prefix;
    while val >= 128 {
        out.push(((val & 0x7f) as u8) | 0x80);
        val >>= 7;
    }
    out.push(val as u8);
}

fn decode_prefixed_int(buf: &[u8], prefix_bits: u8) -> Result<(usize, usize), String> {
    if buf.is_empty() {
        return Err("empty buffer for prefixed int".to_string());
    }
    let max_prefix = (1usize << prefix_bits) - 1;
    let mut val = (buf[0] as usize) & max_prefix;
    if val < max_prefix {
        return Ok((val, 1));
    }
    let mut shift = 0u32;
    let mut idx = 1usize;
    while idx < buf.len() {
        let b = buf[idx];
        idx += 1;
        val += ((b & 0x7f) as usize) << shift;
        if (b & 0x80) == 0 {
            return Ok((val, idx));
        }
        shift += 7;
        if shift > 28 {
            return Err("QPACK integer overflow".to_string());
        }
    }
    Err("truncated QPACK integer".to_string())
}

pub fn append_varint(out: &mut Vec<u8>, v: u64) {
    if v <= 63 {
        out.push(v as u8);
    } else if v <= 16383 {
        out.extend_from_slice(&((v as u16) | 0x4000).to_be_bytes());
    } else if v <= 1073741823 {
        out.extend_from_slice(&((v as u32) | 0x80000000).to_be_bytes());
    } else {
        out.extend_from_slice(&(v | 0xc000000000000000).to_be_bytes());
    }
}

pub async fn read_varint<R: AsyncRead + Unpin>(r: &mut R) -> Result<u64, String> {
    let mut first = [0u8; 1];
    r.read_exact(&mut first).await.map_err(|e| e.to_string())?;
    let prefix = first[0] >> 6;
    let len = 1usize << prefix;
    let mut val = (first[0] & 0x3f) as u64;
    if len > 1 {
        let mut rest = [0u8; 7];
        r.read_exact(&mut rest[..len - 1])
            .await
            .map_err(|e| e.to_string())?;
        for &b in &rest[..len - 1] {
            val = (val << 8) | (b as u64);
        }
    }
    Ok(val)
}

fn random_padding(min_len: usize, max_len: usize) -> String {
    let span = max_len.saturating_sub(min_len).max(1);
    let mut b = [0u8; 2];
    rand::rng().fill_bytes(&mut b);
    let n = min_len + (u16::from_be_bytes(b) as usize % span);
    let mut raw = vec![0u8; n];
    rand::rng().fill_bytes(&mut raw);
    raw.into_iter()
        .map(|x| HY2_PADDING_CHARS[(x as usize) % HY2_PADDING_CHARS.len()] as char)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn qpack_decodes_static_table_and_rfc7541_huffman() {
        let huff_example: [u8; 12] = [
            0xf1, 0xe3, 0xc2, 0xe5, 0xf2, 0x3a, 0x6b, 0xa0, 0xab, 0x90, 0xf4, 0xff,
        ];
        assert_eq!(
            decode_qpack_huffman(&huff_example).unwrap(),
            b"www.example.com"
        );

        let mut section = vec![
            0x00,
            0x00,
            0xc0 | 20,
            0xc0 | 23,
            0xc0 | 25,
            0x50,
            0x80 | (huff_example.len() as u8),
        ];
        section.extend_from_slice(&huff_example);

        let decoded = decode_qpack_field_section(&section).unwrap();
        assert_eq!(
            decoded,
            vec![
                (":method".to_string(), "POST".to_string()),
                (":scheme".to_string(), "https".to_string()),
                (":status".to_string(), "200".to_string()),
                (":authority".to_string(), "www.example.com".to_string()),
            ]
        );

        assert!(decode_qpack_field_section(&[0x01, 0x00, 0x80]).is_err());
    }

    #[test]
    fn hy2_udp_datagram_fragmentation_and_reassembly_roundtrip() {
        let payload: Vec<u8> = (0..4096).map(|i| (i * 7 % 251) as u8).collect();
        let dgrams = encode_hy2_udp_datagrams(0x1234_5678, 42, "[2001:db8::1]:5353", &payload, 1100);
        assert!(dgrams.len() >= 4);

        let mut defrag = Hy2UdpDefragmenter::new();
        // Deliver out of order
        for dg in dgrams.iter().skip(1) {
            assert!(defrag.push(dg).is_none());
        }
        let (sid, addr, reassembled) = defrag.push(&dgrams[0]).expect("reassembled UDP packet");
        assert_eq!(sid, 0x1234_5678);
        assert_eq!(addr, "[2001:db8::1]:5353");
        assert_eq!(reassembled, payload);
        assert_eq!(
            parse_hy2_addr(&addr).unwrap(),
            ("2001:db8::1".to_string(), 5353)
        );
    }

    #[test]
    fn hy2_auth_token_binds_gateway_password_and_rotates_cleanly() {
        let uid = "11111111-2222-3333-4444-555555555555";
        let old_tok = compute_hy2_auth_token(uid, "old-secret-pw");
        let new_tok = compute_hy2_auth_token(uid, "new-secret-pw");
        assert_ne!(old_tok, uid);
        assert_ne!(old_tok, new_tok);
        assert_eq!(old_tok, compute_hy2_auth_token(uid, "old-secret-pw"));
    }

    fn gen_hy2_test_tls(obfs: &str) -> (LocalTLS, LocalTLS, Binding) {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let cert = rcgen::generate_simple_self_signed(vec![
            "localhost".to_string(),
            "127.0.0.1".to_string(),
        ])
        .unwrap();
        let pem = cert.cert.pem();
        let key = cert.key_pair.serialize_pem();
        let h2 = crate::model::Hysteria2 {
            password: "test-hy2-password-12345".to_string(),
            obfs: obfs.to_string(),
            ..Default::default()
        };
        let srv = LocalTLS {
            protocol: "hysteria2".to_string(),
            transport_security: "tls".to_string(),
            cert_pem: pem.clone(),
            key_pem: key,
            ca_pem: pem.clone(),
            hysteria2: h2.clone(),
            ..Default::default()
        };
        let cli = LocalTLS {
            protocol: "hysteria2".to_string(),
            transport_security: "tls".to_string(),
            ca_pem: pem,
            hysteria2: h2,
            ..Default::default()
        };
        let bind = Binding {
            id: "b-hy2-test".to_string(),
            server_id: "s1".to_string(),
            client_id: "c1".to_string(),
            uuid: "550e8400-e29b-41d4-a716-446655440000".to_string(),
            domain: "veilink.internal".to_string(),
            ..Default::default()
        };
        (srv, cli, bind)
    }

    #[tokio::test]
    async fn hy2_server_handles_multiple_concurrent_unauth_h3_requests_without_250ms_close() {
        let (srv_local, cli_local, binding) = gen_hy2_test_tls("");
        let std_udp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        std_udp.set_nonblocking(true).unwrap();
        let srv_addr = std_udp.local_addr().unwrap();
        let srv_ep = create_hy2_quic_server_endpoint(&srv_local, std_udp).unwrap();

        let srv_local_c = srv_local.clone();
        let bindings = vec![binding];
        let srv_task = tokio::spawn(async move {
            if let Ok(Some(inc)) =
                tokio::time::timeout(Duration::from_secs(5), srv_ep.accept()).await
            {
                if let Ok(Ok(conn)) =
                    tokio::time::timeout(Duration::from_secs(5), inc).await
                {
                    let _ = tokio::time::timeout(
                        Duration::from_secs(5),
                        hy2_accept_authenticated(conn, &srv_local_c, &bindings),
                    )
                    .await;
                }
            }
        });

        let cli_ep = create_quic_client_endpoint(srv_addr, &cli_local).unwrap();
        let conn = tokio::time::timeout(
            Duration::from_secs(5),
            cli_ep.connect(srv_addr, "localhost").unwrap(),
        )
        .await
        .expect("connect timeout")
        .expect("connect err");

        let _uni_ab = tokio::time::timeout(Duration::from_secs(5), init_h3_connection(&conn))
            .await
            .expect("h3 init timeout")
            .expect("h3 init err");

        async fn do_unauth_get(
            conn: &quinn::Connection,
            path: &str,
        ) -> Result<Vec<(String, String)>, String> {
            let (mut send, mut recv) = tokio::time::timeout(Duration::from_secs(5), conn.open_bi())
                .await
                .map_err(|_| format!("open_bi timeout for {path}"))?
                .map_err(|e| format!("open_bi err for {path}: {e}"))?;
            let req = encode_qpack_field_section(&[
                (":method", "GET"),
                (":scheme", "https"),
                (":authority", "localhost"),
                (":path", path),
            ]);
            tokio::time::timeout(
                Duration::from_secs(5),
                write_h3_frame(&mut send, H3_FRAME_HEADERS, &req),
            )
            .await
            .map_err(|_| format!("write headers timeout for {path}"))??;
            let _ = send.finish();

            let hdrs = tokio::time::timeout(
                Duration::from_secs(5),
                read_h3_headers_decoded(&mut recv),
            )
            .await
            .map_err(|_| format!("read headers timeout for {path}"))??;
            let body = tokio::time::timeout(Duration::from_secs(5), read_h3_data_frame(&mut recv))
                .await
                .map_err(|_| format!("read body timeout for {path}"))?
                .map_err(|e| format!("read body err for {path}: {e}"))?;
            assert!(
                body.as_ref().is_some_and(|b| !b.is_empty()),
                "expected HTML body for {path}"
            );
            Ok(hdrs)
        }

        // Send TWO concurrent unauthenticated HTTP/3 requests (`GET /` and `GET /a`)
        let (r1, r2) = tokio::join!(do_unauth_get(&conn, "/"), do_unauth_get(&conn, "/a"));
        let h1 = r1.expect("first concurrent GET / must succeed");
        let h2 = r2.expect("second concurrent GET /a must succeed");

        for (label, hdrs) in [("GET /", &h1), ("GET /a", &h2)] {
            let status = hdrs
                .iter()
                .find(|(k, _)| k == ":status")
                .map(|(_, v)| v.as_str());
            assert_eq!(status, Some("404"), "{label} must return 404");
            let date = hdrs
                .iter()
                .find(|(k, _)| k == "date")
                .map(|(_, v)| v.as_str())
                .unwrap_or("");
            assert!(
                date.ends_with(" GMT") && date.len() >= 25,
                "{label} must include valid RFC 7231 GMT date header, got {date:?}"
            );
        }

        // Wait 400ms (well past old 250ms forced CONNECTION_CLOSE!)
        tokio::time::sleep(Duration::from_millis(400)).await;
        assert!(
            conn.close_reason().is_none(),
            "HY2 masquerade server must NOT close connection at 250ms: {:?}",
            conn.close_reason()
        );

        // Send a THIRD `GET /b` request on the SAME connection!
        let h3 = do_unauth_get(&conn, "/b")
            .await
            .expect("third GET /b after 400ms on same connection must succeed");
        assert_eq!(
            h3.iter()
                .find(|(k, _)| k == ":status")
                .map(|(_, v)| v.as_str()),
            Some("404")
        );
        assert!(
            h3.iter()
                .find(|(k, _)| k == "date")
                .is_some_and(|(_, v)| v.ends_with(" GMT"))
        );

        conn.close(H3_NO_ERROR.into(), b"");
        cli_ep.close(H3_NO_ERROR.into(), b"");
        srv_task.abort();
    }

    #[tokio::test]
    async fn hy2_client_uses_zero_length_scid_and_server_disables_keepalive() {
        let (srv_local, cli_local, binding) = gen_hy2_test_tls("");
        let capture_sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let capture_addr = capture_sock.local_addr().unwrap();

        let cli_local_c = cli_local.clone();
        let dial_task = tokio::spawn(async move {
            let _ = tokio::time::timeout(
                Duration::from_millis(400),
                hy2_connect_session(capture_addr, &cli_local_c, &binding, "localhost"),
            )
            .await;
        });

        let mut pkt = [0u8; 2048];
        let (n, _) = tokio::time::timeout(Duration::from_secs(5), capture_sock.recv_from(&mut pkt))
            .await
            .expect("capture QUIC Initial timeout")
            .expect("capture recv_from");
        dial_task.abort();

        assert!(n >= 1200, "QUIC Initial datagram must be >= 1200B, got {n}");
        // RFC 9000 §17.2 Long Header: [flags:1B][version:4B][DCID Len:1B][DCID][SCID Len:1B][SCID]
        assert_ne!(pkt[0] & 0x80, 0, "first byte must be QUIC Long Header");
        assert_eq!(&pkt[1..5], &[0x00, 0x00, 0x00, 0x01], "QUIC v1 version");
        let dcid_len = pkt[5] as usize;
        assert!(6 + dcid_len < n, "valid DCID length");
        let scid_len = pkt[6 + dcid_len];
        assert_eq!(
            scid_len, 0,
            "HY2 client QUIC Initial SCID length must be 0 (0x00) matching Chrome/Hysteria2, got {scid_len}"
        );

        // Verify server transport config disables keep_alive_interval while client sets 10s!
        let srv_transport_dbg = format!("{:?}", build_quic_server_config(&srv_local).unwrap());
        assert!(
            srv_transport_dbg.contains("keep_alive_interval: None"),
            "HY2 server must NOT set keep_alive_interval: {srv_transport_dbg}"
        );
        let cli_transport_dbg = format!("{:?}", build_quic_client_config(&cli_local).unwrap());
        assert!(
            cli_transport_dbg.contains("keep_alive_interval: Some(10s)"),
            "HY2 client must set 10s keep_alive_interval: {cli_transport_dbg}"
        );
    }

    #[test]
    fn hy2_udp_unfragmented_sets_packet_id_zero_and_caps_at_1200() {
        // 1) 0-byte empty payload is rejected on encode and decode
        let empty = encode_hy2_udp_datagrams(7, 99, "1.1.1.1:53", b"", 1400);
        assert!(
            empty.is_empty(),
            "0-byte empty UDP payload must return empty vec"
        );
        let mut crafted_empty = Vec::new();
        crafted_empty.extend_from_slice(&7u32.to_be_bytes());
        crafted_empty.extend_from_slice(&0u16.to_be_bytes());
        crafted_empty.push(0);
        crafted_empty.push(1);
        append_varint(&mut crafted_empty, 10);
        crafted_empty.extend_from_slice(b"1.1.1.1:53");
        let mut defrag = Hy2UdpDefragmenter::new();
        assert!(
            defrag.push(&crafted_empty).is_none(),
            "0-byte UDP datagram payload must be ignored on decode"
        );

        // 2) Single-fragment datagram MUST set wire packet_id == 0 even when caller passes non-zero
        let single_payload = [0xabu8; 512];
        let single = encode_hy2_udp_datagrams(7, 42, "1.1.1.1:53", &single_payload, 1450);
        assert_eq!(single.len(), 1);
        assert!(single[0].len() <= 1200);
        let wire_pkt_id = u16::from_be_bytes([single[0][4], single[0][5]]);
        assert_eq!(
            wire_pkt_id, 0,
            "unfragmented HY2 UDP datagram must have packet_id == 0 on wire, got {wire_pkt_id}"
        );
        assert_eq!(single[0][6], 0);
        assert_eq!(single[0][7], 1);

        // 3) Multi-fragment datagram MUST generate non-zero packet_id (even if caller passed 0)
        //    and cap EVERY fragment frame at <= 1200 bytes (even if caller passed max_dgram_size=1450)
        let multi_payload: Vec<u8> = (0..3200).map(|i| (i % 251) as u8).collect();
        let frags = encode_hy2_udp_datagrams(9, 0, "dns.google:853", &multi_payload, 1450);
        assert!(frags.len() >= 3);
        let frag_pkt_id = u16::from_be_bytes([frags[0][4], frags[0][5]]);
        assert_ne!(
            frag_pkt_id, 0,
            "fragmented HY2 UDP datagrams must use non-zero packet_id"
        );
        for f in &frags {
            assert!(
                f.len() <= 1200,
                "every HY2 UDP datagram frame must be <= 1200 bytes, got {}",
                f.len()
            );
            assert_eq!(u16::from_be_bytes([f[4], f[5]]), frag_pkt_id);
        }
        for f in frags.iter().take(frags.len() - 1) {
            assert!(defrag.push(f).is_none());
        }
        let (sid, addr, out) = defrag.push(frags.last().unwrap()).expect("reassembled");
        assert_eq!(sid, 9);
        assert_eq!(addr, "dns.google:853");
        assert_eq!(out, multi_payload);
    }

    #[tokio::test]
    async fn hy2_salamander_obfs_roundtrips_with_upstream_blake2b_vector() {
        use tokio::io::AsyncWriteExt;

        // 1) Exact byte-for-byte check against upstream Go `blake2b.Sum256(psk || salt)` vector
        let psk = b"salamander-secret-psk";
        let salt: [u8; 8] = [0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef];
        let pt = b"QUIC-Initial-Payload-Test-Vector-36B!";
        let expected_wire = hex::decode(
            "0123456789abcdef2f624aefc17665a4815bf4a4694ac55decb1fe0e06a39f0d0618a5cd9ed5028b530435eecd",
        )
        .unwrap();

        let wire = salamander_obfuscate_with_salt(psk, &salt, pt);
        assert_eq!(
            wire, expected_wire,
            "Salamander XOR must match upstream BLAKE2b-256(psk || salt) byte-for-byte"
        );
        let recovered = salamander_deobfuscate(psk, &wire).expect("deobfuscate valid packet");
        assert_eq!(recovered, pt);
        assert!(
            salamander_deobfuscate(psk, &salt).is_none(),
            "<= 8B packet without payload must be rejected"
        );

        // 2) Live local HY2 TCP + UDP roundtrip over Salamander-obfuscated QUIC sockets
        let (srv_local, cli_local, binding) = gen_hy2_test_tls("salamander-secret-psk");
        let std_udp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        std_udp.set_nonblocking(true).unwrap();
        let srv_addr = std_udp.local_addr().unwrap();
        let srv_ep = create_hy2_quic_server_endpoint(&srv_local, std_udp).unwrap();

        let srv_local_c = srv_local.clone();
        let bindings = vec![binding.clone()];
        let srv_handle = tokio::spawn(async move {
            let inc = tokio::time::timeout(Duration::from_secs(5), srv_ep.accept())
                .await
                .expect("accept timeout")
                .expect("endpoint open");
            let conn = tokio::time::timeout(Duration::from_secs(5), inc)
                .await
                .expect("handshake timeout")
                .expect("handshake ok");
            let sess = tokio::time::timeout(
                Duration::from_secs(5),
                hy2_accept_authenticated(conn, &srv_local_c, &bindings),
            )
            .await
            .expect("auth timeout")
            .expect("auth ok");

            // Echo 1 TCP stream and 1 UDP datagram simultaneously
            let sess_tcp = sess.clone();
            let tcp_job = tokio::spawn(async move {
                let (mut stream, _host, port) = tokio::time::timeout(
                    Duration::from_secs(5),
                    hy2_accept_tcp_stream(&sess_tcp),
                )
                .await
                .expect("accept_tcp timeout")
                .expect("accept_tcp ok");
                assert_eq!(port, 8443);
                let mut buf = [0u8; 22];
                tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut buf))
                    .await
                    .unwrap()
                    .unwrap();
                tokio::time::timeout(Duration::from_secs(5), stream.write_all(&buf))
                    .await
                    .unwrap()
                    .unwrap();
            });

            let dg = tokio::time::timeout(Duration::from_secs(5), sess.conn.read_datagram())
                .await
                .expect("srv read_datagram timeout")
                .expect("srv read_datagram ok");
            let mut defrag = Hy2UdpDefragmenter::new();
            let (sid, addr, payload) = defrag.push(&dg).expect("decode client dgram");
            for out in encode_hy2_udp_datagrams(sid, 0, &addr, &payload, 1200) {
                sess.conn.send_datagram(out).unwrap();
            }
            tokio::time::timeout(Duration::from_secs(5), tcp_job)
                .await
                .unwrap()
                .unwrap();
            sess
        });

        let cli_sess = tokio::time::timeout(
            Duration::from_secs(5),
            hy2_connect_session(srv_addr, &cli_local, &binding, "localhost"),
        )
        .await
        .expect("hy2_connect_session timeout")
        .expect("hy2_connect_session ok");

        let mut tcp = tokio::time::timeout(
            Duration::from_secs(5),
            cli_sess.open_tcp_stream(&binding.domain, 8443),
        )
        .await
        .expect("open_tcp timeout")
        .expect("open_tcp ok");
        tokio::time::timeout(
            Duration::from_secs(5),
            tcp.write_all(b"salamander-tcp-payload"),
        )
        .await
        .unwrap()
        .unwrap();
        let mut echoed_tcp = [0u8; 22];
        tokio::time::timeout(Duration::from_secs(5), tcp.read_exact(&mut echoed_tcp))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&echoed_tcp, b"salamander-tcp-payload");

        for out in encode_hy2_udp_datagrams(77, 0, "1.1.1.1:53", b"salamander-udp-ping", 1200) {
            cli_sess.conn.send_datagram(out).unwrap();
        }
        let reply_dg =
            tokio::time::timeout(Duration::from_secs(5), cli_sess.conn.read_datagram())
                .await
                .expect("cli read_datagram timeout")
                .expect("cli read_datagram ok");
        let mut cli_defrag = Hy2UdpDefragmenter::new();
        let (rsid, raddr, rpayload) = cli_defrag.push(&reply_dg).expect("decode srv dgram");
        assert_eq!(rsid, 77);
        assert_eq!(raddr, "1.1.1.1:53");
        assert_eq!(rpayload, b"salamander-udp-ping");

        let _srv_sess = tokio::time::timeout(Duration::from_secs(5), srv_handle)
            .await
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn hy2_cc_rx_negotiates_brutal_bandwidth_and_padded_tcp_response() {
        // Verify password-only JSON serialization omits default optional fields 100% compatibly
        let legacy = crate::model::Hysteria2 {
            password: "pw-only".to_string(),
            ..Default::default()
        };
        assert_eq!(
            serde_json::to_string(&legacy).unwrap(),
            "{\"password\":\"pw-only\"}"
        );

        let (mut srv_local, mut cli_local, binding) = gen_hy2_test_tls("");
        // Server: up (client->server Rx cap) = 100 Mbps, down (server->client Tx cap) = 200 Mbps
        srv_local.hysteria2.up_mbps = 100;
        srv_local.hysteria2.down_mbps = 200;
        // Client: up (client->server Tx cap) = 80 Mbps, down (server->client Rx cap) = 300 Mbps
        cli_local.hysteria2.up_mbps = 80;
        cli_local.hysteria2.down_mbps = 300;

        let std_udp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        std_udp.set_nonblocking(true).unwrap();
        let srv_addr = std_udp.local_addr().unwrap();
        let srv_ep = create_hy2_quic_server_endpoint(&srv_local, std_udp).unwrap();

        let srv_local_c = srv_local.clone();
        let bindings = vec![binding.clone()];
        let srv_handle = tokio::spawn(async move {
            let inc = tokio::time::timeout(Duration::from_secs(5), srv_ep.accept())
                .await
                .unwrap()
                .unwrap();
            let conn = tokio::time::timeout(Duration::from_secs(5), inc)
                .await
                .unwrap()
                .unwrap();
            let sess = tokio::time::timeout(
                Duration::from_secs(5),
                hy2_accept_authenticated(conn, &srv_local_c, &bindings),
            )
            .await
            .unwrap()
            .unwrap();
            let (_stream, _h, _p) =
                tokio::time::timeout(Duration::from_secs(5), hy2_accept_tcp_stream(&sess))
                    .await
                    .unwrap()
                    .unwrap();
            sess
        });

        let cli_sess = tokio::time::timeout(
            Duration::from_secs(5),
            hy2_connect_session(srv_addr, &cli_local, &binding, "localhost"),
        )
        .await
        .unwrap()
        .unwrap();

        // Raw 0x401 stream check: verify server writes `"Connected"` + [128, 1024) random padding
        let (mut raw_send, mut raw_recv) =
            tokio::time::timeout(Duration::from_secs(5), cli_sess.conn.open_bi())
                .await
                .unwrap()
                .unwrap();
        let addr = format_hy2_addr(&binding.domain, 443);
        let mut req = Vec::new();
        append_varint(&mut req, HY2_FRAME_TCP_REQUEST);
        append_varint(&mut req, addr.len() as u64);
        req.extend_from_slice(addr.as_bytes());
        append_varint(&mut req, 8);
        req.extend_from_slice(b"12345678");
        tokio::time::timeout(Duration::from_secs(5), raw_send.write_all(&req))
            .await
            .unwrap()
            .unwrap();

        let mut st_byte = [0u8; 1];
        tokio::time::timeout(Duration::from_secs(5), raw_recv.read_exact(&mut st_byte))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(st_byte[0], 0x00);
        let msg_len = tokio::time::timeout(Duration::from_secs(5), read_varint(&mut raw_recv))
            .await
            .unwrap()
            .unwrap() as usize;
        let mut msg = vec![0u8; msg_len];
        tokio::time::timeout(Duration::from_secs(5), raw_recv.read_exact(&mut msg))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(msg, b"Connected");
        let pad_len = tokio::time::timeout(Duration::from_secs(5), read_varint(&mut raw_recv))
            .await
            .unwrap()
            .unwrap() as usize;
        assert!(
            (128..1024).contains(&pad_len),
            "TCPResponse OK padding must be in [128, 1024), got {pad_len}"
        );

        let srv_sess = tokio::time::timeout(Duration::from_secs(5), srv_handle)
            .await
            .unwrap()
            .unwrap();

        // Client Tx Brutal rate == min(server_rx=100Mbps, client_tx=80Mbps) == 80 Mbps (10_000_000 B/s)
        let cli_cc = cli_sess
            .conn
            .congestion_state()
            .into_any()
            .downcast::<super::super::quic_cc::Hy2CongestionController>()
            .expect("client Hy2CongestionController");
        assert_eq!(cli_cc.brutal_rate_handle().load(Ordering::Relaxed), 10_000_000);

        // Server Tx Brutal rate == min(client_rx=300Mbps, server_tx=200Mbps) == 200 Mbps (25_000_000 B/s)
        let srv_cc = srv_sess
            .conn
            .congestion_state()
            .into_any()
            .downcast::<super::super::quic_cc::Hy2CongestionController>()
            .expect("server Hy2CongestionController");
        assert_eq!(srv_cc.brutal_rate_handle().load(Ordering::Relaxed), 25_000_000);
    }

    #[test]
    fn hy2_salamander_max_receive_segments_handles_linux_gro_and_1464b_mtu() {
        use quinn::AsyncUdpSocket;
        use std::collections::VecDeque;
        use std::task::{RawWaker, RawWakerVTable, Waker};

        #[derive(Debug)]
        struct DummyPoller;
        impl quinn::UdpPoller for DummyPoller {
            fn poll_writable(self: Pin<&mut Self>, _cx: &mut Context) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }

        #[derive(Debug)]
        struct MockGroSocket {
            gro_segments: usize,
            rx_queue: parking_lot::Mutex<VecDeque<(Vec<u8>, usize)>>,
        }

        impl quinn::AsyncUdpSocket for MockGroSocket {
            fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn quinn::UdpPoller>> {
                Box::pin(DummyPoller)
            }
            fn try_send(&self, _transmit: &quinn::udp::Transmit) -> io::Result<()> {
                Ok(())
            }
            fn poll_recv(
                &self,
                _cx: &mut Context,
                bufs: &mut [IoSliceMut<'_>],
                meta: &mut [quinn::udp::RecvMeta],
            ) -> Poll<io::Result<usize>> {
                let Some((wire, wire_stride)) = self.rx_queue.lock().pop_front() else {
                    return Poll::Pending;
                };
                // Simulate kernel `recvmsg` (`MSG_TRUNC` behavior): truncates into caller's `IoSliceMut` capacity!
                let copy_len = wire.len().min(bufs[0].len());
                bufs[0][..copy_len].copy_from_slice(&wire[..copy_len]);
                meta[0] = quinn::udp::RecvMeta {
                    addr: "127.0.0.1:4433".parse().unwrap(),
                    len: copy_len,
                    stride: wire_stride.min(copy_len),
                    ecn: None,
                    dst_ip: None,
                };
                Poll::Ready(Ok(1))
            }
            fn local_addr(&self) -> io::Result<SocketAddr> {
                Ok("127.0.0.1:0".parse().unwrap())
            }
            fn max_receive_segments(&self) -> usize {
                self.gro_segments
            }
        }

        fn noop_waker() -> Waker {
            fn clone(_: *const ()) -> RawWaker {
                RawWaker::new(std::ptr::null(), &VTABLE)
            }
            fn noop(_: *const ()) {}
            static VTABLE: RawWakerVTable = RawWakerVTable::new(clone, noop, noop, noop);
            unsafe { Waker::from_raw(RawWaker::new(std::ptr::null(), &VTABLE)) }
        }

        let psk = b"linux-gro-salamander-psk";

        // 1) Linux GRO (`gro_segments = 64`): 3 coalesced segments of 1200B plaintext (1208B wire, total 3624B)
        let inner_linux = Arc::new(MockGroSocket {
            gro_segments: 64,
            rx_queue: parking_lot::Mutex::new(VecDeque::new()),
        });
        let sal_linux = SalamanderUdpSocket::new(inner_linux.clone(), psk).unwrap();
        assert_eq!(
            sal_linux.max_receive_segments(),
            65,
            "SalamanderUdpSocket must add +1 segment headroom over inner GRO segments"
        );

        let mut expected_gro_plain = Vec::with_capacity(3600);
        let mut wire_gro = Vec::with_capacity(3624);
        for seg_idx in 0..3u8 {
            let plain: Vec<u8> = (0..1200).map(|i| (i as u8) ^ seg_idx).collect();
            let salt = [seg_idx + 1; 8];
            wire_gro.extend_from_slice(&salamander_obfuscate_with_salt(psk, &salt, &plain));
            expected_gro_plain.extend_from_slice(&plain);
        }
        assert_eq!(wire_gro.len(), 3624);
        inner_linux.rx_queue.lock().push_back((wire_gro, 1208));

        // Allocate the exact buffer size `quinn::Endpoint` `RecvState::new` allocates: `1464 * max_receive_segments()`
        let mut quinn_buf = vec![0u8; 1464 * sal_linux.max_receive_segments()];
        let mut slices = [IoSliceMut::new(&mut quinn_buf)];
        let mut meta = [quinn::udp::RecvMeta::default()];
        let waker = noop_waker();
        let mut cx = Context::from_waker(&waker);
        let Poll::Ready(Ok(cnt)) = sal_linux.poll_recv(&mut cx, &mut slices, &mut meta) else {
            panic!("expected Poll::Ready on GRO batch");
        };
        assert_eq!(cnt, 1);
        assert_eq!(meta[0].len, 3600);
        assert_eq!(meta[0].stride, 1200);
        assert_eq!(&slices[0][..3600], &expected_gro_plain[..]);

        // 2) Single-segment platform (`gro_segments = 1`): 1464B plaintext -> 1472B wire packet
        let inner_single = Arc::new(MockGroSocket {
            gro_segments: 1,
            rx_queue: parking_lot::Mutex::new(VecDeque::new()),
        });
        let sal_single = SalamanderUdpSocket::new(inner_single.clone(), psk).unwrap();
        assert_eq!(sal_single.max_receive_segments(), 2);

        let mtu_plain: Vec<u8> = (0..1464).map(|i| (i * 3 % 251) as u8).collect();
        let mtu_wire = salamander_obfuscate_with_salt(psk, &[0x42; 8], &mtu_plain);
        assert_eq!(mtu_wire.len(), 1472);
        inner_single.rx_queue.lock().push_back((mtu_wire, 1472));

        let mut single_buf = vec![0u8; 1464 * sal_single.max_receive_segments()];
        let mut single_slices = [IoSliceMut::new(&mut single_buf)];
        let mut single_meta = [quinn::udp::RecvMeta::default()];
        let Poll::Ready(Ok(cnt2)) =
            sal_single.poll_recv(&mut cx, &mut single_slices, &mut single_meta)
        else {
            panic!("expected Poll::Ready on 1472B wire packet");
        };
        assert_eq!(cnt2, 1);
        assert_eq!(single_meta[0].len, 1464);
        assert_eq!(single_meta[0].stride, 1464);
        assert_eq!(&single_slices[0][..1464], &mtu_plain[..]);
    }

    #[tokio::test]
    async fn hy2_uni_stream_drain_caps_at_64kib_and_cancelled_accept_aborts_loop_and_keep_holds_session() {
        let (srv_local, cli_local, binding) = gen_hy2_test_tls("");
        let std_udp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        std_udp.set_nonblocking(true).unwrap();
        let srv_addr = std_udp.local_addr().unwrap();
        let srv_ep = create_hy2_quic_server_endpoint(&srv_local, std_udp).unwrap();

        // Part A: Cancelling `hy2_accept_authenticated` before auth completes MUST abort `loop_jh`
        let srv_local_a = srv_local.clone();
        let bindings_a = vec![binding.clone()];
        let srv_ep_a = srv_ep.clone();
        let srv_cancel_task = tokio::spawn(async move {
            let inc = tokio::time::timeout(Duration::from_secs(5), srv_ep_a.accept())
                .await
                .unwrap()
                .unwrap();
            let conn = tokio::time::timeout(Duration::from_secs(5), inc)
                .await
                .unwrap()
                .unwrap();
            // Cancel `hy2_accept_authenticated` after 60ms without closing `conn`
            let _ = tokio::time::timeout(
                Duration::from_millis(60),
                hy2_accept_authenticated(conn.clone(), &srv_local_a, &bindings_a),
            )
            .await;
            conn
        });

        let cli_ep_a = create_quic_client_endpoint(srv_addr, &cli_local).unwrap();
        let cli_conn_a = tokio::time::timeout(
            Duration::from_secs(5),
            cli_ep_a.connect(srv_addr, "localhost").unwrap(),
        )
        .await
        .unwrap()
        .unwrap();
        let _srv_conn_held = tokio::time::timeout(Duration::from_secs(5), srv_cancel_task)
            .await
            .unwrap()
            .unwrap();
        tokio::time::sleep(Duration::from_millis(20)).await;

        let (mut s_probe, mut r_probe) =
            tokio::time::timeout(Duration::from_secs(5), cli_conn_a.open_bi())
                .await
                .unwrap()
                .unwrap();
        let req = encode_qpack_field_section(&[
            (":method", "GET"),
            (":scheme", "https"),
            (":authority", "localhost"),
            (":path", "/after-cancel"),
        ]);
        tokio::time::timeout(
            Duration::from_secs(5),
            write_h3_frame(&mut s_probe, H3_FRAME_HEADERS, &req),
        )
        .await
        .unwrap()
        .unwrap();
        let _ = s_probe.finish();
        assert!(
            tokio::time::timeout(
                Duration::from_millis(150),
                read_h3_headers_decoded(&mut r_probe),
            )
            .await
            .is_err(),
            "dropping hy2_accept_authenticated future must abort its background accept_bi loop"
        );
        cli_conn_a.close(H3_NO_ERROR.into(), b"");
        cli_ep_a.close(H3_NO_ERROR.into(), b"");

        // Part B: 64 KiB uni-stream drain cap (`STOP_SENDING`) + `QuicBidiStream` `keep` holding `Hy2ServerSession`
        let srv_local_b = srv_local.clone();
        let bindings_b = vec![binding.clone()];
        let (s1_ready_tx, s1_ready_rx) = tokio::sync::oneshot::channel();
        let srv_task_b = tokio::spawn(async move {
            let inc = tokio::time::timeout(Duration::from_secs(5), srv_ep.accept())
                .await
                .unwrap()
                .unwrap();
            let conn = tokio::time::timeout(Duration::from_secs(5), inc)
                .await
                .unwrap()
                .unwrap();
            let sess = tokio::time::timeout(
                Duration::from_secs(5),
                hy2_accept_authenticated(conn, &srv_local_b, &bindings_b),
            )
            .await
            .unwrap()
            .unwrap();
            let (s1, _, _) =
                tokio::time::timeout(Duration::from_secs(5), hy2_accept_tcp_stream(&sess))
                    .await
                    .unwrap()
                    .unwrap();
            // Drop `sess` while holding ONLY `s1`: `s1` MUST keep `Hy2ServerSession` (`_loop_guard`) alive!
            drop(sess);
            let _ = s1_ready_tx.send(());
            tokio::time::sleep(Duration::from_millis(300)).await;
            drop(s1);
        });

        let cli_sess = tokio::time::timeout(
            Duration::from_secs(5),
            hy2_connect_session(srv_addr, &cli_local, &binding, "localhost"),
        )
        .await
        .unwrap()
        .unwrap();

        // Stream > 64 KiB on a rogue unidirectional stream -> server MUST send STOP_SENDING(H3_NO_ERROR)
        let mut rogue_uni =
            tokio::time::timeout(Duration::from_secs(5), cli_sess.conn.open_uni())
                .await
                .unwrap()
                .unwrap();
        let big_chunk = vec![0x55u8; 128 * 1024];
        let _ = tokio::time::timeout(Duration::from_secs(5), rogue_uni.write_all(&big_chunk)).await;
        let stop_code = tokio::time::timeout(Duration::from_secs(5), rogue_uni.stopped())
            .await
            .expect("server must send STOP_SENDING after 64 KiB uni drain cap")
            .expect("stopped() ok");
        assert_eq!(
            stop_code,
            Some(H3_NO_ERROR.into()),
            "uni-stream drain cap must stop stream with H3_NO_ERROR"
        );

        let _c1 = tokio::time::timeout(
            Duration::from_secs(5),
            cli_sess.open_tcp_stream(&binding.domain, 80),
        )
        .await
        .unwrap()
        .unwrap();
        tokio::time::timeout(Duration::from_secs(5), s1_ready_rx)
            .await
            .unwrap()
            .unwrap();

        // Even though server dropped its `Arc<Hy2ServerSession>`, `s1` keeps `_loop_guard` alive,
        // so opening a second TCP stream still receives its `"Connected"` handshake response!
        let _c2 = tokio::time::timeout(
            Duration::from_secs(5),
            cli_sess.open_tcp_stream(&binding.domain, 443),
        )
        .await
        .expect("second open_tcp_stream timeout — s1 failed to keep Hy2ServerSession loop alive")
        .expect("second open_tcp_stream must succeed while s1 is alive");

        let _ = tokio::time::timeout(Duration::from_secs(5), srv_task_b).await;
    }

    #[tokio::test]
    async fn hy2_auth_write_failure_rolls_back_and_tsubasa_rejects_hy2_fields() {
        // 1) Tsubasa config with non-default Hysteria2 field (`obfs` without `password`) MUST be rejected
        let bad_tsubasa = LocalTLS {
            protocol: "tsubasa".to_string(),
            tsubasa: crate::model::Tsubasa {
                password: "tsubasa-valid-password-0123456789".to_string(),
                look: "obfs".to_string(),
                ..Default::default()
            },
            hysteria2: crate::model::Hysteria2 {
                obfs: "sneaky-hy2-obfs".to_string(),
                ..Default::default()
            },
            ..Default::default()
        };
        let err = crate::tunnel::check_bootstrap("client", &bad_tsubasa)
            .expect_err("tsubasa must reject non-default hysteria2 settings");
        assert!(
            err.contains("Hysteria2 and Tsubasa cannot both be set"),
            "unexpected error: {err}"
        );

        // 2) If writing `233` response fails on `/auth` stream #1 (client sent STOP_SENDING),
        //    server MUST roll back `auth_done` & `authenticated_binding` so `/auth` stream #2 succeeds!
        let (srv_local, cli_local, binding) = gen_hy2_test_tls("");
        let std_udp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        std_udp.set_nonblocking(true).unwrap();
        let srv_addr = std_udp.local_addr().unwrap();
        let srv_ep = create_hy2_quic_server_endpoint(&srv_local, std_udp).unwrap();

        let srv_local_c = srv_local.clone();
        let bindings = vec![binding.clone()];
        let srv_auth_jh = tokio::spawn(async move {
            let inc = tokio::time::timeout(Duration::from_secs(5), srv_ep.accept())
                .await
                .unwrap()
                .unwrap();
            let conn = tokio::time::timeout(Duration::from_secs(5), inc)
                .await
                .unwrap()
                .unwrap();
            tokio::time::timeout(
                Duration::from_secs(5),
                hy2_accept_authenticated(conn, &srv_local_c, &bindings),
            )
            .await
            .expect("hy2_accept_authenticated must not wedge after aborted first /auth stream")
            .expect("hy2_accept_authenticated must succeed on retry /auth stream")
        });

        let cli_ep = create_quic_client_endpoint(srv_addr, &cli_local).unwrap();
        let conn = tokio::time::timeout(
            Duration::from_secs(5),
            cli_ep.connect(srv_addr, "localhost").unwrap(),
        )
        .await
        .unwrap()
        .unwrap();
        let _uni_ab = tokio::time::timeout(Duration::from_secs(5), init_h3_connection(&conn))
            .await
            .unwrap()
            .unwrap();

        let auth_hdr = compute_hy2_auth_token(&binding.uuid, &cli_local.hysteria2.password);
        let req_headers = encode_qpack_field_section(&[
            (":method", "POST"),
            (":scheme", "https"),
            (":path", "/auth"),
            (":authority", "hysteria"),
            ("hysteria-auth", &auth_hdr),
            ("hysteria-cc-rx", "0"),
            ("hysteria-rev", "1"),
        ]);

        // Attempt #1: open stream, write 1 byte to materialize stream at peer, send STOP_SENDING
        // on our recv half so server's SendStream is already stopped, wait 30ms, then finish writing `/auth`!
        let (mut s1, mut r1) = tokio::time::timeout(Duration::from_secs(5), conn.open_bi())
            .await
            .unwrap()
            .unwrap();
        let mut framed = Vec::new();
        append_varint(&mut framed, H3_FRAME_HEADERS);
        append_varint(&mut framed, req_headers.len() as u64);
        framed.extend_from_slice(&req_headers);
        tokio::time::timeout(Duration::from_secs(5), s1.write_all(&framed[..1]))
            .await
            .unwrap()
            .unwrap();
        let _ = r1.stop(H3_REQUEST_CANCELLED.into());
        tokio::time::sleep(Duration::from_millis(40)).await;
        tokio::time::timeout(Duration::from_secs(5), s1.write_all(&framed[1..]))
            .await
            .unwrap()
            .unwrap();
        let _ = s1.finish();
        tokio::time::sleep(Duration::from_millis(40)).await;

        // Attempt #2: normal `/auth` on the SAME connection MUST authenticate and resolve `hy2_accept_authenticated`!
        let (mut s2, mut r2) = tokio::time::timeout(Duration::from_secs(5), conn.open_bi())
            .await
            .unwrap()
            .unwrap();
        tokio::time::timeout(Duration::from_secs(5), s2.write_all(&framed))
            .await
            .unwrap()
            .unwrap();
        let _ = s2.finish();
        let resp2 = tokio::time::timeout(Duration::from_secs(5), read_h3_headers_decoded(&mut r2))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            resp2
                .iter()
                .find(|(k, _)| k == ":status")
                .map(|(_, v)| v.as_str()),
            Some("233")
        );

        let srv_sess = tokio::time::timeout(Duration::from_secs(5), srv_auth_jh)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(srv_sess.binding.id, binding.id);

        conn.close(H3_NO_ERROR.into(), b"");
        cli_ep.close(H3_NO_ERROR.into(), b"");
    }
}

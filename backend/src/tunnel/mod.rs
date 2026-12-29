#![allow(clippy::type_complexity, clippy::large_enum_variant)]

use std::collections::{HashMap, HashSet, VecDeque};
use std::future::Future as _;
use std::io::{BufReader, Cursor};
use std::net::{IpAddr, SocketAddr, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine as _;
use fips204::ml_dsa_65;
use fips204::traits::{KeyGen, SerDes};
use ml_kem::{DecapsulationKey, EncapsulationKey, KeyExport, MlKem768};
use rand::RngCore;
use regex::Regex;
use rustls::pki_types::ServerName;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, watch};
use x25519_dalek::{PublicKey as X25519Public, StaticSecret};

pub mod hysteria2;
pub mod mux_proto;
pub mod quic_cc;
pub mod reality;
pub mod reality_hello;
pub mod tsubasa;
pub mod vision;
pub mod vless_enc;
pub mod xhttp;

pub trait AsyncStream: AsyncRead + AsyncWrite + Unpin + Send + 'static {
    fn stream_type_id(&self) -> std::any::TypeId {
        std::any::TypeId::of::<Self>()
    }
    fn into_any(self: Box<Self>) -> Box<dyn std::any::Any + Send>;
}

impl<T: AsyncRead + AsyncWrite + Unpin + Send + 'static> AsyncStream for T {
    fn into_any(self: Box<Self>) -> Box<dyn std::any::Any + Send> {
        self
    }
}

pub type BoxStream = Box<dyn AsyncStream>;
pub type BoxRead = Box<dyn AsyncRead + Unpin + Send>;
pub type BoxWrite = Box<dyn AsyncWrite + Unpin + Send>;

pub(crate) fn split_box_stream(stream: BoxStream) -> (BoxRead, BoxWrite) {
    use std::any::TypeId;
    let tid = (*stream).stream_type_id();
    if tid == TypeId::of::<TcpStream>() {
        let s = *stream.into_any().downcast::<TcpStream>().unwrap();
        let (r, w) = s.into_split();
        return (Box::new(r), Box::new(w));
    }
    if tid == TypeId::of::<hysteria2::QuicBidiStream>() {
        let s = *stream
            .into_any()
            .downcast::<hysteria2::QuicBidiStream>()
            .unwrap();
        let (r, w) = s.into_split();
        return (Box::new(r), Box::new(w));
    }
    if tid == TypeId::of::<hysteria2::H3BodyStream>() {
        let s = *stream
            .into_any()
            .downcast::<hysteria2::H3BodyStream>()
            .unwrap();
        let (r, w) = s.into_split();
        return (Box::new(r), Box::new(w));
    }
    if tid == TypeId::of::<mux_proto::SmuxSubStream>() {
        let s = *stream
            .into_any()
            .downcast::<mux_proto::SmuxSubStream>()
            .unwrap();
        let (r, w) = s.into_split();
        return (Box::new(r), Box::new(w));
    }
    if tid == TypeId::of::<mux_proto::H2DirectStream>() {
        let s = *stream
            .into_any()
            .downcast::<mux_proto::H2DirectStream>()
            .unwrap();
        let (r, w) = s.into_split();
        return (Box::new(r), Box::new(w));
    }
    if tid == TypeId::of::<mux_proto::DeferredSingMuxStream>() {
        let s = *stream
            .into_any()
            .downcast::<mux_proto::DeferredSingMuxStream>()
            .unwrap();
        let (r, w) = s.into_split();
        return (Box::new(r), Box::new(w));
    }
    if tid == TypeId::of::<reality::RealityTlsStream<TcpStream>>() {
        let s = *stream
            .into_any()
            .downcast::<reality::RealityTlsStream<TcpStream>>()
            .unwrap();
        let (r, w) = s.into_split_tcp();
        return (Box::new(r), Box::new(w));
    }
    if tid == TypeId::of::<vless_enc::VlessEncStream>() {
        let s = *stream
            .into_any()
            .downcast::<vless_enc::VlessEncStream>()
            .unwrap();
        let (r, w) = s.into_split();
        return (Box::new(r), Box::new(w));
    }
    if tid == TypeId::of::<DeferredVlessRespStream>() {
        let s = *stream
            .into_any()
            .downcast::<DeferredVlessRespStream>()
            .unwrap();
        let (r, w) = s.into_split();
        return (Box::new(r), Box::new(w));
    }
    if tid == TypeId::of::<xhttp::PrefixedStream>() {
        let s = *stream
            .into_any()
            .downcast::<xhttp::PrefixedStream>()
            .unwrap();
        let (r, w) = s.into_split();
        return (Box::new(r), Box::new(w));
    }
    if tid == TypeId::of::<tsubasa::stream::TsubasaBidiStream>() {
        let s = *stream
            .into_any()
            .downcast::<tsubasa::stream::TsubasaBidiStream>()
            .unwrap();
        let (r, w) = s.into_split();
        return (Box::new(r), Box::new(w));
    }
    let (rd, wr) = tokio::io::split(stream);
    (Box::new(rd), Box::new(wr))
}

fn split_tunnel_stream(stream: BoxStream) -> (BoxRead, BoxWrite) {
    let (rd, wr) = split_box_stream(stream);
    (
        Box::new(tokio::io::BufReader::with_capacity(65536, rd)),
        wr,
    )
}

use crate::logring::Ring;
use crate::model::{
    self, bandwidth_bytes, Binding, ConnectEndpoint, Hysteria2, LocalTLS, Mapping, Node, Reality,
    Snapshot, Tsubasa, TunnelEntry, DEFAULT_TUNNEL_ID, MAX_SERVER_TUNNELS, XHTTP,
};

type TunnelLogger = Option<(Arc<Ring>, String, String)>;

fn log_tunnel(logger: &TunnelLogger, level: &str, msg: String) {
    if let Some((ref ring, ref node_id, _)) = logger {
        ring.push_entry("node", node_id, level, msg);
    }
}

pub const FRAME_OPEN: u8 = 1;
pub const FRAME_DATA: u8 = 2;
pub const FRAME_HALF: u8 = 3;
pub const FRAME_RESET: u8 = 4;
pub const FRAME_PING: u8 = 5;
pub const FRAME_PONG: u8 = 6;
pub const FRAME_DIAL_APP: u8 = 7;
pub const FRAME_DIAL_MUX: u8 = 8;

pub const MAX_PAYLOAD: usize = 32 << 10;
pub const MAX_STREAMS: usize = 512;
const STREAM_CHAN_CAP: usize = 256;
const SESSION_DATA_CHAN_CAP: usize = 256;
const SESSION_CTRL_CHAN_CAP: usize = 2048;
const MAX_BINDING_SESSIONS: usize = 64;
const PING_SUSPECT_MS: u64 = 1_500;
const OPPORTUNISTIC_PING_IDLE_MS: u64 = 1_000;
const SESSION_FRESH_RX_MS: u64 = 18_000;
const SESSION_READ_TIMEOUT: Duration = Duration::from_secs(45);
const SESSION_READ_TIMEOUT_MS: u64 = 45_000;
const SESSION_STALE_RX_MS: u64 = 50_000;
const SESSION_WRITE_SLICE: Duration = Duration::from_secs(10);
const STREAM_OPEN_IDLE_MS: u64 = 86_400_000;
const STREAM_HALF_CLOSE_IDLE_MS: u64 = 600_000;
const STREAM_SOCKET_WRITE_TIMEOUT: Duration = Duration::from_secs(120);
const DEMUX_SINGLE_SEND_TIMEOUT: Duration = Duration::from_secs(3);
const DEMUX_MULTI_SEND_TIMEOUT: Duration = Duration::from_millis(50);
const DNS_CACHE_TTL: Duration = Duration::from_secs(60);
const MAX_DNS_CACHE_ENTRIES: usize = 1024;
const FRAME_HDR_LEN: usize = 7;
const OPTIMAL_DATA_CHUNK: usize = (16 << 10) - FRAME_HDR_LEN;

const FLOW_VISION: &str = "xtls-rprx-vision";
const VLESS_SCHEME: &str = "mlkem768x25519plus";
const VLESS_PLAIN: &str = "none";
const XHTTP_MAX_DATA_CHUNKS: usize = 32;
const WARM_DATA_WINDOW_MS: u64 = 8_000;
const HY2_SOFT_STREAMS_PER_CONN: usize = 8;
const STANDBY_POOL_TARGET: usize = 6;
const STANDBY_SERVER_MAX_AGE_MS: u64 = 60_000;
const STANDBY_HOT_WINDOW_MS: u64 = 300_000;

fn sample_ping_interval() -> Duration {
    let mut b = [0u8; 2];
    rand::rng().fill_bytes(&mut b);
    Duration::from_millis(6_500 + (u16::from_le_bytes(b) as u64 % 5_001))
}

fn random_ping_padding() -> Vec<u8> {
    let mut hdr = [0u8; 2];
    rand::rng().fill_bytes(&mut hdr);
    let pad_len = 16 + (hdr[0] as usize % 81);
    let mut pad = vec![0u8; pad_len];
    rand::rng().fill_bytes(&mut pad);
    pad
}

pub(crate) fn mono_now_ms() -> u64 {
    static EPOCH: OnceLock<std::time::Instant> = OnceLock::new();
    60_000
        + EPOCH
        .get_or_init(std::time::Instant::now)
        .elapsed()
        .as_millis() as u64
}

pub struct BandwidthLimiter {
    rate_bps: AtomicU64,
    burst_div: u64,
    state: parking_lot::Mutex<LimiterState>,
}

struct LimiterState {
    tokens: f64,
    last: std::time::Instant,
}

impl BandwidthLimiter {
    pub fn new(rate_bps: u64) -> Arc<Self> {
        Self::with_burst_div(rate_bps, 20)
    }

    pub fn with_burst_div(rate_bps: u64, burst_div: u64) -> Arc<Self> {
        let div = burst_div.max(1);
        let burst = if rate_bps == 0 {
            0.0
        } else {
            ((rate_bps as f64) / (div as f64)).max(1.0)
        };
        Arc::new(Self {
            rate_bps: AtomicU64::new(rate_bps),
            burst_div: div,
            state: parking_lot::Mutex::new(LimiterState {
                tokens: burst,
                last: std::time::Instant::now(),
            }),
        })
    }

    pub fn set_rate(&self, rate_bps: u64) {
        self.rate_bps.store(rate_bps, Ordering::Relaxed);
        let burst = if rate_bps == 0 {
            0.0
        } else {
            ((rate_bps as f64) / (self.burst_div as f64)).max(1.0)
        };
        let mut st = self.state.lock();
        st.tokens = st.tokens.clamp(0.0, burst);
        if st.tokens == 0.0 && burst > 0.0 {
            st.tokens = burst;
        }
        st.last = std::time::Instant::now();
    }

    #[inline]
    pub fn read_size(&self, max_len: usize) -> usize {
        let r = self.rate_bps.load(Ordering::Relaxed);
        if r == 0 {
            return max_len;
        }
        let chunk = ((r as f64 / 20.0) as usize).clamp(1, 32 << 10);
        max_len.min(chunk)
    }

    #[inline]
    pub async fn wait(&self, n: usize) {
        let r = self.rate_bps.load(Ordering::Relaxed);
        if n == 0 || r == 0 {
            return;
        }
        let rate = r as f64;
        let burst = (rate / (self.burst_div as f64)).max(1.0);
        let wait_dur = {
            let mut st = self.state.lock();
            let now = std::time::Instant::now();
            let elapsed = now.saturating_duration_since(st.last).as_secs_f64();
            st.last = now;
            st.tokens = (st.tokens + elapsed * rate).min(burst);
            st.tokens -= n as f64;
            if st.tokens >= 0.0 {
                Duration::ZERO
            } else {
                Duration::from_secs_f64((-st.tokens) / rate)
            }
        };
        if !wait_dur.is_zero() {
            tokio::time::sleep(wait_dur).await;
        }
    }
}

fn configure_tcp_stream(tcp: &TcpStream) {
    let _ = tcp.set_nodelay(true);
    let sock_ref = socket2::SockRef::from(tcp);
    let ka = socket2::TcpKeepalive::new()
        .with_time(Duration::from_secs(20))
        .with_interval(Duration::from_secs(10));
    let _ = sock_ref.set_tcp_keepalive(&ka);
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrafficBytes {
    pub up: u64,
    pub down: u64,
}

const MAX_TRAFFIC_COUNTER: u64 = (1u64 << 53) - 1;

pub struct MappingTraffic {
    up: AtomicU64,
    down: AtomicU64,
    active: AtomicBool,
}

impl MappingTraffic {
    fn new(active: bool) -> Arc<Self> {
        Arc::new(Self {
            up: AtomicU64::new(0),
            down: AtomicU64::new(0),
            active: AtomicBool::new(active),
        })
    }

    #[inline]
    pub fn add(&self, up: usize, down: usize) {
        if (up == 0 && down == 0) || !self.active.load(Ordering::Relaxed) {
            return;
        }
        if up > 0 {
            let prev = self.up.fetch_add(up as u64, Ordering::Relaxed);
            if prev.saturating_add(up as u64) > MAX_TRAFFIC_COUNTER {
                self.up.store(MAX_TRAFFIC_COUNTER, Ordering::Relaxed);
            }
        }
        if down > 0 {
            let prev = self.down.fetch_add(down as u64, Ordering::Relaxed);
            if prev.saturating_add(down as u64) > MAX_TRAFFIC_COUNTER {
                self.down.store(MAX_TRAFFIC_COUNTER, Ordering::Relaxed);
            }
        }
    }
}

#[derive(Default)]
struct TrafficInner {
    counters: HashMap<String, Arc<MappingTraffic>>,
    active: Option<HashSet<String>>,
}

#[derive(Default)]
pub struct Traffic {
    inner: Mutex<TrafficInner>,
}

impl Traffic {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn counter(&self, id: &str) -> Arc<MappingTraffic> {
        let mut g = self.inner.lock().unwrap();
        let is_active = g.active.as_ref().is_none_or(|set| set.contains(id));
        if let Some(existing) = g.counters.get(id) {
            existing.active.store(is_active, Ordering::Relaxed);
            return existing.clone();
        }
        let c = MappingTraffic::new(is_active);
        if is_active {
            g.counters.insert(id.to_string(), c.clone());
        }
        c
    }

    pub fn add(&self, id: &str, up: usize, down: usize) {
        if up == 0 && down == 0 {
            return;
        }
        let counter = {
            let mut g = self.inner.lock().unwrap();
            if let Some(ref active) = g.active {
                if !active.contains(id) {
                    return;
                }
            }
            g.counters
                .entry(id.to_string())
                .or_insert_with(|| MappingTraffic::new(true))
                .clone()
        };
        counter.add(up, down);
    }

    pub fn snapshot(&self) -> HashMap<String, TrafficBytes> {
        let g = self.inner.lock().unwrap();
        let mut out = HashMap::with_capacity(g.counters.len());
        for (k, c) in &g.counters {
            let up = c.up.load(Ordering::Relaxed).min(MAX_TRAFFIC_COUNTER);
            let down = c.down.load(Ordering::Relaxed).min(MAX_TRAFFIC_COUNTER);
            if up > 0 || down > 0 {
                out.insert(k.clone(), TrafficBytes { up, down });
            }
        }
        out
    }

    pub fn prepare_active(&self, mappings: &[Mapping], server: bool) {
        let mut g = self.inner.lock().unwrap();
        let TrafficInner {
            ref mut counters,
            ref mut active,
        } = *g;
        let active_set = active.get_or_insert_with(HashSet::new);
        if server {
            for m in mappings {
                if m.enabled {
                    active_set.insert(m.id.clone());
                    if let Some(c) = counters.get(&m.id) {
                        c.active.store(true, Ordering::Relaxed);
                    }
                }
            }
        }
    }

    pub fn set_active(&self, mappings: &[Mapping], server: bool) {
        let mut g = self.inner.lock().unwrap();
        let mut active = HashSet::new();
        if server {
            for m in mappings {
                if m.enabled {
                    active.insert(m.id.clone());
                }
            }
        }
        g.counters.retain(|k, c| {
            let keep = active.contains(k);
            c.active.store(keep, Ordering::Relaxed);
            keep
        });
        g.active = Some(active);
    }
}

pub fn xhttp_effective_mode(x: &XHTTP, reality_enabled: bool) -> &'static str {
    match x.mode.as_str() {
        "packet-up" => "packet-up",
        "stream-up" => "stream-up",
        "stream-one" => "stream-one",
        "" | "auto" if reality_enabled => {
            if !x.download_endpoint_id.is_empty() {
                "stream-up"
            } else {
                "stream-one"
            }
        }
        "" | "auto" => "packet-up",
        _ => "packet-up",
    }
}

pub fn host_ok(h: &str) -> bool {
    if crate::config::parse_ip_host(h).is_some() {
        return true;
    }
    if h.is_empty() || h.len() > 253 || h.to_ascii_lowercase() != h {
        return false;
    }
    for p in h.split('.') {
        if p.is_empty() || p.len() > 63 || p.starts_with('-') || p.ends_with('-') {
            return false;
        }
        if !p
            .bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
        {
            return false;
        }
    }
    true
}

pub fn listen_host(h: &str) -> &str {
    let trimmed = h.trim();
    if trimmed.is_empty() {
        return "127.0.0.1";
    }
    if let Some(inner) = trimmed.strip_prefix('[').and_then(|v| v.strip_suffix(']')) {
        if inner.parse::<std::net::Ipv6Addr>().is_ok() {
            return inner;
        }
    }
    trimmed
}

pub fn listen_overlap_ips(a: IpAddr, b: IpAddr) -> bool {
    if a == b {
        return true;
    }
    match (a, b) {
        // Dual-stack wildcard `::` listens on both IPv4 and IPv6
        (IpAddr::V6(v6), _) | (_, IpAddr::V6(v6)) if v6.is_unspecified() => true,
        // IPv4 wildcard `0.0.0.0` overlaps all IPv4 addresses, but coexists with unicast IPv6 (`IPV6_V6ONLY=true`)
        (IpAddr::V4(v4), IpAddr::V4(_)) | (IpAddr::V4(_), IpAddr::V4(v4))
            if v4.is_unspecified() =>
        {
            true
        }
        _ => false,
    }
}

pub fn port_ok(p: i64) -> bool {
    (1..=65535).contains(&p)
}

pub fn identifier_ok(s: &str) -> bool {
    let bytes = s.as_bytes();
    if bytes.is_empty() || bytes.len() > 128 {
        return false;
    }
    let first = bytes[0];
    if !(first.is_ascii_alphanumeric() || first == b'_' || first == b'-') {
        return false;
    }
    bytes[1..]
        .iter()
        .all(|&c| c.is_ascii_alphanumeric() || c == b'_' || c == b'.' || c == b'-')
}

fn uuid_ok(s: &str) -> bool {
    let re =
        Regex::new(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
            .unwrap();
    re.is_match(s)
}

fn parse_cert_key_pair(cert_pem: &str, key_pem: &str) -> Result<(), String> {
    let mut cert_reader = BufReader::new(Cursor::new(cert_pem.as_bytes()));
    let certs: Vec<_> = rustls_pemfile::certs(&mut cert_reader)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| "invalid data-plane certificate or key PEM".to_string())?;
    if certs.is_empty() {
        return Err("invalid data-plane certificate or key PEM".to_string());
    }
    let mut key_reader = BufReader::new(Cursor::new(key_pem.as_bytes()));
    let key = rustls_pemfile::private_key(&mut key_reader)
        .map_err(|_| "invalid data-plane certificate or key PEM".to_string())?
        .ok_or_else(|| "invalid data-plane certificate or key PEM".to_string())?;
    let provider = rustls::crypto::ring::default_provider();
    provider
        .key_provider
        .load_private_key(key)
        .map_err(|_| "invalid data-plane certificate or key PEM".to_string())?;
    Ok(())
}

fn check_roots(ca_pem: &str) -> Result<(), String> {
    if ca_pem.is_empty() {
        return Ok(());
    }
    let mut reader = BufReader::new(Cursor::new(ca_pem.as_bytes()));
    let certs: Vec<_> = rustls_pemfile::certs(&mut reader)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| "ca_pem contains no valid certificates".to_string())?;
    if certs.is_empty() {
        return Err("ca_pem contains no valid certificates".to_string());
    }
    Ok(())
}

pub fn check_exclusive(role: &str, local: &LocalTLS) -> Result<(), String> {
    let reality = local.reality.enabled();
    let hy = local.hysteria2.enabled();
    let ts = local.tsubasa.enabled();
    let certs =
        !local.cert_pem.is_empty() || !local.key_pem.is_empty() || !local.ca_pem.is_empty();
    if ts || local.protocol == "tsubasa" || !local.tsubasa.is_default() {
        tsubasa::validate_tsubasa_config(role, local)?;
    }
    if reality && hy {
        return Err("REALITY and Hysteria2 cannot both be set".to_string());
    }
    if reality && certs {
        return Err("REALITY cannot be combined with data-plane certificate PEM".to_string());
    }
    if local.cert_pem.is_empty() != local.key_pem.is_empty() {
        return Err("data-plane certificate and key must be paired".to_string());
    }
    if role == "server" && hy && (local.cert_pem.is_empty() || local.key_pem.is_empty()) {
        return Err("Hysteria2 requires cert_pem and key_pem".to_string());
    }
    if hy && local.hysteria2.password.len() > 128 {
        return Err("Hysteria2 password must be at most 128 bytes".to_string());
    }
    if !local.cert_pem.is_empty() {
        parse_cert_key_pair(&local.cert_pem, &local.key_pem)?;
    }
    check_roots(&local.ca_pem)?;
    Ok(())
}

fn normalize_flow(raw: &str) -> Result<&'static str, String> {
    let trimmed = raw.trim();
    match trimmed {
        "" | VLESS_PLAIN => Ok(""),
        FLOW_VISION | "xtls-rprx-vision-udp443" => Ok(FLOW_VISION),
        _ => Err(format!("unsupported VLESS flow {:?}", trimmed)),
    }
}

fn decryption_enabled(raw: &str) -> bool {
    let text = raw.trim();
    !text.is_empty() && text != VLESS_PLAIN
}

fn validate_flow(c: &LocalTLS) -> Result<(), String> {
    let flow = c.flow.trim();
    if flow.is_empty() || flow == "none" {
        return Ok(());
    }
    if c.effective_protocol() != "vless"
        || c.xhttp.enabled()
        || c.transport_security == "plain"
        || (!c.reality.enabled() && c.transport_security != "tls")
    {
        return Err("Vision requires VLESS TCP with TLS or REALITY".to_string());
    }
    Ok(())
}

fn check_protocol(c: &LocalTLS) -> Result<(), String> {
    validate_flow(c)?;
    match c.effective_protocol() {
        "vless" => {
            if c.hysteria2.enabled() {
                return Err("vless cannot contain hysteria2 settings".to_string());
            }
            if !c.tsubasa.is_default() {
                return Err("vless cannot contain tsubasa settings".to_string());
            }
        }
        "hysteria2" => {
            if !c.hysteria2.enabled() {
                return Err("hysteria2 requires a password".to_string());
            }
            if !c.tsubasa.is_default() {
                return Err("Hysteria2 and Tsubasa cannot both be set".to_string());
            }
            if c.reality.enabled() {
                return Err("REALITY and Hysteria2 cannot both be set".to_string());
            }
            if c.xhttp.enabled() {
                return Err("Hysteria2 cannot use XHTTP".to_string());
            }
            if c.transport_security == "plain" {
                return Err("Hysteria2 cannot use plain security".to_string());
            }
            if !c.flow.is_empty() && c.flow != "none" {
                return Err("Hysteria2 cannot use Vision".to_string());
            }
            if !c.encryption.is_empty() || !c.decryption.is_empty() {
                return Err("Hysteria2 cannot use VLESS Encryption/decryption".to_string());
            }
        }
        "tsubasa" => {
            tsubasa::validate_tsubasa_config("", c)?;
        }
        _ => return Err("protocol must be vless, hysteria2 or tsubasa".to_string()),
    }
    Ok(())
}

fn xhttp_meta_placement(value: &str) -> &str {
    if value.is_empty() {
        "path"
    } else {
        value
    }
}

fn xhttp_meta_key<'a>(key: &'a str, fallback: &'a str) -> &'a str {
    if !key.is_empty() {
        key
    } else {
        fallback
    }
}

fn xhttp_session_table(x: &XHTTP) -> &str {
    match x.session_id_table.as_str() {
        "base62" => "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz",
        "hex" => "0123456789abcdef",
        other => other,
    }
}

fn safe_xhttp_meta_query_key(key: &str) -> bool {
    if key.is_empty() || key.len() > 40 || key == "x_padding" {
        return false;
    }
    key.bytes()
        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'_')
}

fn safe_xhttp_meta_cookie_key(key: &str) -> bool {
    key.starts_with("x_") && safe_xhttp_meta_query_key(key)
}

fn safe_xhttp_meta_header_key(key: &str) -> bool {
    let valid_prefix = key.starts_with("X-") || key.starts_with("x-");
    if key.len() < 4 || key.len() > 48 || !valid_prefix {
        return false;
    }
    if !key[2..]
        .bytes()
        .all(|c| c.is_ascii_alphanumeric() || c == b'-')
    {
        return false;
    }
    for reserved in [
        "X-Veilink-EOF",
        "X-Veilink-Upload-Complete",
        "X-Forwarded-For",
        "X-Real-IP",
    ] {
        if key.eq_ignore_ascii_case(reserved) {
            return false;
        }
    }
    true
}

fn xhttp_session_key(x: &XHTTP) -> &str {
    if xhttp_meta_placement(&x.session_id_placement) == "header" {
        xhttp_meta_key(&x.session_id_key, "X-Session-Id")
    } else {
        xhttp_meta_key(&x.session_id_key, "x_session")
    }
}

fn xhttp_sequence_key(x: &XHTTP) -> &str {
    if xhttp_meta_placement(&x.seq_placement) == "header" {
        xhttp_meta_key(&x.seq_key, "X-Request-Seq")
    } else {
        xhttp_meta_key(&x.seq_key, "x_seq")
    }
}

fn check_xhttp_meta(x: &XHTTP, mode: &str) -> Result<(), String> {
    for (placement_raw, key) in [
        (&x.session_id_placement, &x.session_id_key),
        (&x.seq_placement, &x.seq_key),
    ] {
        let placement = xhttp_meta_placement(placement_raw);
        match placement {
            "path" => {
                if !key.is_empty() {
                    return Err("xhttp path metadata cannot have a key".to_string());
                }
            }
            "query" => {
                if !key.is_empty() && !safe_xhttp_meta_query_key(key) {
                    return Err("invalid xhttp query metadata key".to_string());
                }
            }
            "cookie" => {
                if !key.is_empty() && !safe_xhttp_meta_cookie_key(key) {
                    return Err("xhttp metadata cookies must use a private x_ key".to_string());
                }
            }
            "header" => {
                if !key.is_empty() && !safe_xhttp_meta_header_key(key) {
                    return Err("invalid xhttp metadata header key".to_string());
                }
            }
            _ => {
                return Err(
                    "xhttp metadata placement must be path, query, header or cookie".to_string(),
                )
            }
        }
    }
    if mode != "packet-up" && (!x.seq_placement.is_empty() || !x.seq_key.is_empty()) {
        return Err("xhttp sequence metadata requires packet-up".to_string());
    }
    if mode == "stream-one"
        && (!x.session_id_placement.is_empty()
            || !x.session_id_key.is_empty()
            || !x.session_id_table.is_empty()
            || x.session_id_length != 0)
    {
        return Err("xhttp stream-one has no session ID metadata".to_string());
    }
    if xhttp_meta_placement(&x.session_id_placement) == xhttp_meta_placement(&x.seq_placement)
        && xhttp_meta_placement(&x.session_id_placement) != "path"
        && xhttp_session_key(x).eq_ignore_ascii_case(xhttp_sequence_key(x))
    {
        return Err("xhttp metadata keys must differ".to_string());
    }
    if x.session_id_table.is_empty() && x.session_id_length == 0 {
        return Ok(());
    }
    if x.session_id_table.is_empty() || !(24..=64).contains(&x.session_id_length) {
        return Err("xhttp custom session ID requires table and length 24-64".to_string());
    }
    let table = xhttp_session_table(x);
    if table.len() < 16
        || table.len() > 64
        || (x.session_id_length as f64) * (table.len() as f64).log2() < 128.0
    {
        return Err("xhttp session ID must retain at least 128 bits of entropy".to_string());
    }
    let mut seen = [false; 256];
    for &c in table.as_bytes() {
        if !(c.is_ascii_alphanumeric() || c == b'-' || c == b'_') || seen[c as usize] {
            return Err(
                "xhttp session table must contain unique URL-safe ASCII characters".to_string(),
            );
        }
        seen[c as usize] = true;
    }
    Ok(())
}

fn xhttp_padding_placement(x: &XHTTP) -> &str {
    if x.padding_placement.is_empty() {
        "query_in_header"
    } else {
        &x.padding_placement
    }
}

fn xhttp_padding_key(x: &XHTTP) -> &str {
    if x.padding_key.is_empty() {
        "x_padding"
    } else {
        &x.padding_key
    }
}

fn xhttp_padding_header(x: &XHTTP) -> &str {
    if !x.padding_header.is_empty() {
        &x.padding_header
    } else if xhttp_padding_placement(x) == "query_in_header" {
        "Referer"
    } else {
        "X-Padding"
    }
}

fn httpguts_valid_header_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'-')
}

fn check_xhttp_padding(x: &XHTTP, mut mode: &str) -> Result<(), String> {
    if !x.padding_obfs_mode {
        if !x.padding_placement.is_empty()
            || !x.padding_key.is_empty()
            || !x.padding_header.is_empty()
            || !x.padding_method.is_empty()
        {
            return Err("xhttp padding options require padding_obfs_mode".to_string());
        }
        return Ok(());
    }
    if mode.is_empty() || mode == "auto" {
        mode = "packet-up";
    }
    let p = xhttp_padding_placement(x);
    match p {
        "query_in_header" | "query" | "header" | "cookie" => {}
        _ => return Err("invalid xhttp padding_placement".to_string()),
    }
    if !x.padding_method.is_empty()
        && x.padding_method != "repeat-x"
        && x.padding_method != "tokenish"
    {
        return Err("invalid xhttp padding_method".to_string());
    }
    if !x.padding_key.is_empty() && p != "query_in_header" && p != "query" && p != "cookie" {
        return Err("xhttp padding_key not used by placement".to_string());
    }
    if !x.padding_header.is_empty() && p != "query_in_header" && p != "header" {
        return Err("xhttp padding_header not used by placement".to_string());
    }
    let key = xhttp_padding_key(x);
    if p == "cookie" {
        if key != "x_padding" && !safe_xhttp_meta_cookie_key(key) {
            return Err("invalid private xhttp padding cookie key".to_string());
        }
    } else if (p == "query" || p == "query_in_header")
        && !safe_xhttp_meta_query_key(key)
        && key != "x_padding"
    {
        return Err("invalid xhttp padding query key".to_string());
    }
    let mut meta_fields = Vec::new();
    if mode != "stream-one" {
        meta_fields.push((
            xhttp_meta_placement(&x.session_id_placement),
            xhttp_session_key(x),
        ));
    }
    if mode == "packet-up" {
        meta_fields.push((xhttp_meta_placement(&x.seq_placement), xhttp_sequence_key(x)));
    }
    if p == "query" || p == "cookie" || p == "query_in_header" {
        for (f_placement, f_key) in &meta_fields {
            if *f_key == key && (p == "query_in_header" || p == *f_placement) {
                return Err("xhttp padding key collides with metadata".to_string());
            }
        }
    }
    if p == "header" || p == "query_in_header" {
        let header = xhttp_padding_header(x);
        let lower = header.to_ascii_lowercase();
        let valid_custom = lower.starts_with("x-custom-") && lower.len() > "x-custom-".len();
        if !((p == "query_in_header" && lower == "referer")
            || lower == "x-padding"
            || valid_custom)
            || !httpguts_valid_header_name(header)
        {
            return Err("invalid or reserved xhttp padding header".to_string());
        }
        for (_, f_key) in &meta_fields {
            if header.eq_ignore_ascii_case(f_key) {
                return Err("xhttp padding header collides with metadata".to_string());
            }
        }
        let headers = x.headers.entries()?;
        if headers.keys().any(|k| k.eq_ignore_ascii_case(header)) {
            return Err("xhttp padding header collides with custom headers".to_string());
        }
    }
    Ok(())
}

fn check_xhttp_buffer(x: &XHTTP, mode: &str) -> Result<(), String> {
    if !(0..=32).contains(&x.max_buffered_posts) || !(0..=8).contains(&x.max_concurrent_posts) {
        return Err("xhttp buffered/concurrent posts out of range".to_string());
    }
    if (x.max_buffered_posts != 0 || x.max_concurrent_posts != 0) && mode != "packet-up" {
        return Err("xhttp buffered/concurrent posts require packet-up".to_string());
    }
    if x.max_concurrent_posts > x.max_buffered_posts + 1 {
        return Err("xhttp concurrent posts exceed buffer window".to_string());
    }
    Ok(())
}

fn xhttp_data_placement(x: &XHTTP) -> &str {
    if x.uplink_data_placement.is_empty() {
        "body"
    } else {
        &x.uplink_data_placement
    }
}

fn xhttp_data_key(x: &XHTTP) -> &str {
    if !x.uplink_data_key.is_empty() {
        &x.uplink_data_key
    } else if xhttp_data_placement(x) == "header" {
        "X-Payload-Data"
    } else {
        "x_data"
    }
}

fn xhttp_post_size(x: &XHTTP) -> usize {
    if x.max_each_post_bytes > 0 {
        x.max_each_post_bytes as usize
    } else {
        32 << 10
    }
}

fn xhttp_post_maximum(x: &XHTTP) -> usize {
    if x.post_bytes_max > 0 {
        x.post_bytes_max as usize
    } else {
        xhttp_post_size(x)
    }
}

fn xhttp_padding_minimum(x: &XHTTP) -> i64 {
    if x.padding_bytes > 0 {
        x.padding_bytes
    } else {
        100
    }
}

fn xhttp_padding_maximum(x: &XHTTP) -> i64 {
    if x.padding_max_bytes > 0 {
        x.padding_max_bytes
    } else {
        xhttp_padding_minimum(x)
    }
}

fn xhttp_server_header_limit(x: &XHTTP) -> i64 {
    if x.server_max_header_bytes > 0 {
        x.server_max_header_bytes
    } else {
        8 << 10
    }
}

fn xhttp_data_chunk_size(x: &XHTTP) -> usize {
    if x.uplink_chunk_size > 0 {
        x.uplink_chunk_size as usize
    } else if xhttp_data_placement(x) == "header" {
        4096
    } else if xhttp_data_placement(x) == "cookie" {
        3072
    } else {
        xhttp_post_maximum(x)
    }
}

fn xhttp_upload_limit(x: &XHTTP) -> usize {
    if xhttp_data_placement(x) == "body" {
        return xhttp_post_maximum(x);
    }
    let mut budget =
        xhttp_server_header_limit(x) as isize - 2048 - xhttp_padding_maximum(x) as isize;
    if let Ok(headers) = x.headers.entries() {
        for (key, value) in headers {
            budget -= (key.len() + value.len() + 36) as isize;
        }
    }
    let size = xhttp_data_chunk_size(x);
    if size == 0 || budget <= 0 {
        return 0;
    }
    let (mut low, mut high) = (0usize, xhttp_post_maximum(x));
    while low < high {
        let n = low + (high - low).div_ceil(2);
        let encoded = (n * 4).div_ceil(3);
        let chunks = encoded.div_ceil(size);
        let cost = encoded + chunks * (xhttp_data_key(x).len() + 40);
        if chunks <= XHTTP_MAX_DATA_CHUNKS && (cost as isize) <= budget {
            low = n;
        } else {
            high = n - 1;
        }
    }
    low
}

fn check_xhttp_data(x: &XHTTP, mode: &str) -> Result<(), String> {
    let p = xhttp_data_placement(x);
    let mut key = x.uplink_data_key.as_str();
    if !x.uplink_data_placement.is_empty() && p != "body" && p != "header" && p != "cookie" {
        return Err("xhttp uplink_data_placement must be body, header or cookie".to_string());
    }
    if (!x.uplink_data_placement.is_empty() || !key.is_empty() || x.uplink_chunk_size != 0)
        && mode != "packet-up"
    {
        return Err("xhttp uplink data settings require packet-up".to_string());
    }
    if p == "header" {
        if key.is_empty() {
            key = "X-Payload-Data";
        }
        let re = Regex::new(r"^[Xx]-[A-Za-z0-9-]{2,46}$").unwrap();
        if !re.is_match(key) || key.eq_ignore_ascii_case("X-Veilink-EOF") {
            return Err("xhttp header uplink data key must be a valid X-* header".to_string());
        }
    }
    if p == "cookie" {
        if key.is_empty() {
            key = "x_data";
        }
        let re = Regex::new(r"^x_[a-z0-9_]{1,48}$").unwrap();
        if !re.is_match(key) {
            return Err("xhttp cookie uplink data key must use private x_ name".to_string());
        }
    }
    if x.uplink_chunk_size != 0 && !(64..=8192).contains(&x.uplink_chunk_size) {
        return Err("xhttp uplink_chunk_size must be 64-8192".to_string());
    }
    if p == "body" && (!x.uplink_data_key.is_empty() || x.uplink_chunk_size != 0) {
        return Err("xhttp body placement cannot configure a data key or chunk size".to_string());
    }
    if p == "header" || p == "cookie" {
        let prefix = if p == "header" {
            format!("{}-", xhttp_data_key(x)).to_ascii_lowercase()
        } else {
            format!("{}_", xhttp_data_key(x))
        };
        for (f_placement, f_key) in [
            (
                xhttp_meta_placement(&x.session_id_placement),
                xhttp_session_key(x),
            ),
            (xhttp_meta_placement(&x.seq_placement), xhttp_sequence_key(x)),
            ("header", "X-Veilink-EOF"),
            ("header", "X-Veilink-Upload-Complete"),
        ] {
            let name = if p == "header" {
                f_key.to_ascii_lowercase()
            } else {
                f_key.to_string()
            };
            if f_placement == p && name.starts_with(&prefix) {
                return Err("xhttp data chunk keys collide with metadata".to_string());
            }
        }
        if p == "cookie"
            && x.padding_obfs_mode
            && xhttp_padding_placement(x) == "cookie"
            && xhttp_padding_key(x).starts_with(&prefix)
        {
            return Err("xhttp data chunk keys collide with padding".to_string());
        }
    }
    if p != "body" && xhttp_upload_limit(x) == 0 {
        return Err("xhttp uplink data has no room within the request header budget".to_string());
    }
    Ok(())
}

fn check_xhttp_mux(x: &XHTTP) -> Result<(), String> {
    let m = &x.xmux;
    if m.max_concurrency < 0
        || m.max_connections < 0
        || m.c_max_reuse_times < 0
        || m.h_max_request_times < 0
        || m.h_max_reusable_secs < 0
        || m.keep_alive_period < 0
    {
        return Err("xhttp xmux values cannot be negative".to_string());
    }
    if m.max_concurrency > 1024
        || m.max_connections > 128
        || m.c_max_reuse_times > 100000
        || m.h_max_request_times > 100000
        || m.h_max_reusable_secs > 86400
        || m.keep_alive_period > 3600
    {
        return Err("xhttp xmux value exceeds limit".to_string());
    }
    Ok(())
}

fn check_xhttp_stream_policy(x: &XHTTP, mode: &str) -> Result<(), String> {
    let (min, max) = (x.stream_up_server_secs, x.stream_up_server_max_secs);
    if min == 0 && max == 0 {
        return Ok(());
    }
    if mode != "stream-up"
        || !(1..=300).contains(&min)
        || !(0..=300).contains(&max)
        || (max != 0 && max < min)
    {
        return Err(
            "xhttp stream-up server interval requires stream-up and 1-300 seconds with ordered bounds"
                .to_string(),
        );
    }
    Ok(())
}

fn canonical_xhttp_path(p: &str) -> bool {
    if p.len() > 256 || !p.starts_with('/') || !p.ends_with('/') || p.contains("//") {
        return false;
    }
    if !p
        .bytes()
        .all(|c| c.is_ascii_alphanumeric() || c == b'/' || c == b'_' || c == b'-')
    {
        return false;
    }
    for seg in p.split('/') {
        if seg == "." || seg == ".." {
            return false;
        }
    }
    true
}

pub fn check_transport_security(local: &LocalTLS) -> Result<(), String> {
    check_protocol(local)?;
    match local.transport_security.as_str() {
        "" | "tls" | "plain" => {}
        _ => return Err("transport_security must be tls or plain".to_string()),
    }
    if local.transport_security == "plain" && (local.reality.enabled() || local.hysteria2.enabled())
    {
        return Err(
            "plain transport_security cannot be combined with REALITY or Hysteria2".to_string(),
        );
    }
    let x = &local.xhttp;
    if x.enabled() {
        if x.mode != "packet-up"
            && x.mode != "stream-up"
            && x.mode != "stream-one"
            && x.mode != "auto"
        {
            return Err("xhttp mode must be packet-up, stream-up, stream-one or auto".to_string());
        }
        let mode = xhttp_effective_mode(x, local.reality.enabled());
        check_xhttp_meta(x, mode)?;
        check_xhttp_padding(x, mode)?;
        check_xhttp_buffer(x, mode)?;
        check_xhttp_data(x, mode)?;
        check_xhttp_mux(x)?;
        if !x.download_endpoint_id.is_empty() && mode == "stream-one" {
            return Err("xhttp download_endpoint_id requires packet-up or stream-up".to_string());
        }
        check_xhttp_stream_policy(x, mode)?;
        if !x.host.is_empty()
            && (!host_ok(&x.host)
                || !x.host.contains('.')
                || x.host.contains([':', '[', ']']))
        {
            return Err(
                "xhttp host must be a lowercase DNS name or IPv4 address without a port"
                    .to_string(),
            );
        }
        x.headers.entries()?;
        if !x.uplink_http_method.is_empty()
            && x.uplink_http_method != "POST"
            && x.uplink_http_method != "PUT"
            && x.uplink_http_method != "OPTIONS"
        {
            return Err("xhttp uplink_http_method must be POST, PUT or OPTIONS".to_string());
        }
        if !x.http_version.is_empty()
            && x.http_version != "1.1"
            && x.http_version != "2"
            && x.http_version != "3"
        {
            return Err("xhttp http_version must be 1.1, 2 or 3".to_string());
        }
        if x.http_version == "3"
            && (!x.tls || local.reality.enabled() || local.transport_security != "tls")
        {
            return Err("xhttp HTTP/3 requires direct HTTPS and TLS origin".to_string());
        }
        if mode != "packet-up" && x.http_version == "1.1" {
            return Err("xhttp streaming requires HTTP/2 or HTTP/3".to_string());
        }
        if x.http_version == "2"
            && !x.tls
            && !local.reality.enabled()
            && (mode != "packet-up" || local.transport_security != "plain")
        {
            return Err(
                "xhttp h2c requires packet-up, direct HTTP and plain origin with VLESS encryption"
                    .to_string(),
            );
        }
        if mode != "packet-up"
            && !local.reality.enabled()
            && (!x.tls || local.transport_security != "tls")
        {
            return Err(
                "xhttp streaming modes require direct HTTPS with HTTP/2 or HTTP/3 and TLS origin (or REALITY)"
                    .to_string(),
            );
        }
        if mode == "packet-up" && x.no_grpc_header {
            return Err("xhttp no_grpc_header applies only to streaming modes".to_string());
        }
        if mode != "packet-up" && x.max_each_post_bytes != 0 {
            return Err("xhttp max_each_post_bytes applies only to packet-up".to_string());
        }
        if x.max_each_post_bytes != 0 && !(1024..=32768).contains(&x.max_each_post_bytes) {
            return Err("xhttp max_each_post_bytes must be 1024-32768".to_string());
        }
        if x.post_bytes_max != 0
            && (mode != "packet-up"
                || x.max_each_post_bytes == 0
                || x.post_bytes_max < x.max_each_post_bytes
                || x.post_bytes_max > 32768)
        {
            return Err(
                "xhttp post_bytes_max requires packet-up and max_each_post_bytes <= post_bytes_max <= 32768"
                    .to_string(),
            );
        }
        if x.min_posts_interval_ms != 0
            && (mode != "packet-up" || !(1..=1000).contains(&x.min_posts_interval_ms))
        {
            return Err(
                "xhttp min_posts_interval_ms requires packet-up and 1-1000 ms".to_string(),
            );
        }
        if x.max_posts_interval_ms != 0
            && (mode != "packet-up"
                || x.min_posts_interval_ms == 0
                || x.max_posts_interval_ms < x.min_posts_interval_ms
                || x.max_posts_interval_ms > 1000)
        {
            return Err(
                "xhttp max_posts_interval_ms requires packet-up and min_posts_interval_ms <= max_posts_interval_ms <= 1000"
                    .to_string(),
            );
        }
        if x.request_timeout_seconds != 0 && !(5..=60).contains(&x.request_timeout_seconds) {
            return Err("xhttp request_timeout_seconds must be 5-60".to_string());
        }
        if x.padding_bytes != 0 && !(1..=1000).contains(&x.padding_bytes) {
            return Err("xhttp padding_bytes must be 1-1000".to_string());
        }
        if x.padding_max_bytes != 0
            && (!(1..=1000).contains(&x.padding_max_bytes)
                || x.padding_max_bytes < xhttp_padding_minimum(x))
        {
            return Err(
                "xhttp padding_max_bytes must be between padding_bytes (default 100) and 1000"
                    .to_string(),
            );
        }
        if x.server_max_header_bytes != 0
            && !(8192..=32768).contains(&x.server_max_header_bytes)
        {
            return Err("xhttp server_max_header_bytes must be 8192-32768".to_string());
        }
        if !canonical_xhttp_path(&x.path) {
            return Err(
                "xhttp path must be canonical, begin and end with /, and contain only letters, digits, /, _ or - (maximum 256 bytes)"
                    .to_string(),
            );
        }
        if !local.flow.is_empty() && local.flow != "none" {
            return Err("xhttp cannot be combined with Vision".to_string());
        }
        if local.reality.enabled() && x.tls {
            return Err("xhttp with REALITY must disable xhttp TLS".to_string());
        }
    }
    Ok(())
}

pub fn require_transport_security(local: &LocalTLS) -> Result<(), String> {
    check_transport_security(local)?;
    if local.transport_security.is_empty()
        && !local.reality.enabled()
        && !local.hysteria2.enabled()
        && !local.tsubasa.enabled()
    {
        return Err("transport_security is required: tls or plain".to_string());
    }
    Ok(())
}

#[derive(Clone, Debug)]
struct CryptSpec {
    random_xor: bool,
    from: i64,
    to: i64,
    seconds: u32,
    padding: String,
    keys: Vec<Vec<u8>>,
}

fn parse_padding(padding: &str) -> Result<(Vec<[i32; 3]>, Vec<[i32; 3]>), String> {
    if padding.is_empty() {
        return Ok((Vec::new(), Vec::new()));
    }
    let mut lens = Vec::new();
    let mut gaps = Vec::new();
    let mut total = 0i32;
    for (i, piece) in padding.split('.').enumerate() {
        let item: Vec<&str> = piece.split('-').collect();
        if item.len() != 3 {
            return Err("invalid VLESS padding".to_string());
        }
        let mut y = [0i32; 3];
        for n in 0..3 {
            y[n] = item[n]
                .parse::<i32>()
                .map_err(|_| "invalid VLESS padding".to_string())?;
            if y[n] < 0 {
                return Err("invalid VLESS padding".to_string());
            }
        }
        if y[1] > y[2] {
            return Err("invalid VLESS padding".to_string());
        }
        if i == 0 && (y[0] < 100 || y[1] < 35 || y[2] < 35) {
            return Err("invalid VLESS padding".to_string());
        }
        if i % 2 == 0 {
            lens.push(y);
            total += y[2];
        } else {
            gaps.push(y);
        }
    }
    if total > 18 + 65535 {
        return Err("invalid VLESS padding".to_string());
    }
    Ok((lens, gaps))
}

fn parse_vless_key(raw: &str, client: bool) -> Result<Option<CryptSpec>, String> {
    let raw = raw.trim();
    if raw.is_empty() || raw == VLESS_PLAIN {
        return Ok(None);
    }
    let label = if client { "encryption" } else { "decryption" };
    let bad = || format!("unsupported VLESS {}", label);
    let parts: Vec<&str> = raw.split('.').collect();
    if parts.len() < 4 || parts[0] != VLESS_SCHEME {
        return Err(bad());
    }
    let random_xor = match parts[1] {
        "xorpub" => false,
        "random" => true,
        _ => return Err(bad()),
    };
    let mut spec = CryptSpec {
        random_xor,
        from: 0,
        to: 0,
        seconds: 0,
        padding: String::new(),
        keys: Vec::new(),
    };
    if client {
        match parts[2] {
            "1rtt" => {}
            "0rtt" => spec.seconds = 1,
            _ => return Err(bad()),
        }
    } else {
        let trimmed = parts[2].strip_suffix('s').unwrap_or(parts[2]);
        let span: Vec<&str> = trimmed.splitn(2, '-').collect();
        let from = span[0].parse::<i64>().map_err(|_| bad())?;
        if from < 0 {
            return Err(bad());
        }
        spec.from = from;
        if span.len() == 2 {
            let to = span[1].parse::<i64>().map_err(|_| bad())?;
            if to < from {
                return Err(bad());
            }
            spec.to = to;
        }
    }
    for &part in &parts[3..] {
        if part.len() < 20 {
            if !spec.keys.is_empty() {
                return Err(bad());
            }
            if !spec.padding.is_empty() {
                spec.padding.push('.');
            }
            spec.padding.push_str(part);
            continue;
        }
        let key = URL_SAFE_NO_PAD.decode(part).map_err(|_| bad())?;
        if (client && key.len() != 32 && key.len() != 1184)
            || (!client && key.len() != 32 && key.len() != 64)
        {
            return Err(bad());
        }
        if client && key.len() == 1184 {
            let arr: &[u8; 1184] = key.as_slice().try_into().map_err(|_| bad())?;
            let _ = EncapsulationKey::<MlKem768>::new(arr.into()).map_err(|_| bad())?;
        } else if !client && key.len() == 64 {
            let seed_arr: [u8; 64] = key.as_slice().try_into().map_err(|_| bad())?;
            let _ = DecapsulationKey::<MlKem768>::from_seed(seed_arr.into());
        }
        spec.keys.push(key);
    }
    if spec.keys.is_empty() {
        return Err(bad());
    }
    parse_padding(&spec.padding)?;
    Ok(Some(spec))
}

pub fn check_vless(role: &str, local: &LocalTLS) -> Result<(), String> {
    check_transport_security(local)?;
    if local.effective_protocol() == "hysteria2" || local.effective_protocol() == "tsubasa" {
        return Ok(());
    }
    if role == "server" {
        require_transport_security(local)?;
    }
    if local.transport_security == "plain" {
        if role == "server" && (!local.cert_pem.is_empty() || !local.key_pem.is_empty()) {
            return Err("plain transport_security cannot use server TLS certificate PEM".to_string());
        }
        if (role == "server" && !decryption_enabled(&local.decryption))
            || (role == "client" && !decryption_enabled(&local.encryption))
        {
            return Err("plain transport_security requires VLESS encryption".to_string());
        }
    }
    if local.xhttp.enabled()
        && !local.xhttp.tls
        && !local.reality.enabled()
        && ((role == "server" && !decryption_enabled(&local.decryption))
            || (role == "client" && !decryption_enabled(&local.encryption)))
    {
        return Err("xhttp HTTP dial candidates require VLESS encryption".to_string());
    }
    let flow = normalize_flow(&local.flow)?;
    if !flow.is_empty() {
        if local.hysteria2.enabled() {
            return Err("Vision requires TCP TLS or REALITY, not Hysteria2".to_string());
        }
        if !local.reality.enabled() && local.transport_security == "plain" {
            return Err("Vision requires TCP TLS or REALITY, not raw TCP encryption".to_string());
        }
    }
    if decryption_enabled(&local.decryption) && decryption_enabled(&local.encryption) {
        return Err("decryption and encryption cannot both be set".to_string());
    }
    match role {
        "server" => {
            if decryption_enabled(&local.encryption) {
                return Err("server accepts decryption, not encryption".to_string());
            }
            parse_vless_key(&local.decryption, false)?;
            Ok(())
        }
        "client" => {
            if decryption_enabled(&local.decryption) {
                return Err("client accepts encryption, not decryption".to_string());
            }
            parse_vless_key(&local.encryption, true)?;
            Ok(())
        }
        _ => Ok(()),
    }
}

fn decode_key(s: &str) -> Result<[u8; 32], String> {
    let s = s.trim();
    if s.is_empty() {
        return Err("missing X25519 key".to_string());
    }
    let b = if s.contains(['+', '/', '=']) {
        STANDARD.decode(s)
    } else {
        URL_SAFE_NO_PAD.decode(s)
    }
    .map_err(|_| "X25519 key must be 32 bytes in base64".to_string())?;
    b.try_into()
        .map_err(|_| "X25519 key must be 32 bytes in base64".to_string())
}

fn decode_mldsa_verify(value: &str) -> Result<Vec<u8>, String> {
    let data = URL_SAFE_NO_PAD
        .decode(value)
        .or_else(|_| STANDARD.decode(value))
        .map_err(|_| "expected base64 encoding of 1952 bytes".to_string())?;
    if data.len() != 1952 {
        return Err("expected base64 encoding of 1952 bytes".to_string());
    }
    Ok(data)
}

fn parse_short_ids(single: &str, list: &str) -> Result<Vec<[u8; 8]>, String> {
    let mut parts = Vec::new();
    if !list.trim().is_empty() {
        parts.extend(list.split(','));
    }
    if !single.trim().is_empty() {
        parts.push(single);
    }
    if parts.is_empty() {
        return Err("REALITY short id required".to_string());
    }
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for p in parts {
        let p = p.trim();
        if p.len() > 16 || p.len() % 2 != 0 {
            return Err(format!(
                "REALITY short id {:?} must be 0 to 16 hex characters",
                p
            ));
        }
        let raw = hex::decode(p).map_err(|_| format!("REALITY short id {:?} must be hex", p))?;
        let mut id = [0u8; 8];
        id[..raw.len()].copy_from_slice(&raw);
        if seen.insert(id) {
            out.push(id);
        }
    }
    Ok(out)
}

fn check_dest(dest: &str) -> Result<(), String> {
    let dest = dest.trim();
    let (host, port) = crate::config::split_host_port(dest)
        .map_err(|_| "REALITY dest must be host:port".to_string())?;
    let host = host.trim();
    if host.is_empty() {
        return Err("REALITY dest must be host:port".to_string());
    }
    let n = port
        .parse::<i64>()
        .map_err(|_| "REALITY dest must be host:port".to_string())?;
    if !port_ok(n) {
        return Err("REALITY dest must be host:port".to_string());
    }
    Ok(())
}

fn parse_go_duration_non_negative(s: &str) -> Result<Duration, String> {
    let s = s.trim();
    if s.is_empty() {
        return Ok(Duration::from_secs(180));
    }
    if s.starts_with('-') {
        return Err("REALITY max_time_diff must be a non-negative duration".to_string());
    }
    if s == "0" {
        return Ok(Duration::ZERO);
    }
    let mut rest = s;
    let mut total_nanos: u128 = 0;
    let mut matched = false;
    while !rest.is_empty() {
        let num_end = rest
            .find(|c: char| !c.is_ascii_digit() && c != '.')
            .ok_or_else(|| "REALITY max_time_diff must be a non-negative duration".to_string())?;
        if num_end == 0 {
            return Err("REALITY max_time_diff must be a non-negative duration".to_string());
        }
        let num_str = &rest[..num_end];
        let val: f64 = num_str
            .parse()
            .map_err(|_| "REALITY max_time_diff must be a non-negative duration".to_string())?;
        rest = &rest[num_end..];
        let unit_end = rest.find(|c: char| c.is_ascii_digit()).unwrap_or(rest.len());
        let unit = &rest[..unit_end];
        rest = &rest[unit_end..];
        let mult: f64 = match unit {
            "ns" => 1.0,
            "us" | "µs" => 1_000.0,
            "ms" => 1_000_000.0,
            "s" => 1_000_000_000.0,
            "m" => 60.0 * 1_000_000_000.0,
            "h" => 3600.0 * 1_000_000_000.0,
            _ => return Err("REALITY max_time_diff must be a non-negative duration".to_string()),
        };
        total_nanos = total_nanos.saturating_add((val * mult) as u128);
        matched = true;
    }
    if !matched {
        return Err("REALITY max_time_diff must be a non-negative duration".to_string());
    }
    Ok(Duration::from_nanos(total_nanos.min(u64::MAX as u128) as u64))
}

pub fn reality_names(r: &Reality, fallback: &str) -> Result<Vec<String>, String> {
    let parts: Vec<&str> = if !r.server_names.trim().is_empty() {
        r.server_names.split(',').collect()
    } else if !fallback.trim().is_empty() {
        vec![fallback]
    } else {
        Vec::new()
    };
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for p in parts {
        let p = p.trim().to_ascii_lowercase();
        if !host_ok(&p) || p.parse::<IpAddr>().is_ok() || !p.contains('.') {
            return Err(format!("REALITY server name {:?} is invalid", p));
        }
        if seen.insert(p.clone()) {
            out.push(p);
        }
    }
    if out.is_empty() {
        return Err("REALITY server name required".to_string());
    }
    Ok(out)
}

fn check_fingerprint(name: &str) -> Result<(), String> {
    match name.trim().to_ascii_lowercase().as_str() {
        "" | "chrome" | "firefox" | "safari" | "ios" | "edge" => Ok(()),
        _ => Err(format!("unsupported REALITY fingerprint {:?}", name)),
    }
}

fn check_spider_x(raw: &str) -> Result<(), String> {
    let s = raw.trim();
    if s.is_empty() {
        return Ok(());
    }
    if !s.starts_with('/') || s.len() > 256 || s.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err("REALITY spider_x must start with '/' and contain no whitespace".to_string());
    }
    Ok(())
}

fn parse_spider_y(raw: &str) -> Result<Vec<u64>, String> {
    let s = raw.trim();
    if s.is_empty() {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    for part in s.split(',') {
        let p = part.trim();
        if p.is_empty() {
            return Err("REALITY spider_y contains an empty delay entry".to_string());
        }
        let v = p
            .parse::<u64>()
            .map_err(|_| "REALITY spider_y must be comma-separated milliseconds (0-10000)".to_string())?;
        if v > 10_000 {
            return Err("REALITY spider_y delay must be at most 10000 ms".to_string());
        }
        out.push(v);
    }
    if out.len() > 10 {
        return Err("REALITY spider_y supports at most 10 entries".to_string());
    }
    Ok(out)
}

pub fn check_reality_server(r: &Reality, fallback: &str) -> Result<(), String> {
    check_dest(&r.dest)?;
    check_spider_x(&r.spider_x)?;
    parse_spider_y(&r.spider_y)?;
    let private = decode_key(&r.private_key).map_err(|e| format!("REALITY private key: {}", e))?;
    if !r.mldsa65_seed.is_empty() {
        let parsed = model::parse_mldsa65_private(&r.mldsa65_seed)
            .map_err(|e| format!("REALITY ML-DSA-65 seed: {}", e))?;
        if parsed.seed == Some(private) || parsed.sk_bytes.as_slice() == private.as_slice() {
            return Err("REALITY ML-DSA-65 seed must differ from X25519 private key".to_string());
        }
        if !r.mldsa65_verify.is_empty() {
            let verify = decode_mldsa_verify(&r.mldsa65_verify)
                .map_err(|e| format!("REALITY ML-DSA-65 verify: {}", e))?;
            if !parsed.pk_bytes.is_empty() {
                if verify != parsed.pk_bytes {
                    return Err("REALITY ML-DSA-65 public key does not match seed".to_string());
                }
            } else {
                let probe_msg = b"veilink mldsa65 pair check";
                let sig = model::sign_mldsa65(&r.mldsa65_seed, probe_msg)
                    .map_err(|e| format!("REALITY ML-DSA-65 seed: {}", e))?;
                if !model::verify_mldsa65(&r.mldsa65_verify, probe_msg, &sig) {
                    return Err("REALITY ML-DSA-65 public key does not match seed".to_string());
                }
            }
        } else if parsed.pk_bytes.is_empty() {
            return Err(
                "REALITY legacy 4032-byte ML-DSA-65 key requires explicit mldsa65_verify"
                    .to_string(),
            );
        }
    } else if !r.mldsa65_verify.is_empty() {
        return Err("REALITY ML-DSA-65 verify requires a server seed".to_string());
    }
    parse_short_ids(&r.short_id, &r.short_ids)?;
    parse_go_duration_non_negative(&r.max_time_diff)?;
    if r.server_names.trim().is_empty() && fallback.trim().is_empty() {
        return Ok(());
    }
    reality_names(r, fallback)?;
    Ok(())
}

pub fn check_reality_client(r: &Reality) -> Result<(), String> {
    if !r.private_key.trim().is_empty()
        || !r.dest.trim().is_empty()
        || !r.short_ids.trim().is_empty()
        || !r.mldsa65_seed.is_empty()
    {
        return Err(
            "client REALITY accepts public_key, short_id and fingerprint only".to_string(),
        );
    }
    decode_key(&r.public_key).map_err(|e| format!("REALITY public key: {}", e))?;
    parse_short_ids(&r.short_id, "")?;
    if !r.mldsa65_verify.is_empty() {
        decode_mldsa_verify(&r.mldsa65_verify)
            .map_err(|e| format!("REALITY ML-DSA-65 verify: {}", e))?;
    }
    check_spider_x(&r.spider_x)?;
    parse_spider_y(&r.spider_y)?;
    check_fingerprint(&r.fingerprint)
}

pub fn check_bootstrap(role: &str, local: &LocalTLS) -> Result<(), String> {
    check_exclusive(role, local)?;
    check_vless(role, local)?;
    match role {
        "server" => {
            if local.tsubasa.enabled() {
                return Ok(());
            }
            if local.reality.enabled() {
                return check_reality_server(&local.reality, "");
            }
            if !local.hysteria2.enabled() && local.transport_security == "plain" {
                return Ok(());
            }
            if local.cert_pem.is_empty() || local.key_pem.is_empty() {
                return Err("server data TLS certificate and key required".to_string());
            }
            Ok(())
        }
        "client" => {
            if local.reality.enabled() {
                return check_reality_client(&local.reality);
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

pub fn derive_client_tunnel(
    client: &LocalTLS,
    server: &LocalTLS,
    node: &Node,
) -> Result<LocalTLS, String> {
    require_transport_security(server)?;
    if !client.is_zero() {
        return Err("client-local tunnel overrides are not allowed".to_string());
    }
    let mut result = model::derive_client_tunnel(server, node);
    if !server.decryption.is_empty() {
        if parse_vless_key(&server.decryption, false)?.is_some() {
            let derived = model::derive_vless_encryption(&server.decryption);
            if derived.is_empty() {
                return Err("unsupported VLESS decryption".to_string());
            }
            result.encryption = derived;
        } else {
            result.encryption = server.decryption.trim().to_string();
        }
    }
    validate_client_template(&result)?;
    Ok(result)
}

pub fn validate_client_template(result: &LocalTLS) -> Result<(), String> {
    if !result.cert_pem.is_empty()
        || !result.key_pem.is_empty()
        || !result.listen_host.is_empty()
        || !result.decryption.is_empty()
        || !result.reality.private_key.is_empty()
        || !result.reality.dest.is_empty()
        || !result.reality.short_ids.is_empty()
        || !result.reality.mldsa65_seed.is_empty()
        || !result.tsubasa.fallback_site.is_empty()
    {
        return Err("client template contains server-only settings".to_string());
    }
    check_bootstrap("client", result)?;
    parse_vless_key(&result.encryption, true)?;
    Ok(())
}

pub fn public_peer_tunnel(server: &LocalTLS, node: &Node) -> Result<LocalTLS, String> {
    let mut peer = derive_client_tunnel(&LocalTLS::default(), server, node)?;
    peer.cert_pem.clear();
    peer.key_pem.clear();
    peer.hysteria2 = Hysteria2::default();
    peer.tsubasa = Tsubasa::default();
    Ok(peer)
}

pub fn generate_x25519() -> Result<(String, String), String> {
    let mut seed = [0u8; 32];
    rand::rng().fill_bytes(&mut seed);
    let secret = StaticSecret::from(seed);
    let public = X25519Public::from(&secret);
    Ok((
        URL_SAFE_NO_PAD.encode(secret.to_bytes()),
        URL_SAFE_NO_PAD.encode(public.as_bytes()),
    ))
}

pub fn generate_mldsa65() -> Result<(String, String), String> {
    let mut seed = [0u8; 32];
    rand::rng().fill_bytes(&mut seed);
    let (pk, _sk) = ml_dsa_65::KG::keygen_from_seed(&seed);
    let pub_bytes = pk.into_bytes();
    Ok((
        URL_SAFE_NO_PAD.encode(seed),
        URL_SAFE_NO_PAD.encode(pub_bytes.as_slice()),
    ))
}

fn vless_dot(mode: &str, ticket: &str, key: &[u8]) -> String {
    format!(
        "{}.{}.{}.{}",
        VLESS_SCHEME,
        mode,
        ticket,
        URL_SAFE_NO_PAD.encode(key)
    )
}

pub fn generate_vless_enc() -> Result<(String, String, String, String), String> {
    let mut chosen_priv = None;
    let mut chosen_pub = None;
    for _ in 0..8 {
        let mut seed = [0u8; 32];
        rand::rng().fill_bytes(&mut seed);
        let secret = StaticSecret::from(seed);
        let public = X25519Public::from(&secret);
        if public.as_bytes()[31] <= 127 {
            chosen_priv = Some(secret.to_bytes());
            chosen_pub = Some(*public.as_bytes());
            break;
        }
    }
    let priv_bytes =
        chosen_priv.ok_or_else(|| "VLESS encryption could not generate an X25519 key".to_string())?;
    let pub_bytes = chosen_pub.unwrap();
    let x_dec = vless_dot("random", "600s", &priv_bytes);
    let x_enc = vless_dot("random", "0rtt", &pub_bytes);

    let mut kem_seed = [0u8; 64];
    rand::rng().fill_bytes(&mut kem_seed);
    let dk = DecapsulationKey::<MlKem768>::from_seed(kem_seed.into());
    let ek_bytes = dk.encapsulation_key().to_bytes();
    let pq_dec = vless_dot("random", "600s", &kem_seed);
    let pq_enc = vless_dot("random", "0rtt", ek_bytes.as_slice());
    Ok((x_dec, x_enc, pq_dec, pq_enc))
}

fn unconfigured_tunnel(local: &LocalTLS) -> bool {
    let mut unconfigured = local.clone();
    unconfigured.listen_host.clear();
    unconfigured.listen_port = 0;
    unconfigured.is_zero()
}

fn effective_server_tunnels(node: &Node, local: &LocalTLS) -> Vec<TunnelEntry> {
    if !node.tunnels.is_empty() {
        let primary_id = node
            .tunnels
            .iter()
            .find(|t| t.enabled)
            .map(|t| t.id.clone());
        return node
            .tunnels
            .iter()
            .map(|entry| {
                let mut e = entry.clone();
                if primary_id.as_deref() == Some(entry.id.as_str()) {
                    e.tunnel = local.clone();
                }
                e
            })
            .collect();
    }
    vec![TunnelEntry {
        id: DEFAULT_TUNNEL_ID.to_string(),
        name: String::new(),
        enabled: true,
        tunnel: local.clone(),
        client_tunnel: None,
        connect_endpoints: Vec::new(),
    }]
}

fn resolve_gateway_tunnel_for_binding(
    gateway: &Node,
    b: &Binding,
    default_local: Option<&LocalTLS>,
) -> Result<(String, TunnelEntry), String> {
    if !gateway.tunnels.is_empty() {
        let primary_id = gateway
            .tunnels
            .iter()
            .find(|t| t.enabled)
            .map(|t| t.id.clone());
        let mut entry = if b.tunnel_id.is_empty() {
            gateway
                .tunnels
                .iter()
                .find(|t| t.enabled)
                .cloned()
                .ok_or_else(|| "gateway has no enabled tunnel".to_string())?
        } else {
            let mut found: Option<TunnelEntry> = None;
            for item in &gateway.tunnels {
                if item.id == b.tunnel_id {
                    if found.is_some() {
                        return Err("duplicate gateway tunnel id".to_string());
                    }
                    found = Some(item.clone());
                }
            }
            let item = found.ok_or_else(|| "binding tunnel is missing or disabled".to_string())?;
            if !item.enabled {
                return Err("binding tunnel is missing or disabled".to_string());
            }
            item
        };
        if let Some(loc) = default_local {
            if primary_id.as_deref() == Some(entry.id.as_str()) {
                entry.tunnel = loc.clone();
            }
        }
        return Ok((entry.id.clone(), entry));
    }
    if !b.tunnel_id.is_empty() && b.tunnel_id != DEFAULT_TUNNEL_ID {
        return Err("binding tunnel is missing or disabled".to_string());
    }
    let tun = default_local
        .cloned()
        .unwrap_or_else(|| gateway.tunnel.clone());
    Ok((
        DEFAULT_TUNNEL_ID.to_string(),
        TunnelEntry {
            id: DEFAULT_TUNNEL_ID.to_string(),
            name: String::new(),
            enabled: true,
            tunnel: tun,
            client_tunnel: gateway.client_tunnel.clone(),
            connect_endpoints: Vec::new(),
        },
    ))
}

fn idle_server(s: &Snapshot, local: &LocalTLS) -> bool {
    if s.node.role != "server" || !s.bindings.is_empty() || !s.mappings.is_empty() {
        return false;
    }
    effective_server_tunnels(&s.node, local)
        .iter()
        .filter(|e| e.enabled)
        .all(|e| unconfigured_tunnel(&e.tunnel))
}

pub fn enabled_endpoints(gateway: &Node) -> Vec<ConnectEndpoint> {
    let mut endpoints = gateway.connect_endpoints.clone();
    if endpoints.is_empty() && !gateway.address.is_empty() && gateway.port > 0 {
        endpoints.push(ConnectEndpoint {
            id: "primary".to_string(),
            name: "primary".to_string(),
            host: gateway.address.clone(),
            port: gateway.port,
            enabled: true,
        });
    }
    endpoints
        .into_iter()
        .filter(|ep| ep.enabled && host_ok(&ep.host) && port_ok(ep.port))
        .collect()
}

fn binding_gateway(mut gateway: Node, b: &Binding) -> Result<Node, String> {
    if gateway.id != b.server_id {
        return Err("binding references a foreign gateway".to_string());
    }
    if !gateway.tunnels.is_empty() || !b.tunnel_id.is_empty() {
        let (_, entry) = resolve_gateway_tunnel_for_binding(&gateway, b, None)?;
        let mut entry_eps = if !entry.connect_endpoints.is_empty() {
            entry.connect_endpoints.clone()
        } else {
            let mut base = if gateway.connect_endpoints.is_empty()
                && !gateway.address.is_empty()
                && gateway.port > 0
            {
                vec![ConnectEndpoint {
                    id: "primary".to_string(),
                    name: "primary".to_string(),
                    host: gateway.address.clone(),
                    port: gateway.port,
                    enabled: true,
                }]
            } else {
                gateway.connect_endpoints.clone()
            };
            if !gateway.tunnels.is_empty() && entry.tunnel.listen_port > 0 {
                for ep in &mut base {
                    ep.port = entry.tunnel.listen_port;
                }
            }
            base
        };
        if let Some(ep) = entry_eps
            .iter()
            .find(|ep| ep.enabled)
            .or_else(|| entry_eps.first())
        {
            gateway.address = ep.host.clone();
            gateway.port = ep.port;
        } else if entry.tunnel.listen_port > 0 {
            gateway.port = entry.tunnel.listen_port;
        }
        gateway.tunnels.clear();
        gateway.tunnel = entry.tunnel;
        gateway.client_tunnel = entry.client_tunnel;
        if gateway.connect_endpoints.is_empty() && entry_eps.len() == 1 && entry_eps[0].id == "primary"
        {
            entry_eps.clear();
        }
        gateway.connect_endpoints = entry_eps;
    }
    let all_endpoints = enabled_endpoints(&gateway);
    let mut down_endpoint: Option<ConnectEndpoint> = None;
    if !gateway.tunnel.xhttp.download_endpoint_id.is_empty() {
        for ep in &all_endpoints {
            if ep.id == gateway.tunnel.xhttp.download_endpoint_id {
                down_endpoint = Some(ep.clone());
                break;
            }
        }
        if down_endpoint.is_none() {
            return Err(
                "xhttp download endpoint is not an enabled authorized gateway endpoint".to_string(),
            );
        }
    }
    if b.connect_endpoint_id.is_empty() {
        return Ok(gateway);
    }
    let endpoints = if gateway.connect_endpoints.is_empty() {
        all_endpoints
    } else {
        gateway.connect_endpoints.clone()
    };
    let mut selected: Option<ConnectEndpoint> = None;
    let mut matches = 0;
    for ep in endpoints {
        if ep.id == b.connect_endpoint_id {
            selected = Some(ep);
            matches += 1;
        }
    }
    let selected = selected.ok_or_else(|| {
        "binding connect endpoint is missing, disabled or invalid".to_string()
    })?;
    if matches != 1 || !selected.enabled || !host_ok(&selected.host) || !port_ok(selected.port) {
        return Err("binding connect endpoint is missing, disabled or invalid".to_string());
    }
    let mut next_eps = vec![selected.clone()];
    if let Some(down) = down_endpoint {
        if down.id != selected.id {
            next_eps.push(down);
        }
    }
    gateway.connect_endpoints = next_eps;
    Ok(gateway)
}

fn gateway_client_config(local: &LocalTLS, gateway: &Node) -> Result<LocalTLS, String> {
    if !local.is_zero() {
        return Err("client-local tunnel overrides are not allowed".to_string());
    }
    let config = gateway.tunnel.clone();
    require_transport_security(&config)?;
    validate_client_template(&config)?;
    if config.reality.enabled() {
        reality_names(&config.reality, &gateway.address)?;
    }
    Ok(config)
}

fn mapping_net(network: &str) -> &str {
    if network == "udp" {
        "udp"
    } else {
        "tcp"
    }
}

pub fn validate(s: &Snapshot, local: &LocalTLS) -> Result<(), String> {
    let bad = |msg: &str| Err(format!("invalid snapshot: {}", msg));
    if s.node.role == "client"
        && (!local.is_zero()
            || !s.node.tunnel.is_zero()
            || s.node.client_tunnel.is_some()
            || !s.node.tunnels.is_empty())
    {
        return bad("client-local tunnel settings are not allowed; use gateway templates");
    }
    if s.node.role == "server" {
        if s.node.tunnels.len() > MAX_SERVER_TUNNELS {
            return bad("too many server tunnels");
        }
        if !s.node.tunnels.is_empty() {
            let mut seen_tids = HashSet::new();
            let mut enabled_cnt = 0usize;
            for entry in &s.node.tunnels {
                if !identifier_ok(&entry.id)
                    || !seen_tids.insert(entry.id.clone())
                    || entry.client_tunnel.is_some()
                {
                    return bad("server tunnel identity or read-only client_tunnel");
                }
                if entry.enabled {
                    enabled_cnt += 1;
                }
            }
            if enabled_cnt == 0 {
                return bad("server must have at least one enabled tunnel");
            }
        }
        let srv_tunnels = effective_server_tunnels(&s.node, local);
        for entry in &srv_tunnels {
            if !entry.enabled {
                continue;
            }
            if let Err(e) = check_exclusive("server", &entry.tunnel) {
                return bad(&e);
            }
            if !idle_server(s, local) && !unconfigured_tunnel(&entry.tunnel) {
                if let Err(e) = check_bootstrap("server", &entry.tunnel) {
                    return bad(&e);
                }
            }
            if entry.tunnel.reality.enabled()
                && (!entry.tunnel.cert_pem.is_empty()
                    || !entry.tunnel.key_pem.is_empty()
                    || !entry.tunnel.ca_pem.is_empty())
            {
                return bad("REALITY cannot be combined with data-plane certificate PEM");
            }
        }
    } else {
        if let Err(e) = check_exclusive(&s.node.role, local) {
            return bad(&e);
        }
        if s.node.role != "client" || s.bindings.is_empty() {
            if let Err(e) = check_bootstrap(&s.node.role, local) {
                return bad(&e);
            }
        }
        if local.reality.enabled()
            && (!local.cert_pem.is_empty() || !local.key_pem.is_empty() || !local.ca_pem.is_empty())
        {
            return bad("REALITY cannot be combined with data-plane certificate PEM");
        }
    }
    if s.revision < 0
        || !identifier_ok(&s.node.id)
        || s.node.revoked
        || (s.node.role != "server" && s.node.role != "client")
    {
        return bad("node or revision");
    }
    let mut gateways = HashMap::new();
    for n in &s.nodes {
        if !identifier_ok(&n.id) || n.role != "server" || n.revoked {
            return bad("related gateway");
        }
        if gateways.insert(n.id.clone(), n.clone()).is_some() {
            return bad("duplicate gateway");
        }
    }
    if s.node.role == "server" {
        gateways.insert(s.node.id.clone(), s.node.clone());
    }
    let mut bindings = HashMap::new();
    let mut binding_tids: HashSet<String> = HashSet::new();
    let mut domains = HashSet::new();
    let mut users = HashSet::new();
    let mut pairs = HashSet::new();
    for b in &s.bindings {
        if !identifier_ok(&b.id)
            || !identifier_ok(&b.server_id)
            || !identifier_ok(&b.client_id)
            || (!b.tunnel_id.is_empty() && !identifier_ok(&b.tunnel_id))
            || !uuid_ok(&b.uuid)
            || !host_ok(&b.domain)
            || b.domain.parse::<IpAddr>().is_ok()
            || !b.domain.contains('.')
        {
            return bad("binding identity or domain");
        }
        if (s.node.role == "server" && b.server_id != s.node.id)
            || (s.node.role == "client" && b.client_id != s.node.id)
        {
            return bad("foreign binding");
        }
        let n = gateways
            .get(&b.server_id)
            .cloned()
            .ok_or_else(|| "invalid snapshot: missing gateway".to_string())?;
        let (eff_tid, _) = match resolve_gateway_tunnel_for_binding(
            &n,
            b,
            if s.node.role == "server" {
                Some(local)
            } else {
                None
            },
        ) {
            Ok(v) => v,
            Err(e) => return bad(&e),
        };
        let pair = (
            b.server_id.clone(),
            eff_tid.clone(),
            b.client_id.clone(),
            b.connect_endpoint_id.clone(),
        );
        if bindings.contains_key(&b.id)
            || domains.contains(&b.domain)
            || users.contains(&b.uuid.to_ascii_lowercase())
            || pairs.contains(&pair)
        {
            return bad("duplicate binding, domain, identity or association");
        }
        let n = match binding_gateway(n, b) {
            Ok(g) => g,
            Err(e) => return bad(&e),
        };
        if s.node.role == "client" && enabled_endpoints(&n).is_empty() {
            return bad("gateway has no enabled connect endpoint");
        }
        if s.node.role == "client" {
            if let Err(e) = gateway_client_config(local, &n) {
                return bad(&format!("gateway {}: {}", n.id, e));
            }
        }
        if s.node.role == "client" && !n.tunnel.xhttp.download_endpoint_id.is_empty() {
            let found = enabled_endpoints(&n)
                .iter()
                .any(|ep| ep.id == n.tunnel.xhttp.download_endpoint_id);
            if !found {
                return bad("xhttp download endpoint is not an enabled authorized gateway endpoint");
            }
        }
        binding_tids.insert(eff_tid);
        bindings.insert(b.id.clone(), b.clone());
        domains.insert(b.domain.clone());
        users.insert(b.uuid.to_ascii_lowercase());
        pairs.insert(pair);
    }

    let mut listeners: Vec<(String, i64, i64, String)> = Vec::new();
    if s.node.role == "server" {
        let srv_tunnels = effective_server_tunnels(&s.node, local);
        for entry in &srv_tunnels {
            if !entry.enabled {
                continue;
            }
            let t_local = &entry.tunnel;
            let has_bindings = binding_tids.contains(&entry.id);
            if listen_host(&t_local.listen_host).parse::<IpAddr>().is_err() {
                return bad("transport listen IP");
            }
            if has_bindings && !port_ok(t_local.listen_port) {
                return bad("transport listen port");
            }
            if has_bindings || (port_ok(t_local.listen_port) && !unconfigured_tunnel(t_local)) {
                let addr_for_reality = entry
                    .connect_endpoints
                    .iter()
                    .find(|ep| ep.enabled)
                    .map(|ep| ep.host.as_str())
                    .unwrap_or(s.node.address.as_str());
                if has_bindings {
                    if t_local.reality.enabled() {
                        if let Err(e) = check_reality_server(&t_local.reality, addr_for_reality) {
                            return bad(&e);
                        }
                    } else if (t_local.hysteria2.enabled() || t_local.transport_security == "tls")
                        && (t_local.cert_pem.is_empty() || t_local.key_pem.is_empty())
                    {
                        return bad("server TLS certificate and key required");
                    }
                }
                let (network, port_end) = if t_local.tsubasa.enabled() {
                    let end = t_local.listen_port + i64::from(t_local.tsubasa.effective_port_count()) - 1;
                    ("udp", end)
                } else if t_local.hysteria2.enabled()
                    || (t_local.xhttp.enabled() && t_local.xhttp.http_version == "3")
                {
                    ("udp", t_local.listen_port)
                } else {
                    ("tcp", t_local.listen_port)
                };
                let h = listen_host(&t_local.listen_host).to_string();
                let ip: IpAddr = h.parse().unwrap();
                for (eh, estart, eend, en) in &listeners {
                    let eip: IpAddr = eh.parse().unwrap();
                    let range_overlaps = t_local.listen_port <= *eend && *estart <= port_end;
                    if *en == network && range_overlaps && listen_overlap_ips(ip, eip) {
                        return bad("overlapping listeners");
                    }
                }
                listeners.push((h, t_local.listen_port, port_end, network.to_string()));
            }
        }
    }

    let mut ids = HashSet::new();
    let mut names = HashSet::new();
    for m in &s.mappings {
        if let Err(e) = bandwidth_bytes(&m.bandwidth_limit) {
            return bad(&e);
        }
        if let Err(e) = m.effective_mux_type() {
            return bad(&e);
        }
        if !identifier_ok(&m.id)
            || m.name.trim().is_empty()
            || ids.contains(&m.id)
            || names.contains(&m.name)
        {
            return bad("mapping ID or name");
        }
        ids.insert(m.id.clone());
        names.insert(m.name.clone());
        let b = match bindings.get(&m.binding_id) {
            Some(b) => b,
            None => return bad("mapping references missing binding"),
        };
        if m.connect_endpoint_id != b.connect_endpoint_id {
            return bad("mapping connect endpoint differs from binding");
        }
        if !m.tunnel_id.is_empty() && !b.tunnel_id.is_empty() && m.tunnel_id != b.tunnel_id {
            return bad("mapping tunnel differs from binding");
        }
        if !(1..=32).contains(&m.pool) {
            return bad("mapping pool must be from 1 to 32");
        }
        if !m.network.is_empty() && m.network != "tcp" && m.network != "udp" {
            return bad("mapping network");
        }
        if !port_ok(m.listen_port)
            || !port_ok(m.target_port)
            || !host_ok(&m.target_host)
            || listen_host(&m.listen_host).parse::<IpAddr>().is_err()
        {
            return bad("mapping host or port");
        }
        if domains.contains(&m.target_host) {
            return bad("target overlaps reverse control domain");
        }
        if m.enabled && s.node.role == "server" {
            let h = listen_host(&m.listen_host).to_string();
            let ip: IpAddr = h.parse().unwrap();
            let network = mapping_net(&m.network).to_string();
            for (eh, estart, eend, en) in &listeners {
                let eip: IpAddr = eh.parse().unwrap();
                if *en == network
                    && m.listen_port <= *eend
                    && *estart <= m.listen_port
                    && listen_overlap_ips(ip, eip)
                {
                    return bad("overlapping listeners");
                }
            }
            listeners.push((h, m.listen_port, m.listen_port, network));
        }
    }
    if s.node.role == "client" && s.bindings.is_empty() && local.reality.enabled() {
        if let Err(e) = check_reality_client(&local.reality) {
            return bad(&e);
        }
    }
    Ok(())
}

#[derive(Serialize)]
struct PolicyInbound {
    tag: String,
    listen: String,
    port: i64,
}

#[derive(Serialize)]
struct PolicyMuxSetting {
    enabled: bool,
}

#[derive(Serialize)]
struct PolicyOutbound {
    protocol: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    tag: Option<String>,
    #[serde(rename = "allowInsecure", skip_serializing_if = "Option::is_none")]
    allow_insecure: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    mux: Option<PolicyMuxSetting>,
}

#[derive(Serialize)]
struct PolicyRule {
    #[serde(rename = "inboundTag", skip_serializing_if = "Vec::is_empty")]
    inbound_tag: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    user: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    domain: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    network: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    port: Option<String>,
    #[serde(rename = "outboundTag")]
    outbound_tag: String,
}

#[derive(Serialize)]
struct PolicyRouting {
    rules: Vec<PolicyRule>,
}

#[derive(Serialize)]
struct PolicyDoc {
    inbounds: Vec<PolicyInbound>,
    outbounds: Vec<PolicyOutbound>,
    routing: PolicyRouting,
}

fn ordered_snapshot(mut s: Snapshot) -> Snapshot {
    s.nodes.sort_by(|a, b| a.id.cmp(&b.id));
    s.bindings.sort_by(|a, b| a.id.cmp(&b.id));
    s.mappings.sort_by(|a, b| a.id.cmp(&b.id));
    s
}

fn binding_mux(mappings: &[Mapping], binding: &str) -> bool {
    mappings
        .iter()
        .any(|m| m.enabled && m.binding_id == binding && mapping_net(&m.network) == "tcp" && m.mux)
}

pub fn build(s: &Snapshot, local: &LocalTLS) -> Result<Vec<u8>, String> {
    let s = ordered_snapshot(s.clone());
    validate(&s, local)?;
    let mut doc = PolicyDoc {
        inbounds: Vec::new(),
        outbounds: vec![PolicyOutbound {
            protocol: "blackhole".to_string(),
            tag: Some("reject".to_string()),
            allow_insecure: None,
            mux: None,
        }],
        routing: PolicyRouting { rules: Vec::new() },
    };
    if s.node.role == "server" && !s.bindings.is_empty() {
        if s.node.tunnels.is_empty() {
            doc.inbounds.push(PolicyInbound {
                tag: "transport".to_string(),
                listen: listen_host(&local.listen_host).to_string(),
                port: local.listen_port,
            });
        } else {
            let active_tids: HashSet<String> = s
                .bindings
                .iter()
                .filter_map(|b| {
                    resolve_gateway_tunnel_for_binding(&s.node, b, Some(local))
                        .ok()
                        .map(|(tid, _)| tid)
                })
                .collect();
            for entry in effective_server_tunnels(&s.node, local) {
                if entry.enabled && active_tids.contains(&entry.id) {
                    doc.inbounds.push(PolicyInbound {
                        tag: format!("transport-{}", entry.id),
                        listen: listen_host(&entry.tunnel.listen_host).to_string(),
                        port: entry.tunnel.listen_port,
                    });
                }
            }
        }
    }
    for b in &s.bindings {
        if s.node.role == "server" {
            let in_tag = if s.node.tunnels.is_empty() {
                "transport".to_string()
            } else {
                let (eff_tid, _) =
                    resolve_gateway_tunnel_for_binding(&s.node, b, Some(local))?;
                format!("transport-{}", eff_tid)
            };
            doc.routing.rules.push(PolicyRule {
                inbound_tag: vec![in_tag],
                user: vec![b.uuid.to_ascii_lowercase()],
                domain: vec![format!("full:{}", b.domain)],
                network: Some("tcp".to_string()),
                port: Some("0".to_string()),
                outbound_tag: format!("portal-{}", b.id),
            });
        } else {
            let mut protocol = "vless".to_string();
            for gateway in &s.nodes {
                if gateway.id == b.server_id {
                    if let Ok(bound_gw) = binding_gateway(gateway.clone(), b) {
                        protocol = bound_gw.tunnel.effective_protocol().to_string();
                    } else {
                        protocol = gateway.tunnel.effective_protocol().to_string();
                    }
                    break;
                }
            }
            doc.outbounds.push(PolicyOutbound {
                protocol,
                tag: Some(format!("tunnel-{}", b.id)),
                allow_insecure: Some(false),
                mux: Some(PolicyMuxSetting {
                    enabled: binding_mux(&s.mappings, &b.id),
                }),
            });
            doc.routing.rules.push(PolicyRule {
                inbound_tag: vec![format!("bridge-{}", b.id)],
                user: Vec::new(),
                domain: vec![format!("full:{}", b.domain)],
                network: Some("tcp".to_string()),
                port: Some("0".to_string()),
                outbound_tag: format!("tunnel-{}", b.id),
            });
        }
    }
    for m in &s.mappings {
        if !m.enabled {
            continue;
        }
        let domain = if crate::config::parse_ip_host(&m.target_host).is_some() {
            vec![format!("ip:{}", m.target_host)]
        } else {
            vec![format!("full:{}", m.target_host)]
        };
        if s.node.role == "server" {
            let tag = format!("mapping-{}", m.id);
            doc.inbounds.push(PolicyInbound {
                tag: tag.clone(),
                listen: listen_host(&m.listen_host).to_string(),
                port: m.listen_port,
            });
            doc.routing.rules.push(PolicyRule {
                inbound_tag: vec![tag],
                user: Vec::new(),
                domain,
                network: Some("tcp".to_string()),
                port: Some(m.target_port.to_string()),
                outbound_tag: format!("portal-{}", m.binding_id),
            });
        } else {
            doc.routing.rules.push(PolicyRule {
                inbound_tag: vec![format!("bridge-{}", m.binding_id)],
                user: Vec::new(),
                domain,
                network: Some("tcp".to_string()),
                port: Some(m.target_port.to_string()),
                outbound_tag: "authorized".to_string(),
            });
        }
    }
    doc.routing.rules.push(PolicyRule {
        inbound_tag: Vec::new(),
        user: Vec::new(),
        domain: Vec::new(),
        network: Some("tcp,udp".to_string()),
        port: None,
        outbound_tag: "reject".to_string(),
    });
    serde_json::to_vec(&doc).map_err(|e| e.to_string())
}

fn same_configuration(a: &Snapshot, b: &Snapshot) -> bool {
    fn canonical(s: &Snapshot) -> Snapshot {
        let mut s = ordered_snapshot(s.clone());
        s.revision = 0;
        fn clear_status(n: &mut Node) {
            n.name.clear();
            n.mode.clear();
            n.desired_revision = 0;
            n.applied_revision = 0;
            n.exported_revision = 0;
            n.last_seen = 0;
            n.error.clear();
            for ep in &mut n.connect_endpoints {
                ep.name.clear();
            }
            for t in &mut n.tunnels {
                t.name.clear();
                for ep in &mut t.connect_endpoints {
                    ep.name.clear();
                }
            }
        }
        clear_status(&mut s.node);
        for n in &mut s.nodes {
            clear_status(n);
        }
        for m in &mut s.mappings {
            m.name.clear();
        }
        s
    }
    canonical(a) == canonical(b)
}

fn idle_snapshot(s: &Snapshot) -> bool {
    if !s.bindings.is_empty() {
        return false;
    }
    !s.mappings.iter().any(|m| m.enabled)
}

// VLESS v0 + Veilink Multiplexing Framing Helpers
pub fn parse_uuid(text: &str) -> Result<[u8; 16], String> {
    let clean = text.replace('-', "");
    let raw = hex::decode(clean).map_err(|_| "invalid uuid".to_string())?;
    raw.try_into().map_err(|_| "invalid uuid".to_string())
}

pub async fn write_vless<W: AsyncWrite + Unpin>(
    w: &mut W,
    id: [u8; 16],
    host: &str,
    port: u16,
) -> Result<(), String> {
    write_vless_with_flow(w, id, host, port, "").await
}

fn encode_vless_request_into(
    buf: &mut Vec<u8>,
    id: [u8; 16],
    host: &str,
    port: u16,
    flow: &str,
) -> Result<(), String> {
    let addons = vision::encode_flow(flow);
    if addons.len() > 255 {
        return Err("vless addons too large".to_string());
    }
    buf.reserve(32 + addons.len() + host.len());
    buf.push(0); // version 0
    buf.extend_from_slice(&id);
    buf.push(addons.len() as u8);
    buf.extend_from_slice(&addons);
    buf.push(1); // cmd = TCP
    buf.extend_from_slice(&port.to_be_bytes());
    if let Some(ip) = crate::config::parse_ip_host(host) {
        match ip {
            IpAddr::V4(v4) => {
                buf.push(1);
                buf.extend_from_slice(&v4.octets());
            }
            IpAddr::V6(v6) => {
                buf.push(3);
                buf.extend_from_slice(&v6.octets());
            }
        }
    } else {
        if host.is_empty() || host.len() > 253 {
            return Err("invalid address".to_string());
        }
        buf.push(2);
        buf.push(host.len() as u8);
        buf.extend_from_slice(host.as_bytes());
    }
    Ok(())
}

pub async fn write_vless_with_flow<W: AsyncWrite + Unpin>(
    w: &mut W,
    id: [u8; 16],
    host: &str,
    port: u16,
    flow: &str,
) -> Result<(), String> {
    let mut buf = Vec::with_capacity(64 + host.len());
    encode_vless_request_into(&mut buf, id, host, port, flow)?;
    w.write_all(&buf).await.map_err(|e| e.to_string())
}

pub async fn read_vless<R: AsyncRead + Unpin>(
    r: &mut R,
) -> Result<([u8; 16], String, u16), String> {
    let (id, host, port, _) = read_vless_with_flow(r).await?;
    Ok((id, host, port))
}

pub async fn read_vless_with_flow<R: AsyncRead + Unpin>(
    r: &mut R,
) -> Result<([u8; 16], String, u16, String), String> {
    let mut first = [0u8; 1];
    r.read_exact(&mut first).await.map_err(|e| e.to_string())?;
    if first[0] != 0 {
        return Err("unsupported vless version".to_string());
    }
    read_vless_after_version(r).await
}

async fn read_vless_after_version<R: AsyncRead + Unpin>(
    r: &mut R,
) -> Result<([u8; 16], String, u16, String), String> {
    let mut head = [0u8; 17];
    r.read_exact(&mut head).await.map_err(|e| e.to_string())?;
    let mut id = [0u8; 16];
    id.copy_from_slice(&head[..16]);
    let addons = head[16] as usize;
    let mut flow = String::new();
    if addons > 0 {
        let mut addon_buf = vec![0u8; addons];
        r.read_exact(&mut addon_buf)
            .await
            .map_err(|e| e.to_string())?;
        flow = vision::decode_flow(&addon_buf)?;
    }
    let mut rest = [0u8; 4];
    r.read_exact(&mut rest).await.map_err(|e| e.to_string())?;
    if rest[0] != 1 {
        return Err("only tcp is supported".to_string());
    }
    let port = u16::from_be_bytes([rest[1], rest[2]]);
    let host = match rest[3] {
        1 => {
            let mut ip = [0u8; 4];
            r.read_exact(&mut ip).await.map_err(|e| e.to_string())?;
            IpAddr::from(ip).to_string()
        }
        3 => {
            let mut ip = [0u8; 16];
            r.read_exact(&mut ip).await.map_err(|e| e.to_string())?;
            IpAddr::from(ip).to_string()
        }
        2 => {
            let mut len = [0u8; 1];
            r.read_exact(&mut len).await.map_err(|e| e.to_string())?;
            let n = len[0] as usize;
            if n == 0 || n > 253 {
                return Err("invalid domain".to_string());
            }
            let mut domain = vec![0u8; n];
            r.read_exact(&mut domain).await.map_err(|e| e.to_string())?;
            String::from_utf8(domain).map_err(|_| "invalid domain".to_string())?
        }
        _ => return Err("invalid address type".to_string()),
    };
    Ok((id, host, port, flow))
}

async fn respond_plain_vless_http_probe<IO: AsyncRead + AsyncWrite + Unpin>(
    io: &mut IO,
    first_byte: u8,
) {
    let mut buf = Vec::with_capacity(512);
    buf.push(first_byte);
    let mut tmp = [0u8; 512];
    let _ = tokio::time::timeout(Duration::from_millis(180), async {
        while buf.len() < 512 {
            match io.read(&mut tmp).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    buf.extend_from_slice(&tmp[..n]);
                    if buf.starts_with(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")
                        || buf.windows(4).any(|w| w == b"\r\n\r\n")
                    {
                        break;
                    }
                }
            }
        }
    })
    .await;

    if buf.starts_with(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n") {
        const H2_SERVER_PREFACE_GOAWAY: &[u8] = &[
            0x00, 0x00, 0x12, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00,
            0x80, 0x00, 0x04, 0x00, 0x01, 0x00, 0x00, 0x00, 0x05, 0x00, 0x00, 0x40, 0x00, 0x00,
            0x00, 0x08, 0x07, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00,
        ];
        let _ = io.write_all(H2_SERVER_PREFACE_GOAWAY).await;
        let _ = io.flush().await;
        let _ = io.shutdown().await;
        return;
    }

    let is_http1 = matches!(
        buf.get(..4),
        Some(b"GET " | b"HEAD" | b"POST" | b"PUT " | b"OPTI" | b"DELE" | b"PATC")
    );
    if is_http1 {
        const NGINX_404_BODY: &[u8] = b"<html>\r\n<head><title>404 Not Found</title></head>\r\n<body>\r\n<center><h1>404 Not Found</h1></center>\r\n<hr><center>nginx</center>\r\n</body>\r\n</html>\r\n";
        let resp = format!(
            "HTTP/1.1 404 Not Found\r\nServer: nginx\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            NGINX_404_BODY.len()
        );
        let _ = io.write_all(resp.as_bytes()).await;
        if !buf.starts_with(b"HEAD") {
            let _ = io.write_all(NGINX_404_BODY).await;
        }
        let _ = io.flush().await;
        let _ = io.shutdown().await;
    }
}

pub fn encode_xudp(pkt: &[u8]) -> Vec<u8> {
    mux_proto::encode_xudp_keep(0, pkt)
}

pub fn decode_xudp(frame: &[u8]) -> Result<&[u8], String> {
    mux_proto::decode_xudp_packet(frame).map(|d| d.payload)
}

pub async fn write_frame<W: AsyncWrite + Unpin>(
    w: &mut W,
    kind: u8,
    id: u32,
    payload: &[u8],
) -> Result<(), String> {
    if payload.len() > MAX_PAYLOAD {
        return Err("frame too large".to_string());
    }
    if payload.is_empty() {
        let mut head = [0u8; 7];
        head[0] = kind;
        head[1..5].copy_from_slice(&id.to_be_bytes());
        head[5..7].copy_from_slice(&0u16.to_be_bytes());
        w.write_all(&head).await.map_err(|e| e.to_string())?;
    } else {
        let mut buf = Vec::with_capacity(7 + payload.len());
        append_frame(&mut buf, kind, id, payload)?;
        w.write_all(&buf).await.map_err(|e| e.to_string())?;
    }
    Ok(())
}

#[inline]
fn append_frame(buf: &mut Vec<u8>, kind: u8, id: u32, payload: &[u8]) -> Result<(), String> {
    if payload.len() > MAX_PAYLOAD {
        return Err("frame too large".to_string());
    }
    buf.reserve(FRAME_HDR_LEN + payload.len());
    buf.push(kind);
    buf.extend_from_slice(&id.to_be_bytes());
    buf.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    buf.extend_from_slice(payload);
    Ok(())
}

pub async fn read_frame<R: AsyncRead + Unpin>(r: &mut R) -> Result<(u8, u32, Vec<u8>), String> {
    let mut head = [0u8; 7];
    r.read_exact(&mut head).await.map_err(|e| e.to_string())?;
    let kind = head[0];
    let id = u32::from_be_bytes([head[1], head[2], head[3], head[4]]);
    let len = u16::from_be_bytes([head[5], head[6]]) as usize;
    if len > MAX_PAYLOAD {
        return Err("frame too large".to_string());
    }
    let mut payload = vec![0u8; len];
    if len > 0 {
        r.read_exact(&mut payload).await.map_err(|e| e.to_string())?;
    }
    Ok((kind, id, payload))
}


#[derive(Clone)]
struct SessionSender {
    ctrl_tx: mpsc::Sender<(u8, u32, Vec<u8>)>,
    data_tx: mpsc::Sender<(u8, u32, Vec<u8>)>,
}

impl SessionSender {
    fn new(
        ctrl_tx: mpsc::Sender<(u8, u32, Vec<u8>)>,
        data_tx: mpsc::Sender<(u8, u32, Vec<u8>)>,
    ) -> Self {
        Self { ctrl_tx, data_tx }
    }

    #[inline]
    fn is_closed(&self) -> bool {
        self.ctrl_tx.is_closed() || self.data_tx.is_closed()
    }

    #[inline]
    async fn send_ctrl(&self, kind: u8, id: u32, payload: Vec<u8>) -> Result<(), ()> {
        self.ctrl_tx.send((kind, id, payload)).await.map_err(|_| ())
    }

    #[inline]
    fn send_ctrl_bg(&self, kind: u8, id: u32, payload: Vec<u8>) {
        if let Err(mpsc::error::TrySendError::Full(item)) =
            self.ctrl_tx.try_send((kind, id, payload))
        {
            if let Ok(rt) = tokio::runtime::Handle::try_current() {
                let tx = self.ctrl_tx.clone();
                rt.spawn(async move {
                    let _ = tx.send(item).await;
                });
            }
        }
    }

    #[inline]
    async fn send_data(&self, kind: u8, id: u32, payload: Vec<u8>) -> Result<(), ()> {
        self.data_tx.send((kind, id, payload)).await.map_err(|_| ())
    }
}

#[derive(Clone)]
struct SessionHandle {
    sender: SessionSender,
    data_max_cap: usize,
    streams: Arc<Mutex<HashMap<u32, mpsc::Sender<(u8, Vec<u8>)>>>>,
    next_id: Arc<AtomicU32>,
    last_rx_ms: Arc<AtomicU64>,
    last_data_ms: Arc<AtomicU64>,
    unanswered_pings: Arc<AtomicU32>,
    ping_sent_ms: Arc<AtomicU64>,
    active_streams: Arc<AtomicUsize>,
    in_flight_dials: Arc<AtomicUsize>,
    killed: Arc<AtomicBool>,
    kill_tx: watch::Sender<bool>,
}

impl SessionHandle {
    fn new(
        ctrl_tx: mpsc::Sender<(u8, u32, Vec<u8>)>,
        data_tx: mpsc::Sender<(u8, u32, Vec<u8>)>,
        streams: Arc<Mutex<HashMap<u32, mpsc::Sender<(u8, Vec<u8>)>>>>,
    ) -> (Self, watch::Receiver<bool>) {
        let data_max_cap = data_tx.max_capacity();
        let (kill_tx, kill_rx) = watch::channel(false);
        (
            Self {
                sender: SessionSender::new(ctrl_tx, data_tx),
                data_max_cap,
                streams,
                next_id: Arc::new(AtomicU32::new(1)),
                last_rx_ms: Arc::new(AtomicU64::new(mono_now_ms())),
                last_data_ms: Arc::new(AtomicU64::new(0)),
                unanswered_pings: Arc::new(AtomicU32::new(0)),
                ping_sent_ms: Arc::new(AtomicU64::new(0)),
                active_streams: Arc::new(AtomicUsize::new(0)),
                in_flight_dials: Arc::new(AtomicUsize::new(0)),
                killed: Arc::new(AtomicBool::new(false)),
                kill_tx,
            },
            kill_rx,
        )
    }

    #[inline]
    fn reserve_dial(&self) -> hysteria2::ActiveStreamGuard {
        self.in_flight_dials.fetch_add(1, Ordering::Relaxed);
        self.touch_data();
        hysteria2::ActiveStreamGuard(self.in_flight_dials.clone())
    }

    #[inline]
    fn touch_data(&self) {
        self.last_data_ms.store(mono_now_ms(), Ordering::Relaxed);
    }

    #[inline]
    fn is_closed(&self) -> bool {
        self.killed.load(Ordering::Relaxed) || self.sender.is_closed()
    }

    fn evict(&self) {
        self.killed.store(true, Ordering::Relaxed);
        let _ = self.kill_tx.send(true);
        self.streams.lock().unwrap().clear();
        self.active_streams.store(0, Ordering::Relaxed);
    }

    #[inline]
    fn touch_rx(&self) {
        self.last_rx_ms.store(mono_now_ms(), Ordering::Relaxed);
        self.unanswered_pings.store(0, Ordering::Relaxed);
        self.ping_sent_ms.store(0, Ordering::Relaxed);
    }

    #[inline]
    fn note_ping_sent(&self) {
        let prev = self.unanswered_pings.fetch_add(1, Ordering::Relaxed);
        if prev == 0 {
            self.ping_sent_ms.store(mono_now_ms(), Ordering::Relaxed);
        }
    }

    #[inline]
    fn maybe_probe_on_open(&self) {
        let now = mono_now_ms();
        if now.saturating_sub(self.last_rx_ms.load(Ordering::Relaxed)) >= OPPORTUNISTIC_PING_IDLE_MS
            && self
                .unanswered_pings
                .compare_exchange(0, 1, Ordering::Relaxed, Ordering::Relaxed)
                .is_ok()
        {
            self.ping_sent_ms.store(now, Ordering::Relaxed);
            self.sender.send_ctrl_bg(FRAME_PING, 0, Vec::new());
        }
    }

    #[inline]
    fn is_suspect(&self, now_ms: u64) -> bool {
        let unans = self.unanswered_pings.load(Ordering::Relaxed);
        if unans >= 2 {
            return true;
        }
        if unans == 1 {
            let sent = self.ping_sent_ms.load(Ordering::Relaxed);
            if sent > 0 && now_ms.saturating_sub(sent) > PING_SUSPECT_MS {
                return true;
            }
        }
        false
    }

    #[inline]
    fn load_score(&self) -> usize {
        let active = self
            .active_streams
            .load(Ordering::Relaxed)
            .saturating_add(self.in_flight_dials.load(Ordering::Relaxed));
        let queued = self.data_max_cap.saturating_sub(self.sender.data_tx.capacity());
        active.saturating_mul(4).saturating_add(queued)
    }

    fn open_stream(&self) -> Option<(u32, mpsc::Receiver<(u8, Vec<u8>)>)> {
        if self.is_closed() {
            return None;
        }
        let mut map = self.streams.lock().unwrap();
        if map.len() >= MAX_STREAMS {
            self.active_streams.store(map.len(), Ordering::Relaxed);
            return None;
        }
        let mut id = self.next_id.fetch_add(1, Ordering::Relaxed);
        while id == 0 || map.contains_key(&id) {
            id = self.next_id.fetch_add(1, Ordering::Relaxed);
        }
        let (tx, rx) = mpsc::channel(STREAM_CHAN_CAP);
        map.insert(id, tx);
        self.active_streams.store(map.len(), Ordering::Relaxed);
        self.touch_data();
        Some((id, rx))
    }

    fn close_stream(&self, id: u32) {
        let mut map = self.streams.lock().unwrap();
        map.remove(&id);
        self.active_streams.store(map.len(), Ordering::Relaxed);
    }
}

type SessionMap = Arc<Mutex<HashMap<String, Vec<SessionHandle>>>>;

/// Selects the healthiest, warmest, least-loaded session for a binding.
/// Avoids blind round-robin across idle pool connections (`pool=12`), which previously kept
/// every socket data-idle >10s and triggered QUIC BBR `ProbeRtt` / TCP `slow_start_after_idle`
/// stalls on every sparse request, while still spilling immediately to idle sessions whenever
/// concurrent streams arrive (`score > 0`).
fn pick_session(sessions: &SessionMap, binding_id: &str) -> Option<SessionHandle> {
    let now_ms = mono_now_ms();
    let guard = sessions.lock().unwrap();
    let list = guard.get(binding_id)?;
    let mut first_alive: Option<&SessionHandle> = None;
    let mut has_healthy_fresh = false;
    let mut has_any_fresh = false;
    for h in list {
        if h.is_closed() || h.active_streams.load(Ordering::Relaxed) >= MAX_STREAMS {
            continue;
        }
        if first_alive.is_none() {
            first_alive = Some(h);
        }
        if now_ms.saturating_sub(h.last_rx_ms.load(Ordering::Relaxed)) <= SESSION_FRESH_RX_MS {
            has_any_fresh = true;
            if !h.is_suspect(now_ms) {
                has_healthy_fresh = true;
                break;
            }
        }
    }
    first_alive?;
    let mut best: Option<&SessionHandle> = None;
    let mut best_key = (usize::MAX, true, u64::MAX, usize::MAX);
    for (idx, h) in list.iter().enumerate() {
        if h.is_closed() || h.active_streams.load(Ordering::Relaxed) >= MAX_STREAMS {
            continue;
        }
        let is_fresh =
            now_ms.saturating_sub(h.last_rx_ms.load(Ordering::Relaxed)) <= SESSION_FRESH_RX_MS;
        let suspect = h.is_suspect(now_ms);
        if has_healthy_fresh && (!is_fresh || suspect) {
            continue;
        }
        if !has_healthy_fresh && has_any_fresh && !is_fresh {
            continue;
        }
        let ping_penalty = if suspect {
            (h.unanswered_pings.load(Ordering::Relaxed) as usize).saturating_mul(256)
        } else {
            0
        };
        let score = h.load_score().saturating_add(ping_penalty);
        let last_data = h.last_data_ms.load(Ordering::Relaxed);
        let is_warm =
            last_data > 0 && now_ms.saturating_sub(last_data) <= WARM_DATA_WINDOW_MS;
        let key = (score, !is_warm, u64::MAX.saturating_sub(last_data), idx);
        if key < best_key {
            best_key = key;
            best = Some(h);
        }
    }
    best.or(first_alive).cloned()
}

/// Selects the warmest healthy Hysteria2 QUIC server session for a binding.
/// Because QUIC bidirectional streams do not suffer cross-stream head-of-line blocking,
/// streams pack onto the warmest active QUIC connection up to `HY2_SOFT_STREAMS_PER_CONN`
/// so new requests inherit its warm BBR bandwidth estimate instead of waking cold pool
/// connections, then spill cleanly across additional pool sessions under heavy concurrency.
fn pick_hy2_session(
    hy2_sessions: &Arc<Mutex<HashMap<String, Vec<Arc<hysteria2::Hy2ServerSession>>>>>,
    binding_id: &str,
    require_rev_bi: bool,
) -> Option<Arc<hysteria2::Hy2ServerSession>> {
    let now_ms = mono_now_ms();
    let mut guard = hy2_sessions.lock().unwrap();
    let list = guard.get_mut(binding_id)?;
    list.retain(|x| x.conn.close_reason().is_none());
    if list.is_empty() {
        return None;
    }
    let any_rev_bi = list.iter().any(|x| x.rev_bi_supported);
    if require_rev_bi && !any_rev_bi {
        return None;
    }
    let mut best: Option<&Arc<hysteria2::Hy2ServerSession>> = None;
    let mut best_key = (usize::MAX, true, u64::MAX, usize::MAX, usize::MAX);
    for (idx, sess) in list.iter().enumerate() {
        if any_rev_bi && !sess.rev_bi_supported {
            continue;
        }
        let active = sess.active_streams.load(Ordering::Relaxed);
        let tier = active / HY2_SOFT_STREAMS_PER_CONN;
        let last_data = sess.last_data_ms.load(Ordering::Relaxed);
        let is_warm =
            last_data > 0 && now_ms.saturating_sub(last_data) <= WARM_DATA_WINDOW_MS;
        let key = (tier, !is_warm, u64::MAX.saturating_sub(last_data), active, idx);
        if key < best_key {
            best_key = key;
            best = Some(sess);
        }
    }
    best.cloned()
}

fn pick_tsubasa_session(
    tsubasa_sessions: &Arc<Mutex<HashMap<String, Vec<Arc<tsubasa::session::TsubasaServerSession>>>>>,
    binding_id: &str,
) -> Option<Arc<tsubasa::session::TsubasaServerSession>> {
    let now_ms = mono_now_ms();
    let mut guard = tsubasa_sessions.lock().unwrap();
    let list = guard.get_mut(binding_id)?;
    list.retain(|x| !x.is_closed());
    if list.is_empty() {
        return None;
    }
    let mut best: Option<&Arc<tsubasa::session::TsubasaServerSession>> = None;
    let mut best_key = (usize::MAX, true, u64::MAX, usize::MAX, usize::MAX);
    for (idx, sess) in list.iter().enumerate() {
        let active = sess.active_streams.load(Ordering::Relaxed);
        let tier = active / HY2_SOFT_STREAMS_PER_CONN;
        let last_data = sess.last_data_ms.load(Ordering::Relaxed);
        let is_warm =
            last_data > 0 && now_ms.saturating_sub(last_data) <= WARM_DATA_WINDOW_MS;
        let key = (tier, !is_warm, u64::MAX.saturating_sub(last_data), active, idx);
        if key < best_key {
            best_key = key;
            best = Some(sess);
        }
    }
    best.cloned()
}

/// Unregister a finished session and drop its stream senders so that every
/// mapping task bound to it observes EOF. Returns true when the binding has
/// no live session left.
#[cfg(test)]
fn remove_session(sessions: &SessionMap, binding_id: &str, handle: &SessionHandle) -> bool {
    remove_session_sync_linked(sessions, None, binding_id, handle).0
}

fn remove_session_sync_linked(
    sessions: &SessionMap,
    linked: Option<&Mutex<HashSet<String>>>,
    binding_id: &str,
    handle: &SessionHandle,
) -> (bool, bool) {
    handle.evict();
    let mut stale_evicted = Vec::new();
    let (empty, unlinked) = {
        let mut map = sessions.lock().unwrap();
        let now_ms = mono_now_ms();
        let is_empty = if let Some(list) = map.get_mut(binding_id) {
            let mut kept = Vec::with_capacity(list.len());
            for h in list.drain(..) {
                if Arc::ptr_eq(&h.streams, &handle.streams) {
                    continue;
                }
                if h.is_closed()
                    || now_ms.saturating_sub(h.last_rx_ms.load(Ordering::Relaxed))
                        > SESSION_STALE_RX_MS
                {
                    stale_evicted.push(h);
                } else {
                    kept.push(h);
                }
            }
            *list = kept;
            if list.is_empty() {
                map.remove(binding_id);
                true
            } else {
                false
            }
        } else {
            true
        };
        let unl = if is_empty {
            linked
                .map(|lk| lk.lock().unwrap().remove(binding_id))
                .unwrap_or(false)
        } else {
            false
        };
        (is_empty, unl)
    };
    for h in stale_evicted {
        h.evict();
    }
    (empty, unlinked)
}

fn spawn_session_writer(
    mut wr: BoxWrite,
    mut ctrl_rx: mpsc::Receiver<(u8, u32, Vec<u8>)>,
    mut data_rx: mpsc::Receiver<(u8, u32, Vec<u8>)>,
    last_rx_ms: Arc<AtomicU64>,
    mut conn_stop: watch::Receiver<bool>,
    mut kill_rx: Option<watch::Receiver<bool>>,
    write_done_tx: watch::Sender<bool>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut write_buf = Vec::with_capacity(65536);
        let mut pending_data: Option<(u8, u32, Vec<u8>)> = None;
        loop {
            write_buf.clear();
            let first = if let Ok(item) = ctrl_rx.try_recv() {
                Some(item)
            } else if let Some(item) = pending_data.take() {
                Some(item)
            } else {
                tokio::select! {
                    biased;
                    msg = ctrl_rx.recv() => match msg {
                        Some(m) => Some(m),
                        None => data_rx.recv().await,
                    },
                    msg = data_rx.recv() => msg,
                }
            };
            let Some((kind, id, payload)) = first else {
                break;
            };
            if append_frame(&mut write_buf, kind, id, &payload).is_err() {
                continue;
            }
            while let Ok((k, i, p)) = ctrl_rx.try_recv() {
                let _ = append_frame(&mut write_buf, k, i, &p);
                if write_buf.len() >= 65536 {
                    break;
                }
            }
            while write_buf.len() < 65536 {
                if let Ok((k, i, p)) = ctrl_rx.try_recv() {
                    let _ = append_frame(&mut write_buf, k, i, &p);
                    continue;
                }
                let next_data = pending_data.take().or_else(|| data_rx.try_recv().ok());
                let Some((k, i, p)) = next_data else {
                    break;
                };
                if p.len() > MAX_PAYLOAD {
                    continue;
                }
                if !write_buf.is_empty() && write_buf.len() + FRAME_HDR_LEN + p.len() > 65536 {
                    pending_data = Some((k, i, p));
                    break;
                }
                let _ = append_frame(&mut write_buf, k, i, &p);
            }
            if write_buf.is_empty() {
                continue;
            }
            let mut write_fut = std::pin::pin!(async {
                wr.write_all(&write_buf).await?;
                wr.flush().await
            });
            let mut write_ok = false;
            loop {
                tokio::select! {
                    res = &mut write_fut => {
                        write_ok = res.is_ok();
                        break;
                    }
                    _ = conn_stop.changed() => {
                        break;
                    }
                    _ = async {
                        match kill_rx.as_mut() {
                            Some(krx) => {
                                let _ = krx.changed().await;
                            }
                            None => std::future::pending::<()>().await,
                        }
                    } => {
                        break;
                    }
                    _ = tokio::time::sleep(SESSION_WRITE_SLICE) => {
                        if mono_now_ms().saturating_sub(last_rx_ms.load(Ordering::Relaxed))
                            > SESSION_READ_TIMEOUT_MS
                        {
                            break;
                        }
                    }
                }
            }
            if !write_ok {
                break;
            }
            if write_buf.capacity() > 256 * 1024 {
                write_buf.shrink_to(65536);
            }
        }
        let _ = write_done_tx.send(true);
        let _ = tokio::time::timeout(Duration::from_secs(2), wr.shutdown()).await;
    })
}

async fn demux_stream_frame(
    kind: u8,
    id: u32,
    payload: Vec<u8>,
    streams_map: &Mutex<HashMap<u32, mpsc::Sender<(u8, Vec<u8>)>>>,
    active_streams: Option<&AtomicUsize>,
    sender: &SessionSender,
) {
    if kind == FRAME_RESET {
        let removed = {
            let mut map = streams_map.lock().unwrap();
            let r = map.remove(&id);
            if let Some(cnt) = active_streams {
                cnt.store(map.len(), Ordering::Relaxed);
            }
            r
        };
        if let Some(s) = removed {
            let _ = s.try_send((kind, payload));
        }
        return;
    }
    let (stream_tx, stream_count) = {
        let map = streams_map.lock().unwrap();
        (map.get(&id).cloned(), map.len())
    };
    let Some(s) = stream_tx else {
        return;
    };
    match s.try_send((kind, payload)) {
        Ok(()) => {}
        Err(mpsc::error::TrySendError::Full(item)) => {
            let wait_dur = if stream_count <= 1 {
                DEMUX_SINGLE_SEND_TIMEOUT
            } else {
                DEMUX_MULTI_SEND_TIMEOUT
            };
            if tokio::time::timeout(wait_dur, s.send(item)).await.is_err() {
                {
                    let mut map = streams_map.lock().unwrap();
                    map.remove(&id);
                    if let Some(cnt) = active_streams {
                        cnt.store(map.len(), Ordering::Relaxed);
                    }
                }
                sender.send_ctrl_bg(FRAME_RESET, id, Vec::new());
            }
        }
        Err(mpsc::error::TrySendError::Closed(_)) => {
            let mut map = streams_map.lock().unwrap();
            map.remove(&id);
            if let Some(cnt) = active_streams {
                cnt.store(map.len(), Ordering::Relaxed);
            }
        }
    }
}

struct ServerTransportHandle {
    local: LocalTLS,
    /// Whether this XHTTP H3 transport also owns a TCP fallback listener on its port.
    tcp_fallback: bool,
    bindings: Arc<parking_lot::RwLock<Vec<Binding>>>,
    stop_tx: watch::Sender<bool>,
    listeners: Vec<std::net::TcpListener>,
    udp_sockets: Vec<std::net::UdpSocket>,
    quic_endpoints: Vec<quinn::Endpoint>,
    tsubasa_endpoint: Option<Arc<tsubasa::session::TsubasaServerEndpoint>>,
    tasks: Vec<tokio::task::AbortHandle>,
}

impl ServerTransportHandle {
    fn stop(&mut self) {
        let _ = self.stop_tx.send(true);
        if let Some(ep) = self.tsubasa_endpoint.take() {
            ep.close();
        }
        for ep in self.quic_endpoints.drain(..) {
            ep.close(0u32.into(), b"");
            if let Ok(dummy) = std::net::UdpSocket::bind("127.0.0.1:0") {
                let _ = ep.rebind(dummy);
            }
        }
        for t in self.tasks.drain(..) {
            t.abort();
        }
        for ln in &self.listeners {
            let _ = socket2::SockRef::from(ln).shutdown(std::net::Shutdown::Both);
        }
        self.listeners.clear();
        self.udp_sockets.clear();
    }
}

type LiveLimiter = Arc<BandwidthLimiter>;
type KeyedUdpRouteMap = Arc<
    Mutex<
        HashMap<
            (String, u32),
            (
                SocketAddr,
                Arc<tokio::net::UdpSocket>,
                String,
                Arc<MappingTraffic>,
                LiveLimiter,
            ),
        >,
    >,
>;
type Hy2UdpRouteMap = KeyedUdpRouteMap;
type TsubasaUdpRouteMap = KeyedUdpRouteMap;

async fn forward_keyed_udp_datagram(
    udp_routes: &KeyedUdpRouteMap,
    binding_id: &str,
    sid: u32,
    payload: &[u8],
) -> bool {
    let route = udp_routes
        .lock()
        .unwrap()
        .get(&(binding_id.to_string(), sid))
        .cloned();
    if let Some((peer_sa, sock, _mid, t_cnt, dn_lim)) = route {
        dn_lim.wait(payload.len()).await;
        t_cnt.add(0, payload.len());
        let _ = sock.send_to(payload, peer_sa).await;
        true
    } else {
        false
    }
}

#[cfg(test)]
async fn forward_tsubasa_udp_datagram(
    udp_routes: &TsubasaUdpRouteMap,
    binding_id: &str,
    sid: u32,
    payload: &[u8],
) -> bool {
    forward_keyed_udp_datagram(udp_routes, binding_id, sid, payload).await
}

struct ServerMappingHandle {
    listen_key: (String, i64, String, u8),
    route: Arc<parking_lot::RwLock<Mapping>>,
    up_limiter: LiveLimiter,
    dn_limiter: LiveLimiter,
    raw_limit: String,
    stop_tx: watch::Sender<bool>,
    listener: Option<std::net::TcpListener>,
    udp_socket: Option<std::net::UdpSocket>,
    task: Option<tokio::task::AbortHandle>,
}

impl ServerMappingHandle {
    fn stop(&mut self) {
        let _ = self.stop_tx.send(true);
        if let Some(t) = self.task.take() {
            t.abort();
        }
        if let Some(ref ln) = self.listener {
            let _ = socket2::SockRef::from(ln).shutdown(std::net::Shutdown::Both);
        }
        self.listener = None;
        self.udp_socket = None;
    }
}

struct ServerRuntime {
    transports: HashMap<String, ServerTransportHandle>,
    mappings: HashMap<String, ServerMappingHandle>,
    sessions: SessionMap,
    pending_apps: PendingAppMap,
    mux_pool: MuxPoolMap,
    mux_notify: Arc<tokio::sync::Notify>,
    hy2_sessions: Arc<Mutex<HashMap<String, Vec<Arc<hysteria2::Hy2ServerSession>>>>>,
    hy2_udp_routes: Hy2UdpRouteMap,
    tsubasa_sessions: Arc<Mutex<HashMap<String, Vec<Arc<tsubasa::session::TsubasaServerSession>>>>>,
    tsubasa_udp_routes: TsubasaUdpRouteMap,
    app_req_seq: Arc<AtomicU32>,
    hy2_udp_sid_seq: Arc<AtomicU32>,
    tsubasa_udp_sid_seq: Arc<AtomicU32>,
    /// Mappings whose own listener could not be bound (mapping id -> last error). They are
    /// isolated from the rest of the gateway and retried on every reconcile.
    failed_mappings: HashMap<String, String>,
}

impl ServerRuntime {
    fn new() -> Self {
        Self {
            transports: HashMap::new(),
            mappings: HashMap::new(),
            sessions: Arc::new(Mutex::new(HashMap::new())),
            pending_apps: PendingAppHub::new(),
            mux_pool: Arc::new(Mutex::new(HashMap::new())),
            mux_notify: Arc::new(tokio::sync::Notify::new()),
            hy2_sessions: Arc::new(Mutex::new(HashMap::new())),
            hy2_udp_routes: Arc::new(Mutex::new(HashMap::new())),
            tsubasa_sessions: Arc::new(Mutex::new(HashMap::new())),
            tsubasa_udp_routes: Arc::new(Mutex::new(HashMap::new())),
            app_req_seq: Arc::new(AtomicU32::new(1)),
            hy2_udp_sid_seq: Arc::new(AtomicU32::new(1)),
            tsubasa_udp_sid_seq: Arc::new(AtomicU32::new(1)),
            failed_mappings: HashMap::new(),
        }
    }

    fn evict_removed_bindings(
        &self,
        keep_ids: &HashSet<String>,
        linked: &Mutex<HashSet<String>>,
        state_notify: &tokio::sync::Notify,
    ) {
        let mut evicted_handles = Vec::new();
        {
            let mut sg = self.sessions.lock().unwrap();
            sg.retain(|bid, list| {
                if keep_ids.contains(bid) {
                    true
                } else {
                    evicted_handles.append(list);
                    false
                }
            });
        }
        for h in evicted_handles {
            h.evict();
        }
        {
            let mut hg = self.hy2_sessions.lock().unwrap();
            hg.retain(|bid, list| {
                if keep_ids.contains(bid) {
                    true
                } else {
                    for s in list.drain(..) {
                        s.conn.close(0u32.into(), b"");
                    }
                    false
                }
            });
        }
        {
            let mut tg = self.tsubasa_sessions.lock().unwrap();
            tg.retain(|bid, list| {
                if keep_ids.contains(bid) {
                    true
                } else {
                    for s in list.drain(..) {
                        s.close();
                    }
                    false
                }
            });
        }
        self.mux_pool
            .lock()
            .unwrap()
            .retain(|(bid, _), _| keep_ids.contains(bid));
        self.pending_apps.retain_bindings(keep_ids);
        let mut unlinked_any = false;
        {
            let mut lg = linked.lock().unwrap();
            let before = lg.len();
            lg.retain(|bid| keep_ids.contains(bid));
            if lg.len() != before {
                unlinked_any = true;
            }
        }
        if unlinked_any {
            state_notify.notify_waiters();
        }
    }

    fn stop_all(&mut self, linked: &Mutex<HashSet<String>>) {
        for (_, mut mh) in self.mappings.drain() {
            mh.stop();
        }
        for (_, mut th) in self.transports.drain() {
            th.stop();
        }
        let empty = HashSet::new();
        let dummy_notify = tokio::sync::Notify::new();
        self.evict_removed_bindings(&empty, linked, &dummy_notify);
        self.hy2_udp_routes.lock().unwrap().clear();
        self.tsubasa_udp_routes.lock().unwrap().clear();
        self.failed_mappings.clear();
    }
}

struct ClientSharedTable {
    mappings: parking_lot::RwLock<Vec<Mapping>>,
    limiters: parking_lot::RwLock<HashMap<String, (String, Arc<BandwidthLimiter>)>>,
}

impl ClientSharedTable {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            mappings: parking_lot::RwLock::new(Vec::new()),
            limiters: parking_lot::RwLock::new(HashMap::new()),
        })
    }

    fn sync(&self, next: &[Mapping]) {
        {
            let mut lg = self.limiters.write();
            let enabled_ids: HashSet<&str> = next
                .iter()
                .filter(|m| m.enabled)
                .map(|m| m.id.as_str())
                .collect();
            lg.retain(|id, _| enabled_ids.contains(id.as_str()));
            for m in next {
                if !m.enabled {
                    continue;
                }
                let rate_bps = bandwidth_bytes(&m.bandwidth_limit).unwrap_or(0) as u64;
                if let Some((raw, existing_lim)) = lg.get_mut(&m.id) {
                    if raw != &m.bandwidth_limit {
                        existing_lim.set_rate(rate_bps);
                        *raw = m.bandwidth_limit.clone();
                    }
                } else {
                    lg.insert(
                        m.id.clone(),
                        (m.bandwidth_limit.clone(), BandwidthLimiter::new(rate_bps)),
                    );
                }
            }
        }
        *self.mappings.write() = next.to_vec();
    }

    fn limiter_for_id(&self, id: &str) -> Arc<BandwidthLimiter> {
        if let Some((_, lim)) = self.limiters.read().get(id) {
            return lim.clone();
        }
        BandwidthLimiter::new(0)
    }

    fn limiter_for(&self, m: &Mapping) -> Arc<BandwidthLimiter> {
        if let Some((_, lim)) = self.limiters.read().get(&m.id) {
            return lim.clone();
        }
        let rate_bps = bandwidth_bytes(&m.bandwidth_limit).unwrap_or(0) as u64;
        BandwidthLimiter::new(rate_bps)
    }

    fn find_dial_app(
        &self,
        binding_id: &str,
        host: &str,
        port: i64,
    ) -> Option<(Mapping, Arc<BandwidthLimiter>)> {
        let m = self
            .mappings
            .read()
            .iter()
            .find(|m| {
                m.enabled
                    && m.binding_id == binding_id
                    && mapping_net(&m.network) == "tcp"
                    && m.effective_mux_type().unwrap_or_default().is_empty()
                    && m.target_host == host
                    && m.target_port == port
            })
            .cloned()?;
        let lim = self.limiter_for(&m);
        Some((m, lim))
    }

    fn allow_mux_proto(&self, binding_id: &str, proto_str: &str) -> bool {
        self.mappings.read().iter().any(|m| {
            m.enabled
                && m.binding_id == binding_id
                && mapping_net(&m.network) == "tcp"
                && m.effective_mux_type().unwrap_or_default() == proto_str
        })
    }

    fn has_non_mux_tcp(&self, binding_id: &str) -> bool {
        self.mappings.read().iter().any(|m| {
            m.enabled
                && m.binding_id == binding_id
                && mapping_net(&m.network) == "tcp"
                && m.effective_mux_type().unwrap_or_default().is_empty()
        })
    }

    fn enabled_mux_protos(&self, binding_id: &str) -> Vec<(&'static str, usize)> {
        let mut out: Vec<(&'static str, usize)> = Vec::new();
        for m in self.mappings.read().iter() {
            if m.enabled && m.binding_id == binding_id && mapping_net(&m.network) == "tcp" {
                if let Some(p) = m
                    .effective_mux_type()
                    .ok()
                    .and_then(|s| mux_proto::SingMuxProto::from_mux_type(&s))
                {
                    let name = p.as_str();
                    let pool = m.pool.clamp(1, 32) as usize;
                    if let Some(existing) = out.iter_mut().find(|(n, _)| *n == name) {
                        existing.1 = existing.1.max(pool);
                    } else {
                        out.push((name, pool));
                    }
                }
            }
        }
        out
    }

    fn find_mux_substream(
        &self,
        binding_id: &str,
        proto_str: &str,
        host: &str,
        port: i64,
    ) -> Option<(Mapping, Arc<BandwidthLimiter>)> {
        let m = self
            .mappings
            .read()
            .iter()
            .find(|m| {
                m.enabled
                    && m.binding_id == binding_id
                    && mapping_net(&m.network) == "tcp"
                    && m.effective_mux_type().unwrap_or_default() == proto_str
                    && m.target_host == host
                    && m.target_port == port
            })
            .cloned()?;
        let lim = self.limiter_for(&m);
        Some((m, lim))
    }

    fn find_frame_open(
        &self,
        binding_id: &str,
        host: &str,
        port: i64,
        has_meta: bool,
        req_net: &str,
        req_mux: &str,
    ) -> Option<(Mapping, Arc<BandwidthLimiter>)> {
        let m = self
            .mappings
            .read()
            .iter()
            .find(|m| {
                if !m.enabled
                    || m.binding_id != binding_id
                    || m.target_host != host
                    || m.target_port != port
                {
                    return false;
                }
                if has_meta {
                    let m_net = mapping_net(&m.network);
                    let m_mux = m.effective_mux_type().unwrap_or_default();
                    m_net == req_net && m_mux == req_mux
                } else {
                    true
                }
            })
            .cloned()?;
        let lim = self.limiter_for(&m);
        Some((m, lim))
    }

    fn find_hy2_udp(
        &self,
        binding_id: &str,
        host: &str,
        port: i64,
    ) -> Option<(Mapping, Arc<BandwidthLimiter>)> {
        let m = self
            .mappings
            .read()
            .iter()
            .find(|m| {
                m.enabled
                    && m.binding_id == binding_id
                    && mapping_net(&m.network) == "udp"
                    && m.target_host == host
                    && m.target_port == port
            })
            .cloned()?;
        let lim = self.limiter_for(&m);
        Some((m, lim))
    }
}

#[derive(Clone, PartialEq)]
struct ClientBindingSpec {
    binding: Binding,
    eps: Vec<ConnectEndpoint>,
    client_cfg: LocalTLS,
    gw_addr: String,
}

struct ClientWorkerHandle {
    drain_tx: watch::Sender<bool>,
    abort: tokio::task::AbortHandle,
}

struct ClientBindingGroup {
    spec: ClientBindingSpec,
    vless_enc_cli: Option<Arc<vless_enc::ClientInstance>>,
    active_workers: Arc<AtomicUsize>,
    hard_stop_tx: watch::Sender<bool>,
    workers: Vec<ClientWorkerHandle>,
}

impl ClientBindingGroup {
    fn stop_all(&mut self, linked: &Mutex<HashSet<String>>, state_notify: &tokio::sync::Notify) {
        let _ = self.hard_stop_tx.send(true);
        for w in self.workers.drain(..) {
            let _ = w.drain_tx.send(true);
            w.abort.abort();
        }
        self.active_workers.store(0, Ordering::SeqCst);
        if linked.lock().unwrap().remove(&self.spec.binding.id) {
            state_notify.notify_waiters();
        }
    }
}

struct ClientRuntime {
    shared: Arc<ClientSharedTable>,
    groups: HashMap<String, ClientBindingGroup>,
}

impl ClientRuntime {
    fn new() -> Self {
        Self {
            shared: ClientSharedTable::new(),
            groups: HashMap::new(),
        }
    }

    fn stop_all(&mut self, linked: &Mutex<HashSet<String>>, state_notify: &tokio::sync::Notify) {
        for (_, mut grp) in self.groups.drain() {
            grp.stop_all(linked, state_notify);
        }
        self.shared.sync(&[]);
    }
}

struct RunningInstance {
    role: String,
    linked: Arc<Mutex<HashSet<String>>>,
    server: ServerRuntime,
    client: ClientRuntime,
}

impl RunningInstance {
    fn new(role: &str) -> Self {
        Self {
            role: role.to_string(),
            linked: Arc::new(Mutex::new(HashSet::new())),
            server: ServerRuntime::new(),
            client: ClientRuntime::new(),
        }
    }

    fn stop(&mut self) {
        let dummy_notify = tokio::sync::Notify::new();
        self.server.stop_all(&self.linked);
        self.client.stop_all(&self.linked, &dummy_notify);
        self.linked.lock().unwrap().clear();
    }
}

/// Addresses this process has already bound at least once. Re-binding them (hot reload of a
/// transport or mapping on the same port) relies on SO_REUSEPORT and must skip the exclusivity
/// probe, because the previous socket of this same process may still be draining.
pub(crate) fn bound_addr_registry() -> &'static parking_lot::Mutex<HashSet<(bool, SocketAddr)>> {
    static REG: std::sync::OnceLock<parking_lot::Mutex<HashSet<(bool, SocketAddr)>>> =
        std::sync::OnceLock::new();
    REG.get_or_init(|| parking_lot::Mutex::new(HashSet::new()))
}

/// SO_REUSEPORT lets any other same-user process bind the same address and silently split
/// traffic with us. Before the first bind of an address in this process, probe it without
/// SO_REUSEPORT so a port already held by another process fails loudly with EADDRINUSE.
/// TCP probes keep SO_REUSEADDR so lingering TIME_WAIT connections do not cause false alarms.
#[cfg(target_os = "linux")]
pub(crate) fn ensure_exclusive_bind(sa: SocketAddr, udp: bool) -> std::io::Result<()> {
    if bound_addr_registry().lock().contains(&(udp, sa)) {
        return Ok(());
    }
    let (ty, proto) = if udp {
        (socket2::Type::DGRAM, socket2::Protocol::UDP)
    } else {
        (socket2::Type::STREAM, socket2::Protocol::TCP)
    };
    let probe = socket2::Socket::new(socket2::Domain::for_address(sa), ty, Some(proto))?;
    if !udp {
        let _ = probe.set_reuse_address(true);
    }
    if let SocketAddr::V6(v6) = sa {
        let _ = probe.set_only_v6(!v6.ip().is_unspecified());
    }
    match probe.bind(&sa.into()) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::AddrInUse => Err(std::io::Error::new(
            std::io::ErrorKind::AddrInUse,
            format!(
                "{} {} is already in use by another process",
                if udp { "udp" } else { "tcp" },
                sa
            ),
        )),
        Err(e) => Err(e),
    }
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn ensure_exclusive_bind(_sa: SocketAddr, _udp: bool) -> std::io::Result<()> {
    Ok(())
}

fn bind_tcp_with_retry(addr: &str) -> std::io::Result<std::net::TcpListener> {
    let sa = resolve_socket_addr_io(addr)?;
    ensure_exclusive_bind(sa, false)?;
    let sock = socket2::Socket::new(
        socket2::Domain::for_address(sa),
        socket2::Type::STREAM,
        Some(socket2::Protocol::TCP),
    )?;
    let _ = sock.set_reuse_address(true);
    #[cfg(unix)]
    let _ = sock.set_reuse_port(true);
    if let SocketAddr::V6(v6) = sa {
        // `[::]` binds dual-stack (IPv4 + IPv6); specific IPv6 addresses bind v6-only.
        let _ = sock.set_only_v6(!v6.ip().is_unspecified());
    }
    sock.bind(&sa.into())?;
    sock.listen(1024)?;
    bound_addr_registry().lock().insert((false, sa));
    Ok(sock.into())
}

fn bind_udp_with_retry(addr: &str) -> std::io::Result<std::net::UdpSocket> {
    let sa = resolve_socket_addr_io(addr)?;
    ensure_exclusive_bind(sa, true)?;
    let sock = socket2::Socket::new(
        socket2::Domain::for_address(sa),
        socket2::Type::DGRAM,
        Some(socket2::Protocol::UDP),
    )?;
    let _ = sock.set_reuse_address(true);
    #[cfg(unix)]
    let _ = sock.set_reuse_port(true);
    if let SocketAddr::V6(v6) = sa {
        // `[::]` binds dual-stack (IPv4 + IPv6); specific IPv6 addresses bind v6-only.
        let _ = sock.set_only_v6(!v6.ip().is_unspecified());
    }
    hysteria2::configure_udp_socket_buffers(&sock);
    sock.bind(&sa.into())?;
    bound_addr_registry().lock().insert((true, sa));
    Ok(sock.into())
}

fn bind_client_udp_ephemeral(target_sa: SocketAddr) -> std::io::Result<tokio::net::UdpSocket> {
    let bind_sa: SocketAddr = if target_sa.is_ipv6() {
        "[::]:0".parse().unwrap()
    } else {
        "0.0.0.0:0".parse().unwrap()
    };
    let sock = socket2::Socket::new(
        socket2::Domain::for_address(bind_sa),
        socket2::Type::DGRAM,
        Some(socket2::Protocol::UDP),
    )?;
    let _ = sock.set_nonblocking(true);
    hysteria2::configure_udp_socket_buffers(&sock);
    sock.bind(&bind_sa.into())?;
    sock.connect(&target_sa.into())?;
    let std_sock: std::net::UdpSocket = sock.into();
    tokio::net::UdpSocket::from_std(std_sock)
}

fn resolve_socket_addr_io(addr: &str) -> std::io::Result<SocketAddr> {
    if let Ok(sa) = addr.parse::<SocketAddr>() {
        return Ok(sa);
    }
    addr.to_socket_addrs()?
        .next()
        .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidInput, "invalid address"))
}

pub(crate) fn fast_crypto_provider() -> Arc<rustls::crypto::CryptoProvider> {
    static PROVIDER: OnceLock<Arc<rustls::crypto::CryptoProvider>> = OnceLock::new();
    PROVIDER
        .get_or_init(|| {
            let mut p = rustls::crypto::ring::default_provider();
            p.cipher_suites = vec![
                rustls::crypto::ring::cipher_suite::TLS13_AES_128_GCM_SHA256,
                rustls::crypto::ring::cipher_suite::TLS13_AES_256_GCM_SHA384,
                rustls::crypto::ring::cipher_suite::TLS13_CHACHA20_POLY1305_SHA256,
                rustls::crypto::ring::cipher_suite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
                rustls::crypto::ring::cipher_suite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
                rustls::crypto::ring::cipher_suite::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
                rustls::crypto::ring::cipher_suite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
                rustls::crypto::ring::cipher_suite::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
                rustls::crypto::ring::cipher_suite::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
            ];
            Arc::new(p)
        })
        .clone()
}

fn build_tls_server_config(local: &LocalTLS) -> Result<Arc<rustls::ServerConfig>, String> {
    let (certs, key) = hysteria2::load_cert_and_key(&local.cert_pem, &local.key_pem)?;
    let provider = fast_crypto_provider();
    let builder = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| e.to_string())?;
    let mut cfg = builder
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| e.to_string())?;
    cfg.alpn_protocols = if local.xhttp.enabled() {
        match xhttp::xhttp_effective_http_version(&local.xhttp, false) {
            "1.1" => vec![b"http/1.1".to_vec()],
            "2" => vec![b"h2".to_vec()],
            _ => vec![b"h2".to_vec(), b"http/1.1".to_vec()],
        }
    } else {
        vec![b"h2".to_vec(), b"http/1.1".to_vec()]
    };
    Ok(Arc::new(cfg))
}

fn build_tls_client_config_with_sni(
    local: &LocalTLS,
    enable_sni: bool,
) -> Result<Arc<rustls::ClientConfig>, String> {
    let provider = fast_crypto_provider();
    let builder = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| e.to_string())?;
    let roots: Arc<rustls::RootCertStore> = if !local.ca_pem.trim().is_empty() {
        let mut custom = rustls::RootCertStore::empty();
        let mut reader = BufReader::new(local.ca_pem.as_bytes());
        for cert in rustls_pemfile::certs(&mut reader) {
            let cert = cert.map_err(|e| e.to_string())?;
            custom.add(cert).map_err(|e| e.to_string())?;
        }
        if custom.is_empty() {
            return Err("no valid CA certificates found in ca_pem".to_string());
        }
        Arc::new(custom)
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
    let mut cfg = builder.with_root_certificates(roots).with_no_client_auth();
    cfg.alpn_protocols = if local.xhttp.enabled() {
        match xhttp::xhttp_effective_http_version(&local.xhttp, false) {
            "1.1" => vec![b"http/1.1".to_vec()],
            "2" => vec![b"h2".to_vec()],
            _ => vec![b"h2".to_vec(), b"http/1.1".to_vec()],
        }
    } else {
        vec![b"h2".to_vec(), b"http/1.1".to_vec()]
    };
    cfg.enable_sni = enable_sni;
    Ok(Arc::new(cfg))
}

fn build_reality_server_cfg(local: &LocalTLS) -> Result<reality::RealityServerConfig, String> {
    let private_key = decode_key(&local.reality.private_key)?;
    let mut short_ids = Vec::new();
    let mut parts = Vec::new();
    if !local.reality.short_ids.trim().is_empty() {
        parts.extend(local.reality.short_ids.split(','));
    }
    if !local.reality.short_id.trim().is_empty() {
        parts.push(local.reality.short_id.as_str());
    }
    for p in parts {
        let p = p.trim();
        if let Ok(raw) = hex::decode(p) {
            let len = raw.len().min(8);
            let mut buf = vec![0u8; 8];
            buf[..len].copy_from_slice(&raw[..len]);
            short_ids.push((buf, len));
        }
    }
    let server_names = reality_names(&local.reality, "").unwrap_or_default();
    let max_time_diff_ms = parse_go_duration_non_negative(&local.reality.max_time_diff)
        .unwrap_or(Duration::from_secs(180))
        .as_millis() as u64;
    Ok(reality::RealityServerConfig {
        private_key,
        short_ids,
        server_names,
        dest: local.reality.dest.trim().to_string(),
        max_time_diff_ms,
        mldsa65_seed: local.reality.mldsa65_seed.trim().to_string(),
        replay_cache: Arc::new(reality::RealityReplayCache::new()),
    })
}

fn build_reality_client_cfg(
    local: &LocalTLS,
    gw_addr: &str,
    domain: &str,
) -> Result<reality::RealityClientConfig, String> {
    let public_key = decode_key(&local.reality.public_key)?;
    let short_id = hex::decode(local.reality.short_id.trim()).unwrap_or_default();
    let names = reality_names(&local.reality, gw_addr).unwrap_or_default();
    let server_name = names
        .first()
        .cloned()
        .unwrap_or_else(|| domain.trim().to_string());
    let alpn = if local.xhttp.enabled() {
        match xhttp::xhttp_effective_http_version(&local.xhttp, true) {
            "1.1" => vec!["http/1.1".to_string()],
            "2" => vec!["h2".to_string()],
            _ => vec!["h2".to_string(), "http/1.1".to_string()],
        }
    } else {
        vec!["h2".to_string(), "http/1.1".to_string()]
    };
    let spider_y = parse_spider_y(&local.reality.spider_y).unwrap_or_default();
    Ok(reality::RealityClientConfig {
        server_name,
        public_key,
        short_id,
        fingerprint: local.reality.fingerprint.clone(),
        alpn,
        mldsa65_verify: local.reality.mldsa65_verify.trim().to_string(),
        spider_x: local.reality.spider_x.trim().to_string(),
        spider_y,
    })
}

async fn accept_outer_vision_inner(
    tcp_stream: TcpStream,
    local: &LocalTLS,
    tls_server_cfg: Option<Arc<rustls::ServerConfig>>,
    reality_cfg: Option<reality::RealityServerConfig>,
) -> Option<vision::VisionInner> {
    let is_vision = normalize_flow(&local.flow).unwrap_or_default() == FLOW_VISION;
    if local.reality.enabled() {
        let rcfg = reality_cfg?;
        match tokio::time::timeout(
            Duration::from_secs(10),
            reality::reality_accept_stream(tcp_stream, &rcfg),
        )
        .await
        {
            Ok(Ok(Some(s))) => Some(vision::VisionInner::Reality(Box::new(s))),
            _ => None,
        }
    } else if !local.cert_pem.is_empty()
        && !local.key_pem.is_empty()
        && (local.transport_security == "tls" || (local.xhttp.enabled() && local.xhttp.tls))
    {
        let cfg = tls_server_cfg?;
        if is_vision && !local.xhttp.enabled() {
            match tokio::time::timeout(
                Duration::from_secs(10),
                vision::RustlsSpliceStream::accept(tcp_stream, cfg),
            )
            .await
            {
                Ok(Ok(s)) => Some(vision::VisionInner::Rustls(Box::new(s))),
                _ => None,
            }
        } else {
            let acceptor = tokio_rustls::TlsAcceptor::from(cfg);
            match tokio::time::timeout(Duration::from_secs(10), acceptor.accept(tcp_stream)).await {
                Ok(Ok(s)) => Some(vision::VisionInner::Boxed(Box::new(s))),
                _ => None,
            }
        }
    } else {
        Some(vision::VisionInner::Boxed(Box::new(tcp_stream)))
    }
}

async fn connect_outer_vision_inner(
    remote_addr: SocketAddr,
    local: LocalTLS,
    binding: Binding,
    gw_addr: String,
) -> Result<vision::VisionInner, String> {
    let cert_verify_name = if !gw_addr.trim().is_empty() {
        crate::config::normalize_ip_host(&gw_addr)
    } else if !binding.domain.trim().is_empty() {
        crate::config::normalize_ip_host(&binding.domain)
    } else {
        "localhost".to_string()
    };

    let tcp = tokio::time::timeout(Duration::from_secs(8), TcpStream::connect(remote_addr))
        .await
        .map_err(|_| "tcp connect timeout".to_string())?
        .map_err(|e| e.to_string())?;
    configure_tcp_stream(&tcp);

    let is_vision = normalize_flow(&local.flow).unwrap_or_default() == FLOW_VISION;
    if local.reality.enabled() {
        let rcfg = build_reality_client_cfg(&local, &gw_addr, &binding.domain)?;
        let s = tokio::time::timeout(
            Duration::from_secs(8),
            reality::reality_connect_stream(tcp, &rcfg),
        )
        .await
        .map_err(|_| "reality handshake timeout".to_string())?
        .map_err(|e| e.to_string())?;
        Ok(vision::VisionInner::Reality(Box::new(s)))
    } else if local.transport_security == "tls" || (local.xhttp.enabled() && local.xhttp.tls) {
        let cfg_sni = build_tls_client_config_with_sni(&local, true)?;
        let server_name = ServerName::try_from(cert_verify_name)
            .unwrap_or_else(|_| ServerName::try_from("localhost".to_string()).unwrap());
        if is_vision && !local.xhttp.enabled() {
            let s = tokio::time::timeout(
                Duration::from_secs(8),
                vision::RustlsSpliceStream::connect(tcp, cfg_sni, server_name),
            )
            .await
            .map_err(|_| "tls handshake timeout".to_string())?
            .map_err(|e| e.to_string())?;
            Ok(vision::VisionInner::Rustls(Box::new(s)))
        } else {
            let connector = tokio_rustls::TlsConnector::from(cfg_sni);
            let s = tokio::time::timeout(
                Duration::from_secs(8),
                connector.connect(server_name, tcp),
            )
            .await
            .map_err(|_| "tls handshake timeout".to_string())?
            .map_err(|e| e.to_string())?;
            Ok(vision::VisionInner::Boxed(Box::new(s)))
        }
    } else {
        Ok(vision::VisionInner::Boxed(Box::new(tcp)))
    }
}

async fn connect_outer_stream(
    remote_addr: SocketAddr,
    local: LocalTLS,
    binding: Binding,
    gw_addr: String,
) -> Result<BoxStream, String> {
    Ok(connect_outer_vision_inner(remote_addr, local, binding, gw_addr)
        .await?
        .into_box_stream())
}

struct PendingAppHub {
    pending: Mutex<HashMap<(String, u32), tokio::sync::oneshot::Sender<BoxStream>>>,
    standby: Mutex<HashMap<String, VecDeque<(BoxStream, u64)>>>,
}

impl PendingAppHub {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            pending: Mutex::new(HashMap::new()),
            standby: Mutex::new(HashMap::new()),
        })
    }

    fn insert_pending(&self, binding_id: String, req_id: u32, tx: tokio::sync::oneshot::Sender<BoxStream>) {
        self.pending.lock().unwrap().insert((binding_id, req_id), tx);
    }

    fn remove_pending(
        &self,
        binding_id: &str,
        req_id: u32,
    ) -> Option<tokio::sync::oneshot::Sender<BoxStream>> {
        self.pending
            .lock()
            .unwrap()
            .remove(&(binding_id.to_string(), req_id))
    }

    fn push_standby(&self, binding_id: &str, stream: BoxStream) {
        let now = mono_now_ms();
        let mut g = self.standby.lock().unwrap();
        let q = g.entry(binding_id.to_string()).or_default();
        while let Some(&(_, created)) = q.front() {
            if now.saturating_sub(created) > STANDBY_SERVER_MAX_AGE_MS || q.len() >= 16 {
                q.pop_front();
            } else {
                break;
            }
        }
        q.push_back((stream, now));
    }

    fn pop_fresh_standby(&self, binding_id: &str, max_age_ms: u64) -> Option<BoxStream> {
        let now = mono_now_ms();
        let mut g = self.standby.lock().unwrap();
        let q = g.get_mut(binding_id)?;
        while let Some((s, created)) = q.pop_front() {
            if now.saturating_sub(created) <= max_age_ms {
                return Some(s);
            }
        }
        None
    }

    fn prune_expired_standby(&self, binding_id: &str, max_age_ms: u64) {
        let now = mono_now_ms();
        let mut g = self.standby.lock().unwrap();
        if let Some(q) = g.get_mut(binding_id) {
            while let Some(&(_, created)) = q.front() {
                if now.saturating_sub(created) > max_age_ms {
                    q.pop_front();
                } else {
                    break;
                }
            }
        }
    }

    fn retain_bindings(&self, keep_ids: &HashSet<String>) {
        self.pending
            .lock()
            .unwrap()
            .retain(|(bid, _), _| keep_ids.contains(bid));
        self.standby
            .lock()
            .unwrap()
            .retain(|bid, _| keep_ids.contains(bid));
    }
}

type PendingAppMap = Arc<PendingAppHub>;
type MuxPoolMap = Arc<Mutex<HashMap<(String, String), Vec<Arc<mux_proto::SingMuxOpener>>>>>;

async fn accept_reverse_subchannel(
    mut stream: BoxStream,
    port: u16,
    binding: &Binding,
    pending_apps: &PendingAppMap,
    mux_pool: &MuxPoolMap,
    mux_notify: &Arc<tokio::sync::Notify>,
) {
    match port {
        mux_proto::PORT_APPLICATION => {
            let mut hdr = [0u8; 26];
            if tokio::time::timeout(Duration::from_secs(8), stream.read_exact(&mut hdr))
                .await
                .map_or(true, |r| r.is_err())
            {
                return;
            }
            if &hdr == mux_proto::APP_STANDBY_PREFACE {
                if tokio::time::timeout(Duration::from_secs(5), async {
                    stream.write_all(&[0x01]).await?;
                    stream.flush().await
                })
                .await
                .map_or(true, |r| r.is_err())
                {
                    return;
                }
                pending_apps.push_standby(&binding.id, stream);
                return;
            }
            if &hdr[..22] != mux_proto::APP_STREAM_PREFACE {
                return;
            }
            let req_id = u32::from_be_bytes([hdr[22], hdr[23], hdr[24], hdr[25]]);
            if let Some(tx) = pending_apps.remove_pending(&binding.id, req_id) {
                let _ = tx.send(stream);
            }
        }
        mux_proto::PORT_SING_MUX => {
            let mut hdr = [0u8; 21];
            if tokio::time::timeout(Duration::from_secs(8), stream.read_exact(&mut hdr))
                .await
                .map_or(true, |r| r.is_err())
            {
                return;
            }
            if &hdr[..19] != mux_proto::SING_MUX_PREFACE || hdr[19] != 0x00 {
                return;
            }
            let Some(proto) = mux_proto::SingMuxProto::from_wire_byte(hdr[20]) else {
                return;
            };
            let Ok(opener) = mux_proto::SingMuxOpener::new(stream, proto).await else {
                return;
            };
            {
                let mut g = mux_pool.lock().unwrap();
                let list = g
                    .entry((binding.id.clone(), proto.as_str().to_string()))
                    .or_default();
                list.retain(|o| !o.is_closed());
                while list.len() >= 32 {
                    if let Some(idle_idx) = list
                        .iter()
                        .position(|o| o.active_streams.load(Ordering::Relaxed) == 0)
                    {
                        list.remove(idle_idx);
                    } else {
                        break;
                    }
                }
                list.push(opener);
            }
            mux_notify.notify_waiters();
        }
        _ => {}
    }
}

#[allow(clippy::too_many_arguments)]
async fn serve_vless_session(
    mut outer: vision::VisionInner,
    local: LocalTLS,
    vless_dec: Option<Arc<vless_enc::ServerInstance>>,
    bindings: Vec<Binding>,
    sessions: SessionMap,
    pending_apps: PendingAppMap,
    mux_pool: MuxPoolMap,
    mux_notify: Arc<tokio::sync::Notify>,
    linked: Arc<Mutex<HashSet<String>>>,
    state_notify: Arc<tokio::sync::Notify>,
    logger: TunnelLogger,
    mut conn_stop: watch::Receiver<bool>,
) {
    if *conn_stop.borrow() {
        return;
    }
    let has_vless_dec = vless_dec.is_some();
    if let Some(dec) = vless_dec {
        let raw_stream = outer.into_box_stream();
        tokio::select! {
            _ = conn_stop.changed() => return,
            res = tokio::time::timeout(Duration::from_secs(8), dec.handshake(raw_stream)) => {
                match res {
                    Ok(Ok(s)) => outer = vision::VisionInner::Boxed(s),
                    Ok(Err(e)) => {
                        let lvl = if e == "expired ticket" { "INFO" } else { "WARN" };
                        log_tunnel(
                            &logger,
                            lvl,
                            format!("server vless decryption handshake rejected role=server err={}", e),
                        );
                        return;
                    }
                    Err(_) => {
                        log_tunnel(
                            &logger,
                            "WARN",
                            "server vless decryption handshake timeout role=server".to_string(),
                        );
                        return;
                    }
                }
            }
        }
    }

    struct VisionInnerIo<'a>(&'a mut vision::VisionInner);
    impl AsyncRead for VisionInnerIo<'_> {
        fn poll_read(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
            buf: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            match &mut *self.0 {
                vision::VisionInner::Boxed(s) => std::pin::Pin::new(s).poll_read(cx, buf),
                vision::VisionInner::Reality(s) => std::pin::Pin::new(s).poll_read(cx, buf),
                vision::VisionInner::Rustls(s) => std::pin::Pin::new(s).poll_read(cx, buf),
            }
        }
    }
    impl AsyncWrite for VisionInnerIo<'_> {
        fn poll_write(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
            buf: &[u8],
        ) -> std::task::Poll<std::io::Result<usize>> {
            match &mut *self.0 {
                vision::VisionInner::Boxed(s) => std::pin::Pin::new(s).poll_write(cx, buf),
                vision::VisionInner::Reality(s) => std::pin::Pin::new(s).poll_write(cx, buf),
                vision::VisionInner::Rustls(s) => std::pin::Pin::new(s).poll_write(cx, buf),
            }
        }
        fn poll_flush(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            match &mut *self.0 {
                vision::VisionInner::Boxed(s) => std::pin::Pin::new(s).poll_flush(cx),
                vision::VisionInner::Reality(s) => std::pin::Pin::new(s).poll_flush(cx),
                vision::VisionInner::Rustls(s) => std::pin::Pin::new(s).poll_flush(cx),
            }
        }
        fn poll_shutdown(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            match &mut *self.0 {
                vision::VisionInner::Boxed(s) => std::pin::Pin::new(s).poll_shutdown(cx),
                vision::VisionInner::Reality(s) => std::pin::Pin::new(s).poll_shutdown(cx),
                vision::VisionInner::Rustls(s) => std::pin::Pin::new(s).poll_shutdown(cx),
            }
        }
    }

    let (uuid_bytes, domain, port, client_flow) = tokio::select! {
        _ = conn_stop.changed() => return,
        res = tokio::time::timeout(Duration::from_secs(8), async {
            let mut io = VisionInnerIo(&mut outer);
            let mut first = [0u8; 1];
            io.read_exact(&mut first).await.map_err(|e| e.to_string())?;
            if first[0] != 0 {
                if !has_vless_dec {
                    respond_plain_vless_http_probe(&mut io, first[0]).await;
                }
                return Err("unsupported vless version".to_string());
            }
            read_vless_after_version(&mut io).await
        }) => {
            match res {
                Ok(Ok(v)) => v,
                Ok(Err(e)) => {
                    log_tunnel(
                        &logger,
                        "WARN",
                        format!("server vless request header failed role=server err={}", e),
                    );
                    return;
                }
                Err(_) => {
                    log_tunnel(
                        &logger,
                        "WARN",
                        "server vless request header timeout role=server".to_string(),
                    );
                    return;
                }
            }
        }
    };
    let expected_flow = normalize_flow(&local.flow).unwrap_or_default();
    if client_flow != expected_flow {
        log_tunnel(
            &logger,
            "WARN",
            format!(
                "server vless flow mismatch role=server expected={} got={}",
                expected_flow, client_flow
            ),
        );
        return;
    }
    let Some(binding) = bindings
        .iter()
        .find(|b| {
            parse_uuid(&b.uuid).ok() == Some(uuid_bytes)
                && b.domain.eq_ignore_ascii_case(&domain)
        })
        .cloned()
    else {
        log_tunnel(
            &logger,
            "WARN",
            format!(
                "server vless binding not matched role=server domain={}",
                domain
            ),
        );
        return;
    };
    let stream: BoxStream = if expected_flow == FLOW_VISION {
        let mut resp_flight = Vec::with_capacity(1500);
        resp_flight.extend_from_slice(&[0, 0]);
        vision::append_initial_camouflage(&mut resp_flight, &uuid_bytes);
        {
            let mut io = VisionInnerIo(&mut outer);
            if io.write_all(&resp_flight).await.is_err() || io.flush().await.is_err() {
                return;
            }
        }
        vision::wrap_vision_inner_started(outer, uuid_bytes)
    } else {
        let mut s = outer.into_box_stream();
        if s.write_all(&[0, 0]).await.is_err() || s.flush().await.is_err() {
            return;
        }
        s
    };

    if port == mux_proto::PORT_APPLICATION || port == mux_proto::PORT_SING_MUX {
        accept_reverse_subchannel(
            stream,
            port,
            &binding,
            &pending_apps,
            &mux_pool,
            &mux_notify,
        )
        .await;
        return;
    }

    serve_established_session(
        stream,
        binding,
        sessions,
        Some(pending_apps),
        linked,
        state_notify,
        logger,
        conn_stop,
    )
    .await;
}

#[allow(clippy::too_many_arguments)]
async fn serve_established_session(
    stream: BoxStream,
    binding: Binding,
    sessions: SessionMap,
    pending_apps: Option<PendingAppMap>,
    linked: Arc<Mutex<HashSet<String>>>,
    state_notify: Arc<tokio::sync::Notify>,
    logger: TunnelLogger,
    mut conn_stop: watch::Receiver<bool>,
) {
    if *conn_stop.borrow() {
        return;
    }
    let (ctrl_tx, ctrl_rx) = mpsc::channel::<(u8, u32, Vec<u8>)>(SESSION_CTRL_CHAN_CAP);
    let (data_tx, data_rx) = mpsc::channel::<(u8, u32, Vec<u8>)>(SESSION_DATA_CHAN_CAP);
    let streams_map: Arc<Mutex<HashMap<u32, mpsc::Sender<(u8, Vec<u8>)>>>> =
        Arc::new(Mutex::new(HashMap::new()));
    let (handle, mut kill_rx) = SessionHandle::new(ctrl_tx, data_tx, streams_map.clone());
    let mut to_evict = Vec::new();
    let newly_linked = {
        let now_ms = mono_now_ms();
        let mut guard = sessions.lock().unwrap();
        let list = guard.entry(binding.id.clone()).or_default();
        let mut kept = Vec::with_capacity(list.len() + 1);
        for h in list.drain(..) {
            if h.is_closed()
                || now_ms.saturating_sub(h.last_rx_ms.load(Ordering::Relaxed))
                    > SESSION_STALE_RX_MS
            {
                to_evict.push(h);
            } else {
                kept.push(h);
            }
        }
        while kept.len() >= MAX_BINDING_SESSIONS {
            let evict_idx = kept
                .iter()
                .enumerate()
                .filter(|(_, h)| h.active_streams.load(Ordering::Relaxed) == 0)
                .min_by_key(|(_, h)| h.last_rx_ms.load(Ordering::Relaxed))
                .map(|(i, _)| i)
                .or_else(|| {
                    kept.iter()
                        .enumerate()
                        .min_by_key(|(_, h)| {
                            (
                                h.active_streams.load(Ordering::Relaxed),
                                h.last_rx_ms.load(Ordering::Relaxed),
                            )
                        })
                        .map(|(i, _)| i)
                });
            if let Some(idx) = evict_idx {
                to_evict.push(kept.remove(idx));
            } else {
                break;
            }
        }
        kept.push(handle.clone());
        *list = kept;
        linked.lock().unwrap().insert(binding.id.clone())
    };
    for h in to_evict {
        h.evict();
    }
    if newly_linked {
        log_tunnel(
            &logger,
            "INFO",
            format!(
                "server tunnel session established role=server binding_id={} client_id={}",
                binding.id, binding.client_id
            ),
        );
        state_notify.notify_waiters();
    }
    let (mut rd, wr) = split_tunnel_stream(stream);
    let (write_done_tx, mut write_done_rx) = watch::channel(false);
    let write_task = spawn_session_writer(
        wr,
        ctrl_rx,
        data_rx,
        handle.last_rx_ms.clone(),
        conn_stop.clone(),
        Some(kill_rx.clone()),
        write_done_tx,
    );
    let handle_ping = handle.clone();
    let pa_ping = pending_apps.clone();
    let bid_ping = binding.id.clone();
    let ping_task = tokio::spawn(async move {
        loop {
            tokio::time::sleep(sample_ping_interval()).await;
            if let Some(ref pa) = pa_ping {
                pa.prune_expired_standby(&bid_ping, STANDBY_SERVER_MAX_AGE_MS);
            }
            handle_ping.note_ping_sent();
            if handle_ping
                .sender
                .send_ctrl(FRAME_PING, 0, random_ping_padding())
                .await
                .is_err()
            {
                break;
            }
        }
    });
    loop {
        tokio::select! {
            _ = conn_stop.changed() => break,
            _ = kill_rx.changed() => break,
            _ = write_done_rx.changed() => break,
            frame = tokio::time::timeout(SESSION_READ_TIMEOUT, read_frame(&mut rd)) => {
                let Ok(Ok((kind, id, payload))) = frame else { break };
                handle.touch_rx();
                match kind {
                    FRAME_PING => {
                        handle.sender.send_ctrl_bg(FRAME_PONG, 0, random_ping_padding());
                    }
                    FRAME_PONG => {}
                    FRAME_DATA | FRAME_HALF | FRAME_RESET => {
                        if kind == FRAME_RESET {
                            if let Some(ref pa) = pending_apps {
                                pa.remove_pending(&binding.id, id);
                            }
                        }
                        demux_stream_frame(
                            kind,
                            id,
                            payload,
                            &streams_map,
                            Some(&handle.active_streams),
                            &handle.sender,
                        )
                        .await;
                    }
                    _ => break,
                }
            }
        }
    }
    ping_task.abort();
    write_task.abort();
    let (was_last, unlinked) =
        remove_session_sync_linked(&sessions, Some(&linked), &binding.id, &handle);
    if unlinked {
        state_notify.notify_waiters();
    }
    if was_last {
        log_tunnel(
            &logger,
            "INFO",
            format!(
                "server tunnel session closed role=server binding_id={} client_id={}",
                binding.id, binding.client_id
            ),
        );
    }
}

#[allow(clippy::too_many_arguments)]
fn start_server_transport(
    bindings_init: &[Binding],
    local: &LocalTLS,
    allow_xhttp_tcp_fallback: bool,
    server: &ServerRuntime,
    _traffic: Arc<Traffic>,
    linked: Arc<Mutex<HashSet<String>>>,
    state_notify: Arc<tokio::sync::Notify>,
    logger: TunnelLogger,
) -> Result<ServerTransportHandle, String> {
    let (stop_tx, stop_rx) = watch::channel(false);
    let bindings_live = Arc::new(parking_lot::RwLock::new(bindings_init.to_vec()));
    let mut listeners = Vec::new();
    let mut udp_sockets = Vec::new();
    let mut quic_endpoints = Vec::new();
    let mut tasks = Vec::new();

    let mut transport_ln: Option<std::net::TcpListener> = None;
    let mut transport_udp: Option<std::net::UdpSocket> = None;
    let mut tsubasa_endpoint: Option<Arc<tsubasa::session::TsubasaServerEndpoint>> = None;
    let addr = crate::config::join_host_port(listen_host(&local.listen_host), local.listen_port);
    if local.tsubasa.enabled() {
        let ep = tsubasa::session::TsubasaServerEndpoint::bind(
            local,
            bindings_live.clone(),
            stop_rx.clone(),
        )?;
        tsubasa_endpoint = Some(ep);
    } else if local.hysteria2.enabled() || (local.xhttp.enabled() && local.xhttp.http_version == "3") {
        let sock = bind_udp_with_retry(&addr)
            .map_err(|e| format!("bind transport udp {}: {}", addr, e))?;
        if let Ok(cloned) = sock.try_clone() {
            transport_udp = Some(cloned);
        }
        udp_sockets.push(sock);
        if local.xhttp.enabled() && allow_xhttp_tcp_fallback {
            if let Ok(ln) = bind_tcp_with_retry(&addr) {
                if let Ok(cloned) = ln.try_clone() {
                    transport_ln = Some(cloned);
                }
                listeners.push(ln);
            }
        }
    } else {
        let ln = bind_tcp_with_retry(&addr)
            .map_err(|e| format!("bind transport tcp {}: {}", addr, e))?;
        if let Ok(cloned) = ln.try_clone() {
            transport_ln = Some(cloned);
        }
        listeners.push(ln);
    }
    log_tunnel(
        &logger,
        "INFO",
        format!(
            "server tunnel listening role=server protocol={} addr={}",
            local.effective_protocol(),
            addr
        ),
    );

    if let Ok(handle) = tokio::runtime::Handle::try_current() {
        let shared_xhttp_state = if local.xhttp.enabled() {
            Some(xhttp::XhttpServerState::new())
        } else {
            None
        };
        if let Some(ts_ep) = tsubasa_endpoint.clone() {
            let sessions_clone = server.sessions.clone();
            let pending_apps_c = server.pending_apps.clone();
            let mux_pool_c = server.mux_pool.clone();
            let mux_notify_c = server.mux_notify.clone();
            let ts_sessions_c = server.tsubasa_sessions.clone();
            let ts_udp_routes_c = server.tsubasa_udp_routes.clone();
            let linked_clone = linked.clone();
            let notify_clone = state_notify.clone();
            let logger_clone = logger.clone();
            let mut rx = stop_rx.clone();
            let jh = handle.spawn(async move {
                loop {
                    tokio::select! {
                        _ = rx.changed() => {
                            ts_ep.close();
                            break;
                        }
                        inc = ts_ep.accept_session() => {
                            let Some(ts_sess) = inc else { break };
                            let binding_id = ts_sess.binding.id.clone();
                            {
                                let mut g = ts_sessions_c.lock().unwrap();
                                let list = g.entry(binding_id.clone()).or_default();
                                list.retain(|x| !x.is_closed());
                                while list.len() >= MAX_BINDING_SESSIONS {
                                    if let Some(idle_idx) = list
                                        .iter()
                                        .position(|x| x.active_streams.load(Ordering::Relaxed) == 0)
                                    {
                                        let evicted = list.remove(idle_idx);
                                        evicted.close();
                                    } else {
                                        break;
                                    }
                                }
                                list.push(ts_sess.clone());
                            }
                            notify_clone.notify_waiters();
                            let sessions = sessions_clone.clone();
                            let pa = pending_apps_c.clone();
                            let mp = mux_pool_c.clone();
                            let mn = mux_notify_c.clone();
                            let ts_map = ts_sessions_c.clone();
                            let udp_routes = ts_udp_routes_c.clone();
                            let linked = linked_clone.clone();
                            let notify_c = notify_clone.clone();
                            let log_c = logger_clone.clone();
                            let mut conn_stop = rx.clone();
                            tokio::spawn(async move {
                                let dgram_sess = ts_sess.clone();
                                let mut dgram_stop = conn_stop.clone();
                                let dgram_task = tokio::spawn(async move {
                                    let mut defrag = hysteria2::Hy2UdpDefragmenter::new();
                                    loop {
                                        tokio::select! {
                                            _ = dgram_stop.changed() => break,
                                            dg_res = dgram_sess.recv_datagram() => {
                                                let Ok(dg) = dg_res else { break };
                                                if let Some((sid, _addr, payload)) = defrag.push(&dg) {
                                                    let _ = forward_keyed_udp_datagram(
                                                        &udp_routes,
                                                        &dgram_sess.binding.id,
                                                        sid,
                                                        &payload,
                                                    )
                                                    .await;
                                                }
                                            }
                                        }
                                    }
                                });
                                loop {
                                    tokio::select! {
                                        _ = conn_stop.changed() => break,
                                        accepted = ts_sess.accept_stream() => {
                                            let Ok((stream, target_addr)) = accepted else {
                                                if ts_sess.is_closed() {
                                                    break;
                                                }
                                                continue;
                                            };
                                            let port = hysteria2::parse_hy2_addr(&target_addr)
                                                .map(|(_, p)| p)
                                                .unwrap_or(mux_proto::PORT_CONTROL);
                                            let b_st = ts_sess.binding.clone();
                                            let s_st = sessions.clone();
                                            let pa_st = pa.clone();
                                            let mp_st = mp.clone();
                                            let mn_st = mn.clone();
                                            let l_st = linked.clone();
                                            let n_st = notify_c.clone();
                                            let lg_st = log_c.clone();
                                            let cs_st = conn_stop.clone();
                                            tokio::spawn(async move {
                                                let boxed: BoxStream = Box::new(stream);
                                                if port == mux_proto::PORT_APPLICATION
                                                    || port == mux_proto::PORT_SING_MUX
                                                {
                                                    accept_reverse_subchannel(
                                                        boxed, port, &b_st, &pa_st, &mp_st, &mn_st,
                                                    )
                                                    .await;
                                                } else {
                                                    serve_established_session(
                                                        boxed,
                                                        b_st,
                                                        s_st,
                                                        Some(pa_st),
                                                        l_st,
                                                        n_st,
                                                        lg_st,
                                                        cs_st,
                                                    )
                                                    .await;
                                                }
                                            });
                                        }
                                    }
                                }
                                dgram_task.abort();
                                ts_sess.close();
                                let mut g = ts_map.lock().unwrap();
                                if let Some(list) = g.get_mut(&binding_id) {
                                    list.retain(|x| !Arc::ptr_eq(x, &ts_sess) && !x.is_closed());
                                    if list.is_empty() {
                                        g.remove(&binding_id);
                                    }
                                }
                            });
                        }
                    }
                }
            });
            tasks.push(jh.abort_handle());
        } else if local.hysteria2.enabled() {
            if let Some(std_udp) = transport_udp {
                let server_cfg = hysteria2::build_quic_server_config(local)?;
                if let Ok(quic_ep) = quinn::Endpoint::new(
                    quinn::EndpointConfig::default(),
                    Some(server_cfg),
                    std_udp,
                    Arc::new(quinn::TokioRuntime),
                ) {
                    quic_endpoints.push(quic_ep.clone());
                    let bindings_ref = bindings_live.clone();
                    let local_clone = local.clone();
                    let sessions_clone = server.sessions.clone();
                    let pending_apps_c = server.pending_apps.clone();
                    let mux_pool_c = server.mux_pool.clone();
                    let mux_notify_c = server.mux_notify.clone();
                    let hy2_sessions_c = server.hy2_sessions.clone();
                    let hy2_udp_routes_c = server.hy2_udp_routes.clone();
                    let linked_clone = linked.clone();
                    let notify_clone = state_notify.clone();
                    let logger_clone = logger.clone();
                    let mut rx = stop_rx.clone();
                    let jh = handle.spawn(async move {
                        loop {
                            tokio::select! {
                                _ = rx.changed() => {
                                    quic_ep.close(0x100u32.into(), b"");
                                    break;
                                }
                                inc = quic_ep.accept() => {
                                    let Some(incoming) = inc else { break };
                                    let bindings_snap = bindings_ref.read().clone();
                                    let local_c = local_clone.clone();
                                    let sessions = sessions_clone.clone();
                                    let pa = pending_apps_c.clone();
                                    let mp = mux_pool_c.clone();
                                    let mn = mux_notify_c.clone();
                                    let hs_map = hy2_sessions_c.clone();
                                    let udp_routes = hy2_udp_routes_c.clone();
                                    let linked = linked_clone.clone();
                                    let notify_c = notify_clone.clone();
                                    let log_c = logger_clone.clone();
                                    let mut conn_stop = rx.clone();
                                    tokio::spawn(async move {
                                        let Ok(Ok(conn)) = tokio::time::timeout(
                                            Duration::from_secs(10),
                                            incoming,
                                        ).await else {
                                            return;
                                        };
                                        let Ok(hy2_sess) =
                                            hysteria2::hy2_accept_authenticated(conn, &local_c, &bindings_snap).await
                                        else {
                                            return;
                                        };
                                        let binding_id = hy2_sess.binding.id.clone();
                                        {
                                            let mut g = hs_map.lock().unwrap();
                                            let list = g.entry(binding_id.clone()).or_default();
                                            list.retain(|x| x.conn.close_reason().is_none());
                                            while list.len() >= MAX_BINDING_SESSIONS {
                                                if let Some(idle_idx) = list
                                                    .iter()
                                                    .position(|x| x.active_streams.load(Ordering::Relaxed) == 0)
                                                {
                                                    let evicted = list.remove(idle_idx);
                                                    evicted.conn.close(0u32.into(), b"");
                                                } else {
                                                    break;
                                                }
                                            }
                                            list.push(hy2_sess.clone());
                                        }
                                        notify_c.notify_waiters();
                                        let dgram_conn = hy2_sess.conn.clone();
                                        let dgram_bid = binding_id.clone();
                                        let mut dgram_stop = conn_stop.clone();
                                        let dgram_task = tokio::spawn(async move {
                                            let mut defrag = hysteria2::Hy2UdpDefragmenter::new();
                                            loop {
                                                tokio::select! {
                                                    _ = dgram_stop.changed() => break,
                                                    dg_res = dgram_conn.read_datagram() => {
                                                        let Ok(dg) = dg_res else { break };
                                                        if let Some((sid, _addr, payload)) = defrag.push(&dg) {
                                                            let _ = forward_keyed_udp_datagram(
                                                                &udp_routes,
                                                                &dgram_bid,
                                                                sid,
                                                                &payload,
                                                            )
                                                            .await;
                                                        }
                                                    }
                                                }
                                            }
                                        });
                                        loop {
                                            tokio::select! {
                                                _ = conn_stop.changed() => break,
                                                accepted = hysteria2::hy2_accept_tcp_stream(&hy2_sess) => {
                                                    let Ok((stream, _host, port)) = accepted else {
                                                        if hy2_sess.conn.close_reason().is_some() {
                                                            break;
                                                        }
                                                        continue;
                                                    };
                                                    let b_st = hy2_sess.binding.clone();
                                                    let s_st = sessions.clone();
                                                    let pa_st = pa.clone();
                                                    let mp_st = mp.clone();
                                                    let mn_st = mn.clone();
                                                    let l_st = linked.clone();
                                                    let n_st = notify_c.clone();
                                                    let lg_st = log_c.clone();
                                                    let cs_st = conn_stop.clone();
                                                    tokio::spawn(async move {
                                                        if port == mux_proto::PORT_APPLICATION
                                                            || port == mux_proto::PORT_SING_MUX
                                                        {
                                                            accept_reverse_subchannel(
                                                                stream, port, &b_st, &pa_st, &mp_st, &mn_st,
                                                            )
                                                            .await;
                                                        } else {
                                                            serve_established_session(
                                                                stream,
                                                                b_st,
                                                                s_st,
                                                                Some(pa_st),
                                                                l_st,
                                                                n_st,
                                                                lg_st,
                                                                cs_st,
                                                            )
                                                            .await;
                                                        }
                                                    });
                                                }
                                            }
                                        }
                                        dgram_task.abort();
                                        let mut g = hs_map.lock().unwrap();
                                        if let Some(list) = g.get_mut(&binding_id) {
                                            list.retain(|x| !Arc::ptr_eq(x, &hy2_sess) && x.conn.close_reason().is_none());
                                            if list.is_empty() {
                                                g.remove(&binding_id);
                                            }
                                        }
                                    });
                                }
                            }
                        }
                    });
                    tasks.push(jh.abort_handle());
                }
            }
        } else if local.xhttp.enabled() && local.xhttp.http_version == "3" {
            if let (Some(std_udp), Some(xs_root)) = (transport_udp, shared_xhttp_state.clone()) {
                let server_cfg = hysteria2::build_quic_server_config(local)?;
                let vless_dec_h3 = vless_enc::ServerInstance::from_raw(&local.decryption)?;
                if let Ok(quic_ep) = quinn::Endpoint::new(
                    quinn::EndpointConfig::default(),
                    Some(server_cfg),
                    std_udp,
                    Arc::new(quinn::TokioRuntime),
                ) {
                    quic_endpoints.push(quic_ep.clone());
                    let bindings_ref = bindings_live.clone();
                    let local_clone = local.clone();
                    let sessions_clone = server.sessions.clone();
                    let pending_apps_c = server.pending_apps.clone();
                    let mux_pool_c = server.mux_pool.clone();
                    let mux_notify_c = server.mux_notify.clone();
                    let linked_clone = linked.clone();
                    let notify_clone = state_notify.clone();
                    let logger_clone = logger.clone();
                    let mut rx = stop_rx.clone();
                    let jh = handle.spawn(async move {
                        loop {
                            tokio::select! {
                                _ = rx.changed() => {
                                    quic_ep.close(0x100u32.into(), b"");
                                    break;
                                }
                                inc = quic_ep.accept() => {
                                    let Some(incoming) = inc else { break };
                                    let bindings_ref_c = bindings_ref.clone();
                                    let local_c = local_clone.clone();
                                    let sessions = sessions_clone.clone();
                                    let pa = pending_apps_c.clone();
                                    let mp = mux_pool_c.clone();
                                    let mn = mux_notify_c.clone();
                                    let linked = linked_clone.clone();
                                    let notify_c = notify_clone.clone();
                                    let log_c = logger_clone.clone();
                                    let v_dec = vless_dec_h3.clone();
                                    let xs_conn = xs_root.clone();
                                    let mut conn_stop = rx.clone();
                                    tokio::spawn(async move {
                                        let Ok(Ok(conn)) = tokio::time::timeout(
                                            Duration::from_secs(10),
                                            incoming,
                                        ).await else {
                                            return;
                                        };
                                        let Ok(Ok(uni_abort)) = tokio::time::timeout(
                                            Duration::from_secs(5),
                                            hysteria2::init_h3_connection(&conn),
                                        )
                                        .await
                                        else {
                                            conn.close(0x100u32.into(), b"");
                                            return;
                                        };
                                        loop {
                                            tokio::select! {
                                                _ = conn_stop.changed() => {
                                                    conn.close(0x100u32.into(), b"");
                                                    break;
                                                }
                                                bi = conn.accept_bi() => {
                                                    let Ok((send, recv)) = bi else { break };
                                                    let conn_st = conn.clone();
                                                    let local_st = local_c.clone();
                                                    let local_in = local_c.clone();
                                                    let xs_st = xs_conn.clone();
                                                    let b_ref_st = bindings_ref_c.clone();
                                                    let s_st = sessions.clone();
                                                    let pa_st = pa.clone();
                                                    let mp_st = mp.clone();
                                                    let mn_st = mn.clone();
                                                    let l_st = linked.clone();
                                                    let n_st = notify_c.clone();
                                                    let lg_st = log_c.clone();
                                                    let vd_st = v_dec.clone();
                                                    let cs_st = conn_stop.clone();
                                                    let mut stop_st = conn_stop.clone();
                                                    tokio::spawn(async move {
                                                        tokio::select! {
                                                            _ = stop_st.changed() => {}
                                                            _ = xhttp::handle_xhttp_h3_stream(
                                                                send,
                                                                recv,
                                                                conn_st,
                                                                local_st,
                                                                xs_st,
                                                                move |tunnel_stream| {
                                                                    let b = b_ref_st.read().clone();
                                                                    let s = s_st.clone();
                                                                    let pa_i = pa_st.clone();
                                                                    let mp_i = mp_st.clone();
                                                                    let mn_i = mn_st.clone();
                                                                    let l = l_st.clone();
                                                                    let n = n_st.clone();
                                                                    let cs = cs_st.clone();
                                                                    let vd = vd_st.clone();
                                                                    let lc = local_in.clone();
                                                                    let lg = lg_st.clone();
                                                                    tokio::spawn(async move {
                                                                        serve_vless_session(
                                                                            vision::VisionInner::Boxed(tunnel_stream),
                                                                            lc,
                                                                            vd,
                                                                            b,
                                                                            s,
                                                                            pa_i,
                                                                            mp_i,
                                                                            mn_i,
                                                                            l,
                                                                            n,
                                                                            lg,
                                                                            cs,
                                                                        )
                                                                        .await;
                                                                    });
                                                                },
                                                            ) => {}
                                                        }
                                                    });
                                                }
                                            }
                                        }
                                        uni_abort.abort();
                                    });
                                }
                            }
                        }
                    });
                    tasks.push(jh.abort_handle());
                }
            }
        }

        if let Some(std_ln) = transport_ln {
            let _ = std_ln.set_nonblocking(true);
            if let Ok(tokio_ln) = TcpListener::from_std(std_ln) {
                let bindings_ref = bindings_live.clone();
                let sessions_clone = server.sessions.clone();
                let pending_apps_c = server.pending_apps.clone();
                let mux_pool_c = server.mux_pool.clone();
                let mux_notify_c = server.mux_notify.clone();
                let linked_clone = linked.clone();
                let notify_clone = state_notify.clone();
                let local_clone = local.clone();
                let tls_server_cfg = if !local.reality.enabled()
                    && !local.cert_pem.is_empty()
                    && !local.key_pem.is_empty()
                    && (local.transport_security == "tls" || (local.xhttp.enabled() && local.xhttp.tls))
                {
                    Some(build_tls_server_config(local)?)
                } else {
                    None
                };
                let reality_cfg = if local.reality.enabled() {
                    Some(build_reality_server_cfg(local)?)
                } else {
                    None
                };
                let vless_dec = vless_enc::ServerInstance::from_raw(&local.decryption)?;
                let xhttp_state = shared_xhttp_state;
                let logger_clone = logger.clone();
                let mut rx = stop_rx.clone();
                let conn_sem = Arc::new(tokio::sync::Semaphore::new(4096));
                let jh = handle.spawn(async move {
                    loop {
                        tokio::select! {
                            _ = rx.changed() => break,
                            accepted = tokio_ln.accept() => {
                                let Ok((tcp_stream, _)) = accepted else { break };
                                let Ok(permit) = conn_sem.clone().try_acquire_owned() else {
                                    drop(tcp_stream);
                                    continue;
                                };
                                configure_tcp_stream(&tcp_stream);
                                let bindings_ref_c = bindings_ref.clone();
                                let sessions = sessions_clone.clone();
                                let pa = pending_apps_c.clone();
                                let mp = mux_pool_c.clone();
                                let mn = mux_notify_c.clone();
                                let linked = linked_clone.clone();
                                let notify_c = notify_clone.clone();
                                let local_c = local_clone.clone();
                                let tls_scfg = tls_server_cfg.clone();
                                let r_cfg = reality_cfg.clone();
                                let v_dec = vless_dec.clone();
                                let x_state = xhttp_state.clone();
                                let log_c = logger_clone.clone();
                                let conn_stop = rx.clone();
                                tokio::spawn(async move {
                                    let _permit = permit;
                                    let mut outer_stop = conn_stop.clone();
                                    if *outer_stop.borrow() {
                                        return;
                                    }
                                    let Some(outer_stream) =
                                        accept_outer_vision_inner(tcp_stream, &local_c, tls_scfg, r_cfg).await
                                    else {
                                        return;
                                    };
                                    if let Some(xs) = x_state {
                                        let local_inner = local_c.clone();
                                        let log_inner = log_c.clone();
                                        let notify_inner = notify_c.clone();
                                        tokio::select! {
                                            _ = outer_stop.changed() => {}
                                            _ = xhttp::handle_xhttp_server_conn(
                                                outer_stream.into_box_stream(),
                                                local_c,
                                                xs,
                                                move |tunnel_stream| {
                                                    let b = bindings_ref_c.read().clone();
                                                    let s = sessions.clone();
                                                    let pa_i = pa.clone();
                                                    let mp_i = mp.clone();
                                                    let mn_i = mn.clone();
                                                    let l = linked.clone();
                                                    let n = notify_inner.clone();
                                                    let cs = conn_stop.clone();
                                                    let vd = v_dec.clone();
                                                    let lc = local_inner.clone();
                                                    let lg = log_inner.clone();
                                                    tokio::spawn(async move {
                                                        serve_vless_session(
                                                            vision::VisionInner::Boxed(tunnel_stream),
                                                            lc,
                                                            vd,
                                                            b,
                                                            s,
                                                            pa_i,
                                                            mp_i,
                                                            mn_i,
                                                            l,
                                                            n,
                                                            lg,
                                                            cs,
                                                        )
                                                        .await;
                                                    });
                                                },
                                            ) => {}
                                        }
                                    } else {
                                        let bindings_snap = bindings_ref_c.read().clone();
                                        serve_vless_session(
                                            outer_stream,
                                            local_c,
                                            v_dec,
                                            bindings_snap,
                                            sessions,
                                            pa,
                                            mp,
                                            mn,
                                            linked,
                                            notify_c,
                                            log_c,
                                            conn_stop,
                                        )
                                        .await;
                                    }
                                });
                            }
                        }
                    }
                });
                tasks.push(jh.abort_handle());
            }
        }
    }

    Ok(ServerTransportHandle {
        local: local.clone(),
        tcp_fallback: local.xhttp.enabled()
            && local.xhttp.http_version == "3"
            && allow_xhttp_tcp_fallback,
        bindings: bindings_live,
        stop_tx,
        listeners,
        udp_sockets,
        quic_endpoints,
        tsubasa_endpoint,
        tasks,
    })
}

fn start_server_mapping(
    m: &Mapping,
    transport_kind: u8,
    server: &ServerRuntime,
    traffic: Arc<Traffic>,
    state_notify: Arc<tokio::sync::Notify>,
) -> Result<ServerMappingHandle, String> {
    let is_hy2_server = transport_kind == 1;
    let is_tsubasa_server = transport_kind == 2;
    let net = mapping_net(&m.network).to_string();
    let host_key = listen_host(&m.listen_host).to_string();
    let addr = crate::config::join_host_port(&host_key, m.listen_port);
    let listen_key = (host_key, m.listen_port, net.clone(), transport_kind);
    let (stop_tx, stop_rx) = watch::channel(false);
    let route = Arc::new(parking_lot::RwLock::new(m.clone()));
    let rate_bps = bandwidth_bytes(&m.bandwidth_limit).unwrap_or(0) as u64;
    let up_limiter: LiveLimiter = BandwidthLimiter::new(rate_bps);
    let dn_limiter: LiveLimiter = BandwidthLimiter::new(rate_bps);
    let traffic_cnt = traffic.counter(&m.id);

    if net == "udp" {
        let sock = bind_udp_with_retry(&addr)
            .map_err(|e| format!("bind mapping udp {}: {}", addr, e))?;
        let std_udp = sock.try_clone().map_err(|e| format!("clone udp {}: {}", addr, e))?;
        let task = if let Ok(handle) = tokio::runtime::Handle::try_current() {
            let _ = std_udp.set_nonblocking(true);
            if let Ok(tokio_udp) = tokio::net::UdpSocket::from_std(std_udp) {
                let udp_sock = Arc::new(tokio_udp);
                let sessions_clone = server.sessions.clone();
                let hy2_sessions_u = server.hy2_sessions.clone();
                let hy2_routes_u = server.hy2_udp_routes.clone();
                let hy2_sid_gen = server.hy2_udp_sid_seq.clone();
                let ts_sessions_u = server.tsubasa_sessions.clone();
                let ts_routes_u = server.tsubasa_udp_routes.clone();
                let ts_sid_gen = server.tsubasa_udp_sid_seq.clone();
                let t_cnt_udp = traffic_cnt.clone();
                let route_ref = route.clone();
                let up_lim_ref = up_limiter.clone();
                let dn_lim_ref = dn_limiter.clone();
                let mut rx = stop_rx.clone();
                let jh = handle.spawn(async move {
                    let mut xudp_base_key = [0u8; 32];
                    rand::rng().fill_bytes(&mut xudp_base_key);
                    let mut peer_streams: HashMap<SocketAddr, mpsc::Sender<Vec<u8>>> = HashMap::new();
                    let mut peer_hy2_sids: HashMap<SocketAddr, (u32, std::time::Instant)> = HashMap::new();
                    let mut peer_ts_sids: HashMap<SocketAddr, (u32, std::time::Instant)> = HashMap::new();
                    let mut last_hy2_prune = std::time::Instant::now();
                    let mut last_ts_prune = std::time::Instant::now();
                    let mut last_target: Option<(String, String, i64, String, String)> = None;
                    let mut hy2_pkt_id: u16 = 0;
                    let mut ts_pkt_id: u16 = 0;
                    let mut next_xudp_sid: u16 = 1;
                    let mut buf = vec![0u8; 65535];
                    loop {
                        tokio::select! {
                            _ = rx.changed() => break,
                            recv_res = udp_sock.recv_from(&mut buf) => {
                                let Ok((n, peer_addr)) = recv_res else { break };
                                let needs_refresh = {
                                    let rg = route_ref.read();
                                    last_target.as_ref().is_none_or(|(b, h, p, _, _)| {
                                        b != &rg.binding_id || h != &rg.target_host || *p != rg.target_port
                                    })
                                };
                                if needs_refresh {
                                    let rg = route_ref.read();
                                    let hy2_addr = hysteria2::format_hy2_addr(
                                        &rg.target_host,
                                        rg.target_port as u16,
                                    );
                                    let cur_t = (
                                        rg.binding_id.clone(),
                                        rg.target_host.clone(),
                                        rg.target_port,
                                        rg.id.clone(),
                                        hy2_addr,
                                    );
                                    drop(rg);
                                    peer_streams.clear();
                                    if !peer_hy2_sids.is_empty() {
                                        let mut hrg = hy2_routes_u.lock().unwrap();
                                        if let Some((ref old_bid, _, _, _, _)) = last_target {
                                            for (_, (sid, _)) in peer_hy2_sids.drain() {
                                                hrg.remove(&(old_bid.clone(), sid));
                                            }
                                        } else {
                                            peer_hy2_sids.clear();
                                        }
                                    }
                                    if !peer_ts_sids.is_empty() {
                                        let mut trg = ts_routes_u.lock().unwrap();
                                        if let Some((ref old_bid, _, _, _, _)) = last_target {
                                            for (_, (sid, _)) in peer_ts_sids.drain() {
                                                trg.remove(&(old_bid.clone(), sid));
                                            }
                                        } else {
                                            peer_ts_sids.clear();
                                        }
                                    }
                                    last_target = Some(cur_t);
                                }
                                let (ref cur_bid, ref cur_host, cur_port, ref cur_mid, ref cur_hy2_addr) =
                                    *last_target.as_ref().unwrap();
                                if is_hy2_server {
                                    let hy2_sess_opt =
                                        pick_hy2_session(&hy2_sessions_u, cur_bid, false);
                                    if let Some(hy2_sess) = hy2_sess_opt {
                                        hy2_sess
                                            .last_data_ms
                                            .store(mono_now_ms(), Ordering::Relaxed);
                                        let now_inst = std::time::Instant::now();
                                        if peer_hy2_sids.len() >= 1024
                                            && !peer_hy2_sids.contains_key(&peer_addr)
                                            && now_inst.saturating_duration_since(last_hy2_prune)
                                                >= Duration::from_secs(1)
                                        {
                                            last_hy2_prune = now_inst;
                                            let mut expired_sids = Vec::new();
                                            peer_hy2_sids.retain(|_, (sid, ts)| {
                                                if now_inst.saturating_duration_since(*ts) < Duration::from_secs(60) {
                                                    true
                                                } else {
                                                    expired_sids.push(*sid);
                                                    false
                                                }
                                            });
                                            if !expired_sids.is_empty() {
                                                let mut rg = hy2_routes_u.lock().unwrap();
                                                for sid in expired_sids {
                                                    rg.remove(&(cur_bid.clone(), sid));
                                                }
                                            }
                                        }
                                        if peer_hy2_sids.len() >= 4096
                                            && !peer_hy2_sids.contains_key(&peer_addr)
                                        {
                                            continue;
                                        }
                                        let sid = match peer_hy2_sids.get_mut(&peer_addr) {
                                            Some((sid, ts)) => {
                                                *ts = now_inst;
                                                *sid
                                            }
                                            None => {
                                                let mut sid = hy2_sid_gen.fetch_add(1, Ordering::Relaxed);
                                                if sid == 0 {
                                                    sid = hy2_sid_gen.fetch_add(1, Ordering::Relaxed);
                                                }
                                                peer_hy2_sids.insert(peer_addr, (sid, now_inst));
                                                hy2_routes_u.lock().unwrap().insert(
                                                    (cur_bid.clone(), sid),
                                                    (
                                                        peer_addr,
                                                        udp_sock.clone(),
                                                        cur_mid.clone(),
                                                        t_cnt_udp.clone(),
                                                        dn_lim_ref.clone(),
                                                    ),
                                                );
                                                sid
                                            }
                                        };
                                        up_lim_ref.wait(n).await;
                                        t_cnt_udp.add(n, 0);
                                        hy2_pkt_id = hy2_pkt_id.wrapping_add(1);
                                        let max_dg = hy2_sess.conn.max_datagram_size().unwrap_or(1200);
                                        for dg in hysteria2::encode_hy2_udp_datagrams(
                                            sid,
                                            hy2_pkt_id,
                                            cur_hy2_addr,
                                            &buf[..n],
                                            max_dg,
                                        ) {
                                            let _ = hy2_sess.conn.send_datagram(dg);
                                        }
                                        continue;
                                    }
                                }
                                if is_tsubasa_server {
                                    let Some(ts_sess) = pick_tsubasa_session(&ts_sessions_u, cur_bid) else {
                                        continue;
                                    };
                                    let now_inst = std::time::Instant::now();
                                    if peer_ts_sids.len() >= 1024
                                        && !peer_ts_sids.contains_key(&peer_addr)
                                        && now_inst.saturating_duration_since(last_ts_prune)
                                            >= Duration::from_secs(1)
                                    {
                                        last_ts_prune = now_inst;
                                        let mut expired_sids = Vec::new();
                                        peer_ts_sids.retain(|_, (sid, ts)| {
                                            if now_inst.saturating_duration_since(*ts) < Duration::from_secs(60) {
                                                true
                                            } else {
                                                expired_sids.push(*sid);
                                                false
                                            }
                                        });
                                        if !expired_sids.is_empty() {
                                            let mut rg = ts_routes_u.lock().unwrap();
                                            for sid in expired_sids {
                                                rg.remove(&(cur_bid.clone(), sid));
                                            }
                                        }
                                    }
                                    if peer_ts_sids.len() >= 4096
                                        && !peer_ts_sids.contains_key(&peer_addr)
                                    {
                                        continue;
                                    }
                                    let sid = match peer_ts_sids.get_mut(&peer_addr) {
                                        Some((sid, ts)) => {
                                            *ts = now_inst;
                                            *sid
                                        }
                                        None => {
                                            let mut sid = ts_sid_gen.fetch_add(1, Ordering::Relaxed);
                                            if sid == 0 {
                                                sid = ts_sid_gen.fetch_add(1, Ordering::Relaxed);
                                            }
                                            peer_ts_sids.insert(peer_addr, (sid, now_inst));
                                            ts_routes_u.lock().unwrap().insert(
                                                (cur_bid.clone(), sid),
                                                (
                                                    peer_addr,
                                                    udp_sock.clone(),
                                                    cur_mid.clone(),
                                                    t_cnt_udp.clone(),
                                                    dn_lim_ref.clone(),
                                                ),
                                            );
                                            sid
                                        }
                                    };
                                    up_lim_ref.wait(n).await;
                                    t_cnt_udp.add(n, 0);
                                    ts_pkt_id = ts_pkt_id.wrapping_add(1);
                                    let max_dg = ts_sess.max_datagram_size();
                                    for dg in hysteria2::encode_hy2_udp_datagrams(
                                        sid,
                                        ts_pkt_id,
                                        cur_hy2_addr,
                                        &buf[..n],
                                        max_dg,
                                    ) {
                                        let _ = ts_sess.send_datagram(dg.to_vec()).await;
                                    }
                                    continue;
                                }

                                if n + 64 > MAX_PAYLOAD {
                                    continue;
                                }
                                let mut pkt_opt = Some(buf[..n].to_vec());
                                if let Some(tx) = peer_streams.get(&peer_addr) {
                                    match tx.try_send(pkt_opt.take().unwrap()) {
                                        Ok(()) => {
                                            t_cnt_udp.add(n, 0);
                                            continue;
                                        }
                                        Err(mpsc::error::TrySendError::Full(_)) => {
                                            continue;
                                        }
                                        Err(mpsc::error::TrySendError::Closed(returned)) => {
                                            pkt_opt = Some(returned);
                                            peer_streams.remove(&peer_addr);
                                        }
                                    }
                                }
                                if peer_streams.len() >= 64 {
                                    peer_streams.retain(|_, tx| !tx.is_closed());
                                    if peer_streams.len() >= 4096 {
                                        continue;
                                    }
                                }
                                let Some(sess) = pick_session(&sessions_clone, cur_bid) else { continue };
                                let Some((stream_id, mut in_rx)) = sess.open_stream() else { continue };
                                let xudp_sid = next_xudp_sid;
                                next_xudp_sid = next_xudp_sid.wrapping_add(1).max(1);
                                let global_id = mux_proto::compute_xudp_global_id(peer_addr, &xudp_base_key);
                                let (pkt_tx, mut pkt_rx) = mpsc::channel::<Vec<u8>>(256);
                                if let Some(pkt) = pkt_opt {
                                    let _ = pkt_tx.try_send(pkt);
                                }
                                t_cnt_udp.add(n, 0);
                                peer_streams.insert(peer_addr, pkt_tx);
                                let target_host = cur_host.clone();
                                let target_port = cur_port as u16;
                                let udp_reply = udp_sock.clone();
                                let traffic_down = t_cnt_udp.clone();
                                let up_lim = up_lim_ref.clone();
                                let dn_lim = dn_lim_ref.clone();
                                tokio::spawn(async move {
                                    let meta = format!("{}\0udp\0", target_host);
                                    let mut open_payload = Vec::with_capacity(2 + meta.len());
                                    open_payload.extend_from_slice(&target_port.to_be_bytes());
                                    open_payload.extend_from_slice(meta.as_bytes());
                                    sess.maybe_probe_on_open();
                                    if sess
                                        .sender
                                        .send_ctrl(FRAME_OPEN, stream_id, open_payload)
                                        .await
                                        .is_err()
                                    {
                                        sess.close_stream(stream_id);
                                        return;
                                    }
                                    let sender_up = sess.sender.clone();
                                    let up_task = tokio::spawn(async move {
                                        let mut sent_new = false;
                                        while let Some(dg) = pkt_rx.recv().await {
                                            up_lim.wait(dg.len()).await;
                                            let xudp = if !sent_new {
                                                sent_new = true;
                                                let Ok(f) = mux_proto::encode_xudp_new(
                                                    xudp_sid,
                                                    &target_host,
                                                    target_port,
                                                    &dg,
                                                    Some(global_id),
                                                ) else {
                                                    break;
                                                };
                                                f
                                            } else {
                                                mux_proto::encode_xudp_keep(xudp_sid, &dg)
                                            };
                                            if xudp.len() > MAX_PAYLOAD {
                                                continue;
                                            }
                                            if sender_up
                                                .send_data(FRAME_DATA, stream_id, xudp)
                                                .await
                                                .is_err()
                                            {
                                                break;
                                            }
                                        }
                                        let end_f = mux_proto::encode_xudp_end(xudp_sid);
                                        let _ = sender_up.send_data(FRAME_DATA, stream_id, end_f).await;
                                    });
                                    while let Ok(Some((FRAME_DATA, data))) =
                                        tokio::time::timeout(Duration::from_secs(30), in_rx.recv())
                                            .await
                                    {
                                        let Ok(dec) = mux_proto::decode_xudp_packet(&data) else {
                                            break;
                                        };
                                        if dec.status == mux_proto::XUDP_STATUS_END {
                                            break;
                                        }
                                        if !dec.payload.is_empty() {
                                            dn_lim.wait(dec.payload.len()).await;
                                            traffic_down.add(0, dec.payload.len());
                                            let _ = udp_reply.send_to(dec.payload, peer_addr).await;
                                        }
                                    }
                                    up_task.abort();
                                    sess.close_stream(stream_id);
                                    sess.sender.send_ctrl_bg(FRAME_RESET, stream_id, Vec::new());
                                });
                            }
                        }
                    }
                });
                Some(jh.abort_handle())
            } else {
                None
            }
        } else {
            None
        };

        Ok(ServerMappingHandle {
            listen_key,
            route,
            up_limiter,
            dn_limiter,
            raw_limit: m.bandwidth_limit.clone(),
            stop_tx,
            listener: None,
            udp_socket: Some(sock),
            task,
        })
    } else {
        let ln = bind_tcp_with_retry(&addr)
            .map_err(|e| format!("bind mapping tcp {}: {}", addr, e))?;
        let std_ln = ln.try_clone().map_err(|e| format!("clone tcp {}: {}", addr, e))?;
        let task = if let Ok(handle) = tokio::runtime::Handle::try_current() {
            let _ = std_ln.set_nonblocking(true);
            if let Ok(tokio_ln) = TcpListener::from_std(std_ln) {
                let sessions_clone = server.sessions.clone();
                let hy2_sessions_tcp = server.hy2_sessions.clone();
                let ts_sessions_tcp = server.tsubasa_sessions.clone();
                let pending_apps_c = server.pending_apps.clone();
                let mux_pool_c = server.mux_pool.clone();
                let mux_notify_c = server.mux_notify.clone();
                let app_seq_c = server.app_req_seq.clone();
                let t_cnt_tcp = traffic_cnt;
                let notify_map = state_notify.clone();
                let route_ref = route.clone();
                let up_lim_ref = up_limiter.clone();
                let dn_lim_ref = dn_limiter.clone();
                let mut rx = stop_rx.clone();
                let jh = handle.spawn(async move {
                    let visitor_sem = Arc::new(tokio::sync::Semaphore::new(2048));
                    loop {
                        tokio::select! {
                            _ = rx.changed() => break,
                            accepted = tokio_ln.accept() => {
                                let Ok((pub_stream, _)) = accepted else { break };
                                let Ok(visitor_permit) = visitor_sem.clone().try_acquire_owned() else {
                                    drop(pub_stream);
                                    continue;
                                };
                                configure_tcp_stream(&pub_stream);
                                let m_clone = route_ref.read().clone();
                                let mux_t = m_clone.effective_mux_type().unwrap_or_default();
                                let sessions_req = sessions_clone.clone();
                                let hy2_req = hy2_sessions_tcp.clone();
                                let ts_req = ts_sessions_tcp.clone();
                                let pa_req = pending_apps_c.clone();
                                let mp_req = mux_pool_c.clone();
                                let mn_req = mux_notify_c.clone();
                                let seq_req = app_seq_c.clone();
                                let notify_req = notify_map.clone();
                                let mut stop_req = rx.clone();
                                let traffic_conn = t_cnt_tcp.clone();
                                let up_lim = up_lim_ref.clone();
                                let dn_lim = dn_lim_ref.clone();
                                tokio::spawn(async move {
                                    let _visitor_permit = visitor_permit;
                                    let peek_cap = up_lim.read_size(16384);
                                    let init_bytes =
                                        match peek_initial_visitor_bytes(&pub_stream, peek_cap).await {
                                            Ok(Some(v)) => v,
                                            Ok(None) | Err(_) => return,
                                        };

                                    // Fast Path 1: Hysteria2 0-RTT server-initiated QUIC bidi stream
                                    // Coalesces [HY2_FRAME_REV_TCP_REQUEST + visitor ClientHello] into
                                    // Flight 1 — eliminates all 2.0 extra cross-ocean RTTs!
                                    if is_hy2_server && mux_t.is_empty() {
                                        if pick_hy2_session(&hy2_req, &m_clone.binding_id, false)
                                            .is_none()
                                        {
                                            let deadline =
                                                tokio::time::Instant::now() + Duration::from_millis(1500);
                                            while tokio::time::Instant::now() < deadline {
                                                let notified = notify_req.notified();
                                                tokio::select! {
                                                    _ = stop_req.changed() => return,
                                                    _ = notified => {}
                                                    _ = tokio::time::sleep(Duration::from_millis(50)) => {}
                                                }
                                                if pick_hy2_session(&hy2_req, &m_clone.binding_id, false)
                                                    .is_some()
                                                {
                                                    break;
                                                }
                                            }
                                        }
                                        let mut hy2_opened: Option<BoxStream> = None;
                                        for _ in 0..2 {
                                            let Some(hy2_sess) =
                                                pick_hy2_session(&hy2_req, &m_clone.binding_id, true)
                                            else {
                                                break;
                                            };
                                            if !init_bytes.is_empty() {
                                                up_lim.wait(init_bytes.len()).await;
                                            }
                                            match hy2_sess
                                                .open_reverse_tcp_stream(
                                                    &m_clone.target_host,
                                                    m_clone.target_port as u16,
                                                    &init_bytes,
                                                )
                                                .await
                                            {
                                                Ok(s) => {
                                                    if !init_bytes.is_empty() {
                                                        traffic_conn.add(init_bytes.len(), 0);
                                                    }
                                                    hy2_opened = Some(s);
                                                    break;
                                                }
                                                Err(_) => continue,
                                            }
                                        }
                                        if let Some(remote_stream) = hy2_opened {
                                            relay_raw_streams_gateway(
                                                pub_stream,
                                                remote_stream,
                                                up_lim,
                                                dn_lim,
                                                traffic_conn,
                                            )
                                            .await;
                                            return;
                                        }
                                    }

                                    // Fast Path 1b: Tsubasa 0-RTT server-initiated even bidi stream
                                    if is_tsubasa_server && mux_t.is_empty() {
                                        if pick_tsubasa_session(&ts_req, &m_clone.binding_id).is_none() {
                                            let deadline =
                                                tokio::time::Instant::now() + Duration::from_millis(1500);
                                            while tokio::time::Instant::now() < deadline {
                                                let notified = notify_req.notified();
                                                tokio::select! {
                                                    _ = stop_req.changed() => return,
                                                    _ = notified => {}
                                                    _ = tokio::time::sleep(Duration::from_millis(50)) => {}
                                                }
                                                if pick_tsubasa_session(&ts_req, &m_clone.binding_id)
                                                    .is_some()
                                                {
                                                    break;
                                                }
                                            }
                                        }
                                        let target_addr = hysteria2::format_hy2_addr(
                                            &m_clone.target_host,
                                            m_clone.target_port as u16,
                                        );
                                        let mut ts_opened: Option<(BoxStream, hysteria2::ActiveStreamGuard)> = None;
                                        for _ in 0..2 {
                                            let Some(ts_sess) =
                                                pick_tsubasa_session(&ts_req, &m_clone.binding_id)
                                            else {
                                                break;
                                            };
                                            if !init_bytes.is_empty() {
                                                up_lim.wait(init_bytes.len()).await;
                                            }
                                            let guard = hysteria2::ActiveStreamGuard(
                                                ts_sess.active_streams.clone(),
                                            );
                                            match ts_sess
                                                .open_reverse_tcp_with_init(
                                                    &target_addr,
                                                    &init_bytes,
                                                )
                                                .await
                                            {
                                                Ok(s) => {
                                                    if !init_bytes.is_empty() {
                                                        traffic_conn.add(init_bytes.len(), 0);
                                                    }
                                                    ts_opened = Some((Box::new(s), guard));
                                                    break;
                                                }
                                                Err(_) => continue,
                                            }
                                        }
                                        if let Some((remote_stream, _active_guard)) = ts_opened {
                                            relay_raw_streams_gateway(
                                                pub_stream,
                                                remote_stream,
                                                up_lim,
                                                dn_lim,
                                                traffic_conn,
                                            )
                                            .await;
                                            return;
                                        }
                                        return;
                                    }

                                    let mut sess_opt = pick_session(&sessions_req, &m_clone.binding_id);
                                    if sess_opt.is_none() {
                                        let deadline = tokio::time::Instant::now() + Duration::from_millis(1500);
                                        while tokio::time::Instant::now() < deadline {
                                            let notified = notify_req.notified();
                                            tokio::select! {
                                                _ = stop_req.changed() => return,
                                                _ = notified => {}
                                                _ = tokio::time::sleep(Duration::from_millis(50)) => {}
                                            }
                                            sess_opt = pick_session(&sessions_req, &m_clone.binding_id);
                                            if sess_opt.is_some() {
                                                break;
                                            }
                                        }
                                    }
                                    let Some(sess) = sess_opt else { return };
                                    sess.maybe_probe_on_open();

                                    let remote_stream: BoxStream = if mux_t.is_empty() {
                                        // Fast Path 2: Claim a pre-warmed standby reverse stream (0-RTT!)
                                        let mut standby_claimed: Option<BoxStream> = None;
                                        if !is_hy2_server && m_clone.target_host.len() <= 253 {
                                            while let Some(mut sb) = pa_req.pop_fresh_standby(
                                                &m_clone.binding_id,
                                                STANDBY_SERVER_MAX_AGE_MS,
                                            ) {
                                                if !init_bytes.is_empty() {
                                                    up_lim.wait(init_bytes.len()).await;
                                                }
                                                let mut act_meta =
                                                    Vec::with_capacity(4 + m_clone.target_host.len());
                                                act_meta.push(0x02);
                                                act_meta.extend_from_slice(
                                                    &(m_clone.target_port as u16).to_be_bytes(),
                                                );
                                                act_meta.push(m_clone.target_host.len() as u8);
                                                act_meta.extend_from_slice(
                                                    m_clone.target_host.as_bytes(),
                                                );
                                                // Write `act_meta` and `init_bytes` as two distinct
                                                // `poll_write` calls before `flush()` so `VisionStream`
                                                // sees `init_bytes[0..2] == [0x16, 0x03]` (inner TLS
                                                // ClientHello) at offset 0 of its frame, preserving
                                                // 900-1400B Vision inner-TLS padding & VISION_CMD_DIRECT
                                                // splice while still flushing both in one 0-RTT flight!
                                                if tokio::time::timeout(Duration::from_secs(5), async {
                                                    sb.write_all(&act_meta).await?;
                                                    if !init_bytes.is_empty() {
                                                        sb.write_all(&init_bytes).await?;
                                                    }
                                                    sb.flush().await
                                                })
                                                .await
                                                .is_ok_and(|r| r.is_ok())
                                                {
                                                    if !init_bytes.is_empty() {
                                                        traffic_conn.add(init_bytes.len(), 0);
                                                    }
                                                    standby_claimed = Some(sb);
                                                    break;
                                                }
                                            }
                                        }

                                        if let Some(sb_stream) = standby_claimed {
                                            sb_stream
                                        } else {
                                            let _dial_guard = sess.reserve_dial();
                                            let mut req_id = seq_req.fetch_add(1, Ordering::Relaxed);
                                            if req_id == 0 {
                                                req_id = seq_req.fetch_add(1, Ordering::Relaxed);
                                            }
                                            let (tx, rx_app) = tokio::sync::oneshot::channel();
                                            pa_req.insert_pending(
                                                m_clone.binding_id.clone(),
                                                req_id,
                                                tx,
                                            );
                                            let mut dial_payload =
                                                Vec::with_capacity(2 + m_clone.target_host.len());
                                            dial_payload.extend_from_slice(
                                                &(m_clone.target_port as u16).to_be_bytes(),
                                            );
                                            dial_payload
                                                .extend_from_slice(m_clone.target_host.as_bytes());
                                            if sess
                                                .sender
                                                .send_ctrl(FRAME_DIAL_APP, req_id, dial_payload)
                                                .await
                                                .is_err()
                                            {
                                                pa_req.remove_pending(&m_clone.binding_id, req_id);
                                                return;
                                            }
                                            let mut s = match tokio::select! {
                                                _ = stop_req.changed() => Err(()),
                                                res = tokio::time::timeout(Duration::from_secs(8), rx_app) => {
                                                    res.map_err(|_| ()).and_then(|r| r.map_err(|_| ()))
                                                }
                                            } {
                                                Ok(s) => s,
                                                Err(()) => {
                                                    pa_req.remove_pending(&m_clone.binding_id, req_id);
                                                    return;
                                                }
                                            };
                                            drop(_dial_guard);
                                            if !init_bytes.is_empty() {
                                                up_lim.wait(init_bytes.len()).await;
                                                traffic_conn.add(init_bytes.len(), 0);
                                                if tokio::time::timeout(
                                                    STREAM_SOCKET_WRITE_TIMEOUT,
                                                    async {
                                                        s.write_all(&init_bytes).await?;
                                                        s.flush().await
                                                    },
                                                )
                                                .await
                                                .map_or(true, |r| r.is_err())
                                                {
                                                    return;
                                                }
                                            }
                                            s
                                        }
                                    } else {
                                        // Fast Path 3: 0-RTT sing-mux substream with coalesced ClientHello
                                        let desired_pool = m_clone.pool.clamp(1, 32) as usize;
                                        let Some((opener, mux_guard)) = acquire_mux_opener(
                                            &mp_req,
                                            &mn_req,
                                            &sess,
                                            &m_clone.binding_id,
                                            &mux_t,
                                            desired_pool,
                                            &mut stop_req,
                                        )
                                        .await
                                        else {
                                            return;
                                        };
                                        if !init_bytes.is_empty() {
                                            up_lim.wait(init_bytes.len()).await;
                                        }
                                        let sub_res = opener
                                            .open_tcp_substream_with_guard(
                                                &m_clone.target_host,
                                                m_clone.target_port as u16,
                                                &init_bytes,
                                                mux_guard,
                                            )
                                            .await;
                                        let sub = match sub_res {
                                            Ok(sub) => sub,
                                            Err(_) => {
                                                {
                                                    let mut g = mp_req.lock().unwrap();
                                                    if let Some(list) = g.get_mut(&(
                                                        m_clone.binding_id.clone(),
                                                        mux_t.clone(),
                                                    )) {
                                                        list.retain(|o| {
                                                            !Arc::ptr_eq(o, &opener) && !o.is_closed()
                                                        });
                                                    }
                                                }
                                                let Some((retry_op, retry_guard)) = acquire_mux_opener(
                                                    &mp_req,
                                                    &mn_req,
                                                    &sess,
                                                    &m_clone.binding_id,
                                                    &mux_t,
                                                    desired_pool,
                                                    &mut stop_req,
                                                )
                                                .await
                                                else {
                                                    return;
                                                };
                                                match retry_op
                                                    .open_tcp_substream_with_guard(
                                                        &m_clone.target_host,
                                                        m_clone.target_port as u16,
                                                        &init_bytes,
                                                        retry_guard,
                                                    )
                                                    .await
                                                {
                                                    Ok(sub) => sub,
                                                    Err(_) => return,
                                                }
                                            }
                                        };
                                        if !init_bytes.is_empty() {
                                            traffic_conn.add(init_bytes.len(), 0);
                                        }
                                        sub
                                    };

                                    relay_raw_streams_gateway(
                                        pub_stream,
                                        remote_stream,
                                        up_lim,
                                        dn_lim,
                                        traffic_conn,
                                    )
                                    .await;
                                });
                            }
                        }
                    }
                });
                Some(jh.abort_handle())
            } else {
                None
            }
        } else {
            None
        };

        Ok(ServerMappingHandle {
            listen_key,
            route,
            up_limiter,
            dn_limiter,
            raw_limit: m.bandwidth_limit.clone(),
            stop_tx,
            listener: Some(ln),
            udp_socket: None,
            task,
        })
    }
}

fn reconcile_server(
    inst: &mut RunningInstance,
    s: &Snapshot,
    local: &LocalTLS,
    traffic: Arc<Traffic>,
    state_notify: Arc<tokio::sync::Notify>,
    logger: TunnelLogger,
) -> Result<(), String> {
    let srv_tunnels = effective_server_tunnels(&s.node, local);
    let mut desired_transports: Vec<(String, LocalTLS, Vec<Binding>)> = Vec::new();
    let mut binding_kind: HashMap<String, u8> = HashMap::new();

    if !s.node.disabled && !s.bindings.is_empty() {
        let mut by_tid: HashMap<String, Vec<Binding>> = HashMap::new();
        for b in &s.bindings {
            let (eff_tid, entry) =
                resolve_gateway_tunnel_for_binding(&s.node, b, Some(local))?;
            let kind = if entry.tunnel.tsubasa.enabled() {
                2u8
            } else if entry.tunnel.hysteria2.enabled() {
                1u8
            } else {
                0u8
            };
            binding_kind.insert(b.id.clone(), kind);
            by_tid.entry(eff_tid).or_default().push(b.clone());
        }
        for entry in &srv_tunnels {
            if !entry.enabled {
                continue;
            }
            if let Some(t_bindings) = by_tid.remove(&entry.id) {
                if !t_bindings.is_empty() {
                    desired_transports.push((entry.id.clone(), entry.tunnel.clone(), t_bindings));
                }
            }
        }
    }

    let desired_tid_map: HashMap<String, (&LocalTLS, &[Binding])> = desired_transports
        .iter()
        .map(|(tid, t_loc, t_bs)| (tid.clone(), (t_loc, t_bs.as_slice())))
        .collect();

    // Precompute all explicit TCP listener addresses on this gateway so XHTTP H3 (UDP)
    // does not opportunistically steal a TCP port owned by another protocol (e.g. REALITY :443).
    let explicit_tcp_addrs: Vec<(IpAddr, i64)> = srv_tunnels
        .iter()
        .filter(|e| {
            e.enabled
                && port_ok(e.tunnel.listen_port)
                && !e.tunnel.hysteria2.enabled()
                && !e.tunnel.tsubasa.enabled()
                && !(e.tunnel.xhttp.enabled() && e.tunnel.xhttp.http_version == "3")
        })
        .filter_map(|e| {
            listen_host(&e.tunnel.listen_host)
                .parse::<IpAddr>()
                .ok()
                .map(|ip| (ip, e.tunnel.listen_port))
        })
        .collect();
    let tcp_fallback_for = |t_loc: &LocalTLS| -> bool {
        if !(t_loc.xhttp.enabled() && t_loc.xhttp.http_version == "3") {
            return false;
        }
        match listen_host(&t_loc.listen_host).parse::<IpAddr>() {
            Ok(ip) => !explicit_tcp_addrs.iter().any(|(tcp_ip, tcp_port)| {
                *tcp_port == t_loc.listen_port && listen_overlap_ips(ip, *tcp_ip)
            }),
            Err(_) => true,
        }
    };

    // 1. Stop ONLY removed or reconfigured transport listeners so unchanged protocols stay up.
    // A kept XHTTP H3 transport must also be rebuilt when its TCP fallback ownership flips
    // (e.g. another TCP protocol is now added on the same port) so it releases the TCP port.
    let mut stop_tids = Vec::new();
    for (tid, existing_th) in &inst.server.transports {
        match desired_tid_map.get(tid) {
            Some((t_loc, _))
                if &existing_th.local == *t_loc
                    && existing_th.tcp_fallback == tcp_fallback_for(t_loc) => {}
            _ => stop_tids.push(tid.clone()),
        }
    }
    for tid in &stop_tids {
        if let Some(mut old_th) = inst.server.transports.remove(tid) {
            old_th.stop();
        }
    }

    // Update kept transports' live binding lists and retain sessions ONLY for reused transports.
    let mut surviving_bids = HashSet::new();
    for (tid, th) in &inst.server.transports {
        if let Some((_, t_bs)) = desired_tid_map.get(tid) {
            *th.bindings.write() = t_bs.to_vec();
            for b in *t_bs {
                surviving_bids.insert(b.id.clone());
            }
        }
    }
    inst.server
        .evict_removed_bindings(&surviving_bids, &inst.linked, &state_notify);

    let mut started_tids = Vec::new();
    for (tid, t_loc, t_bs) in &desired_transports {
        if inst.server.transports.contains_key(tid) {
            continue;
        }
        let allow_xhttp_tcp_fallback = tcp_fallback_for(t_loc);
        match start_server_transport(
            t_bs,
            t_loc,
            allow_xhttp_tcp_fallback,
            &inst.server,
            traffic.clone(),
            inst.linked.clone(),
            state_notify.clone(),
            logger.clone(),
        ) {
            Ok(th) => {
                started_tids.push(tid.clone());
                inst.server.transports.insert(tid.clone(), th);
            }
            Err(err) => {
                for new_tid in started_tids {
                    if let Some(mut th) = inst.server.transports.remove(&new_tid) {
                        th.stop();
                    }
                }
                return Err(err);
            }
        }
    }

    // 2. Reconcile per-mapping listeners in complete isolation (keyed by mapping.id).
    let default_kind = if local.tsubasa.enabled() {
        2u8
    } else if local.hysteria2.enabled() {
        1u8
    } else {
        0u8
    };
    let mapping_kind = |m: &Mapping| -> u8 {
        binding_kind
            .get(&m.binding_id)
            .copied()
            .unwrap_or(default_kind)
    };
    let mut desired: HashMap<String, &Mapping> = HashMap::new();
    if !s.node.disabled {
        for m in &s.mappings {
            if m.enabled {
                desired.insert(m.id.clone(), m);
            }
        }
    }

    let mut to_stop_ids = Vec::new();
    for (mid, existing) in &inst.server.mappings {
        match desired.get(mid) {
            Some(m) => {
                let key = (
                    listen_host(&m.listen_host).to_string(),
                    m.listen_port,
                    mapping_net(&m.network).to_string(),
                    mapping_kind(m),
                );
                if existing.listen_key != key {
                    to_stop_ids.push(mid.clone());
                }
            }
            None => to_stop_ids.push(mid.clone()),
        }
    }
    for mid in &to_stop_ids {
        if let Some(mut mh) = inst.server.mappings.remove(mid) {
            mh.stop();
        }
        inst.server
            .hy2_udp_routes
            .lock()
            .unwrap()
            .retain(|_, (_, _, route_mid, _, _)| route_mid != mid);
        inst.server
            .tsubasa_udp_routes
            .lock()
            .unwrap()
            .retain(|_, (_, _, route_mid, _, _)| route_mid != mid);
    }

    // Update kept mappings in-place (zero listener drop; live rate-limit & target updates)
    for (mid, mh) in inst.server.mappings.iter_mut() {
        if let Some(m) = desired.get(mid) {
            *mh.route.write() = (*m).clone();
            if mh.raw_limit != m.bandwidth_limit {
                let rate_bps = bandwidth_bytes(&m.bandwidth_limit).unwrap_or(0) as u64;
                mh.up_limiter.set_rate(rate_bps);
                mh.dn_limiter.set_rate(rate_bps);
                mh.raw_limit = m.bandwidth_limit.clone();
            }
        }
    }

    // Bind & spawn ONLY newly added or rebound mappings. A mapping whose port cannot be bound
    // (e.g. held by another process) is isolated: it is recorded and retried later instead of
    // rolling back the whole gateway revision, so every other mapping and setting still applies.
    for m in &s.mappings {
        if s.node.disabled || !m.enabled || inst.server.mappings.contains_key(&m.id) {
            continue;
        }
        match start_server_mapping(
            m,
            mapping_kind(m),
            &inst.server,
            traffic.clone(),
            state_notify.clone(),
        ) {
            Ok(mh) => {
                if inst.server.failed_mappings.remove(&m.id).is_some() {
                    log_tunnel(
                        &logger,
                        "INFO",
                        format!(
                            "mapping listener recovered mapping_id={} listen={}",
                            m.id,
                            crate::config::join_host_port(listen_host(&m.listen_host), m.listen_port)
                        ),
                    );
                }
                inst.server.mappings.insert(m.id.clone(), mh);
            }
            Err(err) => {
                let prev = inst.server.failed_mappings.insert(m.id.clone(), err.clone());
                if prev.as_deref() != Some(err.as_str()) {
                    log_tunnel(
                        &logger,
                        "WARN",
                        format!("mapping listener failed to start mapping_id={}: {}", m.id, err),
                    );
                }
            }
        }
    }
    inst.server
        .failed_mappings
        .retain(|mid, _| desired.contains_key(mid) && !inst.server.mappings.contains_key(mid));

    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn spawn_client_worker(
    handle: &tokio::runtime::Handle,
    worker_idx: usize,
    spec: &ClientBindingSpec,
    vless_enc_cli: Option<Arc<vless_enc::ClientInstance>>,
    shared: Arc<ClientSharedTable>,
    active_workers: Arc<AtomicUsize>,
    hard_rx: watch::Receiver<bool>,
    linked: Arc<Mutex<HashSet<String>>>,
    state_notify: Arc<tokio::sync::Notify>,
    logger: TunnelLogger,
) -> ClientWorkerHandle {
    let (drain_tx, mut rx) = watch::channel(false);
    let b_clone = spec.binding.clone();
    let eps_clone = spec.eps.clone();
    let cfg_clone = spec.client_cfg.clone();
    let gw_addr = spec.gw_addr.clone();
    let enc_cli = vless_enc_cli;
    let workers_ref = active_workers;
    let linked_clone = linked;
    let notify_clone = state_notify;
    let log_c = logger;

    let jh = handle.spawn(async move {
        let Ok(uuid_bytes) = parse_uuid(&b_clone.uuid) else { return };
        let mut ep_cursor = worker_idx;
        let mut fail_streak = 0u32;
        let mut ever_connected = false;
        loop {
            if *rx.borrow() {
                break;
            }
            let dial_ep = &eps_clone[ep_cursor % eps_clone.len()];
            ep_cursor = ep_cursor.wrapping_add(1);

            let standby_hot_until = Arc::new(AtomicU64::new(0));
            let standby_wake = Arc::new(tokio::sync::Notify::new());
            let maybe_connected: Result<
                (BoxStream, ClientSubchannelDialer, Vec<tokio::task::AbortHandle>),
                String,
            > = if cfg_clone.tsubasa.enabled() {
                match resolve_socket_addrs(&dial_ep.host, dial_ep.port).await {
                    Ok(addrs) => {
                        let port_count = cfg_clone.tsubasa.effective_port_count();
                        let ts_eps: Vec<(SocketAddr, u16)> =
                            addrs.into_iter().map(|sa| (sa, port_count)).collect();
                        match tsubasa::session::tsubasa_connect_session(
                            &ts_eps,
                            &cfg_clone,
                            &b_clone,
                            &gw_addr,
                        )
                        .await
                        {
                            Ok(ts_sess) => {
                                let ctrl_domain = if b_clone.domain.trim().is_empty() {
                                    "localhost"
                                } else {
                                    b_clone.domain.trim()
                                };
                                let ctrl_target = hysteria2::format_hy2_addr(
                                    ctrl_domain,
                                    mux_proto::PORT_CONTROL,
                                );
                                match ts_sess.open_stream(&ctrl_target).await {
                                    Ok(ctrl_s) => {
                                        let aux_aborts = vec![
                                            spawn_tsubasa_client_udp_responder(
                                                ts_sess.clone(),
                                                b_clone.clone(),
                                                shared.clone(),
                                                rx.clone(),
                                            ),
                                            spawn_tsubasa_client_rev_acceptor(
                                                ts_sess.clone(),
                                                b_clone.clone(),
                                                shared.clone(),
                                                rx.clone(),
                                            ),
                                        ];
                                        let dialer = ClientSubchannelDialer::Tsubasa(
                                            ts_sess,
                                            b_clone.clone(),
                                        );
                                        Ok((Box::new(ctrl_s), dialer, aux_aborts))
                                    }
                                    Err(e) => {
                                        ts_sess.close();
                                        Err(e)
                                    }
                                }
                            }
                            Err(e) => {
                                invalidate_dns_cache(&dial_ep.host, dial_ep.port);
                                Err(e)
                            }
                        }
                    }
                    Err(e) => Err(e),
                }
            } else if cfg_clone.hysteria2.enabled() {
                match resolve_socket_addrs(&dial_ep.host, dial_ep.port).await {
                    Ok(addrs) => {
                        let mut last_e = String::from("no hy2 remote addresses");
                        let mut ok_res = None;
                        for sa in addrs {
                            match hysteria2::hy2_connect_session(sa, &cfg_clone, &b_clone, &gw_addr)
                                .await
                            {
                                Ok(hy2_sess) => {
                                    match hy2_sess
                                        .open_tcp_stream(
                                            b_clone.domain.trim(),
                                            mux_proto::PORT_CONTROL,
                                        )
                                        .await
                                    {
                                        Ok(ctrl_s) => {
                                            let mut aux_aborts = Vec::with_capacity(2);
                                            if hy2_sess.udp_supported {
                                                aux_aborts.push(spawn_hy2_client_udp_responder(
                                                    hy2_sess.clone(),
                                                    b_clone.clone(),
                                                    shared.clone(),
                                                    rx.clone(),
                                                ));
                                            }
                                            if hy2_sess.rev_bi_supported {
                                                aux_aborts.push(spawn_hy2_client_rev_acceptor(
                                                    hy2_sess.clone(),
                                                    b_clone.clone(),
                                                    shared.clone(),
                                                    rx.clone(),
                                                ));
                                            }
                                            let dialer = ClientSubchannelDialer::Hy2(
                                                hy2_sess,
                                                b_clone.clone(),
                                            );
                                            ok_res = Some((ctrl_s, dialer, aux_aborts));
                                            break;
                                        }
                                        Err(e) => last_e = e,
                                    }
                                }
                                Err(e) => last_e = e,
                            }
                        }
                        match ok_res {
                            Some(v) => Ok(v),
                            None => {
                                invalidate_dns_cache(&dial_ep.host, dial_ep.port);
                                Err(last_e)
                            }
                        }
                    }
                    Err(e) => Err(e),
                }
            } else {
                dial_client_session(
                    dial_ep,
                    &eps_clone,
                    &cfg_clone,
                    &b_clone,
                    uuid_bytes,
                    &gw_addr,
                    enc_cli.clone(),
                )
                .await
                .map(|ctrl_s| {
                    let dialer = ClientSubchannelDialer::Vless {
                        dial_ep: dial_ep.clone(),
                        all_eps: eps_clone.clone(),
                        client_cfg: cfg_clone.clone(),
                        binding: b_clone.clone(),
                        uuid_bytes,
                        gw_addr: gw_addr.clone(),
                        vless_enc_cli: enc_cli.clone(),
                    };
                    let mut aux_aborts = Vec::new();
                    if worker_idx == 0 {
                        // Seed initial active window so newly started clients warm standby once,
                        // then go completely silent when idle instead of periodic reconnect churn.
                        standby_hot_until.store(
                            mono_now_ms().saturating_add(STANDBY_SERVER_MAX_AGE_MS),
                            Ordering::Relaxed,
                        );
                        aux_aborts.push(spawn_client_standby_maintainer(
                            b_clone.clone(),
                            shared.clone(),
                            dialer.clone(),
                            standby_hot_until.clone(),
                            standby_wake.clone(),
                            rx.clone(),
                        ));
                    }
                    let worker_mux_protos: Vec<&'static str> = shared
                        .enabled_mux_protos(&b_clone.id)
                        .into_iter()
                        .filter_map(|(name, max_p)| (worker_idx < max_p).then_some(name))
                        .collect();
                    if !worker_mux_protos.is_empty() {
                        let b_mux = b_clone.clone();
                        let sh_mux = shared.clone();
                        let dl_mux = dialer.clone();
                        let mut drain_mux = rx.clone();
                        let hard_mux = hard_rx.clone();
                        aux_aborts.push(
                            tokio::spawn(async move {
                                for (i, mux_p) in worker_mux_protos.into_iter().enumerate() {
                                    let mut jb = [0u8; 2];
                                    rand::rng().fill_bytes(&mut jb);
                                    let jitter_ms = 15
                                        + (u16::from_le_bytes(jb) as u64 % 55)
                                        + (worker_idx as u64 * 12)
                                        + (i as u64 * 25);
                                    tokio::select! {
                                        _ = drain_mux.changed() => return,
                                        _ = tokio::time::sleep(Duration::from_millis(jitter_ms)) => {}
                                    }
                                    handle_client_dial_mux(
                                        mux_p.as_bytes().to_vec(),
                                        &b_mux,
                                        &sh_mux,
                                        dl_mux.clone(),
                                        hard_mux.clone(),
                                    );
                                }
                            })
                            .abort_handle(),
                        );
                    }
                    (ctrl_s, dialer, aux_aborts)
                })
            };

            match maybe_connected {
                Ok((stream, sub_dialer, aux_aborts)) => {
                    let prev_fails = fail_streak;
                    fail_streak = 0;
                    let (prev_workers, newly_linked) = {
                        let mut lg = linked_clone.lock().unwrap();
                        let prev = workers_ref.fetch_add(1, Ordering::SeqCst);
                        let ins = lg.insert(b_clone.id.clone());
                        (prev, ins)
                    };
                    if (worker_idx == 0 && !ever_connected)
                        || (prev_workers == 0 && prev_fails > 0)
                    {
                        ever_connected = true;
                        log_tunnel(
                            &log_c,
                            "INFO",
                            format!(
                                "client tunnel connected role=client id={} node_id={} network={} addr={} port={}",
                                b_clone.id,
                                b_clone.server_id,
                                cfg_clone.effective_protocol(),
                                dial_ep.host,
                                dial_ep.port
                            ),
                        );
                    }
                    if newly_linked {
                        notify_clone.notify_waiters();
                    }
                    let (ctrl_tx, ctrl_rx) =
                        mpsc::channel::<(u8, u32, Vec<u8>)>(SESSION_CTRL_CHAN_CAP);
                    let (data_tx, data_rx) =
                        mpsc::channel::<(u8, u32, Vec<u8>)>(SESSION_DATA_CHAN_CAP);
                    let sender = SessionSender::new(ctrl_tx, data_tx);
                    let last_rx_ms = Arc::new(AtomicU64::new(mono_now_ms()));
                    let streams_map: Arc<Mutex<HashMap<u32, mpsc::Sender<(u8, Vec<u8>)>>>> =
                        Arc::new(Mutex::new(HashMap::new()));
                    let (mut rd, wr) = split_tunnel_stream(stream);
                    let (write_done_tx, mut write_done_rx) = watch::channel(false);
                    let write_task = spawn_session_writer(
                        wr,
                        ctrl_rx,
                        data_rx,
                        last_rx_ms.clone(),
                        rx.clone(),
                        None,
                        write_done_tx,
                    );
                    let sender_ping = sender.clone();
                    let ping_task = tokio::spawn(async move {
                        loop {
                            tokio::time::sleep(sample_ping_interval()).await;
                            if sender_ping
                                .send_ctrl(FRAME_PING, 0, random_ping_padding())
                                .await
                                .is_err()
                            {
                                break;
                            }
                        }
                    });
                    loop {
                        tokio::select! {
                            _ = rx.changed() => break,
                            _ = write_done_rx.changed() => break,
                            frame = tokio::time::timeout(SESSION_READ_TIMEOUT, read_frame(&mut rd)) => {
                                let Ok(Ok((kind, id, payload))) = frame else { break };
                                last_rx_ms.store(mono_now_ms(), Ordering::Relaxed);
                                match kind {
                                    FRAME_PING => {
                                        sender.send_ctrl_bg(FRAME_PONG, 0, random_ping_padding());
                                    }
                                    FRAME_PONG => {}
                                    FRAME_DIAL_APP => {
                                        standby_hot_until.store(
                                            mono_now_ms().saturating_add(STANDBY_HOT_WINDOW_MS),
                                            Ordering::Relaxed,
                                        );
                                        standby_wake.notify_one();
                                        handle_client_dial_app(
                                            id,
                                            payload,
                                            &b_clone,
                                            &shared,
                                            &sender,
                                            sub_dialer.clone(),
                                        );
                                    }
                                    FRAME_DIAL_MUX => {
                                        handle_client_dial_mux(
                                            payload,
                                            &b_clone,
                                            &shared,
                                            sub_dialer.clone(),
                                            hard_rx.clone(),
                                        );
                                    }
                                    FRAME_OPEN => {
                                        handle_client_frame_open(
                                            id,
                                            payload,
                                            &b_clone,
                                            &shared,
                                            &sender,
                                            &streams_map,
                                        );
                                    }
                                    FRAME_DATA | FRAME_HALF | FRAME_RESET => {
                                        demux_stream_frame(
                                            kind,
                                            id,
                                            payload,
                                            &streams_map,
                                            None,
                                            &sender,
                                        )
                                        .await;
                                    }
                                    _ => break,
                                }
                            }
                        }
                    }
                    for ab in aux_aborts {
                        ab.abort();
                    }
                    ping_task.abort();
                    write_task.abort();
                    sub_dialer.close();
                    drop(sender);
                    streams_map.lock().unwrap().clear();
                    let (rem_workers, unlinked) = {
                        let mut lg = linked_clone.lock().unwrap();
                        let prev = workers_ref.fetch_sub(1, Ordering::SeqCst);
                        let rem = prev.saturating_sub(1);
                        let unl = if rem == 0 {
                            lg.remove(&b_clone.id)
                        } else {
                            false
                        };
                        (rem, unl)
                    };
                    if unlinked {
                        notify_clone.notify_waiters();
                    }
                    if rem_workers == 0 && !*rx.borrow() {
                        log_tunnel(
                            &log_c,
                            "INFO",
                            format!(
                                "client tunnel session closed; reconnecting role=client id={} node_id={}",
                                b_clone.id, b_clone.server_id
                            ),
                        );
                    }
                }
                Err(err) => {
                    fail_streak = fail_streak.saturating_add(1);
                    if worker_idx == 0 && (fail_streak == 1 || fail_streak.is_multiple_of(10)) {
                        log_tunnel(
                            &log_c,
                            "WARN",
                            format!(
                                "client tunnel connection failed; backing off role=client id={} node_id={} attempt={} network={} addr={} port={} err={}",
                                b_clone.id,
                                b_clone.server_id,
                                fail_streak,
                                cfg_clone.effective_protocol(),
                                dial_ep.host,
                                dial_ep.port,
                                err
                            ),
                        );
                    }
                }
            }
            let retry_delay = if fail_streak <= eps_clone.len() as u32 {
                Duration::from_millis(50)
            } else {
                let exp = (fail_streak - eps_clone.len() as u32).min(6);
                Duration::from_millis((50u64 << exp).min(5000))
            };
            tokio::select! {
                _ = rx.changed() => break,
                _ = tokio::time::sleep(retry_delay) => {}
            }
        }
    });

    ClientWorkerHandle {
        drain_tx,
        abort: jh.abort_handle(),
    }
}

fn reconcile_client(
    inst: &mut RunningInstance,
    s: &Snapshot,
    local: &LocalTLS,
    state_notify: Arc<tokio::sync::Notify>,
    logger: TunnelLogger,
) -> Result<(), String> {
    if s.node.disabled || s.bindings.is_empty() {
        inst.client.stop_all(&inst.linked, &state_notify);
        return Ok(());
    }

    // Atomically refresh dynamic mapping routing & bandwidth limiters in-place
    // so existing tunnel sessions and active streams never drop!
    inst.client.shared.sync(&s.mappings);

    let mut desired: HashMap<String, (ClientBindingSpec, usize)> = HashMap::new();
    for b in &s.bindings {
        let Some(gw) = s.nodes.iter().find(|n| n.id == b.server_id).cloned() else {
            continue;
        };
        let Ok(bound_gw) = binding_gateway(gw, b) else {
            continue;
        };
        let mut eps = enabled_endpoints(&bound_gw);
        if eps.is_empty() {
            continue;
        }
        for ep in &mut eps {
            ep.name.clear();
        }
        let Ok(client_cfg) = gateway_client_config(local, &bound_gw) else {
            continue;
        };
        let pool_count = s
            .mappings
            .iter()
            .filter(|m| m.enabled && m.binding_id == b.id)
            .map(|m| m.pool.clamp(1, 32) as usize)
            .max()
            .unwrap_or(1);
        desired.insert(
            b.id.clone(),
            (
                ClientBindingSpec {
                    binding: b.clone(),
                    eps,
                    client_cfg,
                    gw_addr: bound_gw.address.clone(),
                },
                pool_count,
            ),
        );
    }

    // Stop ONLY removed bindings or bindings whose server transport config changed
    let mut to_stop = Vec::new();
    for (bid, grp) in &inst.client.groups {
        match desired.get(bid) {
            Some((spec, _)) if &grp.spec == spec => {}
            _ => to_stop.push(bid.clone()),
        }
    }
    for bid in to_stop {
        if let Some(mut grp) = inst.client.groups.remove(&bid) {
            grp.stop_all(&inst.linked, &state_notify);
        }
    }

    let Ok(handle) = tokio::runtime::Handle::try_current() else {
        return Ok(());
    };

    for (bid, (spec, pool_count)) in desired {
        if let Some(grp) = inst.client.groups.get_mut(&bid) {
            let cur_len = grp.workers.len();
            if pool_count > cur_len {
                for worker_idx in cur_len..pool_count {
                    let w = spawn_client_worker(
                        &handle,
                        worker_idx,
                        &grp.spec,
                        grp.vless_enc_cli.clone(),
                        inst.client.shared.clone(),
                        grp.active_workers.clone(),
                        grp.hard_stop_tx.subscribe(),
                        inst.linked.clone(),
                        state_notify.clone(),
                        logger.clone(),
                    );
                    grp.workers.push(w);
                }
            } else if pool_count < cur_len {
                // Gracefully signal surplus workers to exit so active_workers decrements cleanly
                // while keeping workers 0..pool_count continuously connected!
                for w in grp.workers.drain(pool_count..) {
                    let _ = w.drain_tx.send(true);
                }
            }
        } else {
            let vless_enc_cli = vless_enc::ClientInstance::from_raw(&spec.client_cfg.encryption)?;
            let active_workers = Arc::new(AtomicUsize::new(0));
            let (hard_stop_tx, hard_rx) = watch::channel(false);
            let mut workers = Vec::with_capacity(pool_count);
            for worker_idx in 0..pool_count {
                workers.push(spawn_client_worker(
                    &handle,
                    worker_idx,
                    &spec,
                    vless_enc_cli.clone(),
                    inst.client.shared.clone(),
                    active_workers.clone(),
                    hard_rx.clone(),
                    inst.linked.clone(),
                    state_notify.clone(),
                    logger.clone(),
                ));
            }
            inst.client.groups.insert(
                bid,
                ClientBindingGroup {
                    spec,
                    vless_enc_cli,
                    active_workers,
                    hard_stop_tx,
                    workers,
                },
            );
        }
    }

    Ok(())
}

fn reconcile_instance(
    inst: &mut RunningInstance,
    s: &Snapshot,
    local: &LocalTLS,
    traffic: Arc<Traffic>,
    state_notify: Arc<tokio::sync::Notify>,
    logger: TunnelLogger,
) -> Result<(), String> {
    validate(s, local)?;
    if s.node.role == "server" {
        reconcile_server(inst, s, local, traffic, state_notify, logger)
    } else if s.node.role == "client" {
        reconcile_client(inst, s, local, state_notify, logger)
    } else {
        Ok(())
    }
}

fn dns_cache_map(
) -> &'static parking_lot::Mutex<HashMap<(String, i64), (Vec<SocketAddr>, std::time::Instant)>> {
    static DNS_CACHE: OnceLock<
        parking_lot::Mutex<HashMap<(String, i64), (Vec<SocketAddr>, std::time::Instant)>>,
    > = OnceLock::new();
    DNS_CACHE.get_or_init(|| parking_lot::Mutex::new(HashMap::new()))
}

fn invalidate_dns_cache(host: &str, port: i64) {
    dns_cache_map()
        .lock()
        .remove(&(host.to_ascii_lowercase(), port));
}

async fn resolve_socket_addrs(host: &str, port: i64) -> Result<Vec<SocketAddr>, String> {
    let addr_str = crate::config::join_host_port(host, port);
    if let Ok(sa) = addr_str.parse::<SocketAddr>() {
        return Ok(vec![sa]);
    }

    let cache = dns_cache_map();
    let key = (host.to_ascii_lowercase(), port);
    {
        let guard = cache.lock();
        if let Some((cached, at)) = guard.get(&key) {
            if at.elapsed() < DNS_CACHE_TTL && !cached.is_empty() {
                return Ok(cached.clone());
            }
        }
    }

    let addrs: Vec<SocketAddr> =
        match tokio::time::timeout(Duration::from_secs(5), tokio::net::lookup_host(&addr_str)).await
        {
            Ok(Ok(iter)) => {
                let v: Vec<SocketAddr> = iter.collect();
                if v.is_empty() {
                    crate::node::udp_dns_lookup_addrs(&addr_str)
                        .await
                        .map_err(|e| format!("{:?}", e))?
                } else {
                    v
                }
            }
            _ => crate::node::udp_dns_lookup_addrs(&addr_str)
                .await
                .map_err(|e| format!("{:?}", e))?,
        };
    if addrs.is_empty() {
        return Err(format!("unable to resolve {}", addr_str));
    }
    {
        let mut guard = cache.lock();
        if guard.len() >= MAX_DNS_CACHE_ENTRIES {
            guard.retain(|_, (_, at)| at.elapsed() < DNS_CACHE_TTL);
            if guard.len() >= MAX_DNS_CACHE_ENTRIES {
                guard.clear();
            }
        }
        guard.insert(key, (addrs.clone(), std::time::Instant::now()));
    }
    Ok(addrs)
}

async fn resolve_socket_addr(host: &str, port: i64) -> Result<SocketAddr, String> {
    let addrs = resolve_socket_addrs(host, port).await?;
    Ok(addrs[0])
}

#[derive(Clone)]
enum ClientSubchannelDialer {
    Hy2(Arc<hysteria2::Hy2ClientSession>, Binding),
    Tsubasa(Arc<tsubasa::session::TsubasaClientSession>, Binding),
    Vless {
        dial_ep: ConnectEndpoint,
        all_eps: Vec<ConnectEndpoint>,
        client_cfg: LocalTLS,
        binding: Binding,
        uuid_bytes: [u8; 16],
        gw_addr: String,
        vless_enc_cli: Option<Arc<vless_enc::ClientInstance>>,
    },
}

impl ClientSubchannelDialer {
    fn close(&self) {
        if let Self::Tsubasa(sess, _) = self {
            sess.close();
        }
    }

    async fn dial_port(&self, port: u16) -> Result<BoxStream, String> {
        match self {
            Self::Hy2(sess, binding) => sess.open_tcp_stream(binding.domain.trim(), port).await,
            Self::Tsubasa(sess, binding) => {
                let dom = if binding.domain.trim().is_empty() {
                    "localhost"
                } else {
                    binding.domain.trim()
                };
                let target = hysteria2::format_hy2_addr(dom, port);
                sess.open_stream(&target).await.map(|s| Box::new(s) as BoxStream)
            }
            Self::Vless {
                dial_ep,
                all_eps,
                client_cfg,
                binding,
                uuid_bytes,
                gw_addr,
                vless_enc_cli,
            } => {
                dial_vless_session_port(
                    dial_ep,
                    all_eps,
                    client_cfg,
                    binding,
                    *uuid_bytes,
                    gw_addr,
                    vless_enc_cli.clone(),
                    port,
                )
                .await
            }
        }
    }
}

async fn peek_initial_visitor_bytes(
    pub_stream: &TcpStream,
    max_len: usize,
) -> std::io::Result<Option<Vec<u8>>> {
    let cap = max_len.clamp(1, 16384);
    let mut stack_buf = [0u8; 16384];
    match pub_stream.try_read(&mut stack_buf[..cap]) {
        Ok(0) => return Ok(None),
        Ok(n) => return Ok(Some(stack_buf[..n].to_vec())),
        Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
        Err(e) => return Err(e),
    }
    tokio::task::yield_now().await;
    match pub_stream.try_read(&mut stack_buf[..cap]) {
        Ok(0) => return Ok(None),
        Ok(n) => return Ok(Some(stack_buf[..n].to_vec())),
        Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
        Err(e) => return Err(e),
    }
    if tokio::time::timeout(Duration::from_micros(150), pub_stream.readable())
        .await
        .is_ok_and(|r| r.is_ok())
    {
        match pub_stream.try_read(&mut stack_buf[..cap]) {
            Ok(0) => return Ok(None),
            Ok(n) => return Ok(Some(stack_buf[..n].to_vec())),
            Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
            Err(e) => return Err(e),
        }
    }
    Ok(Some(Vec::new()))
}

async fn acquire_mux_opener(
    mux_pool: &MuxPoolMap,
    mux_notify: &Arc<tokio::sync::Notify>,
    sess: &SessionHandle,
    binding_id: &str,
    mux_type: &str,
    desired_pool: usize,
    stop_rx: &mut watch::Receiver<bool>,
) -> Option<(Arc<mux_proto::SingMuxOpener>, mux_proto::MuxStreamGuard)> {
    let key = (binding_id.to_string(), mux_type.to_string());
    let mut requested = false;

    let check_existing =
        |need_more: &mut bool| -> Option<(Arc<mux_proto::SingMuxOpener>, mux_proto::MuxStreamGuard, usize)> {
            let now_ms = mono_now_ms();
            let mut g = mux_pool.lock().unwrap();
            let list = g.entry(key.clone()).or_default();
            list.retain(|o| !o.is_closed());
            *need_more = list.len() < desired_pool;
            if list.is_empty() {
                return None;
            }
            let mut best: Option<(&Arc<mux_proto::SingMuxOpener>, usize)> = None;
            let mut best_key = (usize::MAX, true, u64::MAX, usize::MAX);
            for (idx, opener) in list.iter().enumerate() {
                let active = opener.active_streams.load(Ordering::Relaxed);
                let last_data = opener.last_data_ms.load(Ordering::Relaxed);
                let is_warm =
                    last_data > 0 && now_ms.saturating_sub(last_data) <= WARM_DATA_WINDOW_MS;
                // Least-active-streams first across ALL TCP mux types (`smux`, `yamux`, `h2mux`)
                // so concurrent streams spread across all `desired_pool` TCP carriers & CPU cores,
                // while sequential requests (`active == 0`) reuse the warmest carrier!
                let k = (active, !is_warm, u64::MAX.saturating_sub(last_data), idx);
                if k < best_key {
                    best_key = k;
                    best = Some((opener, active));
                }
            }
            best.map(|(op, prev_active)| {
                let guard = op.reserve_stream();
                (op.clone(), guard, prev_active)
            })
        };

    let mut need_more = false;
    if let Some((existing, guard, prev_active)) = check_existing(&mut need_more) {
        if need_more && prev_active > 0 {
            sess.touch_data();
            sess.sender
                .send_ctrl_bg(FRAME_DIAL_MUX, 0, mux_type.as_bytes().to_vec());
        }
        return Some((existing, guard));
    }

    let deadline = tokio::time::Instant::now() + Duration::from_secs(8);
    while tokio::time::Instant::now() < deadline {
        let notified = mux_notify.notified();
        if !requested {
            requested = true;
            sess.touch_data();
            if sess
                .sender
                .send_ctrl(FRAME_DIAL_MUX, 0, mux_type.as_bytes().to_vec())
                .await
                .is_err()
            {
                return None;
            }
        }
        if let Some((found, guard, _)) = check_existing(&mut need_more) {
            return Some((found, guard));
        }
        tokio::select! {
            _ = stop_rx.changed() => return None,
            _ = notified => {}
            _ = tokio::time::sleep(Duration::from_millis(100)) => {}
        }
        if let Some((found, guard, _)) = check_existing(&mut need_more) {
            return Some((found, guard));
        }
    }
    None
}

async fn write_all_pinned_timeout<W: AsyncWrite + Unpin + ?Sized>(
    wr: &mut W,
    mut data: &[u8],
    mut sleep: std::pin::Pin<&mut tokio::time::Sleep>,
) -> std::io::Result<()> {
    let mut armed = false;
    while !data.is_empty() {
        let n = std::future::poll_fn(|cx| match std::pin::Pin::new(&mut *wr).poll_write(cx, data) {
            std::task::Poll::Ready(Ok(0)) => std::task::Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::WriteZero,
                "relay write zero",
            ))),
            std::task::Poll::Ready(Ok(n)) => std::task::Poll::Ready(Ok(n)),
            std::task::Poll::Ready(Err(e)) => std::task::Poll::Ready(Err(e)),
            std::task::Poll::Pending => {
                if !armed {
                    armed = true;
                    sleep
                        .as_mut()
                        .reset(tokio::time::Instant::now() + STREAM_SOCKET_WRITE_TIMEOUT);
                }
                match sleep.as_mut().poll(cx) {
                    std::task::Poll::Ready(()) => std::task::Poll::Ready(Err(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "relay write timeout",
                    ))),
                    std::task::Poll::Pending => std::task::Poll::Pending,
                }
            }
        })
        .await?;
        data = &data[n..];
        armed = false;
    }
    Ok(())
}

async fn flush_pinned_timeout<W: AsyncWrite + Unpin + ?Sized>(
    wr: &mut W,
    mut sleep: std::pin::Pin<&mut tokio::time::Sleep>,
) -> std::io::Result<()> {
    let mut armed = false;
    std::future::poll_fn(|cx| match std::pin::Pin::new(&mut *wr).poll_flush(cx) {
        std::task::Poll::Ready(res) => std::task::Poll::Ready(res),
        std::task::Poll::Pending => {
            if !armed {
                armed = true;
                sleep
                    .as_mut()
                    .reset(tokio::time::Instant::now() + STREAM_SOCKET_WRITE_TIMEOUT);
            }
            match sleep.as_mut().poll(cx) {
                std::task::Poll::Ready(()) => std::task::Poll::Ready(Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "relay flush timeout",
                ))),
                std::task::Poll::Pending => std::task::Poll::Pending,
            }
        }
    })
    .await
}

#[allow(clippy::too_many_arguments)]
async fn copy_one_way_coalesced<R, W>(
    mut rd: R,
    mut wr: W,
    lim: Option<Arc<BandwidthLimiter>>,
    traffic_cnt: Option<(Arc<MappingTraffic>, bool)>,
    last_active_ms: Arc<AtomicU64>,
    my_closed: Arc<AtomicBool>,
    peer_closed: Arc<AtomicBool>,
    peer_closes_shorten_my_idle: bool,
) where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut buf = vec![0u8; 65536];
    let idle_sleep = tokio::time::sleep(Duration::from_secs(15));
    let write_sleep = tokio::time::sleep(STREAM_SOCKET_WRITE_TIMEOUT);
    tokio::pin!(idle_sleep);
    tokio::pin!(write_sleep);
    let mut pending_flush = false;
    let mut unflushed_bytes = 0usize;

    loop {
        let read_cap = match lim {
            Some(ref l) => l.read_size(buf.len()),
            None => buf.len(),
        };
        let mut armed_idle = false;
        let read_res = std::future::poll_fn(|cx| {
            let mut rbuf = tokio::io::ReadBuf::new(&mut buf[..read_cap]);
            match std::pin::Pin::new(&mut rd).poll_read(cx, &mut rbuf) {
                std::task::Poll::Ready(Ok(())) => {
                    std::task::Poll::Ready(Some(Ok(rbuf.filled().len())))
                }
                std::task::Poll::Ready(Err(e)) => std::task::Poll::Ready(Some(Err(e))),
                std::task::Poll::Pending => {
                    if pending_flush {
                        return std::task::Poll::Ready(None);
                    }
                    if !armed_idle {
                        armed_idle = true;
                        idle_sleep
                            .as_mut()
                            .reset(tokio::time::Instant::now() + Duration::from_secs(15));
                    }
                    match idle_sleep.as_mut().poll(cx) {
                        std::task::Poll::Ready(()) => std::task::Poll::Ready(None),
                        std::task::Poll::Pending => std::task::Poll::Pending,
                    }
                }
            }
        })
        .await;

        match read_res {
            Some(Ok(0)) => {
                if pending_flush {
                    let _ = flush_pinned_timeout(&mut wr, write_sleep.as_mut()).await;
                }
                my_closed.store(true, Ordering::Relaxed);
                let _ = tokio::time::timeout(Duration::from_secs(5), wr.shutdown()).await;
                break;
            }
            Some(Ok(n)) => {
                last_active_ms.store(mono_now_ms(), Ordering::Relaxed);
                if let Some(ref l) = lim {
                    l.wait(n).await;
                }
                if let Some((ref tc, is_up)) = traffic_cnt {
                    if is_up {
                        tc.add(n, 0);
                    } else {
                        tc.add(0, n);
                    }
                }
                if write_all_pinned_timeout(&mut wr, &buf[..n], write_sleep.as_mut())
                    .await
                    .is_err()
                {
                    break;
                }
                pending_flush = true;
                unflushed_bytes = unflushed_bytes.saturating_add(n);
                if unflushed_bytes >= 65536 {
                    if flush_pinned_timeout(&mut wr, write_sleep.as_mut())
                        .await
                        .is_err()
                    {
                        break;
                    }
                    pending_flush = false;
                    unflushed_bytes = 0;
                }
            }
            Some(Err(_)) => break,
            None => {
                if pending_flush {
                    pending_flush = false;
                    unflushed_bytes = 0;
                    if flush_pinned_timeout(&mut wr, write_sleep.as_mut())
                        .await
                        .is_err()
                    {
                        break;
                    }
                    continue;
                }
                let idle_limit =
                    if peer_closes_shorten_my_idle && peer_closed.load(Ordering::Relaxed) {
                        STREAM_HALF_CLOSE_IDLE_MS
                    } else {
                        STREAM_OPEN_IDLE_MS
                    };
                if mono_now_ms().saturating_sub(last_active_ms.load(Ordering::Relaxed))
                    >= idle_limit
                {
                    break;
                }
            }
        }
    }
}

async fn relay_raw_streams_gateway(
    pub_stream: TcpStream,
    remote_stream: BoxStream,
    up_lim: LiveLimiter,
    dn_lim: LiveLimiter,
    traffic_cnt: Arc<MappingTraffic>,
) {
    let (pr, pw) = pub_stream.into_split();
    let (mut rr, mut rw) = split_box_stream(remote_stream);
    let last_active_ms = Arc::new(AtomicU64::new(mono_now_ms()));
    let up_closed = Arc::new(AtomicBool::new(false));
    let dn_closed = Arc::new(AtomicBool::new(false));

    // Only remote server closing stdout (`dn_closed == true`) shortens client->server idle timeout.
    // Client closing stdin (`ssh host cmd < /dev/null`, `up_closed == true`) NEVER shortens the
    // 24h idle timeout of server->client stdout!
    let up_fut = copy_one_way_coalesced(
        pr,
        &mut *rw,
        Some(up_lim),
        Some((traffic_cnt.clone(), true)),
        last_active_ms.clone(),
        up_closed.clone(),
        dn_closed.clone(),
        true,
    );
    let dn_fut = copy_one_way_coalesced(
        &mut *rr,
        pw,
        Some(dn_lim),
        Some((traffic_cnt, false)),
        last_active_ms,
        dn_closed,
        up_closed,
        false,
    );

    let _ = tokio::join!(up_fut, dn_fut);
}

async fn relay_raw_streams_client(
    target_stream: TcpStream,
    tunnel_stream: BoxStream,
    shared: Arc<ClientSharedTable>,
    mapping_id: String,
) {
    let (tr, tw) = target_stream.into_split();
    let (mut rr, mut rw) = split_box_stream(tunnel_stream);
    let lim = shared.limiter_for_id(&mapping_id);
    let last_active_ms = Arc::new(AtomicU64::new(mono_now_ms()));
    let target_to_tunnel_closed = Arc::new(AtomicBool::new(false));
    let tunnel_to_target_closed = Arc::new(AtomicBool::new(false));

    // Client stdin EOF (`tunnel_to_target_closed == true`) must NOT shorten target->tunnel stdout's
    // 24h idle timeout; target stdout EOF (`target_to_tunnel_closed == true`) shortens stdin drain to 10m.
    let target_to_tunnel = copy_one_way_coalesced(
        tr,
        &mut *rw,
        Some(lim),
        None,
        last_active_ms.clone(),
        target_to_tunnel_closed.clone(),
        tunnel_to_target_closed.clone(),
        false,
    );
    let tunnel_to_target = copy_one_way_coalesced(
        &mut *rr,
        tw,
        None,
        None,
        last_active_ms,
        tunnel_to_target_closed,
        target_to_tunnel_closed,
        true,
    );

    let _ = tokio::join!(target_to_tunnel, tunnel_to_target);
}

fn spawn_tsubasa_client_rev_acceptor(
    ts_sess: Arc<tsubasa::session::TsubasaClientSession>,
    binding: Binding,
    shared: Arc<ClientSharedTable>,
    mut stop_rx: watch::Receiver<bool>,
) -> tokio::task::AbortHandle {
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = stop_rx.changed() => break,
                accepted = ts_sess.accept_reverse_tcp() => {
                    let Ok((rev_stream, host, port)) = accepted else {
                        if ts_sess.is_closed() {
                            break;
                        }
                        continue;
                    };
                    let Some((m, _)) = shared.find_dial_app(&binding.id, &host, port as i64) else {
                        rev_stream.reset();
                        continue;
                    };
                    let mid = m.id;
                    let shared_c = shared.clone();
                    tokio::spawn(async move {
                        let Ok(addrs) = resolve_socket_addrs(&host, port as i64).await else {
                            rev_stream.reset();
                            return;
                        };
                        let Ok(Ok(target_stream)) = tokio::time::timeout(
                            Duration::from_secs(8),
                            TcpStream::connect(addrs.as_slice()),
                        )
                        .await
                        else {
                            rev_stream.reset();
                            return;
                        };
                        configure_tcp_stream(&target_stream);
                        relay_raw_streams_client(
                            target_stream,
                            Box::new(rev_stream),
                            shared_c,
                            mid,
                        )
                        .await;
                    });
                }
            }
        }
    })
    .abort_handle()
}

fn spawn_tsubasa_client_udp_responder(
    ts_sess: Arc<tsubasa::session::TsubasaClientSession>,
    binding: Binding,
    shared: Arc<ClientSharedTable>,
    mut stop_rx: watch::Receiver<bool>,
) -> tokio::task::AbortHandle {
    tokio::spawn(async move {
        let mut defrag = hysteria2::Hy2UdpDefragmenter::new();
        let mut sessions: HashMap<u32, mpsc::Sender<Vec<u8>>> = HashMap::new();
        loop {
            tokio::select! {
                _ = stop_rx.changed() => break,
                dg_res = ts_sess.recv_datagram() => {
                    let Ok(dg) = dg_res else { break };
                    let Some((sid, addr_str, payload)) = defrag.push(&dg) else {
                        continue;
                    };
                    let mut payload_opt = Some(payload);
                    if let Some(tx) = sessions.get(&sid) {
                        match tx.try_send(payload_opt.take().unwrap()) {
                            Ok(()) => continue,
                            Err(mpsc::error::TrySendError::Full(_)) => continue,
                            Err(mpsc::error::TrySendError::Closed(returned)) => {
                                payload_opt = Some(returned);
                                sessions.remove(&sid);
                            }
                        }
                    }
                    let Ok((host, port)) = hysteria2::parse_hy2_addr(&addr_str) else {
                        continue;
                    };
                    let Some((_m, dn_lim)) = shared.find_hy2_udp(&binding.id, &host, port as i64) else {
                        continue;
                    };
                    if sessions.len() >= 256 {
                        sessions.retain(|_, tx| !tx.is_closed());
                        if sessions.len() >= 2048 {
                            continue;
                        }
                    }
                    let (tx, mut rx) = mpsc::channel::<Vec<u8>>(256);
                    if let Some(pkt) = payload_opt {
                        let _ = tx.try_send(pkt);
                    }
                    sessions.insert(sid, tx);
                    let sess_c = ts_sess.clone();
                    tokio::spawn(async move {
                        let Ok(target_sa) = resolve_socket_addr(&host, port as i64).await else {
                            return;
                        };
                        let Ok(udp_sock) = bind_client_udp_ephemeral(target_sa) else {
                            return;
                        };
                        let udp_arc = Arc::new(udp_sock);
                        let udp_recv = udp_arc.clone();
                        let sess_reply = sess_c.clone();
                        let addr_reply = addr_str.clone();
                        let read_task = tokio::spawn(async move {
                            let mut buf = vec![0u8; 65535];
                            let mut pkt_id: u16 = 0;
                            while let Ok(Ok(n)) =
                                tokio::time::timeout(Duration::from_secs(30), udp_recv.recv(&mut buf)).await
                            {
                                dn_lim.wait(n).await;
                                pkt_id = pkt_id.wrapping_add(1);
                                let max_dg = sess_reply.max_datagram_size();
                                for out_dg in hysteria2::encode_hy2_udp_datagrams(
                                    sid,
                                    pkt_id,
                                    &addr_reply,
                                    &buf[..n],
                                    max_dg,
                                ) {
                                    let _ = sess_reply.send_datagram(out_dg.to_vec()).await;
                                }
                            }
                        });
                        while let Ok(Some(pkt)) =
                            tokio::time::timeout(Duration::from_secs(60), rx.recv()).await
                        {
                            if udp_arc.send(&pkt).await.is_err() {
                                break;
                            }
                        }
                        read_task.abort();
                    });
                }
            }
        }
    })
    .abort_handle()
}

fn spawn_hy2_client_rev_acceptor(
    hy2_sess: Arc<hysteria2::Hy2ClientSession>,
    binding: Binding,
    shared: Arc<ClientSharedTable>,
    mut stop_rx: watch::Receiver<bool>,
) -> tokio::task::AbortHandle {
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = stop_rx.changed() => break,
                accepted = hy2_sess.accept_reverse_tcp_stream() => {
                    let Ok((rev_stream, host, port)) = accepted else {
                        if hy2_sess.is_closed() {
                            break;
                        }
                        continue;
                    };
                    let Some((m, _)) = shared.find_dial_app(&binding.id, &host, port as i64) else {
                        rev_stream.abort_reset();
                        continue;
                    };
                    let mid = m.id;
                    let shared_c = shared.clone();
                    tokio::spawn(async move {
                        let Ok(addrs) = resolve_socket_addrs(&host, port as i64).await else {
                            rev_stream.abort_reset();
                            return;
                        };
                        let Ok(Ok(target_stream)) = tokio::time::timeout(
                            Duration::from_secs(8),
                            TcpStream::connect(addrs.as_slice()),
                        )
                        .await
                        else {
                            rev_stream.abort_reset();
                            return;
                        };
                        configure_tcp_stream(&target_stream);
                        relay_raw_streams_client(
                            target_stream,
                            rev_stream.into_box_stream(),
                            shared_c,
                            mid,
                        )
                        .await;
                    });
                }
            }
        }
    })
    .abort_handle()
}

fn spawn_client_standby_maintainer(
    binding: Binding,
    shared: Arc<ClientSharedTable>,
    sub_dialer: ClientSubchannelDialer,
    hot_until_ms: Arc<AtomicU64>,
    wake_notify: Arc<tokio::sync::Notify>,
    mut stop_rx: watch::Receiver<bool>,
) -> tokio::task::AbortHandle {
    tokio::spawn(async move {
        let sem = Arc::new(tokio::sync::Semaphore::new(STANDBY_POOL_TARGET));
        let peer_unsupported = Arc::new(AtomicBool::new(false));
        loop {
            if *stop_rx.borrow() || peer_unsupported.load(Ordering::Relaxed) {
                break;
            }
            if !shared.has_non_mux_tcp(&binding.id) {
                tokio::select! {
                    _ = stop_rx.changed() => break,
                    _ = tokio::time::sleep(Duration::from_secs(1)) => {}
                }
                continue;
            }
            // Do NOT churn idle TLS connections 24/7 when no user traffic is active!
            while mono_now_ms() > hot_until_ms.load(Ordering::Relaxed) {
                let notified = wake_notify.notified();
                tokio::select! {
                    _ = stop_rx.changed() => return,
                    _ = notified => {}
                }
            }
            let permit = tokio::select! {
                _ = stop_rx.changed() => break,
                res = sem.clone().acquire_owned() => {
                    let Ok(p) = res else { break };
                    p
                }
            };
            if peer_unsupported.load(Ordering::Relaxed) {
                break;
            }
            // Spawn standby replenishment immediately in parallel (applying natural jitter inside
            // each spawned task rather than blocking the semaphore loop serially!).
            let mut jb = [0u8; 2];
            rand::rng().fill_bytes(&mut jb);
            let stagger_ms = 10 + (u16::from_le_bytes(jb) as u64 % 55);
            let idle_jitter_secs = 135 + ((u16::from_le_bytes(jb) >> 4) as u64 % 60);

            let b_st = binding.clone();
            let sh_st = shared.clone();
            let dl_st = sub_dialer.clone();
            let unsup = peer_unsupported.clone();
            let hot_ref = hot_until_ms.clone();
            let wake_ref = wake_notify.clone();
            let mut rx_st = stop_rx.clone();
            tokio::spawn(async move {
                let mut permit_opt = Some(permit);
                tokio::select! {
                    _ = rx_st.changed() => return,
                    _ = tokio::time::sleep(Duration::from_millis(stagger_ms)) => {}
                }
                let Ok(mut stream) = dl_st.dial_port(mux_proto::PORT_APPLICATION).await else {
                    tokio::time::sleep(Duration::from_millis(250)).await;
                    return;
                };
                if tokio::time::timeout(Duration::from_secs(8), async {
                    stream
                        .write_all(mux_proto::APP_STANDBY_PREFACE)
                        .await?;
                    stream.flush().await
                })
                .await
                .map_or(true, |r| r.is_err())
                {
                    return;
                }
                let mut reg_ack = [0u8; 1];
                match tokio::time::timeout(Duration::from_secs(8), stream.read_exact(&mut reg_ack))
                    .await
                {
                    Ok(Ok(_)) if reg_ack[0] == 0x01 => {}
                    Ok(Err(ref e)) if e.kind() == std::io::ErrorKind::UnexpectedEof => {
                        // Peer is v0.7.0 (closed unknown preface on PORT_APPLICATION cleanly)
                        unsup.store(true, Ordering::Relaxed);
                        return;
                    }
                    _ => {
                        tokio::time::sleep(Duration::from_millis(250)).await;
                        return;
                    }
                }

                let mut cmd = [0u8; 1];
                let activated = tokio::select! {
                    _ = rx_st.changed() => false,
                    res = tokio::time::timeout(
                        Duration::from_secs(idle_jitter_secs),
                        stream.read_exact(&mut cmd),
                    ) => {
                        matches!(res, Ok(Ok(_)) if cmd[0] == 0x02)
                    }
                };
                if !activated {
                    return;
                }
                // Real visitor traffic arrived! Extend the active warm window by 5 minutes and
                // release semaphore permit immediately so background replenishment starts now.
                hot_ref.store(
                    mono_now_ms().saturating_add(STANDBY_HOT_WINDOW_MS),
                    Ordering::Relaxed,
                );
                wake_ref.notify_one();
                drop(permit_opt.take());

                let mut meta_head = [0u8; 3];
                if tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut meta_head))
                    .await
                    .map_or(true, |r| r.is_err())
                {
                    return;
                }
                let port = u16::from_be_bytes([meta_head[0], meta_head[1]]) as i64;
                let hlen = meta_head[2] as usize;
                if hlen == 0 {
                    return;
                }
                let mut hbuf = vec![0u8; hlen];
                if tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut hbuf))
                    .await
                    .map_or(true, |r| r.is_err())
                {
                    return;
                }
                let Ok(host) = String::from_utf8(hbuf) else {
                    return;
                };
                let Some((m, _)) = sh_st.find_dial_app(&b_st.id, &host, port) else {
                    return;
                };
                let Ok(addrs) = resolve_socket_addrs(&host, port).await else {
                    return;
                };
                let Ok(Ok(target_stream)) = tokio::time::timeout(
                    Duration::from_secs(8),
                    TcpStream::connect(addrs.as_slice()),
                )
                .await
                else {
                    return;
                };
                configure_tcp_stream(&target_stream);
                relay_raw_streams_client(target_stream, stream, sh_st, m.id).await;
            });
        }
    })
    .abort_handle()
}

fn spawn_hy2_client_udp_responder(
    hy2_sess: Arc<hysteria2::Hy2ClientSession>,
    binding: Binding,
    shared: Arc<ClientSharedTable>,
    mut stop_rx: watch::Receiver<bool>,
) -> tokio::task::AbortHandle {
    tokio::spawn(async move {
        let mut defrag = hysteria2::Hy2UdpDefragmenter::new();
        let mut sessions: HashMap<u32, mpsc::Sender<Vec<u8>>> = HashMap::new();
        loop {
            tokio::select! {
                _ = stop_rx.changed() => break,
                dg_res = hy2_sess.conn.read_datagram() => {
                    let Ok(dg) = dg_res else { break };
                    let Some((sid, addr_str, payload)) = defrag.push(&dg) else {
                        continue;
                    };
                    let mut payload_opt = Some(payload);
                    if let Some(tx) = sessions.get(&sid) {
                        match tx.try_send(payload_opt.take().unwrap()) {
                            Ok(()) => continue,
                            Err(mpsc::error::TrySendError::Full(_)) => continue,
                            Err(mpsc::error::TrySendError::Closed(returned)) => {
                                payload_opt = Some(returned);
                                sessions.remove(&sid);
                            }
                        }
                    }
                    let Ok((host, port)) = hysteria2::parse_hy2_addr(&addr_str) else {
                        continue;
                    };
                    let Some((_m, dn_lim)) = shared.find_hy2_udp(&binding.id, &host, port as i64) else {
                        continue;
                    };
                    if sessions.len() >= 256 {
                        sessions.retain(|_, tx| !tx.is_closed());
                        if sessions.len() >= 2048 {
                            continue;
                        }
                    }
                    let (tx, mut rx) = mpsc::channel::<Vec<u8>>(256);
                    if let Some(pkt) = payload_opt {
                        let _ = tx.try_send(pkt);
                    }
                    sessions.insert(sid, tx);
                    let sess_c = hy2_sess.clone();
                    tokio::spawn(async move {
                        let Ok(target_sa) = resolve_socket_addr(&host, port as i64).await else {
                            return;
                        };
                        let Ok(udp_sock) = bind_client_udp_ephemeral(target_sa) else {
                            return;
                        };
                        let udp_arc = Arc::new(udp_sock);
                        let udp_recv = udp_arc.clone();
                        let sess_reply = sess_c.clone();
                        let addr_reply = addr_str.clone();
                        let read_task = tokio::spawn(async move {
                            let mut buf = vec![0u8; 65535];
                            let mut pkt_id: u16 = 0;
                            while let Ok(Ok(n)) =
                                tokio::time::timeout(Duration::from_secs(30), udp_recv.recv(&mut buf)).await
                            {
                                dn_lim.wait(n).await;
                                pkt_id = pkt_id.wrapping_add(1);
                                let max_dg = sess_reply.max_datagram_size();
                                for out_dg in hysteria2::encode_hy2_udp_datagrams(
                                    sid,
                                    pkt_id,
                                    &addr_reply,
                                    &buf[..n],
                                    max_dg,
                                ) {
                                    let _ = sess_reply.conn.send_datagram(out_dg);
                                }
                            }
                        });
                        while let Ok(Some(pkt)) =
                            tokio::time::timeout(Duration::from_secs(60), rx.recv()).await
                        {
                            if udp_arc.send(&pkt).await.is_err() {
                                break;
                            }
                        }
                        read_task.abort();
                    });
                }
            }
        }
    })
    .abort_handle()
}

async fn dial_client_session(
    dial_ep: &ConnectEndpoint,
    all_eps: &[ConnectEndpoint],
    client_cfg: &LocalTLS,
    binding: &Binding,
    uuid_bytes: [u8; 16],
    gw_addr: &str,
    vless_enc_cli: Option<Arc<vless_enc::ClientInstance>>,
) -> Result<BoxStream, String> {
    dial_vless_session_port(
        dial_ep,
        all_eps,
        client_cfg,
        binding,
        uuid_bytes,
        gw_addr,
        vless_enc_cli,
        mux_proto::PORT_CONTROL,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn dial_vless_session_port(
    dial_ep: &ConnectEndpoint,
    all_eps: &[ConnectEndpoint],
    client_cfg: &LocalTLS,
    binding: &Binding,
    uuid_bytes: [u8; 16],
    gw_addr: &str,
    vless_enc_cli: Option<Arc<vless_enc::ClientInstance>>,
    port: u16,
) -> Result<BoxStream, String> {
    let remote_addrs = resolve_socket_addrs(&dial_ep.host, dial_ep.port).await?;
    let mut last_err = String::from("no candidate remote addresses");
    for remote_addr in remote_addrs {
        match dial_client_session_addr(
            remote_addr,
            all_eps,
            client_cfg,
            binding,
            uuid_bytes,
            gw_addr,
            vless_enc_cli.clone(),
            port,
        )
        .await
        {
            Ok(s) => return Ok(s),
            Err(e) => last_err = e,
        }
    }
    invalidate_dns_cache(&dial_ep.host, dial_ep.port);
    Err(last_err)
}

#[allow(clippy::too_many_arguments)]
async fn dial_client_session_addr(
    remote_addr: SocketAddr,
    all_eps: &[ConnectEndpoint],
    client_cfg: &LocalTLS,
    binding: &Binding,
    uuid_bytes: [u8; 16],
    gw_addr: &str,
    vless_enc_cli: Option<Arc<vless_enc::ClientInstance>>,
    port: u16,
) -> Result<BoxStream, String> {
    let cached_pfs = vless_enc_cli
        .as_ref()
        .and_then(|c| c.cached_ticket_pfs_key());
    match dial_client_session_once(
        remote_addr,
        all_eps,
        client_cfg,
        binding,
        uuid_bytes,
        gw_addr,
        vless_enc_cli.clone(),
        port,
    )
    .await
    {
        Ok(s) => Ok(s),
        Err(_first_err) if cached_pfs.is_some() => {
            if let (Some(ref enc), Some(ref pfs)) = (&vless_enc_cli, &cached_pfs) {
                enc.invalidate_ticket_if_pfs(pfs);
            }
            dial_client_session_once(
                remote_addr,
                all_eps,
                client_cfg,
                binding,
                uuid_bytes,
                gw_addr,
                vless_enc_cli,
                port,
            )
            .await
        }
        Err(e) => Err(e),
    }
}

/// 0-RTT VLESS client stream wrapper: allows the client to transmit application/subchannel
/// preface bytes immediately in the same flight as the VLESS request header without waiting
/// 1 full RTT for the server's 2-byte `[0, 0]` response header.
pub(crate) struct DeferredVlessRespStream {
    inner: BoxStream,
    rem: u8,
}

pub(crate) struct DeferredVlessRespReadHalf {
    inner: BoxRead,
    rem: u8,
}

impl DeferredVlessRespStream {
    fn new(inner: BoxStream) -> Self {
        Self { inner, rem: 2 }
    }

    pub(crate) fn into_split(self) -> (DeferredVlessRespReadHalf, BoxWrite) {
        let (r, w) = split_box_stream(self.inner);
        (
            DeferredVlessRespReadHalf {
                inner: r,
                rem: self.rem,
            },
            w,
        )
    }
}

fn poll_deferred_vless_read<R: AsyncRead + Unpin + ?Sized>(
    inner: &mut R,
    rem: &mut u8,
    cx: &mut std::task::Context<'_>,
    buf: &mut tokio::io::ReadBuf<'_>,
) -> std::task::Poll<std::io::Result<()>> {
    while *rem > 0 {
        let mut hdr = [0u8; 2];
        let need = *rem as usize;
        let mut rbuf = tokio::io::ReadBuf::new(&mut hdr[..need]);
        match std::pin::Pin::new(&mut *inner).poll_read(cx, &mut rbuf) {
            std::task::Poll::Ready(Ok(())) => {
                let filled = rbuf.filled();
                if filled.is_empty() {
                    return std::task::Poll::Ready(Err(std::io::Error::new(
                        std::io::ErrorKind::UnexpectedEof,
                        "vless closed before response header",
                    )));
                }
                if filled.iter().any(|&b| b != 0) {
                    return std::task::Poll::Ready(Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "invalid vless response header",
                    )));
                }
                *rem -= filled.len() as u8;
            }
            std::task::Poll::Ready(Err(e)) => return std::task::Poll::Ready(Err(e)),
            std::task::Poll::Pending => return std::task::Poll::Pending,
        }
    }
    std::pin::Pin::new(inner).poll_read(cx, buf)
}

impl AsyncRead for DeferredVlessRespReadHalf {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let this = self.get_mut();
        poll_deferred_vless_read(&mut this.inner, &mut this.rem, cx, buf)
    }
}

impl AsyncRead for DeferredVlessRespStream {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let this = self.get_mut();
        poll_deferred_vless_read(&mut this.inner, &mut this.rem, cx, buf)
    }
}

impl AsyncWrite for DeferredVlessRespStream {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[allow(clippy::too_many_arguments)]
async fn dial_client_session_once(
    remote_addr: SocketAddr,
    all_eps: &[ConnectEndpoint],
    client_cfg: &LocalTLS,
    binding: &Binding,
    uuid_bytes: [u8; 16],
    gw_addr: &str,
    vless_enc_cli: Option<Arc<vless_enc::ClientInstance>>,
    port: u16,
) -> Result<BoxStream, String> {
    if client_cfg.tsubasa.enabled() {
        let eps = [(remote_addr, client_cfg.tsubasa.effective_port_count())];
        let sess =
            tsubasa::session::tsubasa_connect_session(&eps, client_cfg, binding, gw_addr).await?;
        let dom = if binding.domain.trim().is_empty() {
            "localhost"
        } else {
            binding.domain.trim()
        };
        let target = hysteria2::format_hy2_addr(dom, port);
        return sess
            .open_stream(&target)
            .await
            .map(|s| Box::new(tsubasa::session::OwnedTsubasaStream::new(s, sess)) as BoxStream);
    }
    if client_cfg.hysteria2.enabled() {
        let sess = hysteria2::hy2_connect_session(remote_addr, client_cfg, binding, gw_addr).await?;
        return sess.open_tcp_stream(binding.domain.trim(), port).await;
    }

    let mut outer = if client_cfg.xhttp.enabled() {
        let dn_target = if !client_cfg.xhttp.download_endpoint_id.is_empty() {
            if let Some(dn_ep) = all_eps
                .iter()
                .find(|e| e.id == client_cfg.xhttp.download_endpoint_id)
            {
                resolve_socket_addr(&dn_ep.host, dn_ep.port)
                    .await
                    .ok()
                    .map(|sa| (sa, client_cfg.clone()))
            } else {
                None
            }
        } else {
            None
        };
        let gw_owned = gw_addr.to_string();
        let x_stream = tokio::time::timeout(
            Duration::from_secs(20),
            xhttp::xhttp_client_connect(
                remote_addr,
                client_cfg,
                dn_target,
                binding,
                gw_addr,
                move |sa, lcfg, b| {
                    let g = gw_owned.clone();
                    async move { connect_outer_stream(sa, lcfg, b, g).await }
                },
            ),
        )
        .await
        .map_err(|_| "xhttp connect timeout".to_string())??;
        vision::VisionInner::Boxed(x_stream)
    } else {
        connect_outer_vision_inner(
            remote_addr,
            client_cfg.clone(),
            binding.clone(),
            gw_addr.to_string(),
        )
        .await?
    };

    let has_vless_enc = vless_enc_cli.is_some();
    if let Some(enc) = vless_enc_cli {
        let enc_s = tokio::time::timeout(Duration::from_secs(8), enc.handshake(outer.into_box_stream()))
            .await
            .map_err(|_| "vless encryption handshake timeout".to_string())?
            .map_err(|e| e.to_string())?;
        outer = vision::VisionInner::Boxed(enc_s);
    }

    struct VisionInnerIo<'a>(&'a mut vision::VisionInner);
    impl AsyncRead for VisionInnerIo<'_> {
        fn poll_read(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
            buf: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            match &mut *self.0 {
                vision::VisionInner::Boxed(s) => std::pin::Pin::new(s).poll_read(cx, buf),
                vision::VisionInner::Reality(s) => std::pin::Pin::new(s).poll_read(cx, buf),
                vision::VisionInner::Rustls(s) => std::pin::Pin::new(s).poll_read(cx, buf),
            }
        }
    }
    impl AsyncWrite for VisionInnerIo<'_> {
        fn poll_write(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
            buf: &[u8],
        ) -> std::task::Poll<std::io::Result<usize>> {
            match &mut *self.0 {
                vision::VisionInner::Boxed(s) => std::pin::Pin::new(s).poll_write(cx, buf),
                vision::VisionInner::Reality(s) => std::pin::Pin::new(s).poll_write(cx, buf),
                vision::VisionInner::Rustls(s) => std::pin::Pin::new(s).poll_write(cx, buf),
            }
        }
        fn poll_flush(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            match &mut *self.0 {
                vision::VisionInner::Boxed(s) => std::pin::Pin::new(s).poll_flush(cx),
                vision::VisionInner::Reality(s) => std::pin::Pin::new(s).poll_flush(cx),
                vision::VisionInner::Rustls(s) => std::pin::Pin::new(s).poll_flush(cx),
            }
        }
        fn poll_shutdown(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            match &mut *self.0 {
                vision::VisionInner::Boxed(s) => std::pin::Pin::new(s).poll_shutdown(cx),
                vision::VisionInner::Reality(s) => std::pin::Pin::new(s).poll_shutdown(cx),
                vision::VisionInner::Rustls(s) => std::pin::Pin::new(s).poll_shutdown(cx),
            }
        }
    }

    let defer_vless_resp = !has_vless_enc && port != mux_proto::PORT_CONTROL;
    let flow = normalize_flow(&client_cfg.flow).unwrap_or_default();
    {
        let mut io = VisionInnerIo(&mut outer);
        if flow == FLOW_VISION {
            let mut init_flight = Vec::with_capacity(1500);
            encode_vless_request_into(&mut init_flight, uuid_bytes, &binding.domain, port, flow)?;
            vision::append_initial_camouflage(&mut init_flight, &uuid_bytes);
            io.write_all(&init_flight).await.map_err(|e| e.to_string())?;
        } else {
            write_vless_with_flow(&mut io, uuid_bytes, &binding.domain, port, flow).await?;
        }
        io.flush().await.map_err(|e| e.to_string())?;

        if !defer_vless_resp {
            let mut resp = [0u8; 2];
            tokio::time::timeout(Duration::from_secs(8), io.read_exact(&mut resp))
                .await
                .map_err(|_| "vless response timeout".to_string())?
                .map_err(|e| e.to_string())?;
            if resp != [0, 0] {
                return Err("invalid vless response header".to_string());
            }
        }
    }

    if flow == FLOW_VISION {
        if defer_vless_resp {
            Ok(vision::wrap_vision_inner_started_deferred_vless_resp(
                outer, uuid_bytes,
            ))
        } else {
            Ok(vision::wrap_vision_inner_started(outer, uuid_bytes))
        }
    } else if defer_vless_resp {
        Ok(Box::new(DeferredVlessRespStream::new(
            outer.into_box_stream(),
        )))
    } else {
        Ok(outer.into_box_stream())
    }
}

fn handle_client_dial_app(
    req_id: u32,
    payload: Vec<u8>,
    binding: &Binding,
    shared: &Arc<ClientSharedTable>,
    sender: &SessionSender,
    sub_dialer: ClientSubchannelDialer,
) {
    if payload.len() < 3 {
        sender.send_ctrl_bg(FRAME_RESET, req_id, Vec::new());
        return;
    }
    let port = u16::from_be_bytes([payload[0], payload[1]]) as i64;
    let Ok(host) = String::from_utf8(payload[2..].to_vec()) else {
        sender.send_ctrl_bg(FRAME_RESET, req_id, Vec::new());
        return;
    };
    let Some((m, _)) = shared.find_dial_app(&binding.id, &host, port) else {
        sender.send_ctrl_bg(FRAME_RESET, req_id, Vec::new());
        return;
    };
    let mid = m.id.clone();
    let shared_c = shared.clone();
    let sender_fail = sender.clone();
    static CLIENT_DIAL_APP_SEM: OnceLock<Arc<tokio::sync::Semaphore>> = OnceLock::new();
    let dial_sem = CLIENT_DIAL_APP_SEM.get_or_init(|| Arc::new(tokio::sync::Semaphore::new(2048)));
    let Ok(dial_permit) = dial_sem.clone().try_acquire_owned() else {
        sender.send_ctrl_bg(FRAME_RESET, req_id, Vec::new());
        return;
    };

    tokio::spawn(async move {
        let _dial_permit = dial_permit;
        let target_fut = async {
            let addrs = resolve_socket_addrs(&host, port).await?;
            let s = tokio::time::timeout(Duration::from_secs(8), TcpStream::connect(addrs.as_slice()))
                .await
                .map_err(|_| "target connect timeout".to_string())?
                .map_err(|e| e.to_string())?;
            configure_tcp_stream(&s);
            Ok::<TcpStream, String>(s)
        };
        let app_fut = sub_dialer.dial_port(mux_proto::PORT_APPLICATION);

        let Ok((target_stream, mut app_stream)) = tokio::try_join!(target_fut, app_fut) else {
            sender_fail.send_ctrl_bg(FRAME_RESET, req_id, Vec::new());
            return;
        };

        let mut hdr = Vec::with_capacity(26);
        hdr.extend_from_slice(mux_proto::APP_STREAM_PREFACE);
        hdr.extend_from_slice(&req_id.to_be_bytes());
        if tokio::time::timeout(Duration::from_secs(8), async {
            app_stream.write_all(&hdr).await?;
            app_stream.flush().await
        })
        .await
        .map_or(true, |r| r.is_err())
        {
            sender_fail.send_ctrl_bg(FRAME_RESET, req_id, Vec::new());
            return;
        }

        relay_raw_streams_client(target_stream, app_stream, shared_c, mid).await;
    });
}

fn handle_client_dial_mux(
    payload: Vec<u8>,
    binding: &Binding,
    shared: &Arc<ClientSharedTable>,
    sub_dialer: ClientSubchannelDialer,
    mut stop_rx: watch::Receiver<bool>,
) {
    let Ok(mux_type_str) = std::str::from_utf8(&payload) else {
        return;
    };
    let Some(proto) = mux_proto::SingMuxProto::from_mux_type(mux_type_str) else {
        return;
    };
    if !shared.allow_mux_proto(&binding.id, proto.as_str()) {
        return;
    }

    let binding_c = binding.clone();
    let shared_c = shared.clone();

    tokio::spawn(async move {
        let Ok(mut mux_stream) = sub_dialer.dial_port(mux_proto::PORT_SING_MUX).await else {
            return;
        };
        let mut hdr = Vec::with_capacity(21);
        hdr.extend_from_slice(mux_proto::SING_MUX_PREFACE);
        hdr.push(0x00);
        hdr.push(proto as u8);
        if tokio::time::timeout(Duration::from_secs(8), async {
            mux_stream.write_all(&hdr).await?;
            mux_stream.flush().await
        })
        .await
        .map_or(true, |r| r.is_err())
        {
            return;
        }

        tokio::select! {
            _ = stop_rx.changed() => {}
            _ = mux_proto::serve_sing_mux_responder(mux_stream, proto, move |mut sub| {
                let b_sub = binding_c.clone();
                let s_sub = shared_c.clone();
                tokio::spawn(async move {
                    let Ok(Ok((host, port, is_udp))) = tokio::time::timeout(
                        Duration::from_secs(8),
                        mux_proto::read_sing_mux_stream_request(&mut sub),
                    )
                    .await
                    else {
                        return;
                    };
                    if is_udp {
                        let _ = mux_proto::write_sing_mux_stream_response(&mut sub, Some("udp unsupported on tcp mux")).await;
                        return;
                    }
                    let Some((m, _)) = s_sub.find_mux_substream(&b_sub.id, proto.as_str(), &host, port as i64) else {
                        let _ = mux_proto::write_sing_mux_stream_response(&mut sub, Some("mapping not authorized")).await;
                        return;
                    };
                    let Ok(addrs) = resolve_socket_addrs(&host, port as i64).await else {
                        let _ = mux_proto::write_sing_mux_stream_response(&mut sub, Some("dns failed")).await;
                        return;
                    };
                    let Ok(Ok(target_stream)) = tokio::time::timeout(
                        Duration::from_secs(8),
                        TcpStream::connect(addrs.as_slice()),
                    )
                    .await
                    else {
                        let _ = mux_proto::write_sing_mux_stream_response(&mut sub, Some("connect failed")).await;
                        return;
                    };
                    configure_tcp_stream(&target_stream);
                    if mux_proto::write_sing_mux_stream_response(&mut sub, None)
                        .await
                        .is_err()
                    {
                        return;
                    }
                    relay_raw_streams_client(target_stream, sub, s_sub, m.id).await;
                });
            }) => {}
        }
    });
}

fn handle_client_frame_open(
    id: u32,
    payload: Vec<u8>,
    binding: &Binding,
    shared: &Arc<ClientSharedTable>,
    sender: &SessionSender,
    streams_map: &Arc<Mutex<HashMap<u32, mpsc::Sender<(u8, Vec<u8>)>>>>,
) {
    if payload.len() < 3 {
        sender.send_ctrl_bg(FRAME_RESET, id, Vec::new());
        return;
    }
    let port = u16::from_be_bytes([payload[0], payload[1]]) as i64;
    let Ok(raw_meta) = String::from_utf8(payload[2..].to_vec()) else {
        sender.send_ctrl_bg(FRAME_RESET, id, Vec::new());
        return;
    };
    let mut parts = raw_meta.split('\0');
    let host = parts.next().unwrap_or("").to_string();
    let req_net = parts.next().unwrap_or("tcp");
    let req_mux = parts.next().unwrap_or("");
    let has_meta = raw_meta.contains('\0');

    let Some((_matched_m, map_lim)) =
        shared.find_frame_open(&binding.id, &host, port, has_meta, req_net, req_mux)
    else {
        sender.send_ctrl_bg(FRAME_RESET, id, Vec::new());
        return;
    };

    let (stx, mut srx) = mpsc::channel::<(u8, Vec<u8>)>(STREAM_CHAN_CAP);
    streams_map.lock().unwrap().insert(id, stx);
    let sender_back = sender.clone();
    let streams_done = streams_map.clone();

    if req_net == "udp" {
        tokio::spawn(async move {
            let Ok(target_sa) = resolve_socket_addr(&host, port).await else {
                streams_done.lock().unwrap().remove(&id);
                sender_back.send_ctrl_bg(FRAME_RESET, id, Vec::new());
                return;
            };
            let Ok(udp_sock) = bind_client_udp_ephemeral(target_sa) else {
                streams_done.lock().unwrap().remove(&id);
                sender_back.send_ctrl_bg(FRAME_RESET, id, Vec::new());
                return;
            };
            let udp_arc = Arc::new(udp_sock);
            let udp_recv = udp_arc.clone();
            let sender_read = sender_back.clone();
            let lim_read = map_lim;
            let xudp_sid_shared = Arc::new(std::sync::atomic::AtomicU16::new(0));
            let xudp_sid_reply = xudp_sid_shared.clone();
            let read_target = tokio::spawn(async move {
                let mut buf = vec![0u8; 65535];
                while let Ok(Ok(n)) =
                    tokio::time::timeout(Duration::from_secs(30), udp_recv.recv(&mut buf)).await
                {
                    lim_read.wait(n).await;
                    let sid = xudp_sid_reply.load(Ordering::Relaxed);
                    let xudp = mux_proto::encode_xudp_keep(sid, &buf[..n]);
                    if xudp.len() > MAX_PAYLOAD {
                        continue;
                    }
                    if sender_read.send_data(FRAME_DATA, id, xudp).await.is_err() {
                        break;
                    }
                }
            });
            while let Ok(Some((k, data))) =
                tokio::time::timeout(Duration::from_secs(60), srx.recv()).await
            {
                match k {
                    FRAME_DATA => {
                        let Ok(dec) = mux_proto::decode_xudp_packet(&data) else {
                            break;
                        };
                        xudp_sid_shared.store(dec.session_id, Ordering::Relaxed);
                        if dec.status == mux_proto::XUDP_STATUS_END {
                            break;
                        }
                        if let Some((ref req_h, req_p)) = dec.target {
                            if req_h != &host || req_p as i64 != port {
                                break;
                            }
                        }
                        if !dec.payload.is_empty() && udp_arc.send(dec.payload).await.is_err() {
                            break;
                        }
                    }
                    _ => break,
                }
            }
            read_target.abort();
            streams_done.lock().unwrap().remove(&id);
            sender_back.send_ctrl_bg(FRAME_RESET, id, Vec::new());
        });
    } else {
        tokio::spawn(async move {
            let Ok(target_addrs) = resolve_socket_addrs(&host, port).await else {
                streams_done.lock().unwrap().remove(&id);
                sender_back.send_ctrl_bg(FRAME_RESET, id, Vec::new());
                return;
            };
            let Ok(Ok(target_stream)) =
                tokio::time::timeout(
                    Duration::from_secs(8),
                    TcpStream::connect(target_addrs.as_slice()),
                )
                .await
            else {
                streams_done.lock().unwrap().remove(&id);
                sender_back.send_ctrl_bg(FRAME_RESET, id, Vec::new());
                return;
            };
            configure_tcp_stream(&target_stream);
            let (mut tr, mut tw) = target_stream.into_split();
            let sender_read = sender_back.clone();
            let lim_read = map_lim;
            let last_active_ms = Arc::new(AtomicU64::new(mono_now_ms()));
            let target_eof = Arc::new(AtomicBool::new(false));
            let rt_active = last_active_ms.clone();
            let rt_target_eof = target_eof.clone();
            let mut read_target = tokio::spawn(async move {
                let mut buf = vec![0u8; OPTIMAL_DATA_CHUNK];
                loop {
                    let read_cap = lim_read.read_size(buf.len());
                    match tokio::time::timeout(Duration::from_secs(15), tr.read(&mut buf[..read_cap])).await {
                        Ok(Ok(0)) => {
                            rt_target_eof.store(true, Ordering::Relaxed);
                            let _ = sender_read.send_data(FRAME_HALF, id, Vec::new()).await;
                            break;
                        }
                        Ok(Ok(n)) => {
                            rt_active.store(mono_now_ms(), Ordering::Relaxed);
                            lim_read.wait(n).await;
                            if sender_read
                                .send_data(FRAME_DATA, id, buf[..n].to_vec())
                                .await
                                .is_err()
                            {
                                break;
                            }
                        }
                        Ok(Err(_)) => {
                            sender_read.send_ctrl_bg(FRAME_RESET, id, Vec::new());
                            break;
                        }
                        Err(_) => {
                            if mono_now_ms().saturating_sub(rt_active.load(Ordering::Relaxed))
                                >= STREAM_OPEN_IDLE_MS
                            {
                                sender_read.send_ctrl_bg(FRAME_RESET, id, Vec::new());
                                break;
                            }
                        }
                    }
                }
            });
            let mut peer_reset = false;
            let mut half_closed = false;
            loop {
                match tokio::time::timeout(Duration::from_secs(15), srx.recv()).await {
                    Ok(Some((k, data))) => match k {
                        FRAME_DATA => {
                            last_active_ms.store(mono_now_ms(), Ordering::Relaxed);
                            if tokio::time::timeout(
                                STREAM_SOCKET_WRITE_TIMEOUT,
                                tw.write_all(&data),
                            )
                            .await
                            .map_or(true, |r| r.is_err())
                            {
                                break;
                            }
                        }
                        FRAME_HALF => {
                            half_closed = true;
                            let _ = tw.shutdown().await;
                            break;
                        }
                        FRAME_RESET => {
                            peer_reset = true;
                            break;
                        }
                        _ => break,
                    },
                    Ok(None) => break,
                    Err(_) => {
                        let idle_limit = if target_eof.load(Ordering::Relaxed) {
                            STREAM_HALF_CLOSE_IDLE_MS
                        } else {
                            STREAM_OPEN_IDLE_MS
                        };
                        if mono_now_ms().saturating_sub(last_active_ms.load(Ordering::Relaxed))
                            >= idle_limit
                        {
                            break;
                        }
                    }
                }
            }
            if half_closed && !peer_reset {
                tokio::select! {
                    _ = &mut read_target => {}
                    _ = async {
                        while let Some((k, _)) = srx.recv().await {
                            if k == FRAME_RESET {
                                break;
                            }
                        }
                    } => {
                        peer_reset = true;
                        read_target.abort();
                    }
                }
            } else {
                read_target.abort();
            }
            drop(srx);
            streams_done.lock().unwrap().remove(&id);
            if !peer_reset && !half_closed {
                sender_back.send_ctrl_bg(FRAME_RESET, id, Vec::new());
            }
        });
    }
}

struct RuntimeState {
    local: LocalTLS,
    instance: Option<RunningInstance>,
    good: Option<Snapshot>,
    good_local: LocalTLS,
    document: Vec<u8>,
    revision: i64,
    high_water: i64,
    closed: bool,
}

pub struct Runtime {
    state: Mutex<RuntimeState>,
    traffic: Arc<Traffic>,
    state_notify: Arc<tokio::sync::Notify>,
    logger: Mutex<TunnelLogger>,
}

impl Runtime {
    pub fn new(local: LocalTLS) -> Self {
        Self {
            state: Mutex::new(RuntimeState {
                local,
                instance: None,
                good: None,
                good_local: LocalTLS::default(),
                document: Vec::new(),
                revision: -1,
                high_water: -1,
                closed: false,
            }),
            traffic: Arc::new(Traffic::new()),
            state_notify: Arc::new(tokio::sync::Notify::new()),
            logger: Mutex::new(None),
        }
    }

    pub fn set_logger(&self, ring: Arc<Ring>, node_id: String, role: String) {
        *self.logger.lock().unwrap() = Some((ring, node_id, role));
    }

    pub fn traffic(&self) -> Arc<Traffic> {
        self.traffic.clone()
    }

    pub async fn state_notified(&self) {
        self.state_notify.notified().await;
    }

    pub fn linked_bindings(&self) -> Vec<String> {
        let g = self.state.lock().unwrap();
        if let Some(ref inst) = g.instance {
            let mut ids: Vec<String> = inst.linked.lock().unwrap().iter().cloned().collect();
            ids.sort();
            ids
        } else {
            Vec::new()
        }
    }

    pub fn revision(&self) -> i64 {
        self.state.lock().unwrap().revision
    }

    /// Mapping ids whose listener is currently not bound (isolated bind failures), sorted.
    pub fn failed_mappings(&self) -> Vec<String> {
        let g = self.state.lock().unwrap();
        let mut ids: Vec<String> = g
            .instance
            .as_ref()
            .map(|inst| inst.server.failed_mappings.keys().cloned().collect())
            .unwrap_or_default();
        ids.sort();
        ids
    }

    /// Re-attempt binding isolated failed mappings against the last good snapshot.
    /// Returns true when at least one previously failed mapping is now listening.
    pub fn retry_failed_mappings(&self) -> bool {
        let mut g = self.state.lock().unwrap();
        if g.closed {
            return false;
        }
        let Some(good) = g.good.clone() else {
            return false;
        };
        let good_local = g.good_local.clone();
        let logger = self.logger.lock().unwrap().clone();
        let traffic = self.traffic.clone();
        let notify = self.state_notify.clone();
        let Some(inst) = g.instance.as_mut() else {
            return false;
        };
        let before = inst.server.failed_mappings.len();
        if before == 0 {
            return false;
        }
        let _ = reconcile_instance(inst, &good, &good_local, traffic, notify, logger);
        let recovered = inst.server.failed_mappings.len() < before;
        if recovered {
            self.state_notify.notify_waiters();
        }
        recovered
    }

    pub fn close(&self) -> Result<(), String> {
        let mut g = self.state.lock().unwrap();
        g.closed = true;
        g.revision = -1;
        if let Some(mut inst) = g.instance.take() {
            inst.stop();
        }
        Ok(())
    }

    pub fn apply(&self, s: Snapshot) -> Result<(), String> {
        let mut g = self.state.lock().unwrap();
        if g.closed {
            return Err("tunnel runtime is closed".to_string());
        }
        if s.revision < g.high_water {
            return Err(format!(
                "stale revision {} (last successful {})",
                s.revision, g.high_water
            ));
        }
        let effective = s.node.tunnel.merge(&g.local);
        let document = build(&s, &effective)?;
        let same = g
            .good
            .as_ref()
            .map(|good| same_configuration(good, &s) && g.good_local == effective)
            .unwrap_or(false);
        if s.revision == g.high_water && !same {
            return Err("revision reused with different configuration".to_string());
        }
        if g.instance.is_some() && same && document == g.document {
            g.revision = s.revision;
            g.high_water = s.revision;
            return Ok(());
        }
        let old_revision = g.revision;
        let logger = self.logger.lock().unwrap().clone();
        self.traffic
            .prepare_active(&s.mappings, s.node.role == "server");

        let mut inst = match g.instance.take() {
            Some(existing) if existing.role == s.node.role => existing,
            Some(mut existing) => {
                existing.stop();
                RunningInstance::new(&s.node.role)
            }
            None => RunningInstance::new(&s.node.role),
        };

        match reconcile_instance(
            &mut inst,
            &s,
            &effective,
            self.traffic.clone(),
            self.state_notify.clone(),
            logger.clone(),
        ) {
            Ok(()) => {
                self.traffic
                    .set_active(&s.mappings, s.node.role == "server");
                g.instance = Some(inst);
                g.good = Some(s.clone());
                g.good_local = effective;
                g.document = document;
                g.revision = s.revision;
                g.high_water = s.revision;
                self.state_notify.notify_waiters();
                Ok(())
            }
            Err(err) => {
                if idle_snapshot(&s) {
                    inst.stop();
                    self.traffic.set_active(&[], false);
                    return Err(format!("stop listeners: {}", err));
                }
                if let Some(good) = g.good.clone() {
                    let good_local = g.good_local.clone();
                    match reconcile_instance(
                        &mut inst,
                        &good,
                        &good_local,
                        self.traffic.clone(),
                        self.state_notify.clone(),
                        logger,
                    ) {
                        Ok(()) => {
                            self.traffic
                                .set_active(&good.mappings, good.node.role == "server");
                            g.instance = Some(inst);
                            g.revision = if old_revision < 0 {
                                g.high_water
                            } else {
                                old_revision
                            };
                            return Err(format!(
                                "start failed (restored revision {}): {}",
                                g.revision, err
                            ));
                        }
                        Err(rollback_err) => {
                            inst.stop();
                            self.traffic.set_active(&[], false);
                            return Err(format!(
                                "start failed: {}; rollback failed: {}",
                                err, rollback_err
                            ));
                        }
                    }
                }
                inst.stop();
                self.traffic.set_active(&[], false);
                Err(format!("start tunnel: {}", err))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Reality, XHTTP};

    fn test_session() -> (
        SessionHandle,
        (
            mpsc::Receiver<(u8, u32, Vec<u8>)>,
            mpsc::Receiver<(u8, u32, Vec<u8>)>,
        ),
    ) {
        let (ctrl_tx, ctrl_rx) = mpsc::channel(4);
        let (data_tx, data_rx) = mpsc::channel(4);
        let (h, _kill_rx) =
            SessionHandle::new(ctrl_tx, data_tx, Arc::new(Mutex::new(HashMap::new())));
        (h, (ctrl_rx, data_rx))
    }

    #[test]
    fn test_session_cleanup_releases_streams_and_handles() {
        let sessions: SessionMap = Arc::new(Mutex::new(HashMap::new()));
        let (old, old_rx) = test_session();
        let (cur, _cur_rx) = test_session();
        sessions
            .lock()
            .unwrap()
            .insert("b".to_string(), vec![old.clone(), cur.clone()]);

        let (id, _rx) = cur.open_stream().unwrap();
        cur.close_stream(id);
        assert!(cur.streams.lock().unwrap().is_empty());

        // A dead writer must never be picked for new mapping connections.
        drop(_cur_rx);
        let picked = pick_session(&sessions, "b").unwrap();
        assert!(Arc::ptr_eq(&picked.streams, &old.streams));

        let (_id, mut stream_rx) = old.open_stream().unwrap();
        // Removing the last live session also prunes the closed one.
        assert!(remove_session(&sessions, "b", &old));
        assert!(old.streams.lock().unwrap().is_empty());
        assert!(matches!(
            stream_rx.try_recv(),
            Err(mpsc::error::TryRecvError::Disconnected)
        ));
        drop(old_rx);
        assert!(sessions.lock().unwrap().get("b").is_none());
        assert!(pick_session(&sessions, "b").is_none());
    }

    #[test]
    fn test_xhttp_effective_mode_auto_matrix() {
        let mut x = XHTTP {
            path: "/veilink/".to_string(),
            mode: "auto".to_string(),
            ..Default::default()
        };
        assert_eq!(xhttp_effective_mode(&x, false), "packet-up");
        assert_eq!(xhttp_effective_mode(&x, true), "stream-one");
        x.download_endpoint_id = "ep-down".to_string();
        assert_eq!(xhttp_effective_mode(&x, true), "stream-up");
    }

    #[test]
    fn test_xhttp_auto_with_reality_validates() {
        let (priv_k, pub_k) = generate_x25519().unwrap();
        let local = LocalTLS {
            protocol: "vless".to_string(),
            transport_security: "tls".to_string(),
            reality: Reality {
                dest: "example.com:443".to_string(),
                private_key: priv_k,
                public_key: pub_k,
                short_id: "0102030405060708".to_string(),
                server_names: "example.com".to_string(),
                ..Default::default()
            },
            xhttp: XHTTP {
                path: "/veilink/".to_string(),
                mode: "auto".to_string(),
                tls: false,
                ..Default::default()
            },
            ..Default::default()
        };
        assert!(check_bootstrap("server", &local).is_ok());
    }

    fn reserve_free_tcp_port() -> i64 {
        let ln = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        ln.local_addr().unwrap().port() as i64
    }

    fn reserve_free_udp_port() -> i64 {
        let sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        sock.local_addr().unwrap().port() as i64
    }

    fn generate_test_cert(domain: &str) -> (String, String, String) {
        let mut ca_params = rcgen::CertificateParams::new(vec!["Veilink Test Root CA".to_string()]).unwrap();
        ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        ca_params.key_usages = vec![
            rcgen::KeyUsagePurpose::KeyCertSign,
            rcgen::KeyUsagePurpose::CrlSign,
        ];
        let ca_kp = rcgen::KeyPair::generate().unwrap();
        let ca_cert = ca_params.self_signed(&ca_kp).unwrap();

        let mut ee_params = rcgen::CertificateParams::new(vec![
            domain.to_string(),
            "localhost".to_string(),
            "127.0.0.1".to_string(),
        ])
        .unwrap();
        ee_params.is_ca = rcgen::IsCa::NoCa;
        ee_params.extended_key_usages = vec![
            rcgen::ExtendedKeyUsagePurpose::ServerAuth,
            rcgen::ExtendedKeyUsagePurpose::ClientAuth,
        ];
        let ee_kp = rcgen::KeyPair::generate().unwrap();
        let ee_cert = ee_params.signed_by(&ee_kp, &ca_cert, &ca_kp).unwrap();
        (ca_cert.pem(), ee_cert.pem(), ee_kp.serialize_pem())
    }

    #[derive(Clone)]
    struct MatrixMappingSpec {
        name: &'static str,
        network: &'static str,
        mux: bool,
        mux_type: &'static str,
    }

    fn all_mapping_specs() -> Vec<MatrixMappingSpec> {
        vec![
            MatrixMappingSpec {
                name: "off",
                network: "tcp",
                mux: false,
                mux_type: "",
            },
            MatrixMappingSpec {
                name: "smux",
                network: "tcp",
                mux: true,
                mux_type: "smux",
            },
            MatrixMappingSpec {
                name: "yamux",
                network: "tcp",
                mux: true,
                mux_type: "yamux",
            },
            MatrixMappingSpec {
                name: "h2mux",
                network: "tcp",
                mux: true,
                mux_type: "h2mux",
            },
            MatrixMappingSpec {
                name: "udp",
                network: "udp",
                mux: false,
                mux_type: "",
            },
        ]
    }

    async fn run_matrix_case(
        transport_name: &str,
        mut server_local: LocalTLS,
        mspec: &MatrixMappingSpec,
    ) {
        let domain = "edge.matrix.example.com";
        let transport_port = if server_local.hysteria2.enabled()
            || (server_local.xhttp.enabled() && server_local.xhttp.http_version.trim() == "3")
        {
            reserve_free_udp_port()
        } else {
            reserve_free_tcp_port()
        };
        server_local.listen_host = "127.0.0.1".to_string();
        server_local.listen_port = transport_port;

        let (target_port, _echo_guard) = if mspec.network == "udp" {
            let sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let port = sock.local_addr().unwrap().port() as i64;
            let handle = tokio::spawn(async move {
                let mut buf = vec![0u8; 65535];
                while let Ok((n, peer)) = sock.recv_from(&mut buf).await {
                    let _ = sock.send_to(&buf[..n], peer).await;
                }
            });
            (port, handle)
        } else {
            let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = ln.local_addr().unwrap().port() as i64;
            let handle = tokio::spawn(async move {
                while let Ok((mut s, _)) = ln.accept().await {
                    tokio::spawn(async move {
                        let (mut r, mut w) = s.split();
                        let _ = tokio::io::copy(&mut r, &mut w).await;
                        let _ = w.shutdown().await;
                    });
                }
            });
            (port, handle)
        };

        let listen_port = if mspec.network == "udp" {
            reserve_free_udp_port()
        } else {
            reserve_free_tcp_port()
        };

        let srv_node_for_server = Node {
            id: "srv-1".to_string(),
            name: "srv-1".to_string(),
            role: "server".to_string(),
            address: "127.0.0.1".to_string(),
            port: transport_port,
            connect_endpoints: vec![ConnectEndpoint {
                id: "ep-1".to_string(),
                name: "primary".to_string(),
                host: "127.0.0.1".to_string(),
                port: transport_port,
                enabled: true,
            }],
            tunnel: server_local.clone(),
            ..Default::default()
        };
        let client_template = derive_client_tunnel(&LocalTLS::default(), &server_local, &srv_node_for_server)
            .unwrap_or_else(|e| panic!("{}/{}: derive_client_tunnel failed: {}", transport_name, mspec.name, e));
        let mut srv_node_for_client = srv_node_for_server.clone();
        srv_node_for_client.tunnel = client_template;

        let cli_node = Node {
            id: "cli-1".to_string(),
            name: "cli-1".to_string(),
            role: "client".to_string(),
            address: "127.0.0.1".to_string(),
            port: 19001,
            ..Default::default()
        };
        let binding = Binding {
            id: "bind-1".to_string(),
            server_id: "srv-1".to_string(),
            client_id: "cli-1".to_string(),
            uuid: "550e8400-e29b-41d4-a716-446655440000".to_string(),
            domain: domain.to_string(),
            ..Default::default()
        };
        let mapping = Mapping {
            id: "map-1".to_string(),
            name: format!("{}-{}", transport_name, mspec.name),
            binding_id: "bind-1".to_string(),
            server_id: "srv-1".to_string(),
            client_id: "cli-1".to_string(),
            listen_host: "127.0.0.1".to_string(),
            listen_port,
            target_host: "127.0.0.1".to_string(),
            target_port,
            network: mspec.network.to_string(),
            pool: 2,
            mux: mspec.mux,
            mux_type: mspec.mux_type.to_string(),
            enabled: true,
            ..Default::default()
        };

        let srv_snap = Snapshot {
            revision: 1,
            node: srv_node_for_server,
            nodes: vec![],
            bindings: vec![binding.clone()],
            mappings: vec![mapping.clone()],
        };
        let cli_snap = Snapshot {
            revision: 1,
            node: cli_node,
            nodes: vec![srv_node_for_client],
            bindings: vec![binding],
            mappings: vec![mapping],
        };

        let srv_rt = Runtime::new(server_local);
        srv_rt
            .apply(srv_snap)
            .unwrap_or_else(|e| panic!("{}/{}: srv apply failed: {}", transport_name, mspec.name, e));

        let cli_rt = Runtime::new(LocalTLS::default());
        cli_rt
            .apply(cli_snap)
            .unwrap_or_else(|e| panic!("{}/{}: cli apply failed: {}", transport_name, mspec.name, e));

        let mut ready = false;
        for _ in 0..80 {
            if srv_rt.linked_bindings().contains(&"bind-1".to_string())
                && cli_rt.linked_bindings().contains(&"bind-1".to_string())
            {
                ready = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(
            ready,
            "{}/{}: tunnel did not become linked within timeout",
            transport_name, mspec.name
        );

        let mut join_set = Vec::new();
        for peer_idx in 0..3usize {
            let tname = transport_name.to_string();
            let mname = mspec.name.to_string();
            let is_udp = mspec.network == "udp";
            join_set.push(tokio::spawn(async move {
                if is_udp {
                    let sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
                    sock.connect(format!("127.0.0.1:{}", listen_port))
                        .await
                        .unwrap();
                    let mut payload = vec![0u8; 1024];
                    for (i, b) in payload.iter_mut().enumerate() {
                        *b = ((i + peer_idx * 31) & 0xff) as u8;
                    }
                    sock.send(&payload).await.unwrap();
                    let mut recv_buf = vec![0u8; 2048];
                    let n = tokio::time::timeout(Duration::from_secs(5), sock.recv(&mut recv_buf))
                        .await
                        .unwrap_or_else(|_| panic!("{}/{}: peer {} udp recv timeout", tname, mname, peer_idx))
                        .unwrap();
                    assert_eq!(&recv_buf[..n], payload.as_slice(), "{}/{}: udp payload mismatch", tname, mname);
                } else {
                    let mut conn = TcpStream::connect(format!("127.0.0.1:{}", listen_port))
                        .await
                        .unwrap();
                    let mut payload = vec![0u8; 64 * 1024];
                    for (i, b) in payload.iter_mut().enumerate() {
                        *b = ((i * 7 + peer_idx * 17) & 0xff) as u8;
                    }
                    conn.write_all(&payload).await.unwrap();
                    conn.shutdown().await.unwrap();
                    let mut echoed = Vec::with_capacity(payload.len());
                    tokio::time::timeout(Duration::from_secs(8), conn.read_to_end(&mut echoed))
                        .await
                        .unwrap_or_else(|_| panic!("{}/{}: peer {} tcp read timeout", tname, mname, peer_idx))
                        .unwrap();
                    assert_eq!(echoed.len(), payload.len(), "{}/{}: tcp length mismatch", tname, mname);
                    assert_eq!(echoed, payload, "{}/{}: tcp payload mismatch", tname, mname);
                }
            }));
        }
        for j in join_set {
            j.await.unwrap();
        }

        let _ = cli_rt.close();
        let _ = srv_rt.close();
        _echo_guard.abort();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn test_full_protocol_matrix_round_trip() {
        let domain = "edge.matrix.example.com";
        let (ca_pem, cert_pem, key_pem) = generate_test_cert(domain);
        let (x_priv, x_pub) = generate_x25519().unwrap();
        let (_x_dec, _x_enc, pq_dec, _pq_enc) = generate_vless_enc().unwrap();
        let (mldsa_seed, mldsa_verify) = generate_mldsa65().unwrap();

        let reality_base = Reality {
            dest: "127.0.0.1:443".to_string(),
            private_key: x_priv.clone(),
            public_key: x_pub.clone(),
            short_id: "0102030405060708".to_string(),
            server_names: domain.to_string(),
            fingerprint: "chrome".to_string(),
            max_time_diff: "2m".to_string(),
            ..Default::default()
        };

        let mut reality_mldsa = reality_base.clone();
        reality_mldsa.mldsa65_seed = mldsa_seed;
        reality_mldsa.mldsa65_verify = mldsa_verify;

        let transports: Vec<(&str, LocalTLS)> = vec![
            // === Original 15 profiles from protocol_matrix_test.go (15 x 5 = 75 cases) ===
            // 1. tls / enc=false / vision=false
            (
                "tls/enc=false/vision=false",
                LocalTLS {
                    protocol: "vless".to_string(),
                    transport_security: "tls".to_string(),
                    cert_pem: cert_pem.clone(),
                    key_pem: key_pem.clone(),
                    ca_pem: ca_pem.clone(),
                    ..Default::default()
                },
            ),
            // 2. reality / enc=false / vision=false
            (
                "reality/enc=false/vision=false",
                LocalTLS {
                    protocol: "vless".to_string(),
                    transport_security: "tls".to_string(),
                    reality: reality_base.clone(),
                    ..Default::default()
                },
            ),
            // 3. plain / enc=true / vision=false
            (
                "plain/enc=true/vision=false",
                LocalTLS {
                    protocol: "vless".to_string(),
                    transport_security: "plain".to_string(),
                    decryption: pq_dec.clone(),
                    ..Default::default()
                },
            ),
            // 4. hysteria2 / enc=false / vision=false
            (
                "hysteria2/enc=false/vision=false",
                LocalTLS {
                    protocol: "hysteria2".to_string(),
                    transport_security: "tls".to_string(),
                    cert_pem: cert_pem.clone(),
                    key_pem: key_pem.clone(),
                    ca_pem: ca_pem.clone(),
                    hysteria2: Hysteria2 {
                        password: "matrix-hy2-password".to_string(),
                    },
                    ..Default::default()
                },
            ),
            // 5. tls / enc=true / vision=false
            (
                "tls/enc=true/vision=false",
                LocalTLS {
                    protocol: "vless".to_string(),
                    transport_security: "tls".to_string(),
                    cert_pem: cert_pem.clone(),
                    key_pem: key_pem.clone(),
                    ca_pem: ca_pem.clone(),
                    decryption: pq_dec.clone(),
                    ..Default::default()
                },
            ),
            // 6. reality / enc=true / vision=false
            (
                "reality/enc=true/vision=false",
                LocalTLS {
                    protocol: "vless".to_string(),
                    transport_security: "tls".to_string(),
                    decryption: pq_dec.clone(),
                    reality: reality_base.clone(),
                    ..Default::default()
                },
            ),
            // 7. tls / enc=false / vision=true
            (
                "tls/enc=false/vision=true",
                LocalTLS {
                    protocol: "vless".to_string(),
                    transport_security: "tls".to_string(),
                    cert_pem: cert_pem.clone(),
                    key_pem: key_pem.clone(),
                    ca_pem: ca_pem.clone(),
                    flow: FLOW_VISION.to_string(),
                    ..Default::default()
                },
            ),
            // 8. reality / enc=false / vision=true
            (
                "reality/enc=false/vision=true",
                LocalTLS {
                    protocol: "vless".to_string(),
                    transport_security: "tls".to_string(),
                    flow: FLOW_VISION.to_string(),
                    reality: reality_base.clone(),
                    ..Default::default()
                },
            ),
            // 9. tls / enc=true / vision=true
            (
                "tls/enc=true/vision=true",
                LocalTLS {
                    protocol: "vless".to_string(),
                    transport_security: "tls".to_string(),
                    cert_pem: cert_pem.clone(),
                    key_pem: key_pem.clone(),
                    ca_pem: ca_pem.clone(),
                    decryption: pq_dec.clone(),
                    flow: FLOW_VISION.to_string(),
                    ..Default::default()
                },
            ),
            // 10. reality / enc=true / vision=true
            (
                "reality/enc=true/vision=true",
                LocalTLS {
                    protocol: "vless".to_string(),
                    transport_security: "tls".to_string(),
                    decryption: pq_dec.clone(),
                    flow: FLOW_VISION.to_string(),
                    reality: reality_base.clone(),
                    ..Default::default()
                },
            ),
            // 11. xhttp-https / enc=false / vision=false (packet-up)
            (
                "xhttp-https/enc=false/packet-up",
                LocalTLS {
                    protocol: "vless".to_string(),
                    transport_security: "tls".to_string(),
                    cert_pem: cert_pem.clone(),
                    key_pem: key_pem.clone(),
                    ca_pem: ca_pem.clone(),
                    xhttp: XHTTP {
                        path: "/veilink/".to_string(),
                        mode: "packet-up".to_string(),
                        tls: true,
                        ..Default::default()
                    },
                    ..Default::default()
                },
            ),
            // 12. xhttp-https / enc=true / vision=false (packet-up)
            (
                "xhttp-https/enc=true/packet-up",
                LocalTLS {
                    protocol: "vless".to_string(),
                    transport_security: "tls".to_string(),
                    cert_pem: cert_pem.clone(),
                    key_pem: key_pem.clone(),
                    ca_pem: ca_pem.clone(),
                    decryption: pq_dec.clone(),
                    xhttp: XHTTP {
                        path: "/veilink/".to_string(),
                        mode: "packet-up".to_string(),
                        tls: true,
                        ..Default::default()
                    },
                    ..Default::default()
                },
            ),
            // 13. xhttp-http / enc=true / vision=false (packet-up)
            (
                "xhttp-http/enc=true/packet-up",
                LocalTLS {
                    protocol: "vless".to_string(),
                    transport_security: "plain".to_string(),
                    decryption: pq_dec.clone(),
                    xhttp: XHTTP {
                        path: "/veilink/".to_string(),
                        mode: "packet-up".to_string(),
                        tls: false,
                        ..Default::default()
                    },
                    ..Default::default()
                },
            ),
            // 14. xhttp-reality / enc=false / vision=false (packet-up)
            (
                "xhttp-reality/enc=false/packet-up",
                LocalTLS {
                    protocol: "vless".to_string(),
                    transport_security: "tls".to_string(),
                    reality: reality_base.clone(),
                    xhttp: XHTTP {
                        path: "/veilink/".to_string(),
                        mode: "packet-up".to_string(),
                        tls: false,
                        ..Default::default()
                    },
                    ..Default::default()
                },
            ),
            // 15. xhttp-reality / enc=true / vision=false (packet-up)
            (
                "xhttp-reality/enc=true/packet-up",
                LocalTLS {
                    protocol: "vless".to_string(),
                    transport_security: "tls".to_string(),
                    decryption: pq_dec.clone(),
                    reality: reality_base.clone(),
                    xhttp: XHTTP {
                        path: "/veilink/".to_string(),
                        mode: "packet-up".to_string(),
                        tls: false,
                        ..Default::default()
                    },
                    ..Default::default()
                },
            ),
            // === Extended XHTTP modes (stream-one, stream-up, auto, dual-endpoint) & REALITY ML-DSA-65 ===
            (
                "xhttp-https-stream-one",
                LocalTLS {
                    protocol: "vless".to_string(),
                    transport_security: "tls".to_string(),
                    cert_pem: cert_pem.clone(),
                    key_pem: key_pem.clone(),
                    ca_pem: ca_pem.clone(),
                    xhttp: XHTTP {
                        path: "/veilink/".to_string(),
                        mode: "stream-one".to_string(),
                        tls: true,
                        ..Default::default()
                    },
                    ..Default::default()
                },
            ),
            (
                "xhttp-https-stream-up",
                LocalTLS {
                    protocol: "vless".to_string(),
                    transport_security: "tls".to_string(),
                    cert_pem: cert_pem.clone(),
                    key_pem: key_pem.clone(),
                    ca_pem: ca_pem.clone(),
                    xhttp: XHTTP {
                        path: "/veilink/".to_string(),
                        mode: "stream-up".to_string(),
                        tls: true,
                        ..Default::default()
                    },
                    ..Default::default()
                },
            ),
            (
                "xhttp-reality-stream-one",
                LocalTLS {
                    protocol: "vless".to_string(),
                    transport_security: "tls".to_string(),
                    reality: reality_base.clone(),
                    xhttp: XHTTP {
                        path: "/veilink/".to_string(),
                        mode: "stream-one".to_string(),
                        tls: false,
                        ..Default::default()
                    },
                    ..Default::default()
                },
            ),
            (
                "xhttp-reality-stream-up",
                LocalTLS {
                    protocol: "vless".to_string(),
                    transport_security: "tls".to_string(),
                    reality: reality_base.clone(),
                    xhttp: XHTTP {
                        path: "/veilink/".to_string(),
                        mode: "stream-up".to_string(),
                        tls: false,
                        ..Default::default()
                    },
                    ..Default::default()
                },
            ),
            (
                "xhttp-http-auto",
                LocalTLS {
                    protocol: "vless".to_string(),
                    transport_security: "plain".to_string(),
                    decryption: pq_dec.clone(),
                    xhttp: XHTTP {
                        path: "/veilink/".to_string(),
                        mode: "auto".to_string(),
                        tls: false,
                        ..Default::default()
                    },
                    ..Default::default()
                },
            ),
            (
                "xhttp-https-auto",
                LocalTLS {
                    protocol: "vless".to_string(),
                    transport_security: "tls".to_string(),
                    cert_pem: cert_pem.clone(),
                    key_pem: key_pem.clone(),
                    ca_pem: ca_pem.clone(),
                    xhttp: XHTTP {
                        path: "/veilink/".to_string(),
                        mode: "auto".to_string(),
                        tls: true,
                        ..Default::default()
                    },
                    ..Default::default()
                },
            ),
            (
                "xhttp-reality-auto",
                LocalTLS {
                    protocol: "vless".to_string(),
                    transport_security: "tls".to_string(),
                    reality: reality_base.clone(),
                    xhttp: XHTTP {
                        path: "/veilink/".to_string(),
                        mode: "auto".to_string(),
                        tls: false,
                        ..Default::default()
                    },
                    ..Default::default()
                },
            ),
            (
                "xhttp-https-auto-download-ep",
                LocalTLS {
                    protocol: "vless".to_string(),
                    transport_security: "tls".to_string(),
                    cert_pem: cert_pem.clone(),
                    key_pem: key_pem.clone(),
                    ca_pem: ca_pem.clone(),
                    xhttp: XHTTP {
                        path: "/veilink/".to_string(),
                        mode: "auto".to_string(),
                        tls: true,
                        download_endpoint_id: "ep-1".to_string(),
                        ..Default::default()
                    },
                    ..Default::default()
                },
            ),
            (
                "vless-tcp-reality-mldsa65",
                LocalTLS {
                    protocol: "vless".to_string(),
                    transport_security: "tls".to_string(),
                    reality: reality_mldsa.clone(),
                    ..Default::default()
                },
            ),
            // === Explicit HTTP/2 (h2 + h2c prior-knowledge), RFC 9114 HTTP/3 (QUIC), & full PQ+MLDSA+Vision ===
            (
                "xhttp-h2c-prior-knowledge/enc=true/packet-up",
                LocalTLS {
                    protocol: "vless".to_string(),
                    transport_security: "plain".to_string(),
                    decryption: pq_dec.clone(),
                    xhttp: XHTTP {
                        path: "/veilink/".to_string(),
                        mode: "packet-up".to_string(),
                        tls: false,
                        http_version: "2".to_string(),
                        ..Default::default()
                    },
                    ..Default::default()
                },
            ),
            (
                "xhttp-https-h2/enc=false/packet-up",
                LocalTLS {
                    protocol: "vless".to_string(),
                    transport_security: "tls".to_string(),
                    cert_pem: cert_pem.clone(),
                    key_pem: key_pem.clone(),
                    ca_pem: ca_pem.clone(),
                    xhttp: XHTTP {
                        path: "/veilink/".to_string(),
                        mode: "packet-up".to_string(),
                        tls: true,
                        http_version: "2".to_string(),
                        ..Default::default()
                    },
                    ..Default::default()
                },
            ),
            (
                "xhttp-reality-h2/enc=true/packet-up",
                LocalTLS {
                    protocol: "vless".to_string(),
                    transport_security: "tls".to_string(),
                    decryption: pq_dec.clone(),
                    reality: reality_base.clone(),
                    xhttp: XHTTP {
                        path: "/veilink/".to_string(),
                        mode: "packet-up".to_string(),
                        tls: false,
                        http_version: "2".to_string(),
                        ..Default::default()
                    },
                    ..Default::default()
                },
            ),
            (
                "xhttp-h3-quic/enc=false/packet-up",
                LocalTLS {
                    protocol: "vless".to_string(),
                    transport_security: "tls".to_string(),
                    cert_pem: cert_pem.clone(),
                    key_pem: key_pem.clone(),
                    ca_pem: ca_pem.clone(),
                    xhttp: XHTTP {
                        path: "/veilink/".to_string(),
                        mode: "packet-up".to_string(),
                        tls: true,
                        http_version: "3".to_string(),
                        ..Default::default()
                    },
                    ..Default::default()
                },
            ),
            (
                "xhttp-h3-quic/enc=false/stream-one",
                LocalTLS {
                    protocol: "vless".to_string(),
                    transport_security: "tls".to_string(),
                    cert_pem: cert_pem.clone(),
                    key_pem: key_pem.clone(),
                    ca_pem: ca_pem.clone(),
                    xhttp: XHTTP {
                        path: "/veilink/".to_string(),
                        mode: "stream-one".to_string(),
                        tls: true,
                        http_version: "3".to_string(),
                        ..Default::default()
                    },
                    ..Default::default()
                },
            ),
            (
                "xhttp-h3-quic/enc=true/stream-up",
                LocalTLS {
                    protocol: "vless".to_string(),
                    transport_security: "tls".to_string(),
                    cert_pem: cert_pem.clone(),
                    key_pem: key_pem.clone(),
                    ca_pem: ca_pem.clone(),
                    decryption: pq_dec.clone(),
                    xhttp: XHTTP {
                        path: "/veilink/".to_string(),
                        mode: "stream-up".to_string(),
                        tls: true,
                        http_version: "3".to_string(),
                        ..Default::default()
                    },
                    ..Default::default()
                },
            ),
            (
                "vless-reality-mldsa65/enc=true/vision=true",
                LocalTLS {
                    protocol: "vless".to_string(),
                    transport_security: "tls".to_string(),
                    decryption: pq_dec.clone(),
                    flow: FLOW_VISION.to_string(),
                    reality: reality_mldsa,
                    ..Default::default()
                },
            ),
        ];

        let mapping_specs = all_mapping_specs();
        for (tname, tcfg) in &transports {
            for mspec in &mapping_specs {
                run_matrix_case(tname, tcfg.clone(), mspec).await;
            }
        }
    }

    #[tokio::test]
    async fn security_hardening_hy2_ca_and_xhttp_limits() {
        // 1. Hysteria2 client without CA must reject self-signed server certificate
        let (_ca_pem, cert_pem, key_pem) = generate_test_cert("localhost");
        let srv_tls = LocalTLS {
            protocol: "hysteria2".into(),
            transport_security: "tls".into(),
            cert_pem,
            key_pem,
            hysteria2: Hysteria2 {
                password: "secret".into(),
            },
            ..Default::default()
        };
        let srv_cfg = hysteria2::build_quic_server_config(&srv_tls).unwrap();
        let std_udp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        std_udp.set_nonblocking(true).unwrap();
        let srv_addr = std_udp.local_addr().unwrap();
        let srv_ep = quinn::Endpoint::new(
            quinn::EndpointConfig::default(),
            Some(srv_cfg),
            std_udp,
            Arc::new(quinn::TokioRuntime),
        )
        .unwrap();
        let srv_task = tokio::spawn(async move {
            if let Some(inc) = srv_ep.accept().await {
                let _ = inc.await;
            }
        });

        // Client with empty ca_pem uses system roots -> must reject untrusted self-signed cert
        let cli_no_ca = LocalTLS {
            protocol: "hysteria2".into(),
            transport_security: "tls".into(),
            hysteria2: Hysteria2 {
                password: "secret".into(),
            },
            ..Default::default()
        };
        let binding = Binding {
            id: "b1".into(),
            server_id: "s1".into(),
            client_id: "c1".into(),
            connect_endpoint_id: String::new(),
            domain: "localhost".into(),
            uuid: "8a5eb68f-5317-4e1a-a673-1284e763fb62".into(),
            ..Default::default()
        };
        let res = hysteria2::hy2_connect(srv_addr, &cli_no_ca, &binding, "localhost").await;
        assert!(
            res.is_err(),
            "Hysteria2 client without CA must reject self-signed server cert"
        );
        srv_task.abort();

        // Invalid non-empty ca_pem with no certificates must return Err
        let bad_ca = LocalTLS {
            ca_pem: "not-a-pem".into(),
            ..Default::default()
        };
        assert!(hysteria2::build_quic_client_config(&bad_ca).is_err());

        // 2. XHTTP SID validation and session cap
        assert!(xhttp::is_valid_xhttp_sid("abc-123_DEF"));
        assert!(!xhttp::is_valid_xhttp_sid(""));
        assert!(!xhttp::is_valid_xhttp_sid("../etc/passwd"));
        assert!(!xhttp::is_valid_xhttp_sid(&"a".repeat(129)));

        // 3. Legacy 4032-byte ML-DSA-65 private key validation requires mldsa65_verify
        let (_, x_pub) = generate_x25519().unwrap();
        let (x_priv, _) = generate_x25519().unwrap();
        let _ = x_pub;
        let (mldsa_seed, mldsa_verify) = generate_mldsa65().unwrap();
        let parsed = model::parse_mldsa65_private(&mldsa_seed).unwrap();
        let legacy_sk_b64 = URL_SAFE_NO_PAD.encode(&parsed.sk_bytes);
        let r_missing_verify = Reality {
            dest: "example.com:443".into(),
            private_key: x_priv.clone(),
            short_id: "01020304".into(),
            mldsa65_seed: legacy_sk_b64.clone(),
            mldsa65_verify: String::new(),
            ..Default::default()
        };
        assert!(check_reality_server(&r_missing_verify, "example.com").is_err());
        let r_with_verify = Reality {
            mldsa65_verify: mldsa_verify,
            ..r_missing_verify
        };
        assert!(check_reality_server(&r_with_verify, "example.com").is_ok());
    }

    #[test]
    fn session_handle_open_stream_skips_zero_and_existing_ids_on_wraparound() {
        let (ctrl_tx, _ctrl_rx) = mpsc::channel(8);
        let (data_tx, _data_rx) = mpsc::channel(8);
        let (handle, _kill_rx) =
            SessionHandle::new(ctrl_tx, data_tx, Arc::new(Mutex::new(HashMap::new())));
        let (id1, _rx1) = handle.open_stream().unwrap();
        assert_eq!(id1, 1);
        assert_eq!(handle.active_streams.load(Ordering::Relaxed), 1);
        // Simulate counter wrap-around back to u32::MAX -> 0 -> 1 (already active) -> 2
        handle.next_id.store(u32::MAX, Ordering::Relaxed);
        let (id_max, _rx_max) = handle.open_stream().unwrap();
        assert_eq!(id_max, u32::MAX);
        let (id_next, _rx_next) = handle.open_stream().unwrap();
        assert_eq!(id_next, 2);
        assert_eq!(handle.active_streams.load(Ordering::Relaxed), 3);
        assert!(handle.streams.lock().unwrap().contains_key(&1));
        handle.close_stream(id1);
        assert_eq!(handle.active_streams.load(Ordering::Relaxed), 2);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn bind_refuses_port_held_by_foreign_reuseport_socket_but_allows_own_rebind() {
        // A foreign SO_REUSEPORT listener (e.g. another veilink process) on the same port
        // must make our first bind fail loudly instead of silently splitting connections.
        let foreign = socket2::Socket::new(
            socket2::Domain::IPV4,
            socket2::Type::STREAM,
            Some(socket2::Protocol::TCP),
        )
        .unwrap();
        foreign.set_reuse_address(true).unwrap();
        foreign.set_reuse_port(true).unwrap();
        foreign.bind(&"127.0.0.1:0".parse::<SocketAddr>().unwrap().into()).unwrap();
        foreign.listen(16).unwrap();
        let port = foreign.local_addr().unwrap().as_socket().unwrap().port();
        let err = bind_tcp_with_retry(&format!("127.0.0.1:{port}")).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::AddrInUse);
        drop(foreign);

        // Once this process owns the address, hot re-binds on the same port stay allowed.
        let first = bind_tcp_with_retry(&format!("127.0.0.1:{port}")).unwrap();
        let _ = socket2::SockRef::from(&first).shutdown(std::net::Shutdown::Both);
        let second = bind_tcp_with_retry(&format!("127.0.0.1:{port}"));
        assert!(second.is_ok(), "own rebind must succeed: {:?}", second.err());
        drop(first);

        let foreign_udp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let uport = foreign_udp.local_addr().unwrap().port();
        let uerr = bind_udp_with_retry(&format!("127.0.0.1:{uport}")).unwrap_err();
        assert_eq!(uerr.kind(), std::io::ErrorKind::AddrInUse);
    }

    #[tokio::test]
    async fn mapping_port_conflict_is_isolated_and_retried_without_rolling_back_gateway() {
        let (dec_cfg, _, _, _) = generate_vless_enc().unwrap();
        let tp = reserve_free_tcp_port();
        let free_port = reserve_free_tcp_port();
        // Occupy a port with a plain (non-SO_REUSEPORT) socket so our bind fails on every OS.
        let occupier = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let busy_port = occupier.local_addr().unwrap().port() as i64;

        let local = LocalTLS {
            protocol: "vless".to_string(),
            transport_security: "plain".to_string(),
            decryption: dec_cfg,
            listen_host: "127.0.0.1".to_string(),
            listen_port: tp,
            ..Default::default()
        };
        let srv = Node {
            id: "srv-iso".to_string(),
            name: "srv-iso".to_string(),
            role: "server".to_string(),
            address: "127.0.0.1".to_string(),
            port: tp,
            tunnel: local,
            ..Default::default()
        };
        let bind = Binding {
            id: "bind-iso".to_string(),
            server_id: "srv-iso".to_string(),
            client_id: "cli-iso".to_string(),
            uuid: "550e8400-e29b-41d4-a716-4466554400aa".to_string(),
            domain: "biso.veilink.internal".to_string(),
            ..Default::default()
        };
        let mk = |id: &str, port: i64, limit: &str| Mapping {
            id: id.to_string(),
            name: id.to_string(),
            binding_id: "bind-iso".to_string(),
            server_id: "srv-iso".to_string(),
            client_id: "cli-iso".to_string(),
            pool: 1,
            listen_host: "127.0.0.1".to_string(),
            listen_port: port,
            target_host: "127.0.0.1".to_string(),
            target_port: 9,
            network: "tcp".to_string(),
            enabled: true,
            bandwidth_limit: limit.to_string(),
            ..Default::default()
        };
        let rt = Runtime::new(LocalTLS::default());
        let snap = |rev: i64, limit: &str| Snapshot {
            revision: rev,
            node: srv.clone(),
            nodes: vec![srv.clone()],
            bindings: vec![bind.clone()],
            mappings: vec![mk("map-ok", free_port, limit), mk("map-busy", busy_port, "")],
        };

        // Cold start: the conflicting mapping must not take the whole gateway down.
        rt.apply(snap(1, "")).expect("gateway must start despite one busy mapping port");
        assert_eq!(rt.revision(), 1);
        assert_eq!(rt.failed_mappings(), vec!["map-busy".to_string()]);
        assert!(TcpStream::connect(format!("127.0.0.1:{free_port}")).await.is_ok());

        // Later revisions (e.g. a bandwidth limit change) still apply while the conflict persists.
        rt.apply(snap(2, "10Mbps")).expect("unrelated changes must still apply");
        assert_eq!(rt.revision(), 2);
        {
            let g = rt.state.lock().unwrap();
            let inst = g.instance.as_ref().unwrap();
            assert_eq!(inst.server.mappings["map-ok"].raw_limit, "10Mbps");
        }
        assert!(!rt.retry_failed_mappings());

        // Once the port is released, the retry binds it without a new revision.
        drop(occupier);
        assert!(rt.retry_failed_mappings());
        assert!(rt.failed_mappings().is_empty());
        assert!(TcpStream::connect(format!("127.0.0.1:{busy_port}")).await.is_ok());
        let _ = rt.close();
    }

    #[test]
    fn pick_session_prefers_fresh_and_least_loaded_session() {
        let _ = mono_now_ms();
        let (c_stale, _crx_stale) = mpsc::channel(SESSION_CTRL_CHAN_CAP);
        let (d_stale, _drx_stale) = mpsc::channel(SESSION_DATA_CHAN_CAP);
        let (stale, _k_stale) =
            SessionHandle::new(c_stale, d_stale, Arc::new(Mutex::new(HashMap::new())));
        // Simulate a zombie session whose last RX was 30s ago (> SESSION_FRESH_RX_MS)
        let now = mono_now_ms();
        stale
            .last_rx_ms
            .store(now.saturating_sub(30_000), Ordering::Relaxed);

        let (c_busy, _crx_busy) = mpsc::channel(SESSION_CTRL_CHAN_CAP);
        let (d_busy, _drx_busy) = mpsc::channel(SESSION_DATA_CHAN_CAP);
        let (busy, _k_busy) =
            SessionHandle::new(c_busy, d_busy, Arc::new(Mutex::new(HashMap::new())));
        busy.touch_rx();
        let (_sid1, _srx1) = busy.open_stream().unwrap();
        let (_sid2, _srx2) = busy.open_stream().unwrap();

        let (c_idle, _crx_idle) = mpsc::channel(SESSION_CTRL_CHAN_CAP);
        let (d_idle, _drx_idle) = mpsc::channel(SESSION_DATA_CHAN_CAP);
        let (idle, _k_idle) =
            SessionHandle::new(c_idle, d_idle, Arc::new(Mutex::new(HashMap::new())));
        idle.touch_rx();

        let sessions: SessionMap = Arc::new(Mutex::new(HashMap::new()));
        sessions.lock().unwrap().insert(
            "b1".to_string(),
            vec![stale.clone(), busy.clone(), idle.clone()],
        );

        for _ in 0..6 {
            let picked = pick_session(&sessions, "b1").unwrap();
            assert!(
                Arc::ptr_eq(&picked.streams, &idle.streams),
                "pick_session must skip stale session and prefer idle fresh session over busy session"
            );
        }
    }

    #[test]
    fn reality_client_cfg_always_advertises_alpn_and_180s_default_window() {
        let (priv_k, pub_k) = generate_x25519().unwrap();
        let local = LocalTLS {
            protocol: "vless".to_string(),
            reality: Reality {
                dest: "www.cloudflare.com:443".to_string(),
                private_key: priv_k,
                public_key: pub_k,
                short_id: "01020304".to_string(),
                server_names: "www.cloudflare.com".to_string(),
                max_time_diff: String::new(),
                ..Default::default()
            },
            ..Default::default()
        };
        let cli_cfg = build_reality_client_cfg(&local, "www.cloudflare.com", "tun.local").unwrap();
        assert_eq!(
            cli_cfg.alpn,
            vec!["h2".to_string(), "http/1.1".to_string()],
            "non-XHTTP REALITY ClientHello must advertise browser ALPN"
        );
        let srv_cfg = build_reality_server_cfg(&local).unwrap();
        assert_eq!(srv_cfg.max_time_diff_ms, 180_000);

        let mut local_zero = local.clone();
        local_zero.reality.max_time_diff = "0".to_string();
        let srv_zero = build_reality_server_cfg(&local_zero).unwrap();
        assert_eq!(srv_zero.max_time_diff_ms, 0);
    }

    #[tokio::test]
    async fn session_writer_prioritizes_control_ahead_of_data_and_skips_oversized() {
        let (ctrl_tx, ctrl_rx) = mpsc::channel(SESSION_CTRL_CHAN_CAP);
        let (data_tx, data_rx) = mpsc::channel(SESSION_DATA_CHAN_CAP);
        let (client_io, mut server_io) = tokio::io::duplex(512 * 1024);
        let last_rx_ms = Arc::new(AtomicU64::new(mono_now_ms()));
        let (_stop_tx, stop_rx) = watch::channel(false);
        let (done_tx, _done_rx) = watch::channel(false);

        // Pre-fill data_tx with multiple data frames, an oversized data frame, and a trailing FRAME_HALF
        for idx in 0..8u32 {
            data_tx
                .try_send((FRAME_DATA, 1, vec![idx as u8; 8192]))
                .unwrap();
        }
        data_tx
            .try_send((FRAME_DATA, 99, vec![0xffu8; MAX_PAYLOAD + 100]))
            .unwrap();
        data_tx
            .try_send((FRAME_HALF, 1, Vec::new()))
            .unwrap();

        // Enqueue control frames while data_tx already has 8 frames waiting
        ctrl_tx.try_send((FRAME_PONG, 0, Vec::new())).unwrap();
        ctrl_tx.try_send((FRAME_OPEN, 2, b"\x00\x50127.0.0.1".to_vec())).unwrap();

        let writer = spawn_session_writer(
            Box::new(client_io),
            ctrl_rx,
            data_rx,
            last_rx_ms,
            stop_rx,
            None,
            done_tx,
        );
        drop(ctrl_tx);
        drop(data_tx);

        let mut kinds = Vec::new();
        while let Ok(f) = read_frame(&mut server_io).await {
            kinds.push((f.0, f.1));
        }
        writer.await.unwrap();

        // Control frames must come out ahead of all queued data frames
        assert_eq!(kinds[0], (FRAME_PONG, 0));
        assert_eq!(kinds[1], (FRAME_OPEN, 2));
        // Oversized stream 99 frame must be skipped without killing the session, and FRAME_HALF must be last
        assert!(!kinds.iter().any(|&(_, id)| id == 99));
        assert_eq!(kinds.len(), 2 + 8 + 1);
        assert_eq!(*kinds.last().unwrap(), (FRAME_HALF, 1));
    }

    #[tokio::test]
    async fn demux_multi_stream_isolates_stalled_consumer_and_emits_reset() {
        let (ctrl_tx, mut ctrl_rx) = mpsc::channel(SESSION_CTRL_CHAN_CAP);
        let (data_tx, _data_rx) = mpsc::channel(SESSION_DATA_CHAN_CAP);
        let sender = SessionSender::new(ctrl_tx, data_tx);
        let streams_map: Mutex<HashMap<u32, mpsc::Sender<(u8, Vec<u8>)>>> =
            Mutex::new(HashMap::new());
        let active = AtomicUsize::new(2);

        let (stalled_tx, _stalled_rx) = mpsc::channel(1);
        stalled_tx.try_send((FRAME_DATA, vec![1u8; 16])).unwrap(); // now full!
        let (healthy_tx, mut healthy_rx) = mpsc::channel(8);
        {
            let mut m = streams_map.lock().unwrap();
            m.insert(10, stalled_tx);
            m.insert(20, healthy_tx);
        }

        let t0 = std::time::Instant::now();
        demux_stream_frame(
            FRAME_DATA,
            10,
            vec![2u8; 16],
            &streams_map,
            Some(&active),
            &sender,
        )
        .await;
        let elapsed = t0.elapsed();
        assert!(
            elapsed < Duration::from_millis(1200),
            "multi-stream demux should cap stalled stream wait around 500ms, got {:?}",
            elapsed
        );
        assert!(!streams_map.lock().unwrap().contains_key(&10));
        assert_eq!(active.load(Ordering::Relaxed), 1);

        let reset_msg = ctrl_rx.try_recv().expect("FRAME_RESET must be queued on ctrl_tx");
        assert_eq!(reset_msg.0, FRAME_RESET);
        assert_eq!(reset_msg.1, 10);

        demux_stream_frame(
            FRAME_DATA,
            20,
            b"ok".to_vec(),
            &streams_map,
            Some(&active),
            &sender,
        )
        .await;
        assert_eq!(healthy_rx.recv().await.unwrap(), (FRAME_DATA, b"ok".to_vec()));
    }

    #[test]
    fn pick_session_skips_suspect_unanswered_ping_and_syncs_linked_atomically() {
        let _ = mono_now_ms();
        let (c1, _cr1) = mpsc::channel(SESSION_CTRL_CHAN_CAP);
        let (d1, _dr1) = mpsc::channel(SESSION_DATA_CHAN_CAP);
        let (zombie, _k1) = SessionHandle::new(c1, d1, Arc::new(Mutex::new(HashMap::new())));
        zombie.touch_rx();
        // Simulate session with recent last_rx_ms (< 18s) but an unanswered ping sent 2s ago (> 1.5s)
        zombie.unanswered_pings.store(1, Ordering::Relaxed);
        zombie
            .ping_sent_ms
            .store(mono_now_ms().saturating_sub(2_000), Ordering::Relaxed);

        let (c2, _cr2) = mpsc::channel(SESSION_CTRL_CHAN_CAP);
        let (d2, _dr2) = mpsc::channel(SESSION_DATA_CHAN_CAP);
        let (healthy, _k2) = SessionHandle::new(c2, d2, Arc::new(Mutex::new(HashMap::new())));
        healthy.touch_rx();

        let sessions: SessionMap = Arc::new(Mutex::new(HashMap::new()));
        let linked = Mutex::new(HashSet::from(["b-sync".to_string()]));
        sessions
            .lock()
            .unwrap()
            .insert("b-sync".to_string(), vec![zombie.clone(), healthy.clone()]);

        for _ in 0..8 {
            let picked = pick_session(&sessions, "b-sync").unwrap();
            assert!(
                Arc::ptr_eq(&picked.streams, &healthy.streams),
                "pick_session must bypass session with overdue unanswered ping"
            );
        }

        // Removing `zombie` while `healthy` remains must keep `linked` intact
        let (was_last, unlinked) =
            remove_session_sync_linked(&sessions, Some(&linked), "b-sync", &zombie);
        assert!(!was_last);
        assert!(!unlinked);
        assert!(linked.lock().unwrap().contains("b-sync"));

        // Removing `healthy` removes the last session and atomically clears `linked`
        let (was_last2, unlinked2) =
            remove_session_sync_linked(&sessions, Some(&linked), "b-sync", &healthy);
        assert!(was_last2);
        assert!(unlinked2);
        assert!(!linked.lock().unwrap().contains("b-sync"));
    }

    #[tokio::test]
    async fn vless_reality_vision_encryption_0rtt_auto_recovers_after_server_restart() {
        let (priv_k, pub_k) = generate_x25519().unwrap();
        let (_, _, dec_raw, enc_raw) = generate_vless_enc().unwrap();

        let uuid_str = "550e8400-e29b-41d4-a716-446655440099".to_string();
        let uuid_bytes = parse_uuid(&uuid_str).unwrap();
        let binding = Binding {
            id: "bind-0rtt".to_string(),
            server_id: "srv-1".to_string(),
            client_id: "cli-1".to_string(),
            uuid: uuid_str,
            domain: "tun.internal".to_string(),
            ..Default::default()
        };
        let srv_local = LocalTLS {
            protocol: "vless".to_string(),
            flow: FLOW_VISION.to_string(),
            decryption: dec_raw.clone(),
            reality: Reality {
                dest: "127.0.0.1:9".to_string(),
                private_key: priv_k,
                short_id: "0102030405060708".to_string(),
                server_names: "www.cloudflare.com".to_string(),
                ..Default::default()
            },
            ..Default::default()
        };
        let cli_local = LocalTLS {
            protocol: "vless".to_string(),
            flow: FLOW_VISION.to_string(),
            encryption: enc_raw,
            reality: Reality {
                public_key: pub_k,
                short_id: "0102030405060708".to_string(),
                server_names: "www.cloudflare.com".to_string(),
                fingerprint: "chrome".to_string(),
                ..Default::default()
            },
            ..Default::default()
        };

        let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let listen_addr = ln.local_addr().unwrap();
        let active_dec: Arc<Mutex<Arc<vless_enc::ServerInstance>>> = Arc::new(Mutex::new(
            vless_enc::ServerInstance::from_raw(&dec_raw).unwrap().unwrap(),
        ));
        let active_dec_srv = active_dec.clone();
        let rcfg = build_reality_server_cfg(&srv_local).unwrap();
        let srv_local_c = srv_local.clone();
        let binding_srv = binding.clone();

        let accept_loop = tokio::spawn(async move {
            loop {
                let Ok((tcp, _)) = ln.accept().await else { break };
                let rcfg_c = rcfg.clone();
                let dec_c = active_dec_srv.lock().unwrap().clone();
                let local_c = srv_local_c.clone();
                let b_c = binding_srv.clone();
                tokio::spawn(async move {
                    let Some(mut s) = accept_outer_vision_inner(tcp, &local_c, None, Some(rcfg_c))
                        .await
                        .map(|v| v.into_box_stream())
                    else {
                        return;
                    };
                    s = match dec_c.handshake(s).await {
                        Ok(s) => s,
                        Err(_) => return,
                    };
                    let Ok((u, dom, _, fl)) = read_vless_with_flow(&mut s).await else {
                        return;
                    };
                    if u != parse_uuid(&b_c.uuid).unwrap()
                        || !dom.eq_ignore_ascii_case(&b_c.domain)
                        || fl != FLOW_VISION
                    {
                        return;
                    }
                    if s.write_all(&[0, 0]).await.is_err() || s.flush().await.is_err() {
                        return;
                    }
                    let mut vs = vision::wrap_vision_stream(s, u, false);
                    let Ok((kind, id, payload)) = read_frame(&mut vs).await else {
                        return;
                    };
                    let _ = write_frame(&mut vs, kind, id, &payload).await;
                    let _ = vs.flush().await;
                    let _ = vs.shutdown().await;
                });
            }
        });

        let enc_cli = vless_enc::ClientInstance::from_raw(&cli_local.encryption)
            .unwrap()
            .unwrap();
        let eps = vec![ConnectEndpoint {
            id: "ep1".to_string(),
            host: "127.0.0.1".to_string(),
            port: listen_addr.port() as i64,
            enabled: true,
            ..Default::default()
        }];

        // 1. Initial 1-RTT connection populates client 0-RTT ticket
        {
            let mut cs = dial_client_session_addr(
                listen_addr,
                &eps,
                &cli_local,
                &binding,
                uuid_bytes,
                "www.cloudflare.com",
                Some(enc_cli.clone()),
                mux_proto::PORT_CONTROL,
            )
            .await
            .expect("1-RTT dial should succeed");
            assert!(enc_cli.has_cached_ticket());
            write_frame(&mut cs, FRAME_DATA, 7, b"hello-1rtt")
                .await
                .unwrap();
            cs.flush().await.unwrap();
            let (k, id, data) = read_frame(&mut cs).await.unwrap();
            assert_eq!((k, id, data.as_slice()), (FRAME_DATA, 7, b"hello-1rtt".as_slice()));
        }

        // 2. Subsequent connection uses cached 0-RTT ticket
        {
            let mut cs = dial_client_session_addr(
                listen_addr,
                &eps,
                &cli_local,
                &binding,
                uuid_bytes,
                "www.cloudflare.com",
                Some(enc_cli.clone()),
                mux_proto::PORT_CONTROL,
            )
            .await
            .expect("0-RTT dial should succeed");
            write_frame(&mut cs, FRAME_DATA, 8, b"hello-0rtt")
                .await
                .unwrap();
            cs.flush().await.unwrap();
            let (k, id, data) = read_frame(&mut cs).await.unwrap();
            assert_eq!((k, id, data.as_slice()), (FRAME_DATA, 8, b"hello-0rtt".as_slice()));
        }

        // 3. Simulate server restart wiping server-side 0-RTT tickets; single dial must auto-fallback to 1-RTT
        *active_dec.lock().unwrap() = vless_enc::ServerInstance::from_raw(&dec_raw).unwrap().unwrap();
        assert!(enc_cli.has_cached_ticket());
        {
            let mut cs = dial_client_session_addr(
                listen_addr,
                &eps,
                &cli_local,
                &binding,
                uuid_bytes,
                "www.cloudflare.com",
                Some(enc_cli.clone()),
                mux_proto::PORT_CONTROL,
            )
            .await
            .expect("dial after server restart must transparently fallback from 0-RTT to 1-RTT");
            assert!(
                enc_cli.has_cached_ticket(),
                "1-RTT fallback must refresh cached 0-RTT ticket"
            );
            write_frame(&mut cs, FRAME_DATA, 9, b"recovered!")
                .await
                .unwrap();
            cs.flush().await.unwrap();
            let (k, id, data) = read_frame(&mut cs).await.unwrap();
            assert_eq!((k, id, data.as_slice()), (FRAME_DATA, 9, b"recovered!".as_slice()));
        }

        accept_loop.abort();
    }

    #[tokio::test]
    async fn vision_coalesces_initial_camouflage_flights_and_rejects_mismatched_uuid() {
        let uuid_ok = parse_uuid("550e8400-e29b-41d4-a716-4466554400aa").unwrap();
        let uuid_bad = parse_uuid("550e8400-e29b-41d4-a716-4466554400bb").unwrap();

        // 1. Client initial flight must coalesce VLESS header + Vision long padding (> 900B)
        let mut cli_flight = Vec::new();
        encode_vless_request_into(&mut cli_flight, uuid_ok, "tun.example.com", 0, FLOW_VISION)
            .unwrap();
        let bare_hdr_len = cli_flight.len();
        assert!(bare_hdr_len < 100);
        vision::append_initial_camouflage(&mut cli_flight, &uuid_ok);
        assert!(
            cli_flight.len() >= bare_hdr_len + 21 + 900,
            "Vision client flight must coalesce VLESS header with >=900B initial padding, got {}",
            cli_flight.len()
        );

        // 2. Server initial flight must coalesce [0, 0] + Vision long padding (> 900B)
        let mut srv_flight = vec![0x00, 0x00];
        vision::append_initial_camouflage(&mut srv_flight, &uuid_ok);
        assert!(
            srv_flight.len() >= 2 + 21 + 900,
            "Vision server flight must coalesce [0, 0] with >=900B initial padding, got {}",
            srv_flight.len()
        );

        // 3. VisionStream started after coalesced flight exchanges payload cleanly, and rejects wrong UUID
        let (c_raw, mut s_raw) = tokio::io::duplex(64 * 1024);
        let mut c_box: BoxStream = Box::new(c_raw);
        c_box.write_all(&cli_flight).await.unwrap();
        c_box.flush().await.unwrap();

        let (got_u, got_dom, _, got_fl) = read_vless_with_flow(&mut s_raw).await.unwrap();
        assert_eq!(got_u, uuid_ok);
        assert_eq!(got_dom, "tun.example.com");
        assert_eq!(got_fl, FLOW_VISION);

        let mut s_box: BoxStream = Box::new(s_raw);
        s_box.write_all(&srv_flight).await.unwrap();
        s_box.flush().await.unwrap();
        let mut srv_vs_bad = vision::wrap_vision_stream_started(s_box, uuid_bad);

        let mut resp2 = [0u8; 2];
        c_box.read_exact(&mut resp2).await.unwrap();
        assert_eq!(resp2, [0, 0]);
        let mut cli_vs = vision::wrap_vision_stream_started(c_box, uuid_ok);

        cli_vs.write_all(b"ping").await.unwrap();
        cli_vs.flush().await.unwrap();

        // First Vision frame arrived in cli_flight with uuid_ok while srv_vs_bad expects uuid_bad -> InvalidData
        let mut buf = [0u8; 16];
        let err = srv_vs_bad
            .read(&mut buf)
            .await
            .expect_err("VisionStream must reject frame carrying mismatched user UUID");
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
    }

    #[tokio::test]
    async fn reality_mldsa65_transcript_signature_rejects_mismatched_verify_key() {
        let (x_priv, x_pub) = generate_x25519().unwrap();
        let (seed_a, verify_a) = generate_mldsa65().unwrap();
        let (_seed_b, verify_b) = generate_mldsa65().unwrap();

        let srv_local = LocalTLS {
            protocol: "vless".to_string(),
            reality: Reality {
                dest: "127.0.0.1:9".to_string(),
                private_key: x_priv,
                short_id: "01020304".to_string(),
                server_names: "www.cloudflare.com".to_string(),
                mldsa65_seed: seed_a,
                ..Default::default()
            },
            ..Default::default()
        };
        let srv_cfg = build_reality_server_cfg(&srv_local).unwrap();
        let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = ln.local_addr().unwrap();
        let srv_task = tokio::spawn(async move {
            while let Ok((tcp, _)) = ln.accept().await {
                let c = srv_cfg.clone();
                tokio::spawn(async move {
                    if let Ok(Some(mut s)) = reality::reality_accept(tcp, &c).await {
                        let _ = s.write_all(b"ok").await;
                        let _ = s.flush().await;
                    }
                });
            }
        });

        // Matching mldsa65_verify succeeds
        let mut cli_ok = LocalTLS {
            protocol: "vless".to_string(),
            reality: Reality {
                public_key: x_pub.clone(),
                short_id: "01020304".to_string(),
                server_names: "www.cloudflare.com".to_string(),
                mldsa65_verify: verify_a,
                ..Default::default()
            },
            ..Default::default()
        };
        let cfg_ok = build_reality_client_cfg(&cli_ok, "www.cloudflare.com", "tun.local").unwrap();
        let tcp1 = TcpStream::connect(addr).await.unwrap();
        let mut s1 = reality::reality_connect(tcp1, &cfg_ok)
            .await
            .expect("matching ML-DSA-65 transcript signature must succeed");
        let mut two = [0u8; 2];
        s1.read_exact(&mut two).await.unwrap();
        assert_eq!(&two, b"ok");

        // Mismatched mldsa65_verify must fail verification
        cli_ok.reality.mldsa65_verify = verify_b;
        let cfg_bad = build_reality_client_cfg(&cli_ok, "www.cloudflare.com", "tun.local").unwrap();
        let tcp2 = TcpStream::connect(addr).await.unwrap();
        assert!(
            reality::reality_connect(tcp2, &cfg_bad).await.is_err(),
            "mismatched ML-DSA-65 verify key must fail REALITY Certificate verification"
        );

        srv_task.abort();
    }

    #[tokio::test]
    async fn xhttp_put_method_host_headers_cors_and_post_slicing_round_trip() {
        let gw_domain = "edge.matrix.example.com";
        let custom_host = "cdn.front.example.net";
        let (ca_pem, cert_pem, key_pem) = generate_test_cert(gw_domain);
        let hdrs = model::XHTTPHeaders::parse_raw(br#"{"X-Custom-Route":"alpha-9"}"#).unwrap();

        let mut srv_local = LocalTLS {
            protocol: "vless".to_string(),
            transport_security: "tls".to_string(),
            cert_pem,
            key_pem,
            ca_pem: ca_pem.clone(),
            xhttp: XHTTP {
                path: "/veilink/".to_string(),
                mode: "packet-up".to_string(),
                tls: true,
                http_version: "1.1".to_string(),
                host: custom_host.to_string(),
                headers: hdrs,
                uplink_http_method: "PUT".to_string(),
                max_each_post_bytes: 2048,
                post_bytes_max: 4096,
                min_posts_interval_ms: 1,
                max_posts_interval_ms: 3,
                ..Default::default()
            },
            ..Default::default()
        };

        // Run full end-to-end TCP round-trip while TLS cert SAN is gw_domain != xhttp.host
        let mspec = MatrixMappingSpec {
            name: "smux",
            network: "tcp",
            mux: true,
            mux_type: "smux",
        };
        let transport_port = reserve_free_tcp_port();
        srv_local.listen_host = "127.0.0.1".to_string();
        srv_local.listen_port = transport_port;

        // Also spin up a standalone XHTTP server listener to probe Host/Header 404 & OPTIONS CORS preflight
        let probe_ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let probe_addr = probe_ln.local_addr().unwrap();
        let probe_local = srv_local.clone();
        let probe_tls =
            tokio_rustls::TlsAcceptor::from(build_tls_server_config(&probe_local).unwrap());
        let probe_state = xhttp::XhttpServerState::new();
        let probe_task = tokio::spawn(async move {
            while let Ok((tcp, _)) = probe_ln.accept().await {
                let acc = probe_tls.clone();
                let lc = probe_local.clone();
                let st = probe_state.clone();
                tokio::spawn(async move {
                    if let Ok(tls_s) = acc.accept(tcp).await {
                        xhttp::handle_xhttp_server_conn(Box::new(tls_s), lc, st, |_| {}).await;
                    }
                });
            }
        });

        let cli_tls = tokio_rustls::TlsConnector::from(
            build_tls_client_config_with_sni(
                &LocalTLS {
                    ca_pem,
                    xhttp: XHTTP {
                        path: "/veilink/".to_string(),
                        mode: "packet-up".to_string(),
                        tls: true,
                        http_version: "1.1".to_string(),
                        ..Default::default()
                    },
                    ..Default::default()
                },
                true,
            )
            .unwrap(),
        );

        // 1. Mismatched Host header -> 404
        {
            let tcp = TcpStream::connect(probe_addr).await.unwrap();
            let sni = ServerName::try_from(gw_domain.to_string()).unwrap();
            let mut tls = cli_tls.connect(sni, tcp).await.unwrap();
            tls.write_all(
                b"PUT /veilink/sid1/0 HTTP/1.1\r\nHost: wrong.example.net\r\nX-Custom-Route: alpha-9\r\nContent-Length: 0\r\n\r\n",
            )
            .await
            .unwrap();
            let mut rbuf = [0u8; 256];
            let n = tls.read(&mut rbuf).await.unwrap();
            let head = String::from_utf8_lossy(&rbuf[..n]);
            assert!(head.starts_with("HTTP/1.1 404"), "got: {}", head);
        }

        // 2. Valid Host + custom header + OPTIONS CORS preflight -> 200 with Access-Control-Allow-Methods: PUT
        {
            let tcp = TcpStream::connect(probe_addr).await.unwrap();
            let sni = ServerName::try_from(gw_domain.to_string()).unwrap();
            let mut tls = cli_tls.connect(sni, tcp).await.unwrap();
            let req = format!(
                "OPTIONS /veilink/ HTTP/1.1\r\nHost: {}\r\nX-Custom-Route: alpha-9\r\nOrigin: https://app.example.com\r\nAccess-Control-Request-Method: PUT\r\n\r\n",
                custom_host
            );
            tls.write_all(req.as_bytes()).await.unwrap();
            let mut rbuf = [0u8; 512];
            let n = tls.read(&mut rbuf).await.unwrap();
            let head = String::from_utf8_lossy(&rbuf[..n]);
            assert!(head.starts_with("HTTP/1.1 200"), "got: {}", head);
            assert!(
                head.to_ascii_lowercase()
                    .contains("access-control-allow-methods: put"),
                "got: {}",
                head
            );
        }
        probe_task.abort();

        // 3. Full Runtime round-trip with gw_addr = gw_domain (TLS SAN) while xhttp.host = custom_host
        let echo_ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target_port = echo_ln.local_addr().unwrap().port() as i64;
        let echo_guard = tokio::spawn(async move {
            while let Ok((mut s, _)) = echo_ln.accept().await {
                tokio::spawn(async move {
                    let (mut r, mut w) = s.split();
                    let _ = tokio::io::copy(&mut r, &mut w).await;
                    let _ = w.shutdown().await;
                });
            }
        });
        let listen_port = reserve_free_tcp_port();
        let srv_node = Node {
            id: "srv-put".to_string(),
            name: "srv-put".to_string(),
            role: "server".to_string(),
            address: gw_domain.to_string(),
            port: transport_port,
            connect_endpoints: vec![ConnectEndpoint {
                id: "ep-1".to_string(),
                name: "primary".to_string(),
                host: "127.0.0.1".to_string(),
                port: transport_port,
                enabled: true,
            }],
            tunnel: srv_local.clone(),
            ..Default::default()
        };
        let mut srv_for_cli = srv_node.clone();
        srv_for_cli.tunnel =
            derive_client_tunnel(&LocalTLS::default(), &srv_local, &srv_node).unwrap();
        let binding = Binding {
            id: "bind-put".to_string(),
            server_id: "srv-put".to_string(),
            client_id: "cli-put".to_string(),
            uuid: "550e8400-e29b-41d4-a716-4466554400cc".to_string(),
            domain: gw_domain.to_string(),
            ..Default::default()
        };
        let mapping = Mapping {
            id: "map-put".to_string(),
            name: "put-smux".to_string(),
            binding_id: "bind-put".to_string(),
            server_id: "srv-put".to_string(),
            client_id: "cli-put".to_string(),
            listen_host: "127.0.0.1".to_string(),
            listen_port,
            target_host: "127.0.0.1".to_string(),
            target_port,
            network: mspec.network.to_string(),
            pool: 1,
            mux: mspec.mux,
            mux_type: mspec.mux_type.to_string(),
            enabled: true,
            ..Default::default()
        };

        let srv_rt = Runtime::new(srv_local);
        srv_rt
            .apply(Snapshot {
                revision: 1,
                node: srv_node,
                nodes: vec![],
                bindings: vec![binding.clone()],
                mappings: vec![mapping.clone()],
            })
            .unwrap();
        let cli_rt = Runtime::new(LocalTLS::default());
        cli_rt
            .apply(Snapshot {
                revision: 1,
                node: Node {
                    id: "cli-put".to_string(),
                    role: "client".to_string(),
                    ..Default::default()
                },
                nodes: vec![srv_for_cli],
                bindings: vec![binding],
                mappings: vec![mapping],
            })
            .unwrap();

        for _ in 0..80 {
            if srv_rt.linked_bindings().contains(&"bind-put".to_string())
                && cli_rt.linked_bindings().contains(&"bind-put".to_string())
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let mut conn = TcpStream::connect(format!("127.0.0.1:{}", listen_port))
            .await
            .unwrap();
        let payload = vec![0x5au8; 24 * 1024]; // spans multiple 2048..4096B PUT slices
        conn.write_all(&payload).await.unwrap();
        conn.shutdown().await.unwrap();
        let mut echoed = Vec::new();
        conn.read_to_end(&mut echoed).await.unwrap();
        assert_eq!(echoed, payload);

        let _ = cli_rt.close();
        let _ = srv_rt.close();
        echo_guard.abort();
    }

    #[tokio::test]
    async fn udp_burst_preserves_client_nat_port_without_recreating_stream() {
        let domain = "edge.matrix.example.com";
        let (ca_pem, cert_pem, key_pem) = generate_test_cert(domain);
        let transport_port = reserve_free_tcp_port();
        let listen_port = reserve_free_udp_port();

        let target_sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let target_port = target_sock.local_addr().unwrap().port() as i64;
        let seen_ports: Arc<Mutex<HashSet<u16>>> = Arc::new(Mutex::new(HashSet::new()));
        let seen_c = seen_ports.clone();
        let echo_task = tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            while let Ok((n, peer)) = target_sock.recv_from(&mut buf).await {
                seen_c.lock().unwrap().insert(peer.port());
                let _ = target_sock.send_to(&buf[..n], peer).await;
            }
        });

        let srv_local = LocalTLS {
            protocol: "vless".to_string(),
            transport_security: "tls".to_string(),
            listen_host: "127.0.0.1".to_string(),
            listen_port: transport_port,
            cert_pem,
            key_pem,
            ca_pem,
            ..Default::default()
        };
        let srv_node = Node {
            id: "srv-udp".to_string(),
            role: "server".to_string(),
            address: "127.0.0.1".to_string(),
            port: transport_port,
            connect_endpoints: vec![ConnectEndpoint {
                id: "ep-1".to_string(),
                host: "127.0.0.1".to_string(),
                port: transport_port,
                enabled: true,
                ..Default::default()
            }],
            tunnel: srv_local.clone(),
            ..Default::default()
        };
        let mut srv_for_cli = srv_node.clone();
        srv_for_cli.tunnel =
            derive_client_tunnel(&LocalTLS::default(), &srv_local, &srv_node).unwrap();
        let binding = Binding {
            id: "bind-udp".to_string(),
            server_id: "srv-udp".to_string(),
            client_id: "cli-udp".to_string(),
            uuid: "550e8400-e29b-41d4-a716-4466554400dd".to_string(),
            domain: domain.to_string(),
            ..Default::default()
        };
        let mapping = Mapping {
            id: "map-udp".to_string(),
            name: "udp-burst".to_string(),
            binding_id: "bind-udp".to_string(),
            server_id: "srv-udp".to_string(),
            client_id: "cli-udp".to_string(),
            listen_host: "127.0.0.1".to_string(),
            listen_port,
            target_host: "127.0.0.1".to_string(),
            target_port,
            network: "udp".to_string(),
            pool: 1,
            enabled: true,
            ..Default::default()
        };

        let srv_rt = Runtime::new(srv_local);
        srv_rt
            .apply(Snapshot {
                revision: 1,
                node: srv_node,
                nodes: vec![],
                bindings: vec![binding.clone()],
                mappings: vec![mapping.clone()],
            })
            .unwrap();
        let cli_rt = Runtime::new(LocalTLS::default());
        cli_rt
            .apply(Snapshot {
                revision: 1,
                node: Node {
                    id: "cli-udp".to_string(),
                    role: "client".to_string(),
                    ..Default::default()
                },
                nodes: vec![srv_for_cli],
                bindings: vec![binding],
                mappings: vec![mapping],
            })
            .unwrap();

        for _ in 0..80 {
            if srv_rt.linked_bindings().contains(&"bind-udp".to_string())
                && cli_rt.linked_bindings().contains(&"bind-udp".to_string())
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }

        let cli_sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        cli_sock
            .connect(format!("127.0.0.1:{}", listen_port))
            .await
            .unwrap();

        // Fire 320 UDP datagrams back-to-back (> 256 channel depth) from the same UDP peer
        for seq in 0..320u32 {
            let _ = cli_sock.send(&seq.to_be_bytes()).await;
        }
        let mut rbuf = [0u8; 64];
        let mut got_any = 0usize;
        while let Ok(Ok(_)) =
            tokio::time::timeout(Duration::from_millis(300), cli_sock.recv(&mut rbuf)).await
        {
            got_any += 1;
        }
        assert!(got_any > 0, "expected UDP burst responses");
        assert_eq!(
            seen_ports.lock().unwrap().len(),
            1,
            "UDP burst from one peer must preserve a single client NAT source port"
        );

        let _ = cli_rt.close();
        let _ = srv_rt.close();
        echo_task.abort();
    }

    #[tokio::test]
    async fn hot_apply_isolates_unrelated_mappings_and_bindings_under_active_traffic() {
        let echo_ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target_port = echo_ln.local_addr().unwrap().port() as i64;
        let echo_task = tokio::spawn(async move {
            while let Ok((mut s, _)) = echo_ln.accept().await {
                tokio::spawn(async move {
                    let (mut r, mut w) = s.split();
                    let _ = tokio::io::copy(&mut r, &mut w).await;
                    let _ = w.shutdown().await;
                });
            }
        });

        let (dec_cfg, _, _, _) = generate_vless_enc().unwrap();
        let tp1 = reserve_free_tcp_port();
        let tp2 = reserve_free_tcp_port();
        let m1_port = reserve_free_tcp_port();
        let m2_port = reserve_free_tcp_port();
        let m2_port_edited = reserve_free_tcp_port();
        let m3_port = reserve_free_tcp_port();

        let make_srv = |id: &str, tp: i64, dec: &str| -> (Node, LocalTLS) {
            let local = LocalTLS {
                protocol: "vless".to_string(),
                transport_security: "plain".to_string(),
                decryption: dec.to_string(),
                listen_host: "127.0.0.1".to_string(),
                listen_port: tp,
                ..Default::default()
            };
            let srv = Node {
                id: id.to_string(),
                name: id.to_string(),
                role: "server".to_string(),
                address: "127.0.0.1".to_string(),
                port: tp,
                connect_endpoints: vec![ConnectEndpoint {
                    id: "ep-1".to_string(),
                    name: "primary".to_string(),
                    host: "127.0.0.1".to_string(),
                    port: tp,
                    enabled: true,
                }],
                tunnel: local.clone(),
                ..Default::default()
            };
            (srv, local)
        };

        let (srv1, srv1_local) = make_srv("srv-1", tp1, &dec_cfg);
        let mut srv1_for_cli = srv1.clone();
        srv1_for_cli.tunnel = derive_client_tunnel(&LocalTLS::default(), &srv1_local, &srv1).unwrap();

        let (dec_cfg2, _, _, _) = generate_vless_enc().unwrap();
        let (srv2, srv2_local) = make_srv("srv-2", tp2, &dec_cfg2);
        let mut srv2_for_cli = srv2.clone();
        srv2_for_cli.tunnel = derive_client_tunnel(&LocalTLS::default(), &srv2_local, &srv2).unwrap();

        let cli = Node {
            id: "cli-1".to_string(),
            name: "cli-1".to_string(),
            role: "client".to_string(),
            ..Default::default()
        };
        let bind1 = Binding {
            id: "bind-1".to_string(),
            server_id: "srv-1".to_string(),
            client_id: "cli-1".to_string(),
            uuid: "550e8400-e29b-41d4-a716-446655440011".to_string(),
            domain: "b1.veilink.internal".to_string(),
            ..Default::default()
        };
        let bind2 = Binding {
            id: "bind-2".to_string(),
            server_id: "srv-2".to_string(),
            client_id: "cli-1".to_string(),
            uuid: "550e8400-e29b-41d4-a716-446655440022".to_string(),
            domain: "b2.veilink.internal".to_string(),
            ..Default::default()
        };
        let m1 = Mapping {
            id: "map-1".to_string(),
            name: "m1".to_string(),
            binding_id: "bind-1".to_string(),
            server_id: "srv-1".to_string(),
            client_id: "cli-1".to_string(),
            pool: 1,
            listen_host: "127.0.0.1".to_string(),
            listen_port: m1_port,
            target_host: "127.0.0.1".to_string(),
            target_port,
            network: "tcp".to_string(),
            enabled: true,
            ..Default::default()
        };

        let srv1_rt = Runtime::new(LocalTLS::default());
        let srv2_rt = Runtime::new(LocalTLS::default());
        let cli_rt = Runtime::new(LocalTLS::default());

        srv1_rt
            .apply(Snapshot {
                revision: 1,
                node: srv1.clone(),
                nodes: vec![srv1.clone()],
                bindings: vec![bind1.clone()],
                mappings: vec![m1.clone()],
            })
            .unwrap();
        cli_rt
            .apply(Snapshot {
                revision: 1,
                node: cli.clone(),
                nodes: vec![srv1_for_cli.clone()],
                bindings: vec![bind1.clone()],
                mappings: vec![m1.clone()],
            })
            .unwrap();

        for _ in 0..80 {
            if srv1_rt.linked_bindings().contains(&"bind-1".to_string())
                && cli_rt.linked_bindings().contains(&"bind-1".to_string())
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert!(srv1_rt.linked_bindings().contains(&"bind-1".to_string()));

        // Open a persistent TCP connection on Mapping 1 BEFORE adding/editing Mapping 2 & Server 2
        let mut persistent = TcpStream::connect(format!("127.0.0.1:{}", m1_port))
            .await
            .unwrap();
        persistent.write_all(b"phase-0").await.unwrap();
        let mut buf = [0u8; 7];
        persistent.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"phase-0");

        // 1. Add Mapping 2 (smux, pool=2) on the SAME (srv-1, cli-1) binding
        let m2 = Mapping {
            id: "map-2".to_string(),
            name: "m2".to_string(),
            binding_id: "bind-1".to_string(),
            server_id: "srv-1".to_string(),
            client_id: "cli-1".to_string(),
            pool: 2,
            mux: true,
            mux_type: "smux".to_string(),
            listen_host: "127.0.0.1".to_string(),
            listen_port: m2_port,
            target_host: "127.0.0.1".to_string(),
            target_port,
            network: "tcp".to_string(),
            enabled: true,
            ..Default::default()
        };
        srv1_rt
            .apply(Snapshot {
                revision: 2,
                node: srv1.clone(),
                nodes: vec![srv1.clone()],
                bindings: vec![bind1.clone()],
                mappings: vec![m1.clone(), m2.clone()],
            })
            .unwrap();
        cli_rt
            .apply(Snapshot {
                revision: 2,
                node: cli.clone(),
                nodes: vec![srv1_for_cli.clone()],
                bindings: vec![bind1.clone()],
                mappings: vec![m1.clone(), m2.clone()],
            })
            .unwrap();

        // bind-1 MUST remain linked immediately without a single drop, and persistent stream MUST stay alive!
        assert!(srv1_rt.linked_bindings().contains(&"bind-1".to_string()));
        assert!(cli_rt.linked_bindings().contains(&"bind-1".to_string()));
        persistent.write_all(b"phase-1").await.unwrap();
        persistent.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"phase-1");

        // Verify newly added Mapping 2 works immediately
        let mut s2 = TcpStream::connect(format!("127.0.0.1:{}", m2_port))
            .await
            .unwrap();
        s2.write_all(b"map2-ok").await.unwrap();
        s2.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"map2-ok");
        drop(s2);

        // 2. Edit Mapping 2 (change listen port + switch smux -> yamux)
        let mut m2_edited = m2.clone();
        m2_edited.listen_port = m2_port_edited;
        m2_edited.mux_type = "yamux".to_string();
        srv1_rt
            .apply(Snapshot {
                revision: 3,
                node: srv1.clone(),
                nodes: vec![srv1.clone()],
                bindings: vec![bind1.clone()],
                mappings: vec![m1.clone(), m2_edited.clone()],
            })
            .unwrap();
        cli_rt
            .apply(Snapshot {
                revision: 3,
                node: cli.clone(),
                nodes: vec![srv1_for_cli.clone()],
                bindings: vec![bind1.clone()],
                mappings: vec![m1.clone(), m2_edited.clone()],
            })
            .unwrap();

        assert!(srv1_rt.linked_bindings().contains(&"bind-1".to_string()));
        assert!(cli_rt.linked_bindings().contains(&"bind-1".to_string()));
        persistent.write_all(b"phase-2").await.unwrap();
        persistent.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"phase-2");

        let mut s2_new = TcpStream::connect(format!("127.0.0.1:{}", m2_port_edited))
            .await
            .unwrap();
        s2_new.write_all(b"yamuxok").await.unwrap();
        s2_new.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"yamuxok");
        drop(s2_new);

        // 3. Add a completely separate Server 2 + binding 2 on the same Client
        let m3 = Mapping {
            id: "map-3".to_string(),
            name: "m3".to_string(),
            binding_id: "bind-2".to_string(),
            server_id: "srv-2".to_string(),
            client_id: "cli-1".to_string(),
            pool: 1,
            listen_host: "127.0.0.1".to_string(),
            listen_port: m3_port,
            target_host: "127.0.0.1".to_string(),
            target_port,
            network: "tcp".to_string(),
            enabled: true,
            ..Default::default()
        };
        srv2_rt
            .apply(Snapshot {
                revision: 1,
                node: srv2.clone(),
                nodes: vec![srv2.clone()],
                bindings: vec![bind2.clone()],
                mappings: vec![m3.clone()],
            })
            .unwrap();
        cli_rt
            .apply(Snapshot {
                revision: 4,
                node: cli.clone(),
                nodes: vec![srv1_for_cli.clone(), srv2_for_cli.clone()],
                bindings: vec![bind1.clone(), bind2.clone()],
                mappings: vec![m1.clone(), m2_edited.clone(), m3.clone()],
            })
            .unwrap();

        // bind-1 stays uninterrupted while bind-2 connects
        assert!(cli_rt.linked_bindings().contains(&"bind-1".to_string()));
        persistent.write_all(b"phase-3").await.unwrap();
        persistent.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"phase-3");

        for _ in 0..80 {
            if srv2_rt.linked_bindings().contains(&"bind-2".to_string())
                && cli_rt.linked_bindings().contains(&"bind-2".to_string())
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert!(srv2_rt.linked_bindings().contains(&"bind-2".to_string()));
        let mut s3 = TcpStream::connect(format!("127.0.0.1:{}", m3_port))
            .await
            .unwrap();
        s3.write_all(b"srv2-ok").await.unwrap();
        s3.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"srv2-ok");

        drop(s3);
        drop(persistent);
        let _ = cli_rt.close();
        let _ = srv1_rt.close();
        let _ = srv2_rt.close();
        echo_task.abort();
    }

    #[tokio::test]
    async fn bandwidth_limit_enforces_upload_and_download_even_with_shared_target() {
        // Target server: reads 1 byte ('U' = upload sink, 'D' = download source) then transfers 512 KiB
        let target_ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target_port = target_ln.local_addr().unwrap().port() as i64;
        const TRANSFER_BYTES: usize = 512 * 1024;
        let target_task = tokio::spawn(async move {
            while let Ok((mut s, _)) = target_ln.accept().await {
                tokio::spawn(async move {
                    let mut mode = [0u8; 1];
                    if s.read_exact(&mut mode).await.is_err() {
                        return;
                    }
                    if mode[0] == b'U' {
                        let mut rem = TRANSFER_BYTES;
                        let mut buf = vec![0u8; 32768];
                        while rem > 0 {
                            let Ok(n) = s.read(&mut buf).await else { return };
                            if n == 0 {
                                return;
                            }
                            rem = rem.saturating_sub(n);
                        }
                        let _ = s.write_all(b"OK").await;
                    } else if mode[0] == b'D' {
                        let chunk = vec![0x5Au8; 32768];
                        let mut rem = TRANSFER_BYTES;
                        while rem > 0 {
                            let n = rem.min(chunk.len());
                            if s.write_all(&chunk[..n]).await.is_err() {
                                return;
                            }
                            rem -= n;
                        }
                        let _ = s.shutdown().await;
                    }
                });
            }
        });

        let (dec_cfg, _, _, _) = generate_vless_enc().unwrap();
        let tp = reserve_free_tcp_port();
        let unlimited_port = reserve_free_tcp_port();
        let limited_port = reserve_free_tcp_port();
        let srv_local = LocalTLS {
            protocol: "vless".to_string(),
            transport_security: "plain".to_string(),
            decryption: dec_cfg,
            listen_host: "127.0.0.1".to_string(),
            listen_port: tp,
            ..Default::default()
        };
        let srv = Node {
            id: "srv-bw".to_string(),
            name: "srv-bw".to_string(),
            role: "server".to_string(),
            address: "127.0.0.1".to_string(),
            port: tp,
            connect_endpoints: vec![ConnectEndpoint {
                id: "ep-1".to_string(),
                name: "primary".to_string(),
                host: "127.0.0.1".to_string(),
                port: tp,
                enabled: true,
            }],
            tunnel: srv_local.clone(),
            ..Default::default()
        };
        let mut srv_for_cli = srv.clone();
        srv_for_cli.tunnel = derive_client_tunnel(&LocalTLS::default(), &srv_local, &srv).unwrap();
        let cli = Node {
            id: "cli-bw".to_string(),
            name: "cli-bw".to_string(),
            role: "client".to_string(),
            ..Default::default()
        };
        let bind = Binding {
            id: "bind-bw".to_string(),
            server_id: "srv-bw".to_string(),
            client_id: "cli-bw".to_string(),
            uuid: "550e8400-e29b-41d4-a716-446655440099".to_string(),
            domain: "bw.veilink.internal".to_string(),
            ..Default::default()
        };
        // Sibling mapping pointing to the EXACT SAME target_host:target_port, with NO limit!
        let m_unlimited = Mapping {
            id: "map-unlim".to_string(),
            name: "unlim".to_string(),
            binding_id: "bind-bw".to_string(),
            server_id: "srv-bw".to_string(),
            client_id: "cli-bw".to_string(),
            pool: 1,
            listen_host: "127.0.0.1".to_string(),
            listen_port: unlimited_port,
            target_host: "127.0.0.1".to_string(),
            target_port,
            network: "tcp".to_string(),
            enabled: true,
            ..Default::default()
        };
        // Limited mapping: 8Mbps (= 1,000,000 B/s), so 512 KiB (524,288 B) must take ~470ms..900ms!
        let m_limited = Mapping {
            id: "map-lim".to_string(),
            name: "lim".to_string(),
            binding_id: "bind-bw".to_string(),
            server_id: "srv-bw".to_string(),
            client_id: "cli-bw".to_string(),
            pool: 1,
            bandwidth_limit: "8Mbps".to_string(),
            listen_host: "127.0.0.1".to_string(),
            listen_port: limited_port,
            target_host: "127.0.0.1".to_string(),
            target_port,
            network: "tcp".to_string(),
            enabled: true,
            ..Default::default()
        };

        let srv_rt = Runtime::new(LocalTLS::default());
        let cli_rt = Runtime::new(LocalTLS::default());
        srv_rt
            .apply(Snapshot {
                revision: 1,
                node: srv.clone(),
                nodes: vec![srv.clone()],
                bindings: vec![bind.clone()],
                mappings: vec![m_unlimited.clone(), m_limited.clone()],
            })
            .unwrap();
        cli_rt
            .apply(Snapshot {
                revision: 1,
                node: cli.clone(),
                nodes: vec![srv_for_cli.clone()],
                bindings: vec![bind.clone()],
                mappings: vec![m_unlimited.clone(), m_limited.clone()],
            })
            .unwrap();

        for _ in 0..80 {
            if srv_rt.linked_bindings().contains(&"bind-bw".to_string())
                && cli_rt.linked_bindings().contains(&"bind-bw".to_string())
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }

        // Measure Upload on limited mapping (8Mbps -> 512 KiB >= 380ms)
        let t0 = std::time::Instant::now();
        let mut s_up = TcpStream::connect(format!("127.0.0.1:{}", limited_port))
            .await
            .unwrap();
        s_up.write_all(b"U").await.unwrap();
        s_up.write_all(&vec![0xABu8; TRANSFER_BYTES]).await.unwrap();
        let mut ack = [0u8; 2];
        s_up.read_exact(&mut ack).await.unwrap();
        assert_eq!(&ack, b"OK");
        let up_dur = t0.elapsed();
        assert!(
            up_dur >= Duration::from_millis(380) && up_dur <= Duration::from_millis(2500),
            "8Mbps upload of 512KiB out of expected range: {:?}",
            up_dur
        );

        // Measure Download on limited mapping (shared target with unlimited mapping! Server dn_lim MUST enforce 8Mbps!)
        let t1 = std::time::Instant::now();
        let mut s_dn = TcpStream::connect(format!("127.0.0.1:{}", limited_port))
            .await
            .unwrap();
        s_dn.write_all(b"D").await.unwrap();
        let mut got = 0usize;
        let mut rbuf = vec![0u8; 32768];
        while got < TRANSFER_BYTES {
            let n = s_dn.read(&mut rbuf).await.unwrap();
            assert!(n > 0);
            got += n;
        }
        let dn_dur = t1.elapsed();
        assert!(
            dn_dur >= Duration::from_millis(380) && dn_dur <= Duration::from_millis(2500),
            "8Mbps download of 512KiB (shared target) out of expected range: {:?}",
            dn_dur
        );

        let _ = cli_rt.close();
        let _ = srv_rt.close();
        target_task.abort();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn ipv6_and_dual_stack_tcp_udp_vless_hysteria2_round_trip() {
        // Reserve free dual-stack ports below the OS ephemeral outbound range (32768+/49152+)
        // so concurrent test client connections never steal the port before Runtime::apply binds.
        static NEXT_V6_TEST_PORT: std::sync::atomic::AtomicU16 =
            std::sync::atomic::AtomicU16::new(23500);
        let reserve_v6_tcp = || -> i64 {
            for _ in 0..2000 {
                let port =
                    NEXT_V6_TEST_PORT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                let sock = socket2::Socket::new(
                    socket2::Domain::IPV6,
                    socket2::Type::STREAM,
                    Some(socket2::Protocol::TCP),
                )
                .unwrap();
                let _ = sock.set_only_v6(false);
                let sa: SocketAddr = format!("[::]:{port}").parse().unwrap();
                if sock.bind(&sa.into()).is_ok() {
                    drop(sock);
                    if std::net::TcpListener::bind(("127.0.0.1", port)).is_ok()
                        && std::net::TcpListener::bind(("::1", port)).is_ok()
                    {
                        return port as i64;
                    }
                }
            }
            panic!("exhausted candidate dual-stack TCP test ports");
        };
        let reserve_v6_udp = || -> i64 {
            for _ in 0..2000 {
                let port =
                    NEXT_V6_TEST_PORT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                let sock = socket2::Socket::new(
                    socket2::Domain::IPV6,
                    socket2::Type::DGRAM,
                    Some(socket2::Protocol::UDP),
                )
                .unwrap();
                let _ = sock.set_only_v6(false);
                let sa: SocketAddr = format!("[::]:{port}").parse().unwrap();
                if sock.bind(&sa.into()).is_ok() {
                    drop(sock);
                    if std::net::UdpSocket::bind(("127.0.0.1", port)).is_ok()
                        && std::net::UdpSocket::bind(("::1", port)).is_ok()
                    {
                        return port as i64;
                    }
                }
            }
            panic!("exhausted candidate dual-stack UDP test ports");
        };

        // IPv6 TCP + UDP echo targets on [::1]
        let tcp_target = TcpListener::bind("[::1]:0").await.unwrap();
        let tcp_target_port = tcp_target.local_addr().unwrap().port() as i64;
        let tcp_echo_task = tokio::spawn(async move {
            while let Ok((mut s, _)) = tcp_target.accept().await {
                tokio::spawn(async move {
                    let (mut r, mut w) = s.split();
                    let _ = tokio::io::copy(&mut r, &mut w).await;
                    let _ = w.shutdown().await;
                });
            }
        });
        let udp_target = Arc::new(tokio::net::UdpSocket::bind("[::1]:0").await.unwrap());
        let udp_target_port = udp_target.local_addr().unwrap().port() as i64;
        let udp_target_c = udp_target.clone();
        let udp_echo_task = tokio::spawn(async move {
            let mut buf = [0u8; 4096];
            while let Ok((n, peer)) = udp_target_c.recv_from(&mut buf).await {
                let _ = udp_target_c.send_to(&buf[..n], peer).await;
            }
        });

        // 1) VLESS server listening on dual-stack `::` (accepts IPv6 client + dual-stack TCP & UDP mappings)
        let (dec_cfg, _, _, _) = generate_vless_enc().unwrap();
        let vless_port = reserve_v6_tcp();
        let map_tcp_port = reserve_v6_tcp();
        let map_udp_port = reserve_v6_udp();

        let srv_local = LocalTLS {
            protocol: "vless".to_string(),
            transport_security: "plain".to_string(),
            decryption: dec_cfg,
            listen_host: "::".to_string(),
            listen_port: vless_port,
            ..Default::default()
        };
        let srv = Node {
            id: "srv-dual".to_string(),
            name: "srv-dual".to_string(),
            role: "server".to_string(),
            address: "::1".to_string(),
            port: vless_port,
            connect_endpoints: vec![ConnectEndpoint {
                id: "ep-v6".to_string(),
                name: "v6".to_string(),
                host: "::1".to_string(),
                port: vless_port,
                enabled: true,
            }],
            tunnel: srv_local.clone(),
            ..Default::default()
        };
        let mut srv_for_cli = srv.clone();
        srv_for_cli.tunnel = derive_client_tunnel(&LocalTLS::default(), &srv_local, &srv).unwrap();
        let cli = Node {
            id: "cli-dual".to_string(),
            name: "cli-dual".to_string(),
            role: "client".to_string(),
            ..Default::default()
        };
        let bind = Binding {
            id: "bind-dual".to_string(),
            server_id: srv.id.clone(),
            client_id: cli.id.clone(),
            uuid: "550e8400-e29b-41d4-a716-446655440066".to_string(),
            domain: "dual.veilink.internal".to_string(),
            connect_endpoint_id: "ep-v6".to_string(),
            ..Default::default()
        };
        let m_tcp = Mapping {
            id: "map-dual-tcp".to_string(),
            name: "dual-tcp".to_string(),
            server_id: srv.id.clone(),
            client_id: cli.id.clone(),
            binding_id: bind.id.clone(),
            connect_endpoint_id: "ep-v6".to_string(),
            listen_host: "::".to_string(),
            listen_port: map_tcp_port,
            target_host: "::1".to_string(),
            target_port: tcp_target_port,
            network: "tcp".to_string(),
            pool: 1,
            enabled: true,
            ..Default::default()
        };
        let m_udp = Mapping {
            id: "map-dual-udp".to_string(),
            name: "dual-udp".to_string(),
            server_id: srv.id.clone(),
            client_id: cli.id.clone(),
            binding_id: bind.id.clone(),
            connect_endpoint_id: "ep-v6".to_string(),
            listen_host: "[::]".to_string(),
            listen_port: map_udp_port,
            target_host: "::1".to_string(),
            target_port: udp_target_port,
            network: "udp".to_string(),
            pool: 1,
            enabled: true,
            ..Default::default()
        };

        let srv_rt = Runtime::new(srv_local.clone());
        let cli_rt = Runtime::new(LocalTLS::default());
        srv_rt
            .apply(Snapshot {
                revision: 1,
                node: srv.clone(),
                nodes: vec![srv.clone()],
                bindings: vec![bind.clone()],
                mappings: vec![m_tcp.clone(), m_udp.clone()],
            })
            .unwrap();
        assert!(
            srv_rt.failed_mappings().is_empty(),
            "unexpected dual-stack mapping bind failures: {:?}",
            srv_rt.failed_mappings()
        );
        cli_rt
            .apply(Snapshot {
                revision: 1,
                node: cli.clone(),
                nodes: vec![srv_for_cli],
                bindings: vec![bind.clone()],
                mappings: vec![m_tcp.clone(), m_udp.clone()],
            })
            .unwrap();

        let mut linked = false;
        for _ in 0..80 {
            if srv_rt.linked_bindings().contains(&bind.id)
                && cli_rt.linked_bindings().contains(&bind.id)
            {
                linked = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(linked, "VLESS IPv6/dual-stack tunnel did not link");

        // Verify BOTH IPv6 `[::1]` AND IPv4 `127.0.0.1` connect through dual-stack `::` TCP mapping!
        for connect_addr in [
            format!("[::1]:{}", map_tcp_port),
            format!("127.0.0.1:{}", map_tcp_port),
        ] {
            let mut s = TcpStream::connect(&connect_addr).await.unwrap_or_else(|e| {
                panic!("dual-stack tcp connect to {} failed: {}", connect_addr, e)
            });
            let msg = format!("dual-tcp-{}", connect_addr);
            s.write_all(msg.as_bytes()).await.unwrap();
            s.shutdown().await.unwrap();
            let mut got = Vec::new();
            tokio::time::timeout(Duration::from_secs(5), s.read_to_end(&mut got))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(got, msg.as_bytes());
        }

        // Verify BOTH IPv6 `[::1]` AND IPv4 `127.0.0.1` echo through dual-stack `[::]` UDP mapping!
        for (bind_local, dest_addr) in [
            ("[::]:0", format!("[::1]:{}", map_udp_port)),
            ("0.0.0.0:0", format!("127.0.0.1:{}", map_udp_port)),
        ] {
            let sock = tokio::net::UdpSocket::bind(bind_local).await.unwrap();
            sock.connect(&dest_addr).await.unwrap();
            let msg = format!("dual-udp-{}", dest_addr);
            sock.send(msg.as_bytes()).await.unwrap();
            let mut buf = [0u8; 256];
            let n = tokio::time::timeout(Duration::from_secs(5), sock.recv(&mut buf))
                .await
                .unwrap_or_else(|_| panic!("dual-stack udp recv timeout via {}", dest_addr))
                .unwrap();
            assert_eq!(&buf[..n], msg.as_bytes());
        }

        let _ = cli_rt.close();
        let _ = srv_rt.close();

        // 2) Hysteria2 QUIC server on pure IPv6 `::1` with IPv6 certificate SAN, TCP + UDP mappings
        let (ca_pem, cert_pem, key_pem) = generate_test_cert("::1");
        let hy2_port = reserve_v6_udp();
        let hy2_tcp_port = reserve_v6_tcp();
        let hy2_udp_port = reserve_v6_udp();
        let hy2_local = LocalTLS {
            protocol: "hysteria2".to_string(),
            transport_security: "tls".to_string(),
            cert_pem,
            key_pem,
            ca_pem,
            listen_host: "::1".to_string(),
            listen_port: hy2_port,
            hysteria2: Hysteria2 {
                password: "hy2-v6-password".to_string(),
            },
            ..Default::default()
        };
        let hy2_srv = Node {
            id: "srv-hy2-v6".to_string(),
            name: "srv-hy2-v6".to_string(),
            role: "server".to_string(),
            address: "::1".to_string(),
            port: hy2_port,
            connect_endpoints: vec![ConnectEndpoint {
                id: "ep-hy2-v6".to_string(),
                name: "hy2-v6".to_string(),
                host: "::1".to_string(),
                port: hy2_port,
                enabled: true,
            }],
            tunnel: hy2_local.clone(),
            ..Default::default()
        };
        let mut hy2_srv_for_cli = hy2_srv.clone();
        hy2_srv_for_cli.tunnel =
            derive_client_tunnel(&LocalTLS::default(), &hy2_local, &hy2_srv).unwrap();
        let hy2_bind = Binding {
            id: "bind-hy2-v6".to_string(),
            server_id: hy2_srv.id.clone(),
            client_id: cli.id.clone(),
            uuid: "550e8400-e29b-41d4-a716-446655440077".to_string(),
            domain: "hy2v6.veilink.internal".to_string(),
            connect_endpoint_id: "ep-hy2-v6".to_string(),
            ..Default::default()
        };
        let hy2_m_tcp = Mapping {
            id: "map-hy2-v6-tcp".to_string(),
            name: "hy2-v6-tcp".to_string(),
            server_id: hy2_srv.id.clone(),
            client_id: cli.id.clone(),
            binding_id: hy2_bind.id.clone(),
            connect_endpoint_id: "ep-hy2-v6".to_string(),
            listen_host: "::1".to_string(),
            listen_port: hy2_tcp_port,
            target_host: "::1".to_string(),
            target_port: tcp_target_port,
            network: "tcp".to_string(),
            pool: 2,
            enabled: true,
            ..Default::default()
        };
        let hy2_m_udp = Mapping {
            id: "map-hy2-v6-udp".to_string(),
            name: "hy2-v6-udp".to_string(),
            server_id: hy2_srv.id.clone(),
            client_id: cli.id.clone(),
            binding_id: hy2_bind.id.clone(),
            connect_endpoint_id: "ep-hy2-v6".to_string(),
            listen_host: "::1".to_string(),
            listen_port: hy2_udp_port,
            target_host: "::1".to_string(),
            target_port: udp_target_port,
            network: "udp".to_string(),
            pool: 2,
            enabled: true,
            ..Default::default()
        };

        let hy2_srv_rt = Runtime::new(hy2_local);
        let hy2_cli_rt = Runtime::new(LocalTLS::default());
        hy2_srv_rt
            .apply(Snapshot {
                revision: 1,
                node: hy2_srv.clone(),
                nodes: vec![hy2_srv.clone()],
                bindings: vec![hy2_bind.clone()],
                mappings: vec![hy2_m_tcp.clone(), hy2_m_udp.clone()],
            })
            .unwrap();
        hy2_cli_rt
            .apply(Snapshot {
                revision: 1,
                node: cli,
                nodes: vec![hy2_srv_for_cli],
                bindings: vec![hy2_bind.clone()],
                mappings: vec![hy2_m_tcp, hy2_m_udp],
            })
            .unwrap();

        let mut hy2_linked = false;
        for _ in 0..80 {
            if hy2_srv_rt.linked_bindings().contains(&hy2_bind.id)
                && hy2_cli_rt.linked_bindings().contains(&hy2_bind.id)
            {
                hy2_linked = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(hy2_linked, "Hysteria2 IPv6 tunnel did not link");

        let mut hs = TcpStream::connect(format!("[::1]:{}", hy2_tcp_port))
            .await
            .unwrap();
        hs.write_all(b"hy2-ipv6-tcp-ok").await.unwrap();
        hs.shutdown().await.unwrap();
        let mut hgot = Vec::new();
        tokio::time::timeout(Duration::from_secs(5), hs.read_to_end(&mut hgot))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(hgot, b"hy2-ipv6-tcp-ok");

        let hu = tokio::net::UdpSocket::bind("[::1]:0").await.unwrap();
        hu.connect(format!("[::1]:{}", hy2_udp_port)).await.unwrap();
        hu.send(b"hy2-ipv6-udp-ok").await.unwrap();
        let mut hbuf = [0u8; 256];
        let hn = tokio::time::timeout(Duration::from_secs(5), hu.recv(&mut hbuf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&hbuf[..hn], b"hy2-ipv6-udp-ok");

        let _ = hy2_cli_rt.close();
        let _ = hy2_srv_rt.close();
        tcp_echo_task.abort();
        udp_echo_task.abort();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn single_gateway_multi_protocol_concurrent_forwarding_and_isolated_hot_reload() {
        let reserve_tcp = || -> i64 {
            std::net::TcpListener::bind("127.0.0.1:0")
                .unwrap()
                .local_addr()
                .unwrap()
                .port() as i64
        };
        let reserve_udp = || -> i64 {
            std::net::UdpSocket::bind("127.0.0.1:0")
                .unwrap()
                .local_addr()
                .unwrap()
                .port() as i64
        };
        // Find a port free on BOTH TCP and UDP on 127.0.0.1 to prove same-port TCP+UDP coexistence!
        let shared_port = loop {
            let ln = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let p = ln.local_addr().unwrap().port();
            if let Ok(u) = std::net::UdpSocket::bind(("127.0.0.1", p)) {
                drop(u);
                drop(ln);
                break p as i64;
            }
        };
        let xhttp_port = reserve_tcp();
        let map_vless_tcp_port = reserve_tcp();
        let map_hy2_tcp_port = reserve_tcp();
        let map_hy2_udp_port = reserve_udp();
        let map_xhttp_tcp_port = reserve_tcp();

        // Line-based streaming TCP echo server (keeps connection alive across multiple writes!) + UDP echo server
        let tcp_target = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tcp_target_port = tcp_target.local_addr().unwrap().port() as i64;
        let tcp_echo_task = tokio::spawn(async move {
            while let Ok((mut s, _)) = tcp_target.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    loop {
                        match s.read(&mut buf).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                if s.write_all(&buf[..n]).await.is_err() {
                                    break;
                                }
                            }
                        }
                    }
                });
            }
        });
        let udp_target = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let udp_target_port = udp_target.local_addr().unwrap().port() as i64;
        let udp_target_c = udp_target.clone();
        let udp_echo_task = tokio::spawn(async move {
            let mut buf = [0u8; 4096];
            while let Ok((n, peer)) = udp_target_c.recv_from(&mut buf).await {
                let _ = udp_target_c.send_to(&buf[..n], peer).await;
            }
        });

        let dir = std::env::temp_dir().join(format!("veilink-multiprot-rt-{}", crate::auth::token()));
        std::fs::create_dir_all(&dir).unwrap();
        let store = crate::store::Store::open(
            dir.join("veilink.db").to_str().unwrap(),
            dir.join("veilink.key").to_str().unwrap(),
        )
        .unwrap();

        let (ca_pem, cert_pem, key_pem) = generate_test_cert("127.0.0.1");
        let (dec_cfg, _, _, _) = generate_vless_enc().unwrap();

        // Single Server Gateway simultaneously listening on:
        // 1) "primary": VLESS + TLS + Vision on TCP 127.0.0.1:shared_port
        // 2) "hy2":     Hysteria2 QUIC on UDP 127.0.0.1:shared_port (same port!)
        // 3) "xhttp":   VLESS + XHTTP + Encryption on TCP 127.0.0.1:xhttp_port with custom endpoint
        let srv = store
            .save_node(Node {
                name: "GW-Multi".to_string(),
                role: "server".to_string(),
                address: "127.0.0.1".to_string(),
                port: shared_port,
                tunnels: vec![
                    TunnelEntry {
                        id: "primary".to_string(),
                        name: "VLESS-Vision".to_string(),
                        enabled: true,
                        tunnel: LocalTLS {
                            protocol: "vless".to_string(),
                            transport_security: "tls".to_string(),
                            flow: "xtls-rprx-vision".to_string(),
                            cert_pem: cert_pem.clone(),
                            key_pem: key_pem.clone(),
                            ca_pem: ca_pem.clone(),
                            listen_host: "127.0.0.1".to_string(),
                            listen_port: shared_port,
                            ..Default::default()
                        },
                        ..Default::default()
                    },
                    TunnelEntry {
                        id: "hy2".to_string(),
                        name: "Hysteria2".to_string(),
                        enabled: true,
                        tunnel: LocalTLS {
                            protocol: "hysteria2".to_string(),
                            cert_pem: cert_pem.clone(),
                            key_pem: key_pem.clone(),
                            ca_pem: ca_pem.clone(),
                            listen_host: "127.0.0.1".to_string(),
                            listen_port: shared_port,
                            hysteria2: Hysteria2 {
                                password: "hy2-password-v1".to_string(),
                            },
                            ..Default::default()
                        },
                        ..Default::default()
                    },
                    TunnelEntry {
                        id: "xhttp".to_string(),
                        name: "XHTTP-Custom".to_string(),
                        enabled: true,
                        connect_endpoints: vec![ConnectEndpoint {
                            id: "ep-xhttp".to_string(),
                            name: "XHTTP入口".to_string(),
                            host: "127.0.0.1".to_string(),
                            port: xhttp_port,
                            enabled: true,
                        }],
                        tunnel: LocalTLS {
                            protocol: "vless".to_string(),
                            transport_security: "plain".to_string(),
                            decryption: dec_cfg,
                            listen_host: "127.0.0.1".to_string(),
                            listen_port: xhttp_port,
                            xhttp: XHTTP {
                                path: "/multi-xhttp/".to_string(),
                                mode: "packet-up".to_string(),
                                tls: false,
                                max_each_post_bytes: 32768,
                                request_timeout_seconds: 15,
                                padding_bytes: 100,
                                ..Default::default()
                            },
                            ..Default::default()
                        },
                        ..Default::default()
                    },
                ],
                ..Default::default()
            })
            .unwrap();

        let cli = store
            .save_node(Node {
                name: "Cli-Multi".to_string(),
                role: "client".to_string(),
                ..Default::default()
            })
            .unwrap();

        let m_vless = store
            .save_mapping(Mapping {
                name: "m-vless-tcp".to_string(),
                server_id: srv.id.clone(),
                client_id: cli.id.clone(),
                tunnel_id: "primary".to_string(),
                listen_host: "127.0.0.1".to_string(),
                listen_port: map_vless_tcp_port,
                target_host: "127.0.0.1".to_string(),
                target_port: tcp_target_port,
                network: "tcp".to_string(),
                pool: 1,
                enabled: true,
                ..Default::default()
            })
            .unwrap();
        let m_hy2_tcp = store
            .save_mapping(Mapping {
                name: "m-hy2-tcp".to_string(),
                server_id: srv.id.clone(),
                client_id: cli.id.clone(),
                tunnel_id: "hy2".to_string(),
                listen_host: "127.0.0.1".to_string(),
                listen_port: map_hy2_tcp_port,
                target_host: "127.0.0.1".to_string(),
                target_port: tcp_target_port,
                network: "tcp".to_string(),
                pool: 1,
                enabled: true,
                ..Default::default()
            })
            .unwrap();
        let m_hy2_udp = store
            .save_mapping(Mapping {
                name: "m-hy2-udp".to_string(),
                server_id: srv.id.clone(),
                client_id: cli.id.clone(),
                tunnel_id: "hy2".to_string(),
                listen_host: "127.0.0.1".to_string(),
                listen_port: map_hy2_udp_port,
                target_host: "127.0.0.1".to_string(),
                target_port: udp_target_port,
                network: "udp".to_string(),
                pool: 1,
                enabled: true,
                ..Default::default()
            })
            .unwrap();
        let m_xhttp = store
            .save_mapping(Mapping {
                name: "m-xhttp-tcp".to_string(),
                server_id: srv.id.clone(),
                client_id: cli.id.clone(),
                tunnel_id: "xhttp".to_string(),
                connect_endpoint_id: "ep-xhttp".to_string(),
                listen_host: "127.0.0.1".to_string(),
                listen_port: map_xhttp_tcp_port,
                target_host: "127.0.0.1".to_string(),
                target_port: tcp_target_port,
                network: "tcp".to_string(),
                pool: 1,
                enabled: true,
                ..Default::default()
            })
            .unwrap();

        assert_eq!(
            m_hy2_udp.binding_id, m_hy2_tcp.binding_id,
            "TCP and UDP mappings on the same Hysteria2 tunnel entry must share one Binding"
        );
        let (srv_cred, srv_snap) = store.ensure_credential_and_snapshot(&srv.id).unwrap();
        let (cli_cred, cli_snap) = store.ensure_credential_and_snapshot(&cli.id).unwrap();

        let srv_rt = Runtime::new(LocalTLS::default());
        let cli_rt = Runtime::new(LocalTLS::default());
        srv_rt.apply(srv_snap).unwrap();
        cli_rt.apply(cli_snap).unwrap();

        let expected_bids = [
            m_vless.binding_id.clone(),
            m_hy2_tcp.binding_id.clone(),
            m_xhttp.binding_id.clone(),
        ];
        let mut all_linked = false;
        for _ in 0..100 {
            let sl = srv_rt.linked_bindings();
            let cl = cli_rt.linked_bindings();
            if expected_bids
                .iter()
                .all(|bid| sl.contains(bid) && cl.contains(bid))
            {
                all_linked = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(
            all_linked,
            "all 3 concurrent protocol bindings must link on single gateway"
        );

        // Verify concurrent forwarding across all 3 protocols + keep VLESS stream open!
        let mut live_vless_stream =
            TcpStream::connect(format!("127.0.0.1:{}", map_vless_tcp_port))
                .await
                .unwrap();
        live_vless_stream
            .write_all(b"vless-vision-before")
            .await
            .unwrap();
        let mut vbuf = [0u8; 19];
        tokio::time::timeout(Duration::from_secs(5), live_vless_stream.read_exact(&mut vbuf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&vbuf, b"vless-vision-before");

        for (port, payload) in [
            (map_hy2_tcp_port, b"hy2-tcp-payload" as &[u8]),
            (map_xhttp_tcp_port, b"xhttp-tcp-payload" as &[u8]),
        ] {
            let mut s = TcpStream::connect(format!("127.0.0.1:{}", port))
                .await
                .unwrap();
            s.write_all(payload).await.unwrap();
            let mut got = vec![0u8; payload.len()];
            tokio::time::timeout(Duration::from_secs(5), s.read_exact(&mut got))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(got, payload);
        }

        let u_sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        u_sock
            .connect(format!("127.0.0.1:{}", map_hy2_udp_port))
            .await
            .unwrap();
        u_sock.send(b"hy2-udp-datagram").await.unwrap();
        let mut ubuf = [0u8; 128];
        let un = tokio::time::timeout(Duration::from_secs(5), u_sock.recv(&mut ubuf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&ubuf[..un], b"hy2-udp-datagram");

        // Now hot-rotate Hysteria2 password on Tunnel #2 while live_vless_stream stays open on Tunnel #1!
        let mut srv_rot = store
            .nodes()
            .unwrap()
            .into_iter()
            .find(|n| n.id == srv.id)
            .unwrap();
        srv_rot.client_tunnel = None;
        for t in &mut srv_rot.tunnels {
            t.client_tunnel = None;
        }
        srv_rot.tunnels[1].tunnel.hysteria2.password = "hy2-password-v2-rotated".to_string();
        store.save_node(srv_rot).unwrap();

        let srv_snap2 = store.snapshot(&srv.id, &srv_cred).unwrap();
        let cli_snap2 = store.snapshot(&cli.id, &cli_cred).unwrap();
        srv_rt.apply(srv_snap2).unwrap();
        cli_rt.apply(cli_snap2).unwrap();

        // Already-open VLESS stream on Tunnel #1 MUST continue streaming with ZERO drop!
        live_vless_stream
            .write_all(b"vless-survives-hot!")
            .await
            .unwrap();
        let mut vbuf2 = [0u8; 19];
        tokio::time::timeout(Duration::from_secs(5), live_vless_stream.read_exact(&mut vbuf2))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&vbuf2, b"vless-survives-hot!");

        // Wait for rotated Hysteria2 binding to re-link and verify traffic flows again!
        let mut hy2_relinked = false;
        for _ in 0..100 {
            if srv_rt.linked_bindings().contains(&m_hy2_tcp.binding_id)
                && cli_rt.linked_bindings().contains(&m_hy2_tcp.binding_id)
            {
                hy2_relinked = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(hy2_relinked, "rotated Hysteria2 tunnel must reconnect");

        let mut s_hy2_after = TcpStream::connect(format!("127.0.0.1:{}", map_hy2_tcp_port))
            .await
            .unwrap();
        s_hy2_after.write_all(b"hy2-after-rotate").await.unwrap();
        let mut hgot = [0u8; 16];
        tokio::time::timeout(Duration::from_secs(5), s_hy2_after.read_exact(&mut hgot))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&hgot, b"hy2-after-rotate");

        drop(live_vless_stream);
        let _ = cli_rt.close();
        let _ = srv_rt.close();
        tcp_echo_task.abort();
        udp_echo_task.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn hy2_zero_extra_rtt_pool12_warm_packing_and_20pct_loss_seek() {
        let reserve_tcp = || -> i64 {
            static P: std::sync::atomic::AtomicU16 = std::sync::atomic::AtomicU16::new(26100);
            loop {
                let port = P.fetch_add(1, Ordering::Relaxed);
                if std::net::TcpListener::bind(("127.0.0.1", port)).is_ok() {
                    return port as i64;
                }
            }
        };
        let reserve_udp = || -> i64 {
            static P: std::sync::atomic::AtomicU16 = std::sync::atomic::AtomicU16::new(26600);
            loop {
                let port = P.fetch_add(1, Ordering::Relaxed);
                if std::net::UdpSocket::bind(("127.0.0.1", port)).is_ok() {
                    return port as i64;
                }
            }
        };

        // Target service: if request starts with "SEEK2M", streams 2 MiB deterministic bytes;
        // otherwise echoes the request immediately (simulating ServerHello).
        let target_ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target_port = target_ln.local_addr().unwrap().port() as i64;
        let payload_2m: Arc<Vec<u8>> =
            Arc::new((0..(2 * 1024 * 1024)).map(|i| (i * 31 + 7) as u8).collect());
        let p2m_srv = payload_2m.clone();
        let target_task = tokio::spawn(async move {
            while let Ok((mut s, _)) = target_ln.accept().await {
                let _ = s.set_nodelay(true);
                let blob = p2m_srv.clone();
                tokio::spawn(async move {
                    let mut req = [0u8; 64];
                    let Ok(n) = s.read(&mut req).await else { return };
                    if n >= 6 && &req[..6] == b"SEEK2M" {
                        let _ = s.write_all(&blob).await;
                        let _ = s.shutdown().await;
                    } else if n >= 6 && &req[..6] == b"SEEK8K" {
                        let _ = s.write_all(&blob[..8192]).await;
                        let _ = s.shutdown().await;
                    } else if n > 0 {
                        let _ = s.write_all(&req[..n]).await;
                        let _ = s.shutdown().await;
                    }
                });
            }
        });

        // Cross-ocean UDP impairment relay: 85ms each way = 170ms RTT + dynamic random loss (permille)
        let one_way = Duration::from_millis(85);
        let loss_permille = Arc::new(AtomicU32::new(0));
        let active_cli_ports: Arc<Mutex<HashSet<u16>>> = Arc::new(Mutex::new(HashSet::new()));
        let hy2_srv_port = reserve_udp();
        let proxy_sock = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let proxy_port = proxy_sock.local_addr().unwrap().port() as i64;
        let srv_sa: SocketAddr = format!("127.0.0.1:{hy2_srv_port}").parse().unwrap();

        let loss_up = loss_permille.clone();
        let ports_track = active_cli_ports.clone();
        let proxy_c = proxy_sock.clone();
        let udp_proxy_task = tokio::spawn(async move {
            let mut peers: HashMap<SocketAddr, mpsc::UnboundedSender<(std::time::Instant, Vec<u8>)>> =
                HashMap::new();
            let mut buf = vec![0u8; 65535];
            let mut rng_state: u64 = 0x9e37_79b9_7f4a_7c15;
            let mut should_drop = |permille: u32| -> bool {
                if permille == 0 {
                    return false;
                }
                rng_state ^= rng_state << 13;
                rng_state ^= rng_state >> 7;
                rng_state ^= rng_state << 17;
                (rng_state % 1000) < permille as u64
            };
            while let Ok((n, cli_sa)) = proxy_c.recv_from(&mut buf).await {
                if n > 90 {
                    ports_track.lock().unwrap().insert(cli_sa.port());
                }
                let tx = peers
                    .entry(cli_sa)
                    .or_insert_with(|| {
                        let (up_tx, mut up_rx) =
                            mpsc::unbounded_channel::<(std::time::Instant, Vec<u8>)>();
                        let proxy_back = proxy_c.clone();
                        let loss_dn = loss_up.clone();
                        let ports_dn = ports_track.clone();
                        tokio::spawn(async move {
                            let up_sock =
                                Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
                            up_sock.connect(srv_sa).await.unwrap();
                            let up_send = up_sock.clone();
                            tokio::spawn(async move {
                                while let Some((due, pkt)) = up_rx.recv().await {
                                    tokio::time::sleep_until(tokio::time::Instant::from_std(due))
                                        .await;
                                    let _ = up_send.send(&pkt).await;
                                }
                            });
                            let (dn_tx, mut dn_rx) =
                                mpsc::unbounded_channel::<(std::time::Instant, Vec<u8>)>();
                            tokio::spawn(async move {
                                while let Some((due, pkt)) = dn_rx.recv().await {
                                    tokio::time::sleep_until(tokio::time::Instant::from_std(due))
                                        .await;
                                    let _ = proxy_back.send_to(&pkt, cli_sa).await;
                                }
                            });
                            let mut rbuf = vec![0u8; 65535];
                            let mut dn_rng: u64 = 0x517c_c1b7_2722_0a95 ^ (cli_sa.port() as u64);
                            while let Ok(rn) = up_sock.recv(&mut rbuf).await {
                                if rn > 55 {
                                    ports_dn.lock().unwrap().insert(cli_sa.port());
                                }
                                let pm = loss_dn.load(Ordering::Relaxed);
                                if pm > 0 {
                                    dn_rng ^= dn_rng << 13;
                                    dn_rng ^= dn_rng >> 7;
                                    dn_rng ^= dn_rng << 17;
                                    if (dn_rng % 1000) < pm as u64 {
                                        continue;
                                    }
                                }
                                let _ = dn_tx.send((
                                    std::time::Instant::now() + one_way,
                                    rbuf[..rn].to_vec(),
                                ));
                            }
                        });
                        up_tx
                    })
                    .clone();
                let pm = loss_up.load(Ordering::Relaxed);
                if !should_drop(pm) {
                    let _ = tx.send((std::time::Instant::now() + one_way, buf[..n].to_vec()));
                }
            }
        });

        let (ca_pem, cert_pem, key_pem) = generate_test_cert("127.0.0.1");
        let hy2_local = LocalTLS {
            protocol: "hysteria2".to_string(),
            transport_security: "tls".to_string(),
            cert_pem,
            key_pem,
            ca_pem,
            listen_host: "127.0.0.1".to_string(),
            listen_port: hy2_srv_port,
            hysteria2: Hysteria2 {
                password: "hy2-ocean-password".to_string(),
            },
            ..Default::default()
        };
        let srv_node = Node {
            id: "relay-111".to_string(),
            name: "relay-111".to_string(),
            role: "server".to_string(),
            address: "127.0.0.1".to_string(),
            port: proxy_port,
            connect_endpoints: vec![ConnectEndpoint {
                id: "ep-ocean".to_string(),
                name: "ocean".to_string(),
                host: "127.0.0.1".to_string(),
                port: proxy_port,
                enabled: true,
            }],
            tunnel: hy2_local.clone(),
            ..Default::default()
        };
        let mut srv_for_cli = srv_node.clone();
        srv_for_cli.tunnel =
            derive_client_tunnel(&LocalTLS::default(), &hy2_local, &srv_node).unwrap();
        let cli_node = Node {
            id: "us-ccsa".to_string(),
            name: "us-ccsa".to_string(),
            role: "client".to_string(),
            ..Default::default()
        };
        let bind = Binding {
            id: "bind-hy2-ocean".to_string(),
            server_id: srv_node.id.clone(),
            client_id: cli_node.id.clone(),
            uuid: "550e8400-e29b-41d4-a716-446655440099".to_string(),
            domain: "ocean.veilink.internal".to_string(),
            connect_endpoint_id: "ep-ocean".to_string(),
            ..Default::default()
        };
        let map_port = reserve_tcp();
        let mapping = Mapping {
            id: "map-2093".to_string(),
            name: "vless-over-hy2".to_string(),
            server_id: srv_node.id.clone(),
            client_id: cli_node.id.clone(),
            binding_id: bind.id.clone(),
            connect_endpoint_id: "ep-ocean".to_string(),
            listen_host: "127.0.0.1".to_string(),
            listen_port: map_port,
            target_host: "127.0.0.1".to_string(),
            target_port,
            network: "tcp".to_string(),
            mux: false,
            pool: 12,
            enabled: true,
            ..Default::default()
        };

        let srv_rt = Runtime::new(hy2_local);
        let cli_rt = Runtime::new(LocalTLS::default());
        srv_rt
            .apply(Snapshot {
                revision: 1,
                node: srv_node.clone(),
                nodes: vec![srv_node],
                bindings: vec![bind.clone()],
                mappings: vec![mapping.clone()],
            })
            .unwrap();
        cli_rt
            .apply(Snapshot {
                revision: 1,
                node: cli_node,
                nodes: vec![srv_for_cli],
                bindings: vec![bind.clone()],
                mappings: vec![mapping],
            })
            .unwrap();

        // Wait for all 12 pool sessions to finish connecting over the 170ms RTT link
        tokio::time::sleep(Duration::from_millis(1300)).await;
        assert!(srv_rt.linked_bindings().contains(&bind.id));

        // 1. Verify 0-extra-RTT TTFB (~170ms = 1.0 RTT, NOT 3.0 RTTs = 510ms+) AND pool=12 warm packing!
        active_cli_ports.lock().unwrap().clear();
        let mut ttfbs_ms = Vec::new();
        for seq in 0..6u32 {
            let t0 = std::time::Instant::now();
            let mut s = TcpStream::connect(format!("127.0.0.1:{map_port}"))
                .await
                .unwrap();
            let _ = s.set_nodelay(true);
            let hello = format!("ClientHello-seq-{seq:02}");
            s.write_all(hello.as_bytes()).await.unwrap();
            let mut reply = vec![0u8; hello.len()];
            tokio::time::timeout(Duration::from_secs(3), s.read_exact(&mut reply))
                .await
                .unwrap()
                .unwrap();
            let elapsed = t0.elapsed();
            assert_eq!(reply, hello.as_bytes());
            ttfbs_ms.push(elapsed.as_millis());
            tokio::time::sleep(Duration::from_millis(80)).await;
        }
        let used_ports = active_cli_ports.lock().unwrap().len();
        eprintln!(
            "[Hy2 170ms RTT mux=false pool=12] 6 sequential TTFBs (ms) = {:?}, distinct UDP pool sessions touched = {}",
            ttfbs_ms, used_ports
        );
        for &ms in &ttfbs_ms {
            assert!(
                ms < 285,
                "Hy2 mux=false TTFB over 170ms RTT must be ~1 RTT (<285ms, vs 510ms+ before), got {}ms",
                ms
            );
        }
        assert_eq!(
            used_ports, 1,
            "pool=12 sequential requests must pack onto 1 warm QUIC session instead of round-robinning across cold idle sessions"
        );

        // 2. Sit completely idle >10.5s (past Quinn BBR's old 10s min_rtt expiry!) and verify
        // immediate wakeup TTFB stays ~1 RTT (~177ms) with ZERO 370-550ms ProbeRtt freeze!
        tokio::time::sleep(Duration::from_millis(10_500)).await;
        {
            let idle_t0 = std::time::Instant::now();
            let mut s_idle = TcpStream::connect(format!("127.0.0.1:{map_port}"))
                .await
                .unwrap();
            let _ = s_idle.set_nodelay(true);
            s_idle.write_all(b"SEEK8K").await.unwrap();
            let mut idle_echo = Vec::with_capacity(8192);
            tokio::time::timeout(Duration::from_secs(3), s_idle.read_to_end(&mut idle_echo))
                .await
                .unwrap()
                .unwrap();
            let idle_wakeup_ms = idle_t0.elapsed().as_millis();
            eprintln!(
                "[Hy2 170ms RTT after 10.5s idle] 8 KiB burst round-trip = {}ms",
                idle_wakeup_ms
            );
            assert_eq!(idle_echo.len(), 8192);
            assert!(
                idle_wakeup_ms < 290,
                "post-10.5s-idle wakeup must NOT enter Quinn ProbeRtt stall (~550ms+), got {}ms",
                idle_wakeup_ms
            );
        }

        // 3. Enable 20% random packet loss in BOTH directions (36% per-RTT drop rate!):
        // verify 11-sample TTFB stays ~1 RTT on clean flights (<285ms) and <=1 PTO on median (<650ms vs 1.2-2.8s before), plus full 2 MiB seek!
        loss_permille.store(200, Ordering::Relaxed);
        let mut loss_ttfbs = Vec::with_capacity(11);
        for i in 0..11u32 {
            let t0 = std::time::Instant::now();
            let mut s = TcpStream::connect(format!("127.0.0.1:{map_port}"))
                .await
                .unwrap();
            let _ = s.set_nodelay(true);
            let msg = format!("LossHello-{i:02}");
            s.write_all(msg.as_bytes()).await.unwrap();
            let mut rep = vec![0u8; msg.len()];
            tokio::time::timeout(Duration::from_secs(6), s.read_exact(&mut rep))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(rep, msg.as_bytes());
            loss_ttfbs.push(t0.elapsed().as_millis());
        }
        loss_ttfbs.sort_unstable();
        let median_loss_ttfb = loss_ttfbs[loss_ttfbs.len() / 2];

        let seek_start = std::time::Instant::now();
        let mut s = TcpStream::connect(format!("127.0.0.1:{map_port}"))
            .await
            .unwrap();
        let _ = s.set_nodelay(true);
        s.write_all(b"SEEK2M").await.unwrap();
        let mut got = Vec::with_capacity(payload_2m.len());
        let mut chunk = [0u8; 32768];
        let mut seek_ttfb_ms = 0u128;
        loop {
            let n = tokio::time::timeout(Duration::from_secs(15), s.read(&mut chunk))
                .await
                .expect("2 MiB seek under 20% loss timed out")
                .unwrap();
            if n == 0 {
                break;
            }
            if got.is_empty() {
                seek_ttfb_ms = seek_start.elapsed().as_millis();
            }
            got.extend_from_slice(&chunk[..n]);
        }
        let total_seek_ms = seek_start.elapsed().as_millis();
        eprintln!(
            "[Hy2 170ms RTT + 20% bilateral loss] 11 TTFBs sorted (ms) = {:?} (p50 = {}ms), 2 MiB seek TTFB = {}ms, total 2 MiB = {}ms",
            loss_ttfbs, median_loss_ttfb, seek_ttfb_ms, total_seek_ms
        );
        assert_eq!(got.len(), payload_2m.len());
        assert_eq!(got, *payload_2m);
        assert!(
            loss_ttfbs[3] < 285,
            "clean flights under 170ms RTT + 20% loss must complete in ~1 RTT (<285ms), got sorted {:?}",
            loss_ttfbs
        );
        assert!(
            median_loss_ttfb < 650,
            "median TTFB under 170ms RTT + 20% bilateral loss must stay <=1 PTO (<650ms vs 1.2-2.8s before), got sorted {:?}",
            loss_ttfbs
        );

        let _ = cli_rt.close();
        let _ = srv_rt.close();
        udp_proxy_task.abort();
        target_task.abort();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn tcp_standby_and_mux_zero_extra_rtt_over_160ms_rtt() {
        let reserve_tcp = || -> i64 {
            static P: std::sync::atomic::AtomicU16 = std::sync::atomic::AtomicU16::new(27100);
            loop {
                let port = P.fetch_add(1, Ordering::Relaxed);
                if std::net::TcpListener::bind(("127.0.0.1", port)).is_ok() {
                    return port as i64;
                }
            }
        };

        let target_ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target_port = target_ln.local_addr().unwrap().port() as i64;
        let target_task = tokio::spawn(async move {
            while let Ok((mut s, _)) = target_ln.accept().await {
                let _ = s.set_nodelay(true);
                tokio::spawn(async move {
                    let (mut r, mut w) = s.split();
                    let _ = tokio::io::copy(&mut r, &mut w).await;
                    let _ = w.shutdown().await;
                });
            }
        });

        // 160ms RTT (80ms each way) order-preserving TCP fiber delay proxy
        let one_way = Duration::from_millis(80);
        let srv_transport_port = reserve_tcp();
        let proxy_ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_port = proxy_ln.local_addr().unwrap().port() as i64;
        let srv_addr_str = format!("127.0.0.1:{srv_transport_port}");
        let tcp_proxy_task = tokio::spawn(async move {
            while let Ok((cli_s, _)) = proxy_ln.accept().await {
                let _ = cli_s.set_nodelay(true);
                let dst = srv_addr_str.clone();
                tokio::spawn(async move {
                    let Ok(srv_s) = TcpStream::connect(&dst).await else { return };
                    let _ = srv_s.set_nodelay(true);
                    let (cr, cw) = cli_s.into_split();
                    let (sr, sw) = srv_s.into_split();
                    let pipe = |mut r: tokio::net::tcp::OwnedReadHalf,
                                mut w: tokio::net::tcp::OwnedWriteHalf| async move {
                        let (tx, mut rx) =
                            mpsc::unbounded_channel::<Option<(std::time::Instant, Vec<u8>)>>();
                        let writer = tokio::spawn(async move {
                            while let Some(item) = rx.recv().await {
                                match item {
                                    Some((due, data)) => {
                                        tokio::time::sleep_until(tokio::time::Instant::from_std(due))
                                            .await;
                                        if w.write_all(&data).await.is_err() {
                                            break;
                                        }
                                    }
                                    None => {
                                        let _ = w.shutdown().await;
                                        break;
                                    }
                                }
                            }
                        });
                        let mut buf = [0u8; 32768];
                        loop {
                            match r.read(&mut buf).await {
                                Ok(0) => {
                                    let _ = tx.send(None);
                                    break;
                                }
                                Ok(n) => {
                                    let _ = tx.send(Some((
                                        std::time::Instant::now() + one_way,
                                        buf[..n].to_vec(),
                                    )));
                                }
                                Err(_) => break,
                            }
                        }
                        let _ = writer.await;
                    };
                    let _ = tokio::join!(pipe(cr, sw), pipe(sr, cw));
                });
            }
        });

        let (x_priv, x_pub) = generate_x25519().unwrap();
        let srv_local = LocalTLS {
            protocol: "vless".to_string(),
            transport_security: "tls".to_string(),
            flow: FLOW_VISION.to_string(),
            listen_host: "127.0.0.1".to_string(),
            listen_port: srv_transport_port,
            reality: Reality {
                dest: "127.0.0.1:9".to_string(),
                private_key: x_priv,
                public_key: x_pub,
                short_id: "0102030405060708".to_string(),
                server_names: "www.cloudflare.com".to_string(),
                fingerprint: "chrome".to_string(),
                max_time_diff: "2m".to_string(),
                ..Default::default()
            },
            ..Default::default()
        };
        let srv_node = Node {
            id: "srv-tcp-ocean".to_string(),
            name: "srv-tcp-ocean".to_string(),
            role: "server".to_string(),
            address: "127.0.0.1".to_string(),
            port: proxy_port,
            connect_endpoints: vec![ConnectEndpoint {
                id: "ep-tcp".to_string(),
                name: "tcp-ocean".to_string(),
                host: "127.0.0.1".to_string(),
                port: proxy_port,
                enabled: true,
            }],
            tunnel: srv_local.clone(),
            ..Default::default()
        };
        let mut srv_for_cli = srv_node.clone();
        srv_for_cli.tunnel =
            derive_client_tunnel(&LocalTLS::default(), &srv_local, &srv_node).unwrap();
        let cli_node = Node {
            id: "cli-tcp-ocean".to_string(),
            name: "cli-tcp-ocean".to_string(),
            role: "client".to_string(),
            ..Default::default()
        };
        let bind = Binding {
            id: "bind-tcp-ocean".to_string(),
            server_id: srv_node.id.clone(),
            client_id: cli_node.id.clone(),
            uuid: "550e8400-e29b-41d4-a716-4466554400aa".to_string(),
            domain: "tcpocean.veilink.internal".to_string(),
            connect_endpoint_id: "ep-tcp".to_string(),
            ..Default::default()
        };

        let port_nomux = reserve_tcp();
        let port_smux = reserve_tcp();
        let port_h2mux = reserve_tcp();
        let mappings = vec![
            Mapping {
                id: "m-nomux".to_string(),
                name: "nomux".to_string(),
                server_id: srv_node.id.clone(),
                client_id: cli_node.id.clone(),
                binding_id: bind.id.clone(),
                connect_endpoint_id: "ep-tcp".to_string(),
                listen_host: "127.0.0.1".to_string(),
                listen_port: port_nomux,
                target_host: "127.0.0.1".to_string(),
                target_port,
                network: "tcp".to_string(),
                mux: false,
                pool: 4,
                enabled: true,
                ..Default::default()
            },
            Mapping {
                id: "m-smux".to_string(),
                name: "smux".to_string(),
                server_id: srv_node.id.clone(),
                client_id: cli_node.id.clone(),
                binding_id: bind.id.clone(),
                connect_endpoint_id: "ep-tcp".to_string(),
                listen_host: "127.0.0.1".to_string(),
                listen_port: port_smux,
                target_host: "127.0.0.1".to_string(),
                target_port,
                network: "tcp".to_string(),
                mux: true,
                mux_type: "smux".to_string(),
                pool: 4,
                enabled: true,
                ..Default::default()
            },
            Mapping {
                id: "m-h2mux".to_string(),
                name: "h2mux".to_string(),
                server_id: srv_node.id.clone(),
                client_id: cli_node.id.clone(),
                binding_id: bind.id.clone(),
                connect_endpoint_id: "ep-tcp".to_string(),
                listen_host: "127.0.0.1".to_string(),
                listen_port: port_h2mux,
                target_host: "127.0.0.1".to_string(),
                target_port,
                network: "tcp".to_string(),
                mux: true,
                mux_type: "h2mux".to_string(),
                pool: 4,
                enabled: true,
                ..Default::default()
            },
        ];

        let srv_rt = Runtime::new(srv_local);
        let cli_rt = Runtime::new(LocalTLS::default());
        srv_rt
            .apply(Snapshot {
                revision: 1,
                node: srv_node.clone(),
                nodes: vec![srv_node],
                bindings: vec![bind.clone()],
                mappings: mappings.clone(),
            })
            .unwrap();
        cli_rt
            .apply(Snapshot {
                revision: 1,
                node: cli_node,
                nodes: vec![srv_for_cli],
                bindings: vec![bind.clone()],
                mappings,
            })
            .unwrap();

        // Allow session + standby pool + eager smux/h2mux carriers to pre-warm over 160ms RTT
        tokio::time::sleep(Duration::from_millis(1200)).await;
        assert!(srv_rt.linked_bindings().contains(&bind.id));

        for (label, port) in [
            ("TCP REALITY+Vision mux=false (standby)", port_nomux),
            ("TCP REALITY+Vision mux=smux (0-RTT)", port_smux),
            ("TCP REALITY+Vision mux=h2mux (0-RTT)", port_h2mux),
        ] {
            let mut mode_ttfbs = Vec::new();
            for seq in 0..3u32 {
                let t0 = std::time::Instant::now();
                let mut s = TcpStream::connect(format!("127.0.0.1:{port}"))
                    .await
                    .unwrap();
                let _ = s.set_nodelay(true);
                let msg = format!("Hello-{label}-{seq}");
                s.write_all(msg.as_bytes()).await.unwrap();
                s.shutdown().await.unwrap();
                let mut got = Vec::new();
                tokio::time::timeout(Duration::from_secs(3), s.read_to_end(&mut got))
                    .await
                    .unwrap()
                    .unwrap();
                let ms = t0.elapsed().as_millis();
                assert_eq!(got, msg.as_bytes());
                mode_ttfbs.push(ms);
            }
            eprintln!("[{label} @ 160ms RTT] 3 consecutive TTFBs (ms) = {:?}", mode_ttfbs);
            for &ms in &mode_ttfbs {
                assert!(
                    ms < 275,
                    "{label} TTFB over 160ms RTT must be ~1 RTT (<275ms), got {}ms",
                    ms
                );
            }
        }

        let _ = cli_rt.close();
        let _ = srv_rt.close();
        tcp_proxy_task.abort();
        target_task.abort();
    }

    #[tokio::test]
    async fn plain_vless_masquerade_xhttp_anti_oracle_and_vless_enc_random_defaults() {
        // 1. VLESS Encryption generator must default to zero-header-fingerprint `random` mode
        let (x_dec, x_enc, pq_dec, pq_enc) = generate_vless_enc().unwrap();
        assert!(x_dec.contains(".random.") && !x_dec.contains(".native."));
        assert!(x_enc.contains(".random.") && !x_enc.contains(".native."));
        assert!(pq_dec.contains(".random.") && !pq_dec.contains(".native."));
        assert!(pq_enc.contains(".random.") && !pq_enc.contains(".native."));

        // 2. XHTTP default headers & UA must contain zero `Veilink` or `Electron` brand strings
        assert!(!xhttp::DEFAULT_USER_AGENT.contains("Electron"));
        assert!(!xhttp::DEFAULT_USER_AGENT.to_ascii_lowercase().contains("veilink"));
        let xcfg = XHTTP {
            session_id_placement: "header".to_string(),
            seq_placement: "header".to_string(),
            uplink_data_placement: "header".to_string(),
            ..Default::default()
        };
        assert_eq!(xhttp_session_key(&xcfg), "X-Session-Id");
        assert_eq!(xhttp_sequence_key(&xcfg), "X-Request-Seq");
        assert_eq!(xhttp_data_key(&xcfg), "X-Payload-Data");

        // 3. XHTTP server must NOT leak path existence via OPTIONS / or 400 vs 404
        let (ca_pem, cert_pem, key_pem) = generate_test_cert("probe.matrix.example.com");
        let x_local = LocalTLS {
            protocol: "vless".to_string(),
            transport_security: "tls".to_string(),
            cert_pem: cert_pem.clone(),
            key_pem: key_pem.clone(),
            ca_pem: ca_pem.clone(),
            xhttp: XHTTP {
                path: "/secret-xhttp/".to_string(),
                mode: "packet-up".to_string(),
                tls: true,
                http_version: "1.1".to_string(),
                ..Default::default()
            },
            ..Default::default()
        };
        let x_ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let x_addr = x_ln.local_addr().unwrap();
        let x_acc = tokio_rustls::TlsAcceptor::from(build_tls_server_config(&x_local).unwrap());
        let x_state = xhttp::XhttpServerState::new();
        let x_srv_local = x_local.clone();
        let x_task = tokio::spawn(async move {
            while let Ok((tcp, _)) = x_ln.accept().await {
                let acc = x_acc.clone();
                let lc = x_srv_local.clone();
                let st = x_state.clone();
                tokio::spawn(async move {
                    if let Ok(tls) = acc.accept(tcp).await {
                        xhttp::handle_xhttp_server_conn(Box::new(tls), lc, st, |_| {}).await;
                    }
                });
            }
        });

        let cli_tls = tokio_rustls::TlsConnector::from(
            build_tls_client_config_with_sni(&x_local, true).unwrap(),
        );
        // 3a. OPTIONS on `/` (wrong path) must return 404, NOT 200 CORS oracle
        {
            let tcp = TcpStream::connect(x_addr).await.unwrap();
            let sni = ServerName::try_from("probe.matrix.example.com".to_string()).unwrap();
            let mut tls = cli_tls.connect(sni, tcp).await.unwrap();
            tls.write_all(
                b"OPTIONS / HTTP/1.1\r\nHost: probe.matrix.example.com\r\nOrigin: https://example.com\r\nAccess-Control-Request-Method: POST\r\n\r\n",
            )
            .await
            .unwrap();
            let mut buf = [0u8; 256];
            let n = tls.read(&mut buf).await.unwrap();
            let head = String::from_utf8_lossy(&buf[..n]);
            assert!(
                head.starts_with("HTTP/1.1 404"),
                "OPTIONS / must return 404 instead of leaking XHTTP server, got: {}",
                head
            );
        }
        // 3b. Unpadded GET on `/secret-xhttp/` must return uniform 404, NOT 400 path oracle
        {
            let tcp = TcpStream::connect(x_addr).await.unwrap();
            let sni = ServerName::try_from("probe.matrix.example.com".to_string()).unwrap();
            let mut tls = cli_tls.connect(sni, tcp).await.unwrap();
            tls.write_all(b"GET /secret-xhttp/ HTTP/1.1\r\nHost: probe.matrix.example.com\r\n\r\n")
                .await
                .unwrap();
            let mut buf = [0u8; 256];
            let n = tls.read(&mut buf).await.unwrap();
            let head = String::from_utf8_lossy(&buf[..n]);
            assert!(
                head.starts_with("HTTP/1.1 404"),
                "unpadded request to base path must return uniform 404, got: {}",
                head
            );
        }
        x_task.abort();

        // 4. Plain VLESS + TLS active HTTP/1.1 probe must receive realistic Nginx 404 HTML instead of silent FIN
        let v_port = reserve_free_tcp_port();
        let v_local = LocalTLS {
            protocol: "vless".to_string(),
            transport_security: "tls".to_string(),
            listen_host: "127.0.0.1".to_string(),
            listen_port: v_port,
            cert_pem,
            key_pem,
            ca_pem,
            ..Default::default()
        };
        let srv_node = Node {
            id: "srv-probe".to_string(),
            name: "srv-probe".to_string(),
            role: "server".to_string(),
            address: "probe.matrix.example.com".to_string(),
            port: v_port,
            tunnel: v_local.clone(),
            ..Default::default()
        };
        let bind = Binding {
            id: "bind-probe".to_string(),
            server_id: "srv-probe".to_string(),
            client_id: "cli-probe".to_string(),
            uuid: "550e8400-e29b-41d4-a716-4466554400fe".to_string(),
            domain: "probe.matrix.example.com".to_string(),
            ..Default::default()
        };
        let srv_rt = Runtime::new(v_local);
        srv_rt
            .apply(Snapshot {
                revision: 1,
                node: srv_node.clone(),
                nodes: vec![srv_node],
                bindings: vec![bind],
                mappings: Vec::new(),
            })
            .unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;

        let tcp = TcpStream::connect(format!("127.0.0.1:{v_port}"))
            .await
            .unwrap();
        let sni = ServerName::try_from("probe.matrix.example.com".to_string()).unwrap();
        let mut tls = cli_tls.connect(sni, tcp).await.unwrap();
        tls.write_all(b"GET / HTTP/1.1\r\nHost: probe.matrix.example.com\r\n\r\n")
            .await
            .unwrap();
        let mut resp = Vec::new();
        tls.read_to_end(&mut resp).await.unwrap();
        let resp_str = String::from_utf8_lossy(&resp);
        assert!(
            resp_str.starts_with("HTTP/1.1 404 Not Found\r\nServer: nginx\r\n"),
            "plain VLESS+TLS HTTP probe must receive Nginx 404 masquerade, got: {}",
            resp_str
        );
        let _ = srv_rt.close();
    }

    #[tokio::test]
    async fn reconcile_endpoint_rename_and_pool_shrink_preserve_active_ssh_mux_stream() {
        let ssh_ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ssh_port = ssh_ln.local_addr().unwrap().port() as i64;
        let ssh_srv = tokio::spawn(async move {
            while let Ok((mut s, _)) = ssh_ln.accept().await {
                tokio::spawn(async move {
                    let _ = s.write_all(b"SSH-2.0-OpenSSH_9.9\r\n").await;
                    let (mut r, mut w) = s.into_split();
                    let _ = tokio::io::copy(&mut r, &mut w).await;
                    let _ = w.shutdown().await;
                });
            }
        });

        let srv_port = reserve_free_tcp_port();
        let map_port = reserve_free_tcp_port();
        let (x_priv, x_pub) = generate_x25519().unwrap();
        let srv_local = LocalTLS {
            protocol: "vless".to_string(),
            transport_security: "tls".to_string(),
            flow: FLOW_VISION.to_string(),
            listen_host: "127.0.0.1".to_string(),
            listen_port: srv_port,
            reality: Reality {
                dest: "127.0.0.1:9".to_string(),
                private_key: x_priv,
                public_key: x_pub,
                short_id: "aabbccdd".to_string(),
                server_names: "www.cloudflare.com".to_string(),
                fingerprint: "chrome".to_string(),
                ..Default::default()
            },
            ..Default::default()
        };
        let make_srv_node = |ep_name: &str| Node {
            id: "srv-ssh".to_string(),
            name: "srv-ssh".to_string(),
            role: "server".to_string(),
            address: "127.0.0.1".to_string(),
            port: srv_port,
            connect_endpoints: vec![ConnectEndpoint {
                id: "ep-main".to_string(),
                name: ep_name.to_string(),
                host: "127.0.0.1".to_string(),
                port: srv_port,
                enabled: true,
            }],
            tunnel: srv_local.clone(),
            ..Default::default()
        };
        let cli_node = Node {
            id: "cli-ssh".to_string(),
            name: "cli-ssh".to_string(),
            role: "client".to_string(),
            ..Default::default()
        };
        let bind = Binding {
            id: "bind-ssh".to_string(),
            server_id: "srv-ssh".to_string(),
            client_id: "cli-ssh".to_string(),
            uuid: "550e8400-e29b-41d4-a716-446655440077".to_string(),
            domain: "ssh.veilink.internal".to_string(),
            connect_endpoint_id: "ep-main".to_string(),
            ..Default::default()
        };
        let make_mapping = |pool: i64| Mapping {
            id: "map-ssh".to_string(),
            name: "ssh".to_string(),
            server_id: "srv-ssh".to_string(),
            client_id: "cli-ssh".to_string(),
            binding_id: "bind-ssh".to_string(),
            connect_endpoint_id: "ep-main".to_string(),
            listen_host: "127.0.0.1".to_string(),
            listen_port: map_port,
            target_host: "127.0.0.1".to_string(),
            target_port: ssh_port,
            network: "tcp".to_string(),
            mux: true,
            mux_type: "yamux".to_string(),
            pool,
            enabled: true,
            ..Default::default()
        };

        let srv1 = make_srv_node("Tokyo Primary");
        let mut srv1_cli = srv1.clone();
        srv1_cli.tunnel = derive_client_tunnel(&LocalTLS::default(), &srv_local, &srv1).unwrap();

        let srv_rt = Runtime::new(srv_local.clone());
        let cli_rt = Runtime::new(LocalTLS::default());
        srv_rt
            .apply(Snapshot {
                revision: 1,
                node: srv1.clone(),
                nodes: vec![srv1],
                bindings: vec![bind.clone()],
                mappings: vec![make_mapping(4)],
            })
            .unwrap();
        cli_rt
            .apply(Snapshot {
                revision: 1,
                node: cli_node.clone(),
                nodes: vec![srv1_cli],
                bindings: vec![bind.clone()],
                mappings: vec![make_mapping(4)],
            })
            .unwrap();

        for _ in 0..80 {
            if srv_rt.linked_bindings().contains(&bind.id)
                && cli_rt.linked_bindings().contains(&bind.id)
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert!(srv_rt.linked_bindings().contains(&bind.id));

        // Open 4 concurrent SSH sessions (spreading across workers 0..4), including worker #3!
        let mut ssh_clients = Vec::new();
        for i in 0..4 {
            let mut c = TcpStream::connect(format!("127.0.0.1:{map_port}"))
                .await
                .unwrap();
            let mut banner = [0u8; 21];
            c.read_exact(&mut banner).await.unwrap();
            assert_eq!(&banner, b"SSH-2.0-OpenSSH_9.9\r\n");
            let hello = format!("cmd-{i}\n");
            c.write_all(hello.as_bytes()).await.unwrap();
            let mut echoed = vec![0u8; hello.len()];
            c.read_exact(&mut echoed).await.unwrap();
            assert_eq!(echoed, hello.as_bytes());
            ssh_clients.push(c);
        }

        // Hot-reconcile: rename ConnectEndpoint AND shrink pool from 4 -> 1!
        let srv2 = make_srv_node("Tokyo Renamed Label");
        let mut srv2_cli = srv2.clone();
        srv2_cli.tunnel = derive_client_tunnel(&LocalTLS::default(), &srv_local, &srv2).unwrap();
        srv_rt
            .apply(Snapshot {
                revision: 2,
                node: srv2.clone(),
                nodes: vec![srv2],
                bindings: vec![bind.clone()],
                mappings: vec![make_mapping(1)],
            })
            .unwrap();
        cli_rt
            .apply(Snapshot {
                revision: 2,
                node: cli_node,
                nodes: vec![srv2_cli],
                bindings: vec![bind],
                mappings: vec![make_mapping(1)],
            })
            .unwrap();
        tokio::time::sleep(Duration::from_millis(120)).await;

        // Every single active SSH session (including those on drained workers 1..3) MUST stay alive!
        for (i, c) in ssh_clients.iter_mut().enumerate() {
            let msg = format!("after-reconcile-keepalive-{i}\n");
            c.write_all(msg.as_bytes()).await.unwrap();
            let mut echoed = vec![0u8; msg.len()];
            tokio::time::timeout(Duration::from_secs(2), c.read_exact(&mut echoed))
                .await
                .expect("SSH session must not freeze or disconnect on endpoint rename / pool shrink")
                .unwrap();
            assert_eq!(echoed, msg.as_bytes());
        }

        drop(ssh_clients);
        let _ = cli_rt.close();
        let _ = srv_rt.close();
        ssh_srv.abort();
    }

    #[tokio::test]
    async fn tsubasa_udp_route_drops_cross_binding_sid_spoof() {
        let visitor_b = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let visitor_b_addr = visitor_b.local_addr().unwrap();
        let mapping_sock = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let traffic_b = MappingTraffic::new(true);
        let limiter_b = BandwidthLimiter::new(0);
        let routes: TsubasaUdpRouteMap = Arc::new(Mutex::new(HashMap::new()));
        let sid = 7u32;
        routes.lock().unwrap().insert(
            ("binding-b".to_string(), sid),
            (
                visitor_b_addr,
                mapping_sock,
                "map-b".to_string(),
                traffic_b.clone(),
                limiter_b,
            ),
        );

        let delivered_spoof =
            forward_tsubasa_udp_datagram(&routes, "binding-a", sid, b"spoofed").await;
        assert!(
            !delivered_spoof,
            "datagram from binding-a must never match binding-b's UDP route sid"
        );
        let mut buf = [0u8; 64];
        assert!(
            tokio::time::timeout(Duration::from_millis(80), visitor_b.recv_from(&mut buf))
                .await
                .is_err(),
            "visitor-b must not receive spoofed UDP reply from binding-a"
        );
        assert_eq!(traffic_b.down.load(Ordering::Relaxed), 0);

        let delivered_legit =
            forward_tsubasa_udp_datagram(&routes, "binding-b", sid, b"legit").await;
        assert!(delivered_legit, "datagram from binding-b must forward to visitor-b");
        let (n, _) =
            tokio::time::timeout(Duration::from_secs(1), visitor_b.recv_from(&mut buf))
                .await
                .expect("expected legit UDP reply")
                .unwrap();
        assert_eq!(&buf[..n], b"legit");
        assert_eq!(traffic_b.down.load(Ordering::Relaxed), 5);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn hy2_udp_route_drops_cross_binding_sid_spoof() {
        let reserve_udp = || -> i64 {
            let s = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
            s.local_addr().unwrap().port() as i64
        };
        let hy2_port = reserve_udp();
        let map_udp_port = reserve_udp();
        let target_udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let target_udp_port = target_udp.local_addr().unwrap().port() as i64;

        let (ca_pem, cert_pem, key_pem) = generate_test_cert("127.0.0.1");
        let hy2_srv_local = LocalTLS {
            protocol: "hysteria2".to_string(),
            transport_security: "tls".to_string(),
            cert_pem,
            key_pem,
            ca_pem: ca_pem.clone(),
            listen_host: "127.0.0.1".to_string(),
            listen_port: hy2_port,
            hysteria2: Hysteria2 {
                password: "hy2-cross-binding-pw".to_string(),
            },
            ..Default::default()
        };
        let hy2_cli_local = LocalTLS {
            protocol: "hysteria2".to_string(),
            transport_security: "tls".to_string(),
            ca_pem,
            hysteria2: Hysteria2 {
                password: "hy2-cross-binding-pw".to_string(),
            },
            ..Default::default()
        };

        let srv_node = Node {
            id: "srv-hy2-iso".to_string(),
            name: "srv-hy2-iso".to_string(),
            role: "server".to_string(),
            address: "127.0.0.1".to_string(),
            port: hy2_port,
            connect_endpoints: vec![ConnectEndpoint {
                id: "ep-hy2".to_string(),
                name: "hy2".to_string(),
                host: "127.0.0.1".to_string(),
                port: hy2_port,
                enabled: true,
            }],
            tunnel: hy2_srv_local.clone(),
            ..Default::default()
        };
        let bind_a = Binding {
            id: "bind-hy2-a".to_string(),
            server_id: srv_node.id.clone(),
            client_id: "cli-hy2-a".to_string(),
            uuid: "11111111-1111-4111-8111-111111111111".to_string(),
            domain: "a.veilink.internal".to_string(),
            connect_endpoint_id: "ep-hy2".to_string(),
            ..Default::default()
        };
        let bind_b = Binding {
            id: "bind-hy2-b".to_string(),
            server_id: srv_node.id.clone(),
            client_id: "cli-hy2-b".to_string(),
            uuid: "22222222-2222-4222-8222-222222222222".to_string(),
            domain: "b.veilink.internal".to_string(),
            connect_endpoint_id: "ep-hy2".to_string(),
            ..Default::default()
        };
        let map_b = Mapping {
            id: "map-hy2-udp-b".to_string(),
            name: "udp-b".to_string(),
            server_id: srv_node.id.clone(),
            client_id: "cli-hy2-b".to_string(),
            binding_id: bind_b.id.clone(),
            connect_endpoint_id: "ep-hy2".to_string(),
            listen_host: "127.0.0.1".to_string(),
            listen_port: map_udp_port,
            target_host: "127.0.0.1".to_string(),
            target_port: target_udp_port,
            network: "udp".to_string(),
            pool: 1,
            enabled: true,
            ..Default::default()
        };

        let srv_rt = Runtime::new(hy2_srv_local);
        srv_rt
            .apply(Snapshot {
                revision: 1,
                node: srv_node.clone(),
                nodes: vec![srv_node],
                bindings: vec![bind_a.clone(), bind_b.clone()],
                mappings: vec![map_b],
            })
            .unwrap();

        let srv_sa: SocketAddr = format!("127.0.0.1:{hy2_port}").parse().unwrap();
        let sess_b =
            hysteria2::hy2_connect_session(srv_sa, &hy2_cli_local, &bind_b, "127.0.0.1")
                .await
                .expect("connect bind_b");
        let sess_a =
            hysteria2::hy2_connect_session(srv_sa, &hy2_cli_local, &bind_a, "127.0.0.1")
                .await
                .expect("connect bind_a");

        // Wait briefly for server to register both Hysteria2 sessions.
        tokio::time::sleep(Duration::from_millis(60)).await;

        // Visitor B sends a UDP packet to map_udp_port -> forwarded to sess_b with sid = 1.
        let visitor_b = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        visitor_b
            .send_to(b"hello-from-visitor-b", format!("127.0.0.1:{map_udp_port}"))
            .await
            .unwrap();
        let dg_on_b = tokio::time::timeout(Duration::from_secs(2), sess_b.conn.read_datagram())
            .await
            .expect("sess_b datagram timeout")
            .unwrap();
        let mut defrag = hysteria2::Hy2UdpDefragmenter::new();
        let (sid_b, addr_b, payload_b) = defrag.push(&dg_on_b).expect("decode hy2 udp");
        assert_eq!(payload_b, b"hello-from-visitor-b");

        // Client A (different tenant binding!) attempts to forge a UDP reply for sid_b.
        for forged in hysteria2::encode_hy2_udp_datagrams(
            sid_b,
            1,
            &addr_b,
            b"spoofed-from-client-a",
            1200,
        ) {
            sess_a.conn.send_datagram(forged).unwrap();
        }
        let mut vbuf = [0u8; 128];
        assert!(
            tokio::time::timeout(Duration::from_millis(120), visitor_b.recv_from(&mut vbuf))
                .await
                .is_err(),
            "cross-binding Hysteria2 UDP datagram from bind-a must never reach visitor-b"
        );

        // Legitimate reply from Client B on sid_b MUST reach Visitor B.
        for legit in hysteria2::encode_hy2_udp_datagrams(
            sid_b,
            2,
            &addr_b,
            b"legit-from-client-b",
            1200,
        ) {
            sess_b.conn.send_datagram(legit).unwrap();
        }
        let (vn, _) =
            tokio::time::timeout(Duration::from_secs(2), visitor_b.recv_from(&mut vbuf))
                .await
                .expect("visitor_b should receive legit reply from bind-b")
                .unwrap();
        assert_eq!(&vbuf[..vn], b"legit-from-client-b");

        drop(sess_a);
        drop(sess_b);
        drop(target_udp);
        let _ = srv_rt.close();
    }
}

//! Tsubasa transport session bridge: server multi-port endpoint, client
//! multi-path dialer, `SizeAutoShaper` framing/reassembly, and Veilink
//! reverse TCP/UDP session integration.

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Weak};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use parking_lot::{Mutex, RwLock};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, watch, Notify};

use crate::model::{bandwidth_bytes, Binding, LocalTLS};
use crate::tunnel::mono_now_ms;

use super::crypto::{
    derive_base_psk_cached, derive_binding_psk, Caps, Initiator, KemStep, KemUpgradeExchange,
    MultiResponder, PathJoin, PeerKeyEntry, ReplyMeta, Session, PSK_SIZE,
};
use super::mimic_quic::{
    AcceptOutcome, ProbeRelay, QuicClientHandshake, QuicDataShaper, QuicServerAcceptor,
};
use super::obfs::{ObfsMode, Obfuscator, ShortObfuscator};
use super::parse_fallback_site;
use super::path::{
    decode_and_strip_fields, encode_keepalive_with_fields, FragReassembler, PathScheduler,
    PathStats, ShapeState, SizeAutoShaper, MAX_PATHS, RETIRED_FOR,
};
use super::stream::{
    TsubasaBidiStream, TsubasaStreamMux, FRAME_TYPE_MASK, TYPE_FRAG, TYPE_KEEPALIVE, TYPE_KEM,
    TYPE_PROBE, TYPE_PROBE_REQ,
};

const DATA_CHAN_CAP: usize = 512;
const CTRL_CHAN_CAP: usize = 256;
const ACCEPT_CHAN_CAP: usize = 128;
const MAX_PENDING_OBFS: usize = 256;
const PENDING_OBFS_TTL: Duration = Duration::from_secs(10);
const PEER_HINT_MAX_ENTRIES: usize = 4096;
const FALLBACK_DNS_REFRESH_SECS: u64 = 300;
const FALLBACK_DNS_RETRY_SECS: u64 = 15;
const UNAUTH_RATE_WINDOW: Duration = Duration::from_secs(1);
const UNAUTH_MAX_PER_IP_PER_SEC: u32 = 128;
const UNAUTH_LIMITER_MAX_IPS: usize = 4096;
const OBFS_CT_RESEND_MS: u64 = 180;
const KEYRING_REFRESH_MS: u64 = 100;
const MUX_TICK_MS: u64 = 15;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const OBFS_RETRY_MS: u64 = 200;
const QUIC_RETRY_MS: u64 = 250;
const PATH_JOIN_TIMEOUT: Duration = Duration::from_millis(450);

const BASE_CAPS: Caps = Caps::CAP_PQ
    .union(Caps::CAP_STREAM)
    .union(Caps::CAP_DATAGRAM)
    .union(Caps::CAP_310)
    .union(Caps::CAP_312)
    .union(Caps::CAP_BACK)
    .union(Caps::CAP_TWO_KEYS)
    .union(Caps::CAP_ELSEWHERE);

fn obfs_mode_of(local: &LocalTLS) -> ObfsMode {
    if local.tsubasa.effective_obfs_prefix() == "tls" {
        ObfsMode::Tls
    } else {
        ObfsMode::Plain
    }
}

fn tx_overhead_for(local: &LocalTLS, is_client: bool) -> usize {
    match local.tsubasa.effective_look() {
        "quic" => {
            if is_client {
                9 + 8 + 16
            } else {
                1 + 8 + 16
            }
        }
        _ => match obfs_mode_of(local) {
            ObfsMode::Tls => 5 + 8 + 16,
            ObfsMode::Plain => 8 + 16,
        },
    }
}

fn make_udp_socket(sa: SocketAddr) -> io::Result<std::net::UdpSocket> {
    let is_explicit_port = sa.port() != 0;
    if is_explicit_port {
        crate::tunnel::ensure_exclusive_bind(sa, true)?;
    }
    let sock = socket2::Socket::new(
        socket2::Domain::for_address(sa),
        socket2::Type::DGRAM,
        Some(socket2::Protocol::UDP),
    )?;
    if is_explicit_port {
        let _ = sock.set_reuse_address(true);
        #[cfg(unix)]
        let _ = sock.set_reuse_port(true);
    }
    let _ = sock.set_nonblocking(true);
    if let SocketAddr::V6(v6) = sa {
        let _ = sock.set_only_v6(!v6.ip().is_unspecified());
    }
    for sz in [2 * 1024 * 1024, 1024 * 1024, 512 * 1024] {
        if sock.set_recv_buffer_size(sz).is_ok() {
            break;
        }
    }
    for sz in [2 * 1024 * 1024, 1024 * 1024, 512 * 1024] {
        if sock.set_send_buffer_size(sz).is_ok() {
            break;
        }
    }
    sock.bind(&sa.into())?;
    let std_sock: std::net::UdpSocket = sock.into();
    if is_explicit_port {
        let actual = std_sock.local_addr().unwrap_or(sa);
        crate::tunnel::bound_addr_registry()
            .lock()
            .insert((true, actual));
    }
    Ok(std_sock)
}

fn make_client_udp_socket(target: SocketAddr) -> io::Result<Arc<UdpSocket>> {
    let bind_sa: SocketAddr = if target.is_ipv6() {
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
    for sz in [2 * 1024 * 1024, 1024 * 1024, 512 * 1024] {
        if sock.set_recv_buffer_size(sz).is_ok() {
            break;
        }
    }
    for sz in [2 * 1024 * 1024, 1024 * 1024, 512 * 1024] {
        if sock.set_send_buffer_size(sz).is_ok() {
            break;
        }
    }
    sock.bind(&bind_sa.into())?;
    sock.connect(&target.into())?;
    let std_s: std::net::UdpSocket = sock.into();
    Ok(Arc::new(UdpSocket::from_std(std_s)?))
}

fn listen_ip_str(host: &str) -> &str {
    let h = host.trim();
    if h.is_empty() {
        "0.0.0.0"
    } else {
        h
    }
}

fn expand_endpoint_addrs(endpoints: &[(SocketAddr, u16)]) -> Vec<SocketAddr> {
    let mut out = Vec::new();
    for &(base, port_count) in endpoints {
        let count = port_count.clamp(1, 16);
        let start = base.port();
        for offset in 0..count {
            let Some(port) = start.checked_add(offset) else {
                break;
            };
            if port == 0 {
                continue;
            }
            let sa = SocketAddr::new(base.ip(), port);
            if !out.contains(&sa) {
                out.push(sa);
            }
        }
    }
    out
}

fn encode_probe_req(probe_id: u32, target_wire_len: usize, tx_overhead: usize) -> Vec<u8> {
    let min_plain = 7usize;
    let target_plain = target_wire_len.saturating_sub(tx_overhead).max(min_plain);
    let mut frame = vec![0u8; target_plain];
    frame[0] = TYPE_PROBE_REQ;
    frame[1..5].copy_from_slice(&probe_id.to_be_bytes());
    frame[5..7].copy_from_slice(&(target_wire_len as u16).to_be_bytes());
    frame
}

fn encode_probe_reply(probe_id: u32, echoed_wire_len: u16) -> Vec<u8> {
    let mut frame = Vec::with_capacity(7);
    frame.push(TYPE_PROBE);
    frame.extend_from_slice(&probe_id.to_be_bytes());
    frame.extend_from_slice(&echoed_wire_len.to_be_bytes());
    frame
}

struct CtrlPacket {
    target_path: Option<u8>,
    frame: Vec<u8>,
}

#[derive(Clone)]
enum WireCodec {
    Obfs {
        full: Arc<Obfuscator>,
        short: Arc<ShortObfuscator>,
    },
    Quic {
        shaper: Arc<QuicDataShaper>,
    },
}

impl WireCodec {
    fn new(psk: &[u8; PSK_SIZE], is_quic: bool, mode: ObfsMode, is_client: bool) -> Self {
        if is_quic {
            Self::Quic {
                shaper: Arc::new(QuicDataShaper::new(psk, is_client, true)),
            }
        } else {
            Self::Obfs {
                full: Arc::new(Obfuscator::new(psk, mode)),
                short: Arc::new(ShortObfuscator::new(psk, mode)),
            }
        }
    }

    fn wrap_data(&self, pkt: &[u8]) -> Option<Vec<u8>> {
        match self {
            Self::Obfs { short, .. } => short.wrap(pkt),
            Self::Quic { shaper } => shaper.wrap(pkt),
        }
    }

    fn unwrap_data(&self, dgram: &[u8]) -> Option<Vec<u8>> {
        match self {
            Self::Obfs { short, .. } => short.unwrap(dgram),
            Self::Quic { shaper } => shaper.unwrap(dgram),
        }
    }

    fn peek_sid(&self, dgram: &[u8]) -> Option<u32> {
        match self {
            Self::Obfs { short, .. } => short.peek_sid(dgram),
            Self::Quic { shaper } => shaper.peek_sid(dgram),
        }
    }
}

struct BindingCodecEntry {
    binding: Binding,
    codec: WireCodec,
}

struct KeyringState {
    fingerprint: Vec<(String, String)>,
    entries: Vec<BindingCodecEntry>,
    by_binding: HashMap<String, usize>,
    obfs_responder: Option<MultiResponder>,
    quic_acceptor: Option<QuicServerAcceptor>,
}

impl KeyringState {
    fn empty() -> Self {
        Self {
            fingerprint: Vec::new(),
            entries: Vec::new(),
            by_binding: HashMap::new(),
            obfs_responder: None,
            quic_acceptor: None,
        }
    }
}

fn binding_fingerprint(bindings: &[Binding]) -> Vec<(String, String)> {
    let mut fp: Vec<(String, String)> = bindings
        .iter()
        .map(|b| (b.id.clone(), b.uuid.clone()))
        .collect();
    fp.sort();
    fp
}

async fn rebuild_keyring(local: &LocalTLS, bindings: &[Binding]) -> Result<KeyringState, String> {
    let base_psk = derive_base_psk_cached(&local.tsubasa.password).await?;
    let is_quic = local.tsubasa.effective_look() == "quic";
    let mode = obfs_mode_of(local);
    let mut entries = Vec::with_capacity(bindings.len());
    let mut by_binding = HashMap::with_capacity(bindings.len());
    let mut peer_entries = Vec::with_capacity(bindings.len());
    for (idx, b) in bindings.iter().enumerate() {
        let psk = derive_binding_psk(&base_psk, &b.uuid);
        peer_entries.push(PeerKeyEntry {
            binding_id: b.id.clone(),
            psk,
        });
        let codec = WireCodec::new(&psk, is_quic, mode, false);
        by_binding.insert(b.id.clone(), idx);
        entries.push(BindingCodecEntry {
            binding: b.clone(),
            codec,
        });
    }
    let (obfs_responder, quic_acceptor) = if is_quic {
        (None, Some(QuicServerAcceptor::new(peer_entries, BASE_CAPS)))
    } else {
        (Some(MultiResponder::new(peer_entries, BASE_CAPS)), None)
    };
    Ok(KeyringState {
        fingerprint: binding_fingerprint(bindings),
        entries,
        by_binding,
        obfs_responder,
        quic_acceptor,
    })
}

#[derive(Clone, Copy)]
struct ServerPathRoute {
    sock_idx: usize,
    peer_addr: SocketAddr,
}

struct SessionShared {
    crypto: Mutex<Session>,
    scheduler: Mutex<PathScheduler>,
    shaper: Mutex<SizeAutoShaper>,
    reasm: Mutex<FragReassembler>,
    closed: AtomicBool,
    max_payload: AtomicUsize,
    fec_enabled: bool,
    tx_overhead: usize,
    last_data_ms: Arc<AtomicU64>,
    aborts: Mutex<Vec<tokio::task::AbortHandle>>,
}

impl SessionShared {
    fn track_abort(&self, handle: tokio::task::AbortHandle) {
        let mut g = self.aborts.lock();
        if self.closed.load(Ordering::Acquire) {
            drop(g);
            handle.abort();
            return;
        }
        g.retain(|h| !h.is_finished());
        g.push(handle);
    }

    fn close_and_abort(&self, mux: &TsubasaStreamMux) {
        if !self.closed.swap(true, Ordering::AcqRel) {
            mux.close();
        }
        let handles: Vec<tokio::task::AbortHandle> = self.aborts.lock().drain(..).collect();
        for h in handles {
            h.abort();
        }
    }

    #[cfg(test)]
    fn abort_handles_snapshot(&self) -> Vec<tokio::task::AbortHandle> {
        self.aborts.lock().clone()
    }

    fn update_mux_budget(&self, mux: &TsubasaStreamMux) {
        let shape = self.shaper.lock().state();
        let next = shape.safe_plain_budget(self.tx_overhead, self.fec_enabled);
        let prev = self.max_payload.swap(next, Ordering::Relaxed);
        if prev != next {
            mux.set_max_payload(next);
        }
    }

    fn max_datagram_size(&self) -> usize {
        let mp = self.max_payload.load(Ordering::Relaxed);
        let src_budget = if self.fec_enabled {
            mp.saturating_sub(5)
        } else {
            mp
        }
        .max(32);
        src_budget.saturating_sub(1).max(16)
    }

    fn ingest_plaintext(
        &self,
        plain: &[u8],
        path: u8,
        num: u64,
        wire_len: usize,
        now_ms: u64,
        mux: &TsubasaStreamMux,
        ctrl_tx: &mpsc::Sender<CtrlPacket>,
    ) -> bool {
        self.last_data_ms.store(now_ms, Ordering::Relaxed);
        let is_latest = self.scheduler.lock().record_rx(path, num, wire_len, now_ms);
        let Some((fields, body)) = decode_and_strip_fields(plain) else {
            return is_latest;
        };
        if !fields.reports.is_empty() {
            let mut sched = self.scheduler.lock();
            for rep in &fields.reports {
                sched.ingest_report(rep, now_ms);
            }
        }
        if let Some(peer_shape) = fields.shape {
            let changed = self.shaper.lock().apply_peer_shape(peer_shape);
            if changed {
                self.update_mux_budget(mux);
            }
        }
        self.dispatch_clean_body(&body, path, wire_len, now_ms, mux, ctrl_tx, false);
        is_latest
    }

    #[allow(clippy::too_many_arguments)]
    fn dispatch_clean_body(
        &self,
        body: &[u8],
        path: u8,
        wire_len: usize,
        now_ms: u64,
        mux: &TsubasaStreamMux,
        ctrl_tx: &mpsc::Sender<CtrlPacket>,
        from_frag: bool,
    ) {
        let Some(&first) = body.first() else {
            return;
        };
        match first & FRAME_TYPE_MASK {
            TYPE_FRAG => {
                if from_frag {
                    return;
                }
                let assembled = self.reasm.lock().push(body);
                if let Some(full) = assembled {
                    self.dispatch_clean_body(&full, path, wire_len, now_ms, mux, ctrl_tx, true);
                }
            }
            TYPE_KEEPALIVE => {}
            TYPE_PROBE_REQ => {
                if body.len() >= 7 {
                    let probe_id = u32::from_be_bytes([body[1], body[2], body[3], body[4]]);
                    let echoed_len = wire_len.min(u16::MAX as usize) as u16;
                    let reply = encode_probe_reply(probe_id, echoed_len);
                    let _ = ctrl_tx.try_send(CtrlPacket {
                        target_path: Some(path),
                        frame: reply,
                    });
                }
            }
            TYPE_PROBE => {
                if body.len() >= 7 {
                    let probe_id = u32::from_be_bytes([body[1], body[2], body[3], body[4]]);
                    let echoed = u16::from_be_bytes([body[5], body[6]]);
                    let _ = self.shaper.lock().record_probe_ack(probe_id, echoed);
                }
            }
            TYPE_KEM => {}
            _ => {
                let _ = now_ms;
                mux.ingest_frame(body);
            }
        }
    }
}

fn classify_fallback_spec(
    spec: Option<(String, u16)>,
) -> (Option<SocketAddr>, Option<(String, u16)>) {
    let Some((host, port)) = spec else {
        return (None, None);
    };
    if let Ok(ip) = host.parse::<IpAddr>() {
        (Some(SocketAddr::new(ip, port)), None)
    } else {
        (None, Some((host, port)))
    }
}

struct PendingObfsSession {
    created_at: Instant,
    binding: Binding,
    codec: WireCodec,
    crypto: Mutex<Option<Session>>,
    kem: Mutex<KemUpgradeExchange>,
    ct_frames: Mutex<Option<Vec<Vec<u8>>>>,
    last_ct_send_ms: AtomicU64,
    closed: AtomicBool,
}

type ActiveServerSessionMap = RwLock<HashMap<String, HashMap<u32, Arc<ServerSessionInner>>>>;
type PendingObfsMap = HashMap<String, HashMap<u32, Arc<PendingObfsSession>>>;

fn close_and_evict_server_session(
    shared: &SessionShared,
    mux: &TsubasaStreamMux,
    active_sessions: &Weak<ActiveServerSessionMap>,
    binding_id: &str,
    sid: u32,
    pub_ptr: *const TsubasaServerSession,
) {
    shared.close_and_abort(mux);
    if let Some(map_arc) = active_sessions.upgrade() {
        let mut g = map_arc.write();
        let mut empty_bucket = false;
        if let Some(bucket) = g.get_mut(binding_id) {
            if bucket
                .get(&sid)
                .is_some_and(|cur| std::ptr::eq(Arc::as_ptr(&cur.pub_handle), pub_ptr))
            {
                bucket.remove(&sid);
            }
            empty_bucket = bucket.is_empty();
        }
        if empty_bucket {
            g.remove(binding_id);
        }
    }
}

struct ServerSessionInner {
    sid: u32,
    binding_id_arc: Arc<str>,
    binding: Binding,
    codec: WireCodec,
    shared: Arc<SessionShared>,
    mux: Arc<TsubasaStreamMux>,
    ctrl_tx: mpsc::Sender<CtrlPacket>,
    path_routes: RwLock<[Option<ServerPathRoute>; MAX_PATHS]>,
    pub_handle: Arc<TsubasaServerSession>,
    active_sessions: Weak<ActiveServerSessionMap>,
}

impl ServerSessionInner {
    fn route_for_path(&self, path: u8) -> Option<ServerPathRoute> {
        self.path_routes.read().get(path as usize).copied().flatten()
    }

    fn set_route(&self, path: u8, route: ServerPathRoute) {
        if let Some(slot) = self.path_routes.write().get_mut(path as usize) {
            *slot = Some(route);
        }
    }

    fn close(&self) {
        close_and_evict_server_session(
            &self.shared,
            &self.mux,
            &self.active_sessions,
            &self.binding.id,
            self.sid,
            Arc::as_ptr(&self.pub_handle),
        );
    }
}

pub struct TsubasaServerSession {
    pub binding: Binding,
    pub mux: Arc<TsubasaStreamMux>,
    pub active_streams: Arc<AtomicUsize>,
    pub last_data_ms: Arc<AtomicU64>,
    sid: u32,
    shared: Arc<SessionShared>,
    active_sessions: Weak<ActiveServerSessionMap>,
}

impl TsubasaServerSession {
    pub fn is_closed(&self) -> bool {
        self.shared.closed.load(Ordering::Acquire) || self.mux.is_closed()
    }

    pub fn close(&self) {
        close_and_evict_server_session(
            &self.shared,
            &self.mux,
            &self.active_sessions,
            &self.binding.id,
            self.sid,
            self as *const TsubasaServerSession,
        );
    }

    pub async fn open_reverse_tcp(&self, target_addr: &str) -> Result<TsubasaBidiStream, String> {
        if self.is_closed() {
            return Err("tsubasa server session closed".to_string());
        }
        self.mux
            .open_stream(target_addr)
            .await
            .map_err(|e| format!("tsubasa open reverse tcp: {e}"))
    }

    pub async fn open_reverse_tcp_with_init(
        &self,
        target_addr: &str,
        init_bytes: &[u8],
    ) -> Result<TsubasaBidiStream, String> {
        let mut stream = self.open_reverse_tcp(target_addr).await?;
        if !init_bytes.is_empty() {
            stream
                .write_all(init_bytes)
                .await
                .map_err(|e| format!("tsubasa write init: {e}"))?;
            let _ = stream.flush().await;
        }
        Ok(stream)
    }

    pub async fn accept_stream(&self) -> Result<(TsubasaBidiStream, String), io::Error> {
        self.mux.accept_stream().await
    }

    pub async fn send_datagram(&self, payload: Vec<u8>) -> Result<(), io::Error> {
        self.mux.send_datagram(payload).await
    }

    pub async fn recv_datagram(&self) -> Result<Vec<u8>, io::Error> {
        self.mux.recv_datagram().await
    }

    pub fn max_datagram_size(&self) -> usize {
        self.shared.max_datagram_size()
    }
}

struct ServerEndpointState {
    local: LocalTLS,
    is_quic: bool,
    fec_enabled: bool,
    rate_bps: u64,
    tx_overhead: usize,
    sockets: Vec<Arc<UdpSocket>>,
    spare_ports: Vec<u16>,
    bindings_ref: Arc<RwLock<Vec<Binding>>>,
    keyring: RwLock<Arc<KeyringState>>,
    keyring_ready: AtomicBool,
    keyring_ready_notify: Notify,
    pending_obfs: Mutex<PendingObfsMap>,
    active_sessions: Arc<ActiveServerSessionMap>,
    peer_hints: RwLock<HashMap<SocketAddr, (Arc<str>, u32)>>,
    unauth_limiter: Mutex<HashMap<IpAddr, (Instant, u32)>>,
    accept_tx: mpsc::Sender<Arc<TsubasaServerSession>>,
    closed: AtomicBool,
    #[cfg(test)]
    peer_hint_hits: AtomicU64,
    #[cfg(test)]
    binding_scan_count: AtomicU64,
}

impl ServerEndpointState {
    fn keyring_is_current(&self, kr: &KeyringState) -> bool {
        let snap = self.bindings_ref.read();
        kr.fingerprint == binding_fingerprint(&snap)
            && !(kr.entries.is_empty() && !snap.is_empty())
    }

    fn has_active_session(&self, binding_id: &str, sid: u32) -> bool {
        let guard = self.active_sessions.read();
        guard
            .get(binding_id)
            .and_then(|b| b.get(&sid))
            .is_some_and(|s| !s.shared.closed.load(Ordering::Acquire))
    }

    fn record_peer_hint(&self, peer_addr: SocketAddr, binding_id: Arc<str>, sid: u32) {
        let mut hints = self.peer_hints.write();
        if !hints.contains_key(&peer_addr) && hints.len() >= PEER_HINT_MAX_ENTRIES {
            if let Some(evict_key) = hints.keys().next().copied() {
                hints.remove(&evict_key);
            }
        }
        hints.insert(peer_addr, (binding_id, sid));
    }

    fn allow_unauth_handshake(&self, ip: IpAddr) -> bool {
        let now = Instant::now();
        let mut lim = self.unauth_limiter.lock();
        if !lim.contains_key(&ip) && lim.len() >= UNAUTH_LIMITER_MAX_IPS {
            lim.retain(|_, (start, _)| now.saturating_duration_since(*start) < UNAUTH_RATE_WINDOW);
            if lim.len() >= UNAUTH_LIMITER_MAX_IPS {
                if let Some(evict) = lim.keys().next().copied() {
                    lim.remove(&evict);
                }
            }
        }
        let entry = lim.entry(ip).or_insert((now, 0));
        if now.saturating_duration_since(entry.0) >= UNAUTH_RATE_WINDOW {
            *entry = (now, 1);
            true
        } else if entry.1 < UNAUTH_MAX_PER_IP_PER_SEC {
            entry.1 += 1;
            true
        } else {
            false
        }
    }

    fn ingest_authenticated_packet(
        &self,
        sess: &Arc<ServerSessionInner>,
        sock_idx: usize,
        peer_addr: SocketAddr,
        plain: &[u8],
        meta_path: u8,
        meta_num: u64,
        dgram_len: usize,
    ) {
        let now = mono_now_ms();
        {
            let mut sched = sess.shared.scheduler.lock();
            if !sched.is_path_active(meta_path) {
                sched.activate_path(meta_path, self.spare_ports[sock_idx], now);
            }
        }
        let route = ServerPathRoute {
            sock_idx,
            peer_addr,
        };
        let route_was_missing = sess.route_for_path(meta_path).is_none();
        if route_was_missing {
            sess.set_route(meta_path, route);
        }
        let is_latest = sess.shared.ingest_plaintext(
            plain,
            meta_path,
            meta_num,
            dgram_len,
            now,
            &sess.mux,
            &sess.ctrl_tx,
        );
        if is_latest && !route_was_missing {
            sess.set_route(meta_path, route);
        }
    }

    fn spawn_server_session(
        self: &Arc<Self>,
        binding: Binding,
        codec: WireCodec,
        session: Session,
        initial_route: ServerPathRoute,
    ) -> Arc<ServerSessionInner> {
        let sid = session.id();
        let (pkt_tx, mut pkt_rx) = mpsc::channel::<Vec<u8>>(DATA_CHAN_CAP);
        let (ctrl_tx, mut ctrl_rx) = mpsc::channel::<CtrlPacket>(CTRL_CHAN_CAP);
        let now_ms = mono_now_ms();
        let initial_shape = ShapeState::default_mtu();
        let initial_max_payload = initial_shape.safe_plain_budget(self.tx_overhead, self.fec_enabled);
        let mux = TsubasaStreamMux::new_with_fec(false, pkt_tx, initial_max_payload, self.fec_enabled);
        let last_data_ms = Arc::new(AtomicU64::new(0));
        let active_streams = Arc::new(AtomicUsize::new(0));
        let shared = Arc::new(SessionShared {
            crypto: Mutex::new(session),
            scheduler: Mutex::new(PathScheduler::new_at(
                self.spare_ports.clone(),
                1,
                self.rate_bps,
                now_ms,
            )),
            shaper: Mutex::new(SizeAutoShaper::new(self.tx_overhead)),
            reasm: Mutex::new(FragReassembler::new()),
            closed: AtomicBool::new(false),
            max_payload: AtomicUsize::new(initial_max_payload),
            fec_enabled: self.fec_enabled,
            tx_overhead: self.tx_overhead,
            last_data_ms: last_data_ms.clone(),
            aborts: Mutex::new(Vec::new()),
        });
        shared
            .scheduler
            .lock()
            .set_path_port(0, self.spare_ports[initial_route.sock_idx], now_ms);

        let mut routes = [None; MAX_PATHS];
        routes[0] = Some(initial_route);

        let active_weak = Arc::downgrade(&self.active_sessions);
        let pub_handle = Arc::new(TsubasaServerSession {
            binding: binding.clone(),
            mux: mux.clone(),
            active_streams,
            last_data_ms,
            sid,
            shared: shared.clone(),
            active_sessions: active_weak.clone(),
        });

        let inner = Arc::new(ServerSessionInner {
            sid,
            binding_id_arc: Arc::from(binding.id.as_str()),
            binding,
            codec: codec.clone(),
            shared: shared.clone(),
            mux: mux.clone(),
            ctrl_tx: ctrl_tx.clone(),
            path_routes: RwLock::new(routes),
            pub_handle: pub_handle.clone(),
            active_sessions: active_weak,
        });

        let sockets = self.sockets.clone();
        let spare_ports = self.spare_ports.clone();
        let inner_tx = inner.clone();
        let tx_task = tokio::spawn(async move {
            let limiter = inner_tx.shared.scheduler.lock().limiter();
            let send_plain = |frame: Vec<u8>, target_path: Option<u8>| {
                let now = mono_now_ms();
                let shaped = inner_tx.shared.shaper.lock().shape_frame(frame);
                let mut packets = Vec::with_capacity(shaped.len());
                for f in shaped {
                    let routes_snap = *inner_tx.path_routes.read();
                    let chosen_path = match target_path {
                        Some(p) if routes_snap.get(p as usize).copied().flatten().is_some() => p,
                        _ => inner_tx
                            .shared
                            .scheduler
                            .lock()
                            .pick_path(now, |p| {
                                routes_snap.get(p as usize).copied().flatten().is_some()
                            })
                            .unwrap_or(0),
                    };
                    let Some(route) = routes_snap.get(chosen_path as usize).copied().flatten() else {
                        continue;
                    };
                    let (sealed, ctr) = inner_tx.shared.crypto.lock().seal_path(chosen_path, false, &f);
                    let num = ctr & ((1u64 << 56) - 1);
                    let Some(wire) = inner_tx.codec.wrap_data(&sealed) else {
                        continue;
                    };
                    inner_tx.shared.scheduler.lock().record_tx(chosen_path, num, now);
                    packets.push((route, wire));
                }
                packets
            };

            loop {
                if inner_tx.shared.closed.load(Ordering::Acquire) || inner_tx.mux.is_closed() {
                    break;
                }
                let out_pkts = tokio::select! {
                    biased;
                    maybe_ctrl = ctrl_rx.recv() => {
                        let Some(ctrl) = maybe_ctrl else { break };
                        // Do not fragment probe requests; they are pre-sized to exact wire target.
                        if ctrl.frame.first().is_some_and(|b| (b & FRAME_TYPE_MASK) == TYPE_PROBE_REQ) {
                            let now = mono_now_ms();
                            let routes_snap = *inner_tx.path_routes.read();
                            let chosen = inner_tx
                                .shared
                                .scheduler
                                .lock()
                                .pick_path(now, |p| {
                                    routes_snap.get(p as usize).copied().flatten().is_some()
                                })
                                .unwrap_or(0);
                            if let Some(route) = routes_snap.get(chosen as usize).copied().flatten() {
                                let (sealed, ctr) = inner_tx
                                    .shared
                                    .crypto
                                    .lock()
                                    .seal_path(chosen, false, &ctrl.frame);
                                let num = ctr & ((1u64 << 56) - 1);
                                if let Some(wire) = inner_tx.codec.wrap_data(&sealed) {
                                    inner_tx.shared.scheduler.lock().record_tx(chosen, num, now);
                                    vec![(route, wire)]
                                } else {
                                    Vec::new()
                                }
                            } else {
                                Vec::new()
                            }
                        } else {
                            send_plain(ctrl.frame, ctrl.target_path)
                        }
                    }
                    maybe_data = pkt_rx.recv() => {
                        let Some(data) = maybe_data else { break };
                        let mut batch = send_plain(data, None);
                        for _ in 0..31 {
                            let Ok(more) = pkt_rx.try_recv() else { break };
                            batch.extend(send_plain(more, None));
                        }
                        inner_tx.mux.flush_pending_tx();
                        batch
                    }
                };
                for (route, wire) in out_pkts {
                    if let Some(ref lim) = limiter {
                        lim.wait(wire.len()).await;
                    }
                    if let Some(sock) = sockets.get(route.sock_idx) {
                        let _ = sock.send_to(&wire, route.peer_addr).await;
                    }
                }
            }
            let _ = spare_ports;
        });

        let inner_tick = inner.clone();
        let ctrl_tx_tick = ctrl_tx.clone();
        let tx_overhead = self.tx_overhead;
        let tick_task = tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_millis(MUX_TICK_MS));
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            // Fire initial probe sweep immediately on session creation.
            let init_now = mono_now_ms();
            let init_probes = inner_tick.shared.shaper.lock().start_sweep(init_now);
            for (pid, sz) in init_probes {
                let frame = encode_probe_req(pid, sz, tx_overhead);
                let _ = ctrl_tx_tick.try_send(CtrlPacket {
                    target_path: None,
                    frame,
                });
            }
            loop {
                interval.tick().await;
                if inner_tick.shared.closed.load(Ordering::Acquire) || inner_tick.mux.is_closed() {
                    break;
                }
                let now = mono_now_ms();
                if inner_tick.shared.last_data_ms.load(Ordering::Relaxed) == 0
                    && now.saturating_sub(init_now) >= 5_000
                {
                    inner_tick.close();
                    break;
                }
                inner_tick.mux.tick(now);

                let (probes, shape_changed) = inner_tick.shared.shaper.lock().tick(now);
                if shape_changed {
                    inner_tick.shared.update_mux_budget(&inner_tick.mux);
                }
                for (pid, sz) in probes {
                    let frame = encode_probe_req(pid, sz, tx_overhead);
                    let _ = ctrl_tx_tick.try_send(CtrlPacket {
                        target_path: None,
                        frame,
                    });
                }

                let (send_ka, reports) = {
                    let mut sched = inner_tick.shared.scheduler.lock();
                    let _ = sched.tick_score(now);
                    if sched.should_send_keepalive(now) {
                        (true, sched.collect_reports(now))
                    } else {
                        (false, Vec::new())
                    }
                };
                let peer_shape = inner_tick.shared.shaper.lock().take_peer_update();
                if send_ka || peer_shape.is_some() {
                    let ka = encode_keepalive_with_fields(TYPE_KEEPALIVE, &reports, peer_shape);
                    let routes_snap = *inner_tick.path_routes.read();
                    if !reports.is_empty() {
                        // Send each path's report back along a healthy path (preferring own path
                        // unless it has gone silent).
                        let _ = ctrl_tx_tick.try_send(CtrlPacket {
                            target_path: None,
                            frame: ka,
                        });
                    } else {
                        let first_active = routes_snap.iter().position(|r| r.is_some()).map(|i| i as u8);
                        let _ = ctrl_tx_tick.try_send(CtrlPacket {
                            target_path: first_active,
                            frame: ka,
                        });
                    }
                }
            }
            if let Some(map_arc) = inner_tick.active_sessions.upgrade() {
                let mut g = map_arc.write();
                let mut empty_bucket = false;
                if let Some(bucket) = g.get_mut(inner_tick.binding.id.as_str()) {
                    if bucket
                        .get(&inner_tick.sid)
                        .is_some_and(|cur| Arc::ptr_eq(cur, &inner_tick))
                    {
                        bucket.remove(&inner_tick.sid);
                    }
                    empty_bucket = bucket.is_empty();
                }
                if empty_bucket {
                    g.remove(inner_tick.binding.id.as_str());
                }
            }
        });

        inner.shared.track_abort(tx_task.abort_handle());
        inner.shared.track_abort(tick_task.abort_handle());
        inner
    }

    fn promote_session(
        self: &Arc<Self>,
        binding: Binding,
        codec: WireCodec,
        session: Session,
        route: ServerPathRoute,
    ) -> Option<Arc<ServerSessionInner>> {
        if self.closed.load(Ordering::Acquire) {
            return None;
        }
        let sid = session.id();
        let bid = binding.id.clone();
        let inner = self.spawn_server_session(binding, codec, session, route);
        let pub_sess = inner.pub_handle.clone();
        self.active_sessions
            .write()
            .entry(bid)
            .or_default()
            .insert(sid, inner.clone());
        if self.accept_tx.try_send(pub_sess).is_err() {
            inner.close();
            return None;
        }
        Some(inner)
    }

    async fn handle_datagram(
        self: &Arc<Self>,
        sock_idx: usize,
        peer_addr: SocketAddr,
        dgram: &[u8],
        probe_relay: Option<&ProbeRelay>,
    ) {
        let kr = self.keyring.read().clone();
        if kr.entries.is_empty() {
            if self.keyring_is_current(&kr) {
                if let Some(pr) = probe_relay {
                    if self.allow_unauth_handshake(peer_addr.ip()) {
                        pr.forward_with_sock(peer_addr, dgram, &self.sockets[sock_idx])
                            .await;
                    }
                }
            }
            return;
        }

        // 1a. O(1) fast path: try peer_addr hint cached after prior AEAD success.
        let hint_opt = self.peer_hints.read().get(&peer_addr).cloned();
        if let Some((bid_arc, sid)) = hint_opt {
            if kr.by_binding.contains_key(&*bid_arc) {
                let sess_opt = self
                    .active_sessions
                    .read()
                    .get(&*bid_arc)
                    .and_then(|b| b.get(&sid))
                    .cloned();
                if let Some(sess) = sess_opt {
                    if !sess.shared.closed.load(Ordering::Acquire) {
                        if let Some(unwrapped) = sess.codec.unwrap_data(dgram) {
                            let opened = sess.shared.crypto.lock().open_packet(&unwrapped);
                            if let Ok((plain, meta)) = opened {
                                if meta.upgraded {
                                    #[cfg(test)]
                                    self.peer_hint_hits.fetch_add(1, Ordering::Relaxed);
                                    self.ingest_authenticated_packet(
                                        &sess,
                                        sock_idx,
                                        peer_addr,
                                        &plain,
                                        meta.path,
                                        meta.num,
                                        dgram.len(),
                                    );
                                    return;
                                }
                            }
                        }
                    }
                }
            }
        }

        // 1b. Fallback active Phase 1 lookup (single read lock, zero String cloning).
        #[cfg(test)]
        self.binding_scan_count.fetch_add(1, Ordering::Relaxed);
        let candidates: Vec<(Arc<ServerSessionInner>, WireCodec)> = {
            let active_guard = self.active_sessions.read();
            let mut out = Vec::new();
            for entry in &kr.entries {
                if let Some(sid) = entry.codec.peek_sid(dgram) {
                    if let Some(sess) = active_guard
                        .get(entry.binding.id.as_str())
                        .and_then(|b| b.get(&sid))
                        .cloned()
                    {
                        if !sess.shared.closed.load(Ordering::Acquire) {
                            out.push((sess, entry.codec.clone()));
                        }
                    }
                }
            }
            out
        };
        for (sess, codec) in candidates {
            if let Some(unwrapped) = codec.unwrap_data(dgram) {
                let opened = sess.shared.crypto.lock().open_packet(&unwrapped);
                if let Ok((plain, meta)) = opened {
                    if meta.upgraded {
                        self.record_peer_hint(peer_addr, sess.binding_id_arc.clone(), sess.sid);
                        self.ingest_authenticated_packet(
                            &sess,
                            sock_idx,
                            peer_addr,
                            &plain,
                            meta.path,
                            meta.num,
                            dgram.len(),
                        );
                        return;
                    }
                }
            }
        }

        // Absorb authenticated QUIC clients' closing flights (Initial ACK + Handshake ACK/Finished)
        // before unauthenticated rate-limiting so multi-path bursts never consume unauth budget.
        if self.is_quic {
            if kr
                .quic_acceptor
                .as_ref()
                .is_some_and(|acc| acc.is_issued_long_header(dgram))
            {
                return;
            }
        }

        // Bound unauthenticated handshake/probe processing rate per source IP.
        if !self.allow_unauth_handshake(peer_addr.ip()) {
            return;
        }

        if self.is_quic {
            // 2. QUIC mimicry handshake or ProbeRelay forwarding.
            let outcome = {
                let Some(ref acceptor) = kr.quic_acceptor else {
                    if let Some(pr) = probe_relay {
                        pr.forward_with_sock(peer_addr, dgram, &self.sockets[sock_idx])
                            .await;
                    }
                    return;
                };
                acceptor.accept_with_path_check(
                    peer_addr,
                    dgram,
                    &self.spare_ports,
                    |bid, sid| self.has_active_session(bid, sid),
                )
            };
            match outcome {
                AcceptOutcome::Pending => {}
                AcceptOutcome::Repeat(reply_dgrams) => {
                    if let Some(sock) = self.sockets.get(sock_idx) {
                        for dg in &reply_dgrams {
                            let _ = sock.send_to(dg, peer_addr).await;
                        }
                    }
                }
                AcceptOutcome::Accepted(bid, session, path_join, reply_dgrams) => {
                    if let Some(sock) = self.sockets.get(sock_idx) {
                        for dg in &reply_dgrams {
                            let _ = sock.send_to(dg, peer_addr).await;
                        }
                    }
                    let is_existing_path_join = path_join
                        .as_ref()
                        .is_some_and(|pj| self.has_active_session(&bid, pj.sid));
                    if !is_existing_path_join {
                        if let Some(&idx) = kr.by_binding.get(&bid) {
                            let entry = &kr.entries[idx];
                            self.promote_session(
                                entry.binding.clone(),
                                entry.codec.clone(),
                                session,
                                ServerPathRoute {
                                    sock_idx,
                                    peer_addr,
                                },
                            );
                        }
                    }
                }
                AcceptOutcome::Stranger(dgrams) => {
                    if self.keyring_is_current(&kr) {
                        if let Some(pr) = probe_relay {
                            for dg in dgrams {
                                pr.forward_with_sock(peer_addr, &dg, &self.sockets[sock_idx])
                                    .await;
                            }
                        }
                    }
                }
            }
            return;
        }

        // 3. Obfs Phase 0 TYPE_KEM upgrade packets for pending sessions (single lock, zero String clones).
        let pending_candidates: Vec<(Arc<PendingObfsSession>, WireCodec)> = {
            let pend_guard = self.pending_obfs.lock();
            let mut out = Vec::new();
            for entry in &kr.entries {
                if let Some(sid) = entry.codec.peek_sid(dgram) {
                    if let Some(pend) = pend_guard
                        .get(entry.binding.id.as_str())
                        .and_then(|b| b.get(&sid))
                        .cloned()
                    {
                        if !pend.closed.load(Ordering::Acquire) {
                            out.push((pend, entry.codec.clone()));
                        }
                    }
                }
            }
            out
        };
        for (pend, codec) in pending_candidates {
            if let Some(unwrapped) = codec.unwrap_data(dgram) {
                let opened = {
                    let mut g = pend.crypto.lock();
                    g.as_mut().and_then(|s| s.open_packet(&unwrapped).ok())
                };
                if let Some((plain, meta)) = opened {
                    if meta.upgraded {
                        // First valid Phase 1 packet promotes session and destroys Phase 0!
                        let removed = {
                            let mut pg = self.pending_obfs.lock();
                            let mut rem = None;
                            let mut empty_bucket = false;
                            if let Some(bucket) = pg.get_mut(pend.binding.id.as_str()) {
                                if let Some(sid) = codec.peek_sid(dgram) {
                                    if bucket
                                        .get(&sid)
                                        .is_some_and(|cur| Arc::ptr_eq(cur, &pend))
                                    {
                                        rem = bucket.remove(&sid);
                                    }
                                }
                                empty_bucket = bucket.is_empty();
                            }
                            if empty_bucket {
                                pg.remove(pend.binding.id.as_str());
                            }
                            rem
                        };
                        if let Some(p) = removed {
                            let sess_opt = p.crypto.lock().take();
                            if let Some(mut sess) = sess_opt {
                                sess.destroy_phase0();
                                if let Some(promoted) = self.promote_session(
                                    p.binding.clone(),
                                    p.codec.clone(),
                                    sess,
                                    ServerPathRoute {
                                        sock_idx,
                                        peer_addr,
                                    },
                                ) {
                                    self.record_peer_hint(
                                        peer_addr,
                                        promoted.binding_id_arc.clone(),
                                        promoted.sid,
                                    );
                                    let now = mono_now_ms();
                                    promoted.shared.ingest_plaintext(
                                        &plain,
                                        meta.path,
                                        meta.num,
                                        dgram.len(),
                                        now,
                                        &promoted.mux,
                                        &promoted.ctrl_tx,
                                    );
                                }
                            }
                        }
                        return;
                    }
                    if !plain.is_empty() && (plain[0] & FRAME_TYPE_MASK) == TYPE_KEM {
                        let step = pend.kem.lock().ingest(&plain);
                        match step {
                            Ok(KemStep::Reply {
                                frames,
                                shared,
                                transcript,
                            }) => {
                                let upgraded_ok = pend
                                    .crypto
                                    .lock()
                                    .as_mut()
                                    .is_some_and(|s| s.upgrade(&shared, &transcript).is_ok());
                                if upgraded_ok {
                                    *pend.ct_frames.lock() = Some(frames.clone());
                                    pend.last_ct_send_ms
                                        .store(mono_now_ms(), Ordering::Relaxed);
                                    if let Some(sock) = self.sockets.get(sock_idx) {
                                        for f in frames {
                                            let sealed_opt = pend
                                                .crypto
                                                .lock()
                                                .as_ref()
                                                .map(|s| s.seal_path(0, true, &f));
                                            if let Some((sealed, _)) = sealed_opt {
                                                if let Some(wire) = pend.codec.wrap_data(&sealed) {
                                                    let _ = sock.send_to(&wire, peer_addr).await;
                                                }
                                            }
                                        }
                                    }
                                }
                                return;
                            }
                            Ok(KemStep::NeedMore) => {
                                let maybe_resend = {
                                    let now = mono_now_ms();
                                    let last = pend.last_ct_send_ms.load(Ordering::Relaxed);
                                    if now.saturating_sub(last) >= OBFS_CT_RESEND_MS {
                                        let cached = pend.ct_frames.lock().clone();
                                        if cached.is_some() {
                                            pend.last_ct_send_ms.store(now, Ordering::Relaxed);
                                        }
                                        cached
                                    } else {
                                        None
                                    }
                                };
                                if let (Some(frames), Some(sock)) =
                                    (maybe_resend, self.sockets.get(sock_idx))
                                {
                                    for f in frames {
                                        let sealed_opt = pend
                                            .crypto
                                            .lock()
                                            .as_ref()
                                            .map(|s| s.seal_path(0, true, &f));
                                        if let Some((sealed, _)) = sealed_opt {
                                            if let Some(wire) = pend.codec.wrap_data(&sealed) {
                                                let _ = sock.send_to(&wire, peer_addr).await;
                                            }
                                        }
                                    }
                                }
                                return;
                            }
                            Ok(KemStep::Ready { .. }) | Err(_) => return,
                        }
                    }
                }
            }
        }

        // 4. Obfs initial handshake (`Initiator::start` wrapped with full `Obfuscator`).
        let Some(ref responder) = kr.obfs_responder else {
            return;
        };
        for entry in &kr.entries {
            let WireCodec::Obfs { full, .. } = &entry.codec else {
                continue;
            };
            let Some(raw_init) = full.unwrap(dgram) else {
                continue;
            };
            if raw_init.len() < 4 || raw_init[..4] != [0, 0, 0, 0] {
                continue;
            }
            if let Ok((bid, session, resp)) = responder.respond(&raw_init) {
                let Some(&idx) = kr.by_binding.get(&bid) else {
                    return;
                };
                let matched_entry = &kr.entries[idx];
                let WireCodec::Obfs {
                    full: matched_full, ..
                } = &matched_entry.codec
                else {
                    return;
                };
                let sid = session.id();
                let pend = Arc::new(PendingObfsSession {
                    created_at: Instant::now(),
                    binding: matched_entry.binding.clone(),
                    codec: matched_entry.codec.clone(),
                    crypto: Mutex::new(Some(session)),
                    kem: Mutex::new(KemUpgradeExchange::new_responder()),
                    ct_frames: Mutex::new(None),
                    last_ct_send_ms: AtomicU64::new(0),
                    closed: AtomicBool::new(false),
                });
                {
                    let mut guard = self.pending_obfs.lock();
                    let mut total = 0usize;
                    let mut oldest_key: Option<(String, u32, Instant)> = None;
                    guard.retain(|bid_k, bucket| {
                        bucket.retain(|sid_k, p| {
                            let keep = p.created_at.elapsed() < PENDING_OBFS_TTL
                                && !p.closed.load(Ordering::Acquire);
                            if keep {
                                total += 1;
                                if oldest_key
                                    .as_ref()
                                    .is_none_or(|(_, _, ts)| p.created_at < *ts)
                                {
                                    oldest_key = Some((bid_k.clone(), *sid_k, p.created_at));
                                }
                            }
                            keep
                        });
                        !bucket.is_empty()
                    });
                    if total >= MAX_PENDING_OBFS {
                        if let Some((ob, os, _)) = oldest_key {
                            let mut empty_bucket = false;
                            if let Some(bucket) = guard.get_mut(&ob) {
                                bucket.remove(&os);
                                empty_bucket = bucket.is_empty();
                            }
                            if empty_bucket {
                                guard.remove(&ob);
                            }
                        }
                    }
                    guard.entry(bid).or_default().insert(sid, pend);
                }
                let wire_resp = matched_full.wrap(&resp);
                if let Some(sock) = self.sockets.get(sock_idx) {
                    let _ = sock.send_to(&wire_resp, peer_addr).await;
                }
                return;
            }
        }
    }
}

pub struct TsubasaServerEndpoint {
    state: Arc<ServerEndpointState>,
    accept_rx: tokio::sync::Mutex<mpsc::Receiver<Arc<TsubasaServerSession>>>,
    local_addrs: Vec<SocketAddr>,
    aborts: Mutex<Vec<tokio::task::AbortHandle>>,
}

impl TsubasaServerEndpoint {
    pub fn bind(
        local: &LocalTLS,
        bindings_ref: Arc<RwLock<Vec<Binding>>>,
        stop_rx: watch::Receiver<bool>,
    ) -> Result<Arc<Self>, String> {
        let port_count = local.tsubasa.effective_port_count();
        let base_port = local.listen_port;
        if !(1..=65535).contains(&base_port) || base_port + i64::from(port_count) - 1 > 65535 {
            return Err("tsubasa listen port range out of bounds".to_string());
        }
        let host = listen_ip_str(&local.listen_host);
        let ip: IpAddr = host
            .parse()
            .map_err(|_| format!("invalid tsubasa listen_host {host}"))?;

        let handle = tokio::runtime::Handle::try_current()
            .map_err(|_| "tsubasa server endpoint requires active tokio runtime".to_string())?;

        let mut std_socks = Vec::with_capacity(port_count as usize);
        let mut spare_ports = Vec::with_capacity(port_count as usize);
        let mut local_addrs = Vec::with_capacity(port_count as usize);
        for offset in 0..port_count {
            let port = (base_port + i64::from(offset)) as u16;
            let sa = SocketAddr::new(ip, port);
            let sock = match make_udp_socket(sa) {
                Ok(s) => s,
                Err(e) => {
                    drop(std_socks);
                    let mut reg = crate::tunnel::bound_addr_registry().lock();
                    for bound in &local_addrs {
                        reg.remove(&(true, *bound));
                    }
                    return Err(format!("bind tsubasa udp {sa}: {e}"));
                }
            };
            local_addrs.push(sock.local_addr().unwrap_or(sa));
            spare_ports.push(port);
            std_socks.push(sock);
        }

        let mut tokio_socks = Vec::with_capacity(std_socks.len());
        for s in std_socks {
            let ts = UdpSocket::from_std(s)
                .map_err(|e| format!("convert tsubasa udp socket: {e}"))?;
            tokio_socks.push(Arc::new(ts));
        }

        let is_quic = local.tsubasa.effective_look() == "quic";
        let fallback_spec = if is_quic {
            parse_fallback_site(&local.tsubasa.fallback_site, &local.tsubasa.look_domain)?
        } else {
            None
        };
        let rate_bps = bandwidth_bytes(&local.tsubasa.max_rate).unwrap_or(0) as u64;
        let tx_overhead = tx_overhead_for(local, false);
        let (accept_tx, accept_rx) = mpsc::channel(ACCEPT_CHAN_CAP);

        let initial_keyring_ready = bindings_ref.read().is_empty();
        let state = Arc::new(ServerEndpointState {
            local: local.clone(),
            is_quic,
            fec_enabled: local.tsubasa.effective_fec(),
            rate_bps,
            tx_overhead,
            sockets: tokio_socks.clone(),
            spare_ports,
            bindings_ref,
            keyring: RwLock::new(Arc::new(KeyringState::empty())),
            keyring_ready: AtomicBool::new(initial_keyring_ready),
            keyring_ready_notify: Notify::new(),
            pending_obfs: Mutex::new(HashMap::new()),
            active_sessions: Arc::new(RwLock::new(HashMap::new())),
            peer_hints: RwLock::new(HashMap::new()),
            unauth_limiter: Mutex::new(HashMap::new()),
            accept_tx,
            closed: AtomicBool::new(false),
            #[cfg(test)]
            peer_hint_hits: AtomicU64::new(0),
            #[cfg(test)]
            binding_scan_count: AtomicU64::new(0),
        });

        let mut aborts = Vec::with_capacity(tokio_socks.len() + 2);

        // Supervisor task: derives/rebuilds keyring dynamically and evicts removed/rotated bindings.
        let sup_state = state.clone();
        let mut sup_stop = stop_rx.clone();
        aborts.push(
            handle
                .spawn(async move {
                    let mut interval =
                        tokio::time::interval(Duration::from_millis(KEYRING_REFRESH_MS));
                    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                    loop {
                        let snap = sup_state.bindings_ref.read().clone();
                        let fp = binding_fingerprint(&snap);
                        let need_rebuild = {
                            let cur = sup_state.keyring.read();
                            cur.fingerprint != fp || (cur.entries.is_empty() && !snap.is_empty())
                        };
                        if need_rebuild {
                            let keep: HashMap<String, String> = snap
                                .iter()
                                .map(|b| (b.id.clone(), b.uuid.clone()))
                                .collect();
                            let evict_active: Vec<Arc<ServerSessionInner>> = {
                                let mut g = sup_state.active_sessions.write();
                                let mut evicted = Vec::new();
                                g.retain(|bid, bucket| {
                                    let expected_uuid = keep.get(bid);
                                    bucket.retain(|_, s| {
                                        if expected_uuid.is_some_and(|u| u == &s.binding.uuid) {
                                            true
                                        } else {
                                            evicted.push(s.clone());
                                            false
                                        }
                                    });
                                    !bucket.is_empty()
                                });
                                evicted
                            };
                            if !evict_active.is_empty() {
                                sup_state
                                    .peer_hints
                                    .write()
                                    .retain(|_, (bid, _)| keep.contains_key(&**bid));
                            }
                            for s in evict_active {
                                s.close();
                            }
                            {
                                let mut pg = sup_state.pending_obfs.lock();
                                pg.retain(|bid, bucket| {
                                    let expected_uuid = keep.get(bid);
                                    bucket.retain(|_, p| {
                                        expected_uuid.is_some_and(|u| u == &p.binding.uuid)
                                            && p.created_at.elapsed() < PENDING_OBFS_TTL
                                    });
                                    !bucket.is_empty()
                                });
                            }
                            if snap.is_empty() {
                                *sup_state.keyring.write() = Arc::new(KeyringState::empty());
                            } else if let Ok(next_kr) = rebuild_keyring(&sup_state.local, &snap).await
                            {
                                *sup_state.keyring.write() = Arc::new(next_kr);
                            }
                        } else {
                            sup_state.pending_obfs.lock().retain(|_, bucket| {
                                bucket.retain(|_, p| p.created_at.elapsed() < PENDING_OBFS_TTL);
                                !bucket.is_empty()
                            });
                        }
                        if !sup_state.keyring_ready.swap(true, Ordering::AcqRel) {
                            sup_state.keyring_ready_notify.notify_waiters();
                        }
                        {
                            let stale: Vec<Arc<ServerSessionInner>> = {
                                let mut g = sup_state.active_sessions.write();
                                let mut evicted = Vec::new();
                                g.retain(|_, bucket| {
                                    bucket.retain(|_, s| {
                                        if s.shared.closed.load(Ordering::Acquire)
                                            || s.mux.is_closed()
                                        {
                                            evicted.push(s.clone());
                                            false
                                        } else {
                                            true
                                        }
                                    });
                                    !bucket.is_empty()
                                });
                                evicted
                            };
                            for s in stale {
                                s.close();
                            }
                        }
                        tokio::select! {
                            _ = sup_stop.changed() => {
                                sup_state.closed.store(true, Ordering::Release);
                                let all: Vec<Arc<ServerSessionInner>> = sup_state
                                    .active_sessions
                                    .write()
                                    .drain()
                                    .flat_map(|(_, bucket)| bucket.into_values())
                                    .collect();
                                for s in all {
                                    s.close();
                                }
                                sup_state.peer_hints.write().clear();
                                break;
                            }
                            _ = interval.tick() => {}
                        }
                    }
                })
                .abort_handle(),
        );

        // Single endpoint-wide ProbeRelay shared across all 1..=16 bound UDP ports.
        let (initial_fallback, dns_fallback_spec) = if is_quic {
            classify_fallback_spec(fallback_spec)
        } else {
            (None, None)
        };
        let shared_probe_relay = if is_quic {
            Some(Arc::new(ProbeRelay::new_shared(initial_fallback)))
        } else {
            None
        };

        // Resolve hostname fallback_site asynchronously (and refresh periodically) without blocking bind.
        if let (Some((fb_host, fb_port)), Some(relay)) =
            (dns_fallback_spec, shared_probe_relay.clone())
        {
            let mut dns_stop = stop_rx.clone();
            aborts.push(
                handle
                    .spawn(async move {
                        let mut has_resolved = false;
                        loop {
                            match tokio::net::lookup_host((fb_host.as_str(), fb_port)).await {
                                Ok(mut addrs) => {
                                    if let Some(addr) = addrs.next() {
                                        relay.set_fallback(Some(addr));
                                        has_resolved = true;
                                    } else {
                                        eprintln!(
                                            "tsubasa fallback_site DNS lookup returned no addresses for {fb_host}:{fb_port}"
                                        );
                                    }
                                }
                                Err(err) => {
                                    eprintln!(
                                        "tsubasa fallback_site DNS lookup failed for {fb_host}:{fb_port}: {err}"
                                    );
                                }
                            }
                            let wait = if has_resolved {
                                Duration::from_secs(FALLBACK_DNS_REFRESH_SECS)
                            } else {
                                Duration::from_secs(FALLBACK_DNS_RETRY_SECS)
                            };
                            tokio::select! {
                                _ = dns_stop.changed() => break,
                                _ = tokio::time::sleep(wait) => {}
                            }
                        }
                    })
                    .abort_handle(),
            );
        }

        // One receive task per bound UDP port, sharing the single ProbeRelay.
        for (sock_idx, sock) in tokio_socks.into_iter().enumerate() {
            let rx_state = state.clone();
            let mut rx_stop = stop_rx.clone();
            let probe_relay = shared_probe_relay.clone();
            aborts.push(
                handle
                    .spawn(async move {
                        // Hold early incoming packets in the kernel UDP receive buffer until the
                        // initial Argon2id keyring finishes building so cold-start flights neither
                        // drop nor leak to ProbeRelay.
                        loop {
                            let notified = rx_state.keyring_ready_notify.notified();
                            if rx_state.keyring_ready.load(Ordering::Acquire) {
                                break;
                            }
                            tokio::select! {
                                _ = rx_stop.changed() => return,
                                _ = notified => {}
                            }
                        }
                        let mut buf = vec![0u8; 4096];
                        loop {
                            tokio::select! {
                                _ = rx_stop.changed() => break,
                                res = sock.recv_from(&mut buf) => {
                                    let Ok((n, peer)) = res else { break };
                                    rx_state
                                        .handle_datagram(sock_idx, peer, &buf[..n], probe_relay.as_deref())
                                        .await;
                                }
                            }
                        }
                    })
                    .abort_handle(),
            );
        }

        Ok(Arc::new(Self {
            state,
            accept_rx: tokio::sync::Mutex::new(accept_rx),
            local_addrs,
            aborts: Mutex::new(aborts),
        }))
    }

    pub async fn accept_session(&self) -> Option<Arc<TsubasaServerSession>> {
        self.accept_rx.lock().await.recv().await
    }

    pub fn local_addrs(&self) -> Vec<SocketAddr> {
        self.local_addrs.clone()
    }

    #[cfg(test)]
    pub(crate) fn active_session_count(&self) -> usize {
        self.state
            .active_sessions
            .read()
            .values()
            .map(|b| b.len())
            .sum()
    }

    pub fn close(&self) {
        self.state.closed.store(true, Ordering::Release);
        let all: Vec<Arc<ServerSessionInner>> = self
            .state
            .active_sessions
            .write()
            .drain()
            .flat_map(|(_, b)| b.into_values())
            .collect();
        for s in all {
            s.close();
        }
        self.state.pending_obfs.lock().clear();
        self.state.peer_hints.write().clear();
        for t in self.aborts.lock().drain(..) {
            t.abort();
        }
    }
}

// ---------------------------------------------------------------------------
// Client session
// ---------------------------------------------------------------------------

pub struct TsubasaClientSession {
    shared: Arc<SessionShared>,
    mux: Arc<TsubasaStreamMux>,
}

impl Drop for TsubasaClientSession {
    fn drop(&mut self) {
        self.close();
    }
}

impl TsubasaClientSession {
    pub fn is_closed(&self) -> bool {
        self.shared.closed.load(Ordering::Acquire) || self.mux.is_closed()
    }

    pub fn close(&self) {
        self.shared.close_and_abort(&self.mux);
    }

    pub async fn open_stream(&self, target_addr: &str) -> Result<TsubasaBidiStream, String> {
        if self.is_closed() {
            return Err("tsubasa client session closed".to_string());
        }
        self.mux
            .open_stream(target_addr)
            .await
            .map_err(|e| format!("tsubasa open stream: {e}"))
    }

    pub async fn accept_reverse_tcp(&self) -> Result<(TsubasaBidiStream, String, u16), String> {
        let (stream, addr) = self
            .mux
            .accept_stream()
            .await
            .map_err(|e| format!("tsubasa accept reverse tcp: {e}"))?;
        let (host, port) = crate::tunnel::hysteria2::parse_hy2_addr(&addr)?;
        Ok((stream, host, port))
    }

    pub async fn send_datagram(&self, payload: Vec<u8>) -> Result<(), io::Error> {
        self.mux.send_datagram(payload).await
    }

    pub async fn recv_datagram(&self) -> Result<Vec<u8>, io::Error> {
        self.mux.recv_datagram().await
    }

    pub fn max_datagram_size(&self) -> usize {
        self.shared.max_datagram_size()
    }

    pub fn shaper_snapshot(&self) -> ShapeState {
        self.shared.shaper.lock().state()
    }

    pub fn scheduler_stats(&self) -> Vec<PathStats> {
        self.shared.scheduler.lock().stats()
    }

    #[cfg(test)]
    pub(crate) fn tracked_abort_handles(&self) -> Vec<tokio::task::AbortHandle> {
        self.shared.abort_handles_snapshot()
    }
}

/// Wraps a `TsubasaBidiStream` while keeping its parent `Arc<TsubasaClientSession>` alive.
/// Once this stream drops, the session closes cleanly if no other owner holds a reference.
pub struct OwnedTsubasaStream {
    inner: TsubasaBidiStream,
    _session: Arc<TsubasaClientSession>,
}

impl OwnedTsubasaStream {
    pub fn new(inner: TsubasaBidiStream, session: Arc<TsubasaClientSession>) -> Self {
        Self {
            inner,
            _session: session,
        }
    }
}

impl AsyncRead for OwnedTsubasaStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for OwnedTsubasaStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

async fn connect_obfs_handshake(
    sock: &Arc<UdpSocket>,
    binding_psk: [u8; PSK_SIZE],
    mode: ObfsMode,
) -> Result<(Session, WireCodec), String> {
    let full = Arc::new(Obfuscator::new(&binding_psk, mode));
    let short = Arc::new(ShortObfuscator::new(&binding_psk, mode));
    let deadline = tokio::time::Instant::now() + HANDSHAKE_TIMEOUT;
    let mut buf = vec![0u8; 4096];

    let mut session = 'outer: loop {
        let (initiator, init_msg) = Initiator::start(binding_psk, BASE_CAPS)
            .map_err(|e| format!("tsubasa initiator start: {e}"))?;
        let wire_init = full.wrap(&init_msg);
        let _ = sock.send(&wire_init).await;

        let retry_at = tokio::time::Instant::now() + Duration::from_millis(OBFS_RETRY_MS);
        while tokio::time::Instant::now() < retry_at.min(deadline) {
            let wait = retry_at
                .min(deadline)
                .saturating_duration_since(tokio::time::Instant::now());
            if let Ok(Ok(n)) = tokio::time::timeout(wait, sock.recv(&mut buf)).await {
                if let Some(raw_resp) = full.unwrap(&buf[..n]) {
                    if let Ok(s) = initiator.finish(&raw_resp) {
                        break 'outer s;
                    }
                }
            }
        }
        if tokio::time::Instant::now() >= deadline {
            return Err("tsubasa obfs handshake timeout".to_string());
        }
    };

    // 1-flight ML-KEM-768 Phase 0 -> Phase 1 upgrade.
    let (mut kem, ek_frames) = KemUpgradeExchange::new_initiator();
    loop {
        for f in &ek_frames {
            let (sealed, _) = session.seal_path(0, true, f);
            if let Some(wire) = short.wrap(&sealed) {
                let _ = sock.send(&wire).await;
            }
        }
        let retry_at = tokio::time::Instant::now() + Duration::from_millis(OBFS_RETRY_MS);
        while tokio::time::Instant::now() < retry_at.min(deadline) {
            let wait = retry_at
                .min(deadline)
                .saturating_duration_since(tokio::time::Instant::now());
            if let Ok(Ok(n)) = tokio::time::timeout(wait, sock.recv(&mut buf)).await {
                if let Some(unwrapped) = short.unwrap(&buf[..n]) {
                    if let Ok((plain, meta)) = session.open_packet(&unwrapped) {
                        if !meta.upgraded
                            && !plain.is_empty()
                            && (plain[0] & FRAME_TYPE_MASK) == TYPE_KEM
                        {
                            if let Ok(KemStep::Ready { shared, transcript }) = kem.ingest(&plain) {
                                session
                                    .upgrade(&shared, &transcript)
                                    .map_err(|e| format!("tsubasa kem upgrade: {e}"))?;
                                session.destroy_phase0();
                                return Ok((session, WireCodec::Obfs { full, short }));
                            }
                        }
                    }
                }
            }
        }
        if tokio::time::Instant::now() >= deadline {
            return Err("tsubasa obfs KEM upgrade timeout".to_string());
        }
    }
}

async fn connect_quic_handshake(
    sock: &Arc<UdpSocket>,
    binding_psk: [u8; PSK_SIZE],
    server_name: &str,
    path_join: Option<PathJoin>,
    timeout: Duration,
) -> Result<(Session, WireCodec, ReplyMeta), String> {
    let deadline = tokio::time::Instant::now() + timeout;
    let attempt_span = Duration::from_millis(750);
    let retry_step = Duration::from_millis(QUIC_RETRY_MS.min(timeout.as_millis() as u64 / 2 + 1));
    let mut attempts: Vec<QuicClientHandshake> = Vec::with_capacity(2);
    let mut buf = vec![0u8; 4096];

    loop {
        let now = tokio::time::Instant::now();
        if now >= deadline {
            return Err("tsubasa quic handshake timeout".to_string());
        }
        let (hs, flight) =
            QuicClientHandshake::new(binding_psk, server_name, path_join.clone())?;
        for dg in &flight {
            let _ = sock.send(dg).await;
        }
        if attempts.len() >= 2 {
            attempts.remove(0);
        }
        attempts.push(hs);

        let attempt_end = (now + attempt_span).min(deadline);
        let mut next_resend = (now + retry_step).min(attempt_end);
        let mut resent = false;
        while tokio::time::Instant::now() < attempt_end {
            let cur = tokio::time::Instant::now();
            if !resent && cur >= next_resend && cur < attempt_end {
                resent = true;
                if let Some(last_hs) = attempts.last_mut() {
                    if let Ok(flight2) = last_hs.resend() {
                        for dg in &flight2 {
                            let _ = sock.send(dg).await;
                        }
                    }
                }
                next_resend = attempt_end;
            }
            let wait = next_resend.min(attempt_end).saturating_duration_since(cur);
            if wait.is_zero() {
                break;
            }
            if let Ok(Ok(n)) = tokio::time::timeout(wait, sock.recv(&mut buf)).await {
                for hs_cand in attempts.iter_mut().rev() {
                    if let Ok(Some((session, meta))) = hs_cand.receive_with_meta(&buf[..n]) {
                        if let Ok(closing) = hs_cand.closing_flight() {
                            for dg in &closing {
                                let _ = sock.send(dg).await;
                            }
                        }
                        let shaper = Arc::new(QuicDataShaper::new(&binding_psk, true, true));
                        return Ok((session, WireCodec::Quic { shaper }, meta));
                    }
                }
            }
        }
    }
}

fn spawn_client_path_reader(
    path: u8,
    sock: Arc<UdpSocket>,
    codec: WireCodec,
    shared: Arc<SessionShared>,
    mux: Arc<TsubasaStreamMux>,
    ctrl_tx: mpsc::Sender<CtrlPacket>,
    retire_rx: Arc<Notify>,
) -> tokio::task::AbortHandle {
    tokio::spawn(async move {
        let mut buf = vec![0u8; 4096];
        let mut retired_deadline: Option<tokio::time::Instant> = None;
        loop {
            if shared.closed.load(Ordering::Acquire) || mux.is_closed() {
                break;
            }
            let recv_fut = sock.recv(&mut buf);
            let n = if let Some(dl) = retired_deadline {
                let rem = dl.saturating_duration_since(tokio::time::Instant::now());
                if rem.is_zero() {
                    break;
                }
                match tokio::time::timeout(rem, recv_fut).await {
                    Ok(Ok(n)) => n,
                    Ok(Err(_)) | Err(_) => break,
                }
            } else {
                tokio::select! {
                    _ = retire_rx.notified() => {
                        retired_deadline = Some(tokio::time::Instant::now() + RETIRED_FOR);
                        continue;
                    }
                    res = recv_fut => match res {
                        Ok(n) => n,
                        Err(_) => break,
                    }
                }
            };
            let Some(unwrapped) = codec.unwrap_data(&buf[..n]) else {
                continue;
            };
            let opened = shared.crypto.lock().open_packet(&unwrapped);
            if let Ok((plain, meta)) = opened {
                if meta.upgraded {
                    let now = mono_now_ms();
                    shared.ingest_plaintext(&plain, path, meta.num, n, now, &mux, &ctrl_tx);
                }
            }
        }
    })
    .abort_handle()
}

pub async fn tsubasa_connect_session(
    endpoints: &[(SocketAddr, u16)],
    client_cfg: &LocalTLS,
    binding: &Binding,
    gw_host: &str,
) -> Result<Arc<TsubasaClientSession>, String> {
    let target_addrs = expand_endpoint_addrs(endpoints);
    if target_addrs.is_empty() {
        return Err("no tsubasa remote addresses".to_string());
    }
    let base_psk = derive_base_psk_cached(&client_cfg.tsubasa.password).await?;
    let binding_psk = derive_binding_psk(&base_psk, &binding.uuid);
    let is_quic = client_cfg.tsubasa.effective_look() == "quic";
    let mode = obfs_mode_of(client_cfg);
    let server_name = if !client_cfg.tsubasa.look_domain.trim().is_empty() {
        client_cfg.tsubasa.look_domain.trim()
    } else if !gw_host.trim().is_empty() {
        gw_host.trim()
    } else {
        "localhost"
    };

    let sock0 = make_client_udp_socket(target_addrs[0])
        .map_err(|e| format!("create client udp socket: {e}"))?;
    let (session, codec) = if is_quic {
        let (s, c, _) =
            connect_quic_handshake(&sock0, binding_psk, server_name, None, HANDSHAKE_TIMEOUT)
                .await?;
        (s, c)
    } else {
        connect_obfs_handshake(&sock0, binding_psk, mode).await?
    };

    let sid = session.id();
    let eff_paths = client_cfg.tsubasa.effective_paths().clamp(1, MAX_PATHS);
    let eff_fec = client_cfg.tsubasa.effective_fec();
    let rate_bps = bandwidth_bytes(&client_cfg.tsubasa.max_rate).unwrap_or(0) as u64;
    let tx_overhead = tx_overhead_for(client_cfg, true);
    let now_ms = mono_now_ms();
    let initial_max_payload = ShapeState::default_mtu().safe_plain_budget(tx_overhead, eff_fec);

    let (pkt_tx, mut pkt_rx) = mpsc::channel::<Vec<u8>>(DATA_CHAN_CAP);
    let (ctrl_tx, mut ctrl_rx) = mpsc::channel::<CtrlPacket>(CTRL_CHAN_CAP);
    let mux = TsubasaStreamMux::new_with_fec(true, pkt_tx, initial_max_payload, eff_fec);
    let ports: Vec<u16> = target_addrs.iter().map(|sa| sa.port()).collect();
    let port_to_addr: HashMap<u16, SocketAddr> =
        target_addrs.iter().map(|&sa| (sa.port(), sa)).collect();

    let shared = Arc::new(SessionShared {
        crypto: Mutex::new(session),
        scheduler: Mutex::new(PathScheduler::new_at(ports.clone(), 1, rate_bps, now_ms)),
        shaper: Mutex::new(SizeAutoShaper::new(tx_overhead)),
        reasm: Mutex::new(FragReassembler::new()),
        closed: AtomicBool::new(false),
        max_payload: AtomicUsize::new(initial_max_payload),
        fec_enabled: eff_fec,
        tx_overhead,
        last_data_ms: Arc::new(AtomicU64::new(now_ms)),
        aborts: Mutex::new(Vec::new()),
    });
    shared
        .scheduler
        .lock()
        .set_path_port(0, target_addrs[0].port(), now_ms);

    let path_socks: Arc<RwLock<Vec<Option<Arc<UdpSocket>>>>> =
        Arc::new(RwLock::new(vec![None; MAX_PATHS]));
    let path_retire_notifies: Arc<RwLock<Vec<Option<Arc<Notify>>>>> =
        Arc::new(RwLock::new(vec![None; MAX_PATHS]));

    let retire0 = Arc::new(Notify::new());
    path_socks.write()[0] = Some(sock0.clone());
    path_retire_notifies.write()[0] = Some(retire0.clone());

    shared.track_abort(spawn_client_path_reader(
        0,
        sock0,
        codec.clone(),
        shared.clone(),
        mux.clone(),
        ctrl_tx.clone(),
        retire0,
    ));

    // Immediately emit initial Phase 1 keepalive so server destroys Phase 0 promptly in obfs mode.
    let _ = ctrl_tx.try_send(CtrlPacket {
        target_path: Some(0),
        frame: vec![TYPE_KEEPALIVE],
    });

    // Establish secondary paths 1..eff_paths in background so path 0 traffic starts at 0 extra RTT.
    let server_name_owned = server_name.to_string();
    let rotating: Arc<Mutex<[bool; MAX_PATHS]>> = Arc::new(Mutex::new([false; MAX_PATHS]));
    for p in 1..eff_paths {
        let target = target_addrs[p % target_addrs.len()];
        let sh_p = shared.clone();
        let mx_p = mux.clone();
        let ct_p = ctrl_tx.clone();
        let cd_p = codec.clone();
        let ps_p = path_socks.clone();
        let pr_p = path_retire_notifies.clone();
        let sn_p = server_name_owned.clone();
        shared.track_abort(
            tokio::spawn(async move {
                let Ok(sock) = make_client_udp_socket(target) else {
                    return;
                };
                if is_quic {
                    let pj = PathJoin {
                        sid,
                        path: p as u8,
                        back: false,
                    };
                    match connect_quic_handshake(
                        &sock,
                        binding_psk,
                        &sn_p,
                        Some(pj),
                        PATH_JOIN_TIMEOUT,
                    )
                    .await
                    {
                        Ok((_, _, meta)) if !meta.here => {
                            sh_p.close_and_abort(&mx_p);
                            return;
                        }
                        Ok(_) => {}
                        Err(_) => {
                            sh_p.scheduler
                                .lock()
                                .mark_port_penalized(target.port(), mono_now_ms());
                            return;
                        }
                    }
                }
                if sh_p.closed.load(Ordering::Acquire) {
                    return;
                }
                let retire = Arc::new(Notify::new());
                ps_p.write()[p] = Some(sock.clone());
                pr_p.write()[p] = Some(retire.clone());
                sh_p.scheduler
                    .lock()
                    .activate_path(p as u8, target.port(), mono_now_ms());
                let reader_handle = spawn_client_path_reader(
                    p as u8,
                    sock,
                    cd_p,
                    sh_p.clone(),
                    mx_p,
                    ct_p.clone(),
                    retire,
                );
                sh_p.track_abort(reader_handle);
                let _ = ct_p.try_send(CtrlPacket {
                    target_path: Some(p as u8),
                    frame: vec![TYPE_KEEPALIVE],
                });
            })
            .abort_handle(),
        );
    }

    // TX task: prioritizes ctrl/probe/keepalive frames ahead of data frames.
    let sh_tx = shared.clone();
    let mx_tx = mux.clone();
    let cd_tx = codec.clone();
    let ps_tx = path_socks.clone();
    shared.track_abort(
        tokio::spawn(async move {
            let limiter = sh_tx.scheduler.lock().limiter();
            let send_plain = |frame: Vec<u8>, target_path: Option<u8>, no_frag: bool| {
                let now = mono_now_ms();
                let shaped = if no_frag {
                    vec![frame]
                } else {
                    sh_tx.shaper.lock().shape_frame(frame)
                };
                let mut out = Vec::with_capacity(shaped.len());
                let socks_snap = ps_tx.read().clone();
                for f in shaped {
                    let chosen = match target_path {
                        Some(p) if socks_snap.get(p as usize).and_then(|x| x.as_ref()).is_some() => p,
                        _ => sh_tx
                            .scheduler
                            .lock()
                            .pick_path(now, |p| {
                                socks_snap.get(p as usize).and_then(|x| x.as_ref()).is_some()
                            })
                            .unwrap_or(0),
                    };
                    let Some(sock) = socks_snap.get(chosen as usize).and_then(|x| x.clone()) else {
                        continue;
                    };
                    let (sealed, ctr) = sh_tx.crypto.lock().seal_path(chosen, false, &f);
                    let num = ctr & ((1u64 << 56) - 1);
                    let Some(wire) = cd_tx.wrap_data(&sealed) else {
                        continue;
                    };
                    sh_tx.scheduler.lock().record_tx(chosen, num, now);
                    out.push((sock, wire));
                }
                out
            };

            loop {
                if sh_tx.closed.load(Ordering::Acquire) || mx_tx.is_closed() {
                    break;
                }
                let pkts = tokio::select! {
                    biased;
                    maybe_ctrl = ctrl_rx.recv() => {
                        let Some(ctrl) = maybe_ctrl else { break };
                        let is_probe_req = ctrl
                            .frame
                            .first()
                            .is_some_and(|b| (b & FRAME_TYPE_MASK) == TYPE_PROBE_REQ);
                        send_plain(ctrl.frame, ctrl.target_path, is_probe_req)
                    }
                    maybe_data = pkt_rx.recv() => {
                        let Some(data) = maybe_data else { break };
                        let mut batch = send_plain(data, None, false);
                        for _ in 0..31 {
                            let Ok(more) = pkt_rx.try_recv() else { break };
                            batch.extend(send_plain(more, None, false));
                        }
                        mx_tx.flush_pending_tx();
                        batch
                    }
                };
                for (sock, wire) in pkts {
                    if let Some(ref lim) = limiter {
                        lim.wait(wire.len()).await;
                    }
                    let _ = sock.send(&wire).await;
                }
            }
        })
        .abort_handle(),
    );

    // Tick task: drives mux RTO/NACK, SizeAutoShaper probes, FieldReport keepalives, and dead-path rotation.
    let sh_tick = shared.clone();
    let mx_tick = mux.clone();
    let ct_tick = ctrl_tx.clone();
    let cd_tick = codec;
    let ps_tick = path_socks;
    let pr_tick = path_retire_notifies;
    let rot_tick = rotating;
    shared.track_abort(
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_millis(MUX_TICK_MS));
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

            let init_now = mono_now_ms();
            let init_probes = sh_tick.shaper.lock().start_sweep(init_now);
            for (pid, sz) in init_probes {
                let frame = encode_probe_req(pid, sz, tx_overhead);
                let _ = ct_tick.try_send(CtrlPacket {
                    target_path: None,
                    frame,
                });
            }

            loop {
                interval.tick().await;
                if sh_tick.closed.load(Ordering::Acquire) || mx_tick.is_closed() {
                    break;
                }
                let now = mono_now_ms();
                mx_tick.tick(now);

                let (probes, shape_changed) = sh_tick.shaper.lock().tick(now);
                if shape_changed {
                    sh_tick.update_mux_budget(&mx_tick);
                }
                for (pid, sz) in probes {
                    let frame = encode_probe_req(pid, sz, tx_overhead);
                    let _ = ct_tick.try_send(CtrlPacket {
                        target_path: None,
                        frame,
                    });
                }

                let (dead_paths, send_ka, reports, active_paths) = {
                    let mut sched = sh_tick.scheduler.lock();
                    let dead = sched.tick_score(now);
                    let active = sched.active_paths();
                    if sched.should_send_keepalive(now) {
                        (dead, true, sched.collect_reports(now), active)
                    } else {
                        (dead, false, Vec::new(), active)
                    }
                };

                let peer_shape = sh_tick.shaper.lock().take_peer_update();
                if send_ka || peer_shape.is_some() {
                    let ka = encode_keepalive_with_fields(TYPE_KEEPALIVE, &reports, peer_shape);
                    if active_paths.len() > 1 {
                        for p in active_paths {
                            let _ = ct_tick.try_send(CtrlPacket {
                                target_path: Some(p),
                                frame: ka.clone(),
                            });
                        }
                    } else {
                        let _ = ct_tick.try_send(CtrlPacket {
                            target_path: Some(0),
                            frame: ka,
                        });
                    }
                }

                for dead_p in dead_paths {
                    let already = {
                        let mut g = rot_tick.lock();
                        if g[dead_p as usize] {
                            true
                        } else {
                            g[dead_p as usize] = true;
                            false
                        }
                    };
                    if already {
                        continue;
                    }
                    let next_port = sh_tick.scheduler.lock().pick_rotation_port(dead_p, now);
                    let Some(&next_addr) = port_to_addr.get(&next_port) else {
                        rot_tick.lock()[dead_p as usize] = false;
                        continue;
                    };
                    let sh_r = sh_tick.clone();
                    let mx_r = mx_tick.clone();
                    let ct_r = ct_tick.clone();
                    let cd_r = cd_tick.clone();
                    let ps_r = ps_tick.clone();
                    let pr_r = pr_tick.clone();
                    let rot_r = rot_tick.clone();
                    let sn_r = server_name_owned.clone();
                    let sh_rot_track = sh_tick.clone();
                    let rot_handle = tokio::spawn(async move {
                        let mut session_gone = false;
                        let res = async {
                            let new_sock = make_client_udp_socket(next_addr)
                                .map_err(|e| e.to_string())?;
                            if is_quic {
                                let pj = PathJoin {
                                    sid,
                                    path: dead_p,
                                    back: true,
                                };
                                let (_, _, meta) = connect_quic_handshake(
                                    &new_sock,
                                    binding_psk,
                                    &sn_r,
                                    Some(pj),
                                    PATH_JOIN_TIMEOUT,
                                )
                                .await?;
                                if !meta.here {
                                    session_gone = true;
                                    return Err("server session sid no longer present".to_string());
                                }
                            }
                            Ok::<Arc<UdpSocket>, String>(new_sock)
                        }
                        .await;
                        if session_gone {
                            rot_r.lock()[dead_p as usize] = false;
                            sh_r.close_and_abort(&mx_r);
                            return;
                        }
                        match res {
                            Ok(new_sock) if !sh_r.closed.load(Ordering::Acquire) => {
                                let old_retire = pr_r.read()[dead_p as usize].clone();
                                let new_retire = Arc::new(Notify::new());
                                ps_r.write()[dead_p as usize] = Some(new_sock.clone());
                                pr_r.write()[dead_p as usize] = Some(new_retire.clone());
                                sh_r.scheduler.lock().set_path_port(
                                    dead_p,
                                    next_port,
                                    mono_now_ms(),
                                );
                                let reader_handle = spawn_client_path_reader(
                                    dead_p,
                                    new_sock,
                                    cd_r,
                                    sh_r.clone(),
                                    mx_r,
                                    ct_r.clone(),
                                    new_retire,
                                );
                                sh_r.track_abort(reader_handle);
                                // Keep old socket readable for RETIRED_FOR (2s) before closing.
                                if let Some(old) = old_retire {
                                    old.notify_waiters();
                                }
                                let _ = ct_r.try_send(CtrlPacket {
                                    target_path: Some(dead_p),
                                    frame: vec![TYPE_KEEPALIVE],
                                });
                            }
                            _ => {
                                sh_r.scheduler
                                    .lock()
                                    .mark_port_penalized(next_port, mono_now_ms());
                            }
                        }
                        rot_r.lock()[dead_p as usize] = false;
                    });
                    sh_rot_track.track_abort(rot_handle.abort_handle());
                }
            }
        })
        .abort_handle(),
    );

    Ok(Arc::new(TsubasaClientSession { shared, mux }))
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::net::SocketAddr;
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use std::sync::Arc;
    use std::time::Duration;

    use parking_lot::Mutex;
    use sha2::{Digest, Sha256};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream, UdpSocket};

    use crate::model::{
        ConnectEndpoint, LocalTLS, Mapping, Node, Reality, Tsubasa, TunnelEntry,
    };
    use crate::store::Store;
    use crate::tunnel::{generate_x25519, Runtime};

    struct XorShift64(u64);

    impl XorShift64 {
        fn new(seed: u64) -> Self {
            Self(if seed == 0 { 0x9e37_79b9_7f4a_7c15 } else { seed })
        }

        fn next_u64(&mut self) -> u64 {
            let mut x = self.0;
            x ^= x >> 12;
            x ^= x << 25;
            x ^= x >> 27;
            self.0 = x;
            x.wrapping_mul(0x2545_f491_4f6c_dd1d)
        }

        fn next_pct(&mut self) -> u64 {
            self.next_u64() % 100
        }

        fn next_range_u64(&mut self, max_inclusive: u64) -> u64 {
            if max_inclusive == 0 {
                0
            } else {
                self.next_u64() % (max_inclusive + 1)
            }
        }
    }

    fn reserve_tcp() -> i64 {
        let ln = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        ln.local_addr().unwrap().port() as i64
    }

    fn reserve_udp() -> i64 {
        let s = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        s.local_addr().unwrap().port() as i64
    }

    fn reserve_udp_range(count: u16) -> i64 {
        for _ in 0..200 {
            let base_sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
            let base = base_sock.local_addr().unwrap().port();
            if base > 65535u16.saturating_sub(count) {
                continue;
            }
            let mut held = vec![base_sock];
            let mut ok = true;
            for offset in 1..count {
                match std::net::UdpSocket::bind(format!("127.0.0.1:{}", base + offset)) {
                    Ok(s) => held.push(s),
                    Err(_) => {
                        ok = false;
                        break;
                    }
                }
            }
            if ok {
                drop(held);
                return base as i64;
            }
        }
        panic!("could not reserve contiguous UDP port range of length {count}");
    }

    fn reserve_tcp_udp_shared_range(udp_count: u16) -> i64 {
        for _ in 0..200 {
            let base_udp = reserve_udp_range(udp_count);
            if std::net::TcpListener::bind(format!("127.0.0.1:{base_udp}")).is_ok() {
                return base_udp;
            }
        }
        panic!("could not reserve shared TCP+UDP port range");
    }

    fn make_pattern(len: usize, seed: u64) -> Vec<u8> {
        let mut rng = XorShift64::new(seed);
        let mut out = vec![0u8; len];
        for chunk in out.chunks_mut(8) {
            let b = rng.next_u64().to_le_bytes();
            let n = chunk.len();
            chunk.copy_from_slice(&b[..n]);
        }
        out
    }

    #[derive(Clone)]
    struct FaultPolicy {
        loss_pct: u64,
        max_jitter_ms: u64,
        drop_ge: Option<usize>,
        drop_range: Option<(usize, usize)>,
        blackhole_ports: Vec<Arc<AtomicBool>>,
        dropped_by_size: Arc<AtomicU64>,
        dropped_by_loss: Arc<AtomicU64>,
        dropped_by_port: Arc<AtomicU64>,
    }

    impl FaultPolicy {
        fn new(port_count: usize) -> Self {
            Self {
                loss_pct: 0,
                max_jitter_ms: 0,
                drop_ge: None,
                drop_range: None,
                blackhole_ports: (0..port_count)
                    .map(|_| Arc::new(AtomicBool::new(false)))
                    .collect(),
                dropped_by_size: Arc::new(AtomicU64::new(0)),
                dropped_by_loss: Arc::new(AtomicU64::new(0)),
                dropped_by_port: Arc::new(AtomicU64::new(0)),
            }
        }

        fn should_drop(&self, port_idx: usize, len: usize, rng: &mut XorShift64) -> bool {
            if self
                .blackhole_ports
                .get(port_idx)
                .is_some_and(|f| f.load(Ordering::Relaxed))
            {
                self.dropped_by_port.fetch_add(1, Ordering::Relaxed);
                return true;
            }
            if let Some(ge) = self.drop_ge {
                if len >= ge {
                    self.dropped_by_size.fetch_add(1, Ordering::Relaxed);
                    return true;
                }
            }
            if let Some((lo, hi)) = self.drop_range {
                if (lo..=hi).contains(&len) {
                    self.dropped_by_size.fetch_add(1, Ordering::Relaxed);
                    return true;
                }
            }
            if self.loss_pct > 0 && rng.next_pct() < self.loss_pct {
                self.dropped_by_loss.fetch_add(1, Ordering::Relaxed);
                return true;
            }
            false
        }
    }

    struct UdpFaultProxy {
        listen_base_port: u16,
        tasks: Vec<tokio::task::AbortHandle>,
    }

    impl Drop for UdpFaultProxy {
        fn drop(&mut self) {
            for t in self.tasks.drain(..) {
                t.abort();
            }
        }
    }

    impl UdpFaultProxy {
        async fn start(srv_base_port: u16, port_count: u16, policy: FaultPolicy) -> Self {
            let proxy_base = reserve_udp_range(port_count) as u16;
            let mut tasks = Vec::new();
            for idx in 0..port_count {
                let front = Arc::new(
                    UdpSocket::bind(format!("127.0.0.1:{}", proxy_base + idx))
                        .await
                        .unwrap(),
                );
                let srv_addr: SocketAddr =
                    format!("127.0.0.1:{}", srv_base_port + idx).parse().unwrap();
                let peers: Arc<Mutex<HashMap<SocketAddr, Arc<UdpSocket>>>> =
                    Arc::new(Mutex::new(HashMap::new()));
                let peers_c = peers.clone();
                let pol = policy.clone();
                let front_c = front.clone();
                let task = tokio::spawn(async move {
                    let mut rng = XorShift64::new(0x1234_5678_9abc_def0 ^ (idx as u64 + 1));
                    let mut buf = vec![0u8; 4096];
                    loop {
                        let Ok((n, cli_addr)) = front_c.recv_from(&mut buf).await else {
                            break;
                        };
                        let pkt = buf[..n].to_vec();
                        if pol.should_drop(idx as usize, pkt.len(), &mut rng) {
                            continue;
                        }
                        let delay_ms = if pol.max_jitter_ms > 0 {
                            rng.next_range_u64(pol.max_jitter_ms)
                        } else {
                            0
                        };
                        let back = {
                            let existing = peers_c.lock().get(&cli_addr).cloned();
                            match existing {
                                Some(s) => s,
                                None => {
                                    let s = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
                                    s.connect(srv_addr).await.unwrap();
                                    peers_c.lock().insert(cli_addr, s.clone());
                                    let back_rx = s.clone();
                                    let front_tx = front_c.clone();
                                    let pol_s2c = pol.clone();
                                    tokio::spawn(async move {
                                        let mut rng2 = XorShift64::new(
                                            0xfedc_ba98_7654_3210
                                                ^ (idx as u64 + 1)
                                                ^ (cli_addr.port() as u64),
                                        );
                                        let mut rbuf = vec![0u8; 4096];
                                        loop {
                                            let Ok(rn) = back_rx.recv(&mut rbuf).await else {
                                                break;
                                            };
                                            let rpkt = rbuf[..rn].to_vec();
                                            if pol_s2c.should_drop(
                                                idx as usize,
                                                rpkt.len(),
                                                &mut rng2,
                                            ) {
                                                continue;
                                            }
                                            let d = if pol_s2c.max_jitter_ms > 0 {
                                                rng2.next_range_u64(pol_s2c.max_jitter_ms)
                                            } else {
                                                0
                                            };
                                            let ftx = front_tx.clone();
                                            if d > 0 {
                                                tokio::spawn(async move {
                                                    tokio::time::sleep(Duration::from_millis(d))
                                                        .await;
                                                    let _ = ftx.send_to(&rpkt, cli_addr).await;
                                                });
                                            } else {
                                                let _ = ftx.send_to(&rpkt, cli_addr).await;
                                            }
                                        }
                                    });
                                    s
                                }
                            }
                        };
                        if delay_ms > 0 {
                            tokio::spawn(async move {
                                tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                                let _ = back.send(&pkt).await;
                            });
                        } else {
                            let _ = back.send(&pkt).await;
                        }
                    }
                });
                tasks.push(task.abort_handle());
            }
            Self {
                listen_base_port: proxy_base,
                tasks,
            }
        }
    }

    async fn spawn_echo_servers() -> (i64, i64, tokio::task::AbortHandle, tokio::task::AbortHandle)
    {
        let tcp_ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tcp_port = tcp_ln.local_addr().unwrap().port() as i64;
        let tcp_task = tokio::spawn(async move {
            while let Ok((mut s, _)) = tcp_ln.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 16384];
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

        let udp_sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let udp_port = udp_sock.local_addr().unwrap().port() as i64;
        let udp_c = udp_sock.clone();
        let udp_task = tokio::spawn(async move {
            let mut buf = vec![0u8; 65535];
            while let Ok((n, peer)) = udp_c.recv_from(&mut buf).await {
                let _ = udp_c.send_to(&buf[..n], peer).await;
            }
        });

        (
            tcp_port,
            udp_port,
            tcp_task.abort_handle(),
            udp_task.abort_handle(),
        )
    }

    async fn wait_linked(srv_rt: &Runtime, cli_rt: &Runtime, binding_id: &str, timeout: Duration) {
        let deadline = tokio::time::Instant::now() + timeout;
        while tokio::time::Instant::now() < deadline {
            if srv_rt.linked_bindings().iter().any(|b| b == binding_id)
                && cli_rt.linked_bindings().iter().any(|b| b == binding_id)
            {
                return;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        panic!("binding {binding_id} did not link within {timeout:?}");
    }

    async fn tcp_echo_verify(port: i64, payload: &[u8]) {
        let s = tokio::time::timeout(
            Duration::from_secs(10),
            TcpStream::connect(format!("127.0.0.1:{port}")),
        )
        .await
        .expect("tcp connect timeout")
        .expect("tcp connect failed");
        let send_data = payload.to_vec();
        let (mut rd, mut wr) = s.into_split();
        let expected_hash: [u8; 32] = Sha256::digest(payload).into();
        let writer = tokio::spawn(async move {
            wr.write_all(&send_data).await.expect("tcp write failed");
            let _ = wr.shutdown().await;
        });
        let mut got = vec![0u8; payload.len()];
        tokio::time::timeout(Duration::from_secs(30), rd.read_exact(&mut got))
            .await
            .expect("tcp echo read timeout")
            .expect("tcp echo read failed");
        writer.await.unwrap();
        let got_hash: [u8; 32] = Sha256::digest(&got).into();
        assert_eq!(got_hash, expected_hash, "tcp payload mismatch on port {port}");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn e2e_tsubasa_obfs_and_quic_under_15pct_loss_and_reorder() {
        for (label, tsubasa_cfg) in [
            (
                "obfs-tls",
                Tsubasa {
                    password: "scenario-a-obfs-password".to_string(),
                    look: "obfs".to_string(),
                    obfs_prefix: "tls".to_string(),
                    port_count: 1,
                    paths: 1,
                    fec: Some(true),
                    ..Default::default()
                },
            ),
            (
                "quic-none",
                Tsubasa {
                    password: "scenario-a-quic-password".to_string(),
                    look: "quic".to_string(),
                    look_domain: "cdn.example.com".to_string(),
                    fallback_site: "none".to_string(),
                    port_count: 1,
                    paths: 1,
                    fec: Some(true),
                    ..Default::default()
                },
            ),
        ] {
            let (tcp_target, udp_target, tcp_t, udp_t) = spawn_echo_servers().await;
            let srv_port = reserve_udp_range(1);
            let mut policy = FaultPolicy::new(1);
            policy.loss_pct = 15;
            policy.max_jitter_ms = 25;
            let dropped_loss = policy.dropped_by_loss.clone();
            let proxy = UdpFaultProxy::start(srv_port as u16, 1, policy).await;

            let map_direct_port = reserve_tcp();
            let map_smux_port = reserve_tcp();
            let map_udp_port = reserve_udp();

            let dir = std::env::temp_dir().join(format!(
                "veilink-e2e-tsa-{label}-{}",
                crate::auth::token()
            ));
            std::fs::create_dir_all(&dir).unwrap();
            let store = Store::open(
                dir.join("veilink.db").to_str().unwrap(),
                dir.join("veilink.key").to_str().unwrap(),
            )
            .unwrap();

            let srv = store
                .save_node(Node {
                    name: format!("srv-{label}"),
                    role: "server".to_string(),
                    address: "127.0.0.1".to_string(),
                    port: srv_port,
                    tunnels: vec![TunnelEntry {
                        id: "ts".to_string(),
                        name: "Tsubasa".to_string(),
                        enabled: true,
                        connect_endpoints: vec![ConnectEndpoint {
                            id: "ep-proxy".to_string(),
                            name: "Proxy".to_string(),
                            host: "127.0.0.1".to_string(),
                            port: proxy.listen_base_port as i64,
                            enabled: true,
                        }],
                        tunnel: LocalTLS {
                            protocol: "tsubasa".to_string(),
                            listen_host: "127.0.0.1".to_string(),
                            listen_port: srv_port,
                            tsubasa: tsubasa_cfg,
                            ..Default::default()
                        },
                        ..Default::default()
                    }],
                    ..Default::default()
                })
                .unwrap();
            let cli = store
                .save_node(Node {
                    name: format!("cli-{label}"),
                    role: "client".to_string(),
                    ..Default::default()
                })
                .unwrap();
            let m_direct = store
                .save_mapping(Mapping {
                    name: "direct-tcp".to_string(),
                    server_id: srv.id.clone(),
                    client_id: cli.id.clone(),
                    tunnel_id: "ts".to_string(),
                    connect_endpoint_id: "ep-proxy".to_string(),
                    listen_host: "127.0.0.1".to_string(),
                    listen_port: map_direct_port,
                    target_host: "127.0.0.1".to_string(),
                    target_port: tcp_target,
                    network: "tcp".to_string(),
                    pool: 1,
                    enabled: true,
                    ..Default::default()
                })
                .unwrap();
            let m_smux = store
                .save_mapping(Mapping {
                    name: "smux-tcp".to_string(),
                    server_id: srv.id.clone(),
                    client_id: cli.id.clone(),
                    tunnel_id: "ts".to_string(),
                    connect_endpoint_id: "ep-proxy".to_string(),
                    listen_host: "127.0.0.1".to_string(),
                    listen_port: map_smux_port,
                    target_host: "127.0.0.1".to_string(),
                    target_port: tcp_target,
                    network: "tcp".to_string(),
                    mux: true,
                    mux_type: "smux".to_string(),
                    pool: 1,
                    enabled: true,
                    ..Default::default()
                })
                .unwrap();
            let m_udp = store
                .save_mapping(Mapping {
                    name: "rev-udp".to_string(),
                    server_id: srv.id.clone(),
                    client_id: cli.id.clone(),
                    tunnel_id: "ts".to_string(),
                    connect_endpoint_id: "ep-proxy".to_string(),
                    listen_host: "127.0.0.1".to_string(),
                    listen_port: map_udp_port,
                    target_host: "127.0.0.1".to_string(),
                    target_port: udp_target,
                    network: "udp".to_string(),
                    pool: 1,
                    enabled: true,
                    ..Default::default()
                })
                .unwrap();

            let (_, srv_snap) = store.ensure_credential_and_snapshot(&srv.id).unwrap();
            let (_, cli_snap) = store.ensure_credential_and_snapshot(&cli.id).unwrap();
            let srv_rt = Runtime::new(LocalTLS::default());
            let cli_rt = Runtime::new(LocalTLS::default());
            srv_rt.apply(srv_snap).unwrap();
            cli_rt.apply(cli_snap).unwrap();

            wait_linked(&srv_rt, &cli_rt, &m_direct.binding_id, Duration::from_secs(12)).await;

            // Direct reverse TCP (64 KiB)
            let direct_payload = make_pattern(64 * 1024, 0xA101);
            tcp_echo_verify(map_direct_port, &direct_payload).await;

            // Smux reverse TCP (32 KiB)
            let smux_payload = make_pattern(32 * 1024, 0xA202);
            tcp_echo_verify(map_smux_port, &smux_payload).await;

            // Reverse UDP (multiple datagrams including >1300B forcing Hy2 fragmentation)
            let u_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            u_sock
                .connect(format!("127.0.0.1:{map_udp_port}"))
                .await
                .unwrap();
            let mut udp_ok = 0usize;
            for (i, sz) in [64usize, 256, 512, 900, 1400, 2200, 300, 128].iter().enumerate() {
                let msg = make_pattern(*sz, 0xA300 + i as u64);
                let mut matched = false;
                for _attempt in 0..4 {
                    u_sock.send(&msg).await.unwrap();
                    let mut rbuf = vec![0u8; 4096];
                    if let Ok(Ok(n)) =
                        tokio::time::timeout(Duration::from_secs(2), u_sock.recv(&mut rbuf)).await
                    {
                        if rbuf[..n] == msg {
                            matched = true;
                            break;
                        }
                    }
                }
                assert!(matched, "{label}: UDP datagram #{i} ({sz}B) did not echo cleanly");
                udp_ok += 1;
            }
            assert_eq!(udp_ok, 8);
            assert!(
                dropped_loss.load(Ordering::Relaxed) > 0,
                "{label}: expected 15% loss fault injector to drop packets during e2e transfer"
            );

            let snap = srv_rt.traffic().snapshot();
            for mid in [&m_direct.id, &m_smux.id, &m_udp.id] {
                let row = snap.get(mid).unwrap_or_else(|| {
                    panic!("{label}: missing traffic counter for mapping {mid}")
                });
                assert!(row.up > 0 && row.down > 0, "{label}: zero traffic for {mid}: {row:?}");
            }

            let _ = cli_rt.close();
            let _ = srv_rt.close();
            drop(proxy);
            tcp_t.abort();
            udp_t.abort();
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn e2e_tsubasa_size_blackhole_auto_dodge() {
        for (label, tsubasa_cfg, drop_ge, drop_range) in [
            (
                "obfs-drop-ge-312",
                Tsubasa {
                    password: "scenario-b-obfs-password".to_string(),
                    look: "obfs".to_string(),
                    obfs_prefix: "tls".to_string(),
                    port_count: 1,
                    paths: 1,
                    fec: Some(true),
                    ..Default::default()
                },
                Some(312),
                None,
            ),
            (
                "quic-drop-700-1100",
                Tsubasa {
                    password: "scenario-b-quic-password".to_string(),
                    look: "quic".to_string(),
                    look_domain: "cdn.example.com".to_string(),
                    fallback_site: "none".to_string(),
                    port_count: 1,
                    paths: 1,
                    fec: Some(true),
                    ..Default::default()
                },
                None,
                Some((700, 1100)),
            ),
        ] {
            let (tcp_target, _udp_target, tcp_t, udp_t) = spawn_echo_servers().await;
            let srv_port = reserve_udp_range(1);
            let mut policy = FaultPolicy::new(1);
            policy.drop_ge = drop_ge;
            policy.drop_range = drop_range;
            let dropped_by_size = policy.dropped_by_size.clone();
            let proxy = UdpFaultProxy::start(srv_port as u16, 1, policy).await;
            let map_port = reserve_tcp();

            let dir = std::env::temp_dir().join(format!(
                "veilink-e2e-tsb-{label}-{}",
                crate::auth::token()
            ));
            std::fs::create_dir_all(&dir).unwrap();
            let store = Store::open(
                dir.join("veilink.db").to_str().unwrap(),
                dir.join("veilink.key").to_str().unwrap(),
            )
            .unwrap();

            let srv = store
                .save_node(Node {
                    name: format!("srv-{label}"),
                    role: "server".to_string(),
                    address: "127.0.0.1".to_string(),
                    port: srv_port,
                    tunnels: vec![TunnelEntry {
                        id: "ts".to_string(),
                        name: "Tsubasa".to_string(),
                        enabled: true,
                        connect_endpoints: vec![ConnectEndpoint {
                            id: "ep-proxy".to_string(),
                            name: "Proxy".to_string(),
                            host: "127.0.0.1".to_string(),
                            port: proxy.listen_base_port as i64,
                            enabled: true,
                        }],
                        tunnel: LocalTLS {
                            protocol: "tsubasa".to_string(),
                            listen_host: "127.0.0.1".to_string(),
                            listen_port: srv_port,
                            tsubasa: tsubasa_cfg,
                            ..Default::default()
                        },
                        ..Default::default()
                    }],
                    ..Default::default()
                })
                .unwrap();
            let cli = store
                .save_node(Node {
                    name: format!("cli-{label}"),
                    role: "client".to_string(),
                    ..Default::default()
                })
                .unwrap();
            let m = store
                .save_mapping(Mapping {
                    name: "blackhole-tcp".to_string(),
                    server_id: srv.id.clone(),
                    client_id: cli.id.clone(),
                    tunnel_id: "ts".to_string(),
                    connect_endpoint_id: "ep-proxy".to_string(),
                    listen_host: "127.0.0.1".to_string(),
                    listen_port: map_port,
                    target_host: "127.0.0.1".to_string(),
                    target_port: tcp_target,
                    network: "tcp".to_string(),
                    pool: 1,
                    enabled: true,
                    ..Default::default()
                })
                .unwrap();

            let (_, srv_snap) = store.ensure_credential_and_snapshot(&srv.id).unwrap();
            let (_, cli_snap) = store.ensure_credential_and_snapshot(&cli.id).unwrap();
            let srv_rt = Runtime::new(LocalTLS::default());
            let cli_rt = Runtime::new(LocalTLS::default());
            srv_rt.apply(srv_snap).unwrap();
            cli_rt.apply(cli_snap).unwrap();

            wait_linked(&srv_rt, &cli_rt, &m.binding_id, Duration::from_secs(10)).await;
            let payload = make_pattern(128 * 1024, 0xB202);
            tcp_echo_verify(map_port, &payload).await;
            assert!(
                dropped_by_size.load(Ordering::Relaxed) > 0,
                "{label}: fault proxy should have dropped at least one probe/oversized datagram"
            );

            let _ = cli_rt.close();
            let _ = srv_rt.close();
            drop(proxy);
            tcp_t.abort();
            udp_t.abort();
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn e2e_tsubasa_multipath_port_failover() {
        for (label, tsubasa_cfg) in [
            (
                "obfs-mp",
                Tsubasa {
                    password: "scenario-c-obfs-password".to_string(),
                    look: "obfs".to_string(),
                    obfs_prefix: "tls".to_string(),
                    port_count: 4,
                    paths: 4,
                    fec: Some(true),
                    ..Default::default()
                },
            ),
            (
                "quic-mp",
                Tsubasa {
                    password: "scenario-c-quic-password".to_string(),
                    look: "quic".to_string(),
                    look_domain: "cdn.example.com".to_string(),
                    fallback_site: "none".to_string(),
                    port_count: 4,
                    paths: 4,
                    fec: Some(true),
                    ..Default::default()
                },
            ),
        ] {
            let (tcp_target, _udp_target, tcp_t, udp_t) = spawn_echo_servers().await;
            let srv_port = reserve_udp_range(4);
            let policy = FaultPolicy::new(4);
            let blackholes = policy.blackhole_ports.clone();
            let dropped_by_port = policy.dropped_by_port.clone();
            let proxy = UdpFaultProxy::start(srv_port as u16, 4, policy).await;
            let map_port = reserve_tcp();

            let dir = std::env::temp_dir().join(format!(
                "veilink-e2e-tsc-{label}-{}",
                crate::auth::token()
            ));
            std::fs::create_dir_all(&dir).unwrap();
            let store = Store::open(
                dir.join("veilink.db").to_str().unwrap(),
                dir.join("veilink.key").to_str().unwrap(),
            )
            .unwrap();

            let srv = store
                .save_node(Node {
                    name: format!("srv-{label}"),
                    role: "server".to_string(),
                    address: "127.0.0.1".to_string(),
                    port: srv_port,
                    tunnels: vec![TunnelEntry {
                        id: "ts".to_string(),
                        name: "TsubasaMP".to_string(),
                        enabled: true,
                        connect_endpoints: vec![ConnectEndpoint {
                            id: "ep-proxy".to_string(),
                            name: "Proxy".to_string(),
                            host: "127.0.0.1".to_string(),
                            port: proxy.listen_base_port as i64,
                            enabled: true,
                        }],
                        tunnel: LocalTLS {
                            protocol: "tsubasa".to_string(),
                            listen_host: "127.0.0.1".to_string(),
                            listen_port: srv_port,
                            tsubasa: tsubasa_cfg,
                            ..Default::default()
                        },
                        ..Default::default()
                    }],
                    ..Default::default()
                })
                .unwrap();
            let cli = store
                .save_node(Node {
                    name: format!("cli-{label}"),
                    role: "client".to_string(),
                    ..Default::default()
                })
                .unwrap();
            let m = store
                .save_mapping(Mapping {
                    name: "mp-tcp".to_string(),
                    server_id: srv.id.clone(),
                    client_id: cli.id.clone(),
                    tunnel_id: "ts".to_string(),
                    connect_endpoint_id: "ep-proxy".to_string(),
                    listen_host: "127.0.0.1".to_string(),
                    listen_port: map_port,
                    target_host: "127.0.0.1".to_string(),
                    target_port: tcp_target,
                    network: "tcp".to_string(),
                    pool: 1,
                    enabled: true,
                    ..Default::default()
                })
                .unwrap();

            let (_, srv_snap) = store.ensure_credential_and_snapshot(&srv.id).unwrap();
            let (_, cli_snap) = store.ensure_credential_and_snapshot(&cli.id).unwrap();
            let srv_rt = Runtime::new(LocalTLS::default());
            let cli_rt = Runtime::new(LocalTLS::default());
            srv_rt.apply(srv_snap).unwrap();
            cli_rt.apply(cli_snap).unwrap();

            wait_linked(&srv_rt, &cli_rt, &m.binding_id, Duration::from_secs(10)).await;

            // Open one persistent reverse TCP connection and transfer 256 KiB while killing
            // ports 0 and 1 mid-stream (including initial handshake port 0).
            let stream = TcpStream::connect(format!("127.0.0.1:{map_port}"))
                .await
                .unwrap();
            let full = make_pattern(256 * 1024, 0xC303);
            let (mut rd, mut wr) = stream.into_split();
            let full_send = full.clone();
            let bh = blackholes.clone();
            let writer = tokio::spawn(async move {
                let mut off = 0usize;
                for chunk_idx in 0..16 {
                    let end = (off + 16 * 1024).min(full_send.len());
                    wr.write_all(&full_send[off..end]).await.unwrap();
                    off = end;
                    if chunk_idx == 2 {
                        bh[0].store(true, Ordering::Relaxed);
                        bh[1].store(true, Ordering::Relaxed);
                    }
                    tokio::time::sleep(Duration::from_millis(25)).await;
                }
                let _ = wr.shutdown().await;
            });
            let mut got = vec![0u8; full.len()];
            tokio::time::timeout(Duration::from_secs(20), rd.read_exact(&mut got))
                .await
                .expect("multipath failover read timeout")
                .expect("multipath failover read failed");
            writer.await.unwrap();
            assert_eq!(got, full, "{label}: active TCP stream payload corrupted on failover");
            assert!(
                dropped_by_port.load(Ordering::Relaxed) > 0,
                "{label}: expected packets to hit blackholed ports before failover"
            );

            let _ = cli_rt.close();
            let _ = srv_rt.close();
            drop(proxy);
            tcp_t.abort();
            udp_t.abort();
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn e2e_tsubasa_gateway_tcp_udp_same_port_coexistence_and_password_rotation() {
        let (tcp_target, udp_target, tcp_t, udp_t) = spawn_echo_servers().await;
        let shared_port = reserve_tcp_udp_shared_range(2);
        let map_reality_port = reserve_tcp();
        let map_ts_tcp_port = reserve_tcp();
        let map_ts_udp_port = reserve_udp();

        let (x_priv, x_pub) = generate_x25519().unwrap();
        let dir = std::env::temp_dir().join(format!(
            "veilink-e2e-tse-{}",
            crate::auth::token()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let store = Store::open(
            dir.join("veilink.db").to_str().unwrap(),
            dir.join("veilink.key").to_str().unwrap(),
        )
        .unwrap();

        let srv = store
            .save_node(Node {
                name: "GW-Coexist".to_string(),
                role: "server".to_string(),
                address: "127.0.0.1".to_string(),
                port: shared_port,
                tunnels: vec![
                    TunnelEntry {
                        id: "primary".to_string(),
                        name: "REALITY".to_string(),
                        enabled: true,
                        tunnel: LocalTLS {
                            protocol: "vless".to_string(),
                            transport_security: "tls".to_string(),
                            listen_host: "127.0.0.1".to_string(),
                            listen_port: shared_port,
                            reality: Reality {
                                dest: "127.0.0.1:443".to_string(),
                                private_key: x_priv,
                                public_key: x_pub,
                                short_id: "0102030405060708".to_string(),
                                server_names: "edge.coexist.example.com".to_string(),
                                fingerprint: "chrome".to_string(),
                                max_time_diff: "2m".to_string(),
                                ..Default::default()
                            },
                            ..Default::default()
                        },
                        ..Default::default()
                    },
                    TunnelEntry {
                        id: "tsubasa".to_string(),
                        name: "Tsubasa-QUIC".to_string(),
                        enabled: true,
                        tunnel: LocalTLS {
                            protocol: "tsubasa".to_string(),
                            listen_host: "127.0.0.1".to_string(),
                            listen_port: shared_port,
                            tsubasa: Tsubasa {
                                password: "tsubasa-password-v1".to_string(),
                                look: "quic".to_string(),
                                look_domain: "cdn.example.com".to_string(),
                                fallback_site: "none".to_string(),
                                port_count: 2,
                                paths: 2,
                                fec: Some(true),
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
                name: "Cli-Coexist".to_string(),
                role: "client".to_string(),
                ..Default::default()
            })
            .unwrap();
        let m_reality = store
            .save_mapping(Mapping {
                name: "m-reality".to_string(),
                server_id: srv.id.clone(),
                client_id: cli.id.clone(),
                tunnel_id: "primary".to_string(),
                listen_host: "127.0.0.1".to_string(),
                listen_port: map_reality_port,
                target_host: "127.0.0.1".to_string(),
                target_port: tcp_target,
                network: "tcp".to_string(),
                pool: 1,
                enabled: true,
                ..Default::default()
            })
            .unwrap();
        let m_ts_tcp = store
            .save_mapping(Mapping {
                name: "m-ts-tcp".to_string(),
                server_id: srv.id.clone(),
                client_id: cli.id.clone(),
                tunnel_id: "tsubasa".to_string(),
                listen_host: "127.0.0.1".to_string(),
                listen_port: map_ts_tcp_port,
                target_host: "127.0.0.1".to_string(),
                target_port: tcp_target,
                network: "tcp".to_string(),
                pool: 1,
                enabled: true,
                ..Default::default()
            })
            .unwrap();
        let m_ts_udp = store
            .save_mapping(Mapping {
                name: "m-ts-udp".to_string(),
                server_id: srv.id.clone(),
                client_id: cli.id.clone(),
                tunnel_id: "tsubasa".to_string(),
                listen_host: "127.0.0.1".to_string(),
                listen_port: map_ts_udp_port,
                target_host: "127.0.0.1".to_string(),
                target_port: udp_target,
                network: "udp".to_string(),
                pool: 1,
                enabled: true,
                ..Default::default()
            })
            .unwrap();

        assert_eq!(m_ts_tcp.binding_id, m_ts_udp.binding_id);
        let (srv_cred, srv_snap) = store.ensure_credential_and_snapshot(&srv.id).unwrap();
        let (cli_cred, cli_snap) = store.ensure_credential_and_snapshot(&cli.id).unwrap();

        let srv_rt = Runtime::new(LocalTLS::default());
        let cli_rt = Runtime::new(LocalTLS::default());
        srv_rt.apply(srv_snap).unwrap();
        cli_rt.apply(cli_snap).unwrap();

        wait_linked(&srv_rt, &cli_rt, &m_reality.binding_id, Duration::from_secs(10)).await;
        wait_linked(&srv_rt, &cli_rt, &m_ts_tcp.binding_id, Duration::from_secs(10)).await;

        // Keep an open REALITY TCP stream across Tsubasa rotation.
        let mut live_reality = TcpStream::connect(format!("127.0.0.1:{map_reality_port}"))
            .await
            .unwrap();
        live_reality.write_all(b"reality-before-rot!").await.unwrap();
        let mut rbuf = [0u8; 19];
        tokio::time::timeout(Duration::from_secs(5), live_reality.read_exact(&mut rbuf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&rbuf, b"reality-before-rot!");

        // Tsubasa TCP + UDP work concurrently on the same port number.
        tcp_echo_verify(map_ts_tcp_port, b"tsubasa-tcp-before-rotation").await;
        let u_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        u_sock
            .connect(format!("127.0.0.1:{map_ts_udp_port}"))
            .await
            .unwrap();
        u_sock.send(b"tsubasa-udp-before").await.unwrap();
        let mut ubuf = [0u8; 128];
        let un = tokio::time::timeout(Duration::from_secs(5), u_sock.recv(&mut ubuf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&ubuf[..un], b"tsubasa-udp-before");

        // Rotate tsubasa.password on server FIRST and verify eviction < 1s.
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
        srv_rot.tunnels[1].tunnel.tsubasa.password = "tsubasa-password-v2-rotated".to_string();
        store.save_node(srv_rot).unwrap();

        let srv_snap2 = store.snapshot(&srv.id, &srv_cred).unwrap();
        let cli_snap2 = store.snapshot(&cli.id, &cli_cred).unwrap();
        srv_rt.apply(srv_snap2).unwrap();

        let evict_deadline = tokio::time::Instant::now() + Duration::from_secs(1);
        let mut evicted = false;
        while tokio::time::Instant::now() < evict_deadline {
            if !srv_rt.linked_bindings().contains(&m_ts_tcp.binding_id) {
                evicted = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(evicted, "rotated tsubasa session must be evicted within <1s");

        // REALITY stream stays completely unaffected.
        live_reality.write_all(b"reality-still-live!").await.unwrap();
        let mut rbuf2 = [0u8; 19];
        tokio::time::timeout(Duration::from_secs(5), live_reality.read_exact(&mut rbuf2))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&rbuf2, b"reality-still-live!");

        // Now apply client snapshot and verify Tsubasa reconnects cleanly.
        cli_rt.apply(cli_snap2).unwrap();
        wait_linked(&srv_rt, &cli_rt, &m_ts_tcp.binding_id, Duration::from_secs(10)).await;
        tcp_echo_verify(map_ts_tcp_port, b"tsubasa-tcp-after-rotation").await;
        u_sock.send(b"tsubasa-udp-after").await.unwrap();
        let un2 = tokio::time::timeout(Duration::from_secs(5), u_sock.recv(&mut ubuf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&ubuf[..un2], b"tsubasa-udp-after");

        drop(live_reality);
        let _ = cli_rt.close();
        let _ = srv_rt.close();
        tcp_t.abort();
        udp_t.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn make_test_binding(id: &str, uuid: &str) -> crate::model::Binding {
        crate::model::Binding {
            id: id.to_string(),
            uuid: uuid.to_string(),
            domain: "edge.test.example.com".to_string(),
            ..Default::default()
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn client_session_close_and_drop_abort_all_readers_and_owned_stream_keeps_alive() {
        let srv_port = reserve_udp_range(2);
        let policy = FaultPolicy::new(2);
        let blackholes = policy.blackhole_ports.clone();
        let proxy = UdpFaultProxy::start(srv_port as u16, 2, policy).await;

        let local = LocalTLS {
            protocol: "tsubasa".to_string(),
            listen_host: "127.0.0.1".to_string(),
            listen_port: srv_port,
            tsubasa: Tsubasa {
                password: "fix1-client-lifecycle-password".to_string(),
                look: "obfs".to_string(),
                obfs_prefix: "tls".to_string(),
                port_count: 2,
                paths: 2,
                fec: Some(true),
                ..Default::default()
            },
            ..Default::default()
        };
        let binding = make_test_binding("b-life", "11111111-2222-3333-4444-555555555555");
        let bindings_ref = Arc::new(parking_lot::RwLock::new(vec![binding.clone()]));
        let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
        let ep = super::TsubasaServerEndpoint::bind(&local, bindings_ref, stop_rx).unwrap();

        let client_cfg = LocalTLS {
            protocol: "tsubasa".to_string(),
            tsubasa: Tsubasa {
                password: "fix1-client-lifecycle-password".to_string(),
                look: "obfs".to_string(),
                obfs_prefix: "tls".to_string(),
                port_count: 2,
                paths: 2,
                fec: Some(true),
                ..Default::default()
            },
            ..Default::default()
        };
        let proxy_addr: SocketAddr =
            format!("127.0.0.1:{}", proxy.listen_base_port).parse().unwrap();
        let cli = super::tsubasa_connect_session(
            &[(proxy_addr, 2)],
            &client_cfg,
            &binding,
            "127.0.0.1",
        )
        .await
        .expect("connect");

        let srv_sess = tokio::time::timeout(Duration::from_secs(5), ep.accept_session())
            .await
            .expect("accept timeout")
            .expect("accept none");

        // Wait until secondary path activates and trigger a dead-path rotation on port 0.
        let mut both_active = false;
        for _ in 0..80 {
            if cli.scheduler_stats().len() == 2 {
                both_active = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert!(both_active, "expected both primary and secondary paths active");

        blackholes[0].store(true, Ordering::Relaxed);
        let mut rotated = false;
        let expected_port = proxy.listen_base_port + 1;
        for _ in 0..80 {
            let stats = cli.scheduler_stats();
            if stats.iter().any(|s| s.path == 0 && s.target_port == expected_port) {
                rotated = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(30)).await;
        }
        assert!(rotated, "expected dead path 0 to rotate onto healthy port");

        // Verify track_abort prunes finished handles while running (bounded across rotations).
        let f1 = tokio::spawn(async {});
        let f2 = tokio::spawn(async {});
        let _ = tokio::time::timeout(Duration::from_secs(1), async {
            while !f1.is_finished() || !f2.is_finished() {
                tokio::task::yield_now().await;
            }
        })
        .await;
        cli.shared.track_abort(f1.abort_handle());
        let after_first_prune = cli.tracked_abort_handles().len();
        cli.shared.track_abort(f2.abort_handle());
        let after_second_prune = cli.tracked_abort_handles().len();
        assert_eq!(
            after_second_prune, after_first_prune,
            "expected finished handle to be pruned on subsequent track_abort"
        );

        let handles = cli.tracked_abort_handles();
        assert!(
            handles.len() >= 4,
            "expected primary, secondary, rotated, tx, and tick handles tracked (got {})",
            handles.len()
        );
        let shared_ref = cli.shared.clone();

        // Dropping the last Arc<TsubasaClientSession> must run Drop -> close() and abort all readers.
        drop(cli);
        let late = tokio::spawn(std::future::pending::<()>());
        let late_abort = late.abort_handle();
        shared_ref.track_abort(late_abort.clone());

        let deadline = tokio::time::Instant::now() + Duration::from_secs(1);
        while tokio::time::Instant::now() < deadline {
            if handles.iter().all(|h| h.is_finished()) && late_abort.is_finished() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(
            handles.iter().all(|h| h.is_finished()),
            "all primary, secondary, and rotated client tasks must finish promptly on Drop"
        );
        assert!(
            late_abort.is_finished(),
            "late handle tracked after close() must abort immediately"
        );

        // Re-enable port 0 before dialing a fresh session through dial_client_session_once.
        blackholes[0].store(false, Ordering::Relaxed);
        srv_sess.close();
        let mut owned_stream = crate::tunnel::dial_client_session_once(
            proxy_addr,
            &[],
            &client_cfg,
            &binding,
            [0u8; 16],
            "127.0.0.1",
            None,
            1,
        )
        .await
        .expect("dial_client_session_once");
        let srv_sess2 = tokio::time::timeout(Duration::from_secs(5), ep.accept_session())
            .await
            .expect("accept2 timeout")
            .expect("accept2 none");
        owned_stream.write_all(b"keepalive-ok").await.unwrap();
        let (mut srv_r, _addr) = tokio::time::timeout(Duration::from_secs(5), srv_sess2.accept_stream())
            .await
            .expect("accept stream timeout")
            .expect("accept stream err");
        let mut buf = [0u8; 12];
        tokio::time::timeout(Duration::from_secs(5), srv_r.read_exact(&mut buf))
            .await
            .expect("read timeout")
            .expect("read err");
        assert_eq!(&buf, b"keepalive-ok");

        // Dropping owned_stream releases the Arc<TsubasaClientSession> and triggers close().
        drop(owned_stream);
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(
            ep.active_session_count(),
            1,
            "server session stays until server closes; client session closed cleanly"
        );

        srv_sess2.close();
        let _ = stop_tx.send(true);
        ep.close();
        drop(proxy);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn server_session_close_immediately_evicts_from_active_sessions() {
        let srv_port = reserve_udp_range(1);
        let local = LocalTLS {
            protocol: "tsubasa".to_string(),
            listen_host: "127.0.0.1".to_string(),
            listen_port: srv_port,
            tsubasa: Tsubasa {
                password: "fix2-server-evict-password".to_string(),
                look: "obfs".to_string(),
                obfs_prefix: "plain".to_string(),
                port_count: 1,
                paths: 1,
                fec: Some(true),
                ..Default::default()
            },
            ..Default::default()
        };
        let binding = make_test_binding("b-srv", "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee");
        let bindings_ref = Arc::new(parking_lot::RwLock::new(vec![binding.clone()]));
        let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
        let ep = super::TsubasaServerEndpoint::bind(&local, bindings_ref, stop_rx).unwrap();
        let ep_addr: SocketAddr = format!("127.0.0.1:{srv_port}").parse().unwrap();

        let cli = super::tsubasa_connect_session(&[(ep_addr, 1)], &local, &binding, "127.0.0.1")
            .await
            .expect("connect");
        let srv_sess = tokio::time::timeout(Duration::from_secs(5), ep.accept_session())
            .await
            .expect("accept timeout")
            .expect("accept none");
        assert_eq!(ep.active_session_count(), 1);

        // Build a synthetic replacement sharing the same (binding_id, sid) to verify ptr_eq guard.
        let psk = [0x42u8; super::PSK_SIZE];
        let (init, init_msg) = super::Initiator::start(psk, super::BASE_CAPS).unwrap();
        let resp = super::MultiResponder::new(
            vec![super::PeerKeyEntry {
                binding_id: binding.id.clone(),
                psk,
            }],
            super::BASE_CAPS,
        );
        let (_, sess_a, resp_msg) = resp.respond(&init_msg).unwrap();
        let _ = init.finish(&resp_msg).unwrap();
        let route = super::ServerPathRoute {
            sock_idx: 0,
            peer_addr: ep_addr,
        };
        let codec = super::WireCodec::new(&psk, false, super::ObfsMode::Plain, false);
        let sid_a = sess_a.id();
        let inner_a = ep
            .state
            .spawn_server_session(binding.clone(), codec.clone(), sess_a, route);
        ep.state
            .active_sessions
            .write()
            .entry(binding.id.clone())
            .or_default()
            .insert(sid_a, inner_a.clone());

        // Overwrite map slot with a different Arc<ServerSessionInner> under the same key.
        let (_, init_msg2) = super::Initiator::start(psk, super::BASE_CAPS).unwrap();
        let (_, sess_b, _) = resp.respond(&init_msg2).unwrap();
        let inner_b = ep
            .state
            .spawn_server_session(binding.clone(), codec, sess_b, route);
        ep.state
            .active_sessions
            .write()
            .entry(binding.id.clone())
            .or_default()
            .insert(sid_a, inner_b.clone());

        // Closing inner_a must NOT evict inner_b.
        inner_a.close();
        assert!(
            ep.state
                .active_sessions
                .read()
                .get(binding.id.as_str())
                .and_then(|b| b.get(&sid_a))
                .is_some_and(|cur| Arc::ptr_eq(cur, &inner_b)),
            "ptr_eq check must preserve newer session on sid collision"
        );
        // Clean up the synthetic collision slot (`inner_b.sid != sid_a`).
        if let Some(bucket) = ep.state.active_sessions.write().get_mut(binding.id.as_str()) {
            bucket.remove(&sid_a);
        }
        inner_b.close();

        // Closing the real accepted session immediately empties active_sessions with no sleep.
        srv_sess.close();
        assert!(srv_sess.is_closed());
        assert_eq!(ep.active_session_count(), 0);

        drop(cli);
        let _ = stop_tx.send(true);
        ep.close();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn promote_session_full_or_closed_accept_tx_closes_without_spawning() {
        let srv_port = reserve_udp_range(1);
        let local = LocalTLS {
            protocol: "tsubasa".to_string(),
            listen_host: "127.0.0.1".to_string(),
            listen_port: srv_port,
            tsubasa: Tsubasa {
                password: "fix3-accept-pressure-password".to_string(),
                look: "obfs".to_string(),
                obfs_prefix: "plain".to_string(),
                port_count: 1,
                paths: 1,
                fec: Some(true),
                ..Default::default()
            },
            ..Default::default()
        };
        let binding = make_test_binding("b-full", "99999999-8888-7777-6666-555555555555");
        let sock = Arc::new(UdpSocket::from_std(super::make_udp_socket(
            format!("127.0.0.1:{srv_port}").parse().unwrap(),
        ).unwrap()).unwrap());
        let (accept_tx, accept_rx) = tokio::sync::mpsc::channel(1);
        let state = Arc::new(super::ServerEndpointState {
            local: local.clone(),
            is_quic: false,
            fec_enabled: true,
            rate_bps: 0,
            tx_overhead: 24,
            sockets: vec![sock],
            spare_ports: vec![srv_port as u16],
            bindings_ref: Arc::new(parking_lot::RwLock::new(vec![binding.clone()])),
            keyring: parking_lot::RwLock::new(Arc::new(super::KeyringState::empty())),
            keyring_ready: std::sync::atomic::AtomicBool::new(true),
            keyring_ready_notify: tokio::sync::Notify::new(),
            pending_obfs: parking_lot::Mutex::new(HashMap::new()),
            active_sessions: Arc::new(parking_lot::RwLock::new(HashMap::new())),
            peer_hints: parking_lot::RwLock::new(HashMap::new()),
            unauth_limiter: parking_lot::Mutex::new(HashMap::new()),
            accept_tx,
            closed: std::sync::atomic::AtomicBool::new(false),
            peer_hint_hits: std::sync::atomic::AtomicU64::new(0),
            binding_scan_count: std::sync::atomic::AtomicU64::new(0),
        });

        let psk = [0x33u8; super::PSK_SIZE];
        let resp = super::MultiResponder::new(
            vec![super::PeerKeyEntry {
                binding_id: binding.id.clone(),
                psk,
            }],
            super::BASE_CAPS,
        );
        let codec = super::WireCodec::new(&psk, false, super::ObfsMode::Plain, false);
        let route = super::ServerPathRoute {
            sock_idx: 0,
            peer_addr: format!("127.0.0.1:{srv_port}").parse().unwrap(),
        };

        // 1) Fill capacity (1) successfully.
        let (_, init1) = super::Initiator::start(psk, super::BASE_CAPS).unwrap();
        let (_, s1, _) = resp.respond(&init1).unwrap();
        let p1 = state
            .promote_session(binding.clone(), codec.clone(), s1, route)
            .expect("first promote fills queue");
        assert_eq!(
            state.active_sessions.read().values().map(|b| b.len()).sum::<usize>(),
            1
        );

        // 2) Full queue must reject, close immediately, and leave active_sessions unchanged.
        let (_, init2) = super::Initiator::start(psk, super::BASE_CAPS).unwrap();
        let (_, s2, _) = resp.respond(&init2).unwrap();
        assert!(state
            .promote_session(binding.clone(), codec.clone(), s2, route)
            .is_none());
        assert_eq!(
            state.active_sessions.read().values().map(|b| b.len()).sum::<usize>(),
            1
        );

        // 3) Closed receiver must also reject, close immediately, and leave active_sessions clean.
        drop(accept_rx);
        p1.close();
        assert!(state.active_sessions.read().is_empty());

        let (_, init3) = super::Initiator::start(psk, super::BASE_CAPS).unwrap();
        let (_, s3, _) = resp.respond(&init3).unwrap();
        assert!(state.promote_session(binding, codec, s3, route).is_none());
        assert!(state.active_sessions.read().is_empty());
    }

    #[tokio::test(flavor = "current_thread")]
    async fn make_udp_socket_fails_fast_on_current_thread_runtime() {
        let occupied = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let occupied_sa = occupied.local_addr().unwrap();

        let ticker = tokio::spawn(async {
            tokio::time::sleep(Duration::from_millis(5)).await;
            42u32
        });

        let start = std::time::Instant::now();
        let res = super::make_udp_socket(occupied_sa);
        let elapsed = start.elapsed();

        let err = res.expect_err("binding occupied non-reusable UDP port must fail");
        assert_eq!(err.kind(), std::io::ErrorKind::AddrInUse);
        assert!(
            elapsed < Duration::from_millis(50),
            "make_udp_socket stalled for {elapsed:?} instead of failing fast"
        );
        assert_eq!(ticker.await.unwrap(), 42);
        drop(occupied);
    }

    #[test]
    fn make_udp_socket_registers_explicit_ports_and_enforces_exclusive_bind() {
        // Ephemeral port (0) must NOT set SO_REUSEPORT or pollute bound_addr_registry().
        // Keep looping only if the OS recycled an ephemeral port that an earlier parallel test
        // had previously bound as an explicit server port.
        let mut held_recycled = Vec::new();
        let eph = loop {
            let pre = crate::tunnel::bound_addr_registry().lock().clone();
            let cand = super::make_udp_socket("127.0.0.1:0".parse().unwrap()).unwrap();
            let sa = cand.local_addr().unwrap();
            if !pre.contains(&(true, sa)) {
                break cand;
            }
            held_recycled.push(cand);
        };
        let eph_sa = eph.local_addr().unwrap();
        assert!(
            !crate::tunnel::bound_addr_registry()
                .lock()
                .contains(&(true, eph_sa)),
            "ephemeral port {eph_sa} must not be added to bound_addr_registry()"
        );
        #[cfg(unix)]
        assert!(
            !socket2::SockRef::from(&eph).reuse_port().unwrap(),
            "ephemeral socket must not enable SO_REUSEPORT"
        );
        drop(eph);
        drop(held_recycled);

        // Explicit server port must register in bound_addr_registry() and allow same-process rebind.
        let port = reserve_udp() as u16;
        let srv_sa: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
        let first = super::make_udp_socket(srv_sa).expect("first explicit bind");
        assert!(
            crate::tunnel::bound_addr_registry()
                .lock()
                .contains(&(true, srv_sa)),
            "explicit server port {srv_sa} must be registered in bound_addr_registry()"
        );
        #[cfg(unix)]
        let second = super::make_udp_socket(srv_sa).expect("same-process hot-reload rebind");
        #[cfg(unix)]
        drop(second);
        drop(first);

        // On Linux, a foreign SO_REUSEPORT UDP socket on an unregistered port must be rejected.
        #[cfg(target_os = "linux")]
        {
            let foreign = socket2::Socket::new(
                socket2::Domain::IPV4,
                socket2::Type::DGRAM,
                Some(socket2::Protocol::UDP),
            )
            .unwrap();
            foreign.set_reuse_address(true).unwrap();
            foreign.set_reuse_port(true).unwrap();
            foreign
                .bind(&"127.0.0.1:0".parse::<SocketAddr>().unwrap().into())
                .unwrap();
            let f_sa = foreign.local_addr().unwrap().as_socket().unwrap();
            crate::tunnel::bound_addr_registry()
                .lock()
                .remove(&(true, f_sa));
            let err = super::make_udp_socket(f_sa)
                .expect_err("foreign SO_REUSEPORT UDP port must be rejected by ensure_exclusive_bind");
            assert_eq!(err.kind(), std::io::ErrorKind::AddrInUse);
            drop(foreign);
        }
    }

    #[test]
    fn classify_fallback_spec_avoids_sync_dns_for_ip_literals_and_hostnames() {
        assert_eq!(super::classify_fallback_spec(None), (None, None));
        assert_eq!(
            super::classify_fallback_spec(Some(("127.0.0.1".to_string(), 8443))),
            (Some("127.0.0.1:8443".parse().unwrap()), None)
        );
        assert_eq!(
            super::classify_fallback_spec(Some(("::1".to_string(), 8443))),
            (Some("[::1]:8443".parse().unwrap()), None)
        );
        assert_eq!(
            super::classify_fallback_spec(Some(("example.com".to_string(), 443))),
            (None, Some(("example.com".to_string(), 443)))
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn handle_datagram_uses_peer_hint_fast_path_and_falls_back_on_nat_rebind() {
        let srv_port = reserve_udp_range(1);
        let local = LocalTLS {
            protocol: "tsubasa".to_string(),
            listen_host: "127.0.0.1".to_string(),
            listen_port: srv_port,
            tsubasa: Tsubasa {
                password: "fix4-peer-hint-fast-path-password".to_string(),
                look: "obfs".to_string(),
                obfs_prefix: "plain".to_string(),
                port_count: 1,
                paths: 1,
                fec: Some(true),
                ..Default::default()
            },
            ..Default::default()
        };
        let b1 = make_test_binding("b-hint-1", "11111111-2222-3333-4444-555555555555");
        let b2 = make_test_binding("b-hint-2", "66666666-7777-8888-9999-000000000000");
        let bindings = vec![b1.clone(), b2];
        let bindings_ref = Arc::new(parking_lot::RwLock::new(bindings.clone()));
        let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
        let ep = super::TsubasaServerEndpoint::bind(&local, bindings_ref, stop_rx).unwrap();

        let kr = super::rebuild_keyring(&local, &bindings).await.unwrap();
        *ep.state.keyring.write() = Arc::new(kr);

        let base_psk = super::derive_base_psk_cached(&local.tsubasa.password)
            .await
            .unwrap();
        let psk = super::derive_binding_psk(&base_psk, &b1.uuid);
        let (init, init_msg) = super::Initiator::start(psk, super::BASE_CAPS).unwrap();
        let resp = super::MultiResponder::new(
            vec![super::PeerKeyEntry {
                binding_id: b1.id.clone(),
                psk,
            }],
            super::BASE_CAPS,
        );
        let (_, mut srv_crypto, resp_msg) = resp.respond(&init_msg).unwrap();
        let mut cli_crypto = init.finish(&resp_msg).unwrap();

        // Upgrade both sides to Phase 1 directly to test authenticated steady-state packets.
        let (mut cli_kem, ek_frames) = super::KemUpgradeExchange::new_initiator();
        let mut srv_kem = super::KemUpgradeExchange::new_responder();
        let mut ct_frames = Vec::new();
        for f in ek_frames {
            if let super::KemStep::Reply {
                frames,
                shared,
                transcript,
            } = srv_kem.ingest(&f).unwrap()
            {
                srv_crypto.upgrade(&shared, &transcript).unwrap();
                ct_frames = frames;
            }
        }
        for f in ct_frames {
            if let super::KemStep::Ready { shared, transcript } = cli_kem.ingest(&f).unwrap() {
                cli_crypto.upgrade(&shared, &transcript).unwrap();
            }
        }
        srv_crypto.destroy_phase0();
        cli_crypto.destroy_phase0();

        let srv_codec = super::WireCodec::new(&psk, false, super::ObfsMode::Plain, false);
        let cli_codec = super::WireCodec::new(&psk, false, super::ObfsMode::Plain, true);
        let peer_a: SocketAddr = "127.0.0.1:41001".parse().unwrap();
        let peer_spoof: SocketAddr = "127.0.0.1:41002".parse().unwrap();
        let peer_rebind: SocketAddr = "127.0.0.1:41003".parse().unwrap();
        let route_a = super::ServerPathRoute {
            sock_idx: 0,
            peer_addr: peer_a,
        };
        let _inner = ep
            .state
            .promote_session(b1.clone(), srv_codec, srv_crypto, route_a)
            .expect("promote session");

        let make_ka = |cli: &mut super::Session, codec: &super::WireCodec| -> Vec<u8> {
            let (sealed, _) = cli.seal_path(0, false, &[super::TYPE_KEEPALIVE]);
            codec.wrap_data(&sealed).unwrap()
        };

        // 1) First packet from peer_a misses hint -> scans bindings -> AEAD succeeds -> populates hint.
        let pkt1 = make_ka(&mut cli_crypto, &cli_codec);
        ep.state.handle_datagram(0, peer_a, &pkt1, None).await;
        assert_eq!(ep.state.binding_scan_count.load(Ordering::Relaxed), 1);
        assert_eq!(ep.state.peer_hint_hits.load(Ordering::Relaxed), 0);

        // 2) Steady-state packet from peer_a hits O(1) peer_hint without scanning bindings!
        let pkt2 = make_ka(&mut cli_crypto, &cli_codec);
        ep.state.handle_datagram(0, peer_a, &pkt2, None).await;
        assert_eq!(ep.state.peer_hint_hits.load(Ordering::Relaxed), 1);
        assert_eq!(ep.state.binding_scan_count.load(Ordering::Relaxed), 1);

        // 3) Spoofed packet from peer_spoof with valid sid but bad AEAD tag must NOT insert peer_hint.
        let mut spoof = make_ka(&mut cli_crypto, &cli_codec);
        let last = spoof.len() - 1;
        spoof[last] ^= 0xff;
        ep.state.handle_datagram(0, peer_spoof, &spoof, None).await;
        assert!(
            !ep.state.peer_hints.read().contains_key(&peer_spoof),
            "unauthenticated packet must never poison peer_hints"
        );

        // 4) NAT source-port change to peer_rebind misses hint, falls back to scan, rebinds hint.
        let pkt3 = make_ka(&mut cli_crypto, &cli_codec);
        let scans_before = ep.state.binding_scan_count.load(Ordering::Relaxed);
        ep.state.handle_datagram(0, peer_rebind, &pkt3, None).await;
        assert_eq!(
            ep.state.binding_scan_count.load(Ordering::Relaxed),
            scans_before + 1
        );
        assert!(ep.state.peer_hints.read().contains_key(&peer_rebind));

        // 5) Subsequent packet from peer_rebind hits O(1) peer_hint again.
        let pkt4 = make_ka(&mut cli_crypto, &cli_codec);
        let hits_before = ep.state.peer_hint_hits.load(Ordering::Relaxed);
        let scans_after_rebind = ep.state.binding_scan_count.load(Ordering::Relaxed);
        ep.state.handle_datagram(0, peer_rebind, &pkt4, None).await;
        assert_eq!(
            ep.state.peer_hint_hits.load(Ordering::Relaxed),
            hits_before + 1
        );
        assert_eq!(
            ep.state.binding_scan_count.load(Ordering::Relaxed),
            scans_after_rebind
        );

        let _ = stop_tx.send(true);
        ep.close();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn multi_port_partial_bind_failure_rolls_back_bound_addr_registry() {
        let base = reserve_udp_range(2);
        let sa0: SocketAddr = format!("127.0.0.1:{base}").parse().unwrap();
        let sa1: SocketAddr = format!("127.0.0.1:{}", base + 1).parse().unwrap();
        crate::tunnel::bound_addr_registry()
            .lock()
            .remove(&(true, sa0));
        crate::tunnel::bound_addr_registry()
            .lock()
            .remove(&(true, sa1));

        // Occupy port `base + 1` with a non-reusable external UDP socket so offset 0 succeeds
        // and offset 1 fails with AddrInUse.
        let blocker = std::net::UdpSocket::bind(sa1).expect("bind blocker on base+1");

        let local = LocalTLS {
            protocol: "tsubasa".to_string(),
            listen_host: "127.0.0.1".to_string(),
            listen_port: base,
            tsubasa: Tsubasa {
                password: "partial-bind-rollback-password".to_string(),
                look: "obfs".to_string(),
                port_count: 2,
                ..Default::default()
            },
            ..Default::default()
        };
        let bindings_ref = Arc::new(parking_lot::RwLock::new(Vec::new()));
        let (_stop_tx, stop_rx) = tokio::sync::watch::channel(false);
        assert!(
            super::TsubasaServerEndpoint::bind(&local, bindings_ref, stop_rx).is_err(),
            "multi-port bind must fail when port offset 1 is occupied"
        );
        assert!(
            !crate::tunnel::bound_addr_registry()
                .lock()
                .contains(&(true, sa0)),
            "partial multi-port bind failure must roll back offset 0 from bound_addr_registry()"
        );
        drop(blocker);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn quic_path_join_here_false_closes_client_session_immediately() {
        let srv_port = reserve_udp_range(2);
        let policy = FaultPolicy::new(2);
        let blackholes = policy.blackhole_ports.clone();
        let proxy = UdpFaultProxy::start(srv_port as u16, 2, policy).await;

        let local = LocalTLS {
            protocol: "tsubasa".to_string(),
            listen_host: "127.0.0.1".to_string(),
            listen_port: srv_port,
            tsubasa: Tsubasa {
                password: "quic-here-false-detect-password".to_string(),
                look: "quic".to_string(),
                look_domain: "cdn.example.com".to_string(),
                fallback_site: "none".to_string(),
                port_count: 2,
                paths: 1,
                fec: Some(true),
                ..Default::default()
            },
            ..Default::default()
        };
        let binding = make_test_binding("b-here", "12121212-3434-5656-7878-909090909090");
        let bindings_ref1 = Arc::new(parking_lot::RwLock::new(vec![binding.clone()]));
        let (stop_tx1, stop_rx1) = tokio::sync::watch::channel(false);
        let ep1 = super::TsubasaServerEndpoint::bind(&local, bindings_ref1, stop_rx1).unwrap();

        let proxy_addr: SocketAddr =
            format!("127.0.0.1:{}", proxy.listen_base_port).parse().unwrap();
        let cli = super::tsubasa_connect_session(
            &[(proxy_addr, 2)],
            &local,
            &binding,
            "127.0.0.1",
        )
        .await
        .expect("connect quic");
        let srv_sess1 = tokio::time::timeout(Duration::from_secs(5), ep1.accept_session())
            .await
            .expect("accept1")
            .unwrap();

        // Simulate server restart: shut down ep1 and bind a fresh ep2 on the same ports (losing old sid).
        srv_sess1.close();
        let _ = stop_tx1.send(true);
        ep1.close();
        tokio::time::sleep(Duration::from_millis(50)).await;

        let bindings_ref2 = Arc::new(parking_lot::RwLock::new(vec![binding.clone()]));
        let (stop_tx2, stop_rx2) = tokio::sync::watch::channel(false);
        let ep2 = super::TsubasaServerEndpoint::bind(&local, bindings_ref2, stop_rx2).unwrap();
        // Wait briefly for ep2's supervisor to populate its keyring.
        for _ in 0..30 {
            if !ep2.state.keyring.read().entries.is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }

        // Blackhole port 0 so client dead-path rotation performs a QUIC PathJoin to port 1 on ep2.
        // ep2 does not have old `sid`, so it replies with `ReplyMeta { here: false, .. }`.
        blackholes[0].store(true, Ordering::Relaxed);

        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        while tokio::time::Instant::now() < deadline {
            if cli.is_closed() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert!(
            cli.is_closed(),
            "client session must close promptly upon receiving PathJoin ReplyMeta.here == false"
        );

        let _ = stop_tx2.send(true);
        ep2.close();
        drop(proxy);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn cold_start_and_hot_binding_rebuild_never_leak_client_flight_to_probe_relay() {
        let mock_probe = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mock_probe_addr = mock_probe.local_addr().unwrap();
        let srv_port = reserve_udp_range(1);
        // Use a unique password not yet in `psk_cache()` so `bind()` runs real Argon2id asynchronously.
        let unique_pw = "uncached-cold-start-argon2-race-pw-2026-12-29";
        let base_psk = super::super::crypto::derive_base_psk_sync(unique_pw);
        let binding = make_test_binding("b-cold", "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee");
        let binding_psk = super::derive_binding_psk(&base_psk, &binding.uuid);
        let (mut cli_hs, flight) =
            super::QuicClientHandshake::new(binding_psk, "cdn.example.com", None).unwrap();

        let local = LocalTLS {
            protocol: "tsubasa".to_string(),
            listen_host: "127.0.0.1".to_string(),
            listen_port: srv_port,
            tsubasa: crate::model::Tsubasa {
                password: unique_pw.to_string(),
                look: "quic".to_string(),
                look_domain: "cdn.example.com".to_string(),
                fallback_site: mock_probe_addr.to_string(),
                port_count: 1,
                paths: 1,
                fec: Some(true),
                ..Default::default()
            },
            ..Default::default()
        };
        let bindings_ref = Arc::new(parking_lot::RwLock::new(vec![binding]));
        let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
        let ep = super::TsubasaServerEndpoint::bind(&local, bindings_ref.clone(), stop_rx).unwrap();

        // Immediately blast the authenticated client flight at microsecond 0 while Argon2id is still running!
        let cli_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        cli_sock.connect(ep.local_addrs()[0]).await.unwrap();
        for dg in &flight {
            cli_sock.send(dg).await.unwrap();
        }

        // Mock fallback_site must receive ZERO packets from our authenticated client flight!
        let mut probe_buf = [0u8; 2048];
        let leaked = tokio::time::timeout(
            Duration::from_millis(250),
            mock_probe.recv_from(&mut probe_buf),
        )
        .await;
        assert!(
            leaked.is_err(),
            "authenticated client flight leaked to ProbeRelay during cold-start Argon2id keyring build!"
        );

        // And the queued flight must still complete the server session cleanly without needing a resend!
        // Allow up to 12s in unoptimized debug builds where parallel E2E tests share argon2_semaphore.
        let srv_sess = tokio::time::timeout(Duration::from_secs(12), ep.accept_session())
            .await
            .expect("server should accept queued cold-start flight")
            .unwrap();
        let mut rx_buf = [0u8; 2048];
        let mut got_cli = None;
        for _ in 0..2 {
            let n = tokio::time::timeout(Duration::from_secs(2), cli_sock.recv(&mut rx_buf))
                .await
                .expect("client recv server reply")
                .unwrap();
            if let Some((s, _)) = cli_hs.receive_with_meta(&rx_buf[..n]).unwrap() {
                got_cli = Some(s);
            }
        }
        assert_eq!(got_cli.expect("client handshake complete").id(), srv_sess.sid);

        // Hot-add a second binding and immediately send its flight before supervisor's 100ms tick rebuilds keyring;
        // even if dropped during the transition window, it must NEVER leak to ProbeRelay!
        let b2 = make_test_binding("b-hot", "ffffffff-1111-2222-3333-444444444444");
        let b2_psk = super::derive_binding_psk(&base_psk, &b2.uuid);
        let (_, flight2) =
            super::QuicClientHandshake::new(b2_psk, "cdn.example.com", None).unwrap();
        bindings_ref.write().push(b2);
        let cli_sock2 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        cli_sock2.connect(ep.local_addrs()[0]).await.unwrap();
        for dg in &flight2 {
            cli_sock2.send(dg).await.unwrap();
        }
        let hot_leaked = tokio::time::timeout(
            Duration::from_millis(200),
            mock_probe.recv_from(&mut probe_buf),
        )
        .await;
        assert!(
            hot_leaked.is_err(),
            "hot-added binding flight leaked to ProbeRelay during keyring rebuild window!"
        );

        srv_sess.close();
        let _ = stop_tx.send(true);
        ep.close();
    }
}

//! Multi-path port-range scheduler (`PathScheduler`) and size-blackhole
//! auto-shaper (`SizeAutoShaper`) for Tsubasa UDP transports.

use std::collections::{HashMap, VecDeque};
use std::sync::Arc;
use std::time::{Duration, Instant};

use rand::RngCore;

use crate::tunnel::BandwidthLimiter;

use super::stream::{FRAME_TYPE_MASK, FLAG_FIELDS, TYPE_FRAG};

pub const FIELD_REPORT: u8 = 0x01;
pub const FIELD_SHAPE: u8 = 0x11;

pub const FIELD_REPORT_LEN: usize = 45;
pub const FIELD_SHAPE_LEN: usize = 6;
pub const FRAG_HEADER_LEN: usize = 9; // [type(1), msg_id(4), idx(1), count(1), len(2)]

pub const PROBE_COUNT: usize = 8;
pub const DEFAULT_QUIC_MAX_WIRE: u16 = 1250;
pub const DEFAULT_OBFS_MAX_WIRE: u16 = 1400;
pub const DEFAULT_MAX_WIRE: u16 = DEFAULT_QUIC_MAX_WIRE;
pub const MAX_PATHS: usize = 16;

pub const SCORE_INTERVAL_MS: u64 = 250;
pub const REPORT_MAX_HOLD_MS: u64 = 250;
pub const REPORT_BYTES_THRESHOLD: usize = 3_200;
pub const QUIC_IDLE_KEEPALIVE_MS: u64 = 27_000;
pub const OBFS_IDLE_KEEPALIVE_MIN_MS: u64 = 15_000;
pub const OBFS_IDLE_KEEPALIVE_MAX_MS: u64 = 25_000;
pub const MIN_PATH_SUSPECT_MS: u64 = 500;
pub const MIN_PATH_DEAD_MS: u64 = 1_200;
pub const PATH_BURST_PACKETS: u8 = 24;
pub const RETIRED_FOR: Duration = Duration::from_secs(2);

const BASE_PROBE_ANCHORS_QUIC: [usize; PROBE_COUNT] = [220, 280, 340, 512, 650, 820, 1060, 1250];
const BASE_PROBE_ANCHORS_OBFS: [usize; PROBE_COUNT] = [220, 280, 340, 512, 650, 820, 1060, 1390];
const PROBE_MIN_WIRE: usize = 201;
const MAX_TX_HISTORY: usize = 256;
const MAX_FRAG_MESSAGES: usize = 64;
const MAX_FRAG_BYTES: usize = 64 * 1024;
const FRAG_TTL: Duration = Duration::from_secs(5);
const PROBE_ROUND_INTERVAL_MS: u64 = 95;
const PROBE_MAX_ROUNDS: u8 = 4;
const PROBE_FINAL_WAIT_MS: u64 = 140;
const ON_DEMAND_PROBE_COOLDOWN_MS: u64 = 2_500;
const PORT_PENALTY_MS: u64 = 4_000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PathReport {
    pub path: u8,
    pub ctr: u64,
    pub packets: u32,
    pub bytes: u32,
    pub recv_at_ms: u64,
    pub hold_ms: u32,
    pub came: [u8; 16],
}

impl PathReport {
    pub fn encode(&self, out: &mut Vec<u8>) {
        out.push(self.path);
        out.extend_from_slice(&self.ctr.to_be_bytes());
        out.extend_from_slice(&self.packets.to_be_bytes());
        out.extend_from_slice(&self.bytes.to_be_bytes());
        out.extend_from_slice(&self.recv_at_ms.to_be_bytes());
        out.extend_from_slice(&self.hold_ms.to_be_bytes());
        out.extend_from_slice(&self.came);
    }

    pub fn decode(buf: &[u8]) -> Option<Self> {
        if buf.len() != FIELD_REPORT_LEN {
            return None;
        }
        let path = buf[0];
        if path as usize >= MAX_PATHS {
            return None;
        }
        let ctr = u64::from_be_bytes(buf[1..9].try_into().ok()?);
        let packets = u32::from_be_bytes(buf[9..13].try_into().ok()?);
        let bytes = u32::from_be_bytes(buf[13..17].try_into().ok()?);
        let recv_at_ms = u64::from_be_bytes(buf[17..25].try_into().ok()?);
        let hold_ms = u32::from_be_bytes(buf[25..29].try_into().ok()?);
        let came: [u8; 16] = buf[29..45].try_into().ok()?;
        Some(Self {
            path,
            ctr,
            packets,
            bytes,
            recv_at_ms,
            hold_ms,
            came,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ShapeState {
    pub max_wire: u16,
    pub drop_lo: u16,
    pub drop_hi: u16,
}

impl ShapeState {
    pub fn default_mtu() -> Self {
        Self::with_ceiling(DEFAULT_MAX_WIRE)
    }

    pub fn with_ceiling(max_wire: u16) -> Self {
        Self {
            max_wire,
            drop_lo: 0,
            drop_hi: 0,
        }
    }

    pub fn encode(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.max_wire.to_be_bytes());
        out.extend_from_slice(&self.drop_lo.to_be_bytes());
        out.extend_from_slice(&self.drop_hi.to_be_bytes());
    }

    pub fn decode(buf: &[u8]) -> Option<Self> {
        if buf.len() != FIELD_SHAPE_LEN {
            return None;
        }
        Some(Self {
            max_wire: u16::from_be_bytes([buf[0], buf[1]]),
            drop_lo: u16::from_be_bytes([buf[2], buf[3]]),
            drop_hi: u16::from_be_bytes([buf[4], buf[5]]),
        })
    }

    pub fn wire_blocked(&self, wire_len: usize) -> bool {
        let max_w = if self.max_wire == 0 {
            DEFAULT_MAX_WIRE as usize
        } else {
            self.max_wire as usize
        };
        if wire_len > max_w {
            return true;
        }
        self.drop_lo > 0 && self.drop_hi >= self.drop_lo && (self.drop_lo as usize..=self.drop_hi as usize).contains(&wire_len)
    }

    /// Maximum safe wire datagram size strictly below any drop window or path MTU ceiling.
    pub fn safe_ceiling(&self) -> usize {
        let max_w = if self.max_wire == 0 {
            DEFAULT_MAX_WIRE as usize
        } else {
            self.max_wire as usize
        };
        if self.drop_lo > 0 && self.drop_hi >= self.drop_lo {
            let below = (self.drop_lo as usize).saturating_sub(1);
            if below >= 160 {
                return below.min(max_w);
            }
        }
        max_w
    }

    /// Computes conservative inner payload budget for `TsubasaStreamMux::set_max_payload`.
    /// Reserving 4 bytes when FEC is enabled ensures `TYPE_REPAIR` (`+9B`) stays within MTU
    /// alongside `TYPE_SOURCE` (`+5B`).
    pub fn safe_plain_budget(&self, tx_overhead: usize, fec_enabled: bool) -> usize {
        let repair_margin = if fec_enabled { 4 } else { 0 };
        self.safe_ceiling()
            .saturating_sub(tx_overhead + repair_margin)
            .max(64)
    }
}

#[derive(Debug, Default)]
pub struct DecodedCtrlFields {
    pub reports: Vec<PathReport>,
    pub shape: Option<ShapeState>,
}

/// Encodes a `TYPE_KEEPALIVE` frame carrying optional `FieldReport` and `FieldShape` TLVs.
pub fn encode_keepalive_with_fields(
    frame_type: u8,
    reports: &[PathReport],
    shape: Option<ShapeState>,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(
        2 + reports.len() * (2 + FIELD_REPORT_LEN) + if shape.is_some() { 2 + FIELD_SHAPE_LEN } else { 0 },
    );
    let has_fields = !reports.is_empty() || shape.is_some();
    out.push((frame_type & FRAME_TYPE_MASK) | if has_fields { FLAG_FIELDS } else { 0 });
    if has_fields {
        for r in reports {
            out.push(FIELD_REPORT);
            out.push(FIELD_REPORT_LEN as u8);
            r.encode(&mut out);
        }
        if let Some(s) = shape {
            out.push(FIELD_SHAPE);
            out.push(FIELD_SHAPE_LEN as u8);
            s.encode(&mut out);
        }
        out.push(0x00);
    }
    out
}

/// Strips optional `FLAG_FIELDS` TLV header from a decrypted frame, returning decoded fields
/// and a clean frame slice `[frame_type, body...]` (or owned Vec if stripped).
pub fn decode_and_strip_fields(plain: &[u8]) -> Option<(DecodedCtrlFields, Vec<u8>)> {
    let &first = plain.first()?;
    if (first & FLAG_FIELDS) == 0 {
        return Some((DecodedCtrlFields::default(), plain.to_vec()));
    }
    let clean_type = first & !FLAG_FIELDS;
    let mut fields = DecodedCtrlFields::default();
    let mut pos = 1usize;
    while pos < plain.len() {
        let t = plain[pos];
        pos += 1;
        if t == 0x00 {
            break;
        }
        if pos >= plain.len() {
            return None;
        }
        let len = plain[pos] as usize;
        pos += 1;
        if pos + len > plain.len() {
            return None;
        }
        let val = &plain[pos..pos + len];
        pos += len;
        match t {
            FIELD_REPORT => {
                if let Some(r) = PathReport::decode(val) {
                    fields.reports.push(r);
                }
            }
            FIELD_SHAPE => {
                if let Some(s) = ShapeState::decode(val) {
                    fields.shape = Some(s);
                }
            }
            _ => {}
        }
    }
    let mut clean = Vec::with_capacity(1 + plain.len().saturating_sub(pos));
    clean.push(clean_type);
    if pos < plain.len() {
        clean.extend_from_slice(&plain[pos..]);
    }
    Some((fields, clean))
}

#[derive(Debug, Clone)]
pub struct PathStats {
    pub path: u8,
    pub target_port: u16,
    pub ewma_owd_grad_ms: f64,
    pub loss_rate: f64,
    pub last_rx_ms: u64,
    pub dead: bool,
}

#[derive(Default)]
struct PathRxState {
    initialized: bool,
    max_num: u64,
    packets: u32,
    bytes: u32,
    recv_at_ms: u64,
    came_hi: u64,
    came_lo: u64,
    dirty: bool,
    dirty_bytes: usize,
    dirty_since_ms: Option<u64>,
}

impl PathRxState {
    fn record(&mut self, num: u64, wire_len: usize, is_data: bool, now_ms: u64) -> bool {
        let is_latest = if !self.initialized {
            self.initialized = true;
            self.max_num = num;
            self.recv_at_ms = now_ms;
            self.came_lo = 1;
            self.came_hi = 0;
            true
        } else if num > self.max_num {
            let delta = num - self.max_num;
            if delta >= 128 {
                self.came_lo = 0;
                self.came_hi = 0;
            } else if delta >= 64 {
                let s = (delta - 64) as u32;
                self.came_hi = self.came_lo << s;
                self.came_lo = 0;
            } else {
                let s = delta as u32;
                self.came_hi = (self.came_hi << s) | (self.came_lo >> (64 - s));
                self.came_lo <<= s;
            }
            self.came_lo |= 1;
            self.max_num = num;
            self.recv_at_ms = now_ms;
            true
        } else {
            let diff = self.max_num - num;
            if diff < 64 {
                self.came_lo |= 1u64 << diff;
            } else if diff < 128 {
                self.came_hi |= 1u64 << (diff - 64);
            }
            false
        };
        self.packets = self.packets.wrapping_add(1);
        self.bytes = self.bytes.wrapping_add(wire_len as u32);
        if is_data {
            self.dirty = true;
            self.dirty_bytes = self.dirty_bytes.saturating_add(wire_len);
            if self.dirty_since_ms.is_none() {
                self.dirty_since_ms = Some(now_ms);
            }
        }
        is_latest
    }

    fn snapshot_report(&mut self, path: u8, now_ms: u64) -> Option<PathReport> {
        if !self.initialized || !self.dirty {
            return None;
        }
        self.dirty = false;
        self.dirty_bytes = 0;
        self.dirty_since_ms = None;
        let mut came = [0u8; 16];
        came[..8].copy_from_slice(&self.came_lo.to_le_bytes());
        came[8..].copy_from_slice(&self.came_hi.to_le_bytes());
        Some(PathReport {
            path,
            ctr: self.max_num,
            packets: self.packets,
            bytes: self.bytes,
            recv_at_ms: self.recv_at_ms,
            hold_ms: now_ms.saturating_sub(self.recv_at_ms).min(u32::MAX as u64) as u32,
            came,
        })
    }
}

struct PathTxState {
    active: bool,
    target_port: u16,
    last_tx_ms: u64,
    last_rx_ms: u64,
    last_report_ctr: u64,
    tx_since_rx: u32,
    tx_times: VecDeque<(u64, u64)>, // (num, sent_at_ms)
    min_raw_owd_ms: Option<i64>,
    ewma_owd_grad_ms: f64,
    loss_rate: f64,
    score: f64,
    dead: bool,
}

impl PathTxState {
    fn new(active: bool, target_port: u16, now_ms: u64) -> Self {
        Self {
            active,
            target_port,
            last_tx_ms: 0,
            last_rx_ms: now_ms,
            last_report_ctr: 0,
            tx_since_rx: 0,
            tx_times: VecDeque::with_capacity(MAX_TX_HISTORY),
            min_raw_owd_ms: None,
            ewma_owd_grad_ms: 0.0,
            loss_rate: 0.0,
            score: 0.0,
            dead: false,
        }
    }
}

fn draw_obfs_idle_ka_ms() -> u64 {
    let mut b = [0u8; 8];
    rand::rng().fill_bytes(&mut b);
    let span = OBFS_IDLE_KEEPALIVE_MAX_MS - OBFS_IDLE_KEEPALIVE_MIN_MS + 1;
    OBFS_IDLE_KEEPALIVE_MIN_MS + (u64::from_le_bytes(b) % span)
}

pub struct PathScheduler {
    ports: Vec<u16>,
    paths: Vec<PathTxState>,
    rx: Vec<PathRxState>,
    port_penalized_until: HashMap<u16, u64>,
    rr_cursor: usize,
    current_burst_path: Option<u8>,
    burst_remaining: u8,
    srtt_ms: u64,
    last_score_ms: u64,
    last_any_tx_ms: u64,
    next_obfs_ka_ms: u64,
    limiter: Option<Arc<BandwidthLimiter>>,
}

impl PathScheduler {
    pub fn new(ports: Vec<u16>, initial_paths: usize, rate_bps: u64) -> Self {
        Self::new_at(ports, initial_paths, rate_bps, 0)
    }

    pub fn new_at(ports: Vec<u16>, initial_paths: usize, rate_bps: u64, now_ms: u64) -> Self {
        let eff_ports = if ports.is_empty() { vec![0] } else { ports };
        let eff_paths = initial_paths.clamp(1, MAX_PATHS);
        let paths = (0..MAX_PATHS)
            .map(|i| {
                let port = eff_ports[i % eff_ports.len()];
                PathTxState::new(i < eff_paths, port, now_ms)
            })
            .collect();
        let rx = (0..MAX_PATHS).map(|_| PathRxState::default()).collect();
        let limiter = if rate_bps > 0 {
            Some(BandwidthLimiter::new(rate_bps))
        } else {
            None
        };
        Self {
            ports: eff_ports,
            paths,
            rx,
            port_penalized_until: HashMap::new(),
            rr_cursor: 0,
            current_burst_path: None,
            burst_remaining: 0,
            srtt_ms: 120,
            last_score_ms: now_ms,
            last_any_tx_ms: now_ms,
            next_obfs_ka_ms: draw_obfs_idle_ka_ms(),
            limiter,
        }
    }

    #[inline]
    pub fn path_dead_threshold_ms(srtt_ms: u64) -> u64 {
        MIN_PATH_DEAD_MS.max(srtt_ms.saturating_mul(4))
    }

    #[inline]
    pub fn path_suspect_threshold_ms(srtt_ms: u64) -> u64 {
        MIN_PATH_SUSPECT_MS.max(srtt_ms.saturating_mul(2))
    }

    pub fn ports(&self) -> &[u16] {
        &self.ports
    }

    pub fn limiter(&self) -> Option<Arc<BandwidthLimiter>> {
        self.limiter.clone()
    }

    pub async fn pace(&self, wire_len: usize) {
        if let Some(ref lim) = self.limiter {
            lim.wait(wire_len).await;
        }
    }

    pub fn activate_path(&mut self, path: u8, target_port: u16, now_ms: u64) {
        if let Some(st) = self.paths.get_mut(path as usize) {
            st.active = true;
            st.target_port = target_port;
            st.last_rx_ms = now_ms;
            st.tx_since_rx = 0;
            st.dead = false;
            st.loss_rate = 0.0;
            st.score = 0.0;
        }
    }

    pub fn set_path_port(&mut self, path: u8, target_port: u16, now_ms: u64) {
        if let Some(st) = self.paths.get_mut(path as usize) {
            st.target_port = target_port;
            st.last_rx_ms = now_ms;
            st.tx_since_rx = 0;
            st.tx_times.clear();
            st.dead = false;
            st.loss_rate = 0.0;
            st.score = 0.0;
            st.last_report_ctr = 0;
        }
    }

    pub fn mark_port_penalized(&mut self, port: u16, now_ms: u64) {
        self.port_penalized_until
            .insert(port, now_ms.saturating_add(PORT_PENALTY_MS));
    }

    pub fn is_path_active(&self, path: u8) -> bool {
        self.paths.get(path as usize).is_some_and(|st| st.active)
    }

    pub fn target_port(&self, path: u8) -> Option<u16> {
        self.paths.get(path as usize).map(|st| st.target_port)
    }

    pub fn record_tx(&mut self, path: u8, num: u64, now_ms: u64) {
        self.record_tx_frame(path, num, true, now_ms);
    }

    pub fn record_tx_frame(&mut self, path: u8, num: u64, solicits_reply: bool, now_ms: u64) {
        self.last_any_tx_ms = self.last_any_tx_ms.max(now_ms);
        let Some(st) = self.paths.get_mut(path as usize) else {
            return;
        };
        if solicits_reply {
            st.last_tx_ms = now_ms;
            st.tx_since_rx = st.tx_since_rx.saturating_add(1);
        }
        if st.tx_times.len() >= MAX_TX_HISTORY {
            st.tx_times.pop_front();
        }
        st.tx_times.push_back((num, now_ms));
    }

    pub fn will_advance_rx(&self, path: u8, num: u64) -> bool {
        self.rx
            .get(path as usize)
            .is_some_and(|rx| !rx.initialized || num > rx.max_num)
    }

    /// Returns `true` when outbound reply-soliciting traffic (including pure UDP datagrams)
    /// accumulates `tx_since_rx >= 6` past an RTT + report-hold window or incurs high reported
    /// packet loss (`>= 30%`) while `current_max_wire > 512`.
    pub fn should_probe_mtu(&self, now_ms: u64, srtt_ms: u64, current_max_wire: u16) -> bool {
        if current_max_wire <= 512 {
            return false;
        }
        let wait_ms = srtt_ms
            .max(1)
            .saturating_mul(2)
            .saturating_add(REPORT_MAX_HOLD_MS + 80);
        self.paths.iter().any(|st| {
            if !st.active {
                return false;
            }
            let recently_sent = st.last_tx_ms > 0 && now_ms.saturating_sub(st.last_tx_ms) <= 2_500;
            let unacked_burst = recently_sent
                && st.tx_since_rx >= 6
                && now_ms.saturating_sub(st.last_rx_ms) >= wait_ms;
            let high_loss = recently_sent && st.loss_rate >= 0.30;
            unacked_burst || high_loss
        })
    }

    /// Records an authenticated packet received on `path`. Returns `true` if `num` is the
    /// highest packet number observed so far on `path` (safe to update return address).
    pub fn record_rx(&mut self, path: u8, num: u64, wire_len: usize, now_ms: u64) -> bool {
        self.record_rx_frame(path, num, wire_len, true, now_ms)
    }

    /// Records an authenticated packet received on `path`. Only non-keepalive (`is_data == true`)
    /// packets mark receiver reports dirty so idle sessions never ping-pong report keepalives.
    pub fn record_rx_frame(
        &mut self,
        path: u8,
        num: u64,
        wire_len: usize,
        is_data: bool,
        now_ms: u64,
    ) -> bool {
        let idx = path as usize;
        if idx >= MAX_PATHS {
            return false;
        }
        if let Some(st) = self.paths.get_mut(idx) {
            st.last_rx_ms = now_ms;
            st.tx_since_rx = 0;
            st.dead = false;
        }
        self.rx[idx].record(num, wire_len, is_data, now_ms)
    }

    pub fn ingest_report(&mut self, report: &PathReport, now_ms: u64) {
        let idx = report.path as usize;
        if idx >= MAX_PATHS {
            return;
        }
        let st = &mut self.paths[idx];
        st.last_rx_ms = st.last_rx_ms.max(now_ms);
        st.tx_since_rx = 0;
        st.dead = false;

        if let Some((_, sent_at_ms)) = st.tx_times.iter().find(|&&(n, _)| n == report.ctr) {
            let raw_owd = (report.recv_at_ms as i64).wrapping_sub(*sent_at_ms as i64);
            let min_owd = match st.min_raw_owd_ms {
                None => raw_owd,
                Some(prev) => prev.min(raw_owd),
            };
            st.min_raw_owd_ms = Some(min_owd);
            let grad = raw_owd.saturating_sub(min_owd).max(0) as f64;
            st.ewma_owd_grad_ms = st.ewma_owd_grad_ms * 0.8 + grad * 0.2;
        }

        if report.ctr > st.last_report_ctr {
            let lo = u64::from_le_bytes(report.came[..8].try_into().unwrap());
            let hi = u64::from_le_bytes(report.came[8..].try_into().unwrap());
            let span = report.ctr.saturating_sub(st.last_report_ctr).min(128);
            if span >= 2 {
                let mut seen = 0u64;
                for i in 0..span {
                    let bit_set = if i < 64 {
                        ((lo >> i) & 1) != 0
                    } else {
                        ((hi >> (i - 64)) & 1) != 0
                    };
                    if bit_set {
                        seen += 1;
                    }
                }
                let sample_loss = ((span.saturating_sub(seen)) as f64) / (span as f64);
                st.loss_rate = st.loss_rate * 0.65 + sample_loss * 0.35;
            }
            st.last_report_ctr = report.ctr;
        }
    }

    pub fn collect_reports(&mut self, now_ms: u64) -> Vec<PathReport> {
        let mut out = Vec::new();
        for p in 0..MAX_PATHS {
            if let Some(r) = self.rx[p].snapshot_report(p as u8, now_ms) {
                out.push(r);
            }
        }
        out
    }

    /// Returns receiver `PathReport`s ONLY when actual data frames were received since the last
    /// report and either `>= 3200B` accumulated or `>= 250ms` elapsed (PROTOCOL §5.3).
    pub fn collect_due_reports(&mut self, now_ms: u64) -> Vec<PathReport> {
        let mut total_dirty_bytes = 0usize;
        let mut due_by_time = false;
        for rx in &self.rx {
            if rx.dirty {
                total_dirty_bytes = total_dirty_bytes.saturating_add(rx.dirty_bytes);
                if rx
                    .dirty_since_ms
                    .is_some_and(|t0| now_ms.saturating_sub(t0) >= REPORT_MAX_HOLD_MS)
                {
                    due_by_time = true;
                }
            }
        }
        if due_by_time || total_dirty_bytes >= REPORT_BYTES_THRESHOLD {
            self.collect_reports(now_ms)
        } else {
            Vec::new()
        }
    }

    /// Client-only NAT binding keepalive: fires ONLY after `27s` of complete sender silence in
    /// `quic` mode (`15..=25s` randomized in `obfs` mode). Server never sends unsolicited idle KAs.
    pub fn should_send_client_nat_keepalive(&mut self, is_quic: bool, now_ms: u64) -> bool {
        let threshold = if is_quic {
            QUIC_IDLE_KEEPALIVE_MS
        } else {
            self.next_obfs_ka_ms
        };
        if now_ms.saturating_sub(self.last_any_tx_ms) >= threshold {
            self.last_any_tx_ms = now_ms;
            if !is_quic {
                self.next_obfs_ka_ms = draw_obfs_idle_ka_ms();
            }
            true
        } else {
            false
        }
    }

    pub fn active_paths(&self) -> Vec<u8> {
        self.paths
            .iter()
            .enumerate()
            .filter_map(|(i, st)| st.active.then_some(i as u8))
            .collect()
    }

    /// Re-scores all active paths every `SCORE_INTERVAL_MS` (`250ms`) using current `srtt_ms`.
    pub fn tick_score(&mut self, now_ms: u64) -> Vec<u8> {
        self.tick_score_with_rtt(now_ms, self.srtt_ms)
    }

    /// Re-scores all active paths every `SCORE_INTERVAL_MS` (`250ms`) with RTT-scaled dead
    /// threshold `max(1200ms, 4 * srtt)` and returns any paths that should be rotated.
    pub fn tick_score_with_rtt(&mut self, now_ms: u64, srtt_ms: u64) -> Vec<u8> {
        self.srtt_ms = srtt_ms.max(1);
        if now_ms.saturating_sub(self.last_score_ms) < SCORE_INTERVAL_MS {
            return Vec::new();
        }
        self.last_score_ms = now_ms;
        self.port_penalized_until.retain(|_, &mut until| until > now_ms);

        let dead_ms = Self::path_dead_threshold_ms(self.srtt_ms);
        let suspect_ms = Self::path_suspect_threshold_ms(self.srtt_ms);
        let recent_tx_window = dead_ms.saturating_mul(2).max(2_500);

        let mut dead_to_rotate = Vec::new();
        let active_count = self.paths.iter().filter(|st| st.active).count();
        for (i, st) in self.paths.iter_mut().enumerate() {
            if !st.active {
                continue;
            }
            let silence_ms = now_ms.saturating_sub(st.last_rx_ms);
            let recently_sent =
                st.last_tx_ms > 0 && now_ms.saturating_sub(st.last_tx_ms) <= recent_tx_window;
            if (self.ports.len() > 1 || active_count > 1)
                && recently_sent
                && st.tx_since_rx >= 2
                && silence_ms >= dead_ms
            {
                st.dead = true;
                dead_to_rotate.push(i as u8);
            } else if silence_ms < dead_ms {
                st.dead = false;
            }
            let silence_penalty = if silence_ms > suspect_ms {
                (silence_ms as f64) * 2.0
            } else {
                0.0
            };
            st.score = st.ewma_owd_grad_ms + st.loss_rate * 250.0 + silence_penalty;
        }
        dead_to_rotate
    }

    /// Picks a port for a scheduled non-disruptive session hop without penalizing healthy old port.
    pub fn pick_hop_port(&mut self, path: u8, now_ms: u64) -> u16 {
        self.pick_port_for_rebind(path, false, now_ms)
    }

    /// Picks a healthy port for rotating `dead_path`, preferring non-penalized ports that are
    /// currently used by live healthy paths (or not yet penalized).
    pub fn pick_rotation_port(&mut self, dead_path: u8, now_ms: u64) -> u16 {
        self.pick_port_for_rebind(dead_path, true, now_ms)
    }

    fn pick_port_for_rebind(&mut self, path: u8, penalize_old: bool, now_ms: u64) -> u16 {
        let suspect_ms = Self::path_suspect_threshold_ms(self.srtt_ms);
        let old_port = self
            .paths
            .get(path as usize)
            .map(|st| st.target_port)
            .unwrap_or(self.ports[0]);
        if penalize_old {
            self.mark_port_penalized(old_port, now_ms);
        }

        // Prefer ports actively known healthy on other paths.
        let healthy_ports: Vec<u16> = self
            .paths
            .iter()
            .enumerate()
            .filter(|(i, st)| {
                *i != path as usize
                    && st.active
                    && !st.dead
                    && now_ms.saturating_sub(st.last_rx_ms) <= suspect_ms
                    && self
                        .port_penalized_until
                        .get(&st.target_port)
                        .is_none_or(|&u| u <= now_ms)
            })
            .map(|(_, st)| st.target_port)
            .collect();
        if !healthy_ports.is_empty() {
            let pick = healthy_ports[self.rr_cursor % healthy_ports.len()];
            self.rr_cursor = self.rr_cursor.wrapping_add(1);
            return pick;
        }

        // Next prefer any unpenalized port in configured range.
        let open_ports: Vec<u16> = self
            .ports
            .iter()
            .copied()
            .filter(|p| self.port_penalized_until.get(p).is_none_or(|&u| u <= now_ms))
            .collect();
        if !open_ports.is_empty() {
            let pick = open_ports[self.rr_cursor % open_ports.len()];
            self.rr_cursor = self.rr_cursor.wrapping_add(1);
            return pick;
        }

        // Fallback: round-robin away from old_port.
        self.ports
            .iter()
            .copied()
            .find(|&p| p != old_port)
            .unwrap_or(old_port)
    }

    /// Selects the best active path passing `filter(path)`, steering around silent/dead paths
    /// while sending coherent `PATH_BURST_PACKETS` micro-bursts per healthy path so full FEC
    /// windows traverse a single kernel UDP socket queue in order before rotating across ports.
    pub fn pick_path(&mut self, now_ms: u64, filter: impl Fn(u8) -> bool) -> Option<u8> {
        let suspect_ms = Self::path_suspect_threshold_ms(self.srtt_ms);
        let mut healthy = Vec::with_capacity(MAX_PATHS);
        let mut fallback: Option<(u64, u8)> = None;

        for (i, st) in self.paths.iter().enumerate() {
            if !st.active || !filter(i as u8) {
                continue;
            }
            let silence = now_ms.saturating_sub(st.last_rx_ms);
            if fallback.is_none_or(|(best_sil, _)| silence < best_sil) {
                fallback = Some((silence, i as u8));
            }
            if !st.dead && silence <= suspect_ms {
                healthy.push((st.score, i as u8));
            }
        }

        if healthy.is_empty() {
            self.burst_remaining = 0;
            self.current_burst_path = None;
            return fallback.map(|(_, p)| p);
        }
        let min_score = healthy
            .iter()
            .map(|(s, _)| *s)
            .fold(f64::INFINITY, f64::min);
        let good: Vec<u8> = healthy
            .into_iter()
            .filter_map(|(s, p)| (s <= min_score + 40.0).then_some(p))
            .collect();

        if self.burst_remaining > 0 {
            if let Some(cur) = self.current_burst_path {
                if good.contains(&cur) {
                    self.burst_remaining -= 1;
                    return Some(cur);
                }
            }
        }

        let pick = good[self.rr_cursor % good.len()];
        self.rr_cursor = self.rr_cursor.wrapping_add(1);
        self.current_burst_path = Some(pick);
        self.burst_remaining = PATH_BURST_PACKETS.saturating_sub(1);
        Some(pick)
    }

    pub fn stats(&self) -> Vec<PathStats> {
        self.paths
            .iter()
            .enumerate()
            .filter_map(|(i, st)| {
                st.active.then_some(PathStats {
                    path: i as u8,
                    target_port: st.target_port,
                    ewma_owd_grad_ms: st.ewma_owd_grad_ms,
                    loss_rate: st.loss_rate,
                    last_rx_ms: st.last_rx_ms,
                    dead: st.dead,
                })
            })
            .collect()
    }
}

struct PartialFrag {
    created_at: Instant,
    count: usize,
    received: usize,
    total_bytes: usize,
    parts: Vec<Option<Vec<u8>>>,
}

pub struct FragReassembler {
    pending: HashMap<u32, PartialFrag>,
}

impl Default for FragReassembler {
    fn default() -> Self {
        Self::new()
    }
}

impl FragReassembler {
    pub fn new() -> Self {
        Self {
            pending: HashMap::new(),
        }
    }

    pub fn push(&mut self, frame: &[u8]) -> Option<Vec<u8>> {
        if frame.len() < FRAG_HEADER_LEN || (frame[0] & FRAME_TYPE_MASK) != TYPE_FRAG {
            return None;
        }
        let msg_id = u32::from_be_bytes([frame[1], frame[2], frame[3], frame[4]]);
        let idx = frame[5] as usize;
        let count = frame[6] as usize;
        let frag_len = u16::from_be_bytes([frame[7], frame[8]]) as usize;
        if count == 0 || idx >= count || FRAG_HEADER_LEN + frag_len > frame.len() {
            return None;
        }
        let chunk = &frame[FRAG_HEADER_LEN..FRAG_HEADER_LEN + frag_len];
        if count == 1 {
            return Some(chunk.to_vec());
        }

        let now = Instant::now();
        self.pending
            .retain(|_, p| now.saturating_duration_since(p.created_at) < FRAG_TTL);

        if !self.pending.contains_key(&msg_id) {
            if self.pending.len() >= MAX_FRAG_MESSAGES {
                if let Some(oldest_k) = self
                    .pending
                    .iter()
                    .min_by_key(|(_, p)| p.created_at)
                    .map(|(k, _)| *k)
                {
                    self.pending.remove(&oldest_k);
                }
            }
            self.pending.insert(
                msg_id,
                PartialFrag {
                    created_at: now,
                    count,
                    received: 0,
                    total_bytes: 0,
                    parts: vec![None; count],
                },
            );
        }

        let entry = self.pending.get_mut(&msg_id)?;
        if entry.count != count || entry.parts[idx].is_some() {
            return None;
        }
        if entry.total_bytes.saturating_add(chunk.len()) > MAX_FRAG_BYTES {
            self.pending.remove(&msg_id);
            return None;
        }
        entry.total_bytes += chunk.len();
        entry.parts[idx] = Some(chunk.to_vec());
        entry.received += 1;

        if entry.received == entry.count {
            let done = self.pending.remove(&msg_id)?;
            let mut assembled = Vec::with_capacity(done.total_bytes);
            for p in done.parts {
                assembled.extend_from_slice(&p?);
            }
            return Some(assembled);
        }
        None
    }
}

fn draw_jittered_probe_sizes(test_ceiling: usize) -> [usize; PROBE_COUNT] {
    let ceiling = test_ceiling.max(PROBE_MIN_WIRE + 40);
    let anchors = if ceiling > 1300 {
        &BASE_PROBE_ANCHORS_OBFS
    } else {
        &BASE_PROBE_ANCHORS_QUIC
    };
    let mut rnd = [0u8; PROBE_COUNT * 2];
    rand::rng().fill_bytes(&mut rnd);
    let mut out = [0usize; PROBE_COUNT];
    for i in 0..PROBE_COUNT {
        let base = anchors[i].min(ceiling);
        let mag = 1 + (rnd[i * 2] as usize % 19); // non-zero ±1..=19B jitter
        let prefer_add = (rnd[i * 2 + 1] & 1) != 0;
        let cand = if prefer_add {
            if base + mag <= ceiling {
                base + mag
            } else {
                base.saturating_sub(mag).max(PROBE_MIN_WIRE)
            }
        } else if base >= PROBE_MIN_WIRE + mag {
            base - mag
        } else {
            (base + mag).min(ceiling)
        };
        out[i] = cand.clamp(PROBE_MIN_WIRE, ceiling);
    }
    out.sort_unstable();
    out
}

struct ActiveSweep {
    probe_id_base: u32,
    sizes: [usize; PROBE_COUNT],
    round: u8,
    last_send_ms: u64,
    acked: [bool; PROBE_COUNT],
}

pub struct SizeAutoShaper {
    tx_overhead: usize,
    default_max_wire: u16,
    local_shape: ShapeState,
    peer_shape: Option<ShapeState>,
    shape: ShapeState,
    sweep: Option<ActiveSweep>,
    next_probe_id: u32,
    next_frag_id: u32,
    last_sweep_ms: Option<u64>,
    dirty_for_peer: bool,
}

impl SizeAutoShaper {
    pub fn new(tx_overhead: usize) -> Self {
        Self::new_with_ceiling(tx_overhead, DEFAULT_QUIC_MAX_WIRE)
    }

    pub fn new_with_ceiling(tx_overhead: usize, default_max_wire: u16) -> Self {
        let default_shape = ShapeState::with_ceiling(default_max_wire);
        Self {
            tx_overhead,
            default_max_wire,
            local_shape: default_shape,
            peer_shape: None,
            shape: default_shape,
            sweep: None,
            next_probe_id: 1,
            next_frag_id: 1,
            last_sweep_ms: None,
            dirty_for_peer: false,
        }
    }

    fn tighten_with(mut base: ShapeState, extra: ShapeState) -> ShapeState {
        if extra.max_wire >= 180 && extra.max_wire < base.max_wire {
            base.max_wire = extra.max_wire;
        }
        if extra.drop_lo > 0 && extra.drop_hi >= extra.drop_lo {
            if base.drop_lo == 0 {
                base.drop_lo = extra.drop_lo;
                base.drop_hi = extra.drop_hi;
            } else {
                base.drop_lo = base.drop_lo.min(extra.drop_lo);
                base.drop_hi = base.drop_hi.max(extra.drop_hi);
            }
        }
        base
    }

    fn merge_shapes(local: ShapeState, peer: Option<ShapeState>) -> ShapeState {
        match peer {
            Some(p) => Self::tighten_with(local, p),
            None => local,
        }
    }

    pub fn tx_overhead(&self) -> usize {
        self.tx_overhead
    }

    pub fn state(&self) -> ShapeState {
        self.shape
    }

    pub fn take_peer_update(&mut self) -> Option<ShapeState> {
        if self.dirty_for_peer {
            self.dirty_for_peer = false;
            Some(self.local_shape)
        } else {
            None
        }
    }

    /// Merges a peer-reported `FieldShape` constraint (tightening only so asymmetric/symmetric
    /// blackholes are both respected immediately, even across clean local C2S sweeps).
    /// Returns `true` if the active shape changed.
    pub fn apply_peer_shape(&mut self, peer: ShapeState) -> bool {
        let prev = self.shape;
        let baseline = ShapeState::with_ceiling(self.default_max_wire);
        self.peer_shape = Some(match self.peer_shape {
            Some(existing) => Self::tighten_with(existing, peer),
            None => Self::tighten_with(baseline, peer),
        });
        self.shape = Self::merge_shapes(self.local_shape, self.peer_shape);
        self.shape != prev
    }

    /// Starts a new jittered probe sweep immediately. Returns `(probe_id, target_wire_len)`
    /// pairs to emit as `TYPE_PROBE_REQ` frames.
    pub fn start_sweep(&mut self, now_ms: u64) -> Vec<(u32, usize)> {
        let base = self.next_probe_id;
        self.next_probe_id = self.next_probe_id.wrapping_add(PROBE_COUNT as u32);
        if self.next_probe_id == 0 {
            self.next_probe_id = 1;
        }
        let sizes = draw_jittered_probe_sizes(self.default_max_wire as usize);
        self.sweep = Some(ActiveSweep {
            probe_id_base: base,
            sizes,
            round: 1,
            last_send_ms: now_ms,
            acked: [false; PROBE_COUNT],
        });
        self.last_sweep_ms = Some(now_ms);
        sizes
            .iter()
            .enumerate()
            .map(|(i, &sz)| (base.wrapping_add(i as u32), sz))
            .collect()
    }

    /// Triggers an on-demand jittered probe sweep ONLY when actual outbound packets stall/drop.
    /// Enforces a cooldown so consecutive RTO ticks in the same burst do not start duplicate sweeps.
    pub fn trigger_on_demand(&mut self, now_ms: u64) -> Vec<(u32, usize)> {
        if self.sweep.is_some() {
            return Vec::new();
        }
        if self
            .last_sweep_ms
            .is_some_and(|last| now_ms.saturating_sub(last) < ON_DEMAND_PROBE_COOLDOWN_MS)
        {
            return Vec::new();
        }
        self.start_sweep(now_ms)
    }

    /// Drives an active on-demand sweep (never initiates unsolicited startup or periodic scans).
    pub fn tick(&mut self, now_ms: u64) -> (Vec<(u32, usize)>, bool) {
        self.tick_with_rtt(now_ms, 50)
    }

    /// Drives an active on-demand sweep with RTT-scaled round/final wait intervals.
    /// Returns `(probes_to_send, shape_changed)`.
    pub fn tick_with_rtt(&mut self, now_ms: u64, srtt_ms: u64) -> (Vec<(u32, usize)>, bool) {
        let Some(ref mut sw) = self.sweep else {
            return (Vec::new(), false);
        };

        if sw.acked.iter().all(|&a| a) {
            let proven_max = sw.sizes[PROBE_COUNT - 1] as u16;
            self.sweep = None;
            let next_local = ShapeState::with_ceiling(proven_max);
            if next_local != self.local_shape {
                self.local_shape = next_local;
                self.dirty_for_peer = true;
            }
            let next_eff = Self::merge_shapes(self.local_shape, self.peer_shape);
            let changed = next_eff != self.shape;
            self.shape = next_eff;
            return (Vec::new(), changed);
        }

        let round_wait = PROBE_ROUND_INTERVAL_MS.max(srtt_ms.saturating_add(40));
        let final_wait = PROBE_FINAL_WAIT_MS.max(srtt_ms.saturating_add(80));
        let elapsed = now_ms.saturating_sub(sw.last_send_ms);
        if sw.round < PROBE_MAX_ROUNDS {
            if elapsed < round_wait {
                return (Vec::new(), false);
            }
            sw.round += 1;
            sw.last_send_ms = now_ms;
            let base = sw.probe_id_base;
            let sizes = sw.sizes;
            let acked = sw.acked;
            let retries = sizes
                .iter()
                .enumerate()
                .filter_map(|(i, &sz)| (!acked[i]).then_some((base.wrapping_add(i as u32), sz)))
                .collect();
            return (retries, false);
        }

        if elapsed < final_wait {
            return (Vec::new(), false);
        }

        let acked = sw.acked;
        let sizes = sw.sizes;
        self.sweep = None;
        let next_local = infer_shape_from_acks(&acked, &sizes, self.local_shape);
        if next_local != self.local_shape {
            self.local_shape = next_local;
            self.dirty_for_peer = true;
        }
        let next_eff = Self::merge_shapes(self.local_shape, self.peer_shape);
        let changed = next_eff != self.shape;
        self.shape = next_eff;
        (Vec::new(), changed)
    }

    pub fn record_probe_ack(&mut self, probe_id: u32, echoed_wire_len: u16) -> bool {
        let Some(ref mut sw) = self.sweep else {
            return false;
        };
        let off = probe_id.wrapping_sub(sw.probe_id_base) as usize;
        if off < PROBE_COUNT && sw.sizes[off] == echoed_wire_len as usize {
            sw.acked[off] = true;
            return true;
        }
        false
    }

    /// Shapes an outgoing plaintext inner frame so every resulting wire datagram dodges
    /// `[drop_lo..=drop_hi]` and stays within `max_wire`.
    pub fn shape_frame(&mut self, plain: Vec<u8>) -> Vec<Vec<u8>> {
        let wire_len = plain.len() + self.tx_overhead;
        if !self.shape.wire_blocked(wire_len) {
            return vec![plain];
        }

        let ceiling = self.shape.safe_ceiling();
        let max_frag_plain = ceiling.saturating_sub(self.tx_overhead);
        let max_chunk = max_frag_plain.saturating_sub(FRAG_HEADER_LEN).max(16);

        // If the packet is small and falls inside a low drop window, pad above drop_hi if it fits.
        let mut pad_to_plain = None;
        if self.shape.drop_lo > 0 && self.shape.drop_hi >= self.shape.drop_lo {
            let max_w = if self.shape.max_wire == 0 {
                DEFAULT_MAX_WIRE as usize
            } else {
                self.shape.max_wire as usize
            };
            let above = self.shape.drop_hi as usize + 1;
            if plain.len() <= max_chunk
                && self.shape.wire_blocked(FRAG_HEADER_LEN + plain.len() + self.tx_overhead)
                && above <= max_w
            {
                pad_to_plain = Some(above.saturating_sub(self.tx_overhead));
            }
        }

        let msg_id = self.next_frag_id;
        self.next_frag_id = self.next_frag_id.wrapping_add(1);
        if self.next_frag_id == 0 {
            self.next_frag_id = 1;
        }

        let chunk_count = plain.len().div_ceil(max_chunk).max(1);
        if chunk_count > u8::MAX as usize {
            return vec![plain];
        }
        let mut out = Vec::with_capacity(chunk_count);
        for (idx, chunk) in plain.chunks(max_chunk).enumerate() {
            let base_len = FRAG_HEADER_LEN + chunk.len();
            let target_len = match pad_to_plain {
                Some(p) if p > base_len => p,
                _ => base_len,
            };
            let mut frag = Vec::with_capacity(target_len);
            frag.push(TYPE_FRAG);
            frag.extend_from_slice(&msg_id.to_be_bytes());
            frag.push(idx as u8);
            frag.push(chunk_count as u8);
            frag.extend_from_slice(&(chunk.len() as u16).to_be_bytes());
            frag.extend_from_slice(chunk);
            if frag.len() < target_len {
                frag.resize(target_len, 0);
            }
            out.push(frag);
        }
        out
    }
}

fn infer_shape_from_acks(
    acked: &[bool; PROBE_COUNT],
    sizes: &[usize; PROBE_COUNT],
    fallback: ShapeState,
) -> ShapeState {
    let Some(max_ok_idx) = acked.iter().rposition(|&ok| ok) else {
        // Total transient outage: keep previous shape rather than collapsing to 0.
        return fallback;
    };
    let max_wire = sizes[max_ok_idx] as u16;
    // Detect interior drop hole: any unacked probe strictly below max_ok_idx
    // with at least one acked probe below it.
    let first_ok_idx = acked.iter().position(|&ok| ok).unwrap_or(0);
    let mut first_hole = None;
    let mut last_hole = None;
    for (idx, &ok) in acked
        .iter()
        .enumerate()
        .take(max_ok_idx)
        .skip(first_ok_idx + 1)
    {
        if !ok {
            if first_hole.is_none() {
                first_hole = Some(idx);
            }
            last_hole = Some(idx);
        }
    }
    match (first_hole, last_hole) {
        (Some(f), Some(l)) => {
            let drop_lo = (sizes[f - 1] + 1) as u16;
            let drop_hi = (sizes[l + 1] - 1) as u16;
            ShapeState {
                max_wire,
                drop_lo,
                drop_hi,
            }
        }
        _ => ShapeState {
            max_wire,
            drop_lo: 0,
            drop_hi: 0,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn field_report_and_shape_roundtrip_and_blackhole_inference() {
        let rep = PathReport {
            path: 3,
            ctr: 0x0102_0304_0506_0708,
            packets: 42,
            bytes: 12345,
            recv_at_ms: 99999,
            hold_ms: 17,
            came: [0xaa; 16],
        };
        let shape = ShapeState {
            max_wire: 1360,
            drop_lo: 513,
            drop_hi: 1249,
        };
        let wire = encode_keepalive_with_fields(0x03, std::slice::from_ref(&rep), Some(shape));
        let (decoded, clean) = decode_and_strip_fields(&wire).expect("decode");
        assert_eq!(clean, vec![0x03]);
        assert_eq!(decoded.reports, vec![rep]);
        assert_eq!(decoded.shape, Some(shape));

        let sample_sizes: [usize; PROBE_COUNT] = [225, 287, 344, 519, 658, 811, 1072, 1244];

        // Upper ceiling blackhole (>= 312)
        let mut acks_ge_312 = [false; PROBE_COUNT];
        acks_ge_312[0] = true; // 225
        acks_ge_312[1] = true; // 287
        let s1 = infer_shape_from_acks(&acks_ge_312, &sample_sizes, ShapeState::default_mtu());
        assert_eq!(s1, ShapeState { max_wire: 287, drop_lo: 0, drop_hi: 0 });
        assert!(s1.wire_blocked(312));
        assert!(!s1.wire_blocked(287));

        // Mid-range blackhole (700..=1100 drops 811 and 1072)
        let mut acks_mid = [true; PROBE_COUNT];
        acks_mid[5] = false; // 811
        acks_mid[6] = false; // 1072
        let s2 = infer_shape_from_acks(&acks_mid, &sample_sizes, ShapeState::default_mtu());
        assert_eq!(s2, ShapeState { max_wire: 1244, drop_lo: 659, drop_hi: 1243 });
        assert!(s2.wire_blocked(811));
        assert!(s2.wire_blocked(1072));
        assert!(!s2.wire_blocked(658));
        assert!(!s2.wire_blocked(1244));

        // Verify SizeAutoShaper::tick does NOT emit unsolicited startup/15s probes, and
        // trigger_on_demand jitters every candidate by ±1..19B without deterministic magic sizes.
        let mut shaper = SizeAutoShaper::new_with_ceiling(33, DEFAULT_OBFS_MAX_WIRE);
        assert_eq!(shaper.state().max_wire, 1400);
        assert_eq!(shaper.tick(0), (Vec::new(), false));
        assert_eq!(shaper.tick(20_000), (Vec::new(), false));
        let on_demand = shaper.trigger_on_demand(20_100);
        assert_eq!(on_demand.len(), PROBE_COUNT);
        for ((_, sz), &anchor) in on_demand.iter().zip(BASE_PROBE_ANCHORS_OBFS.iter()) {
            assert!((PROBE_MIN_WIRE..=1400).contains(sz));
            let diff = sz.abs_diff(anchor);
            assert!((1..=19).contains(&diff), "probe size {sz} must have ±1..19B jitter from anchor {anchor}");
        }

        // Fragment & reassemble a 1200B frame under max_wire = 287 (obfs TLS overhead = 33).
        shaper.apply_peer_shape(s1);
        let original: Vec<u8> = (0..1200usize).map(|i| (i & 0xff) as u8).collect();
        let frags = shaper.shape_frame(original.clone());
        assert!(frags.len() >= 5);
        let mut reasm = FragReassembler::new();
        let mut got = None;
        for f in frags {
            assert!(f.len() + 33 <= 287, "frag wire len {} exceeded 287", f.len() + 33);
            if let Some(done) = reasm.push(&f) {
                got = Some(done);
            }
        }
        assert_eq!(got, Some(original));
    }

    #[test]
    fn path_scheduler_steers_around_dead_paths() {
        let mut sched = PathScheduler::new_at(vec![5000, 5001, 5002, 5003], 4, 0, 1000);
        for p in 0..4u8 {
            sched.record_tx(p, 1, 1000);
            sched.record_rx(p, 1, 100, 1010);
        }
        // Keep paths 2 and 3 alive while 0 and 1 go silent.
        sched.record_tx(0, 2, 1200);
        sched.record_tx(0, 3, 1400);
        sched.record_tx(1, 2, 1200);
        sched.record_tx(1, 3, 1400);
        sched.record_rx(2, 2, 100, 1700);
        sched.record_rx(3, 2, 100, 1700);

        // At 1800ms (silence = 790ms < 1200ms floor), paths 0 and 1 are NOT falsely declared dead.
        assert!(sched.tick_score_with_rtt(1800, 120).is_empty());

        // At 2300ms (silence = 1290ms >= max(1200ms, 4 * 120ms)), paths 0 and 1 rotate.
        sched.record_rx(2, 3, 100, 2250);
        sched.record_rx(3, 3, 100, 2250);
        let dead = sched.tick_score_with_rtt(2300, 120);
        assert_eq!(dead, vec![0, 1]);

        // Verify window-aligned micro-burst scheduling across healthy paths 2 and 3.
        let first_burst_path = sched.pick_path(2300, |_| true).unwrap();
        assert!(first_burst_path == 2 || first_burst_path == 3);
        for _ in 1..PATH_BURST_PACKETS {
            let p = sched.pick_path(2300, |_| true).unwrap();
            assert_eq!(p, first_burst_path, "FEC window burst must stay coherent on one path");
        }
        let next_burst_path = sched.pick_path(2300, |_| true).unwrap();
        assert_ne!(next_burst_path, first_burst_path, "next burst must stripe onto sibling healthy path");
        assert!(next_burst_path == 2 || next_burst_path == 3);

        let rot_port = sched.pick_rotation_port(0, 2300);
        assert!(rot_port == 5002 || rot_port == 5003);

        // Verify client idle NAT keepalive waits full 27s in QUIC mode.
        assert!(!sched.should_send_client_nat_keepalive(true, 15_000));
        assert!(sched.should_send_client_nat_keepalive(true, 1400 + QUIC_IDLE_KEEPALIVE_MS));
    }

    #[test]
    fn size_auto_shaper_preserves_peer_shape_across_clean_local_sweep() {
        let mut shaper = SizeAutoShaper::new(25);
        let peer_shape = ShapeState {
            max_wire: 280,
            drop_lo: 0,
            drop_hi: 0,
        };
        assert!(shaper.apply_peer_shape(peer_shape));
        assert_eq!(shaper.state().max_wire, 280);

        // Local C2S sweep passes all 8 probe sizes (asymmetric S2C blackhole only).
        let probes = shaper.start_sweep(100);
        for (pid, sz) in probes {
            assert!(shaper.record_probe_ack(pid, sz as u16));
        }
        let (retries, _changed) = shaper.tick(120);
        assert!(retries.is_empty());
        assert_eq!(
            shaper.state().max_wire,
            280,
            "clean local C2S sweep must not overwrite tighter peer-reported FieldShape"
        );

        // Also verify mid-range peer drop window is preserved when local sweep is clean.
        let mut shaper2 = SizeAutoShaper::new(25);
        assert!(shaper2.apply_peer_shape(ShapeState {
            max_wire: 1360,
            drop_lo: 513,
            drop_hi: 1249,
        }));
        let probes2 = shaper2.start_sweep(200);
        for (pid, sz) in probes2 {
            assert!(shaper2.record_probe_ack(pid, sz as u16));
        }
        let _ = shaper2.tick(220);
        assert_eq!(shaper2.state().drop_lo, 513);
        assert_eq!(shaper2.state().drop_hi, 1249);
    }

    #[test]
    fn idle_nat_keepalive_does_not_trigger_false_dead_path_rotation_and_proven_ceiling_kept() {
        // 1. Simulate a 2-path session exchanging initial handshake/settings at t = 1_000ms,
        //    sitting completely idle until t = 28_500ms, and emitting one-way NAT TYPE_KEEPALIVE
        //    (solicits_reply = false) with 0 server replies.
        let mut sched = PathScheduler::new_at(vec![5000, 5001], 2, 0, 1_000);
        for p in 0..2u8 {
            sched.record_tx_frame(p, 1, false, 1_000);
            sched.record_rx_frame(p, 1, 300, false, 1_010);
        }
        assert!(sched.should_send_client_nat_keepalive(true, 28_500));
        for p in 0..2u8 {
            sched.record_tx_frame(p, 2, false, 28_500);
        }
        // Send a second idle NAT keepalive 27s later as well — still 0 server replies.
        assert!(sched.should_send_client_nat_keepalive(true, 56_000));
        for p in 0..2u8 {
            sched.record_tx_frame(p, 3, false, 56_000);
        }
        assert!(
            sched.tick_score_with_rtt(29_000, 120).is_empty(),
            "one-way idle NAT keepalive must NOT falsely declare paths dead at t=29_000ms"
        );
        assert!(
            sched.tick_score_with_rtt(57_000, 120).is_empty(),
            "repeated idle NAT keepalives must NOT increment tx_since_rx or trigger dead-path rotation"
        );

        // Scheduled 15±5m stealth hop must NOT penalize a healthy port.
        let _ = sched.pick_hop_port(0, 57_000);
        assert!(
            !sched.port_penalized_until.contains_key(&5000),
            "scheduled stealth session hop must NOT penalize healthy port 5000"
        );

        // 2. When all 8 probes of an on-demand sweep succeed, local ceiling must cap to the
        //    largest proven-acked probe size (sw.sizes[7]) rather than resetting to untested 1400B,
        //    and BASE_PROBE_ANCHORS_OBFS[7] must be 1390.
        assert_eq!(BASE_PROBE_ANCHORS_OBFS[7], 1390);
        let mut shaper = SizeAutoShaper::new_with_ceiling(33, DEFAULT_OBFS_MAX_WIRE);
        let mut observed_sub_1400 = false;
        for step in 0..16u64 {
            let probes = shaper.start_sweep(1_000 + step * 5_000);
            let max_probed = probes[PROBE_COUNT - 1].1 as u16;
            for (pid, sz) in probes {
                assert!(shaper.record_probe_ack(pid, sz as u16));
            }
            let _ = shaper.tick(1_100 + step * 5_000);
            assert_eq!(
                shaper.state().max_wire,
                max_probed,
                "all-acked sweep must adopt largest proven-acked probe size {max_probed}, not untested 1400"
            );
            if max_probed < DEFAULT_OBFS_MAX_WIRE {
                observed_sub_1400 = true;
            }
        }
        assert!(observed_sub_1400, "jittered 1390 anchor should sample < 1400 sizes");
    }
}

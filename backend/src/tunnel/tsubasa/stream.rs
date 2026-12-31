//! Striped 0-RTT reliable bidirectional stream multiplexer over Tsubasa datagrams.

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::io::{self, ErrorKind};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll, Waker};

use bytes::Bytes;
use parking_lot::Mutex;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{mpsc, Notify};

pub use super::crypto::{TYPE_DATA, TYPE_KEM, TYPE_STREAM};
pub use super::fec::{TYPE_REPAIR, TYPE_SOURCE};

use super::fec::{SlidingFecDecoder, SlidingFecEncoder};

pub const TYPE_FRAG: u8 = 0x02;
pub const TYPE_KEEPALIVE: u8 = 0x03;
pub const TYPE_PROBE_REQ: u8 = 0x04;
pub const TYPE_PROBE: u8 = 0x05;
pub const TYPE_NACK: u8 = 0x0D;
pub const FLAG_FIELDS: u8 = 0x80;
pub const FLAG_WANT: u8 = 0x40;
pub const FRAME_TYPE_MASK: u8 = 0x3F;

pub const STREAM_RECV_WINDOW: u64 = 2 * 1024 * 1024;
pub const CONN_RECV_WINDOW: u64 = 8 * 1024 * 1024;

const ST_OPEN: u8 = 1;
const ST_DATA: u8 = 2;
const ST_FIN: u8 = 3;
const ST_RST: u8 = 4;
const ST_TALLY: u8 = 5;
const ST_MAXDATA: u8 = 6;

const ST_FLAG_FIN: u8 = 0x01;
const TALLY_FLAG_FIN_SEEN: u8 = 0x01;
const TALLY_FLAG_OPEN_NEEDED: u8 = 0x02;

const SOURCE_OVERHEAD: usize = 5; // TYPE_SOURCE(1) + seq(4)
const STREAM_DATA_HDR_LEN: usize = 16; // kind(1) + sid(4) + off(8) + flags(1) + len(2)
const STREAM_OPEN_HDR_LEN: usize = 7; // kind(1) + sid(4) + addr_len(2)
const STREAM_FIN_LEN: usize = 13; // kind(1) + sid(4) + off(8)
const STREAM_RST_LEN: usize = 6; // kind(1) + sid(4) + code(1)
const STREAM_MAXDATA_LEN: usize = 13; // kind(1) + sid(4) + max(8)
const MIN_MAX_PAYLOAD: usize = 64;
const MAX_MUX_PAYLOAD: usize = super::fec::MAX_FEC_PAYLOAD_LEN;

const FEC_ENCODER_WINDOW: usize = 16;
const MAX_PENDING_TX: usize = 256;
const MAX_CTRL_PENDING_TX: usize = MAX_PENDING_TX + 64;
const MAX_DATAGRAM_QUEUE: usize = 512;
const MAX_OOO_CHUNKS_PER_STREAM: usize = 4096;
const MAX_CONCURRENT_REMOTE_STREAMS: usize = 1024;
const MAX_GAP_TRACK_ENTRIES: usize = 512;
const MAX_UNSEEN_REMOTE_IDS: usize = 4096;
const MAX_REMOTE_STREAM_ID_WINDOW: u64 = (MAX_UNSEEN_REMOTE_IDS as u64) * 2;
const INITIAL_SRTT_MS: f64 = 120.0;
const INITIAL_RTTVAR_MS: f64 = 60.0;
const MIN_RTO_MS: u64 = 45;
const MAX_RTO_MS: u64 = 4_000;
const STREAM_FEC_ENABLE_LOSS: f64 = 0.01;
const STREAM_FEC_DISABLE_LOSS: f64 = 0.005;
const MAX_STREAM_RETX: u32 = 24;
const NACK_DELAY_MS: u64 = 35;
const NACK_COOLDOWN_MS: u64 = 45;
const NACK_RETX_COOLDOWN_MS: u64 = 35;
const MAX_RETX_PER_TICK: usize = 128;
const MAXDATA_REFRESH_MS: u64 = 200;
const LOSS_REPORT_INTERVAL_MS: u64 = 100;
const TALLY_EVERY_N_DATA: u32 = 4;
const MAX_SACK_RANGES: usize = 64;

struct SentChunk {
    data: Bytes,
    first_sent_ms: Option<u64>,
    last_sent_ms: Option<u64>,
    retransmits: u32,
    nack_retransmits: u32,
    fast_retx_needed: bool,
}

struct StreamState {
    id: u32,
    target_addr: String,
    accepted: bool,
    pending_open: bool,

    // Outbound state
    open_sent: bool,
    open_acked: bool,
    open_first_sent_ms: Option<u64>,
    open_last_sent_ms: Option<u64>,
    open_retransmits: u32,
    next_write_offset: u64,
    send_max_data: u64,
    sent_chunks: BTreeMap<u64, SentChunk>,
    fin_offset: Option<u64>,
    fin_sent: bool,
    fin_acked: bool,
    fin_last_sent_ms: Option<u64>,
    fin_retransmits: u32,
    local_fin_sent: bool,
    send_dropped: bool,
    write_waker: Option<Waker>,

    // Inbound state
    recv_contiguous: u64,
    highest_recv_offset: u64,
    read_offset: u64,
    credited_conn_offset: u64,
    recv_max_data: u64,
    recv_max_sent: u64,
    max_data_last_sent_ms: Option<u64>,
    max_data_refresh_left: u8,
    ooo_chunks: BTreeMap<u64, Vec<u8>>,
    read_ready: VecDeque<Vec<u8>>,
    read_head_pos: usize,
    recv_fin_offset: Option<u64>,
    tally_dirty: bool,
    data_since_tally: u32,
    gap_first_seen: HashMap<u64, u64>,
    nack_last_sent: HashMap<u64, u64>,
    open_nack_last_sent_ms: Option<u64>,
    recv_dropped: bool,
    read_waker: Option<Waker>,

    reset: bool,
}

impl StreamState {
    fn new_local(id: u32, target_addr: String) -> Self {
        Self {
            id,
            target_addr,
            accepted: true,
            pending_open: false,
            open_sent: false,
            open_acked: false,
            open_first_sent_ms: None,
            open_last_sent_ms: None,
            open_retransmits: 0,
            next_write_offset: 0,
            send_max_data: STREAM_RECV_WINDOW,
            sent_chunks: BTreeMap::new(),
            fin_offset: None,
            fin_sent: false,
            fin_acked: false,
            fin_last_sent_ms: None,
            fin_retransmits: 0,
            local_fin_sent: false,
            send_dropped: false,
            write_waker: None,
            recv_contiguous: 0,
            highest_recv_offset: 0,
            read_offset: 0,
            credited_conn_offset: 0,
            recv_max_data: STREAM_RECV_WINDOW,
            recv_max_sent: STREAM_RECV_WINDOW,
            max_data_last_sent_ms: None,
            max_data_refresh_left: 0,
            ooo_chunks: BTreeMap::new(),
            read_ready: VecDeque::new(),
            read_head_pos: 0,
            recv_fin_offset: None,
            tally_dirty: false,
            data_since_tally: 0,
            gap_first_seen: HashMap::new(),
            nack_last_sent: HashMap::new(),
            open_nack_last_sent_ms: None,
            recv_dropped: false,
            read_waker: None,
            reset: false,
        }
    }

    fn new_remote(id: u32, target_addr: String, pending_open: bool) -> Self {
        let mut s = Self::new_local(id, target_addr);
        s.accepted = false;
        s.pending_open = pending_open;
        s.open_sent = true;
        s.open_acked = true;
        s
    }

    fn can_reap(&self) -> bool {
        self.accepted
            && self.recv_dropped
            && self.send_dropped
            && self.sent_chunks.is_empty()
            && (self.reset || self.fin_acked)
    }

    fn push_ooo(&mut self, mut offset: u64, mut bytes: Vec<u8>) {
        if bytes.is_empty() {
            return;
        }
        // Trim against preceding chunk.
        if let Some((&prev_off, prev_buf)) = self.ooo_chunks.range(..=offset).next_back() {
            let prev_end = prev_off.saturating_add(prev_buf.len() as u64);
            if prev_end > offset {
                let end = offset.saturating_add(bytes.len() as u64);
                if prev_end >= end {
                    return;
                }
                let trim = (prev_end - offset) as usize;
                bytes.drain(..trim);
                offset = prev_end;
            }
        }
        // Resolve overlap with subsequent chunks.
        let mut to_remove = Vec::new();
        let my_end = offset.saturating_add(bytes.len() as u64);
        for (&next_off, next_buf) in self.ooo_chunks.range(offset..) {
            if next_off >= my_end {
                break;
            }
            let next_end = next_off.saturating_add(next_buf.len() as u64);
            if next_end <= my_end {
                to_remove.push(next_off);
            } else {
                let keep = (next_off - offset) as usize;
                bytes.truncate(keep);
                break;
            }
        }
        for k in to_remove {
            self.ooo_chunks.remove(&k);
        }
        if !bytes.is_empty()
            && (offset <= self.recv_contiguous
                || self.ooo_chunks.len() < MAX_OOO_CHUNKS_PER_STREAM
                || self.ooo_chunks.contains_key(&offset))
        {
            self.ooo_chunks.insert(offset, bytes);
        }
    }

    fn prune_gap_maps(&mut self, active_gaps: &[(u64, u64)]) {
        self.gap_first_seen
            .retain(|k, _| active_gaps.iter().any(|&(s, _)| s == *k));
        self.nack_last_sent
            .retain(|k, _| active_gaps.iter().any(|&(s, _)| s == *k));
        while self.gap_first_seen.len() > MAX_GAP_TRACK_ENTRIES {
            if let Some(&max_k) = self.gap_first_seen.keys().max() {
                self.gap_first_seen.remove(&max_k);
            } else {
                break;
            }
        }
        while self.nack_last_sent.len() > MAX_GAP_TRACK_ENTRIES {
            if let Some(&max_k) = self.nack_last_sent.keys().max() {
                self.nack_last_sent.remove(&max_k);
            } else {
                break;
            }
        }
    }

    fn drain_contiguous(&mut self) -> bool {
        let mut advanced = false;
        while let Some((&start, _)) = self.ooo_chunks.first_key_value() {
            if start > self.recv_contiguous {
                break;
            }
            let mut chunk = self.ooo_chunks.remove(&start).unwrap();
            if start < self.recv_contiguous {
                let skip = (self.recv_contiguous - start) as usize;
                if skip >= chunk.len() {
                    continue;
                }
                chunk.drain(..skip);
            }
            self.recv_contiguous = self.recv_contiguous.saturating_add(chunk.len() as u64);
            self.read_ready.push_back(chunk);
            advanced = true;
        }
        if advanced {
            let cont = self.recv_contiguous;
            self.gap_first_seen.retain(|&s, _| s >= cont);
            self.nack_last_sent.retain(|&s, _| s >= cont);
        }
        advanced
    }

    fn sack_ranges(&self, max_ranges: usize) -> Vec<(u64, u64)> {
        let mut out: Vec<(u64, u64)> = Vec::new();
        for (&off, buf) in &self.ooo_chunks {
            let end = off.saturating_add(buf.len() as u64);
            if let Some(last) = out.last_mut() {
                if off <= last.1 {
                    last.1 = last.1.max(end);
                    continue;
                }
            }
            if out.len() >= max_ranges {
                break;
            }
            out.push((off, end));
        }
        out
    }

    fn missing_gaps(&self) -> Vec<(u64, u64)> {
        let mut gaps = Vec::new();
        let mut cursor = self.recv_contiguous;
        for (start, end) in self.sack_ranges(MAX_SACK_RANGES) {
            if start > cursor {
                gaps.push((cursor, start));
            }
            cursor = cursor.max(end);
        }
        gaps
    }

    fn read_ready_is_empty(&self) -> bool {
        self.read_ready.is_empty()
    }

    fn fin_reached(&self) -> bool {
        self.recv_fin_offset
            .is_some_and(|fin| self.recv_contiguous >= fin)
    }

    fn read_into(&mut self, buf: &mut ReadBuf<'_>) -> usize {
        let mut copied = 0usize;
        while buf.remaining() > 0 {
            let Some(front) = self.read_ready.front() else {
                break;
            };
            let avail = front.len() - self.read_head_pos;
            let n = avail.min(buf.remaining());
            buf.put_slice(&front[self.read_head_pos..self.read_head_pos + n]);
            self.read_head_pos += n;
            copied += n;
            if self.read_head_pos >= front.len() {
                self.read_ready.pop_front();
                self.read_head_pos = 0;
            }
        }
        if copied > 0 {
            self.read_offset = self.read_offset.saturating_add(copied as u64);
        }
        copied
    }

    fn apply_tally(
        &mut self,
        cum_ack: u64,
        flags: u8,
        sacks: &[(u64, u64)],
        reorder_pkt_thresh: usize,
    ) -> Option<u64> {
        let mut rtt_sent_at: Option<(u64, u64)> = None; // (acked_end_offset, first_sent_ms)
        let was_open_acked = self.open_acked;
        if (flags & TALLY_FLAG_OPEN_NEEDED) == 0 {
            self.open_acked = true;
            if !was_open_acked && self.open_retransmits == 0 {
                if let Some(t0) = self.open_first_sent_ms {
                    rtt_sent_at = Some((0, t0));
                }
            }
        }
        if (flags & TALLY_FLAG_FIN_SEEN) != 0 && self.fin_offset.is_some() {
            self.fin_acked = true;
        }
        let prev_head = self.sent_chunks.first_key_value().map(|(&off, _)| off);
        let acked_keys: Vec<u64> = self
            .sent_chunks
            .iter()
            .filter_map(|(&off, chunk)| {
                let end = off.saturating_add(chunk.data.len() as u64);
                if end <= cum_ack || sacks.iter().any(|&(s, e)| s <= off && end <= e) {
                    Some(off)
                } else {
                    None
                }
            })
            .collect();
        for k in acked_keys {
            if let Some(removed) = self.sent_chunks.remove(&k) {
                if removed.retransmits == 0 && removed.nack_retransmits == 0 {
                    if let Some(t0) = removed.first_sent_ms {
                        let end = k.saturating_add(removed.data.len() as u64);
                        if rtt_sent_at.is_none_or(|(best_end, _)| end >= best_end) {
                            rtt_sent_at = Some((end, t0));
                        }
                    }
                }
            }
        }
        // Single-path coalesced 0-RTT loss hint: if peer received later packets without ST_OPEN,
        // packet 0 (carrying ST_OPEN + offset 0) was lost.
        if (flags & TALLY_FLAG_OPEN_NEEDED) != 0 && !sacks.is_empty() && reorder_pkt_thresh <= 4 {
            if let Some(c0) = self.sent_chunks.get_mut(&0) {
                if c0.retransmits == 0 && c0.nack_retransmits == 0 {
                    c0.fast_retx_needed = true;
                }
            }
        }
        // Forward cumulative ACK progress proves the peer and stream are alive; reset head RTO stall count.
        if prev_head.is_some()
            && self.sent_chunks.first_key_value().map(|(&off, _)| off) != prev_head
        {
            if let Some((_, head_chunk)) = self.sent_chunks.iter_mut().next() {
                head_chunk.retransmits = 0;
            }
        }
        rtt_sent_at.map(|(_, t0)| t0)
    }

    fn credit_remaining_conn(&mut self) -> u64 {
        let target = self.highest_recv_offset.max(self.read_offset);
        let delta = target.saturating_sub(self.credited_conn_offset);
        self.credited_conn_offset = target;
        delta
    }
}

struct MuxInner {
    is_client: bool,
    next_stream_id: u64,
    max_payload: usize,
    fec_enabled: bool,
    stream_fec_active: bool,
    fec_enc: SlidingFecEncoder,
    fec_dec: SlidingFecDecoder,
    peer_loss_rate: f64,

    srtt_ms: f64,
    rttvar_ms: f64,
    has_rtt_sample: bool,
    active_paths: usize,
    use_wall_clock: bool,

    streams: HashMap<u32, StreamState>,
    next_expected_remote_id: u64,
    unseen_remote_ids: BTreeSet<u32>,
    accept_queue: VecDeque<(u32, String)>,
    datagram_queue: VecDeque<Vec<u8>>,
    pending_tx: VecDeque<Vec<u8>>,

    conn_sent_offset: u64,
    conn_send_max_data: u64,
    conn_read_offset: u64,
    conn_recv_max_data: u64,
    conn_recv_max_sent: u64,
    conn_max_data_last_sent_ms: Option<u64>,
    conn_max_data_refresh_left: u8,

    last_loss_report_ms: Option<u64>,
    fec_rx_dirty: bool,
    current_now_ms: Option<u64>,
    tick_cursor: usize,
    closed: bool,
}

impl MuxInner {
    #[inline]
    fn effective_now_ms(&self) -> Option<u64> {
        if self.use_wall_clock {
            Some(crate::tunnel::mono_now_ms())
        } else {
            self.current_now_ms
        }
    }

    #[inline]
    fn observe_rtt_sample(&mut self, sample_ms: u64) -> u64 {
        let r = sample_ms.clamp(1, 30_000) as f64;
        if !self.has_rtt_sample {
            self.srtt_ms = r;
            self.rttvar_ms = (r * 0.5).max(5.0);
            self.has_rtt_sample = true;
        } else {
            let diff = (self.srtt_ms - r).abs();
            self.rttvar_ms = 0.75 * self.rttvar_ms + 0.25 * diff;
            self.srtt_ms = 0.875 * self.srtt_ms + 0.125 * r;
        }
        self.srtt_ms.round().max(1.0) as u64
    }

    #[inline]
    fn base_rto_ms(&self) -> u64 {
        let raw = self.srtt_ms + (4.0 * self.rttvar_ms).max(25.0);
        (raw.ceil() as u64).clamp(MIN_RTO_MS, MAX_RTO_MS)
    }

    #[inline]
    fn scale_rto(base_rto: u64, retransmits: u32) -> u64 {
        let shift = retransmits.min(6);
        base_rto.saturating_mul(1u64 << shift).min(MAX_RTO_MS)
    }

    #[inline]
    fn reordering_pkt_threshold(&self) -> usize {
        3.max(self.active_paths.saturating_mul(4))
    }

    fn source_budget(&self) -> usize {
        if self.fec_enabled {
            self.max_payload.saturating_sub(SOURCE_OVERHEAD).max(32)
        } else {
            self.max_payload.max(32)
        }
    }

    fn emit_datagram_source(&mut self, inner_frame: Vec<u8>) {
        if self.fec_enabled {
            let (src, repairs) = self.fec_enc.encode_source(&inner_frame);
            self.pending_tx.push_back(src);
            for r in repairs {
                self.pending_tx.push_back(r);
            }
        } else {
            self.pending_tx.push_back(inner_frame);
        }
    }

    fn emit_stream_source(&mut self, inner_frame: Vec<u8>, protect_with_fec: bool) {
        if !self.fec_enabled {
            self.pending_tx.push_back(inner_frame);
        } else if protect_with_fec || self.stream_fec_active {
            let (src, repairs) = self.fec_enc.encode_source(&inner_frame);
            self.pending_tx.push_back(src);
            for r in repairs {
                self.pending_tx.push_back(r);
            }
        } else {
            let (src, repairs) = self.fec_enc.encode_source_unprotected(&inner_frame);
            self.pending_tx.push_back(src);
            for r in repairs {
                self.pending_tx.push_back(r);
            }
        }
    }

    fn emit_control_frame(&mut self, frame: Vec<u8>) {
        self.pending_tx.push_back(frame);
    }

    fn collect_wake_all(&mut self) -> Vec<Waker> {
        let mut wakers = Vec::new();
        for st in self.streams.values_mut() {
            if let Some(w) = st.read_waker.take() {
                wakers.push(w);
            }
            if let Some(w) = st.write_waker.take() {
                wakers.push(w);
            }
        }
        wakers
    }

    fn collect_write_wakers(&mut self) -> Vec<Waker> {
        let mut wakers = Vec::new();
        for st in self.streams.values_mut() {
            if let Some(w) = st.write_waker.take() {
                wakers.push(w);
            }
        }
        wakers
    }

    fn is_remote_id(&self, id: u32) -> bool {
        id != 0 && ((id & 1 == 0) == self.is_client)
    }

    fn is_remote_retired(&self, id: u32) -> bool {
        self.is_remote_id(id)
            && u64::from(id) < self.next_expected_remote_id
            && !self.streams.contains_key(&id)
            && !self.unseen_remote_ids.contains(&id)
    }

    fn remote_id_in_window(&self, id: u32) -> bool {
        if !self.is_remote_id(id) {
            return false;
        }
        let id64 = u64::from(id);
        if id64 < self.next_expected_remote_id {
            return self.unseen_remote_ids.contains(&id);
        }
        id64 - self.next_expected_remote_id <= MAX_REMOTE_STREAM_ID_WINDOW
    }

    fn admit_remote_id(&mut self, id: u32) {
        debug_assert!(self.is_remote_id(id));
        let id64 = u64::from(id);
        if id64 < self.next_expected_remote_id {
            self.unseen_remote_ids.remove(&id);
            return;
        }
        let mut gap = self.next_expected_remote_id;
        while gap < id64 {
            self.unseen_remote_ids.insert(gap as u32);
            gap += 2;
        }
        self.next_expected_remote_id = id64 + 2;
        while self.unseen_remote_ids.len() > MAX_UNSEEN_REMOTE_IDS {
            self.unseen_remote_ids.pop_first();
        }
    }

    // Once removed from `streams`, any ID below `next_expected_remote_id` and absent from
    // `unseen_remote_ids` is implicitly retired; keep defensive removal from `unseen_remote_ids`.
    fn retire_remote_id(&mut self, id: u32) {
        if self.is_remote_id(id) {
            self.unseen_remote_ids.remove(&id);
        }
    }

    fn remote_stream_count(&self) -> usize {
        self.streams
            .keys()
            .filter(|&&sid| self.is_remote_id(sid))
            .count()
    }

    fn emit_terminal_tally(&mut self, id: u32, cum_ack: u64, flags: u8) {
        if self.pending_tx.len() >= MAX_CTRL_PENDING_TX {
            return;
        }
        let mut frame = Vec::with_capacity(16);
        frame.push(TYPE_STREAM);
        frame.push(ST_TALLY);
        frame.extend_from_slice(&id.to_be_bytes());
        frame.extend_from_slice(&cum_ack.to_be_bytes());
        frame.push(flags);
        frame.push(0);
        self.emit_control_frame(frame);
    }

    fn reap_finished(&mut self) {
        let reaped: Vec<u32> = self
            .streams
            .iter()
            .filter_map(|(&id, st)| st.can_reap().then_some(id))
            .collect();
        for id in reaped {
            self.streams.remove(&id);
            self.retire_remote_id(id);
        }
    }

    fn maybe_emit_conn_maxdata(&mut self, force: bool, now_ms: Option<u64>) {
        let target = self.conn_read_offset.saturating_add(CONN_RECV_WINDOW);
        let threshold = self.conn_recv_max_sent.saturating_add(CONN_RECV_WINDOW / 4);
        let has_new_credit = target > self.conn_recv_max_sent;
        let due_periodic = force
            && (has_new_credit || self.conn_max_data_refresh_left > 0)
            && now_ms.is_some_and(|now| {
                self.conn_max_data_last_sent_ms
                    .is_none_or(|last| now.saturating_sub(last) >= MAXDATA_REFRESH_MS)
            });
        if target >= threshold || due_periodic {
            if has_new_credit {
                self.conn_max_data_refresh_left = 2;
            } else {
                self.conn_max_data_refresh_left = self.conn_max_data_refresh_left.saturating_sub(1);
            }
            self.conn_recv_max_data = target;
            self.conn_recv_max_sent = target;
            self.conn_max_data_last_sent_ms = now_ms;
            let mut frame = Vec::with_capacity(1 + STREAM_MAXDATA_LEN);
            frame.push(TYPE_STREAM);
            encode_maxdata(&mut frame, 0, target);
            self.emit_control_frame(frame);
        }
    }

    fn maybe_emit_stream_maxdata(&mut self, id: u32, force: bool, now_ms: Option<u64>) {
        let mut emit_val = None;
        if let Some(st) = self.streams.get_mut(&id) {
            if st.reset || st.recv_dropped || st.pending_open {
                return;
            }
            let target = st.read_offset.saturating_add(STREAM_RECV_WINDOW);
            let threshold = st.recv_max_sent.saturating_add(STREAM_RECV_WINDOW / 4);
            let has_new_credit = target > st.recv_max_sent;
            let due_periodic = force
                && (has_new_credit || st.max_data_refresh_left > 0)
                && now_ms.is_some_and(|now| {
                    st.max_data_last_sent_ms
                        .is_none_or(|last| now.saturating_sub(last) >= MAXDATA_REFRESH_MS)
                });
            if target >= threshold || due_periodic {
                if has_new_credit {
                    st.max_data_refresh_left = 2;
                } else {
                    st.max_data_refresh_left = st.max_data_refresh_left.saturating_sub(1);
                }
                st.recv_max_data = target;
                st.recv_max_sent = target;
                st.max_data_last_sent_ms = now_ms;
                emit_val = Some(target);
            }
        }
        if let Some(target) = emit_val {
            let mut frame = Vec::with_capacity(1 + STREAM_MAXDATA_LEN);
            frame.push(TYPE_STREAM);
            encode_maxdata(&mut frame, id, target);
            self.emit_control_frame(frame);
        }
    }

    fn emit_tally_for_stream(&mut self, id: u32) {
        let max_len = self.max_payload.max(MIN_MAX_PAYLOAD);
        let max_sacks = max_len
            .saturating_sub(1 + 1 + 4 + 8 + 1 + 1)
            .checked_div(16)
            .unwrap_or(0)
            .min(MAX_SACK_RANGES);

        let frame = {
            let Some(st) = self.streams.get_mut(&id) else {
                return;
            };
            st.tally_dirty = false;
            st.data_since_tally = 0;
            let mut flags = 0u8;
            if st.recv_fin_offset.is_some() {
                flags |= TALLY_FLAG_FIN_SEEN;
            }
            if st.pending_open {
                flags |= TALLY_FLAG_OPEN_NEEDED;
            }
            let sacks = st.sack_ranges(max_sacks);
            let mut frame = Vec::with_capacity(1 + 15 + sacks.len() * 16);
            frame.push(TYPE_STREAM);
            frame.push(ST_TALLY);
            frame.extend_from_slice(&id.to_be_bytes());
            frame.extend_from_slice(&st.recv_contiguous.to_be_bytes());
            frame.push(flags);
            frame.push(sacks.len() as u8);
            for (s, e) in sacks {
                frame.extend_from_slice(&s.to_be_bytes());
                frame.extend_from_slice(&e.to_be_bytes());
            }
            frame
        };
        self.emit_control_frame(frame);
    }

    fn flush_stream_open(&mut self, id: u32) {
        let now = self.effective_now_ms();
        let frame = {
            let Some(st) = self.streams.get_mut(&id) else {
                return;
            };
            if st.open_sent {
                return;
            }
            st.open_sent = true;
            st.open_first_sent_ms = now;
            st.open_last_sent_ms = now;
            let mut frame = Vec::with_capacity(1 + STREAM_OPEN_HDR_LEN + st.target_addr.len());
            frame.push(TYPE_STREAM);
            encode_open(&mut frame, st.id, &st.target_addr);
            frame
        };
        self.emit_stream_source(frame, true);
    }

    fn retransmit_open(&mut self, id: u32, now_ms: u64, count_toward_timeout: bool) {
        let frame = {
            let Some(st) = self.streams.get_mut(&id) else {
                return;
            };
            if !st.open_sent || st.open_acked || st.reset {
                return;
            }
            st.open_last_sent_ms = Some(now_ms);
            if count_toward_timeout {
                st.open_retransmits = st.open_retransmits.saturating_add(1);
            } else {
                // Invalidate Karn RTT sample if OPEN was NACK-retransmitted too.
                st.open_first_sent_ms = None;
            }
            let mut frame = Vec::with_capacity(1 + STREAM_OPEN_HDR_LEN + st.target_addr.len());
            frame.push(TYPE_STREAM);
            encode_open(&mut frame, st.id, &st.target_addr);
            frame
        };
        self.emit_stream_source(frame, true);
    }

    fn retransmit_fin(&mut self, id: u32, fin_off: u64, now_ms: u64) {
        let protect = {
            let Some(st) = self.streams.get_mut(&id) else {
                return;
            };
            st.fin_last_sent_ms = Some(now_ms);
            st.fin_retransmits = st.fin_retransmits.saturating_add(1);
            !st.open_acked
        };
        let mut frame = Vec::with_capacity(1 + STREAM_FIN_LEN);
        frame.push(TYPE_STREAM);
        encode_fin(&mut frame, id, fin_off);
        self.emit_stream_source(frame, protect);
    }
}

fn encode_open(out: &mut Vec<u8>, id: u32, addr: &str) {
    out.push(ST_OPEN);
    out.extend_from_slice(&id.to_be_bytes());
    out.extend_from_slice(&(addr.len() as u16).to_be_bytes());
    out.extend_from_slice(addr.as_bytes());
}

fn encode_data(out: &mut Vec<u8>, id: u32, offset: u64, flags: u8, data: &[u8]) {
    out.push(ST_DATA);
    out.extend_from_slice(&id.to_be_bytes());
    out.extend_from_slice(&offset.to_be_bytes());
    out.push(flags);
    out.extend_from_slice(&(data.len() as u16).to_be_bytes());
    out.extend_from_slice(data);
}

fn encode_fin(out: &mut Vec<u8>, id: u32, final_offset: u64) {
    out.push(ST_FIN);
    out.extend_from_slice(&id.to_be_bytes());
    out.extend_from_slice(&final_offset.to_be_bytes());
}

fn encode_rst(out: &mut Vec<u8>, id: u32, code: u8) {
    out.push(ST_RST);
    out.extend_from_slice(&id.to_be_bytes());
    out.push(code);
}

fn encode_maxdata(out: &mut Vec<u8>, id: u32, max_offset: u64) {
    out.push(ST_MAXDATA);
    out.extend_from_slice(&id.to_be_bytes());
    out.extend_from_slice(&max_offset.to_be_bytes());
}

pub struct TsubasaStreamMux {
    inner: Mutex<MuxInner>,
    pkt_tx: mpsc::Sender<Vec<u8>>,
    accept_notify: Notify,
    datagram_notify: Notify,
    tx_notify: Notify,
    has_pending_tx: AtomicBool,
    closed_flag: AtomicBool,
    peer_loss_bits: AtomicU64,
    srtt_ms_atomic: AtomicU64,
    mtu_probe_flag: AtomicBool,
}

impl TsubasaStreamMux {
    pub fn new(is_client: bool, pkt_tx: mpsc::Sender<Vec<u8>>, max_payload: usize) -> Arc<Self> {
        Self::new_with_fec(is_client, pkt_tx, max_payload, true)
    }

    pub fn new_with_fec(
        is_client: bool,
        pkt_tx: mpsc::Sender<Vec<u8>>,
        max_payload: usize,
        fec_enabled: bool,
    ) -> Arc<Self> {
        let initial_id = if is_client { 1u64 } else { 2u64 };
        let initial_remote_id = if is_client { 2u64 } else { 1u64 };
        Arc::new(Self {
            inner: Mutex::new(MuxInner {
                is_client,
                next_stream_id: initial_id,
                max_payload: max_payload.clamp(MIN_MAX_PAYLOAD, MAX_MUX_PAYLOAD),
                fec_enabled,
                stream_fec_active: false,
                fec_enc: SlidingFecEncoder::new(fec_enabled, FEC_ENCODER_WINDOW),
                fec_dec: SlidingFecDecoder::new(),
                peer_loss_rate: 0.0,
                srtt_ms: INITIAL_SRTT_MS,
                rttvar_ms: INITIAL_RTTVAR_MS,
                has_rtt_sample: false,
                active_paths: 1,
                use_wall_clock: false,
                streams: HashMap::new(),
                next_expected_remote_id: initial_remote_id,
                unseen_remote_ids: BTreeSet::new(),
                accept_queue: VecDeque::new(),
                datagram_queue: VecDeque::new(),
                pending_tx: VecDeque::new(),
                conn_sent_offset: 0,
                conn_send_max_data: CONN_RECV_WINDOW,
                conn_read_offset: 0,
                conn_recv_max_data: CONN_RECV_WINDOW,
                conn_recv_max_sent: CONN_RECV_WINDOW,
                conn_max_data_last_sent_ms: None,
                conn_max_data_refresh_left: 0,
                last_loss_report_ms: None,
                fec_rx_dirty: false,
                current_now_ms: None,
                tick_cursor: 0,
                closed: false,
            }),
            pkt_tx,
            accept_notify: Notify::new(),
            datagram_notify: Notify::new(),
            tx_notify: Notify::new(),
            has_pending_tx: AtomicBool::new(false),
            closed_flag: AtomicBool::new(false),
            peer_loss_bits: AtomicU64::new(0.0f64.to_bits()),
            srtt_ms_atomic: AtomicU64::new(INITIAL_SRTT_MS as u64),
            mtu_probe_flag: AtomicBool::new(false),
        })
    }

    pub fn enable_wall_clock(&self) {
        let mut inner = self.inner.lock();
        inner.use_wall_clock = true;
        inner.current_now_ms = Some(crate::tunnel::mono_now_ms());
    }

    pub fn seed_rtt_ms(&self, sample_ms: u64) {
        let next = self.inner.lock().observe_rtt_sample(sample_ms);
        self.srtt_ms_atomic.store(next, Ordering::Relaxed);
    }

    pub fn srtt_ms(&self) -> u64 {
        self.srtt_ms_atomic.load(Ordering::Relaxed)
    }

    pub fn set_active_paths(&self, count: usize) {
        self.inner.lock().active_paths = count.clamp(1, 16);
    }

    pub fn take_mtu_probe_trigger(&self) -> bool {
        self.mtu_probe_flag.swap(false, Ordering::AcqRel)
    }

    pub fn has_inflight_outbound(&self) -> bool {
        let inner = self.inner.lock();
        inner.streams.values().any(|st| {
            !st.reset
                && ((!st.sent_chunks.is_empty())
                    || (st.open_sent && !st.open_acked)
                    || (st.fin_sent && !st.fin_acked))
        })
    }

    pub async fn open_stream(
        self: &Arc<Self>,
        target_addr: &str,
    ) -> Result<TsubasaBidiStream, io::Error> {
        let mut inner = self.inner.lock();
        if inner.closed {
            return Err(io::Error::new(
                ErrorKind::NotConnected,
                "stream mux closed",
            ));
        }
        let budget = inner.source_budget();
        if target_addr.len() > u16::MAX as usize
            || STREAM_OPEN_HDR_LEN + 1 + target_addr.len() > budget
        {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                "target address exceeds stream frame payload limit",
            ));
        }
        if inner.next_stream_id > u64::from(u32::MAX) {
            inner.closed = true;
            self.closed_flag.store(true, Ordering::Release);
            let wakers = inner.collect_wake_all();
            drop(inner);
            for w in wakers {
                w.wake();
            }
            self.notify_all_closed();
            return Err(io::Error::new(
                ErrorKind::NotConnected,
                "stream ID space exhausted",
            ));
        }
        let id = inner.next_stream_id as u32;
        inner.next_stream_id += 2;
        inner
            .streams
            .insert(id, StreamState::new_local(id, target_addr.to_string()));
        drop(inner);
        Ok(self.make_bidi(id))
    }

    pub async fn accept_stream(self: &Arc<Self>) -> Result<(TsubasaBidiStream, String), io::Error> {
        loop {
            let notified = self.accept_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            {
                let mut inner = self.inner.lock();
                if let Some((id, addr)) = inner.accept_queue.pop_front() {
                    if let Some(st) = inner.streams.get_mut(&id) {
                        st.accepted = true;
                    }
                    drop(inner);
                    return Ok((self.make_bidi(id), addr));
                }
                if inner.closed {
                    return Err(io::Error::new(
                        ErrorKind::UnexpectedEof,
                        "stream mux closed",
                    ));
                }
            }
            notified.await;
        }
    }

    pub async fn send_datagram(&self, payload: Vec<u8>) -> Result<(), io::Error> {
        loop {
            let notified = self.tx_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            let (wake_all, closed_now) = {
                let mut inner = self.inner.lock();
                if inner.closed {
                    return Err(io::Error::new(
                        ErrorKind::NotConnected,
                        "stream mux closed",
                    ));
                }
                let budget = inner.source_budget();
                if 1 + payload.len() > budget {
                    return Err(io::Error::new(
                        ErrorKind::InvalidInput,
                        "datagram exceeds max payload",
                    ));
                }
                if inner.pending_tx.len() < MAX_PENDING_TX {
                    let mut frame = Vec::with_capacity(1 + payload.len());
                    frame.push(TYPE_DATA);
                    frame.extend_from_slice(&payload);
                    inner.emit_datagram_source(frame);
                    let (wakers, closed_now) = self.drain_tx_locked(&mut inner);
                    drop(inner);
                    for w in wakers {
                        w.wake();
                    }
                    if closed_now {
                        self.notify_all_closed();
                        return Err(io::Error::new(
                            ErrorKind::BrokenPipe,
                            "packet channel closed",
                        ));
                    }
                    return Ok(());
                }
                self.drain_tx_locked(&mut inner)
            };
            for w in wake_all {
                w.wake();
            }
            if closed_now {
                self.notify_all_closed();
                return Err(io::Error::new(ErrorKind::BrokenPipe, "packet channel closed"));
            }
            notified.await;
        }
    }

    pub async fn recv_datagram(&self) -> Result<Vec<u8>, io::Error> {
        loop {
            let notified = self.datagram_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            {
                let mut inner = self.inner.lock();
                if let Some(dg) = inner.datagram_queue.pop_front() {
                    return Ok(dg);
                }
                if inner.closed {
                    return Err(io::Error::new(
                        ErrorKind::UnexpectedEof,
                        "stream mux closed",
                    ));
                }
            }
            notified.await;
        }
    }

    pub fn ingest_frame(&self, plain_frame: &[u8]) {
        let Some(&first) = plain_frame.first() else {
            return;
        };
        let ftype = first & FRAME_TYPE_MASK;
        let mut wake_read = Vec::new();
        let mut wake_write = Vec::new();
        let mut notify_accept = false;
        let mut notify_dg = false;
        let closed_now;

        {
            let mut inner = self.inner.lock();
            if inner.closed {
                return;
            }
            match ftype {
                TYPE_SOURCE | TYPE_REPAIR => {
                    inner.fec_rx_dirty = true;
                    let recovered = inner.fec_dec.ingest_frame(plain_frame);
                    for (_, payload) in recovered {
                        self.dispatch_inner_locked(
                            &mut inner,
                            &payload,
                            &mut wake_read,
                            &mut wake_write,
                            &mut notify_accept,
                            &mut notify_dg,
                        );
                    }
                }
                _ => {
                    self.dispatch_inner_locked(
                        &mut inner,
                        plain_frame,
                        &mut wake_read,
                        &mut wake_write,
                        &mut notify_accept,
                        &mut notify_dg,
                    );
                }
            }
            inner.reap_finished();
            let (tx_wakers, tx_closed) = self.drain_tx_locked(&mut inner);
            wake_write.extend(tx_wakers);
            closed_now = tx_closed;
        }

        for w in wake_read {
            w.wake();
        }
        for w in wake_write {
            w.wake();
        }
        if notify_accept {
            self.accept_notify.notify_waiters();
        }
        if notify_dg {
            self.datagram_notify.notify_waiters();
        }
        if closed_now {
            self.notify_all_closed();
        }
    }

    fn dispatch_inner_locked(
        &self,
        inner: &mut MuxInner,
        frame: &[u8],
        wake_read: &mut Vec<Waker>,
        wake_write: &mut Vec<Waker>,
        notify_accept: &mut bool,
        notify_dg: &mut bool,
    ) {
        let Some(&first) = frame.first() else {
            return;
        };
        match first & FRAME_TYPE_MASK {
            TYPE_STREAM => {
                self.ingest_stream_frame_locked(
                    inner,
                    &frame[1..],
                    wake_read,
                    wake_write,
                    notify_accept,
                );
            }
            TYPE_DATA => {
                if inner.datagram_queue.len() >= MAX_DATAGRAM_QUEUE {
                    inner.datagram_queue.pop_front();
                }
                inner.datagram_queue.push_back(frame[1..].to_vec());
                *notify_dg = true;
            }
            TYPE_NACK => {
                self.ingest_nack_locked(inner, &frame[1..]);
            }
            _ => {
                // Keepalive / probe / KEM frames are handled outside the stream mux.
            }
        }
    }

    fn ingest_stream_frame_locked(
        &self,
        inner: &mut MuxInner,
        mut buf: &[u8],
        wake_read: &mut Vec<Waker>,
        wake_write: &mut Vec<Waker>,
        notify_accept: &mut bool,
    ) {
        while !buf.is_empty() {
            let kind = buf[0];
            buf = &buf[1..];
            match kind {
                ST_OPEN => {
                    if buf.len() < 6 {
                        return;
                    }
                    let id = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]);
                    let addr_len = u16::from_be_bytes([buf[4], buf[5]]) as usize;
                    buf = &buf[6..];
                    if buf.len() < addr_len {
                        return;
                    }
                    let addr = String::from_utf8_lossy(&buf[..addr_len]).into_owned();
                    buf = &buf[addr_len..];

                    if !inner.is_remote_id(id) {
                        continue;
                    }
                    if inner.is_remote_retired(id) {
                        inner.emit_terminal_tally(id, 0, 0);
                        continue;
                    }

                    let mut emit_tally = false;
                    let should_queue = match inner.streams.get_mut(&id) {
                        None => {
                            if !inner.remote_id_in_window(id)
                                || inner.remote_stream_count() >= MAX_CONCURRENT_REMOTE_STREAMS
                                || inner.accept_queue.len() >= MAX_CONCURRENT_REMOTE_STREAMS
                            {
                                continue;
                            }
                            inner.admit_remote_id(id);
                            inner
                                .streams
                                .insert(id, StreamState::new_remote(id, addr.clone(), false));
                            if let Some(st) = inner.streams.get_mut(&id) {
                                st.tally_dirty = true;
                            }
                            emit_tally = true;
                            true
                        }
                        Some(st) if st.pending_open => {
                            if st.reset {
                                false
                            } else if inner.accept_queue.len() >= MAX_CONCURRENT_REMOTE_STREAMS {
                                continue;
                            } else {
                                st.target_addr = addr.clone();
                                st.pending_open = false;
                                st.tally_dirty = true;
                                emit_tally = true;
                                true
                            }
                        }
                        Some(st) => {
                            st.tally_dirty = true;
                            emit_tally = true;
                            false
                        }
                    };
                    if should_queue {
                        inner.accept_queue.push_back((id, addr));
                        *notify_accept = true;
                    }
                    if emit_tally && inner.pending_tx.len() < MAX_CTRL_PENDING_TX {
                        inner.emit_tally_for_stream(id);
                    }
                }
                ST_DATA => {
                    if buf.len() < 15 {
                        return;
                    }
                    let id = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]);
                    let offset = u64::from_be_bytes(buf[4..12].try_into().unwrap());
                    let flags = buf[12];
                    let data_len = u16::from_be_bytes([buf[13], buf[14]]) as usize;
                    buf = &buf[15..];
                    if buf.len() < data_len {
                        return;
                    }
                    let data = &buf[..data_len];
                    buf = &buf[data_len..];

                    if id == 0 {
                        continue;
                    }
                    let end = offset.saturating_add(data_len as u64);
                    if !inner.streams.contains_key(&id) {
                        if !inner.is_remote_id(id) {
                            continue;
                        }
                        if inner.is_remote_retired(id) {
                            if (flags & ST_FLAG_FIN) != 0 {
                                inner.emit_terminal_tally(id, end, TALLY_FLAG_FIN_SEEN);
                            }
                            continue;
                        }
                        if !inner.remote_id_in_window(id)
                            || inner.remote_stream_count() >= MAX_CONCURRENT_REMOTE_STREAMS
                        {
                            continue;
                        }
                        inner.admit_remote_id(id);
                        inner
                            .streams
                            .insert(id, StreamState::new_remote(id, String::new(), true));
                    }

                    let mut should_tally = false;
                    let mut conn_delta = 0u64;
                    let now_opt = inner.effective_now_ms();

                    let st = inner.streams.get_mut(&id).unwrap();
                    if !st.pending_open {
                        st.open_acked = true;
                    }
                    if st.reset || st.recv_dropped {
                        st.highest_recv_offset = st.highest_recv_offset.max(end);
                        conn_delta = st.credit_remaining_conn();
                        should_tally = true;
                    } else if end <= st.recv_max_data {
                        if end > st.recv_contiguous {
                            let trim = if offset < st.recv_contiguous {
                                (st.recv_contiguous - offset) as usize
                            } else {
                                0
                            };
                            let adj_off = offset.saturating_add(trim as u64);
                            st.push_ooo(adj_off, data[trim..].to_vec());
                            if st.drain_contiguous() {
                                if let Some(w) = st.read_waker.take() {
                                    wake_read.push(w);
                                }
                            }
                            let gaps = st.missing_gaps();
                            if let Some(now) = now_opt {
                                for &(gs, _) in &gaps {
                                    st.gap_first_seen.entry(gs).or_insert(now);
                                }
                            }
                            st.prune_gap_maps(&gaps);
                        }
                        st.highest_recv_offset = st.highest_recv_offset.max(end);
                        if (flags & ST_FLAG_FIN) != 0 {
                            st.recv_fin_offset = Some(end);
                            st.tally_dirty = true;
                            if st.fin_reached() {
                                if let Some(w) = st.read_waker.take() {
                                    wake_read.push(w);
                                }
                            }
                        }
                        st.data_since_tally = st.data_since_tally.saturating_add(1);
                        st.tally_dirty = true;
                        if st.data_since_tally >= TALLY_EVERY_N_DATA || (flags & ST_FLAG_FIN) != 0 {
                            should_tally = true;
                        }
                    } else {
                        // Outside advertised receive window; request peer to slow down via tally
                        // and schedule one MAXDATA re-announcement in case prior updates dropped.
                        st.max_data_refresh_left = st.max_data_refresh_left.max(1);
                        should_tally = true;
                    }
                    if conn_delta > 0 {
                        inner.conn_read_offset = inner.conn_read_offset.saturating_add(conn_delta);
                        let now = inner.effective_now_ms();
                        if inner.pending_tx.len() < MAX_CTRL_PENDING_TX {
                            inner.maybe_emit_conn_maxdata(false, now);
                        }
                    }
                    if should_tally && inner.pending_tx.len() < MAX_CTRL_PENDING_TX {
                        inner.emit_tally_for_stream(id);
                    }
                }
                ST_FIN => {
                    if buf.len() < 12 {
                        return;
                    }
                    let id = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]);
                    let final_off = u64::from_be_bytes(buf[4..12].try_into().unwrap());
                    buf = &buf[12..];

                    if id == 0 {
                        continue;
                    }
                    if !inner.streams.contains_key(&id) {
                        if !inner.is_remote_id(id) {
                            continue;
                        }
                        if inner.is_remote_retired(id) {
                            inner.emit_terminal_tally(id, final_off, TALLY_FLAG_FIN_SEEN);
                            continue;
                        }
                        if !inner.remote_id_in_window(id)
                            || inner.remote_stream_count() >= MAX_CONCURRENT_REMOTE_STREAMS
                        {
                            continue;
                        }
                        inner.admit_remote_id(id);
                        inner
                            .streams
                            .insert(id, StreamState::new_remote(id, String::new(), true));
                    }

                    let st = inner.streams.get_mut(&id).unwrap();
                    if !st.pending_open {
                        st.open_acked = true;
                    }
                    st.recv_fin_offset = Some(final_off);
                    st.tally_dirty = true;
                    if st.fin_reached() {
                        if let Some(w) = st.read_waker.take() {
                            wake_read.push(w);
                        }
                    }
                    if inner.pending_tx.len() < MAX_CTRL_PENDING_TX {
                        inner.emit_tally_for_stream(id);
                    }
                }
                ST_RST => {
                    if buf.len() < 5 {
                        return;
                    }
                    let id = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]);
                    buf = &buf[5..];
                    if id == 0 {
                        continue;
                    }
                    let mut remove_unaccepted = false;
                    let mut conn_delta = 0u64;
                    if let Some(st) = inner.streams.get_mut(&id) {
                        st.reset = true;
                        st.pending_open = false;
                        st.open_acked = true;
                        st.fin_acked = true;
                        st.sent_chunks.clear();
                        st.gap_first_seen.clear();
                        st.nack_last_sent.clear();
                        conn_delta = st.credit_remaining_conn();
                        if let Some(w) = st.read_waker.take() {
                            wake_read.push(w);
                        }
                        if let Some(w) = st.write_waker.take() {
                            wake_write.push(w);
                        }
                        if !st.accepted {
                            remove_unaccepted = true;
                        }
                    } else if inner.is_remote_id(id) && inner.remote_id_in_window(id) {
                        inner.admit_remote_id(id);
                    }
                    if conn_delta > 0 {
                        inner.conn_read_offset = inner.conn_read_offset.saturating_add(conn_delta);
                        let now = inner.effective_now_ms();
                        if inner.pending_tx.len() < MAX_CTRL_PENDING_TX {
                            inner.maybe_emit_conn_maxdata(false, now);
                        }
                    }
                    if remove_unaccepted {
                        inner.accept_queue.retain(|&(qid, _)| qid != id);
                        inner.streams.remove(&id);
                        inner.retire_remote_id(id);
                    }
                }
                ST_TALLY => {
                    if buf.len() < 14 {
                        return;
                    }
                    let id = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]);
                    let cum_ack = u64::from_be_bytes(buf[4..12].try_into().unwrap());
                    let flags = buf[12];
                    let sack_count = buf[13] as usize;
                    buf = &buf[14..];
                    if buf.len() < sack_count * 16 {
                        return;
                    }
                    let mut sacks = Vec::with_capacity(sack_count);
                    for _ in 0..sack_count {
                        let s = u64::from_be_bytes(buf[..8].try_into().unwrap());
                        let e = u64::from_be_bytes(buf[8..16].try_into().unwrap());
                        buf = &buf[16..];
                        if e > s {
                            sacks.push((s, e));
                        }
                    }
                    if id == 0 {
                        continue;
                    }
                    let reorder_thresh = inner.reordering_pkt_threshold();
                    let now_opt = inner.effective_now_ms();
                    let rtt_sent_at = inner
                        .streams
                        .get_mut(&id)
                        .and_then(|st| st.apply_tally(cum_ack, flags, &sacks, reorder_thresh));
                    if let (Some(sent_at), Some(now)) = (rtt_sent_at, now_opt) {
                        if now >= sent_at {
                            let next_srtt = inner.observe_rtt_sample(now - sent_at);
                            self.srtt_ms_atomic.store(next_srtt, Ordering::Relaxed);
                        }
                    }
                }
                ST_MAXDATA => {
                    if buf.len() < 12 {
                        return;
                    }
                    let id = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]);
                    let max_off = u64::from_be_bytes(buf[4..12].try_into().unwrap());
                    buf = &buf[12..];
                    if id == 0 {
                        if max_off > inner.conn_send_max_data {
                            inner.conn_send_max_data = max_off;
                            wake_write.extend(inner.collect_write_wakers());
                        }
                    } else if let Some(st) = inner.streams.get_mut(&id) {
                        if max_off > st.send_max_data {
                            st.send_max_data = max_off;
                            if let Some(w) = st.write_waker.take() {
                                wake_write.push(w);
                            }
                        }
                    }
                }
                _ => {
                    return;
                }
            }
        }
    }

    fn ingest_nack_locked(&self, inner: &mut MuxInner, mut buf: &[u8]) {
        if buf.len() < 3 {
            return;
        }
        let loss_permille = u16::from_be_bytes([buf[0], buf[1]]).min(1000);
        let nack_count = buf[2] as usize;
        buf = &buf[3..];

        let loss = (loss_permille as f64) / 1000.0;
        inner.peer_loss_rate = loss;
        self.peer_loss_bits.store(loss.to_bits(), Ordering::Relaxed);
        inner.fec_enc.set_loss_rate(loss);
        if loss >= STREAM_FEC_ENABLE_LOSS {
            inner.stream_fec_active = true;
        } else if loss < STREAM_FEC_DISABLE_LOSS {
            inner.stream_fec_active = false;
        }

        let now_opt = inner.effective_now_ms();
        let now = now_opt.unwrap_or(0);
        let mut avail_data_budget = MAX_PENDING_TX.saturating_sub(inner.pending_tx.len());
        let mut open_retx = Vec::new();
        let mut data_retx: Vec<(u32, u64, Bytes, bool)> = Vec::new();
        let mut trigger_mtu_probe = false;

        for _ in 0..nack_count {
            if buf.len() < 20 {
                break;
            }
            let id = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]);
            let start = u64::from_be_bytes(buf[4..12].try_into().unwrap());
            let end = u64::from_be_bytes(buf[12..20].try_into().unwrap());
            buf = &buf[20..];

            if id == 0 {
                continue;
            }
            if start == 0 && end == 0 {
                open_retx.push(id);
                continue;
            }
            if end <= start || avail_data_budget == 0 {
                continue;
            }
            if let Some(st) = inner.streams.get_mut(&id) {
                let protect = !st.open_acked;
                for (&off, chunk) in &mut st.sent_chunks {
                    if avail_data_budget == 0 || data_retx.len() >= MAX_RETX_PER_TICK {
                        break;
                    }
                    let c_end = off.saturating_add(chunk.data.len() as u64);
                    if c_end <= start || off >= end {
                        continue;
                    }
                    let due = chunk
                        .last_sent_ms
                        .is_none_or(|t| now.saturating_sub(t) >= NACK_RETX_COOLDOWN_MS);
                    if due {
                        // A TYPE_NACK proves the peer is alive; update last_sent_ms for RTO backoff
                        // without incrementing the dead-stream RTO stall counter.
                        chunk.last_sent_ms = now_opt;
                        chunk.nack_retransmits = chunk.nack_retransmits.saturating_add(1);
                        chunk.fast_retx_needed = false;
                        if chunk.nack_retransmits >= 2 && chunk.data.len() >= 140 {
                            trigger_mtu_probe = true;
                        }
                        data_retx.push((id, off, chunk.data.clone(), protect));
                        avail_data_budget = avail_data_budget.saturating_sub(1);
                    }
                }
            }
        }

        if trigger_mtu_probe {
            self.mtu_probe_flag.store(true, Ordering::Release);
        }

        for id in open_retx {
            if inner.pending_tx.len() >= MAX_PENDING_TX {
                break;
            }
            let due = inner.streams.get(&id).is_some_and(|st| {
                st.open_sent
                    && !st.open_acked
                    && !st.reset
                    && st
                        .open_last_sent_ms
                        .is_none_or(|t| now.saturating_sub(t) >= NACK_RETX_COOLDOWN_MS)
            });
            if due {
                inner.retransmit_open(id, now, false);
            }
        }
        for (id, off, data, protect) in data_retx {
            if inner.pending_tx.len() >= MAX_PENDING_TX {
                if let Some(st) = inner.streams.get_mut(&id) {
                    if let Some(chunk) = st.sent_chunks.get_mut(&off) {
                        chunk.last_sent_ms = None;
                    }
                }
                continue;
            }
            let mut frame = Vec::with_capacity(1 + STREAM_DATA_HDR_LEN + data.len());
            frame.push(TYPE_STREAM);
            encode_data(&mut frame, id, off, 0, &data);
            inner.emit_stream_source(frame, protect);
        }
    }

    pub fn tick(&self, now_ms: u64) {
        let mut wake_write = Vec::new();
        let closed_now;

        {
            let mut inner = self.inner.lock();
            if inner.closed {
                return;
            }
            inner.current_now_ms = Some(now_ms);

            // Drain any already-queued packets first to free channel headroom.
            let (w, c) = self.drain_tx_locked(&mut inner);
            wake_write.extend(w);
            if c {
                closed_now = true;
            } else {
                let mut ids: Vec<u32> = inner.streams.keys().copied().collect();
                ids.sort_unstable();
                if !ids.is_empty() {
                    let rot = inner.tick_cursor % ids.len();
                    ids.rotate_left(rot);
                    inner.tick_cursor = inner.tick_cursor.wrapping_add(1);
                }

                // 1. Flush unsent OPEN frames (e.g. server-speaks-first streams).
                let mut unsent_opens = Vec::new();
                let mut retx_opens = Vec::new();
                let mut retx_fins = Vec::new();
                let mut retx_chunks: Vec<(u32, u64, Bytes, bool)> = Vec::new();
                let mut timed_out_streams = Vec::new();
                let mut dirty_tallies = Vec::new();
                let mut nack_ranges: Vec<(u32, u64, u64)> = Vec::new();
                let mut wake_read = Vec::new();
                let mut trigger_mtu_probe = false;
                let pending_len = inner.pending_tx.len();
                let can_send_data = pending_len < MAX_PENDING_TX;
                let can_send_ctrl = pending_len < MAX_CTRL_PENDING_TX;
                let base_rto = inner.base_rto_ms();
                let reorder_thresh = inner.reordering_pkt_threshold();
                let approx_pkt_bytes =
                    (inner.source_budget().saturating_sub(1 + STREAM_DATA_HDR_LEN)).max(64) as u64;
                let eff_rttvar = if inner.has_rtt_sample {
                    inner.rttvar_ms
                } else {
                    15.0
                };
                let reorder_delay_ms = (eff_rttvar.ceil() as u64).max(4);
                let tail_delay_ms = ((eff_rttvar * 2.0).ceil() as u64).max(NACK_DELAY_MS);

                let calc_rto =
                    |retransmits: u32| -> u64 { MuxInner::scale_rto(base_rto, retransmits) };

                for id in &ids {
                    let Some(st) = inner.streams.get_mut(id) else {
                        continue;
                    };
                    if !st.reset {
                        let open_expired = st.open_sent
                            && !st.open_acked
                            && st.open_retransmits >= MAX_STREAM_RETX;
                        let fin_expired = st.fin_sent
                            && !st.fin_acked
                            && st.fin_retransmits >= MAX_STREAM_RETX;
                        // Only head-of-line unACKed stall (with zero cumulative ACK progress)
                        // counts towards dead-stream termination.
                        let chunk_expired = st
                            .sent_chunks
                            .first_key_value()
                            .is_some_and(|(_, c)| c.retransmits >= MAX_STREAM_RETX);
                        if open_expired || fin_expired || chunk_expired {
                            timed_out_streams.push(*id);
                            continue;
                        }
                    }
                    if can_send_data {
                        if !st.open_sent && !st.reset {
                            unsent_opens.push(*id);
                        } else if st.open_sent && !st.open_acked && !st.reset {
                            if st.open_first_sent_ms.is_none() {
                                st.open_first_sent_ms = Some(now_ms);
                            }
                            match st.open_last_sent_ms {
                                None => st.open_last_sent_ms = Some(now_ms),
                                Some(last) => {
                                    let rto = calc_rto(st.open_retransmits);
                                    if now_ms.saturating_sub(last) >= rto {
                                        retx_opens.push(*id);
                                        if st.open_retransmits >= 1 {
                                            trigger_mtu_probe = true;
                                        }
                                    }
                                }
                            }
                        }
                    }

                    // Initialize timestamps on chunks first written before any tick().
                    let protect = !st.open_acked;
                    let mut chunk_candidates = Vec::new();
                    for (&off, chunk) in &mut st.sent_chunks {
                        if chunk.first_sent_ms.is_none() {
                            chunk.first_sent_ms = Some(now_ms);
                        }
                        if chunk.fast_retx_needed && can_send_data {
                            chunk_candidates.push((off, false));
                            continue;
                        }
                        match chunk.last_sent_ms {
                            None => chunk.last_sent_ms = Some(now_ms),
                            Some(last) => {
                                if can_send_data {
                                    let rto = calc_rto(chunk.retransmits);
                                    if now_ms.saturating_sub(last) >= rto {
                                        chunk_candidates.push((off, true));
                                    }
                                }
                            }
                        }
                    }
                    for (off, is_rto) in chunk_candidates {
                        if retx_chunks.len() >= MAX_RETX_PER_TICK
                            || pending_len + retx_chunks.len() >= MAX_PENDING_TX
                        {
                            break;
                        }
                        if let Some(chunk) = st.sent_chunks.get_mut(&off) {
                            chunk.last_sent_ms = Some(now_ms);
                            chunk.fast_retx_needed = false;
                            if is_rto {
                                chunk.retransmits = chunk.retransmits.saturating_add(1);
                                if chunk.retransmits >= 2 && chunk.data.len() >= 140 {
                                    trigger_mtu_probe = true;
                                }
                            } else {
                                chunk.nack_retransmits = chunk.nack_retransmits.saturating_add(1);
                            }
                            retx_chunks.push((*id, off, chunk.data.clone(), protect));
                        }
                    }

                    if let Some(fin_off) = st.fin_offset {
                        if st.fin_sent && !st.fin_acked && !st.reset {
                            match st.fin_last_sent_ms {
                                None => st.fin_last_sent_ms = Some(now_ms),
                                Some(last) => {
                                    if can_send_data {
                                        let rto = calc_rto(st.fin_retransmits);
                                        if now_ms.saturating_sub(last) >= rto {
                                            retx_fins.push((*id, fin_off));
                                        }
                                    }
                                }
                            }
                        }
                    }

                    if st.tally_dirty {
                        dirty_tallies.push(*id);
                    }

                    if st.pending_open && !st.reset {
                        let due = st
                            .open_nack_last_sent_ms
                            .is_none_or(|t| now_ms.saturating_sub(t) >= NACK_COOLDOWN_MS);
                        if due && can_send_ctrl {
                            st.open_nack_last_sent_ms = Some(now_ms);
                            nack_ranges.push((*id, 0, 0));
                        }
                    }

                    let gaps = st.missing_gaps();
                    st.prune_gap_maps(&gaps);
                    for (gs, ge) in gaps {
                        let first_seen = *st.gap_first_seen.entry(gs).or_insert(now_ms);
                        let elapsed = now_ms.saturating_sub(first_seen);
                        let ooo_above = st.ooo_chunks.range(ge..).count();
                        let bytes_above = st.highest_recv_offset.saturating_sub(ge);
                        let pkts_above = ooo_above.max((bytes_above / approx_pkt_bytes) as usize);
                        let ready = (pkts_above >= reorder_thresh && elapsed >= reorder_delay_ms)
                            || elapsed >= tail_delay_ms;
                        if ready && can_send_ctrl {
                            let due = st
                                .nack_last_sent
                                .get(&gs)
                                .is_none_or(|&t| now_ms.saturating_sub(t) >= NACK_COOLDOWN_MS);
                            if due {
                                st.nack_last_sent.insert(gs, now_ms);
                                nack_ranges.push((*id, gs, ge));
                            }
                        }
                    }
                }

                if trigger_mtu_probe {
                    self.mtu_probe_flag.store(true, Ordering::Release);
                }

                for id in timed_out_streams {
                    let mut conn_delta = 0u64;
                    let mut remove_unaccepted = false;
                    if let Some(st) = inner.streams.get_mut(&id) {
                        st.reset = true;
                        st.pending_open = false;
                        st.open_acked = true;
                        st.fin_acked = true;
                        st.sent_chunks.clear();
                        st.gap_first_seen.clear();
                        st.nack_last_sent.clear();
                        conn_delta = st.credit_remaining_conn();
                        if let Some(w) = st.read_waker.take() {
                            wake_read.push(w);
                        }
                        if let Some(w) = st.write_waker.take() {
                            wake_write.push(w);
                        }
                        if !st.accepted {
                            remove_unaccepted = true;
                        }
                    }
                    if conn_delta > 0 {
                        inner.conn_read_offset = inner.conn_read_offset.saturating_add(conn_delta);
                        if inner.pending_tx.len() < MAX_CTRL_PENDING_TX {
                            inner.maybe_emit_conn_maxdata(false, Some(now_ms));
                        }
                    }
                    if remove_unaccepted {
                        inner.accept_queue.retain(|&(qid, _)| qid != id);
                        inner.streams.remove(&id);
                        inner.retire_remote_id(id);
                    }
                    if inner.pending_tx.len() < MAX_CTRL_PENDING_TX {
                        let mut frame = Vec::with_capacity(1 + STREAM_RST_LEN);
                        frame.push(TYPE_STREAM);
                        encode_rst(&mut frame, id, 2);
                        inner.emit_control_frame(frame);
                    }
                }

                for id in unsent_opens {
                    if inner.pending_tx.len() >= MAX_PENDING_TX {
                        break;
                    }
                    inner.flush_stream_open(id);
                }
                for id in retx_opens {
                    if inner.pending_tx.len() >= MAX_PENDING_TX {
                        break;
                    }
                    inner.retransmit_open(id, now_ms, true);
                }
                for (id, off, data, protect) in retx_chunks {
                    if inner.pending_tx.len() >= MAX_PENDING_TX {
                        if let Some(st) = inner.streams.get_mut(&id) {
                            if let Some(chunk) = st.sent_chunks.get_mut(&off) {
                                chunk.last_sent_ms = None;
                                chunk.retransmits = chunk.retransmits.saturating_sub(1);
                            }
                        }
                        continue;
                    }
                    let mut frame = Vec::with_capacity(1 + STREAM_DATA_HDR_LEN + data.len());
                    frame.push(TYPE_STREAM);
                    encode_data(&mut frame, id, off, 0, &data);
                    inner.emit_stream_source(frame, protect);
                }
                for (id, fin_off) in retx_fins {
                    if inner.pending_tx.len() >= MAX_PENDING_TX {
                        break;
                    }
                    inner.retransmit_fin(id, fin_off, now_ms);
                }
                for id in dirty_tallies {
                    if inner.pending_tx.len() >= MAX_CTRL_PENDING_TX {
                        break;
                    }
                    inner.emit_tally_for_stream(id);
                }

                if inner.pending_tx.len() < MAX_CTRL_PENDING_TX {
                    inner.maybe_emit_conn_maxdata(true, Some(now_ms));
                    for id in ids {
                        if inner.pending_tx.len() >= MAX_CTRL_PENDING_TX {
                            break;
                        }
                        inner.maybe_emit_stream_maxdata(id, true, Some(now_ms));
                    }
                }

                let send_loss_report = inner.fec_rx_dirty
                    && inner
                        .last_loss_report_ms
                        .is_none_or(|last| now_ms.saturating_sub(last) >= LOSS_REPORT_INTERVAL_MS);
                if (!nack_ranges.is_empty() || send_loss_report)
                    && inner.pending_tx.len() < MAX_CTRL_PENDING_TX
                {
                    inner.last_loss_report_ms = Some(now_ms);
                    inner.fec_rx_dirty = false;
                    let loss = inner.fec_dec.observed_loss_rate();
                    let loss_permille = (loss * 1000.0).round().clamp(0.0, 1000.0) as u16;
                    let max_nacks = inner
                        .max_payload
                        .saturating_sub(4)
                        .checked_div(20)
                        .unwrap_or(0)
                        .min(nack_ranges.len());
                    let mut frame = Vec::with_capacity(4 + max_nacks * 20);
                    frame.push(TYPE_NACK);
                    frame.extend_from_slice(&loss_permille.to_be_bytes());
                    frame.push(max_nacks as u8);
                    for (id, s, e) in nack_ranges.into_iter().take(max_nacks) {
                        frame.extend_from_slice(&id.to_be_bytes());
                        frame.extend_from_slice(&s.to_be_bytes());
                        frame.extend_from_slice(&e.to_be_bytes());
                    }
                    inner.emit_control_frame(frame);
                }

                // Flush trailing FEC repairs so short flights and final chunks get protection.
                if inner.pending_tx.len() < MAX_PENDING_TX {
                    let tail_repairs = inner.fec_enc.flush_repairs();
                    for r in tail_repairs {
                        if inner.pending_tx.len() >= MAX_PENDING_TX {
                            break;
                        }
                        inner.pending_tx.push_back(r);
                    }
                }

                inner.reap_finished();
                let (w2, c2) = self.drain_tx_locked(&mut inner);
                wake_write.extend(w2);
                wake_write.extend(wake_read);
                closed_now = c2;
            }
        }

        for w in wake_write {
            w.wake();
        }
        if closed_now {
            self.notify_all_closed();
        }
    }

    pub fn close(&self) {
        let wakers = {
            let mut inner = self.inner.lock();
            inner.closed = true;
            self.closed_flag.store(true, Ordering::Release);
            inner.collect_wake_all()
        };
        for w in wakers {
            w.wake();
        }
        self.accept_notify.notify_waiters();
        self.datagram_notify.notify_waiters();
        self.tx_notify.notify_waiters();
    }

    pub fn is_closed(&self) -> bool {
        self.closed_flag.load(Ordering::Acquire)
    }

    pub fn active_stream_count(&self) -> usize {
        self.inner.lock().streams.len()
    }

    pub fn set_max_payload(&self, max_payload: usize) {
        self.inner.lock().max_payload = max_payload.clamp(MIN_MAX_PAYLOAD, MAX_MUX_PAYLOAD);
    }

    pub fn set_fec_enabled(&self, enabled: bool) {
        let mut inner = self.inner.lock();
        inner.fec_enabled = enabled;
        inner.fec_enc.set_enabled(enabled);
    }

    pub fn peer_loss_rate(&self) -> f64 {
        f64::from_bits(self.peer_loss_bits.load(Ordering::Relaxed))
    }

    #[inline]
    pub fn flush_pending_tx(&self) {
        if !self.has_pending_tx.load(Ordering::Acquire) {
            return;
        }
        let (wakers, closed_now) = {
            let mut inner = self.inner.lock();
            self.drain_tx_locked(&mut inner)
        };
        for w in wakers {
            w.wake();
        }
        if closed_now {
            self.notify_all_closed();
        }
    }

    fn make_bidi(self: &Arc<Self>, id: u32) -> TsubasaBidiStream {
        TsubasaBidiStream {
            recv: TsubasaRecvStream {
                mux: self.clone(),
                id,
                dropped: false,
            },
            send: TsubasaSendStream {
                mux: self.clone(),
                id,
                dropped: false,
            },
        }
    }

    fn drain_tx_locked(&self, inner: &mut MuxInner) -> (Vec<Waker>, bool) {
        let prev_len = inner.pending_tx.len();
        let mut closed_now = false;
        while let Some(pkt) = inner.pending_tx.pop_front() {
            match self.pkt_tx.try_send(pkt) {
                Ok(()) => {}
                Err(mpsc::error::TrySendError::Full(pkt)) => {
                    inner.pending_tx.push_front(pkt);
                    break;
                }
                Err(mpsc::error::TrySendError::Closed(_)) => {
                    inner.closed = true;
                    self.closed_flag.store(true, Ordering::Release);
                    closed_now = true;
                    break;
                }
            }
        }
        self.has_pending_tx
            .store(!inner.pending_tx.is_empty(), Ordering::Release);
        if closed_now {
            return (inner.collect_wake_all(), true);
        }
        if prev_len >= MAX_PENDING_TX && inner.pending_tx.len() < MAX_PENDING_TX {
            self.tx_notify.notify_waiters();
            return (inner.collect_write_wakers(), false);
        }
        if inner.pending_tx.len() < MAX_PENDING_TX {
            self.tx_notify.notify_waiters();
        }
        (Vec::new(), false)
    }

    fn notify_all_closed(&self) {
        self.accept_notify.notify_waiters();
        self.datagram_notify.notify_waiters();
        self.tx_notify.notify_waiters();
    }

    fn poll_read_stream(
        &self,
        id: u32,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let (result, wakers, closed_now) = {
            let mut inner = self.inner.lock();
            if inner.closed {
                return Poll::Ready(Err(io::Error::new(
                    ErrorKind::UnexpectedEof,
                    "stream mux closed",
                )));
            }

            // Server-speaks-first safety: reading before any write immediately flushes OPEN.
            let needs_open_flush = inner
                .streams
                .get(&id)
                .is_some_and(|st| !st.open_sent && !st.reset);
            if needs_open_flush {
                inner.flush_stream_open(id);
            }

            let mut conn_credit_bytes = 0u64;
            let poll_res;
            let mut check_maxdata = false;

            if let Some(st) = inner.streams.get_mut(&id) {
                if !st.read_ready_is_empty() {
                    let _ = st.read_into(buf);
                    conn_credit_bytes = st.read_offset.saturating_sub(st.credited_conn_offset);
                    st.credited_conn_offset = st.credited_conn_offset.max(st.read_offset);
                    check_maxdata = true;
                    poll_res = Poll::Ready(Ok(()));
                } else if st.reset {
                    poll_res = Poll::Ready(Err(io::Error::new(
                        ErrorKind::ConnectionReset,
                        "stream reset by peer",
                    )));
                } else if st.fin_reached() {
                    poll_res = Poll::Ready(Ok(()));
                } else {
                    st.read_waker = Some(cx.waker().clone());
                    poll_res = Poll::Pending;
                }
            } else {
                poll_res = Poll::Ready(Ok(()));
            }

            if conn_credit_bytes > 0 {
                inner.conn_read_offset = inner.conn_read_offset.saturating_add(conn_credit_bytes);
            }
            if check_maxdata {
                let now = inner.effective_now_ms();
                inner.maybe_emit_stream_maxdata(id, false, now);
                inner.maybe_emit_conn_maxdata(false, now);
            }
            let (wakers, closed_now) = self.drain_tx_locked(&mut inner);
            (poll_res, wakers, closed_now)
        };

        for w in wakers {
            w.wake();
        }
        if closed_now {
            self.notify_all_closed();
        }
        result
    }

    fn poll_write_stream(
        &self,
        id: u32,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }

        let (result, wakers, closed_now) = {
            let mut inner = self.inner.lock();
            if inner.closed {
                return Poll::Ready(Err(io::Error::new(
                    ErrorKind::BrokenPipe,
                    "stream mux closed",
                )));
            }
            let (mut wakers, mut closed_now) = self.drain_tx_locked(&mut inner);
            let poll_res = if closed_now {
                Poll::Ready(Err(io::Error::new(
                    ErrorKind::BrokenPipe,
                    "packet channel closed",
                )))
            } else if inner.pending_tx.len() >= MAX_PENDING_TX {
                if let Some(st) = inner.streams.get_mut(&id) {
                    st.write_waker = Some(cx.waker().clone());
                }
                Poll::Pending
            } else {
                let budget = inner.source_budget();
                let now_ms = inner.effective_now_ms();
                let conn_avail = inner
                    .conn_send_max_data
                    .saturating_sub(inner.conn_sent_offset);

                let outcome = {
                    let Some(st) = inner.streams.get_mut(&id) else {
                        return {
                            drop(inner);
                            for w in wakers {
                                w.wake();
                            }
                            Poll::Ready(Err(io::Error::new(
                                ErrorKind::BrokenPipe,
                                "stream closed",
                            )))
                        };
                    };
                    if st.reset {
                        Err(Poll::Ready(Err(io::Error::new(
                            ErrorKind::ConnectionReset,
                            "stream reset by peer",
                        ))))
                    } else if st.local_fin_sent {
                        Err(Poll::Ready(Err(io::Error::new(
                            ErrorKind::BrokenPipe,
                            "stream write half closed",
                        ))))
                    } else {
                        let stream_avail = st.send_max_data.saturating_sub(st.next_write_offset);
                        let avail = stream_avail.min(conn_avail);
                        if avail == 0 {
                            st.write_waker = Some(cx.waker().clone());
                            Err(Poll::Pending)
                        } else {
                            let open_cost = if !st.open_sent {
                                STREAM_OPEN_HDR_LEN + st.target_addr.len()
                            } else {
                                0
                            };
                            let fixed = 1 + open_cost + STREAM_DATA_HDR_LEN;
                            if fixed >= budget {
                                // Address + data header won't fit together; flush OPEN separately first.
                                Ok((true, 0usize, None, false))
                            } else {
                                let take = buf.len().min(avail as usize).min(budget - fixed);
                                let off = st.next_write_offset;
                                st.next_write_offset =
                                    st.next_write_offset.saturating_add(take as u64);

                                let mut frame = Vec::with_capacity(fixed + take);
                                frame.push(TYPE_STREAM);
                                let protect = !st.open_acked;
                                if !st.open_sent {
                                    st.open_sent = true;
                                    st.open_first_sent_ms = now_ms;
                                    st.open_last_sent_ms = now_ms;
                                    encode_open(&mut frame, st.id, &st.target_addr);
                                }
                                encode_data(&mut frame, st.id, off, 0, &buf[..take]);
                                st.sent_chunks.insert(
                                    off,
                                    SentChunk {
                                        data: Bytes::copy_from_slice(&buf[..take]),
                                        first_sent_ms: now_ms,
                                        last_sent_ms: now_ms,
                                        retransmits: 0,
                                        nack_retransmits: 0,
                                        fast_retx_needed: false,
                                    },
                                );
                                Ok((false, take, Some(frame), protect))
                            }
                        }
                    }
                };

                match outcome {
                    Err(early_poll) => early_poll,
                    Ok((true, _, _, _)) => {
                        inner.flush_stream_open(id);
                        let (w1, c1) = self.drain_tx_locked(&mut inner);
                        wakers.extend(w1);
                        closed_now = c1;
                        if c1 {
                            Poll::Ready(Err(io::Error::new(
                                ErrorKind::BrokenPipe,
                                "packet channel closed",
                            )))
                        } else {
                            cx.waker().wake_by_ref();
                            Poll::Pending
                        }
                    }
                    Ok((false, wrote, frame_to_emit, protect)) => {
                        inner.conn_sent_offset = inner.conn_sent_offset.saturating_add(wrote as u64);
                        if let Some(frame) = frame_to_emit {
                            inner.emit_stream_source(frame, protect);
                        }
                        let (w1, c1) = self.drain_tx_locked(&mut inner);
                        wakers.extend(w1);
                        closed_now = c1;
                        if c1 {
                            Poll::Ready(Err(io::Error::new(
                                ErrorKind::BrokenPipe,
                                "packet channel closed",
                            )))
                        } else {
                            Poll::Ready(Ok(wrote))
                        }
                    }
                }
            };
            (poll_res, wakers, closed_now)
        };

        for w in wakers {
            w.wake();
        }
        if closed_now {
            self.notify_all_closed();
        }
        result
    }

    fn poll_flush_stream(&self) -> Poll<io::Result<()>> {
        let (wakers, closed_now) = {
            let mut inner = self.inner.lock();
            if inner.closed {
                return Poll::Ready(Err(io::Error::new(
                    ErrorKind::BrokenPipe,
                    "stream mux closed",
                )));
            }
            let tail = inner.fec_enc.flush_repairs();
            for r in tail {
                inner.pending_tx.push_back(r);
            }
            self.drain_tx_locked(&mut inner)
        };
        for w in wakers {
            w.wake();
        }
        if closed_now {
            self.notify_all_closed();
            return Poll::Ready(Err(io::Error::new(
                ErrorKind::BrokenPipe,
                "packet channel closed",
            )));
        }
        Poll::Ready(Ok(()))
    }

    fn shutdown_stream_locked(&self, inner: &mut MuxInner, id: u32) {
        let now = inner.effective_now_ms();
        let (frame, protect) = {
            let Some(st) = inner.streams.get_mut(&id) else {
                return;
            };
            if st.local_fin_sent || st.reset {
                return;
            }
            let fin_off = st.next_write_offset;
            st.local_fin_sent = true;
            st.fin_offset = Some(fin_off);
            st.fin_sent = true;
            st.fin_last_sent_ms = now;
            let protect = !st.open_acked;

            let open_cost = if !st.open_sent {
                STREAM_OPEN_HDR_LEN + st.target_addr.len()
            } else {
                0
            };
            let mut frame = Vec::with_capacity(1 + open_cost + STREAM_FIN_LEN);
            frame.push(TYPE_STREAM);
            if !st.open_sent {
                st.open_sent = true;
                st.open_first_sent_ms = now;
                st.open_last_sent_ms = now;
                encode_open(&mut frame, st.id, &st.target_addr);
            }
            encode_fin(&mut frame, st.id, fin_off);
            (frame, protect)
        };
        inner.emit_stream_source(frame, protect);
        let tail = inner.fec_enc.flush_repairs();
        for r in tail {
            inner.pending_tx.push_back(r);
        }
    }

    fn poll_shutdown_stream(&self, id: u32) -> Poll<io::Result<()>> {
        let (wakers, closed_now) = {
            let mut inner = self.inner.lock();
            if inner.closed {
                return Poll::Ready(Ok(()));
            }
            self.shutdown_stream_locked(&mut inner, id);
            self.drain_tx_locked(&mut inner)
        };
        for w in wakers {
            w.wake();
        }
        if closed_now {
            self.notify_all_closed();
        }
        Poll::Ready(Ok(()))
    }

    fn drop_recv_half(&self, id: u32) {
        let (wakers, closed_now) = {
            let mut inner = self.inner.lock();
            let mut conn_delta = 0u64;
            if let Some(st) = inner.streams.get_mut(&id) {
                st.recv_dropped = true;
                st.read_waker = None;
                st.read_ready.clear();
                st.ooo_chunks.clear();
                conn_delta = st.credit_remaining_conn();
            }
            if conn_delta > 0 {
                inner.conn_read_offset = inner.conn_read_offset.saturating_add(conn_delta);
                let now = inner.effective_now_ms();
                if inner.pending_tx.len() < MAX_CTRL_PENDING_TX {
                    inner.maybe_emit_conn_maxdata(false, now);
                }
            }
            inner.reap_finished();
            self.drain_tx_locked(&mut inner)
        };
        for w in wakers {
            w.wake();
        }
        if closed_now {
            self.notify_all_closed();
        }
    }

    fn drop_send_half(&self, id: u32) {
        let (wakers, closed_now) = {
            let mut inner = self.inner.lock();
            if !inner.closed {
                self.shutdown_stream_locked(&mut inner, id);
            }
            if let Some(st) = inner.streams.get_mut(&id) {
                st.send_dropped = true;
                st.write_waker = None;
            }
            inner.reap_finished();
            self.drain_tx_locked(&mut inner)
        };
        for w in wakers {
            w.wake();
        }
        if closed_now {
            self.notify_all_closed();
        }
    }
}

pub struct TsubasaRecvStream {
    mux: Arc<TsubasaStreamMux>,
    id: u32,
    dropped: bool,
}

impl Drop for TsubasaRecvStream {
    fn drop(&mut self) {
        if !self.dropped {
            self.dropped = true;
            self.mux.drop_recv_half(self.id);
        }
    }
}

pub struct TsubasaSendStream {
    mux: Arc<TsubasaStreamMux>,
    id: u32,
    dropped: bool,
}

impl Drop for TsubasaSendStream {
    fn drop(&mut self) {
        if !self.dropped {
            self.dropped = true;
            self.mux.drop_send_half(self.id);
        }
    }
}

pub struct TsubasaBidiStream {
    recv: TsubasaRecvStream,
    send: TsubasaSendStream,
}

impl TsubasaBidiStream {
    pub fn id(&self) -> u32 {
        self.recv.id
    }

    pub fn into_split(self) -> (TsubasaRecvStream, TsubasaSendStream) {
        (self.recv, self.send)
    }

    pub fn reset(&self) {
        let (wakers, closed_now) = {
            let mut inner = self.recv.mux.inner.lock();
            let mut emit = None;
            let mut delta = 0u64;
            if let Some(st) = inner.streams.get_mut(&self.recv.id) {
                if !st.reset {
                    st.reset = true;
                    st.fin_acked = true;
                    st.sent_chunks.clear();
                    delta = st.credit_remaining_conn();
                    let mut frame = Vec::with_capacity(1 + STREAM_RST_LEN);
                    frame.push(TYPE_STREAM);
                    encode_rst(&mut frame, st.id, 1);
                    emit = Some(frame);
                }
            }
            if delta > 0 {
                inner.conn_read_offset = inner.conn_read_offset.saturating_add(delta);
                let now = inner.effective_now_ms();
                if inner.pending_tx.len() < MAX_CTRL_PENDING_TX {
                    inner.maybe_emit_conn_maxdata(false, now);
                }
            }
            if let Some(frame) = emit {
                inner.emit_stream_source(frame, true);
            }
            self.recv.mux.drain_tx_locked(&mut inner)
        };
        for w in wakers {
            w.wake();
        }
        if closed_now {
            self.recv.mux.notify_all_closed();
        }
    }
}

impl AsyncRead for TsubasaRecvStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        self.mux.poll_read_stream(self.id, cx, buf)
    }
}

impl AsyncWrite for TsubasaSendStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.mux.poll_write_stream(self.id, cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.mux.poll_flush_stream()
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.mux.poll_shutdown_stream(self.id)
    }
}

impl AsyncRead for TsubasaBidiStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        self.recv.mux.poll_read_stream(self.recv.id, cx, buf)
    }
}

impl AsyncWrite for TsubasaBidiStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.send.mux.poll_write_stream(self.send.id, cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.send.mux.poll_flush_stream()
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.send.mux.poll_shutdown_stream(self.send.id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tunnel::split_box_stream;
    use sha2::{Digest, Sha256};
    use std::cmp::Reverse;
    use std::collections::BinaryHeap;
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn make_pseudo_random(len: usize, seed: u64) -> Vec<u8> {
        let mut s = seed;
        let mut out = vec![0u8; len];
        for b in out.iter_mut() {
            s ^= s << 13;
            s ^= s >> 7;
            s ^= s << 17;
            *b = (s & 0xff) as u8;
        }
        out
    }

    /// Deterministic lossy + reordering forwarder:
    /// - Drops 20% of packets overall, including deterministic 3-packet bursts.
    /// - Reorders surviving packets uniformly across `0..=25ms`.
    fn spawn_lossy_link(
        mut rx: mpsc::Receiver<Vec<u8>>,
        peer: Arc<TsubasaStreamMux>,
        seed: u64,
    ) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            let mut rng = seed;
            let mut pkt_idx: u64 = 0;
            let mut burst_drop_remaining: u8 = 0;
            let mut in_flight: BinaryHeap<Reverse<(tokio::time::Instant, u64, Vec<u8>)>> =
                BinaryHeap::new();
            let mut seq_tie: u64 = 0;
            let mut closed = false;

            loop {
                let next_due = in_flight.peek().map(|Reverse((at, _, _))| *at);
                tokio::select! {
                    maybe_pkt = rx.recv(), if !closed => {
                        match maybe_pkt {
                            Some(pkt) => {
                                pkt_idx += 1;
                                rng = rng.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
                                let drop_pkt = if burst_drop_remaining > 0 {
                                    burst_drop_remaining -= 1;
                                    true
                                } else if pkt_idx % 25 == 5 {
                                    // 3 consecutive dropped packets every 25 packets (12%).
                                    burst_drop_remaining = 2;
                                    true
                                } else {
                                    // Plus ~9.1% single random drops -> ~20% total loss.
                                    ((rng >> 32) % 1000) < 91
                                };
                                if drop_pkt {
                                    continue;
                                }
                                let delay_ms = (rng >> 48) % 26;
                                seq_tie += 1;
                                let due = tokio::time::Instant::now() + Duration::from_millis(delay_ms);
                                in_flight.push(Reverse((due, seq_tie, pkt)));
                            }
                            None => {
                                closed = true;
                                if in_flight.is_empty() {
                                    break;
                                }
                            }
                        }
                    }
                    _ = async {
                        if let Some(at) = next_due {
                            tokio::time::sleep_until(at).await;
                        } else {
                            std::future::pending::<()>().await;
                        }
                    } => {
                        let now = tokio::time::Instant::now();
                        while let Some(Reverse((at, _, _))) = in_flight.peek() {
                            if *at <= now {
                                let Reverse((_, _, pkt)) = in_flight.pop().unwrap();
                                peer.ingest_frame(&pkt);
                            } else {
                                break;
                            }
                        }
                        if closed && in_flight.is_empty() {
                            break;
                        }
                    }
                }
            }
        })
    }

    fn spawn_ticker(mux: Arc<TsubasaStreamMux>) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            let start = tokio::time::Instant::now();
            let mut interval = tokio::time::interval(Duration::from_millis(10));
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                interval.tick().await;
                if mux.is_closed() {
                    break;
                }
                mux.tick(start.elapsed().as_millis() as u64);
            }
        })
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn symmetric_0rtt_streams_and_1mib_transfer_under_20pct_loss() {
        let (c_tx, c_rx) = mpsc::channel(512);
        let (s_tx, s_rx) = mpsc::channel(512);

        let client = TsubasaStreamMux::new(true, c_tx, 1200);
        let server = TsubasaStreamMux::new(false, s_tx, 1200);

        let c2s = spawn_lossy_link(c_rx, server.clone(), 0x1111_2222_3333_4444);
        let s2c = spawn_lossy_link(s_rx, client.clone(), 0xAAAA_BBBB_CCCC_DDDD);
        let c_tick = spawn_ticker(client.clone());
        let s_tick = spawn_ticker(server.clone());

        // Client opens odd stream 1 and server opens even stream 2 simultaneously.
        let mut c_s1 = client.open_stream("127.0.0.1:1").await.unwrap();
        let s_s2 = server.open_stream("127.0.0.1:8080").await.unwrap();
        assert_eq!(c_s1.id(), 1);
        assert_eq!(s_s2.id(), 2);

        // Client writes first on stream 1 (0-RTT coalescing OPEN + DATA).
        c_s1.write_all(b"ctrl-hello").await.unwrap();

        let (mut s_s1, s_s1_addr) =
            tokio::time::timeout(Duration::from_secs(5), server.accept_stream())
                .await
                .expect("server accept stream 1 timed out")
                .unwrap();
        let (c_s2, c_s2_addr) =
            tokio::time::timeout(Duration::from_secs(5), client.accept_stream())
                .await
                .expect("client accept stream 2 timed out")
                .unwrap();
        assert_eq!(s_s1.id(), 1);
        assert_eq!(s_s1_addr, "127.0.0.1:1");
        assert_eq!(c_s2.id(), 2);
        assert_eq!(c_s2_addr, "127.0.0.1:8080");

        let mut hello = [0u8; 10];
        tokio::time::timeout(Duration::from_secs(5), s_s1.read_exact(&mut hello))
            .await
            .expect("read ctrl-hello timed out")
            .unwrap();
        assert_eq!(&hello, b"ctrl-hello");

        // Verify split_box_stream takes the zero-lock TsubasaBidiStream fast path.
        let (mut c_s2_r, mut c_s2_w) = split_box_stream(Box::new(c_s2));
        let (mut s_s2_r, mut s_s2_w) = s_s2.into_split();

        let payload_c2s = make_pseudo_random(1024 * 1024, 0xDEAD_BEEF_1234_5678);
        let payload_s2c = make_pseudo_random(1024 * 1024, 0xCAFE_BABE_8765_4321);
        let hash_c2s: [u8; 32] = Sha256::digest(&payload_c2s).into();
        let hash_s2c: [u8; 32] = Sha256::digest(&payload_s2c).into();

        let payload_c2s_clone = payload_c2s.clone();
        let payload_s2c_clone = payload_s2c.clone();

        let res = tokio::time::timeout(Duration::from_secs(30), async move {
            let cw = tokio::spawn(async move {
                c_s2_w.write_all(&payload_c2s_clone).await.unwrap();
                c_s2_w.shutdown().await.unwrap();
            });
            let sw = tokio::spawn(async move {
                s_s2_w.write_all(&payload_s2c_clone).await.unwrap();
                s_s2_w.shutdown().await.unwrap();
            });
            let cr = tokio::spawn(async move {
                let mut got = Vec::with_capacity(1024 * 1024);
                c_s2_r.read_to_end(&mut got).await.unwrap();
                got
            });
            let sr = tokio::spawn(async move {
                let mut got = Vec::with_capacity(1024 * 1024);
                s_s2_r.read_to_end(&mut got).await.unwrap();
                got
            });
            cw.await.unwrap();
            sw.await.unwrap();
            (cr.await.unwrap(), sr.await.unwrap())
        })
        .await
        .expect("1 MiB bidirectional transfer timed out under 20% loss");

        let got_s2c_hash: [u8; 32] = Sha256::digest(&res.0).into();
        let got_c2s_hash: [u8; 32] = Sha256::digest(&res.1).into();
        assert_eq!(res.0.len(), 1024 * 1024);
        assert_eq!(res.1.len(), 1024 * 1024);
        assert_eq!(got_s2c_hash, hash_s2c);
        assert_eq!(got_c2s_hash, hash_c2s);

        client.close();
        server.close();
        assert!(client.is_closed());
        assert!(server.is_closed());
        c_tick.abort();
        s_tick.abort();
        c2s.abort();
        s2c.abort();
    }

    #[tokio::test]
    async fn server_speaks_first_and_datagram_fec_and_close_wakeup() {
        let (c_tx, mut c_rx) = mpsc::channel(64);
        let (s_tx, mut s_rx) = mpsc::channel(64);
        let client = TsubasaStreamMux::new(true, c_tx, 1200);
        let server = TsubasaStreamMux::new(false, s_tx, 1200);

        let c_srv = server.clone();
        let fwd_c = tokio::spawn(async move {
            while let Some(pkt) = c_rx.recv().await {
                c_srv.ingest_frame(&pkt);
            }
        });
        let s_cli = client.clone();
        let fwd_s = tokio::spawn(async move {
            while let Some(pkt) = s_rx.recv().await {
                s_cli.ingest_frame(&pkt);
            }
        });

        // Client opens stream and immediately reads without writing (server-speaks-first banner).
        let mut c_s = client.open_stream("127.0.0.1:22").await.unwrap();
        let read_task = tokio::spawn(async move {
            let mut buf = [0u8; 11];
            c_s.read_exact(&mut buf).await.unwrap();
            buf
        });

        let (mut s_s, target) =
            tokio::time::timeout(Duration::from_secs(2), server.accept_stream())
                .await
                .expect("accept_stream timed out for server-speaks-first")
                .unwrap();
        assert_eq!(target, "127.0.0.1:22");
        s_s.write_all(b"SSH-2.0-OK!").await.unwrap();
        let banner = tokio::time::timeout(Duration::from_secs(2), read_task)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&banner, b"SSH-2.0-OK!");

        // Datagram send/recv round-trip.
        client.send_datagram(b"udp-ping".to_vec()).await.unwrap();
        let dg = tokio::time::timeout(Duration::from_secs(2), server.recv_datagram())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(dg, b"udp-ping");

        // Close wakes pending accept_stream and recv_datagram.
        let accept_wait = {
            let srv = server.clone();
            tokio::spawn(async move { srv.accept_stream().await })
        };
        let dg_wait = {
            let srv = server.clone();
            tokio::spawn(async move { srv.recv_datagram().await })
        };
        tokio::task::yield_now().await;
        server.close();
        assert!(accept_wait.await.unwrap().is_err());
        assert!(dg_wait.await.unwrap().is_err());

        client.close();
        fwd_c.abort();
        fwd_s.abort();
    }

    #[tokio::test]
    async fn zero_rtt_coalescing_and_dropped_open_recovery_and_datagram_fec() {
        let (c_tx, mut c_rx) = mpsc::channel(64);
        let (s_tx, mut s_rx) = mpsc::channel(64);
        let client = TsubasaStreamMux::new(true, c_tx, 1200);
        let server = TsubasaStreamMux::new(false, s_tx, 1200);

        // 1. Verify OPEN + first DATA coalesce into a single packet.
        let mut s1 = client.open_stream("127.0.0.1:443").await.unwrap();
        s1.write_all(b"coalesced-0rtt").await.unwrap();
        let first_pkt = c_rx.recv().await.expect("expected single coalesced packet");
        assert_eq!(first_pkt[0] & FRAME_TYPE_MASK, TYPE_SOURCE);
        assert_eq!(first_pkt[SOURCE_OVERHEAD] & FRAME_TYPE_MASK, TYPE_STREAM);
        assert_eq!(first_pkt[SOURCE_OVERHEAD + 1], ST_OPEN);
        let addr_len = u16::from_be_bytes([
            first_pkt[SOURCE_OVERHEAD + 6],
            first_pkt[SOURCE_OVERHEAD + 7],
        ]) as usize;
        assert_eq!(
            first_pkt[SOURCE_OVERHEAD + 8 + addr_len],
            ST_DATA,
            "ST_DATA must follow ST_OPEN in the same 0-RTT packet"
        );

        // 2. Drop first packet (containing ST_OPEN), deliver second chunk first,
        //    then verify NACK(id, 0, 0) triggers OPEN retransmit and zero data is lost.
        s1.write_all(b"-second").await.unwrap();
        let second_pkt = c_rx.recv().await.expect("expected second packet");
        server.ingest_frame(&second_pkt);
        server.tick(100);
        while let Ok(pkt) = s_rx.try_recv() {
            client.ingest_frame(&pkt);
        }
        client.tick(100);
        while let Ok(pkt) = c_rx.try_recv() {
            server.ingest_frame(&pkt);
        }
        // Trigger RTO retransmit of OPEN if NACK didn't fire yet.
        client.tick(200);
        while let Ok(pkt) = c_rx.try_recv() {
            server.ingest_frame(&pkt);
        }
        let (mut srv_s1, addr) =
            tokio::time::timeout(Duration::from_secs(2), server.accept_stream())
                .await
                .unwrap()
                .unwrap();
        assert_eq!(addr, "127.0.0.1:443");
        // Retransmit first chunk via RTO/FEC.
        client.tick(300);
        while let Ok(pkt) = c_rx.try_recv() {
            server.ingest_frame(&pkt);
        }
        let mut got = [0u8; 21];
        tokio::time::timeout(Duration::from_secs(2), srv_s1.read_exact(&mut got))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&got, b"coalesced-0rtt-second");

        // 3. Datagram FEC recovery: drop TYPE_SOURCE datagram, deliver TYPE_REPAIR only.
        client.send_datagram(b"fec-protected-udp".to_vec()).await.unwrap();
        let dropped_dg_src = c_rx.recv().await.unwrap();
        assert_eq!(dropped_dg_src[0] & FRAME_TYPE_MASK, TYPE_SOURCE);
        client.tick(350);
        let mut repair_delivered = false;
        while let Ok(pkt) = c_rx.try_recv() {
            if (pkt[0] & FRAME_TYPE_MASK) == TYPE_REPAIR {
                repair_delivered = true;
            }
            server.ingest_frame(&pkt);
        }
        assert!(repair_delivered, "expected trailing FEC repair for datagram");
        let dg = tokio::time::timeout(Duration::from_secs(2), server.recv_datagram())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(dg, b"fec-protected-udp");

        client.close();
        server.close();
    }

    #[tokio::test]
    async fn dropped_open_without_fec_still_recovers_via_tally_and_nack() {
        let (c_tx, mut c_rx) = mpsc::channel(64);
        let (s_tx, mut s_rx) = mpsc::channel(64);
        let client = TsubasaStreamMux::new_with_fec(true, c_tx, 1200, false);
        let server = TsubasaStreamMux::new_with_fec(false, s_tx, 1200, false);

        let mut s1 = client.open_stream("127.0.0.1:9443").await.unwrap();
        s1.write_all(b"part1-").await.unwrap();
        s1.write_all(b"part2").await.unwrap();
        // Drop packet 1 (ST_OPEN + "part1-"), deliver only packet 2 ("part2").
        let _dropped = c_rx.recv().await.unwrap();
        let pkt2 = c_rx.recv().await.unwrap();
        server.ingest_frame(&pkt2);

        // Server sends ST_TALLY (with TALLY_FLAG_OPEN_NEEDED) + NACK(1, 0, 0).
        server.tick(100);
        while let Ok(pkt) = s_rx.try_recv() {
            client.ingest_frame(&pkt);
        }
        // Client must NOT mark open_acked from pending_open tally, and must retransmit ST_OPEN.
        client.tick(100);
        client.tick(200);
        while let Ok(pkt) = c_rx.try_recv() {
            server.ingest_frame(&pkt);
        }

        let (mut srv_s1, addr) =
            tokio::time::timeout(Duration::from_secs(2), server.accept_stream())
                .await
                .expect("ST_OPEN retransmit failed without FEC")
                .unwrap();
        assert_eq!(addr, "127.0.0.1:9443");

        // Trigger RTO/NACK retransmit of "part1-".
        server.tick(250);
        while let Ok(pkt) = s_rx.try_recv() {
            client.ingest_frame(&pkt);
        }
        client.tick(300);
        while let Ok(pkt) = c_rx.try_recv() {
            server.ingest_frame(&pkt);
        }

        let mut buf = [0u8; 11];
        tokio::time::timeout(Duration::from_secs(2), srv_s1.read_exact(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf, b"part1-part2");

        client.close();
        server.close();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn maxdata_flow_control_advances_past_2mib_stream_window() {
        let (c_tx, mut c_rx) = mpsc::channel(256);
        let (s_tx, mut s_rx) = mpsc::channel(256);
        let client = TsubasaStreamMux::new_with_fec(true, c_tx, 1200, false);
        let server = TsubasaStreamMux::new_with_fec(false, s_tx, 1200, false);

        let srv_in = server.clone();
        let fwd_c = tokio::spawn(async move {
            while let Some(pkt) = c_rx.recv().await {
                srv_in.ingest_frame(&pkt);
            }
        });
        let cli_in = client.clone();
        let fwd_s = tokio::spawn(async move {
            while let Some(pkt) = s_rx.recv().await {
                cli_in.ingest_frame(&pkt);
            }
        });
        let c_tick = spawn_ticker(client.clone());
        let s_tick = spawn_ticker(server.clone());

        let total = (2 * 1024 * 1024) + (512 * 1024);
        let payload = make_pseudo_random(total, 0x9988_7766_5544_3322);
        let expected_hash: [u8; 32] = Sha256::digest(&payload).into();

        let mut c_s = client.open_stream("127.0.0.1:80").await.unwrap();
        let writer = tokio::spawn(async move {
            c_s.write_all(&payload).await.unwrap();
            c_s.shutdown().await.unwrap();
        });
        let (mut s_s, _) = tokio::time::timeout(Duration::from_secs(5), server.accept_stream())
            .await
            .unwrap()
            .unwrap();
        let mut received = Vec::with_capacity(total);
        tokio::time::timeout(Duration::from_secs(10), s_s.read_to_end(&mut received))
            .await
            .expect("2.5 MiB transfer stalled at flow-control window")
            .unwrap();
        writer.await.unwrap();
        assert_eq!(received.len(), total);
        let got_hash: [u8; 32] = Sha256::digest(&received).into();
        assert_eq!(got_hash, expected_hash);

        client.close();
        server.close();
        c_tick.abort();
        s_tick.abort();
        fwd_c.abort();
        fwd_s.abort();
    }

    #[tokio::test]
    async fn poll_write_wakes_other_streams_when_early_returning_on_flow_control() {
        use std::sync::atomic::AtomicUsize;
        use std::task::{RawWaker, RawWakerVTable, Waker};

        fn counting_waker(counter: Arc<AtomicUsize>) -> Waker {
            unsafe fn clone_fn(ptr: *const ()) -> RawWaker {
                let arc = Arc::from_raw(ptr as *const AtomicUsize);
                let cloned = arc.clone();
                std::mem::forget(arc);
                RawWaker::new(Arc::into_raw(cloned) as *const (), &VTABLE)
            }
            unsafe fn wake_fn(ptr: *const ()) {
                let arc = Arc::from_raw(ptr as *const AtomicUsize);
                arc.fetch_add(1, Ordering::SeqCst);
            }
            unsafe fn wake_by_ref_fn(ptr: *const ()) {
                let arc = Arc::from_raw(ptr as *const AtomicUsize);
                arc.fetch_add(1, Ordering::SeqCst);
                std::mem::forget(arc);
            }
            unsafe fn drop_fn(ptr: *const ()) {
                drop(Arc::from_raw(ptr as *const AtomicUsize));
            }
            static VTABLE: RawWakerVTable =
                RawWakerVTable::new(clone_fn, wake_fn, wake_by_ref_fn, drop_fn);
            unsafe {
                Waker::from_raw(RawWaker::new(Arc::into_raw(counter) as *const (), &VTABLE))
            }
        }

        let (c_tx, mut c_rx) = mpsc::channel(8);
        let client = TsubasaStreamMux::new_with_fec(true, c_tx.clone(), 1200, false);

        let mut s1 = client.open_stream("127.0.0.1:1001").await.unwrap();
        let mut s3 = client.open_stream("127.0.0.1:1003").await.unwrap();

        // Fill c_tx (cap 8) AND pending_tx (MAX_PENDING_TX) so s3 genuinely blocks on MAX_PENDING_TX.
        for _ in 0..8 {
            c_tx.try_send(vec![TYPE_KEEPALIVE]).unwrap();
        }
        {
            let mut inner = client.inner.lock();
            if let Some(st1) = inner.streams.get_mut(&s1.id()) {
                st1.next_write_offset = st1.send_max_data;
            }
            for _ in 0..MAX_PENDING_TX {
                inner.pending_tx.push_back(vec![TYPE_KEEPALIVE]);
            }
        }

        // s3 hits MAX_PENDING_TX and registers its write_waker.
        let s3_wakes = Arc::new(AtomicUsize::new(0));
        let w3 = counting_waker(s3_wakes.clone());
        let mut cx3 = Context::from_waker(&w3);
        assert!(Pin::new(&mut s3).poll_write(&mut cx3, b"hi").is_pending());
        assert_eq!(s3_wakes.load(Ordering::SeqCst), 0);

        // Drain channel receiver so drain_tx_locked() inside s1's poll_write frees pending_tx.
        let drain = tokio::spawn(async move {
            let mut drained = 0usize;
            while c_rx.recv().await.is_some() {
                drained += 1;
                if drained >= 16 {
                    break;
                }
            }
        });
        tokio::task::yield_now().await;

        // s1 calls poll_write, drains pending_tx (collecting s3's write_waker into w0),
        // then early-returns Poll::Pending because s1's own avail == 0.
        let s1_wakes = Arc::new(AtomicUsize::new(0));
        let w1 = counting_waker(s1_wakes);
        let mut cx1 = Context::from_waker(&w1);
        assert!(Pin::new(&mut s1).poll_write(&mut cx1, b"blocked").is_pending());

        assert!(
            s3_wakes.load(Ordering::SeqCst) >= 1,
            "s3's write_waker must not be dropped when s1 early-returns on avail == 0"
        );

        client.close();
        drain.abort();
    }

    #[tokio::test]
    async fn reaped_remote_stream_and_pending_open_rst_never_resurrect_or_nack() {
        let (c_tx, mut c_rx) = mpsc::channel(64);
        let (s_tx, mut s_rx) = mpsc::channel(64);
        let client = TsubasaStreamMux::new_with_fec(true, c_tx, 1200, false);
        let server = TsubasaStreamMux::new_with_fec(false, s_tx, 1200, false);

        // Client opens stream 1, sends data + FIN, server accepts and finishes both halves.
        let mut c1 = client.open_stream("127.0.0.1:8080").await.unwrap();
        c1.write_all(b"hello").await.unwrap();
        c1.shutdown().await.unwrap();
        let pkt_open_data = c_rx.recv().await.unwrap();
        let pkt_fin = c_rx.recv().await.unwrap();
        server.ingest_frame(&pkt_open_data);
        server.ingest_frame(&pkt_fin);

        let (mut s1, _) = server.accept_stream().await.unwrap();
        let mut got = Vec::new();
        s1.read_to_end(&mut got).await.unwrap();
        assert_eq!(got, b"hello");
        s1.shutdown().await.unwrap();
        // Ack server's FIN back so server reaps stream 1.
        let mut srv_fin_pkt = None;
        while let Ok(pkt) = s_rx.try_recv() {
            client.ingest_frame(&pkt);
            if srv_fin_pkt.is_none() {
                srv_fin_pkt = Some(pkt);
            }
        }
        client.tick(100);
        while let Ok(pkt) = c_rx.try_recv() {
            server.ingest_frame(&pkt);
        }
        drop(s1);
        server.tick(120);
        assert_eq!(server.active_stream_count(), 0);
        while s_rx.try_recv().is_ok() {}

        // Replay late ST_DATA, ST_FIN, and ST_OPEN for already-reaped stream 1.
        let mut late_data = vec![TYPE_STREAM];
        encode_data(&mut late_data, 1, 0, 0, b"stale");
        let mut late_fin = vec![TYPE_STREAM];
        encode_fin(&mut late_fin, 1, 5);
        let mut late_open = vec![TYPE_STREAM];
        encode_open(&mut late_open, 1, "127.0.0.1:8080");
        server.ingest_frame(&late_data);
        server.ingest_frame(&late_fin);
        server.ingest_frame(&late_open);
        assert_eq!(
            server.active_stream_count(),
            0,
            "late frames must not resurrect reaped remote stream 1"
        );
        assert!(
            server.inner.lock().accept_queue.is_empty(),
            "late ST_OPEN must not re-queue a reaped remote stream"
        );

        // Send ST_DATA for stream 3 (creates pending_open), then ST_RST for stream 3.
        let mut data3 = vec![TYPE_STREAM];
        encode_data(&mut data3, 3, 10, 0, b"early");
        let mut rst3 = vec![TYPE_STREAM];
        encode_rst(&mut rst3, 3, 1);
        server.ingest_frame(&data3);
        server.ingest_frame(&rst3);
        while s_rx.try_recv().is_ok() {}
        server.tick(200);
        assert_eq!(
            server.active_stream_count(),
            0,
            "ST_RST on pending_open stream must reap it immediately"
        );
        while let Ok(pkt) = s_rx.try_recv() {
            if (pkt[0] & FRAME_TYPE_MASK) == TYPE_NACK {
                assert_eq!(
                    pkt[3], 0,
                    "reaped/reset pending_open stream must emit zero NACK entries"
                );
            }
        }

        client.close();
        server.close();
    }

    #[tokio::test]
    async fn inbound_wrong_parity_and_zero_stream_ids_are_rejected() {
        let (s_tx, mut s_rx) = mpsc::channel(64);
        let server = TsubasaStreamMux::new_with_fec(false, s_tx, 1200, false);

        // Server opens local even stream 2; client must not collide via id 0, even id 2, or future even id 4.
        let mut local_s2 = server.open_stream("127.0.0.1:2002").await.unwrap();
        assert_eq!(local_s2.id(), 2);
        local_s2.write_all(b"local").await.unwrap();
        let before_count = server.active_stream_count();

        // Reject id 0 and future local parity id 4 across ST_OPEN/ST_DATA/ST_FIN/ST_RST/ST_TALLY.
        for bad_id in [0u32, 4u32] {
            let mut open_f = vec![TYPE_STREAM];
            encode_open(&mut open_f, bad_id, "127.0.0.1:9999");
            let mut data_f = vec![TYPE_STREAM];
            encode_data(&mut data_f, bad_id, 0, 0, b"evil");
            let mut fin_f = vec![TYPE_STREAM];
            encode_fin(&mut fin_f, bad_id, 4);
            let mut rst_f = vec![TYPE_STREAM];
            encode_rst(&mut rst_f, bad_id, 1);
            server.ingest_frame(&open_f);
            server.ingest_frame(&data_f);
            server.ingest_frame(&fin_f);
            server.ingest_frame(&rst_f);
        }

        // Wrong-parity ST_OPEN on already-active local stream 2 must also be ignored
        // (while inbound ST_DATA/ST_FIN on already-open bidirectional stream 2 remains valid).
        let mut open_2 = vec![TYPE_STREAM];
        encode_open(&mut open_2, 2, "127.0.0.1:9999");
        server.ingest_frame(&open_2);

        assert_eq!(server.active_stream_count(), before_count);
        assert!(server.inner.lock().accept_queue.is_empty());
        assert!(!server.inner.lock().streams.contains_key(&0));
        assert!(!server.inner.lock().streams.contains_key(&4));
        {
            let inner = server.inner.lock();
            let st2 = inner.streams.get(&2).expect("local stream 2 must remain");
            assert_eq!(st2.target_addr, "127.0.0.1:2002");
            assert_eq!(st2.recv_contiguous, 0);
            assert!(st2.recv_fin_offset.is_none());
            assert!(st2.read_ready_is_empty());
        }
        while s_rx.try_recv().is_ok() {}

        server.close();
    }

    #[tokio::test]
    async fn send_datagram_closed_channel_notifies_and_tick_nack_ooo_are_bounded() {
        // 1. send_datagram on a closed pkt_tx wakes pending accept_stream / recv_datagram.
        let (tx, rx) = mpsc::channel(4);
        let mux = TsubasaStreamMux::new_with_fec(true, tx, 1200, false);
        drop(rx);
        let accept_wait = {
            let m = mux.clone();
            tokio::spawn(async move { m.accept_stream().await })
        };
        tokio::task::yield_now().await;
        assert!(mux.send_datagram(b"boom".to_vec()).await.is_err());
        assert!(mux.is_closed());
        assert!(
            tokio::time::timeout(Duration::from_secs(1), accept_wait)
                .await
                .unwrap()
                .unwrap()
                .is_err()
        );

        // 2. Under stalled pkt_tx, tick() and ingest_nack_locked() stay bounded by MAX_CTRL_PENDING_TX.
        let (stx, _srx) = mpsc::channel(1);
        let srv = TsubasaStreamMux::new_with_fec(false, stx, 1200, false);
        let mut s2 = srv.open_stream("127.0.0.1:7000").await.unwrap();
        s2.write_all(b"chunk0").await.unwrap();
        {
            let mut inner = srv.inner.lock();
            while inner.pending_tx.len() < MAX_CTRL_PENDING_TX {
                inner.pending_tx.push_back(vec![TYPE_KEEPALIVE]);
            }
        }
        let mut nack = vec![TYPE_NACK, 0, 200, 1];
        nack.extend_from_slice(&2u32.to_be_bytes());
        nack.extend_from_slice(&0u64.to_be_bytes());
        nack.extend_from_slice(&6u64.to_be_bytes());
        srv.ingest_frame(&nack);
        srv.tick(200);
        srv.tick(400);
        assert!(
            srv.inner.lock().pending_tx.len() <= MAX_CTRL_PENDING_TX + 1,
            "pending_tx must remain bounded under stalled channel"
        );

        // 3. ooo_chunks is capped at MAX_OOO_CHUNKS_PER_STREAM.
        let mut open1 = vec![TYPE_STREAM];
        encode_open(&mut open1, 1, "127.0.0.1:80");
        srv.ingest_frame(&open1);
        for i in 1u64..(MAX_OOO_CHUNKS_PER_STREAM as u64 + 100) {
            let mut df = vec![TYPE_STREAM];
            encode_data(&mut df, 1, i * 10, 0, b"x");
            srv.ingest_frame(&df);
        }
        {
            let inner = srv.inner.lock();
            let st1 = inner.streams.get(&1).unwrap();
            assert!(st1.ooo_chunks.len() <= MAX_OOO_CHUNKS_PER_STREAM);
            assert!(st1.gap_first_seen.len() <= MAX_GAP_TRACK_ENTRIES);
            assert!(st1.nack_last_sent.len() <= MAX_GAP_TRACK_ENTRIES);
        }
        srv.close();
    }

    #[tokio::test]
    async fn sparse_high_ids_and_tombstone_eviction_never_poison_lower_remote_ids() {
        let (s_tx, mut s_rx) = mpsc::channel(64);
        let server = TsubasaStreamMux::new_with_fec(false, s_tx, 1200, false);

        // (a) Out-of-window sparse high remote IDs (e.g. 4,097 pairs starting at 1_000_001)
        // must be rejected and must NOT advance next_expected_remote_id or allocate unseen gaps.
        for i in 0..=(MAX_UNSEEN_REMOTE_IDS as u32) {
            let high_id = 1_000_001 + i * 2;
            let mut open_f = vec![TYPE_STREAM];
            encode_open(&mut open_f, high_id, "127.0.0.1:9000");
            let mut rst_f = vec![TYPE_STREAM];
            encode_rst(&mut rst_f, high_id, 1);
            server.ingest_frame(&open_f);
            server.ingest_frame(&rst_f);
        }
        while s_rx.try_recv().is_ok() {}
        assert_eq!(
            server.inner.lock().next_expected_remote_id,
            1,
            "sparse out-of-window high IDs must not advance next_expected_remote_id"
        );
        assert!(server.inner.lock().unseen_remote_ids.is_empty());
        assert_eq!(server.active_stream_count(), 0);

        // Open stream 1 and keep it open while skipping stream 3.
        let mut open1 = vec![TYPE_STREAM];
        encode_open(&mut open1, 1, "127.0.0.1:8001");
        server.ingest_frame(&open1);
        let (_s1, addr1) = server.accept_stream().await.unwrap();
        assert_eq!(addr1, "127.0.0.1:8001");

        // (b) Open + RST 4,097 valid in-window remote streams (5, 7, ..., 8197) while 1 stays open
        // and 3 has not arrived yet.
        for i in 0..=(MAX_UNSEEN_REMOTE_IDS as u32) {
            let id = 5 + i * 2;
            let mut open_f = vec![TYPE_STREAM];
            encode_open(&mut open_f, id, "127.0.0.1:8002");
            let mut rst_f = vec![TYPE_STREAM];
            encode_rst(&mut rst_f, id, 1);
            server.ingest_frame(&open_f);
            server.ingest_frame(&rst_f);
            while s_rx.try_recv().is_ok() {}
        }
        {
            let inner = server.inner.lock();
            assert!(!inner.is_remote_retired(1), "active stream 1 must not be retired");
            assert!(!inner.is_remote_retired(3), "unseen gap stream 3 must not be poisoned");
            assert!(inner.is_remote_retired(5), "early retired stream 5 must stay retired");
            assert!(inner.is_remote_retired(8197), "latest retired stream 8197 must be retired");
            assert_eq!(inner.unseen_remote_ids.len(), 1);
        }

        // Unseen valid remote stream 3 must still be accepted cleanly.
        let mut open3 = vec![TYPE_STREAM];
        encode_open(&mut open3, 3, "127.0.0.1:8003");
        server.ingest_frame(&open3);
        let (s3, addr3) = tokio::time::timeout(Duration::from_secs(1), server.accept_stream())
            .await
            .expect("unseen valid remote stream 3 must not be poisoned")
            .unwrap();
        assert_eq!(s3.id(), 3);
        assert_eq!(addr3, "127.0.0.1:8003");

        server.close();
    }

    #[tokio::test]
    async fn oversized_max_payload_clamps_to_fec_limit_and_dead_unacked_stream_resets() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        // Part A: Oversized max_payload (8192) with FEC enabled must clamp to FEC symbol limit
        // so emitted TYPE_SOURCE frames are never silently dropped by SlidingFecDecoder.
        let (c_tx, mut c_rx) = mpsc::channel(128);
        let (s_tx, mut s_rx) = mpsc::channel(128);
        let client = TsubasaStreamMux::new_with_fec(true, c_tx, 8192, true);
        let server = TsubasaStreamMux::new_with_fec(false, s_tx, 8192, true);
        client.set_max_payload(16384);

        let mut c_stream = client.open_stream("127.0.0.1:8080").await.unwrap();
        let big = vec![0x5Au8; 4096];
        c_stream.write_all(&big).await.unwrap();
        client.tick(10);
        let mut dropped_first_source = false;
        while let Ok(pkt) = c_rx.try_recv() {
            if !dropped_first_source && pkt.first().is_some_and(|b| (b & FRAME_TYPE_MASK) == TYPE_SOURCE) {
                dropped_first_source = true;
                continue;
            }
            server.ingest_frame(&pkt);
        }
        assert!(dropped_first_source, "expected at least one TYPE_SOURCE frame");
        let (mut s_stream, _) = tokio::time::timeout(Duration::from_millis(200), server.accept_stream())
            .await
            .expect("FEC decoder must accept clamped frames from oversized max_payload")
            .unwrap();
        let mut got = vec![0u8; 4096];
        tokio::time::timeout(Duration::from_millis(200), s_stream.read_exact(&mut got))
            .await
            .expect("all 4096 bytes must decode cleanly without oversized FEC symbol drop")
            .unwrap();
        assert_eq!(got, big);
        while s_rx.try_recv().is_ok() {}
        drop(c_stream);
        drop(s_stream);
        client.close();
        server.close();

        // Part B: A dead unACKed stream under 100% blackhole loss must reset after bounded retries
        // rather than retransmitting forever.
        let (d_tx, mut d_rx) = mpsc::channel(256);
        let dead_mux = TsubasaStreamMux::new_with_fec(true, d_tx, 1200, false);
        let mut dead_stream = dead_mux.open_stream("127.0.0.1:9999").await.unwrap();
        dead_stream.write_all(b"lost-forever").await.unwrap();
        while d_rx.try_recv().is_ok() {}

        let mut now = 100u64;
        for _ in 0..40 {
            now += MAX_RTO_MS + 10;
            dead_mux.tick(now);
            while d_rx.try_recv().is_ok() {}
        }

        let mut rbuf = [0u8; 16];
        let read_err = tokio::time::timeout(Duration::from_millis(100), dead_stream.read(&mut rbuf))
            .await
            .expect("dead stream read must resolve to ConnectionReset instead of hanging forever")
            .expect_err("expected ConnectionReset on permanently unACKed stream");
        assert_eq!(read_err.kind(), ErrorKind::ConnectionReset);
        drop(dead_stream);
        dead_mux.tick(now + 20);
        assert_eq!(
            dead_mux.active_stream_count(),
            0,
            "reset stream must be reaped cleanly once BidiStream is dropped"
        );
        dead_mux.close();
    }

    #[tokio::test]
    async fn high_window_4path_ooo_burst_and_live_peer_nacks_never_drop_in_window_chunks_or_false_reset() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let (c_tx, mut c_rx) = mpsc::channel(4096);
        let (s_tx, mut s_rx) = mpsc::channel(4096);
        let client = TsubasaStreamMux::new_with_fec(true, c_tx, 1250, false);
        let server = TsubasaStreamMux::new_with_fec(false, s_tx, 1250, false);

        let mut c_stream = client.open_stream("127.0.0.1:7070").await.unwrap();
        // Write 1.2 MiB (~1,000 chunks, all within the initial 2 MiB STREAM_RECV_WINDOW).
        let payload = vec![0xA7u8; 1200 * 1024];
        let payload_clone = payload.clone();
        let writer = tokio::spawn(async move {
            c_stream.write_all(&payload_clone).await.unwrap();
            c_stream
        });

        let mut wire_pkts = Vec::new();
        for step in 0..20u64 {
            tokio::task::yield_now().await;
            client.tick(10 + step);
            while let Ok(p) = c_rx.try_recv() {
                wire_pkts.push(p);
            }
            if writer.is_finished() {
                break;
            }
        }
        let mut c_stream = writer.await.unwrap();
        while let Ok(p) = c_rx.try_recv() {
            wire_pkts.push(p);
        }
        assert!(
            wire_pkts.len() > 700,
            "expected >700 chunks in 1.2 MiB window burst, got {}",
            wire_pkts.len()
        );

        // Hold back packet #0 (head-of-line on lagging Path 0) while delivering all 700+ subsequent
        // packets out-of-order first; ZERO in-window chunks may be dropped by `push_ooo`!
        let held_first = wire_pkts.remove(0);
        for p in &wire_pkts {
            server.ingest_frame(p);
        }

        // Simulate 30 live-peer NACK fast-retransmits (> MAX_STREAM_RETX = 24) spaced 40ms apart:
        // live NACKs prove the peer is alive and must NEVER trigger dead-stream ST_RST!
        let mut now = 100u64;
        for _ in 0..30 {
            now += 40;
            client.tick(now);
            let mut nack = vec![TYPE_NACK, 0, 50, 1];
            nack.extend_from_slice(&1u32.to_be_bytes());
            nack.extend_from_slice(&0u64.to_be_bytes());
            nack.extend_from_slice(&2048u64.to_be_bytes());
            client.ingest_frame(&nack);
            while c_rx.try_recv().is_ok() {}
        }

        // Now deliver packet #0 -> all 1.2 MiB must immediately become contiguous with 0 missing gaps!
        server.ingest_frame(&held_first);
        while let Ok(sp) = s_rx.try_recv() {
            client.ingest_frame(&sp);
        }
        let (mut s_stream, _) = tokio::time::timeout(Duration::from_millis(200), server.accept_stream())
            .await
            .expect("accept stream")
            .unwrap();
        let mut got = vec![0u8; payload.len()];
        tokio::time::timeout(Duration::from_millis(400), s_stream.read_exact(&mut got))
            .await
            .expect("all 1.2 MiB must drain contiguously without push_ooo dropping chunks > 512")
            .unwrap();
        assert_eq!(got, payload);

        // And client stream must still be alive (NOT reset by the 30 live-peer NACKs!).
        c_stream.write_all(b"still-alive").await.expect("live stream must not have false-reset");
        client.tick(now + 50);
        while let Ok(p) = c_rx.try_recv() {
            server.ingest_frame(&p);
        }
        let mut tail = [0u8; 11];
        s_stream.read_exact(&mut tail).await.unwrap();
        assert_eq!(&tail, b"still-alive");

        client.close();
        server.close();
    }

    #[tokio::test]
    async fn flush_pending_tx_wakes_backpressured_writer_without_waiting_for_tick() {
        use tokio::io::AsyncWriteExt;

        // Tiny 4-slot channel forces `pending_tx` to hit `MAX_PENDING_TX` and park `write_waker`.
        let (c_tx, mut c_rx) = mpsc::channel(4);
        let client = TsubasaStreamMux::new_with_fec(true, c_tx, 1250, false);
        let mut c_stream = client.open_stream("127.0.0.1:9090").await.unwrap();
        let big = vec![0x3Cu8; 600 * 1024]; // ~500 packets > 4 + MAX_PENDING_TX (260)

        let writer = tokio::spawn(async move {
            c_stream.write_all(&big).await.unwrap();
        });

        // Drain channel calling ONLY `flush_pending_tx()` (never `tick()`): must finish in < 150ms.
        let client_drainer = client.clone();
        let drainer = tokio::spawn(async move {
            let mut count = 0usize;
            while let Some(_pkt) = c_rx.recv().await {
                count += 1;
                client_drainer.flush_pending_tx();
            }
            count
        });

        tokio::time::timeout(Duration::from_millis(150), writer)
            .await
            .expect("backpressured writer must wake via flush_pending_tx without waiting for 15ms tick")
            .unwrap();
        client.close();
        drainer.abort();
    }

    #[tokio::test]
    async fn idle_open_streams_do_not_emit_periodic_maxdata_beacons() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let (c_tx, mut c_rx) = mpsc::channel(512);
        let (s_tx, mut s_rx) = mpsc::channel(512);
        let client = TsubasaStreamMux::new_with_fec(true, c_tx, 1250, true);
        let server = TsubasaStreamMux::new_with_fec(false, s_tx, 1250, true);

        let pump = |c_rx: &mut mpsc::Receiver<Vec<u8>>, s_rx: &mut mpsc::Receiver<Vec<u8>>| {
            let mut moved = 0usize;
            loop {
                let mut progress = false;
                while let Ok(p) = c_rx.try_recv() {
                    server.ingest_frame(&p);
                    moved += 1;
                    progress = true;
                }
                while let Ok(p) = s_rx.try_recv() {
                    client.ingest_frame(&p);
                    moved += 1;
                    progress = true;
                }
                if !progress {
                    break;
                }
            }
            moved
        };

        // Open 3 persistent reverse/control streams (simulating Veilink's control + standby pool).
        let mut c_streams = Vec::new();
        let mut s_streams = Vec::new();
        for i in 0..3 {
            let mut cs = client.open_stream(&format!("127.0.0.1:808{i}")).await.unwrap();
            cs.write_all(b"hello-control").await.unwrap();
            let _ = pump(&mut c_rx, &mut s_rx);
            let (mut ss, _) = tokio::time::timeout(Duration::from_secs(2), server.accept_stream())
                .await
                .unwrap()
                .unwrap();
            let mut buf = [0u8; 13];
            tokio::time::timeout(Duration::from_secs(2), ss.read_exact(&mut buf))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(&buf, b"hello-control");
            ss.write_all(b"ack-control").await.unwrap();
            let _ = pump(&mut c_rx, &mut s_rx);
            let mut abuf = [0u8; 11];
            tokio::time::timeout(Duration::from_secs(2), cs.read_exact(&mut abuf))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(&abuf, b"ack-control");
            let _ = pump(&mut c_rx, &mut s_rx);
            c_streams.push(cs);
            s_streams.push(ss);
        }

        // Allow up to 1,000ms of settling ticks for initial ACKs, loss report, and bounded MAXDATA backup.
        for t in (15..=1_000).step_by(15) {
            client.tick(t);
            server.tick(t);
            let _ = pump(&mut c_rx, &mut s_rx);
        }

        // Now keep all 3 streams open and completely idle for 5,000ms (t = 1_015..=6_015ms):
        // zero packets must be emitted by either side (no 200ms ST_MAXDATA metronome!).
        let mut idle_emitted = 0usize;
        for t in (1_015..=6_015).step_by(15) {
            client.tick(t);
            server.tick(t);
            idle_emitted += pump(&mut c_rx, &mut s_rx);
        }
        assert_eq!(
            idle_emitted, 0,
            "idle open streams must emit 0 packets over 5s (got {idle_emitted} periodic MAXDATA/NACK beacons)"
        );

        drop(c_streams);
        drop(s_streams);
        client.close();
        server.close();
    }

    #[tokio::test]
    async fn long_lived_pinned_stream_never_blocks_new_streams_past_window_or_forgets_retired_ids() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let (c_tx, mut c_rx) = mpsc::channel(256);
        let (s_tx, mut s_rx) = mpsc::channel(256);
        let client = TsubasaStreamMux::new_with_fec(true, c_tx, 1250, false);
        let server = TsubasaStreamMux::new_with_fec(false, s_tx, 1250, false);

        let pump = |c_rx: &mut mpsc::Receiver<Vec<u8>>, s_rx: &mut mpsc::Receiver<Vec<u8>>| {
            loop {
                let mut moved = false;
                while let Ok(p) = c_rx.try_recv() {
                    server.ingest_frame(&p);
                    moved = true;
                }
                while let Ok(p) = s_rx.try_recv() {
                    client.ingest_frame(&p);
                    moved = true;
                }
                if !moved {
                    break;
                }
            }
        };

        // 1. Open long-lived stream 1 (e.g. persistent SSH/WebSocket/control stream) and keep it ESTAB.
        let mut pinned_c = client.open_stream("127.0.0.1:2097").await.unwrap();
        assert_eq!(pinned_c.id(), 1);
        pinned_c.write_all(b"keepalive-init").await.unwrap();
        pump(&mut c_rx, &mut s_rx);
        let (mut pinned_s, pinned_addr) =
            tokio::time::timeout(Duration::from_millis(200), server.accept_stream())
                .await
                .expect("accept pinned stream 1")
                .unwrap();
        assert_eq!(pinned_addr, "127.0.0.1:2097");
        let mut init_buf = [0u8; 14];
        pinned_s.read_exact(&mut init_buf).await.unwrap();
        assert_eq!(&init_buf, b"keepalive-init");

        // 2. While stream 1 stays open indefinitely, open, exchange data, and close 6,000 short-lived
        //    streams (exceeding the 5,120-stream / 10,240-ID window).
        for idx in 0..6_000u32 {
            let mut cs = client.open_stream("127.0.0.1:443").await.unwrap();
            let expected_id = 3 + idx * 2;
            assert_eq!(cs.id(), expected_id);
            cs.write_all(b"ping").await.unwrap();
            cs.shutdown().await.unwrap();
            pump(&mut c_rx, &mut s_rx);

            let (mut ss, _) =
                tokio::time::timeout(Duration::from_millis(100), server.accept_stream())
                    .await
                    .unwrap_or_else(|_| {
                        panic!(
                            "new stream #{idx} (sid={expected_id}) silently blackholed while stream 1 stayed open"
                        )
                    })
                    .unwrap();
            let mut req = Vec::new();
            ss.read_to_end(&mut req).await.unwrap();
            assert_eq!(req, b"ping");
            ss.write_all(b"pong").await.unwrap();
            ss.shutdown().await.unwrap();
            drop(ss);
            pump(&mut c_rx, &mut s_rx);

            let mut resp = Vec::new();
            cs.read_to_end(&mut resp).await.unwrap();
            assert_eq!(resp, b"pong");
            drop(cs);
            pump(&mut c_rx, &mut s_rx);
        }

        // Only the single long-lived stream 1 should remain active on both peers.
        assert_eq!(server.active_stream_count(), 1);
        assert_eq!(client.active_stream_count(), 1);

        // 3. Late retransmission of an early retired stream (sid=3, >4,096 streams ago) must NOT resurrect it.
        let mut late_open = vec![TYPE_STREAM];
        encode_open(&mut late_open, 3, "127.0.0.1:443");
        server.ingest_frame(&late_open);
        assert!(
            server.inner.lock().accept_queue.is_empty(),
            "early retired stream 3 must not resurrect even after >4,096 subsequent streams"
        );
        assert_eq!(server.active_stream_count(), 1);

        // 4. Long-lived stream 1 itself remains healthy in both directions.
        pinned_c.write_all(b"still-estab").await.unwrap();
        pump(&mut c_rx, &mut s_rx);
        let mut live_buf = [0u8; 11];
        pinned_s.read_exact(&mut live_buf).await.unwrap();
        assert_eq!(&live_buf, b"still-estab");

        // 5. Symmetric reverse direction (server -> client even stream 2 pinned + 6,000 reverse short streams).
        let mut rev_pinned_s = server.open_stream("127.0.0.1:22").await.unwrap();
        assert_eq!(rev_pinned_s.id(), 2);
        rev_pinned_s.write_all(b"rev-estab").await.unwrap();
        pump(&mut c_rx, &mut s_rx);
        let (mut rev_pinned_c, _) =
            tokio::time::timeout(Duration::from_millis(200), client.accept_stream())
                .await
                .expect("accept reverse pinned stream 2")
                .unwrap();
        let mut rev_init = [0u8; 9];
        rev_pinned_c.read_exact(&mut rev_init).await.unwrap();
        assert_eq!(&rev_init, b"rev-estab");

        for idx in 0..6_000u32 {
            let mut ss = server.open_stream("127.0.0.1:80").await.unwrap();
            assert_eq!(ss.id(), 4 + idx * 2);
            ss.write_all(b"rping").await.unwrap();
            ss.shutdown().await.unwrap();
            pump(&mut c_rx, &mut s_rx);
            let (mut cs, _) =
                tokio::time::timeout(Duration::from_millis(100), client.accept_stream())
                    .await
                    .unwrap_or_else(|_| panic!("reverse stream #{idx} blackholed while stream 2 stayed open"))
                    .unwrap();
            let mut r = Vec::new();
            cs.read_to_end(&mut r).await.unwrap();
            assert_eq!(r, b"rping");
            cs.shutdown().await.unwrap();
            drop(cs);
            pump(&mut c_rx, &mut s_rx);
            drop(ss);
            pump(&mut c_rx, &mut s_rx);
        }

        // 6. Unseen gap ST_RST retires the gap cleanly, and > MAX_UNSEEN_REMOTE_IDS permanent gaps stay bounded.
        let next_cli_id = server.inner.lock().next_expected_remote_id as u32;
        let skipped_id = next_cli_id;
        let after_skip_id = next_cli_id + 2;
        let mut open_after = vec![TYPE_STREAM];
        encode_open(&mut open_after, after_skip_id, "127.0.0.1:8080");
        let mut rst_after = vec![TYPE_STREAM];
        encode_rst(&mut rst_after, after_skip_id, 1);
        server.ingest_frame(&open_after);
        server.ingest_frame(&rst_after);
        assert!(server.inner.lock().unseen_remote_ids.contains(&skipped_id));
        let mut rst_skipped = vec![TYPE_STREAM];
        encode_rst(&mut rst_skipped, skipped_id, 2);
        server.ingest_frame(&rst_skipped);
        assert!(
            !server.inner.lock().unseen_remote_ids.contains(&skipped_id)
                && server.inner.lock().is_remote_retired(skipped_id),
            "ST_RST for unseen gap must immediately retire that stream ID"
        );

        let mut base = server.inner.lock().next_expected_remote_id as u32;
        for _ in 0..(MAX_UNSEEN_REMOTE_IDS + 64) {
            let jump_one = base + 2; // leaves `base` as a permanent dead gap
            let mut o = vec![TYPE_STREAM];
            encode_open(&mut o, jump_one, "127.0.0.1:8080");
            let mut r = vec![TYPE_STREAM];
            encode_rst(&mut r, jump_one, 1);
            server.ingest_frame(&o);
            server.ingest_frame(&r);
            base = jump_one + 2;
            while s_rx.try_recv().is_ok() {}
        }
        assert!(
            server.inner.lock().unseen_remote_ids.len() <= MAX_UNSEEN_REMOTE_IDS,
            "unseen_remote_ids must stay bounded by MAX_UNSEEN_REMOTE_IDS"
        );

        // 7. A single maximum in-window frontier jump must NOT self-evict `next_expected_remote_id`,
        //    reading buffered bytes after ST_RST must NOT double-credit `conn_read_offset`,
        //    and 31-bit stream ID exhaustion must fail cleanly instead of wrapping onto pinned stream 1.
        {
            let (tx_a, mut rx_a) = mpsc::channel(64);
            let (tx_b, mut rx_b) = mpsc::channel(64);
            let cli2 = TsubasaStreamMux::new_with_fec(true, tx_a, 1250, false);
            let srv2 = TsubasaStreamMux::new_with_fec(false, tx_b, 1250, false);

            // (7a) Max in-window jump preserves `1` in `unseen_remote_ids`.
            let max_jump_id = (1 + MAX_REMOTE_STREAM_ID_WINDOW) as u32;
            let mut open_jump = vec![TYPE_STREAM];
            encode_open(&mut open_jump, max_jump_id, "127.0.0.1:443");
            srv2.ingest_frame(&open_jump);
            assert!(
                srv2.inner.lock().unseen_remote_ids.contains(&1),
                "max in-window frontier jump must not self-evict unseen stream 1"
            );
            let (jump_s, _) = srv2.accept_stream().await.unwrap();
            assert_eq!(jump_s.id(), max_jump_id);
            drop(jump_s);
            while rx_b.try_recv().is_ok() {}

            // (7b) Buffered read_ready bytes followed by ST_RST + read() credit conn_read_offset once (not 2x).
            let mut cs1 = cli2.open_stream("127.0.0.1:8080").await.unwrap();
            assert_eq!(cs1.id(), 1);
            cs1.write_all(b"0123456789").await.unwrap();
            while let Ok(p) = rx_a.try_recv() {
                srv2.ingest_frame(&p);
            }
            let (mut ss1, _) = srv2.accept_stream().await.unwrap();
            assert_eq!(ss1.id(), 1);
            let base_conn_read = srv2.inner.lock().conn_read_offset;
            let mut rst1 = vec![TYPE_STREAM];
            encode_rst(&mut rst1, 1, 1);
            srv2.ingest_frame(&rst1);
            assert_eq!(srv2.inner.lock().conn_read_offset, base_conn_read + 10);
            let mut drained = [0u8; 10];
            tokio::time::timeout(Duration::from_millis(200), ss1.read_exact(&mut drained))
                .await
                .expect("drain buffered bytes after ST_RST")
                .unwrap();
            assert_eq!(&drained, b"0123456789");
            assert_eq!(
                srv2.inner.lock().conn_read_offset,
                base_conn_read + 10,
                "draining read_ready after ST_RST must not double-credit conn_read_offset"
            );

            // (7c) Exhausting u32::MAX must NOT wrap back onto active stream 1.
            cli2.inner.lock().next_stream_id = u32::MAX.into();
            let last_s = cli2.open_stream("127.0.0.1:8081").await.unwrap();
            assert_eq!(last_s.id(), u32::MAX);
            assert!(
                cli2.open_stream("127.0.0.1:8082").await.is_err(),
                "exhausted 31-bit stream ID space must return error instead of wrapping onto stream 1"
            );
            assert_eq!(
                cli2.inner.lock().streams.get(&1).unwrap().target_addr,
                "127.0.0.1:8080"
            );
            drop(last_s);
            drop(ss1);
            drop(cs1);
            cli2.close();
            srv2.close();
        }

        drop(rev_pinned_c);
        drop(rev_pinned_s);
        drop(pinned_c);
        drop(pinned_s);
        client.close();
        server.close();
    }
}

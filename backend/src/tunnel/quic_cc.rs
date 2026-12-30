use std::any::Any;
use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use quinn::congestion::{Controller, ControllerFactory, ControllerMetrics};

const BASE_DATAGRAM_SIZE: u64 = 1200;
const INIT_CWND_PKTS: u64 = 32;
const MIN_CWND_PKTS: u64 = 16;

const STARTUP_GAIN: f64 = 2.885;
const DRAIN_GAIN: f64 = 1.0 / STARTUP_GAIN;
const PROBE_UP_CWND_GAIN: f64 = 2.65;
const PROBE_GAIN_CYCLE: [f64; 8] = [1.35, 0.85, 1.0, 1.0, 1.0, 1.0, 1.0, 1.0];

const STARTUP_GROWTH_TARGET: f64 = 1.25;
const STARTUP_FULL_BW_ROUNDS: u8 = 3;
/// High-loss transoceanic links regularly see 15-25% random packet loss.
/// Only abort Startup/ProbeUp early when a round experiences severe congestion (>38% loss).
const EXCESSIVE_LOSS_RATIO_NUM: u64 = 38;
const EXCESSIVE_LOSS_MIN_SENT: u64 = 24 * BASE_DATAGRAM_SIZE;

const BW_WINDOW_ROUNDS: u64 = 12;
const ACK_AGG_WINDOW_ROUNDS: u64 = 10;
const MIN_RTT_WINDOW: Duration = Duration::from_secs(10);
const GENTLE_PROBE_RTT_HOLD: Duration = Duration::from_millis(60);

#[derive(Debug, Clone)]
pub struct TunnelBbrConfig {
    initial_window: u64,
}

impl Default for TunnelBbrConfig {
    fn default() -> Self {
        Self {
            initial_window: INIT_CWND_PKTS * BASE_DATAGRAM_SIZE,
        }
    }
}

impl TunnelBbrConfig {
    #[allow(dead_code)]
    pub fn initial_window(&mut self, bytes: u64) -> &mut Self {
        self.initial_window = bytes;
        self
    }
}

impl ControllerFactory for TunnelBbrConfig {
    fn build(self: Arc<Self>, now: Instant, current_mtu: u16) -> Box<dyn Controller> {
        Box::new(TunnelBbr::new(self, now, current_mtu))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BbrMode {
    Startup,
    Drain,
    ProbeBw,
    ProbeRtt,
}

#[derive(Debug, Clone, Default)]
struct WindowedMax {
    samples: VecDeque<(u64, u64)>,
}

impl WindowedMax {
    fn get(&self) -> u64 {
        self.samples.front().map(|(_, v)| *v).unwrap_or(0)
    }

    fn update(&mut self, round: u64, val: u64, win_len: u64) {
        if val == 0 {
            return;
        }
        while let Some(&(r, _)) = self.samples.front() {
            if round.saturating_sub(r) > win_len {
                self.samples.pop_front();
            } else {
                break;
            }
        }
        while let Some(&(_, v)) = self.samples.back() {
            if v <= val {
                self.samples.pop_back();
            } else {
                break;
            }
        }
        self.samples.push_back((round, val));
    }

    fn reset(&mut self) {
        self.samples.clear();
    }
}

/// Loss-tolerant BBR congestion controller tailored for QUIC reverse tunnels:
/// 1. Tracks quiescence/idle transitions and organically refreshes `min_rtt` whenever
///    `in_flight <= 2 * init_cwnd`, completely eliminating Quinn BBR's post-10s-idle
///    `ProbeRtt` 4*MTU clamp (`200ms + 1 RTT` freeze).
/// 2. Removes obsolete `RecoveryState::Conservation` on random packet loss and keeps
///    `Startup` & `ProbeBw` `1.35x` probing active across 20% random packet loss.
/// 3. Reflects probing gains directly in `window()` because `quinn-proto`'s `Pacer`
///    paces from `Controller::window()` rather than `ControllerMetrics::pacing_rate`.
#[derive(Debug, Clone, Copy)]
struct SentSnap {
    pkt: u64,
    sent_at: Instant,
    delivered_at_send: u64,
    delivered_time_at_send: Instant,
    first_sent_at_send: Instant,
}

#[derive(Debug, Clone)]
pub struct TunnelBbr {
    config: Arc<TunnelBbrConfig>,
    mtu: u64,
    init_cwnd: u64,
    min_cwnd: u64,
    cwnd: u64,

    mode: BbrMode,
    is_at_full_bw: bool,
    drain_started_at: Option<Instant>,
    cycle_idx: usize,
    cycle_started_at: Instant,

    max_bw: WindowedMax,
    max_ack_height: WindowedMax,
    agg_epoch_start: Option<Instant>,
    agg_epoch_bytes: u64,

    min_rtt: Duration,
    min_rtt_stamp: Instant,
    batch_min_rtt: Option<Duration>,
    round_min_rtt: Option<Duration>,
    probe_rtt_min_rtt: Option<Duration>,
    probe_rtt_done_at: Option<Instant>,
    was_quiescent: bool,

    round_count: u64,
    round_end_pkt: u64,
    max_sent_pkt: u64,
    max_acked_pkt: u64,

    bw_at_last_round: u64,
    rounds_without_gain: u8,

    // Cumulative BBR delivery-rate sampling (`ConnectionRateSample`)
    delivered_bytes: u64,
    delivered_time: Option<Instant>,
    first_sent_time: Option<Instant>,
    sent_snaps: VecDeque<SentSnap>,
    on_ack_bytes_this_batch: u64,

    // Per-ACK-batch & per-round delivery tracking
    last_sent_time: Option<Instant>,
    batch_acked_bytes: u64,
    batch_earliest_sent: Option<Instant>,
    batch_latest_ack: Option<Instant>,
    round_sent_bytes: u64,
    round_lost_bytes: u64,
    pacing_bps: u64,
}

impl TunnelBbr {
    pub fn new(config: Arc<TunnelBbrConfig>, now: Instant, current_mtu: u16) -> Self {
        let mtu = (current_mtu as u64).max(BASE_DATAGRAM_SIZE);
        let min_cwnd = MIN_CWND_PKTS * mtu;
        let init_cwnd = config.initial_window.max(INIT_CWND_PKTS * mtu).max(min_cwnd);
        Self {
            config,
            mtu,
            init_cwnd,
            min_cwnd,
            cwnd: init_cwnd,
            mode: BbrMode::Startup,
            is_at_full_bw: false,
            drain_started_at: None,
            cycle_idx: 0,
            cycle_started_at: now,
            max_bw: WindowedMax::default(),
            max_ack_height: WindowedMax::default(),
            agg_epoch_start: None,
            agg_epoch_bytes: 0,
            min_rtt: Duration::ZERO,
            min_rtt_stamp: now,
            batch_min_rtt: None,
            round_min_rtt: None,
            probe_rtt_min_rtt: None,
            probe_rtt_done_at: None,
            was_quiescent: true,
            round_count: 0,
            round_end_pkt: 0,
            max_sent_pkt: 0,
            max_acked_pkt: 0,
            bw_at_last_round: 0,
            rounds_without_gain: 0,
            delivered_bytes: 0,
            delivered_time: None,
            first_sent_time: None,
            sent_snaps: VecDeque::with_capacity(256),
            on_ack_bytes_this_batch: 0,
            last_sent_time: None,
            batch_acked_bytes: 0,
            batch_earliest_sent: None,
            batch_latest_ack: None,
            round_sent_bytes: 0,
            round_lost_bytes: 0,
            pacing_bps: 0,
        }
    }

    #[inline]
    fn bdp_bytes(&self) -> u64 {
        let bw = self.max_bw.get();
        if bw == 0 || self.min_rtt.is_zero() {
            return self.init_cwnd;
        }
        let bdp = (bw as u128 * self.min_rtt.as_micros()) / 1_000_000u128;
        (bdp as u64).max(self.min_cwnd)
    }

    #[inline]
    fn target_cwnd(&self, gain: f64) -> u64 {
        let bw = self.max_bw.get();
        if bw == 0 || self.min_rtt.is_zero() {
            return self.init_cwnd;
        }
        let raw = ((self.bdp_bytes() as f64) * gain) as u64;
        raw.max(self.min_cwnd)
    }

    fn record_ack_sample(&mut self, now: Instant, sent: Instant, bytes: u64) {
        self.delivered_bytes = self.delivered_bytes.saturating_add(bytes);
        self.delivered_time = Some(now);
        if self.first_sent_time.is_none() {
            self.first_sent_time = Some(sent);
        }
        self.on_ack_bytes_this_batch = self.on_ack_bytes_this_batch.saturating_add(bytes);
        self.batch_acked_bytes = self.batch_acked_bytes.saturating_add(bytes);
        self.batch_earliest_sent = Some(match self.batch_earliest_sent {
            Some(prev) if prev <= sent => prev,
            _ => sent,
        });
        self.batch_latest_ack = Some(now);

        // Measure true wire RTT directly from `now - sent` instead of `rtt.min()`, which
        // in `quinn-proto` latches `initial_rtt = 120ms` before the first ACK updates `rtt`.
        let sample_rtt = now.saturating_duration_since(sent);
        if !sample_rtt.is_zero() {
            self.batch_min_rtt =
                Some(self.batch_min_rtt.map_or(sample_rtt, |m| m.min(sample_rtt)));
            self.round_min_rtt =
                Some(self.round_min_rtt.map_or(sample_rtt, |m| m.min(sample_rtt)));
            if self.mode == BbrMode::ProbeRtt {
                self.probe_rtt_min_rtt = Some(
                    self.probe_rtt_min_rtt
                        .map_or(sample_rtt, |m| m.min(sample_rtt)),
                );
            }
            if self.min_rtt.is_zero() || sample_rtt <= self.min_rtt {
                self.min_rtt = sample_rtt;
                self.min_rtt_stamp = now;
            }
        }
    }

    fn apply_new_min_rtt(&mut self, new_min: Duration, now: Instant) {
        if new_min.is_zero() {
            return;
        }
        let old_min = self.min_rtt;
        self.min_rtt = new_min;
        self.min_rtt_stamp = now;
        if !old_min.is_zero()
            && new_min >= old_min.saturating_mul(2)
            && new_min.saturating_sub(old_min) >= Duration::from_millis(5)
        {
            // Path propagation RTT jumped significantly (e.g. route failover or netem change):
            // re-enter Startup so BDP scales rapidly to the new path's delay-bandwidth product.
            self.is_at_full_bw = false;
            self.rounds_without_gain = 0;
            self.bw_at_last_round = 0;
            self.max_bw.reset();
            self.max_ack_height.reset();
            self.drain_started_at = None;
            self.probe_rtt_done_at = None;
            self.mode = BbrMode::Startup;
        }
    }

    #[inline]
    fn round_has_excessive_loss(&self) -> bool {
        if self.round_sent_bytes < EXCESSIVE_LOSS_MIN_SENT {
            return false;
        }
        self.round_lost_bytes.saturating_mul(100)
            > self.round_sent_bytes.saturating_mul(EXCESSIVE_LOSS_RATIO_NUM)
    }

    fn update_ack_aggregation(&mut self, acked: u64, now: Instant) -> u64 {
        let bw = self.max_bw.get();
        if bw == 0 || acked == 0 {
            return 0;
        }
        let Some(epoch_start) = self.agg_epoch_start else {
            self.agg_epoch_start = Some(now);
            self.agg_epoch_bytes = acked;
            return 0;
        };
        let elapsed_us = now.saturating_duration_since(epoch_start).as_micros();
        let expected = ((bw as u128 * elapsed_us) / 1_000_000u128) as u64;
        if self.agg_epoch_bytes <= expected {
            self.agg_epoch_start = Some(now);
            self.agg_epoch_bytes = acked;
            return 0;
        }
        self.agg_epoch_bytes = self.agg_epoch_bytes.saturating_add(acked);
        let extra = self.agg_epoch_bytes.saturating_sub(expected);
        // Cap aggregation bonus to 1.5 * BDP so stretch ACKs help burst tolerance without runaway bloat
        let capped = extra.min((self.bdp_bytes() * 3) / 2);
        self.max_ack_height
            .update(self.round_count, capped, ACK_AGG_WINDOW_ROUNDS);
        capped
    }

    fn enter_probe_bw(&mut self, now: Instant) {
        self.mode = BbrMode::ProbeBw;
        // Start immediately on index 0 (1.35x probe-up) so links coming out of Drain or
        // ProbeRtt immediately verify headroom.
        self.cycle_idx = 0;
        self.cycle_started_at = now;
    }

    fn advance_probe_bw(&mut self, now: Instant, in_flight: u64) {
        let rtt = if self.min_rtt.is_zero() {
            Duration::from_millis(100)
        } else {
            self.min_rtt
        };
        let gain = PROBE_GAIN_CYCLE[self.cycle_idx];
        let elapsed = now.saturating_duration_since(self.cycle_started_at);

        let mut should_advance = elapsed >= rtt;
        if gain > 1.0 {
            // Keep probing up until either 1 full RTT has elapsed AND we reached target inflight
            // (capped at 2 * RTT so app-limited flows never get stuck), only cutting short on
            // truly excessive congestion (>38% loss), NEVER on 20% random packet loss!
            if self.round_has_excessive_loss() {
                should_advance = true;
            } else if elapsed < rtt * 2 && in_flight < self.target_cwnd(gain) {
                should_advance = false;
            }
        } else if gain < 1.0 && in_flight <= self.bdp_bytes() {
            should_advance = true;
        }

        if should_advance {
            self.cycle_idx = (self.cycle_idx + 1) % PROBE_GAIN_CYCLE.len();
            self.cycle_started_at = now;
        }
    }

    fn maybe_handle_probe_rtt(
        &mut self,
        now: Instant,
        in_flight: u64,
        app_limited: bool,
        batch_min_rtt: Option<Duration>,
    ) {
        // Waking from a completely quiescent pipe (`in_flight == 0`) yields a genuinely
        // queue-free RTT sample: update `min_rtt` immediately (even upward on route changes!)
        // without any `ProbeRtt` stall.
        if self.was_quiescent {
            self.was_quiescent = false;
            if let Some(sample_rtt) = batch_min_rtt {
                self.apply_new_min_rtt(sample_rtt, now);
            }
            if self.mode == BbrMode::ProbeRtt {
                self.probe_rtt_done_at = None;
                self.probe_rtt_min_rtt = None;
                if self.is_at_full_bw {
                    self.enter_probe_bw(now);
                } else {
                    self.mode = BbrMode::Startup;
                }
            }
            return;
        }

        let expired = !self.min_rtt.is_zero()
            && now.saturating_duration_since(self.min_rtt_stamp) > MIN_RTT_WINDOW;

        // Low-inflight or app-limited periods never need a ProbeRtt cwnd pause, but MUST NOT
        // blindly refresh `min_rtt_stamp` unless `min_rtt` was actually confirmed or replaced!
        if in_flight <= self.init_cwnd.saturating_mul(2) || app_limited {
            if expired {
                if let Some(sample_rtt) = batch_min_rtt.or(self.round_min_rtt) {
                    self.apply_new_min_rtt(sample_rtt, now);
                }
            }
            if self.mode == BbrMode::ProbeRtt {
                self.probe_rtt_done_at = None;
                self.probe_rtt_min_rtt = None;
                if self.is_at_full_bw {
                    self.enter_probe_bw(now);
                } else {
                    self.mode = BbrMode::Startup;
                }
            }
            return;
        }

        if expired && self.mode != BbrMode::ProbeRtt {
            self.mode = BbrMode::ProbeRtt;
            self.probe_rtt_min_rtt = batch_min_rtt;
            let ref_rtt = batch_min_rtt.unwrap_or(self.min_rtt).max(self.min_rtt);
            let hold = if ref_rtt.is_zero() {
                GENTLE_PROBE_RTT_HOLD
            } else {
                ref_rtt.clamp(Duration::from_millis(40), Duration::from_millis(100))
            };
            self.probe_rtt_done_at = Some(now + hold);
        }

        if self.mode == BbrMode::ProbeRtt {
            if let Some(done_at) = self.probe_rtt_done_at {
                if now >= done_at {
                    let measured = self.probe_rtt_min_rtt.take().or(batch_min_rtt);
                    self.probe_rtt_done_at = None;
                    if let Some(sample_rtt) = measured {
                        self.apply_new_min_rtt(sample_rtt, now);
                    } else {
                        self.min_rtt_stamp = now;
                    }
                    if self.mode == BbrMode::ProbeRtt {
                        if self.is_at_full_bw {
                            self.enter_probe_bw(now);
                        } else {
                            self.mode = BbrMode::Startup;
                        }
                    }
                }
            }
        }
    }

    fn recompute_cwnd_and_pacing(&mut self, bytes_acked: u64, extra_acked: u64) {
        let bw = self.max_bw.get();
        match self.mode {
            BbrMode::Startup => {
                let target = self
                    .target_cwnd(STARTUP_GAIN)
                    .saturating_add(extra_acked)
                    .max(self.init_cwnd);
                self.cwnd = (self.cwnd.saturating_add(bytes_acked)).max(target.min(self.cwnd.saturating_add(bytes_acked * 2)));
                self.pacing_bps = ((bw as f64) * STARTUP_GAIN * 8.0) as u64;
            }
            BbrMode::Drain => {
                // Drain at 0.9x BDP so `quinn-proto`'s window-driven pacer actually drains the
                // Startup queue down to 1.0x BDP and transitions into `ProbeBw`.
                let target = self.target_cwnd(0.9).max(self.min_cwnd);
                self.cwnd = self.cwnd.min(target);
                self.pacing_bps = ((bw as f64) * DRAIN_GAIN * 8.0) as u64;
            }
            BbrMode::ProbeBw => {
                let gain = PROBE_GAIN_CYCLE[self.cycle_idx];
                let cwnd_gain = if gain > 1.0 {
                    PROBE_UP_CWND_GAIN
                } else {
                    1.85
                };
                let agg_bonus = if gain < 1.0 {
                    0
                } else {
                    self.max_ack_height.get().min(self.bdp_bytes() / 2)
                };
                let target = self
                    .target_cwnd(cwnd_gain)
                    .saturating_add(agg_bonus)
                    .max(self.init_cwnd);
                if self.cwnd < target {
                    // Grow briskly during probe-up even when 20% of packets are lost
                    let step = if gain > 1.0 {
                        bytes_acked.saturating_mul(2)
                    } else {
                        bytes_acked
                    };
                    self.cwnd = target.min(self.cwnd.saturating_add(step));
                } else {
                    self.cwnd = target;
                }
                self.pacing_bps = ((bw as f64) * gain * 8.0) as u64;
            }
            BbrMode::ProbeRtt => {
                // Gentle BBRv2 ProbeRtt: 0.75 * BDP floored at init_cwnd (never 4 * MTU!)
                let gentle = self.target_cwnd(0.75).max(self.init_cwnd);
                self.cwnd = self.cwnd.min(gentle);
                self.pacing_bps = (bw * 6).max(1);
            }
        }
        self.cwnd = self.cwnd.max(self.min_cwnd);
    }
}

impl Controller for TunnelBbr {
    fn on_sent(&mut self, now: Instant, bytes: u64, last_packet_number: u64) {
        if self.first_sent_time.is_none() || self.delivered_time.is_none() {
            self.first_sent_time = Some(now);
            self.delivered_time = Some(now);
        }
        let first_sent = self.first_sent_time.unwrap_or(now);
        let deliv_time = self.delivered_time.unwrap_or(now);
        if self.sent_snaps.len() >= 4096 {
            self.sent_snaps.pop_front();
        }
        self.sent_snaps.push_back(SentSnap {
            pkt: last_packet_number,
            sent_at: now,
            delivered_at_send: self.delivered_bytes,
            delivered_time_at_send: deliv_time,
            first_sent_at_send: first_sent,
        });
        self.max_sent_pkt = last_packet_number;
        self.last_sent_time = Some(now);
        self.round_sent_bytes = self.round_sent_bytes.saturating_add(bytes);
    }

    fn on_ack(
        &mut self,
        now: Instant,
        sent: Instant,
        bytes: u64,
        _app_limited: bool,
        _rtt: &quinn_proto::RttEstimator,
    ) {
        self.record_ack_sample(now, sent, bytes);
    }

    fn on_end_acks(
        &mut self,
        now: Instant,
        in_flight: u64,
        app_limited: bool,
        largest_packet_num_acked: Option<u64>,
    ) {
        let bytes_acked = std::mem::take(&mut self.batch_acked_bytes);
        let batch_min_rtt = self.batch_min_rtt.take();
        let via_on_ack = std::mem::take(&mut self.on_ack_bytes_this_batch);
        if bytes_acked > via_on_ack {
            // Support synthetic unit-test batches that populate `batch_acked_bytes` directly.
            self.delivered_bytes = self
                .delivered_bytes
                .saturating_add(bytes_acked - via_on_ack);
            self.delivered_time = Some(now);
        }
        let earliest_opt = self.batch_earliest_sent.take();
        let latest_opt = self.batch_latest_ack.take();

        if let Some(largest) = largest_packet_num_acked {
            self.max_acked_pkt = self.max_acked_pkt.max(largest);
        }

        let rtt_floor = (self.min_rtt / 4).max(Duration::from_micros(500));
        let mut matched_snap: Option<SentSnap> = None;
        if let Some(largest) = largest_packet_num_acked {
            while let Some(&front) = self.sent_snaps.front() {
                if front.pkt <= largest {
                    matched_snap = self.sent_snaps.pop_front();
                } else {
                    break;
                }
            }
        }

        if let Some(snap) = matched_snap {
            self.first_sent_time = Some(snap.sent_at);
            let delivered_delta = self.delivered_bytes.saturating_sub(snap.delivered_at_send);
            if delivered_delta > 0 {
                let ack_elapsed = now.saturating_duration_since(snap.delivered_time_at_send);
                let send_elapsed = snap.sent_at.saturating_duration_since(snap.first_sent_at_send);
                let interval = ack_elapsed.max(send_elapsed).max(rtt_floor);
                let delivery_bw =
                    ((delivered_delta as u128 * 1_000_000u128) / interval.as_micros().max(1)) as u64;
                if !app_limited || delivery_bw > self.max_bw.get() {
                    self.max_bw
                        .update(self.round_count, delivery_bw, BW_WINDOW_ROUNDS);
                }
            }
        } else if let (Some(earliest_sent), Some(ack_now)) = (earliest_opt, latest_opt) {
            if bytes_acked > 0 {
                let span = ack_now
                    .saturating_duration_since(earliest_sent)
                    .max(rtt_floor);
                let batch_bw =
                    ((bytes_acked as u128 * 1_000_000u128) / span.as_micros().max(1)) as u64;
                if !app_limited || batch_bw > self.max_bw.get() {
                    self.max_bw
                        .update(self.round_count, batch_bw, BW_WINDOW_ROUNDS);
                }
            }
        }

        let extra_acked = self.update_ack_aggregation(bytes_acked, now);

        let mut is_round_start = false;
        if bytes_acked > 0 && self.max_acked_pkt > self.round_end_pkt {
            is_round_start = true;
            self.round_end_pkt = self.max_sent_pkt;
            self.round_count = self.round_count.saturating_add(1);
        }

        if is_round_start && !self.is_at_full_bw && !app_limited {
            let bw = self.max_bw.get();
            let target = ((self.bw_at_last_round as f64) * STARTUP_GROWTH_TARGET) as u64;
            if bw >= target && bw > 0 {
                self.bw_at_last_round = bw;
                self.rounds_without_gain = 0;
                self.max_ack_height.reset();
            } else {
                self.rounds_without_gain = self.rounds_without_gain.saturating_add(1);
                if self.rounds_without_gain >= STARTUP_FULL_BW_ROUNDS
                    || (self.round_count >= 3 && self.round_has_excessive_loss())
                {
                    self.is_at_full_bw = true;
                }
            }
        }

        if is_round_start {
            self.round_sent_bytes = 0;
            self.round_lost_bytes = 0;
            self.round_min_rtt = batch_min_rtt;
        }

        if self.mode == BbrMode::Startup && self.is_at_full_bw {
            self.mode = BbrMode::Drain;
            self.drain_started_at = Some(now);
        }
        if self.mode == BbrMode::Drain {
            let max_drain = if self.min_rtt.is_zero() {
                Duration::from_millis(200)
            } else {
                (self.min_rtt * 3) / 2
            };
            let drain_timed_out = self
                .drain_started_at
                .is_some_and(|st| now.saturating_duration_since(st) >= max_drain);
            if in_flight <= self.bdp_bytes() || drain_timed_out {
                self.drain_started_at = None;
                self.enter_probe_bw(now);
            }
        }
        if self.mode == BbrMode::ProbeBw {
            self.advance_probe_bw(now, in_flight);
        }

        self.maybe_handle_probe_rtt(now, in_flight, app_limited, batch_min_rtt);
        self.recompute_cwnd_and_pacing(bytes_acked, extra_acked);

        if in_flight == 0 {
            self.was_quiescent = true;
            self.first_sent_time = None;
        }
    }

    fn on_congestion_event(
        &mut self,
        _now: Instant,
        _sent: Instant,
        is_persistent_congestion: bool,
        lost_bytes: u64,
    ) {
        self.round_lost_bytes = self.round_lost_bytes.saturating_add(lost_bytes);
        if is_persistent_congestion {
            // Only true multi-PTO blackout triggers a multiplicative reset, floored at init_cwnd.
            self.cwnd = ((self.cwnd * 7) / 10).max(self.init_cwnd);
        }
    }

    fn on_mtu_update(&mut self, new_mtu: u16) {
        self.mtu = (new_mtu as u64).max(BASE_DATAGRAM_SIZE);
        self.min_cwnd = MIN_CWND_PKTS * self.mtu;
        self.init_cwnd = self
            .config
            .initial_window
            .max(INIT_CWND_PKTS * self.mtu)
            .max(self.min_cwnd);
        self.cwnd = self.cwnd.max(self.min_cwnd);
    }

    fn window(&self) -> u64 {
        self.cwnd
    }

    fn metrics(&self) -> ControllerMetrics {
        let mut m = ControllerMetrics::default();
        m.congestion_window = self.cwnd;
        if self.pacing_bps > 0 {
            m.pacing_rate = Some(self.pacing_bps);
        }
        m
    }

    fn clone_box(&self) -> Box<dyn Controller> {
        Box::new(self.clone())
    }

    fn initial_window(&self) -> u64 {
        self.init_cwnd
    }

    fn into_any(self: Box<Self>) -> Box<dyn Any> {
        self
    }
}

const BRUTAL_SLOT_COUNT: usize = 5;
const BRUTAL_MIN_SAMPLE_PKTS: u64 = 50;
const BRUTAL_MIN_ACK_RATE: f64 = 0.5;
const BRUTAL_CWND_MULTIPLIER: f64 = 1.25;
const BRUTAL_MAX_CWND: u64 = 128 * 1024 * 1024;

#[derive(Debug, Clone, Copy, Default)]
struct BrutalSlot {
    sec: u64,
    acked_bytes: u64,
    lost_bytes: u64,
}

#[derive(Debug, Clone)]
pub struct TunnelBrutal {
    epoch: Instant,
    last_now: Instant,
    mtu: u64,
    target_bps: u64,
    rtt: Duration,
    slots: [BrutalSlot; BRUTAL_SLOT_COUNT],
}

impl TunnelBrutal {
    pub fn new(now: Instant, current_mtu: u16, target_bps: u64) -> Self {
        let mtu = (current_mtu as u64).max(BASE_DATAGRAM_SIZE);
        Self {
            epoch: now,
            last_now: now,
            mtu,
            target_bps,
            rtt: Duration::ZERO,
            slots: [BrutalSlot::default(); BRUTAL_SLOT_COUNT],
        }
    }

    #[inline]
    fn slot_sec(&self, now: Instant) -> u64 {
        now.saturating_duration_since(self.epoch)
            .as_secs()
            .saturating_add(1)
    }

    #[inline]
    fn slot_mut(&mut self, now: Instant) -> &mut BrutalSlot {
        let sec = self.slot_sec(now);
        let idx = (sec as usize) % BRUTAL_SLOT_COUNT;
        if self.slots[idx].sec != sec {
            self.slots[idx] = BrutalSlot {
                sec,
                acked_bytes: 0,
                lost_bytes: 0,
            };
        }
        &mut self.slots[idx]
    }

    pub fn set_target_bps(&mut self, bps: u64) {
        self.target_bps = bps;
    }

    pub fn observe_ack(
        &mut self,
        now: Instant,
        sent: Instant,
        bytes: u64,
        est_rtt: Option<Duration>,
    ) {
        if now > self.last_now {
            self.last_now = now;
        }
        let sample = est_rtt
            .filter(|d| !d.is_zero())
            .unwrap_or_else(|| now.saturating_duration_since(sent));
        if !sample.is_zero() {
            if est_rtt.is_some() || self.rtt.is_zero() {
                self.rtt = sample;
            } else {
                let smoothed_ns = (self.rtt.as_nanos() * 7 + sample.as_nanos()) / 8;
                self.rtt = Duration::from_nanos(smoothed_ns as u64);
            }
        }
        let slot = self.slot_mut(self.last_now);
        slot.acked_bytes = slot.acked_bytes.saturating_add(bytes);
    }

    pub fn observe_loss(&mut self, now: Instant, lost_bytes: u64) {
        if now > self.last_now {
            self.last_now = now;
        }
        let slot = self.slot_mut(self.last_now);
        slot.lost_bytes = slot.lost_bytes.saturating_add(lost_bytes);
    }

    pub fn ack_rate(&self, now: Instant) -> f64 {
        let cur_sec = self.slot_sec(now);
        let mut acked = 0u64;
        let mut lost = 0u64;
        for s in &self.slots {
            if s.sec > 0 && cur_sec.saturating_sub(s.sec) < BRUTAL_SLOT_COUNT as u64 {
                acked = acked.saturating_add(s.acked_bytes);
                lost = lost.saturating_add(s.lost_bytes);
            }
        }
        let total = acked.saturating_add(lost);
        if total < BRUTAL_MIN_SAMPLE_PKTS.saturating_mul(self.mtu) || total == 0 {
            return 1.0;
        }
        ((acked as f64) / (total as f64)).clamp(BRUTAL_MIN_ACK_RATE, 1.0)
    }

    pub fn window_for_bps(&self, bps: u64, now: Instant) -> u64 {
        if bps == 0 {
            return INIT_CWND_PKTS * self.mtu;
        }
        let eff_rtt = if self.rtt.is_zero() {
            Duration::from_millis(100)
        } else {
            self.rtt.max(Duration::from_millis(1))
        };
        let ack_rate = self.ack_rate(now);
        let raw = ((bps as f64) * eff_rtt.as_secs_f64() * BRUTAL_CWND_MULTIPLIER / ack_rate) as u64;
        raw.clamp(MIN_CWND_PKTS * self.mtu, BRUTAL_MAX_CWND)
    }
}

impl Controller for TunnelBrutal {
    fn on_sent(&mut self, now: Instant, _bytes: u64, _last_packet_number: u64) {
        if now > self.last_now {
            self.last_now = now;
        }
    }

    fn on_ack(
        &mut self,
        now: Instant,
        sent: Instant,
        bytes: u64,
        _app_limited: bool,
        rtt: &quinn_proto::RttEstimator,
    ) {
        self.observe_ack(now, sent, bytes, Some(rtt.get()));
    }

    fn on_end_acks(
        &mut self,
        now: Instant,
        _in_flight: u64,
        _app_limited: bool,
        _largest_packet_num_acked: Option<u64>,
    ) {
        if now > self.last_now {
            self.last_now = now;
        }
    }

    fn on_congestion_event(
        &mut self,
        now: Instant,
        _sent: Instant,
        _is_persistent_congestion: bool,
        lost_bytes: u64,
    ) {
        self.observe_loss(now, lost_bytes);
    }

    fn on_mtu_update(&mut self, new_mtu: u16) {
        self.mtu = (new_mtu as u64).max(BASE_DATAGRAM_SIZE);
    }

    fn window(&self) -> u64 {
        self.window_for_bps(self.target_bps, self.last_now)
    }

    fn metrics(&self) -> ControllerMetrics {
        let mut m = ControllerMetrics::default();
        m.congestion_window = self.window();
        if self.target_bps > 0 {
            let comp = ((self.target_bps as f64) / self.ack_rate(self.last_now)) as u64;
            m.pacing_rate = Some(comp.saturating_mul(8));
        }
        m
    }

    fn clone_box(&self) -> Box<dyn Controller> {
        Box::new(self.clone())
    }

    fn initial_window(&self) -> u64 {
        self.window()
    }

    fn into_any(self: Box<Self>) -> Box<dyn Any> {
        self
    }
}

#[derive(Debug, Clone, Default)]
pub struct Hy2CongestionConfig {
    initial_brutal_bps: u64,
}

impl Hy2CongestionConfig {
    pub fn new(initial_brutal_bps: u64) -> Self {
        Self { initial_brutal_bps }
    }
}

impl ControllerFactory for Hy2CongestionConfig {
    fn build(self: Arc<Self>, now: Instant, current_mtu: u16) -> Box<dyn Controller> {
        Box::new(Hy2CongestionController::new(
            now,
            current_mtu,
            self.initial_brutal_bps,
        ))
    }
}

#[derive(Debug, Clone)]
pub struct Hy2CongestionController {
    bbr: TunnelBbr,
    brutal: TunnelBrutal,
    brutal_bps: Arc<AtomicU64>,
}

impl Hy2CongestionController {
    pub fn new(now: Instant, current_mtu: u16, initial_brutal_bps: u64) -> Self {
        Self {
            bbr: TunnelBbr::new(Arc::new(TunnelBbrConfig::default()), now, current_mtu),
            brutal: TunnelBrutal::new(now, current_mtu, initial_brutal_bps),
            brutal_bps: Arc::new(AtomicU64::new(initial_brutal_bps)),
        }
    }

    pub fn brutal_rate_handle(&self) -> Arc<AtomicU64> {
        self.brutal_bps.clone()
    }

    pub fn record_ack_sample(&mut self, now: Instant, sent: Instant, bytes: u64) {
        self.brutal.observe_ack(now, sent, bytes, None);
        if self.brutal_bps.load(Ordering::Relaxed) == 0 {
            self.bbr.record_ack_sample(now, sent, bytes);
        }
    }
}

pub fn set_connection_brutal_bps(conn: &quinn::Connection, bps: u64) -> bool {
    if let Ok(ctrl) = conn
        .congestion_state()
        .into_any()
        .downcast::<Hy2CongestionController>()
    {
        ctrl.brutal_bps.store(bps, Ordering::Release);
        true
    } else {
        false
    }
}

impl Controller for Hy2CongestionController {
    fn on_sent(&mut self, now: Instant, bytes: u64, last_packet_number: u64) {
        let bps = self.brutal_bps.load(Ordering::Relaxed);
        if bps > 0 {
            self.brutal.set_target_bps(bps);
            self.brutal.on_sent(now, bytes, last_packet_number);
        } else {
            self.bbr.on_sent(now, bytes, last_packet_number);
        }
    }

    fn on_ack(
        &mut self,
        now: Instant,
        sent: Instant,
        bytes: u64,
        app_limited: bool,
        rtt: &quinn_proto::RttEstimator,
    ) {
        self.brutal.observe_ack(now, sent, bytes, Some(rtt.get()));
        if self.brutal_bps.load(Ordering::Relaxed) == 0 {
            self.bbr.on_ack(now, sent, bytes, app_limited, rtt);
        }
    }

    fn on_end_acks(
        &mut self,
        now: Instant,
        in_flight: u64,
        app_limited: bool,
        largest_packet_num_acked: Option<u64>,
    ) {
        let bps = self.brutal_bps.load(Ordering::Relaxed);
        if bps > 0 {
            self.brutal.set_target_bps(bps);
            self.brutal
                .on_end_acks(now, in_flight, app_limited, largest_packet_num_acked);
        } else {
            self.bbr
                .on_end_acks(now, in_flight, app_limited, largest_packet_num_acked);
        }
    }

    fn on_congestion_event(
        &mut self,
        now: Instant,
        sent: Instant,
        is_persistent_congestion: bool,
        lost_bytes: u64,
    ) {
        self.brutal.observe_loss(now, lost_bytes);
        if self.brutal_bps.load(Ordering::Relaxed) == 0 {
            self.bbr
                .on_congestion_event(now, sent, is_persistent_congestion, lost_bytes);
        }
    }

    fn on_mtu_update(&mut self, new_mtu: u16) {
        self.brutal.on_mtu_update(new_mtu);
        self.bbr.on_mtu_update(new_mtu);
    }

    fn window(&self) -> u64 {
        let bps = self.brutal_bps.load(Ordering::Relaxed);
        if bps > 0 {
            self.brutal.window_for_bps(bps, self.brutal.last_now)
        } else {
            self.bbr.window()
        }
    }

    fn metrics(&self) -> ControllerMetrics {
        let bps = self.brutal_bps.load(Ordering::Relaxed);
        if bps > 0 {
            let mut m = ControllerMetrics::default();
            m.congestion_window = self.brutal.window_for_bps(bps, self.brutal.last_now);
            let comp = ((bps as f64) / self.brutal.ack_rate(self.brutal.last_now)) as u64;
            m.pacing_rate = Some(comp.saturating_mul(8));
            m
        } else {
            self.bbr.metrics()
        }
    }

    fn clone_box(&self) -> Box<dyn Controller> {
        Box::new(self.clone())
    }

    fn initial_window(&self) -> u64 {
        let bps = self.brutal_bps.load(Ordering::Relaxed);
        if bps > 0 {
            self.brutal.window_for_bps(bps, self.brutal.last_now)
        } else {
            self.bbr.initial_window()
        }
    }

    fn into_any(self: Box<Self>) -> Box<dyn Any> {
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn idle_21s_wakeup_never_stalls_in_probe_rtt_or_collapses_cwnd() {
        let cfg = Arc::new(TunnelBbrConfig::default());
        let t0 = Instant::now();
        let mut bbr = TunnelBbr::new(cfg, t0, 1200);
        bbr.min_rtt = Duration::from_millis(170);
        bbr.min_rtt_stamp = t0;
        bbr.is_at_full_bw = true;
        bbr.mode = BbrMode::ProbeBw;
        bbr.max_bw.update(1, 6_000_000, BW_WINDOW_ROUNDS); // 6 MB/s -> ~1 MiB BDP
        bbr.cwnd = 2 * 1024 * 1024;
        bbr.was_quiescent = true;

        // Connection sits completely idle for 21s (well past Quinn BBR's 10s min_rtt expiry!)
        let t_idle = t0 + Duration::from_secs(21);
        bbr.on_sent(t_idle, 64 * 1200, 10);
        bbr.on_end_acks(t_idle + Duration::from_millis(170), 32 * 1200, false, Some(5));

        assert_ne!(
            bbr.mode,
            BbrMode::ProbeRtt,
            "waking from 21s idle must NOT enter ProbeRtt stall"
        );
        assert!(
            bbr.window() >= 1024 * 1024,
            "cwnd after 21s idle wakeup must preserve warm BDP instead of collapsing to 4*MTU, got {}",
            bbr.window()
        );
    }

    #[test]
    fn startup_and_probe_bw_climb_through_20_percent_random_packet_loss() {
        let cfg = Arc::new(TunnelBbrConfig::default());
        let mut now = Instant::now();
        let mut bbr = TunnelBbr::new(cfg, now, 1200);
        bbr.min_rtt = Duration::from_millis(170);
        let init_w = bbr.window();
        assert!(init_w >= INIT_CWND_PKTS * 1200);

        let mut pkt = 1u64;
        // Simulate 4 Startup rounds with 20% random packet loss and doubling delivery rate
        for r in 1..=4u64 {
            let sent_bytes = (64 * 1200) * r * 2;
            let lost_bytes = sent_bytes / 5; // 20% packet loss!
            let acked_bytes = sent_bytes - lost_bytes;
            let send_at = now;
            pkt += 64 * r;
            bbr.on_sent(send_at, sent_bytes, pkt);
            now += Duration::from_millis(170);
            bbr.on_congestion_event(now, send_at, false, lost_bytes);
            bbr.batch_acked_bytes = acked_bytes;
            bbr.batch_earliest_sent = Some(send_at);
            bbr.batch_latest_ack = Some(now);
            bbr.on_end_acks(now, sent_bytes / 2, false, Some(pkt));
        }

        assert!(
            !bbr.is_at_full_bw,
            "20% random loss while bandwidth is still growing must NOT prematurely abort Startup"
        );
        assert!(
            bbr.window() > init_w * 3,
            "window must scale up across Startup despite 20% random loss: init={} cur={}",
            init_w,
            bbr.window()
        );

        // Enter ProbeBw 1.35x phase and verify 20% loss does NOT abort the 1.35x probe early
        bbr.is_at_full_bw = true;
        bbr.enter_probe_bw(now);
        assert_eq!(bbr.cycle_idx, 0);
        let send_at = now;
        pkt += 50;
        bbr.on_sent(send_at, 120_000, pkt);
        now += Duration::from_millis(60); // < 170ms min_rtt
        bbr.on_congestion_event(now, send_at, false, 24_000); // 20% loss
        bbr.batch_acked_bytes = 96_000;
        bbr.batch_earliest_sent = Some(send_at);
        bbr.batch_latest_ack = Some(now);
        bbr.on_end_acks(now, 80_000, false, Some(pkt));
        assert_eq!(
            bbr.cycle_idx, 0,
            "20% random loss before 1 RTT / target inflight must NOT abort 1.35x ProbeBw cycle"
        );
    }

    #[test]
    fn fragmented_micro_acks_sample_true_delivery_rate_and_exit_drain() {
        let cfg = Arc::new(TunnelBbrConfig::default());
        let t0 = Instant::now();
        let rtt = Duration::from_millis(170);
        let mut bbr = TunnelBbr::new(cfg, t0, 1200);

        // Simulate a continuous 12.5 MB/s (100 Mbps) stream (25 KB sent every 2ms across ~1.36s = 8 RTTs)
        // where every single packet is ACKed individually in tiny 25 KB micro-batches 2ms apart!
        #[derive(Clone, Copy)]
        enum Ev {
            Send(Instant, u64, u64),
            Ack(Instant, Instant, u64, u64),
        }
        let mut events = Vec::with_capacity(1360);
        for pkt in 1..=680u64 {
            let t_send = t0 + Duration::from_millis((pkt - 1) * 2);
            let t_ack = t_send + rtt;
            events.push(Ev::Send(t_send, pkt, 25_000));
            events.push(Ev::Ack(t_ack, t_send, pkt, 25_000));
        }
        events.sort_by_key(|ev| match *ev {
            Ev::Send(t, _, _) => (t, 0u8),
            Ev::Ack(t, _, _, _) => (t, 1u8),
        });

        let mut in_flight = 0u64;
        for ev in events {
            match ev {
                Ev::Send(t_send, pkt, chunk) => {
                    bbr.on_sent(t_send, chunk, pkt);
                    in_flight += chunk;
                }
                Ev::Ack(t_ack, t_send, pkt, chunk) => {
                    in_flight = in_flight.saturating_sub(chunk);
                    bbr.record_ack_sample(t_ack, t_send, chunk);
                    bbr.on_end_acks(t_ack, in_flight, false, Some(pkt));
                }
            }
        }

        assert_eq!(bbr.min_rtt, rtt, "min_rtt must track true 170ms sample");
        assert!(
            bbr.max_bw.get() >= 11_000_000,
            "fragmented micro-ACKs must still measure ~12.5 MB/s true delivery rate, got {} B/s",
            bbr.max_bw.get()
        );
        assert!(
            bbr.is_at_full_bw,
            "plateau at bottleneck rate must exit Startup"
        );
        assert_eq!(
            bbr.mode,
            BbrMode::ProbeBw,
            "TunnelBbr must exit Drain into ProbeBw instead of getting stuck in Drain"
        );
        assert!(
            bbr.window() >= 2 * 1024 * 1024,
            "ProbeBw cwnd at 12.5 MB/s * 170ms must be >= 2 MiB, got {}",
            bbr.window()
        );
    }

    #[test]
    fn tunnel_bbr_adapts_min_rtt_upward_when_link_rtt_jumps_from_loopback_to_30ms_under_loss() {
        let cfg = Arc::new(TunnelBbrConfig::default());
        let mut now = Instant::now();
        let mut bbr = TunnelBbr::new(cfg, now, 1200);
        let mut pkt = 1u64;

        // 1) Initial handshake & control traffic on 0.15ms loopback
        for _ in 0..5 {
            let send_at = now;
            pkt += 4;
            bbr.on_sent(send_at, 4 * 1200, pkt);
            now += Duration::from_micros(150);
            bbr.record_ack_sample(now, send_at, 4 * 1200);
            bbr.on_end_acks(now, 0, false, Some(pkt));
        }
        assert_eq!(bbr.min_rtt, Duration::from_micros(150));

        // 2) Brief 1.5s quiescent pause while route switches to 30ms RTT + 5% random loss
        //    on an ~800 Mbps (100 MB/s -> 3 MB BDP) link
        now += Duration::from_millis(1500);
        let new_rtt = Duration::from_millis(30);
        let link_rate_bps: u64 = 100_000_000; // 100 MB/s = 800 Mbps

        for round in 0..8u64 {
            let target_send = bbr
                .window()
                .min(((link_rate_bps as u128 * new_rtt.as_micros()) / 1_000_000) as u64 * 2);
            let steps = 10u64;
            let chunk = (target_send / steps).max(1200);
            let step_dt = new_rtt / (steps as u32);
            let mut sent_records = Vec::with_capacity(steps as usize);
            let mut in_flight = 0u64;
            for _ in 0..steps {
                pkt += 1;
                bbr.on_sent(now, chunk, pkt);
                in_flight += chunk;
                sent_records.push((now, pkt, chunk));
                now += step_dt;
            }
            for (idx, (s_at, p_no, sz)) in sent_records.into_iter().enumerate() {
                let ack_at = s_at + new_rtt;
                if ack_at > now {
                    now = ack_at;
                }
                in_flight = in_flight.saturating_sub(sz);
                // 5% packet loss (1 in 20 chunks lost)
                if (round as usize * 10 + idx) % 20 == 7 {
                    bbr.on_congestion_event(now, s_at, false, sz);
                } else {
                    bbr.record_ack_sample(now, s_at, sz);
                    bbr.on_end_acks(now, in_flight.max(1200), false, Some(p_no));
                }
            }
        }

        assert!(
            bbr.min_rtt >= Duration::from_millis(28) && bbr.min_rtt <= Duration::from_millis(35),
            "min_rtt must adapt upward from 0.15ms to ~30ms after route change, got {:?}",
            bbr.min_rtt
        );
        assert!(
            bbr.window() >= 2 * 1024 * 1024,
            "window() must scale up to full 30ms BDP (>= 2 MiB) under 5% loss instead of freezing near init_cwnd, got {}",
            bbr.window()
        );
    }

    #[test]
    fn tunnel_bbr_probe_rtt_replaces_stale_loopback_min_rtt_without_quiescence() {
        let cfg = Arc::new(TunnelBbrConfig::default());
        let mut now = Instant::now();
        let mut bbr = TunnelBbr::new(cfg, now, 1200);
        let mut pkt = 1u64;

        // Latch 0.15ms min_rtt without leaving connection quiescent (`in_flight > 0`)
        let s0 = now;
        bbr.on_sent(s0, 10 * 1200, pkt);
        now += Duration::from_micros(150);
        bbr.record_ack_sample(now, s0, 5 * 1200);
        bbr.on_end_acks(now, 5 * 1200, false, Some(pkt));
        assert_eq!(bbr.min_rtt, Duration::from_micros(150));

        // Now wire RTT jumps to 30ms + 5% loss while traffic NEVER goes quiescent (`in_flight > 0`)
        // Across 12 seconds (past 10s MIN_RTT_WINDOW), stale 0.15ms MUST expire and scale cwnd!
        let new_rtt = Duration::from_millis(30);
        for step in 0..420u64 {
            let send_bytes = (bbr.window() / 2).clamp(4 * 1200, 1500 * 1024);
            let s_at = now;
            pkt += 1;
            bbr.on_sent(s_at, send_bytes, pkt);
            now += new_rtt;
            if step % 20 == 3 {
                let lost = send_bytes / 10;
                bbr.on_congestion_event(now, s_at, false, lost);
                bbr.record_ack_sample(now, s_at, send_bytes - lost);
            } else {
                bbr.record_ack_sample(now, s_at, send_bytes);
            }
            bbr.on_end_acks(now, send_bytes / 2, false, Some(pkt));
        }

        assert!(
            bbr.min_rtt >= Duration::from_millis(28) && bbr.min_rtt <= Duration::from_millis(35),
            "stale 0.15ms min_rtt must expire without quiescence and update to ~30ms, got {:?}",
            bbr.min_rtt
        );
        assert!(
            bbr.window() >= 2 * 1024 * 1024,
            "window() must expand after ProbeRtt updates min_rtt to 30ms, got {}",
            bbr.window()
        );
    }

    #[test]
    fn tunnel_brutal_compensates_loss_up_to_cap_and_adaptive_cc_switches_live() {
        let mut now = Instant::now();
        let mut ctrl = Hy2CongestionController::new(now, 1200, 0);
        assert_eq!(ctrl.initial_window(), 32 * 1200);

        // Handshake ACK at 30ms while still in BBR mode (brutal_bps == 0)
        let s0 = now;
        ctrl.on_sent(s0, 1200, 1);
        now += Duration::from_millis(30);
        ctrl.record_ack_sample(now, s0, 1200);
        ctrl.on_end_acks(now, 0, false, Some(1));

        // Dynamically activate Brutal at 500 Mbps (62.5 MB/s) via cloned state handle,
        // mirroring `set_connection_brutal_bps(&conn, 62_500_000)` after HTTP/3 `/auth`.
        let handle = ctrl
            .clone_box()
            .into_any()
            .downcast::<Hy2CongestionController>()
            .expect("downcast Hy2CongestionController")
            .brutal_rate_handle();
        let target_bps: u64 = 62_500_000; // 500 Mbps
        handle.store(target_bps, Ordering::Release);

        // Clean 30ms RTT window: cwnd == 62_500_000 * 0.030 * 1.25 == 2_343_750 bytes
        let base_cwnd = ctrl.window();
        assert!(
            (2_200_000..=2_500_000).contains(&base_cwnd),
            "clean 500 Mbps @ 30ms Brutal cwnd should be ~2.34 MB, got {}",
            base_cwnd
        );
        assert_eq!(ctrl.metrics().pacing_rate, Some(target_bps * 8));

        // Feed 100 packets with 20% random packet loss (80 ACKed, 20 lost -> ack_rate = 0.80)
        for i in 0..100u64 {
            let s_at = now;
            ctrl.on_sent(s_at, 1200, 10 + i);
            if i % 5 == 0 {
                ctrl.on_congestion_event(now + Duration::from_millis(30), s_at, true, 1200);
            } else {
                ctrl.record_ack_sample(now + Duration::from_millis(30), s_at, 1200);
            }
        }
        now += Duration::from_millis(30);
        ctrl.on_end_acks(now, 100_000, false, Some(109));

        let loss20_cwnd = ctrl.window();
        // 1 / 0.80 = 1.25x base_cwnd (~2,929,687 bytes), NEVER halved even on persistent_congestion!
        assert!(
            (2_800_000..=3_100_000).contains(&loss20_cwnd),
            "20% loss must scale Brutal cwnd by 1/0.8 (~2.93 MB), got {}",
            loss20_cwnd
        );

        // Advance >5s to roll slots, then feed 75% packet loss -> compensation MUST cap at 2.0x!
        now += Duration::from_secs(6);
        for i in 0..100u64 {
            let s_at = now;
            ctrl.on_sent(s_at, 1200, 200 + i);
            if i % 4 != 0 {
                ctrl.on_congestion_event(now + Duration::from_millis(30), s_at, false, 1200);
            } else {
                ctrl.record_ack_sample(now + Duration::from_millis(30), s_at, 1200);
            }
        }
        now += Duration::from_millis(30);
        ctrl.on_end_acks(now, 100_000, false, Some(299));

        let capped_cwnd = ctrl.window();
        assert!(
            (4_500_000..=4_900_000).contains(&capped_cwnd),
            "75% loss must cap Brutal cwnd compensation at 2.0x (~4.69 MB), got {}",
            capped_cwnd
        );
    }
}

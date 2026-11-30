use std::any::Any;
use std::collections::VecDeque;
use std::sync::Arc;
use std::time::{Duration, Instant};

use quinn::congestion::{Controller, ControllerFactory, ControllerMetrics};

const BASE_DATAGRAM_SIZE: u64 = 1200;
const INIT_CWND_PKTS: u64 = 64;
const MIN_CWND_PKTS: u64 = 32;

const STARTUP_GAIN: f64 = 2.885;
const DRAIN_GAIN: f64 = 1.0 / STARTUP_GAIN;
const CRUISE_CWND_GAIN: f64 = 2.25;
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
const MIN_RTT_WINDOW: Duration = Duration::from_secs(30);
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
#[derive(Debug, Clone)]
pub struct TunnelBbr {
    config: Arc<TunnelBbrConfig>,
    mtu: u64,
    init_cwnd: u64,
    min_cwnd: u64,
    cwnd: u64,

    mode: BbrMode,
    is_at_full_bw: bool,
    cycle_idx: usize,
    cycle_started_at: Instant,

    max_bw: WindowedMax,
    max_ack_height: WindowedMax,
    agg_epoch_start: Option<Instant>,
    agg_epoch_bytes: u64,

    min_rtt: Duration,
    min_rtt_stamp: Instant,
    probe_rtt_done_at: Option<Instant>,
    was_quiescent: bool,

    round_count: u64,
    round_end_pkt: u64,
    max_sent_pkt: u64,
    max_acked_pkt: u64,

    bw_at_last_round: u64,
    rounds_without_gain: u8,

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
            cycle_idx: 0,
            cycle_started_at: now,
            max_bw: WindowedMax::default(),
            max_ack_height: WindowedMax::default(),
            agg_epoch_start: None,
            agg_epoch_bytes: 0,
            min_rtt: Duration::ZERO,
            min_rtt_stamp: now,
            probe_rtt_done_at: None,
            was_quiescent: true,
            round_count: 0,
            round_end_pkt: 0,
            max_sent_pkt: 0,
            max_acked_pkt: 0,
            bw_at_last_round: 0,
            rounds_without_gain: 0,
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

    fn maybe_handle_probe_rtt(&mut self, now: Instant, in_flight: u64, app_limited: bool) {
        // Any low-inflight moment (idle wakeups, interactive pauses, sparse requests) already
        // yields queue-free RTT samples — refresh the stamp with ZERO ProbeRtt pause!
        if in_flight <= self.init_cwnd.saturating_mul(2) || self.was_quiescent || app_limited {
            if !self.min_rtt.is_zero() {
                self.min_rtt_stamp = now;
            }
            self.was_quiescent = false;
            if self.mode == BbrMode::ProbeRtt {
                if self.is_at_full_bw {
                    self.enter_probe_bw(now);
                } else {
                    self.mode = BbrMode::Startup;
                }
                self.probe_rtt_done_at = None;
            }
            return;
        }

        let expired = !self.min_rtt.is_zero()
            && now.saturating_duration_since(self.min_rtt_stamp) > MIN_RTT_WINDOW;
        if expired && self.mode != BbrMode::ProbeRtt {
            self.mode = BbrMode::ProbeRtt;
            let hold = if self.min_rtt.is_zero() {
                GENTLE_PROBE_RTT_HOLD
            } else {
                (self.min_rtt / 2).clamp(Duration::from_millis(40), GENTLE_PROBE_RTT_HOLD)
            };
            self.probe_rtt_done_at = Some(now + hold);
        }

        if self.mode == BbrMode::ProbeRtt {
            if let Some(done_at) = self.probe_rtt_done_at {
                if now >= done_at {
                    self.min_rtt_stamp = now;
                    self.probe_rtt_done_at = None;
                    if self.is_at_full_bw {
                        self.enter_probe_bw(now);
                    } else {
                        self.mode = BbrMode::Startup;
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
                let target = self.target_cwnd(CRUISE_CWND_GAIN).max(self.init_cwnd);
                self.cwnd = self.cwnd.min(target);
                self.pacing_bps = ((bw as f64) * DRAIN_GAIN * 8.0) as u64;
            }
            BbrMode::ProbeBw => {
                let gain = PROBE_GAIN_CYCLE[self.cycle_idx];
                let cwnd_gain = if gain > 1.0 {
                    PROBE_UP_CWND_GAIN
                } else {
                    CRUISE_CWND_GAIN
                };
                let target = self
                    .target_cwnd(cwnd_gain)
                    .saturating_add(self.max_ack_height.get())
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
        self.max_sent_pkt = last_packet_number;
        self.last_sent_time = Some(now);
        self.round_sent_bytes = self.round_sent_bytes.saturating_add(bytes);
    }

    fn on_ack(
        &mut self,
        now: Instant,
        sent: Instant,
        bytes: u64,
        app_limited: bool,
        rtt: &quinn_proto::RttEstimator,
    ) {
        self.batch_acked_bytes = self.batch_acked_bytes.saturating_add(bytes);
        self.batch_earliest_sent = Some(match self.batch_earliest_sent {
            Some(prev) if prev <= sent => prev,
            _ => sent,
        });
        self.batch_latest_ack = Some(now);

        let sample_rtt = rtt.min();
        if !sample_rtt.is_zero() {
            let expired = now.saturating_duration_since(self.min_rtt_stamp) > MIN_RTT_WINDOW;
            if self.min_rtt.is_zero() || sample_rtt <= self.min_rtt || expired {
                self.min_rtt = sample_rtt;
                self.min_rtt_stamp = now;
            }
        }

        // Compute delivery rate sample over [sent .. now], floored at min_rtt/2 to prevent
        // compressed ACK bursts from fabricating absurd spikes.
        let rtt_floor = (self.min_rtt / 2).max(Duration::from_micros(500));
        let interval = now.saturating_duration_since(sent).max(rtt_floor);
        let sample_bw = ((bytes as u128 * 1_000_000u128) / interval.as_micros().max(1)) as u64;
        if !app_limited || sample_bw > self.max_bw.get() {
            self.max_bw
                .update(self.round_count, sample_bw, BW_WINDOW_ROUNDS);
        }
    }

    fn on_end_acks(
        &mut self,
        now: Instant,
        in_flight: u64,
        app_limited: bool,
        largest_packet_num_acked: Option<u64>,
    ) {
        let bytes_acked = std::mem::take(&mut self.batch_acked_bytes);
        if let (Some(earliest_sent), Some(ack_now)) = (
            self.batch_earliest_sent.take(),
            self.batch_latest_ack.take(),
        ) {
            if bytes_acked > 0 {
                let rtt_floor = (self.min_rtt / 2).max(Duration::from_micros(500));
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

        if let Some(largest) = largest_packet_num_acked {
            self.max_acked_pkt = self.max_acked_pkt.max(largest);
        }

        let extra_acked = self.update_ack_aggregation(bytes_acked, now);

        let mut is_round_start = false;
        if bytes_acked > 0 && self.max_acked_pkt > self.round_end_pkt {
            is_round_start = true;
            self.round_end_pkt = self.max_sent_pkt;
            self.round_count = self.round_count.saturating_add(1);
        }

        if is_round_start && !self.is_at_full_bw {
            if !app_limited {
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
        }

        if is_round_start {
            self.round_sent_bytes = 0;
            self.round_lost_bytes = 0;
        }

        if self.mode == BbrMode::Startup && self.is_at_full_bw {
            self.mode = BbrMode::Drain;
        }
        if self.mode == BbrMode::Drain && in_flight <= self.bdp_bytes() {
            self.enter_probe_bw(now);
        }
        if self.mode == BbrMode::ProbeBw {
            self.advance_probe_bw(now, in_flight);
        }

        self.maybe_handle_probe_rtt(now, in_flight, app_limited);
        self.recompute_cwnd_and_pacing(bytes_acked, extra_acked);

        if in_flight == 0 {
            self.was_quiescent = true;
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
        assert!(init_w >= 64 * 1200);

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
}

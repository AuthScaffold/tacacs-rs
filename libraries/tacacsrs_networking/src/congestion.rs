//! Per-server connection pool sizing and adaptive per-connection congestion control.
//!
//! [`PoolOptions`] defines client-side limits for a single-connect pool:
//! `max_connections` bounds pooled connections and `max_in_flight_per_connection`
//! bounds unanswered requests per connection, including orphaned requests.
//! A bounded share of request credits is reserved for pinned `CONTINUE` packets.
//! `ABORT` packets expect no reply and consume no reply credit.
//!
//! Open conversations waiting for downstream input after a challenge consume
//! no unanswered-request credit. Server output queues are a separate resource:
//! tac_plus-ng's `MAXIMUM_QUEUED_PACKETS` bounds queued output and delayed replies.
//! The client window is configurable admission policy, not a discovered server capacity.
//!
//! [`CongestionController`] adapts the per-connection new-session window inside
//! `min_window..=new_session_limit`. It compares groups of replies under load
//! with the typical delay and variation observed at low occupancy. A lone
//! slow reply can affect socket ranking without reducing available capacity.

use std::num::{NonZeroU8, NonZeroU16};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use tokio::time::Instant;

use crate::routed::OperationKind;

/// Default maximum concurrent connections per upstream server.
pub const DEFAULT_MAX_CONNECTIONS_PER_SERVER: u16 = 4;

/// Maximum configurable concurrent connections per upstream server.
pub const MAX_CONNECTIONS_PER_SERVER_LIMIT: u16 = 256;

/// Conservative client default: `56` unanswered requests (`48` new + `8` continuation credits).
///
/// This policy bounds outstanding work without imposing a limit on parked login
/// conversations. It is not derived from a universal TACACS+ server in-flight limit.
pub const DEFAULT_MAX_IN_FLIGHT_PER_CONNECTION: u8 = 56;

/// Maximum express continuation slots reserved on a single connection.
const MAX_EXPRESS_RESERVED_SLOTS: usize = 8;

/// Default scheduler weights `[Authentication, Authorization, Accounting]` (`4 : 2 : 1`).
pub const DEFAULT_OPERATION_WEIGHTS: [u16; 3] = [4, 2, 1];

/// Minimum RTT increase above baseline (`5ms`) before treating delay growth as server queueing.
///
/// Sub-millisecond and single-millisecond variations on loopback or LAN sockets
/// reflect OS scheduler jitter rather than upstream worker saturation.
const QUEUE_NOISE_FLOOR_NS: u64 = 5_000_000;

/// Maximum duration of continuous high-occupancy (`> 2` in-flight) load before briefly draining
/// to `2` in-flight (`ProbeRtt`) to refresh the low-load RTT estimate.
const PROBE_RTT_INTERVAL: Duration = Duration::from_secs(10);

/// Maximum occupancy for updating the low-load RTT mean and deviation.
const LOW_OCCUPANCY_THRESHOLD: usize = 2;

/// Start an unmeasured socket conservatively. This bounds work committed
/// before the first delivery estimate without limiting its eventual window.
const INITIAL_LEAST_OUTSTANDING_WINDOW: usize = 16;

/// Idle gap after which EWMA latency state resets when the pipe was genuinely empty (`in_flight <= 1`).
const IDLE_RESET_GAP: Duration = Duration::from_secs(2);

/// Per-connection in-flight window control strategy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CongestionControl {
    /// Dynamically clamp the new-session window when queueing delay grows with in-flight load.
    #[default]
    Adaptive,
    /// Always allow up to the full configured new-session wire limit.
    Fixed,
    /// Size credits from observed traffic and rotate ties among the least loaded connections.
    LeastOutstanding,
}

impl CongestionControl {
    /// Operational identifier matching the YANG `congestion-control-mode` enumeration.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Adaptive => "adaptive",
            Self::Fixed => "fixed",
            Self::LeastOutstanding => "least-outstanding",
        }
    }
}

/// Validated connection-pool and per-connection wire-window bounds for one server.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PoolOptions {
    max_connections: NonZeroU16,
    max_in_flight_per_connection: NonZeroU8,
    congestion_control: CongestionControl,
}

impl Default for PoolOptions {
    fn default() -> Self {
        Self {
            max_connections: NonZeroU16::new(DEFAULT_MAX_CONNECTIONS_PER_SERVER)
                .expect("default max connections is non-zero"),
            max_in_flight_per_connection: NonZeroU8::new(DEFAULT_MAX_IN_FLIGHT_PER_CONNECTION)
                .expect("default max in-flight per connection is non-zero"),
            congestion_control: CongestionControl::Adaptive,
        }
    }
}

impl PoolOptions {
    /// Creates validated pool options.
    ///
    /// # Errors
    /// Returns an error when `max_connections` is outside `1..=256` or
    /// `max_in_flight_per_connection` is `0` or exceeds `255`.
    pub fn new(
        max_connections: u16,
        max_in_flight_per_connection: u16,
        congestion_control: CongestionControl,
    ) -> anyhow::Result<Self> {
        let max_connections_nz = NonZeroU16::new(max_connections)
            .filter(|n| n.get() <= MAX_CONNECTIONS_PER_SERVER_LIMIT)
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "max-connections must be in 1..={MAX_CONNECTIONS_PER_SERVER_LIMIT} (got {max_connections})"
                )
            })?;
        let in_flight_u8 = u8::try_from(max_in_flight_per_connection)
            .ok()
            .and_then(NonZeroU8::new)
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "max-in-flight-per-connection must be in 1..=255 (got {max_in_flight_per_connection})"
                )
            })?;
        Ok(Self {
            max_connections: max_connections_nz,
            max_in_flight_per_connection: in_flight_u8,
            congestion_control,
        })
    }

    /// Configured upper limit on concurrent connections to this server.
    #[must_use]
    pub const fn max_connections(self) -> NonZeroU16 {
        self.max_connections
    }

    /// Configured hard upper limit on unanswered wire packets per connection.
    #[must_use]
    pub const fn max_in_flight_per_connection(self) -> NonZeroU8 {
        self.max_in_flight_per_connection
    }

    /// Configured per-connection congestion control mode.
    #[must_use]
    pub const fn congestion_control(self) -> CongestionControl {
        self.congestion_control
    }

    /// Hard ceiling on total unanswered wire requests (`new + express + orphaned`) on one connection.
    #[must_use]
    pub const fn hard_in_flight_limit(self) -> usize {
        self.max_in_flight_per_connection.get() as usize
    }

    /// Express slots reserved exclusively for pinned authentication continuations (`seq_no >= 3`).
    #[must_use]
    pub fn express_reserved_slots(self) -> usize {
        let hard = self.hard_in_flight_limit();
        if hard <= 1 {
            0
        } else {
            (hard / 7)
                .clamp(1, MAX_EXPRESS_RESERVED_SLOTS)
                .min(hard - 1)
        }
    }

    /// Maximum concurrent unanswered new-session (`seq_no == 1`) requests on one connection.
    #[must_use]
    pub fn new_session_in_flight_limit(self) -> usize {
        let hard = self.hard_in_flight_limit();
        hard.saturating_sub(self.express_reserved_slots()).max(1)
    }

    /// Soft per-connection bin-packing target below which traffic stays on warm connection `0`.
    #[must_use]
    pub fn soft_pack_limit(current_window: usize) -> usize {
        (current_window.saturating_mul(3) / 4).max(1)
    }
}

/// Validated work-conserving scheduler weights for `[Authentication, Authorization, Accounting]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OperationWeights([NonZeroU16; 3]);

impl Default for OperationWeights {
    fn default() -> Self {
        Self(
            DEFAULT_OPERATION_WEIGHTS.map(|w| NonZeroU16::new(w).expect("non-zero default weight")),
        )
    }
}

impl OperationWeights {
    /// Creates validated weights for `[Authentication, Authorization, Accounting]`.
    ///
    /// # Errors
    /// Returns an error if any weight is `0` or exceeds `1024`.
    pub fn new(authentication: u16, authorization: u16, accounting: u16) -> anyhow::Result<Self> {
        let check = |name: &str, value: u16| -> anyhow::Result<NonZeroU16> {
            NonZeroU16::new(value)
                .filter(|n| n.get() <= 1024)
                .ok_or_else(|| {
                    anyhow::anyhow!("{name} scheduler weight must be in 1..=1024 (got {value})")
                })
        };
        Ok(Self([
            check("authentication", authentication)?,
            check("authorization", authorization)?,
            check("accounting", accounting)?,
        ]))
    }

    /// Returns the weight for `operation`.
    #[must_use]
    pub const fn get(self, operation: OperationKind) -> NonZeroU16 {
        self.0[operation.index()]
    }

    fn pack(self) -> u64 {
        let a = u64::from(self.0[0].get());
        let b = u64::from(self.0[1].get());
        let c = u64::from(self.0[2].get());
        a | (b << 16) | (c << 32)
    }

    fn unpack(bits: u64) -> Self {
        let one = NonZeroU16::MIN;
        #[allow(clippy::cast_possible_truncation)]
        let a = NonZeroU16::new((bits & 0xFFFF) as u16).unwrap_or(one);
        #[allow(clippy::cast_possible_truncation)]
        let b = NonZeroU16::new(((bits >> 16) & 0xFFFF) as u16).unwrap_or(one);
        #[allow(clippy::cast_possible_truncation)]
        let c = NonZeroU16::new(((bits >> 32) & 0xFFFF) as u16).unwrap_or(one);
        Self([a, b, c])
    }
}

/// Lock-free atomically updatable [`OperationWeights`] shared across active endpoints.
#[derive(Debug)]
pub struct SharedOperationWeights(AtomicU64);

impl Default for SharedOperationWeights {
    fn default() -> Self {
        Self::new(OperationWeights::default())
    }
}

impl SharedOperationWeights {
    /// Creates shared weights initialized to `weights`.
    #[must_use]
    pub fn new(weights: OperationWeights) -> Self {
        Self(AtomicU64::new(weights.pack()))
    }

    /// Atomically updates the live operation weights in place.
    pub fn update(&self, weights: OperationWeights) {
        self.0.store(weights.pack(), Ordering::Release);
    }

    /// Loads a coherent snapshot of all three operation weights in a single atomic load.
    #[must_use]
    pub fn load(&self) -> OperationWeights {
        OperationWeights::unpack(self.0.load(Ordering::Acquire))
    }
}

#[derive(Debug, Clone, Copy)]
struct PreClampProbe {
    prev_cwnd: usize,
    prev_long_ns: u64,
    clamp_max_ns: u64,
    clamp_mean_ns: u64,
    delivery_rate: u64,
    drain_replies_left: usize,
}

impl PreClampProbe {
    fn lost_productive_capacity(self, mean_ns: u64, delivery_rate: u64) -> bool {
        // Require a rate loss over 10% that also exceeds the fractional
        // improvement in response time. Cross-multiply to avoid rounding ratios.
        u128::from(delivery_rate) * 10 < u128::from(self.delivery_rate) * 9
            && u128::from(delivery_rate) * u128::from(self.clamp_mean_ns)
                < u128::from(self.delivery_rate) * u128::from(mean_ns)
    }
}

#[derive(Debug, Clone, Copy)]
struct ProbeRttState {
    saved_cwnd: usize,
    started_at: Instant,
    max_duration: Duration,
    samples_left: usize,
}

/// Per-connection adaptive congestion window controller.
#[derive(Debug)]
pub(crate) struct CongestionController {
    mode: CongestionControl,
    min_window: usize,
    max_window: usize,
    cwnd: usize,
    low_load_mean_ns: u64,
    low_load_deviation_ns: u64,
    srtt_ns: u64,
    long_rtt_ns: u64,
    pre_clamp: Option<PreClampProbe>,
    probe_rtt: Option<ProbeRttState>,
    cohort_min_ns: u64,
    cohort_max_ns: u64,
    cohort_sum_ns: u128,
    cohort_samples: usize,
    cohort_completions: u64,
    cohort_utilized: usize,
    cohort_max_bdp: Option<usize>,
    last_low_occ_at: Option<Instant>,
    last_sample_at: Option<Instant>,
}

impl CongestionController {
    /// Initializes a controller for one connection from `options`.
    #[must_use]
    pub(crate) fn new(options: PoolOptions) -> Self {
        let max_window = options.new_session_in_flight_limit();
        let min_window = 4_usize.min(max_window);
        Self {
            mode: options.congestion_control(),
            min_window,
            max_window,
            cwnd: if options.congestion_control() == CongestionControl::LeastOutstanding {
                max_window.min(INITIAL_LEAST_OUTSTANDING_WINDOW)
            } else {
                max_window
            },
            low_load_mean_ns: 0,
            low_load_deviation_ns: 0,
            srtt_ns: 0,
            long_rtt_ns: 0,
            pre_clamp: None,
            probe_rtt: None,
            cohort_min_ns: u64::MAX,
            cohort_max_ns: 0,
            cohort_sum_ns: 0,
            cohort_samples: 0,
            cohort_completions: 0,
            cohort_utilized: 0,
            cohort_max_bdp: None,
            last_low_occ_at: None,
            last_sample_at: None,
        }
    }

    /// Current effective limit for new-session (`seq_no == 1`) wire requests.
    #[must_use]
    pub(crate) const fn effective_window(&self) -> usize {
        self.cwnd
    }

    /// Expires `ProbeRtt` if its `max_duration` elapsed without replies and returns the active wire window.
    #[must_use]
    pub(crate) fn effective_window_at(&mut self, now: Instant) -> usize {
        if let Some(probe) = self.probe_rtt {
            if now.saturating_duration_since(probe.started_at) >= probe.max_duration {
                self.finish_probe(now, probe);
            }
        }
        self.cwnd
    }

    fn finish_probe(&mut self, now: Instant, probe: ProbeRttState) {
        self.last_low_occ_at = Some(now);
        self.cwnd = probe.saved_cwnd.clamp(self.min_window, self.max_window);
        self.probe_rtt = None;
        self.reset_cohort();
    }

    /// Deadline at which an active `ProbeRtt` expires even if no replies arrive.
    #[must_use]
    pub(crate) fn probe_rtt_deadline(&self) -> Option<Instant> {
        let probe = self.probe_rtt?;
        probe.started_at.checked_add(probe.max_duration)
    }

    /// Window used for session bin-packing and `soft_pack_limit` decisions.
    ///
    /// Preserves `saved_cwnd` during brief `ProbeRtt` drains so transient 2-packet
    /// RTT probes never trigger spurious sibling connection scale-out.
    #[must_use]
    pub(crate) const fn scheduling_window(&self) -> usize {
        match self.probe_rtt {
            Some(probe) => probe.saved_cwnd,
            None => self.cwnd,
        }
    }

    /// Per-reply EWMA round-trip time (`ns`) reflecting the load of the VIP backend node
    /// this connection hashed onto, or `None` before the first reply arrives.
    #[must_use]
    pub(crate) const fn smoothed_rtt_ns(&self) -> Option<u64> {
        if self.srtt_ns > 0 {
            Some(self.srtt_ns)
        } else {
            None
        }
    }

    /// Reports whether adaptive congestion control has clamped this socket's window to `<= 75%`
    /// of `max_window`, indicating queueing on the backend node behind the VIP.
    #[must_use]
    pub(crate) const fn is_congestion_clamped(&self) -> bool {
        matches!(self.mode, CongestionControl::Adaptive)
            && self.scheduling_window().saturating_mul(4) <= self.max_window.saturating_mul(3)
    }

    /// Configured ceiling for new-session requests before reserving space for orphans.
    #[must_use]
    pub(crate) const fn max_new_session_window(&self) -> usize {
        self.max_window
    }

    /// Incorporates a validated late reply from a timed-out orphaned route into `srtt_ns`
    /// so backends timing out requests cannot hide elevated latency behind cancelled sessions.
    pub(crate) fn record_late_orphan_rtt(&mut self, rtt: Duration) {
        #[allow(clippy::cast_possible_truncation)]
        let rtt_ns = (rtt.as_nanos().min(u128::from(u64::MAX / 8)) as u64).max(1);
        if self.srtt_ns == 0 {
            self.srtt_ns = rtt_ns;
        } else {
            self.srtt_ns = (self.srtt_ns.saturating_mul(7) + rtt_ns) / 8;
        }
    }

    /// Updates the window once per completed cohort of replies.
    ///
    /// - `in_flight_at_send`: total `wire_in_flight` right after this request was sent (`>= 1`).
    /// - `completed_in_rtt`: total replies delivered on this connection during `[sent_at, now]`.
    pub(crate) fn on_reply(
        &mut self,
        now: Instant,
        rtt: Duration,
        in_flight_at_send: usize,
        completed_in_rtt: u64,
    ) {
        #[allow(clippy::cast_possible_truncation)]
        let rtt_ns = rtt.as_nanos().min(u128::from(u64::MAX / 8)) as u64;
        let rtt_ns = rtt_ns.max(1);

        let was_idle = in_flight_at_send <= 1
            && self
                .last_sample_at
                .is_some_and(|prev| now.saturating_duration_since(prev) >= IDLE_RESET_GAP);
        self.last_sample_at = Some(now);

        if self.srtt_ns == 0 || was_idle {
            self.srtt_ns = rtt_ns;
        } else {
            // Cap isolated low-occupancy server-delay outliers (e.g. intentional 3s AUTHC_FAIL
            // anti-brute-force delays on an unloaded node) so a single slow auth reply does not
            // make a healthy VIP node appear overloaded.
            let sample_for_srtt =
                if in_flight_at_send <= LOW_OCCUPANCY_THRESHOLD && self.low_load_mean_ns > 0 {
                    let floor_cap = self
                        .low_load_mean_ns
                        .saturating_mul(8)
                        .saturating_add(50_000_000);
                    let srtt_cap = self.srtt_ns.saturating_mul(4);
                    rtt_ns.min(floor_cap.max(srtt_cap))
                } else {
                    rtt_ns
                };
            self.srtt_ns = (self.srtt_ns.saturating_mul(7) + sample_for_srtt) / 8;
        }

        let passive = self.mode == CongestionControl::LeastOutstanding;
        if self.mode == CongestionControl::Fixed || self.max_window <= self.min_window {
            self.cwnd = self.max_window;
            return;
        }

        if self.long_rtt_ns == 0 || was_idle {
            if let Some(probe) = self.probe_rtt.take() {
                self.cwnd = probe.saved_cwnd.clamp(self.min_window, self.max_window);
            } else {
                self.cwnd = self.cwnd.clamp(self.min_window, self.max_window);
            }
            self.low_load_mean_ns = rtt_ns;
            self.low_load_deviation_ns = 0;
            self.long_rtt_ns = rtt_ns;
            self.pre_clamp = None;
            self.last_low_occ_at = Some(now);
            self.reset_cohort();
            return;
        }

        // Probe samples have the same bounded influence as natural low-load replies.
        if in_flight_at_send <= LOW_OCCUPANCY_THRESHOLD {
            let sample = rtt_ns.min(self.low_load_mean_ns.saturating_mul(4));
            let deviation = self.low_load_mean_ns.abs_diff(sample);
            self.low_load_deviation_ns = (self.low_load_deviation_ns * 3 + deviation) / 4;
            self.low_load_mean_ns = (self.low_load_mean_ns * 7 + sample) / 8;
            self.last_low_occ_at = Some(now);
        }

        // Handle active BBR-style `ProbeRtt`: accept only genuine low-occupancy (`<= 2`) samples,
        // and cap probe duration strictly by `max_duration` (`50ms..=250ms`) so demand-limited or
        // continuation-heavy pipes never stay stuck at `cwnd = 2`.
        if let Some(mut probe) = self.probe_rtt {
            if in_flight_at_send <= LOW_OCCUPANCY_THRESHOLD {
                probe.samples_left = probe.samples_left.saturating_sub(1);
            }
            let timed_out = now.saturating_duration_since(probe.started_at) >= probe.max_duration;
            if probe.samples_left > 0 && !timed_out {
                self.probe_rtt = Some(probe);
                return;
            }
            self.finish_probe(now, probe);
            return;
        }

        // Enter brief `ProbeRtt` (`cwnd = 2`) if continuous high-occupancy load prevented
        // any low-occupancy sample for `PROBE_RTT_INTERVAL` (10s).
        if self.mode == CongestionControl::Adaptive
            && self.max_window > LOW_OCCUPANCY_THRESHOLD
            && self
                .last_low_occ_at
                .is_some_and(|at| now.saturating_duration_since(at) >= PROBE_RTT_INTERVAL)
        {
            let saved_cwnd = self.cwnd;
            let probe_cwnd = LOW_OCCUPANCY_THRESHOLD.min(self.max_window);
            let max_duration = Duration::from_nanos(self.low_load_mean_ns.saturating_mul(3))
                .clamp(Duration::from_millis(50), Duration::from_millis(250));
            self.cwnd = probe_cwnd;
            self.pre_clamp = None;
            self.probe_rtt = Some(ProbeRttState {
                saved_cwnd,
                started_at: now,
                max_duration,
                samples_left: probe_cwnd,
            });
            self.reset_cohort();
            return;
        }

        let baseline_ns = self.low_load_mean_ns;

        // Wait for pre-clamp high-occupancy (`in_flight > cwnd`) packets to drain out of the pipe
        // before collecting the post-clamp cohort for the dRTT/dcwnd step-shift derivative check.
        if let Some(probe) = &mut self.pre_clamp {
            if probe.drain_replies_left > 0 {
                if in_flight_at_send <= self.cwnd {
                    probe.drain_replies_left = 0;
                    self.reset_cohort();
                } else {
                    probe.drain_replies_left -= 1;
                    if probe.drain_replies_left == 0 {
                        self.reset_cohort();
                    }
                    return;
                }
            } else if in_flight_at_send > self.cwnd {
                return;
            }
        }

        self.cohort_min_ns = self.cohort_min_ns.min(rtt_ns);
        self.cohort_max_ns = self.cohort_max_ns.max(rtt_ns);
        self.cohort_sum_ns += u128::from(rtt_ns);
        self.cohort_samples += 1;
        if passive {
            self.cohort_completions = self.cohort_completions.saturating_add(completed_in_rtt);
        }
        if in_flight_at_send.saturating_mul(2) >= self.cwnd {
            self.cohort_utilized += 1;
        }

        // Record Little's Law server parallelism estimate from queue-inflated replies.
        if !passive
            && rtt_ns.saturating_sub(baseline_ns) > QUEUE_NOISE_FLOOR_NS.max(baseline_ns / 4)
            && completed_in_rtt > 0
        {
            let raw = (u128::from(completed_in_rtt) * u128::from(baseline_ns))
                .div_ceil(u128::from(rtt_ns));
            let bdp = usize::try_from(raw).unwrap_or(self.max_window);
            self.cohort_max_bdp = Some(self.cohort_max_bdp.map_or(bdp, |prev| prev.max(bdp)));
        }

        // Average over multiple replenishments so filling an empty socket
        // does not dominate the before/after delivery comparison.
        let cohort_target = if passive {
            (self.cwnd * 3).max(64)
        } else {
            self.cwnd.clamp(4, 64)
        };
        if self.cohort_samples < cohort_target {
            return;
        }

        #[allow(clippy::cast_possible_truncation)]
        let cohort_mean_ns = (self.cohort_sum_ns / (self.cohort_samples as u128))
            .min(u128::from(u64::MAX / 8)) as u64;

        let utilized = self.cohort_utilized.saturating_mul(2) >= self.cohort_samples;
        let delivery_rate = if passive {
            // Aggregate the overlapping exchange intervals rather than
            // extrapolating a delivery rate from one fast reply.
            u64::try_from(u128::from(self.cohort_completions) * 1_000_000_000 / self.cohort_sum_ns)
                .unwrap_or(u64::MAX)
        } else {
            0
        };
        // A uniform latency increase that persists after a cut can indicate
        // a change in path delay rather than a queue at the server.
        if let Some(probe) = self.pre_clamp {
            let is_step_shift = self.cwnd.saturating_mul(5) <= probe.prev_cwnd.saturating_mul(4)
                && self.cohort_min_ns > probe.prev_long_ns.saturating_mul(2)
                && self.cohort_max_ns.saturating_mul(20) <= self.cohort_min_ns.saturating_mul(27)
                && self.cohort_min_ns.saturating_mul(20) >= probe.clamp_max_ns.saturating_mul(17);
            let unproductive = passive
                && utilized
                && probe.lost_productive_capacity(cohort_mean_ns, delivery_rate);
            if is_step_shift || unproductive {
                self.pre_clamp = None;
                self.cwnd = self.cwnd.max(probe.prev_cwnd).min(self.max_window);
                self.low_load_mean_ns = cohort_mean_ns;
                self.low_load_deviation_ns = 0;
                self.long_rtt_ns = cohort_mean_ns;
                self.last_low_occ_at = Some(now);
                self.reset_cohort();
                return;
            }
        }

        let prev_long_ns = self.long_rtt_ns;
        let prev_cwnd = self.cwnd;
        self.long_rtt_ns = (self.long_rtt_ns.saturating_mul(7) + cohort_mean_ns) / 8;
        let queue_delay_ns = cohort_mean_ns.saturating_sub(baseline_ns);
        // Compare excess RTT against 35% of this socket's normal RTT, or
        // its ordinary variation if larger. Samples are bounded to u64::MAX / 8.
        let noise_ns = QUEUE_NOISE_FLOOR_NS
            .max(self.low_load_deviation_ns)
            .max(baseline_ns * 7 / 20);

        if !utilized {
            self.pre_clamp = None;
        } else if queue_delay_ns <= noise_ns {
            self.pre_clamp = None;
            let step = if passive {
                self.cwnd.div_ceil(4)
            } else if self.cwnd < 24 {
                2
            } else {
                1
            };
            self.cwnd = self.cwnd.saturating_add(step).min(self.max_window);
        } else if self.cohort_min_ns < baseline_ns && queue_delay_ns < baseline_ns {
            self.pre_clamp = None;
        } else {
            let bdp = if passive {
                usize::try_from(
                    (u128::from(self.cohort_completions) * u128::from(baseline_ns))
                        .div_ceil(self.cohort_sum_ns),
                )
                .unwrap_or(self.max_window)
            } else {
                self.cohort_max_bdp.unwrap_or((self.cwnd * 3) / 4)
            };
            let target = bdp.saturating_add(2).max(self.min_window);
            let floor = (self.cwnd / 2).max(self.min_window);
            let damped = usize::midpoint(self.cwnd, target).max(floor);
            let new_cwnd = damped.clamp(self.min_window, self.max_window);
            if (passive || self.pre_clamp.is_none())
                && new_cwnd.saturating_mul(5) <= prev_cwnd.saturating_mul(4)
            {
                self.pre_clamp = Some(PreClampProbe {
                    prev_cwnd,
                    prev_long_ns,
                    clamp_max_ns: self.cohort_max_ns,
                    clamp_mean_ns: cohort_mean_ns,
                    delivery_rate,
                    drain_replies_left: prev_cwnd,
                });
            } else {
                self.pre_clamp = None;
            }
            self.cwnd = new_cwnd;
        }

        self.reset_cohort();
    }

    fn reset_cohort(&mut self) {
        self.cohort_min_ns = u64::MAX;
        self.cohort_max_ns = 0;
        self.cohort_sum_ns = 0;
        self.cohort_samples = 0;
        self.cohort_completions = 0;
        self.cohort_utilized = 0;
        self.cohort_max_bdp = None;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pool_options_reserve_express_headroom_and_enforce_ranges() {
        let defaults = PoolOptions::default();
        assert_eq!(defaults.max_connections().get(), 4);
        assert_eq!(defaults.hard_in_flight_limit(), 56);
        assert_eq!(defaults.express_reserved_slots(), 8);
        assert_eq!(defaults.new_session_in_flight_limit(), 48);
        assert_eq!(PoolOptions::soft_pack_limit(48), 36);

        let one = PoolOptions::new(1, 1, CongestionControl::Fixed).unwrap();
        assert_eq!(one.hard_in_flight_limit(), 1);
        assert_eq!(one.express_reserved_slots(), 0);
        assert_eq!(one.new_session_in_flight_limit(), 1);

        let two = PoolOptions::new(2, 2, CongestionControl::Adaptive).unwrap();
        assert_eq!(two.express_reserved_slots(), 1);
        assert_eq!(two.new_session_in_flight_limit(), 1);

        assert!(PoolOptions::new(0, 56, CongestionControl::Adaptive).is_err());
        assert!(PoolOptions::new(257, 56, CongestionControl::Adaptive).is_err());
        assert!(PoolOptions::new(4, 0, CongestionControl::Adaptive).is_err());
        assert!(PoolOptions::new(4, 256, CongestionControl::Adaptive).is_err());
    }

    #[test]
    fn shared_operation_weights_pack_and_unpack_losslessly() {
        let shared = SharedOperationWeights::default();
        assert_eq!(shared.load().get(OperationKind::Authentication).get(), 4);
        assert_eq!(shared.load().get(OperationKind::Authorization).get(), 2);
        assert_eq!(shared.load().get(OperationKind::Accounting).get(), 1);

        let updated = OperationWeights::new(16, 8, 3).unwrap();
        shared.update(updated);
        assert_eq!(shared.load(), updated);
        assert!(OperationWeights::new(0, 1, 1).is_err());
        assert!(OperationWeights::new(1025, 1, 1).is_err());
    }

    #[test]
    fn adaptive_window_grows_to_ceiling_under_lan_jitter_and_propagation_step_change() {
        let mut ctrl = CongestionController::new(PoolOptions::default());
        let mut now = Instant::now();
        assert_eq!(ctrl.effective_window(), 48);

        // 1. Warmup on 1ms LAN with 0.5ms..3ms jitter -> grows smoothly to 48 without false clamp.
        for round in 0..40 {
            let cwnd = ctrl.effective_window();
            for i in 1..=cwnd {
                now += Duration::from_micros(50);
                let jitter_us = 1000 + ((round + i) % 5) as u64 * 400;
                ctrl.on_reply(now, Duration::from_micros(jitter_us), cwnd, cwnd as u64);
            }
        }
        assert_eq!(ctrl.effective_window(), 48);

        // 2. Sudden Toxiproxy step-change in propagation RTT: 1ms -> 440ms (+/- 30ms jitter)
        // while server processes all in-flight requests in parallel without queueing growth!
        now += Duration::from_millis(440);
        for round in 0..12 {
            let cwnd = ctrl.effective_window();
            for i in 1..=cwnd {
                now += Duration::from_millis(1);
                let rtt_ms = 425 + ((round + i) % 6) as u64 * 6;
                ctrl.on_reply(now, Duration::from_millis(rtt_ms), cwnd, cwnd as u64);
            }
            now += Duration::from_millis(400);
        }
        assert!(
            ctrl.effective_window() >= 40,
            "pure propagation RTT step-change must recover high window (got {})",
            ctrl.effective_window()
        );
    }

    #[test]
    fn comparable_relative_slowdowns_produce_the_same_window_on_different_paths() {
        let mut windows = Vec::new();
        for normal_ms in [25, 100, 250] {
            let mut ctrl = CongestionController::new(PoolOptions::default());
            let mut now = Instant::now();
            let normal = Duration::from_millis(normal_ms);
            ctrl.on_reply(now, normal, 1, 1);
            for _ in 0..48 {
                now += normal * 2 / 48;
                ctrl.on_reply(now, normal * 2, 48, 48);
            }
            windows.push(ctrl.effective_window());
        }
        assert!(windows[0] < 48);
        assert!(windows.iter().all(|window| *window == windows[0]));
    }

    #[test]
    fn one_slow_probe_reply_cannot_mask_worker_queueing() {
        let mut ctrl = CongestionController::new(PoolOptions::default());
        let mut now = Instant::now();
        let normal = Duration::from_millis(25);
        ctrl.on_reply(now, normal, 1, 1);
        now += PROBE_RTT_INTERVAL;
        ctrl.on_reply(now, normal, 48, 48);
        assert_eq!(ctrl.effective_window(), 2);
        now += Duration::from_millis(200);
        ctrl.on_reply(now, Duration::from_millis(200), 2, 1);
        assert_eq!(ctrl.effective_window(), 48);

        for _ in 0..48 {
            now += Duration::from_millis(4);
            ctrl.on_reply(now, Duration::from_millis(200), 48, 48);
        }
        assert!(ctrl.effective_window() < 48, "the probe hid sustained eightfold delay");
    }

    #[test]
    fn one_fast_loaded_reply_does_not_shorten_the_low_load_probe() {
        let mut ctrl = CongestionController::new(PoolOptions::default());
        let now = Instant::now();
        let normal = Duration::from_millis(50);
        ctrl.on_reply(now, normal, 1, 1);
        ctrl.on_reply(now + normal, Duration::from_millis(1), 12, 1);
        let start = now + PROBE_RTT_INTERVAL;
        ctrl.on_reply(start, normal, 12, 12);
        assert_eq!(ctrl.probe_rtt_deadline(), Some(start + normal * 3));
    }

    #[test]
    fn least_outstanding_keeps_sparse_demand_stable_and_fills_a_long_path() {
        let mut ctrl = CongestionController::new(
            PoolOptions::new(3, 56, CongestionControl::LeastOutstanding).unwrap(),
        );
        let mut now = Instant::now();
        let initial = ctrl.effective_window();
        for i in 0..256 {
            let delay = Duration::from_millis(130 + i * 17 % 41);
            now += delay;
            ctrl.on_reply(now, delay, 1, 1);
            assert_eq!(ctrl.effective_window(), initial);
            assert!(!ctrl.is_congestion_clamped());
        }
        for i in 0..2_000 {
            let delay = Duration::from_millis(130 + i * 17 % 41);
            let window = ctrl.effective_window();
            now += delay / u32::try_from(window).unwrap();
            ctrl.on_reply(now, delay, window, window as u64);
            assert!(ctrl.probe_rtt_deadline().is_none());
        }
        assert_eq!(ctrl.effective_window(), 48);
    }

    #[test]
    fn least_outstanding_reverses_unproductive_reductions_without_draining() {
        let mut ctrl = CongestionController::new(
            PoolOptions::new(3, 56, CongestionControl::LeastOutstanding).unwrap(),
        );
        let mut now = Instant::now();
        ctrl.on_reply(now, Duration::from_millis(1), 1, 1);
        for i in 0..2000 {
            let window = ctrl.effective_window();
            let rtt = Duration::from_millis(100 + (i * 17 % 41));
            now += rtt / u32::try_from(window).unwrap();
            ctrl.on_reply(now, rtt, window, window as u64);
            assert!(ctrl.effective_window() >= INITIAL_LEAST_OUTSTANDING_WINDOW / 2);
            assert!(ctrl.probe_rtt_deadline().is_none());
        }
        assert_eq!(ctrl.effective_window(), 48);
        assert!(ctrl.smoothed_rtt_ns().unwrap() >= 100_000_000);
    }

    #[test]
    fn least_outstanding_sheds_backlog_and_recovers_when_processing_capacity_returns() {
        let mut ctrl = CongestionController::new(
            PoolOptions::new(3, 56, CongestionControl::LeastOutstanding).unwrap(),
        );
        let mut now = Instant::now();
        let service = Duration::from_millis(25);
        ctrl.on_reply(now, service, 1, 1);
        for _ in 0..4000 {
            let window = ctrl.effective_window();
            now += service / 8;
            ctrl.on_reply(now, service * u32::try_from(window).unwrap() / 8, window, window as u64);
            assert!(ctrl.probe_rtt_deadline().is_none());
        }
        assert!((8..=14).contains(&ctrl.effective_window()), "{}", ctrl.effective_window());
        for _ in 0..2000 {
            let window = ctrl.effective_window();
            now += service / u32::try_from(window).unwrap();
            ctrl.on_reply(now, service, window, window as u64);
        }
        assert_eq!(ctrl.effective_window(), 48);
    }

    #[test]
    fn jitter_does_not_reduce_parallel_capacity() {
        for demand in [1, 4, 16, 48] {
            let mut ctrl = CongestionController::new(
                PoolOptions::new(3, 56, CongestionControl::Adaptive).unwrap(),
            );
            let mut now = Instant::now();
            for ms in [27, 7, 47, 17, 37] {
                now += Duration::from_millis(ms);
                ctrl.on_reply(now, Duration::from_millis(ms), 1, 1);
            }
            for round in 0..192 {
                let count = demand.min(ctrl.effective_window());
                for i in 0..count {
                    let rtt = Duration::from_millis(7 + ((round * 17 + i * 13) % 41) as u64);
                    now += rtt / u32::try_from(count).unwrap();
                    ctrl.on_reply(now, rtt, count, count as u64);
                }
                assert_eq!(ctrl.scheduling_window(), 48, "demand={demand}, round={round}");
            }
        }
    }

    #[test]
    fn a_partially_loaded_pipeline_does_not_collapse_after_negotiation() {
        let mut ctrl = CongestionController::new(PoolOptions::default());
        let mut now = Instant::now();
        ctrl.on_reply(now, Duration::from_millis(27), 1, 1);
        for _ in 0..480 {
            now += Duration::from_micros(2300);
            ctrl.on_reply(now, Duration::from_millis(37), 16, 16);
        }
        assert_eq!(ctrl.effective_window(), 48);
    }

    #[test]
    fn independent_service_jitter_distinguishes_limited_workers_from_parallel_peers() {
        check_worker_jitter(CongestionControl::Adaptive);
    }

    #[test]
    fn least_outstanding_tracks_processing_capacity_under_independent_jitter() {
        check_worker_jitter(CongestionControl::LeastOutstanding);
    }

    fn check_worker_jitter(mode: CongestionControl) {
        use std::cmp::Reverse;
        use std::collections::BinaryHeap;

        for (workers, mut seed) in [1, 4, 8, 48]
            .into_iter()
            .flat_map(|n| [69_u32, 344, 1].map(|s| (n, s)))
        {
            let mut ctrl = CongestionController::new(PoolOptions::new(3, 56, mode).unwrap());
            let mut now = Instant::now();
            let mut free = BinaryHeap::from(vec![Reverse(now); workers]);
            let mut pending = BinaryHeap::new();
            let mut delivered = 0_u64;
            let mut windows = Vec::new();
            let end = now + Duration::from_secs(120);
            while now < end {
                while pending.len() < ctrl.effective_window_at(now) {
                    seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                    let service = Duration::from_millis(5 + u64::from(seed % 41));
                    let Reverse(available) = free.pop().unwrap();
                    let finish = available.max(now) + service;
                    free.push(Reverse(finish));
                    pending.push(Reverse((finish, now, pending.len() + 1, delivered)));
                }
                let Reverse((finish, sent, occupancy, previous)) = pending.pop().unwrap();
                now = finish;
                delivered += 1;
                ctrl.on_reply(now, now - sent, occupancy, delivered - previous);
                if end.saturating_duration_since(now) < Duration::from_secs(60) {
                    windows.push(ctrl.scheduling_window());
                }
            }
            windows.sort_unstable();
            let typical = windows[windows.len() / 2];
            assert!(
                (workers..=workers + 6).contains(&typical),
                "workers={workers}, median={typical}"
            );
        }
    }

    #[test]
    fn adaptive_window_clamps_to_stop_reading_worker_limit() {
        let mut ctrl = CongestionController::new(PoolOptions::default());
        let mut now = Instant::now();
        let worker_limit = 8_usize;
        let service_ms = 50_u64;

        // Simulate a server that processes only `worker_limit = 8` requests concurrently,
        // each taking 50ms, leaving excess in-flight packets queued behind active batches.
        for _round in 0..20 {
            let sent = ctrl.effective_window();
            let mut delivered = 0_u64;
            for batch_start in (0..sent).step_by(worker_limit) {
                let batch_count = (sent - batch_start).min(worker_limit);
                now += Duration::from_millis(service_ms);
                let batch_index = (batch_start / worker_limit) as u64 + 1;
                let rtt = Duration::from_millis(batch_index * service_ms);
                for _ in 0..batch_count {
                    delivered += 1;
                    ctrl.on_reply(now, rtt, sent, delivered);
                }
            }
        }
        assert!(
            (worker_limit..=worker_limit + 6).contains(&ctrl.effective_window()),
            "stop-reading server at N={worker_limit} must clamp cwnd near N (got {})",
            ctrl.effective_window()
        );
    }

    #[test]
    fn continuous_replenished_worker_pool_does_not_undo_clamp_or_rebase_low_load_rtt() {
        use std::collections::VecDeque;

        let mut ctrl = CongestionController::new(PoolOptions::default());
        let mut now = Instant::now();
        let worker_limit = 8_usize;
        let service = Duration::from_millis(50);

        // Seed true propagation + service floor (`50ms`) with an initial uncongested burst of 8.
        now += service;
        for d in 1..=worker_limit as u64 {
            ctrl.on_reply(now, service, worker_limit, d);
        }

        // Now simulate a continuously replenished backlog: whenever a batch of 8 finishes,
        // the caller immediately tops `in_flight` back up to `ctrl.effective_window()`, so
        // post-clamp cohorts have uniform high RTT (`~cwnd / 8 * 50ms`) with tiny spread!
        let mut queue: VecDeque<(Instant, usize, u64)> = VecDeque::new();
        let mut delivered = worker_limit as u64;

        for _step in 0..40 {
            let target = ctrl.effective_window();
            while queue.len() < target {
                let in_flight_after = queue.len() + 1;
                queue.push_back((now, in_flight_after, delivered));
            }
            let batch = queue.len().min(worker_limit);
            now += service;
            for _ in 0..batch {
                let (sent_at, in_flight_at_send, delivered_at_send) = queue.pop_front().unwrap();
                delivered += 1;
                let completed_in_rtt = delivered - delivered_at_send;
                ctrl.on_reply(now, now - sent_at, in_flight_at_send, completed_in_rtt);
            }
            // Immediately replenish up to current `effective_window()` before next worker tick.
            let replenished = ctrl.effective_window();
            while queue.len() < replenished {
                let in_flight_after = queue.len() + 1;
                queue.push_back((now, in_flight_after, delivered));
            }
        }

        assert!(
            ctrl.effective_window() <= worker_limit + 6,
            "continuously replenished worker-pool queue must converge near worker_limit={worker_limit}, not restore pre-clamp cwnd (got {})",
            ctrl.effective_window()
        );
    }

    #[test]
    fn sustained_120s_worker_saturation_across_1_4_and_8_workers_stays_clamped() {
        use std::collections::VecDeque;

        for (worker_limit, max_allowed_final_cwnd) in [(1_usize, 6_usize), (4, 10), (8, 14)] {
            let mut ctrl = CongestionController::new(PoolOptions::default());
            let start = Instant::now();
            let mut now = start;
            let service = Duration::from_millis(50);

            // Seed true uncongested 50ms baseline at low occupancy.
            now += service;
            ctrl.on_reply(now, service, 1, 1);

            let mut queue: VecDeque<(Instant, usize, u64)> = VecDeque::new();
            let mut delivered = 1_u64;
            let mut final_10s_max_cwnd = 0_usize;

            // 2,400 ticks * 50ms = 120 seconds of non-stop saturation!
            for _step in 0..2_400 {
                let target = ctrl.effective_window();
                while queue.len() < target {
                    let in_flight_after = queue.len() + 1;
                    queue.push_back((now, in_flight_after, delivered));
                }
                let batch = queue.len().min(worker_limit);
                now += service;
                for _ in 0..batch {
                    let (sent_at, in_flight_at_send, delivered_at_send) =
                        queue.pop_front().unwrap();
                    delivered += 1;
                    ctrl.on_reply(
                        now,
                        now - sent_at,
                        in_flight_at_send,
                        delivered - delivered_at_send,
                    );
                }
                let replenished = ctrl.effective_window();
                while queue.len() < replenished {
                    let in_flight_after = queue.len() + 1;
                    queue.push_back((now, in_flight_after, delivered));
                }
                if now.duration_since(start) >= Duration::from_secs(110) {
                    final_10s_max_cwnd = final_10s_max_cwnd.max(ctrl.effective_window());
                }
            }

            assert!(
                final_10s_max_cwnd <= max_allowed_final_cwnd,
                "worker_limit={worker_limit}: final 10s (110s..120s) max cwnd drifted to {final_10s_max_cwnd} (expected <= {max_allowed_final_cwnd})"
            );
        }
    }

    #[test]
    fn moderate_upward_downward_shifts_and_slow_serial_busy_pipe() {
        let mut ctrl = CongestionController::new(PoolOptions::default());
        let mut now = Instant::now();

        // Natural low-load samples track a moderate change without a step reset.
        now += Duration::from_millis(10);
        ctrl.on_reply(now, Duration::from_millis(10), 1, 1);

        for _round in 0..60 {
            let cwnd = ctrl.effective_window_at(now);
            now += Duration::from_millis(350);
            for i in 1..=cwnd {
                ctrl.on_reply(now, Duration::from_millis(16), i, cwnd as u64);
            }
        }
        assert!(
            ctrl.effective_window() >= 40,
            "moderate 1.6x upward shift (10ms -> 16ms) must recover high cwnd (got {})",
            ctrl.effective_window()
        );

        // A sustained change at low load should move the baseline gradually.
        for _ in 0..48 {
            now += Duration::from_millis(2);
            ctrl.on_reply(now, Duration::from_millis(2), 1, 1);
        }
        let normal = ctrl.low_load_mean_ns;
        assert!((2_000_000..2_100_000).contains(&normal));

        // 3. Slow busy pipe (2.5s between replies while `in_flight_at_send == 8 > 1`) must NOT reset baseline to 2.5s!
        now += Duration::from_millis(2500);
        ctrl.on_reply(now, Duration::from_millis(2500), 8, 1);
        assert_eq!(
            ctrl.low_load_mean_ns,
            normal,
            "busy pipe taking > IDLE_RESET_GAP per reply must not treat queueing stall as idle reset"
        );
    }

    #[test]
    fn idle_during_probe_rtt_restores_saved_window_and_demand_limited_probe_is_brief() {
        let mut ctrl = CongestionController::new(PoolOptions::default());
        let mut now = Instant::now();

        // 1. Seed at 20ms, then send moderate demand-limited load (in_flight = 8) past 10s to enter ProbeRtt.
        now += Duration::from_millis(20);
        ctrl.on_reply(now, Duration::from_millis(20), 1, 1);
        now += Duration::from_secs(11);
        ctrl.on_reply(now, Duration::from_millis(20), 8, 8);
        assert_eq!(
            ctrl.effective_window(),
            2,
            "must enter ProbeRtt after 10s without low-occ sample"
        );
        assert_eq!(
            ctrl.scheduling_window(),
            48,
            "scheduling_window must preserve saved_cwnd during brief ProbeRtt so soft_pack never scales out spuriously"
        );

        // 2. Go idle (>= 2s) mid-ProbeRtt -> first request after idle (`in_flight == 1`) MUST restore saved_cwnd (48)!
        now += Duration::from_millis(2500);
        ctrl.on_reply(now, Duration::from_millis(20), 1, 1);
        assert_eq!(
            ctrl.effective_window(),
            48,
            "going idle mid-ProbeRtt must restore saved_cwnd instead of leaving cwnd stuck at 2"
        );

        // 3. Re-enter ProbeRtt under demand-limited load where only high-in_flight replies arrive:
        // ProbeRtt MUST exit after `max_duration` (<= 250ms), NOT wait for 48 replies!
        now += Duration::from_secs(11);
        ctrl.on_reply(now, Duration::from_millis(20), 8, 8);
        assert_eq!(ctrl.effective_window(), 2);
        now += Duration::from_millis(260);
        ctrl.on_reply(now, Duration::from_millis(25), 8, 8);
        assert_eq!(
            ctrl.effective_window(),
            48,
            "ProbeRtt must exit by max_duration (<= 250ms) even when fewer than saved_cwnd replies arrive"
        );
    }
}

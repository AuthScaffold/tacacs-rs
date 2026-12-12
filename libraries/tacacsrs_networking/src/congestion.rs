//! Per-server connection pool sizing and adaptive per-connection congestion control.
//!
//! [`PoolOptions`] defines the physical upper bounds for one upstream TACACS+
//! server: how many concurrent connections the client may open (`max_connections`)
//! and how many unanswered requests may be on the wire of a single connection
//! at once (`max_in_flight_per_connection`), reserving bounded express headroom
//! for pinned multi-packet authentication continuations (`CONTINUE` and `ABORT`).
//!
//! [`CongestionController`] adapts the per-connection new-session window inside
//! `min_window..=new_session_limit` using integer Gradient2 queueing-trend
//! detection paired with a rolling minimum RTT filter and a localhost noise
//! floor. When a server stops reading or saturates a fixed worker pool of size
//! `N`, queueing delay grows with `in_flight` without increasing throughput and
//! the window clamps toward `N`. When network propagation RTT shifts (for
//! example during a WAN reroute or latency wave) without intra-window queueing
//! growth, the gradient recovers to `1.0` and the window expands back to the
//! configured limit.

use std::num::{NonZeroU8, NonZeroU16};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use tokio::time::Instant;

use crate::routed::OperationKind;

/// Default maximum concurrent connections per upstream server.
pub const DEFAULT_MAX_CONNECTIONS_PER_SERVER: u16 = 4;

/// Maximum configurable concurrent connections per upstream server.
pub const MAX_CONNECTIONS_PER_SERVER_LIMIT: u16 = 256;

/// Default hard unanswered wire packet limit per connection (`48` new + `8` express < `64`).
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

/// Rolling window bucket width (`500ms` × 4 buckets = `2s`) for baseline RTT aging.
const MIN_RTT_BUCKET_WIDTH: Duration = Duration::from_millis(500);

/// Idle gap after which EWMA latency state resets to fresh connection conditions.
const IDLE_RESET_GAP: Duration = Duration::from_secs(2);

/// Per-connection in-flight window control strategy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CongestionControl {
    /// Dynamically clamp the new-session window when queueing delay grows with in-flight load.
    #[default]
    Adaptive,
    /// Always allow up to the full configured new-session wire limit.
    Fixed,
}

impl CongestionControl {
    /// Operational identifier matching the YANG `congestion-control-mode` enumeration.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Adaptive => "adaptive",
            Self::Fixed => "fixed",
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
struct MinRttBucket {
    started_at: Instant,
    min_ns: u64,
}

/// Per-connection adaptive congestion window controller.
#[derive(Debug)]
pub(crate) struct CongestionController {
    mode: CongestionControl,
    min_window: usize,
    max_window: usize,
    cwnd: usize,
    long_rtt_ns: u64,
    pre_clamp: Option<(usize, u64)>,
    cohort_min_ns: u64,
    cohort_max_ns: u64,
    cohort_sum_ns: u128,
    cohort_samples: usize,
    cohort_utilized: usize,
    cohort_max_bdp: Option<usize>,
    min_buckets: [Option<MinRttBucket>; 4],
    current_bucket: usize,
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
            cwnd: max_window,
            long_rtt_ns: 0,
            pre_clamp: None,
            cohort_min_ns: u64::MAX,
            cohort_max_ns: 0,
            cohort_sum_ns: 0,
            cohort_samples: 0,
            cohort_utilized: 0,
            cohort_max_bdp: None,
            min_buckets: [None; 4],
            current_bucket: 0,
            last_sample_at: None,
        }
    }

    /// Current effective limit for new-session (`seq_no == 1`) wire requests.
    #[must_use]
    pub(crate) const fn effective_window(&self) -> usize {
        self.cwnd
    }

    /// Configured hard ceiling (`new + express + orphaned`) on one connection.
    #[must_use]
    pub(crate) const fn max_new_session_window(&self) -> usize {
        self.max_window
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
        if self.mode == CongestionControl::Fixed || self.max_window <= self.min_window {
            self.cwnd = self.max_window;
            return;
        }

        #[allow(clippy::cast_possible_truncation)]
        let rtt_ns = rtt.as_nanos().min(u128::from(u64::MAX / 8)) as u64;
        let rtt_ns = rtt_ns.max(1);

        let was_idle = self
            .last_sample_at
            .is_some_and(|prev| now.saturating_duration_since(prev) >= IDLE_RESET_GAP);
        self.last_sample_at = Some(now);

        if self.long_rtt_ns == 0 || was_idle {
            self.long_rtt_ns = rtt_ns;
            self.reset_cohort();
            self.reset_min_buckets(now, rtt_ns);
            return;
        }

        self.record_min_bucket(now, rtt_ns);
        let window_min_ns = self.window_min_rtt_ns(now).unwrap_or(rtt_ns).max(1);

        self.cohort_min_ns = self.cohort_min_ns.min(rtt_ns);
        self.cohort_max_ns = self.cohort_max_ns.max(rtt_ns);
        self.cohort_sum_ns += u128::from(rtt_ns);
        self.cohort_samples += 1;
        if in_flight_at_send.saturating_mul(2) >= self.cwnd {
            self.cohort_utilized += 1;
        }

        // Record Little's Law server parallelism estimate from queue-inflated replies.
        if rtt_ns.saturating_sub(window_min_ns) > QUEUE_NOISE_FLOOR_NS
            && rtt_ns.saturating_mul(4) > window_min_ns.saturating_mul(5)
            && completed_in_rtt > 0
        {
            let raw = (u128::from(completed_in_rtt) * u128::from(window_min_ns))
                .div_ceil(u128::from(rtt_ns));
            let bdp = usize::try_from(raw).unwrap_or(self.max_window);
            self.cohort_max_bdp = Some(self.cohort_max_bdp.map_or(bdp, |prev| prev.max(bdp)));
        }

        let cohort_target = self.cwnd.clamp(4, 64);
        if self.cohort_samples < cohort_target {
            return;
        }

        #[allow(clippy::cast_possible_truncation)]
        let cohort_mean_ns = (self.cohort_sum_ns / (self.cohort_samples as u128))
            .min(u128::from(u64::MAX / 8)) as u64;

        // Pure propagation step-shift check: if the entire cohort jumped > 2x above
        // historical long_rtt (or the pre-straddle long_rtt) with tight spread
        // (max <= 1.35 * min), reset baseline and undo any single straddling clamp.
        let reference_long_ns = self
            .pre_clamp
            .map_or(self.long_rtt_ns, |(_, prev_long)| prev_long.min(self.long_rtt_ns));
        if self.cohort_min_ns > reference_long_ns.saturating_mul(2)
            && self.cohort_max_ns.saturating_mul(20) <= self.cohort_min_ns.saturating_mul(27)
        {
            if let Some((prev_cwnd, _)) = self.pre_clamp.take() {
                self.cwnd = self.cwnd.max(prev_cwnd).min(self.max_window);
            }
            self.long_rtt_ns = cohort_mean_ns;
            self.reset_min_buckets(now, self.cohort_min_ns);
            self.reset_cohort();
            return;
        }

        let prev_long_ns = self.long_rtt_ns;
        let prev_cwnd = self.cwnd;
        self.long_rtt_ns = (self.long_rtt_ns.saturating_mul(7) + cohort_mean_ns) / 8;
        let baseline_ns = window_min_ns;
        let queue_delay_ns = cohort_mean_ns.saturating_sub(baseline_ns);

        if queue_delay_ns <= QUEUE_NOISE_FLOOR_NS
            || cohort_mean_ns.saturating_mul(20) <= baseline_ns.saturating_mul(27)
        {
            self.pre_clamp = None;
            // No significant queueing inflation: grow only when window is utilized.
            if self.cohort_utilized.saturating_mul(2) >= self.cohort_samples {
                let step = if self.cwnd < 24 {
                    2
                } else {
                    1
                };
                self.cwnd = self.cwnd.saturating_add(step).min(self.max_window);
            }
        } else {
            // Genuine upstream queueing (or transition-straddling cohort): save pre-clamp
            // state for one cohort in case the next cohort proves a pure step-shift.
            self.pre_clamp = Some((prev_cwnd, prev_long_ns));
            let bdp = self.cohort_max_bdp.unwrap_or((self.cwnd * 3) / 4);
            let target = bdp.saturating_add(2).max(self.min_window);
            let floor = (self.cwnd / 2).max(self.min_window);
            let damped = usize::midpoint(self.cwnd, target).max(floor);
            self.cwnd = damped.clamp(self.min_window, self.max_window);
        }

        self.reset_cohort();
    }

    fn reset_cohort(&mut self) {
        self.cohort_min_ns = u64::MAX;
        self.cohort_max_ns = 0;
        self.cohort_sum_ns = 0;
        self.cohort_samples = 0;
        self.cohort_utilized = 0;
        self.cohort_max_bdp = None;
    }

    fn record_min_bucket(&mut self, now: Instant, rtt_ns: u64) {
        match self.min_buckets[self.current_bucket] {
            Some(ref mut bucket)
                if now.saturating_duration_since(bucket.started_at) < MIN_RTT_BUCKET_WIDTH =>
            {
                bucket.min_ns = bucket.min_ns.min(rtt_ns);
            }
            _ => {
                self.current_bucket = (self.current_bucket + 1) % self.min_buckets.len();
                self.min_buckets[self.current_bucket] = Some(MinRttBucket {
                    started_at: now,
                    min_ns: rtt_ns,
                });
            }
        }
    }

    fn reset_min_buckets(&mut self, now: Instant, rtt_ns: u64) {
        self.min_buckets = [None; 4];
        self.current_bucket = 0;
        self.min_buckets[0] = Some(MinRttBucket {
            started_at: now,
            min_ns: rtt_ns,
        });
    }

    fn window_min_rtt_ns(&self, now: Instant) -> Option<u64> {
        let max_age = MIN_RTT_BUCKET_WIDTH * 4;
        self.min_buckets
            .iter()
            .flatten()
            .filter(|bucket| now.saturating_duration_since(bucket.started_at) <= max_age)
            .map(|bucket| bucket.min_ns)
            .min()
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
}

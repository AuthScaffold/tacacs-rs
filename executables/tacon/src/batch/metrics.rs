use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

#[derive(Debug, Default)]
pub(super) struct InFlight {
    current: AtomicUsize,
    peak: AtomicUsize,
}

impl InFlight {
    pub(super) fn enter(&self) -> impl Drop + '_ {
        struct Guard<'a>(&'a AtomicUsize);
        impl Drop for Guard<'_> {
            fn drop(&mut self) {
                self.0.fetch_sub(1, Ordering::Relaxed);
            }
        }

        let current = self.current.fetch_add(1, Ordering::Relaxed) + 1;
        self.peak.fetch_max(current, Ordering::Relaxed);
        Guard(&self.current)
    }

    pub(super) fn peak(&self) -> usize {
        self.peak.load(Ordering::Relaxed)
    }

    fn current(&self) -> usize {
        self.current.load(Ordering::Relaxed)
    }
}

#[derive(Default)]
pub(super) struct WindowProgress {
    start: OnceLock<Instant>,
    pub(super) in_flight: InFlight,
    passed: AtomicUsize,
    denied: AtomicUsize,
    errors: AtomicUsize,
}

impl WindowProgress {
    pub(super) fn start(&self) -> Instant {
        *self.start.get_or_init(Instant::now)
    }

    pub(super) fn record(&self, outcome: &Result<(), super::types::RequestFailure>) {
        use super::types::RequestFailure;
        match outcome {
            Ok(()) => &self.passed,
            Err(RequestFailure::Denied(_)) => &self.denied,
            Err(RequestFailure::Execution(_)) => &self.errors,
        }
        .fetch_add(1, Ordering::Relaxed);
    }

    pub(super) fn has_failed(&self) -> bool {
        self.denied.load(Ordering::Relaxed) != 0 || self.errors.load(Ordering::Relaxed) != 0
    }

    pub(super) fn counts(&self) -> (usize, usize, usize) {
        (
            self.passed.load(Ordering::Relaxed),
            self.denied.load(Ordering::Relaxed),
            self.errors.load(Ordering::Relaxed),
        )
    }

    pub(super) fn live(&self) -> (usize, usize, Option<Duration>) {
        (self.in_flight.current(), self.in_flight.peak(), self.start.get().map(Instant::elapsed))
    }
}

// Eight buckets per power of two, starting at microsecond resolution.
const BUCKETS: usize = 64 * 8;

#[derive(Debug)]
pub(super) struct ReplyLatency {
    counts: Box<[usize; BUCKETS]>,
    samples: usize,
    max: Duration,
}

impl Default for ReplyLatency {
    fn default() -> Self {
        Self {
            counts: Box::new([0; BUCKETS]),
            samples: 0,
            max: Duration::ZERO,
        }
    }
}

impl ReplyLatency {
    pub(super) fn record(&mut self, elapsed: Duration) {
        let micros = u64::try_from(elapsed.as_micros())
            .unwrap_or(u64::MAX)
            .max(1);
        let exponent = micros.ilog2();
        let width = 1 << exponent.saturating_sub(3);
        let bucket = exponent * 8
            + u32::try_from((micros - (1 << exponent)) / width)
                .expect("there are at most eight buckets per power of two");
        self.counts[bucket as usize] += 1;
        self.samples += 1;
        self.max = self.max.max(elapsed);
    }

    fn percentile(&self, percent: usize) -> Duration {
        let rank = (self.samples / 100) * percent + ((self.samples % 100) * percent).div_ceil(100);
        let mut seen = 0;
        for (index, count) in self.counts.iter().enumerate() {
            seen += count;
            if seen >= rank {
                let exponent = index / 8;
                let width = 1 << exponent.saturating_sub(3);
                let upper = (1_u64 << exponent).saturating_add(((index % 8 + 1) as u64) * width);
                return Duration::from_micros(upper).min(self.max);
            }
        }
        self.max
    }

    pub(super) fn p95_ms(&self) -> Option<f64> {
        (self.samples > 0).then(|| self.percentile(95).as_secs_f64() * 1_000.0)
    }

    pub(super) fn print(&self) {
        if self.samples == 0 {
            println!("Client RTT:             n/a (no pass or deny replies)");
            return;
        }
        println!(
            "Client RTT ({} replies): p50 {:.3} ms | p95 {:.3} ms | p99 {:.3} ms | max {:.3} ms",
            self.samples,
            self.percentile(50).as_secs_f64() * 1_000.0,
            self.percentile(95).as_secs_f64() * 1_000.0,
            self.percentile(99).as_secs_f64() * 1_000.0,
            self.max.as_secs_f64() * 1_000.0,
        );
    }
}

#[allow(clippy::cast_precision_loss)]
pub(super) fn per_second(count: usize, duration: Duration) -> f64 {
    if duration.is_zero() {
        0.0
    } else {
        count as f64 / duration.as_secs_f64()
    }
}

pub(super) fn print_outcomes(passed: usize, denied: usize, errors: usize) {
    let completed = passed + denied + errors;
    if completed == 0 {
        println!("Outcome rates:          n/a (no completed requests)");
        return;
    }
    println!(
        "Outcome rates:          {:.2}% pass | {:.2}% deny | {:.2}% error ({completed} completed)",
        percentage(passed, completed),
        percentage(denied, completed),
        percentage(errors, completed),
    );
}

#[allow(clippy::cast_precision_loss)]
pub(super) fn percentage(count: usize, total: usize) -> f64 {
    100.0 * count as f64 / total as f64
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reply_percentiles_include_tail_samples_and_keep_exact_maximum() {
        let mut latency = ReplyLatency::default();
        for micros in std::iter::repeat_n(100, 19).chain([50_000]) {
            latency.record(Duration::from_micros(micros));
        }
        assert!((100..=104).contains(&latency.percentile(95).as_micros()));
        assert_eq!(latency.percentile(99), Duration::from_millis(50));
    }
}

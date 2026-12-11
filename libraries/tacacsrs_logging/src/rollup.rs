//! Lock-free, zero-allocation windowed failure rollup tables.
//!
//! Each configured server or ingress surface owns a fixed-size table indexed by
//! `(operation_index, FaultCode::index())`. Recording a failure performs two
//! relaxed atomic increments (`~3-5 ns`) with no locks or heap allocations. The
//! `0 -> 1` transition signals the caller to emit one immediate first-edge
//! `WARN` event, while subsequent failures in the window accumulate silently
//! until the periodic flush task or shutdown drains slots with `suppressed > 0`.

use std::sync::atomic::{AtomicU64, Ordering};

use crate::FaultCode;

/// Whether the recorded failure was rescued by failover or ended terminally.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FailureOutcome {
    /// Failover can still try (or succeeded on) another server.
    FailoverRescued,
    /// The request failed terminally for the caller.
    TerminalFailure,
}

/// Action returned by [`FailureRollupTable::record`] on the hot failure path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FirstEdge {
    /// First occurrence in the current window; emit an immediate `WARN` log.
    EmitNow,
    /// Subsequent occurrence in the current window; suppressed into the periodic summary.
    Suppressed,
}

impl FirstEdge {
    /// Returns `true` when the caller should emit the immediate first-edge warning.
    #[must_use]
    pub const fn should_emit(self) -> bool {
        matches!(self, Self::EmitNow)
    }
}

/// Summary of one non-empty `(operation_index, FaultCode)` bucket drained at window end.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DrainedFailureBucket {
    /// Caller-defined operation index (e.g. `0..3` for authn/authz/acct).
    pub operation_index: usize,
    /// Specific operational fault code.
    pub fault: FaultCode,
    /// Total failures observed in the window (`1 + suppressed`).
    pub total: u64,
    /// Failures suppressed after the initial first-edge log (`total - 1`).
    pub suppressed: u64,
    /// Count of failures that ended the request terminally.
    pub terminal_failures: u64,
    /// Count of failures where failover tried or succeeded on another server.
    pub failover_rescued: u64,
}

struct AtomicFailureSlot {
    /// Packs `terminal_failures` in bits `0..32` and `failover_rescued` in bits `32..64`
    /// so `record` and `drain` transition both counters atomically in one coherent word.
    packed: AtomicU64,
}

impl AtomicFailureSlot {
    const fn new() -> Self {
        Self {
            packed: AtomicU64::new(0),
        }
    }

    #[inline]
    fn record(&self, outcome: FailureOutcome) -> FirstEdge {
        let mut current = self.packed.load(Ordering::Relaxed);
        loop {
            #[allow(clippy::cast_possible_truncation)]
            let terminal = current as u32;
            let rescued = (current >> 32) as u32;
            let (next_terminal, next_rescued) = match outcome {
                FailureOutcome::TerminalFailure => (terminal.saturating_add(1), rescued),
                FailureOutcome::FailoverRescued => (terminal, rescued.saturating_add(1)),
            };
            let next = u64::from(next_terminal) | (u64::from(next_rescued) << 32);
            match self.packed.compare_exchange_weak(
                current,
                next,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(previous) => {
                    return if previous == 0 {
                        FirstEdge::EmitNow
                    } else {
                        FirstEdge::Suppressed
                    };
                }
                Err(actual) => current = actual,
            }
        }
    }

    fn drain(&self) -> Option<(u64, u64, u64)> {
        // Avoid dirtying untouched cache lines on idle periodic ticks.
        if self.packed.load(Ordering::Relaxed) == 0 {
            return None;
        }
        let raw = self.packed.swap(0, Ordering::AcqRel);
        if raw == 0 {
            return None;
        }
        #[allow(clippy::cast_possible_truncation)]
        let terminal = u64::from(raw as u32);
        let rescued = u64::from((raw >> 32) as u32);
        let total = terminal + rescued;
        Some((total, terminal, rescued))
    }
}

/// Fixed-dimension lock-free failure rollup table for `OPS` operation kinds.
pub struct FailureRollupTable<const OPS: usize> {
    slots: Box<[AtomicFailureSlot]>,
}

impl<const OPS: usize> Default for FailureRollupTable<OPS> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const OPS: usize> std::fmt::Debug for FailureRollupTable<OPS> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("FailureRollupTable")
            .field("operations", &OPS)
            .field("fault_codes", &FaultCode::COUNT)
            .finish()
    }
}

impl<const OPS: usize> FailureRollupTable<OPS> {
    /// Pre-allocates `OPS * FaultCode::COUNT` zeroed atomic slots.
    #[must_use]
    pub fn new() -> Self {
        let len = OPS * FaultCode::COUNT;
        let slots: Vec<AtomicFailureSlot> = (0..len).map(|_| AtomicFailureSlot::new()).collect();
        Self {
            slots: slots.into_boxed_slice(),
        }
    }

    /// Records one failure for `(operation_index, fault)` without locking or allocating.
    ///
    /// # Panics
    /// Panics if `operation_index >= OPS`.
    #[inline]
    pub fn record(
        &self,
        operation_index: usize,
        fault: FaultCode,
        outcome: FailureOutcome,
    ) -> FirstEdge {
        assert!(operation_index < OPS, "operation index out of bounds");
        let index = operation_index * FaultCode::COUNT + fault.index();
        self.slots[index].record(outcome)
    }

    /// Resets all active buckets for the next window and invokes `emit` for each bucket
    /// where `suppressed > 0` (`total > 1`).
    ///
    /// Buckets with `total == 1` are reset to `0` without calling `emit` because
    /// their single occurrence was already logged on the `0 -> 1` first edge.
    pub fn drain_suppressed(&self, mut emit: impl FnMut(DrainedFailureBucket)) {
        for op in 0..OPS {
            let base = op * FaultCode::COUNT;
            for fault in FaultCode::ALL {
                if let Some((total, terminal, rescued)) = self.slots[base + fault.index()].drain() {
                    let suppressed = total.saturating_sub(1);
                    if suppressed > 0 {
                        emit(DrainedFailureBucket {
                            operation_index: op,
                            fault,
                            total,
                            suppressed,
                            terminal_failures: terminal,
                            failover_rescued: rescued,
                        });
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn single_failure_emits_edge_without_redundant_summary() {
        let table = FailureRollupTable::<3>::new();
        assert_eq!(
            table.record(2, FaultCode::ConnClosedMidFlight, FailureOutcome::TerminalFailure),
            FirstEdge::EmitNow
        );

        let mut drained = Vec::new();
        table.drain_suppressed(|bucket| drained.push(bucket));
        assert!(drained.is_empty(), "single-event window must not emit redundant summary");

        // Next window starts fresh and emits first edge again.
        assert_eq!(
            table.record(2, FaultCode::ConnClosedMidFlight, FailureOutcome::TerminalFailure),
            FirstEdge::EmitNow
        );
    }

    #[test]
    fn burst_failures_suppress_after_first_edge_and_drain_exact_counts() {
        let table = FailureRollupTable::<3>::new();
        for idx in 0..250 {
            let outcome = if idx < 20 {
                FailureOutcome::TerminalFailure
            } else {
                FailureOutcome::FailoverRescued
            };
            let edge = table.record(1, FaultCode::ServerReplyError, outcome);
            assert_eq!(edge == FirstEdge::EmitNow, idx == 0);
        }

        let mut drained = Vec::new();
        table.drain_suppressed(|bucket| drained.push(bucket));
        assert_eq!(
            drained,
            vec![DrainedFailureBucket {
                operation_index: 1,
                fault: FaultCode::ServerReplyError,
                total: 250,
                suppressed: 249,
                terminal_failures: 20,
                failover_rescued: 230,
            }]
        );
    }

    #[test]
    fn concurrent_record_and_drain_preserve_coherent_buckets_without_stranding() {
        use std::sync::{Arc, Barrier};
        use std::sync::atomic::AtomicBool;

        const WRITERS: usize = 4;
        #[cfg(miri)]
        const PER_WRITER: u64 = 24;
        #[cfg(not(miri))]
        const PER_WRITER: u64 = 10_000;

        let table = Arc::new(FailureRollupTable::<3>::new());
        let barrier = Arc::new(Barrier::new(WRITERS + 1));
        let writers_done = Arc::new(AtomicBool::new(false));

        let drainer_table = Arc::clone(&table);
        let drainer_barrier = Arc::clone(&barrier);
        let drainer_done = Arc::clone(&writers_done);
        let drainer = std::thread::spawn(move || {
            drainer_barrier.wait();
            let mut sum_suppressed = 0_u64;
            let mut sum_terminal = 0_u64;
            let mut sum_rescued = 0_u64;
            let mut drained_windows = 0_u64;
            while !drainer_done.load(Ordering::Acquire) {
                drainer_table.drain_suppressed(|bucket| {
                    assert_eq!(bucket.total, bucket.terminal_failures + bucket.failover_rescued);
                    assert_eq!(bucket.suppressed + 1, bucket.total);
                    sum_suppressed += bucket.suppressed;
                    sum_terminal += bucket.terminal_failures;
                    sum_rescued += bucket.failover_rescued;
                    drained_windows += 1;
                });
                std::thread::yield_now();
            }
            (sum_suppressed, sum_terminal, sum_rescued, drained_windows)
        });

        let mut handles = Vec::with_capacity(WRITERS);
        for writer_idx in 0..WRITERS {
            let t = Arc::clone(&table);
            let b = Arc::clone(&barrier);
            handles.push(std::thread::spawn(move || {
                b.wait();
                let mut edges = 0_u64;
                let outcome = if writer_idx % 2 == 0 {
                    FailureOutcome::TerminalFailure
                } else {
                    FailureOutcome::FailoverRescued
                };
                for _ in 0..PER_WRITER {
                    if t.record(0, FaultCode::ServerTimeout, outcome).should_emit() {
                        edges += 1;
                    }
                }
                edges
            }));
        }

        let total_edges: u64 = handles.into_iter().map(|h| h.join().unwrap()).sum();
        writers_done.store(true, Ordering::Release);
        let (mut sum_suppressed, _t, _r, _w) = drainer.join().unwrap();

        // Drain any trailing residual in the slot and verify exact conservation + clean zero reset.
        if let Some((rem_total, rem_term, rem_resc)) =
            table.slots[FaultCode::ServerTimeout.index()].drain()
        {
            assert_eq!(rem_total, rem_term + rem_resc);
            sum_suppressed += rem_total - 1;
        }
        assert_eq!(
            total_edges + sum_suppressed,
            (WRITERS as u64) * PER_WRITER,
            "every record must be accounted for as either a first edge or a suppressed increment"
        );
        assert_eq!(table.slots[FaultCode::ServerTimeout.index()].drain(), None);
    }
}

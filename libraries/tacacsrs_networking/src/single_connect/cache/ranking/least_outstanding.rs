//! Compare committed work and break ties in circular slot order.

use std::sync::{Mutex, MutexGuard, PoisonError};

use crate::session::PoolSelectionMetrics;

use super::{Candidate, Ranking};

#[derive(Default)]
pub(in crate::single_connect::cache) struct Rotation(Mutex<usize>);

impl Rotation {
    pub(super) fn begin(&self, slots: usize) -> LeastOutstanding<'_> {
        let next = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        LeastOutstanding {
            first: *next % slots,
            slots,
            next,
        }
    }
}

pub(in crate::single_connect::cache) struct LeastOutstanding<'a> {
    next: MutexGuard<'a, usize>,
    first: usize,
    slots: usize,
}

impl LeastOutstanding<'_> {
    pub(super) fn commit(mut self, slot: usize) {
        *self.next = slot + 1;
    }
}

impl Ranking for LeastOutstanding<'_> {
    type Key = (usize, usize);

    fn considers_headroom(&self, _: PoolSelectionMetrics) -> bool {
        true
    }

    fn key(&self, candidate: &Candidate) -> Self::Key {
        (candidate.metrics.load, (candidate.index + self.slots - self.first) % self.slots)
    }
}

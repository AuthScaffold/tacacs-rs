//! FIFO storage for owners that issue a sequence number across several lanes.
//! A slot is only valid with its original sequence and in its original lane.

use std::num::NonZeroUsize;

use slab::Slab;

// Keep ordinary bursts warm, but do not retain a timeout storm's slab
// for the lifetime of an otherwise idle pool.
pub(crate) const MAX_IDLE_CAPACITY: usize = 1_024;

/// One-based links keep an optional neighbor in a single machine word.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Slot(NonZeroUsize);

impl Slot {
    fn index(self) -> usize {
        self.0.get() - 1
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct Ticket {
    slot: Slot,
    pub(crate) sequence: u64,
}

#[derive(Debug)]
struct Node<T> {
    sequence: u64,
    value: T,
    previous: Option<Slot>,
    next: Option<Slot>,
}

#[derive(Debug)]
pub(crate) struct IndexedFifo<T> {
    nodes: Slab<Node<T>>,
    first: Option<Slot>,
    last: Option<Slot>,
    #[cfg(test)]
    visits: std::cell::Cell<usize>,
}

impl<T> Default for IndexedFifo<T> {
    fn default() -> Self {
        Self {
            nodes: Slab::new(),
            first: None,
            last: None,
            #[cfg(test)]
            visits: std::cell::Cell::new(0),
        }
    }
}

impl<T> IndexedFifo<T> {
    pub(crate) fn push(&mut self, sequence: u64, value: T) -> Ticket {
        let index = self.nodes.insert(Node {
            sequence,
            value,
            previous: self.last,
            next: None,
        });
        let slot = Slot(NonZeroUsize::new(index + 1).expect("a slab index fits a one-based link"));
        if let Some(last) = self.last.replace(slot) {
            self.nodes[last.index()].next = Some(slot);
        } else {
            self.first = Some(slot);
        }
        Ticket { slot, sequence }
    }

    pub(crate) fn front(&self) -> Option<(Ticket, &T)> {
        let slot = self.first?;
        let node = &self.nodes[slot.index()];
        Some((
            Ticket {
                slot,
                sequence: node.sequence,
            },
            &node.value,
        ))
    }

    pub(crate) fn pop_front(&mut self) -> Option<(Ticket, T)> {
        let (ticket, _) = self.front()?;
        self.remove(ticket).map(|value| (ticket, value))
    }

    pub(crate) fn remove(&mut self, ticket: Ticket) -> Option<T> {
        if self.nodes.get(ticket.slot.index())?.sequence != ticket.sequence {
            return None;
        }
        let node = self.nodes.remove(ticket.slot.index());
        #[cfg(test)]
        self.visits.set(self.visits.get() + 1);
        if let Some(previous) = node.previous {
            self.nodes[previous.index()].next = node.next;
            #[cfg(test)]
            self.visits.set(self.visits.get() + 1);
        } else {
            self.first = node.next;
        }
        if let Some(next) = node.next {
            self.nodes[next.index()].previous = node.previous;
            #[cfg(test)]
            self.visits.set(self.visits.get() + 1);
        } else {
            self.last = node.previous;
        }
        if self.nodes.is_empty() && self.nodes.capacity() > MAX_IDLE_CAPACITY {
            self.nodes = Slab::new();
        }
        Some(node.value)
    }

    pub(crate) fn iter(&self) -> impl Iterator<Item = (Ticket, &T)> {
        let mut next = self.first;
        std::iter::from_fn(move || {
            let slot = next?;
            let node = &self.nodes[slot.index()];
            next = node.next;
            Some((
                Ticket {
                    slot,
                    sequence: node.sequence,
                },
                &node.value,
            ))
        })
    }

    pub(crate) fn len(&self) -> usize {
        self.nodes.len()
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.nodes.is_empty()
    }

    #[cfg(test)]
    pub(crate) fn capacity(&self) -> usize {
        self.nodes.capacity()
    }

    #[cfg(test)]
    pub(crate) fn visits(&self) -> usize {
        self.visits.get()
    }
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;

    use proptest::prelude::*;

    use super::*;

    #[test]
    fn stale_ticket_cannot_remove_a_reused_slot() {
        let mut queue = IndexedFifo::default();
        let stale = queue.push(u64::MAX, 1);
        assert_eq!(queue.pop_front(), Some((stale, 1)));
        let current = queue.push(0, 2);
        assert_eq!(stale.slot, current.slot);
        assert_eq!(queue.remove(stale), None);
        assert_eq!(queue.pop_front(), Some((current, 2)));
    }

    #[test]
    fn draining_a_large_burst_releases_storage_without_revalidating_old_tickets() {
        let mut queue = IndexedFifo::default();
        let old = queue.push(0, 0);
        for n in 1..=MAX_IDLE_CAPACITY {
            queue.push(n as u64, n);
        }
        while queue.pop_front().is_some() {}
        assert_eq!(queue.nodes.capacity(), 0);
        let fresh = queue.push(u64::MAX, 1);
        assert_eq!(queue.remove(old), None);
        assert_eq!(queue.remove(fresh), Some(1));
    }

    #[test]
    fn warmed_queue_reuses_storage_without_allocating() {
        let mut queue = IndexedFifo::default();
        queue.push(1, 1);
        queue.pop_front();
        let allocations = allocation_counter::measure(|| {
            for sequence in 2..130 {
                let key = queue.push(sequence, 1);
                assert_eq!(queue.pop_front(), Some((key, 1)));
            }
        });
        assert_eq!(allocations.count_total, 0);
    }

    proptest! {
        #[test]
        fn cancellation_preserves_order_under_slot_reuse(
            actions in prop::collection::vec((0u8..4, any::<usize>()), 0..400),
        ) {
            let mut queue = IndexedFifo::default();
            let mut expected = VecDeque::new();
            for (sequence, (action, value)) in actions.into_iter().enumerate() {
                match action {
                    0 | 1 => expected.push_back((queue.push(sequence as u64, value), value)),
                    2 if !expected.is_empty() => {
                        let (key, item) = expected.remove(value % expected.len()).unwrap();
                        let before = queue.visits();
                        prop_assert_eq!(queue.remove(key), Some(item));
                        prop_assert!(queue.visits() - before <= 3);
                        prop_assert_eq!(queue.remove(key), None);
                    }
                    _ => prop_assert_eq!(queue.pop_front(), expected.pop_front()),
                }
                prop_assert_eq!(queue.len(), expected.len());
                prop_assert!(queue.iter().map(|(k, v)| (k, *v)).eq(expected.iter().copied()));
            }
        }
    }
}

//! FIFO tickets with indexed cancellation. Packet ownership stays in the session routes.
//!
//! Slab slots and hash-table capacity are reused after removal. Unlinking a ticket
//! touches only that node and its neighbors, without retaining cancelled entries.

use std::collections::HashMap;

use slab::Slab;

type Ticket = (u32, u64);

#[derive(Debug)]
struct Node {
    ticket: Ticket,
    previous: Option<usize>,
    next: Option<usize>,
}

#[derive(Debug, Default)]
pub(super) struct TicketQueue {
    nodes: Slab<Node>,
    index: HashMap<Ticket, usize>,
    head: Option<usize>,
    tail: Option<usize>,
    #[cfg(test)]
    visits: std::cell::Cell<usize>,
}

impl TicketQueue {
    pub(super) fn push_back(&mut self, ticket: Ticket) {
        let index = self.nodes.insert(Node {
            ticket,
            previous: self.tail,
            next: None,
        });
        if let Some(tail) = self.tail {
            self.nodes[tail].next = Some(index);
        } else {
            self.head = Some(index);
        }
        self.tail = Some(index);
        let previous = self.index.insert(ticket, index);
        debug_assert!(previous.is_none(), "one session cannot queue the same ticket twice");
    }

    pub(super) fn front(&self) -> Option<&Ticket> {
        let index = self.head?;
        #[cfg(test)]
        self.visits.set(self.visits.get() + 1);
        Some(&self.nodes[index].ticket)
    }

    pub(super) fn pop_front(&mut self) -> Option<Ticket> {
        let ticket = *self.front()?;
        self.remove(ticket);
        Some(ticket)
    }

    pub(super) fn remove(&mut self, ticket: Ticket) -> bool {
        let Some(index) = self.index.remove(&ticket) else {
            return false;
        };
        let node = self.nodes.remove(index);
        #[cfg(test)]
        self.visits.set(self.visits.get() + 1);
        if let Some(previous) = node.previous {
            self.nodes[previous].next = node.next;
            #[cfg(test)]
            self.visits.set(self.visits.get() + 1);
        } else {
            self.head = node.next;
        }
        if let Some(next) = node.next {
            self.nodes[next].previous = node.previous;
            #[cfg(test)]
            self.visits.set(self.visits.get() + 1);
        } else {
            self.tail = node.previous;
        }
        true
    }

    pub(super) fn clear(&mut self) {
        self.nodes.clear();
        self.index.clear();
        self.head = None;
        self.tail = None;
    }

    pub(super) fn is_empty(&self) -> bool {
        self.head.is_none()
    }

    #[cfg(test)]
    pub(super) fn len(&self) -> usize {
        self.nodes.len()
    }

    #[cfg(test)]
    pub(super) fn assert_members(&self, mut expected: std::collections::BTreeSet<Ticket>) {
        assert_eq!(self.nodes.len(), expected.len());
        assert_eq!(self.index.len(), expected.len());
        let mut previous = None;
        let mut current = self.head;
        while let Some(index) = current {
            let node = &self.nodes[index];
            assert!(expected.remove(&node.ticket), "unexpected ticket {:?}", node.ticket);
            assert_eq!(self.index.get(&node.ticket), Some(&index));
            assert_eq!(node.previous, previous);
            previous = current;
            current = node.next;
        }
        assert_eq!(self.tail, previous);
        assert!(expected.is_empty(), "missing tickets: {expected:?}");
    }

    #[cfg(test)]
    pub(super) fn visits(&self) -> usize {
        self.visits.get()
    }
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use proptest::prelude::*;
    use super::TicketQueue;

    #[test]
    fn warmed_queue_reuses_storage_without_allocating() {
        let mut queue = TicketQueue::default();
        queue.push_back((1, 1));
        assert_eq!(queue.pop_front(), Some((1, 1)));
        let allocations = allocation_counter::measure(|| {
            for ticket in 2..130 {
                queue.push_back((1, ticket));
                assert_eq!(queue.pop_front(), Some((1, ticket)));
            }
        });
        assert_eq!(allocations.count_total, 0);
    }

    proptest! {
        #[test]
        fn indexed_cancellation_preserves_fifo_under_slot_reuse(
            actions in prop::collection::vec((0u8..4, 1u32..17), 0..400),
        ) {
            let mut queue = TicketQueue::default();
            let mut expected = VecDeque::new();
            for (action, id) in actions {
                let ticket = (id, u64::from(id));
                match action {
                    0 if !expected.contains(&ticket) => {
                        queue.push_back(ticket);
                        expected.push_back(ticket);
                    }
                    1 => {
                        let position = expected.iter().position(|entry| *entry == ticket);
                        prop_assert_eq!(queue.remove(ticket), position.is_some());
                        if let Some(position) = position { expected.remove(position); }
                    }
                    2 => prop_assert_eq!(queue.pop_front(), expected.pop_front()),
                    3 => { queue.clear(); expected.clear(); }
                    _ => {}
                }
                prop_assert_eq!(queue.len(), expected.len());
                prop_assert_eq!(queue.front(), expected.front());
            }
            while let Some(ticket) = expected.pop_front() {
                prop_assert_eq!(queue.pop_front(), Some(ticket));
            }
            prop_assert_eq!(queue.pop_front(), None);
        }
    }
}

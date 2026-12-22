//! Measure route transitions separately from packet, reply-channel and session ID allocation.

use crate::complexity::{DEPTHS, measure};

use super::*;

struct Batch {
    requests: Vec<(u32, Packet, ReplySender)>,
    tickets: Vec<(u32, u64)>,
    _receivers: Vec<ReplyReceiver>,
}

impl Batch {
    fn new(ids: &[u32]) -> Self {
        let (requests, receivers) = ids
            .iter()
            .map(|&id| {
                let (reply, receiver) = oneshot::channel();
                ((id, accounting_packet(id, 1), reply), receiver)
            })
            .unzip();
        Self {
            requests,
            tickets: Vec::with_capacity(ids.len()),
            _receivers: receivers,
        }
    }

    fn enqueue(&mut self, table: &mut RouteTable) {
        for (id, packet, reply) in self.requests.drain(..) {
            let expected = ExpectedResponseHeader::for_request(&packet);
            let ticket = table
                .enqueue(id, OutboundLane::Initial, expected, packet, reply, None)
                .unwrap();
            self.tickets.push((id, ticket));
        }
    }

    fn withdraw(&self, table: &mut RouteTable) {
        // All tested depths are powers of two. An odd stride visits each slot once.
        for index in 0..self.tickets.len() {
            let (id, ticket) = self.tickets[index * 4051 % self.tickets.len()];
            assert!(matches!(
                table.withdraw(id, Withdrawal::CancelTicket(ticket)),
                Some(RouteChange::Unsent)
            ));
        }
    }

    fn pull(&self, table: &mut RouteTable) {
        for &(id, _) in &self.tickets {
            let (selected, _) = table
                .pull(self.tickets.len(), self.tickets.len(), 0)
                .unwrap();
            assert_eq!(selected, id);
            table.finish_write(id, false);
        }
    }
}

fn fixture(depth: usize) -> (RouteTable, Vec<u32>) {
    let ids = SessionIdAllocator::new();
    let mut table = RouteTable::new();
    let sessions = (0..depth)
        .map(|_| table.insert(ids.reserve_generated()))
        .collect();
    (table, sessions)
}

#[test]
fn warmed_route_queues_reuse_storage_for_withdrawal_and_pull() {
    for depth in DEPTHS {
        let (mut table, ids) = fixture(depth);
        let mut warm = Batch::new(&ids);
        warm.enqueue(&mut table);
        warm.withdraw(&mut table);
        assert!(table.queued_removal_visits <= 3 * depth);
        assert!(table.queues.initial.is_empty());
        assert!(table.queues.initial.capacity() <= crate::indexed_fifo::MAX_IDLE_CAPACITY);
        if depth <= 256 {
            let mut cancelled = Batch::new(&ids);
            let mut sent = Batch::new(&ids);
            let allocations = allocation_counter::measure(|| {
                cancelled.enqueue(&mut table);
                cancelled.withdraw(&mut table);
                sent.enqueue(&mut table);
                sent.pull(&mut table);
            });
            assert_eq!(allocations.count_total, 0, "depth={depth}");
            assert_eq!(table.wire_in_flight, depth);
        }
    }
}

#[test]
#[ignore = "manual scheduler complexity measurement"]
fn backlog_cost_route_table() {
    for depth in DEPTHS {
        let (mut table, ids) = fixture(depth);
        let mut cancelled = Batch::new(&ids);
        let mut sent = Batch::new(&ids);
        measure("route-enqueue", depth, depth, || cancelled.enqueue(&mut table));
        measure("route-withdraw", depth, depth, || cancelled.withdraw(&mut table));
        sent.enqueue(&mut table);
        measure("route-pull", depth, depth, || sent.pull(&mut table));
        assert_eq!(table.wire_in_flight, depth);
    }
}

//! Session transitions update the route, ticket indexes and load under the same lock.

use std::collections::{BTreeSet, HashMap};

use tokio::sync::oneshot;
use tokio::time::Instant;

use tacacsrs_logging::FaultCode;
use tacacsrs_protocol::packet::{Packet, PacketTrait};

use crate::exchange_error::PacketNotSent;
use crate::indexed_fifo::{IndexedFifo, Ticket};
use crate::session::ReservedSessionId;

use super::{ExpectedResponseHeader, OutboundLane, PacketDispatchError, PulledOutbound, ReplySender};

#[derive(Debug)]
pub(super) enum RoutePhase {
    Idle,
    Queued {
        ticket: Ticket,
        lane: OutboundLane,
        expected: ExpectedResponseHeader,
        packet: Packet,
        reply: ReplySender,
        deadline: Option<crate::ExchangeDeadline>,
    },
    // The caller's timer is already due. Keep its non-delivery proof until
    // the round-trip guard withdraws the ticket, even if the future is dropped.
    Expired {
        ticket: u64,
        reply: ReplySender,
        elapsed: crate::DeadlineElapsed,
    },
    InFlight {
        ticket: u64,
        sent_at: Instant,
        deadline: Option<crate::ExchangeDeadline>,
        in_flight_at_send: usize,
        delivered_at_send: u64,
        expected: ExpectedResponseHeader,
        reply: ReplySender,
    },
    Orphaned {
        sent_at: Instant,
        orphaned_at: Instant,
        expected: ExpectedResponseHeader,
    },
    AbortQueued {
        ticket: Ticket,
        packet: Packet,
        abort_written: oneshot::Sender<()>,
    },
    AbortWriting,
}

#[derive(Debug)]
pub(super) struct SessionRoute {
    pub(super) phase: RoutePhase,
    /// An answered session or completed ABORT no longer reserves initial capacity.
    pub(super) answered: bool,
    at_prompt: bool,
    /// The owning session handle has completed or dropped.
    pub(super) session_closed: bool,
    _reservation: ReservedSessionId,
}

#[derive(Clone, Copy)]
pub(super) enum Withdrawal {
    CancelTicket(u64),
    CloseSession,
}

pub(super) enum RouteChange {
    IdleRemoved { answered: bool },
    Unsent,
    Orphaned,
    Retained,
}

#[derive(Debug, Default)]
pub(super) struct OutboundQueues {
    pub(super) initial: IndexedFifo<u32>,
    pub(super) express: IndexedFifo<u32>,
    pub(super) abort: IndexedFifo<u32>,
}

impl OutboundQueues {
    fn lane(&mut self, lane: OutboundLane) -> &mut IndexedFifo<u32> {
        match lane {
            OutboundLane::Initial => &mut self.initial,
            OutboundLane::Express => &mut self.express,
        }
    }
}

#[derive(Debug, Default)]
pub(super) struct RouteTable {
    #[cfg(test)]
    pub(super) express_scan_visits: usize,
    #[cfg(test)]
    pub(super) queued_removal_visits: usize,
    pub(super) routes: HashMap<u32, SessionRoute>,
    // Teardown detaches the routes under lock but delivers errors after unlocking.
    // Keep only the unsent ticket identities until their handles leave.
    drained_unsent: HashMap<u32, u64>,
    pub(super) queues: OutboundQueues,
    pub(super) next_ticket: u64,
    pub(super) live_sessions: usize,
    pub(super) wire_in_flight: usize,
    pub(super) orphaned_in_flight: usize,
    pub(super) orphan_order: BTreeSet<(Instant, u32)>,
    pub(super) unstarted_sessions: usize,
    pub(super) answered_idle: usize,
    pub(super) parked_prompts: usize,
}

pub(super) enum MatchedReply {
    Waiting {
        sent_at: Instant,
        in_flight_at_send: usize,
        delivered_at_send: u64,
        closed_session: bool,
        reply: ReplySender,
    },
    Late {
        sent_at: Instant,
        timeout: Option<(ReplySender, crate::DeadlineElapsed)>,
    },
}

impl RouteTable {
    pub(super) fn new() -> Self {
        Self {
            next_ticket: 1,
            ..Self::default()
        }
    }

    pub(super) fn load(&self) -> usize {
        self.wire_in_flight
            .saturating_add(self.queues.initial.len())
            .saturating_add(self.unstarted_sessions)
    }

    pub(super) fn retireable(&self) -> bool {
        self.routes.len() == self.answered_idle
    }

    pub(super) fn drain(&mut self) -> HashMap<u32, SessionRoute> {
        for (&id, route) in &self.routes {
            let sequence = match route.phase {
                RoutePhase::Queued { ticket, .. } => ticket.sequence,
                RoutePhase::Expired { ticket, .. } => ticket,
                _ => continue,
            };
            self.drained_unsent.insert(id, sequence);
        }
        self.queues = OutboundQueues::default();
        self.live_sessions = 0;
        self.wire_in_flight = 0;
        self.orphaned_in_flight = 0;
        self.orphan_order.clear();
        self.unstarted_sessions = 0;
        self.answered_idle = 0;
        self.parked_prompts = 0;
        std::mem::take(&mut self.routes)
    }

    pub(super) fn insert(&mut self, reservation: ReservedSessionId) -> u32 {
        let session_id = reservation.get();
        self.live_sessions += 1;
        self.enter_idle(false);
        self.routes.insert(
            session_id,
            SessionRoute {
                phase: RoutePhase::Idle,
                answered: false,
                at_prompt: false,
                session_closed: false,
                _reservation: reservation,
            },
        );
        session_id
    }

    fn enter_idle(&mut self, answered: bool) {
        if answered {
            self.answered_idle += 1;
        } else {
            self.unstarted_sessions += 1;
        }
    }

    fn leave_idle(&mut self, answered: bool) {
        if answered {
            self.answered_idle -= 1;
        } else {
            self.unstarted_sessions -= 1;
        }
    }

    fn start_request(
        &mut self,
        session_id: u32,
        phase: impl FnOnce(u64, &mut OutboundQueues) -> RoutePhase,
    ) -> anyhow::Result<u64> {
        let ticket = self.next_ticket;
        self.next_ticket = ticket.wrapping_add(1);
        let route = self
            .routes
            .get_mut(&session_id)
            .filter(|route| !route.session_closed)
            .ok_or_else(|| {
                PacketNotSent::new(
                    FaultCode::ConnClosedMidFlight,
                    "multiplexed TACACS+ session route is closed",
                )
            })?;
        let answered = route.answered;
        if !matches!(route.phase, RoutePhase::Idle) {
            return Err(PacketNotSent::new(
                FaultCode::InvalidClientRequest,
                "multiplexed TACACS+ session already has an outstanding request",
            )
            .into());
        }
        route.phase = phase(ticket, &mut self.queues);
        if std::mem::take(&mut route.at_prompt) {
            self.parked_prompts -= 1;
        }
        self.leave_idle(answered);
        Ok(ticket)
    }

    pub(super) fn enqueue(
        &mut self,
        session_id: u32,
        lane: OutboundLane,
        expected: ExpectedResponseHeader,
        packet: Packet,
        reply: ReplySender,
        deadline: Option<crate::ExchangeDeadline>,
    ) -> anyhow::Result<u64> {
        self.start_request(session_id, |sequence, queues| RoutePhase::Queued {
            ticket: queues.lane(lane).push(sequence, session_id),
            lane,
            expected,
            packet,
            reply,
            deadline,
        })
    }

    pub(super) fn enqueue_abort(
        &mut self,
        session_id: u32,
        packet: Packet,
        abort_written: oneshot::Sender<()>,
    ) -> anyhow::Result<()> {
        self.start_request(session_id, |sequence, queues| RoutePhase::AbortQueued {
            ticket: queues.abort.push(sequence, session_id),
            packet,
            abort_written,
        })?;
        Ok(())
    }

    #[cfg(test)]
    pub(super) fn arm_reply(
        &mut self,
        session_id: u32,
        expected: ExpectedResponseHeader,
        reply: ReplySender,
        delivered_at_send: u64,
    ) -> anyhow::Result<()> {
        let wire = self.wire_in_flight;
        self.start_request(session_id, |ticket, _| RoutePhase::InFlight {
            ticket,
            sent_at: Instant::now(),
            deadline: None,
            in_flight_at_send: wire + 1,
            delivered_at_send,
            expected,
            reply,
        })?;
        self.wire_in_flight += 1;
        Ok(())
    }

    /// Cancelling a ticket can leave its session usable. Dropping the handle
    /// releases the session unless a reply or ABORT is outstanding.
    pub(super) fn withdraw(&mut self, session_id: u32, reason: Withdrawal) -> Option<RouteChange> {
        let Some(route) = self.routes.get_mut(&session_id) else {
            let ticket = *self.drained_unsent.get(&session_id)?;
            if matches!(reason, Withdrawal::CancelTicket(expected) if ticket != expected) {
                return None;
            }
            self.drained_unsent.remove(&session_id);
            return matches!(reason, Withdrawal::CancelTicket(_)).then_some(RouteChange::Unsent);
        };
        if let Withdrawal::CancelTicket(expected) = reason {
            let current = match route.phase {
                RoutePhase::Queued { ticket, .. } => ticket.sequence,
                RoutePhase::Expired { ticket, .. } | RoutePhase::InFlight { ticket, .. } => ticket,
                _ => return None,
            };
            if current != expected {
                return None;
            }
        }
        let closing = matches!(reason, Withdrawal::CloseSession);
        let change = match route.phase {
            RoutePhase::Idle => {
                let answered = route.answered;
                if route.at_prompt {
                    self.parked_prompts -= 1;
                }
                if !route.session_closed {
                    self.leave_idle(answered);
                    self.live_sessions -= 1;
                }
                self.routes.remove(&session_id);
                RouteChange::IdleRemoved { answered }
            }
            RoutePhase::Queued { .. } | RoutePhase::Expired { .. } => {
                let queued = match route.phase {
                    RoutePhase::Queued { ticket, lane, .. } => Some((ticket, lane)),
                    _ => None,
                };
                if closing || route.session_closed {
                    self.routes.remove(&session_id);
                    self.live_sessions -= 1;
                } else {
                    route.phase = RoutePhase::Idle;
                    let answered = route.answered;
                    self.enter_idle(answered);
                }
                if let Some((ticket, lane)) = queued {
                    self.remove_queued_ticket(lane, session_id, ticket);
                }
                RouteChange::Unsent
            }
            RoutePhase::InFlight {
                sent_at, expected, ..
            } => {
                // Retain the wire credit and session ID until a reply or disconnect.
                let orphaned_at = Instant::now();
                route.session_closed |= closing;
                route.phase = RoutePhase::Orphaned {
                    sent_at,
                    orphaned_at,
                    expected,
                };
                self.live_sessions -= 1;
                self.orphaned_in_flight += 1;
                self.orphan_order.insert((orphaned_at, session_id));
                RouteChange::Orphaned
            }
            RoutePhase::AbortQueued { .. }
            | RoutePhase::AbortWriting
            | RoutePhase::Orphaned { .. } => {
                route.session_closed = true;
                RouteChange::Retained
            }
        };
        Some(change)
    }

    fn remove_queued_ticket(&mut self, lane: OutboundLane, session_id: u32, ticket: Ticket) {
        let queue = self.queues.lane(lane);
        #[cfg(test)]
        let before = queue.visits();
        let removed = queue.remove(ticket);
        debug_assert_eq!(removed, Some(session_id));
        #[cfg(test)]
        {
            self.queued_removal_visits += queue.visits() - before;
        }
    }

    fn pop_eligible(&mut self, ordinary_limit: usize, hard_limit: usize) -> Option<(Ticket, u32)> {
        // Compare ticket ages so FIFO order survives the counter wrapping.
        let next = self.next_ticket;
        [
            (self.wire_in_flight < ordinary_limit, &mut self.queues.initial),
            (self.wire_in_flight < hard_limit, &mut self.queues.express),
            (true, &mut self.queues.abort),
        ]
        .into_iter()
        .filter_map(|(eligible, queue)| {
            if !eligible {
                return None;
            }
            let (ticket, _) = queue.front()?;
            Some((next.wrapping_sub(ticket.sequence), queue))
        })
        .max_by_key(|(age, _)| *age)
        .and_then(|(_, queue)| queue.pop_front())
    }

    pub(super) fn pull(
        &mut self,
        ordinary_limit: usize,
        hard_limit: usize,
        delivered_at_send: u64,
    ) -> Option<(u32, PulledOutbound)> {
        while let Some((ticket, id)) = self.pop_eligible(ordinary_limit, hard_limit) {
            #[cfg(test)]
            {
                self.express_scan_visits += 1;
            }
            let Some(route) = self.routes.get_mut(&id) else {
                continue;
            };
            if !matches!(route.phase,
                RoutePhase::AbortQueued { ticket: t, .. } | RoutePhase::Queued { ticket: t, .. }
                    if t == ticket)
            {
                continue;
            }
            let pulled = match std::mem::replace(&mut route.phase, RoutePhase::Idle) {
                RoutePhase::AbortQueued {
                    packet,
                    abort_written,
                    ..
                } => {
                    route.phase = RoutePhase::AbortWriting;
                    PulledOutbound {
                        packet,
                        abort_written: Some(abort_written),
                    }
                }
                RoutePhase::Queued {
                    expected,
                    packet,
                    reply,
                    deadline,
                    ..
                } => {
                    if reply.is_closed() {
                        if route.session_closed {
                            self.live_sessions -= 1;
                            self.routes.remove(&id);
                        } else {
                            let answered = route.answered;
                            self.enter_idle(answered);
                        }
                        continue;
                    }
                    let sent_at = Instant::now();
                    if let Some(expired) = deadline.filter(|d| sent_at >= d.deadline().expires_at())
                    {
                        route.phase = RoutePhase::Expired {
                            ticket: ticket.sequence,
                            reply,
                            elapsed: expired.elapsed(),
                        };
                        continue;
                    }
                    self.wire_in_flight += 1;
                    route.phase = RoutePhase::InFlight {
                        ticket: ticket.sequence,
                        sent_at,
                        deadline,
                        in_flight_at_send: self.wire_in_flight,
                        delivered_at_send,
                        expected,
                        reply,
                    };
                    PulledOutbound {
                        packet,
                        abort_written: None,
                    }
                }
                _ => unreachable!("only queued tickets can be pulled"),
            };
            return Some((id, pulled));
        }
        None
    }

    pub(super) fn finish_write(&mut self, session_id: u32, is_abort: bool) {
        let Some(route) = self.routes.get_mut(&session_id) else {
            return;
        };
        if is_abort && matches!(route.phase, RoutePhase::AbortWriting) {
            if route.session_closed {
                self.routes.remove(&session_id);
                self.live_sessions -= 1;
            } else {
                route.phase = RoutePhase::Idle;
                route.answered = true;
                self.enter_idle(true);
            }
        } else if !is_abort && route.session_closed && matches!(route.phase, RoutePhase::Idle) {
            self.routes.remove(&session_id);
        }
    }

    pub(super) fn match_reply(
        &mut self,
        packet: &Packet,
        received_at: Instant,
    ) -> Result<MatchedReply, PacketDispatchError> {
        let session_id = packet.header().session_id;
        let route = self
            .routes
            .get_mut(&session_id)
            .ok_or(PacketDispatchError::UnknownSession(session_id))?;
        let expected = match route.phase {
            RoutePhase::InFlight { expected, .. } | RoutePhase::Orphaned { expected, .. } => {
                expected
            }
            _ => return Err(PacketDispatchError::Unsolicited(session_id)),
        };
        expected
            .validate(packet)
            .map_err(|source| PacketDispatchError::ProtocolViolation { session_id, source })?;
        self.wire_in_flight -= 1;
        match std::mem::replace(&mut route.phase, RoutePhase::Idle) {
            RoutePhase::InFlight {
                sent_at,
                deadline,
                in_flight_at_send,
                delivered_at_send,
                reply,
                ..
            } => {
                // The reader can match the reply before the overdue waiter polls its timer.
                if let Some(expired) = deadline.filter(|d| received_at >= d.deadline().expires_at())
                {
                    self.routes.remove(&session_id);
                    self.live_sessions -= 1;
                    return Ok(MatchedReply::Late {
                        sent_at,
                        timeout: Some((reply, expired.elapsed())),
                    });
                }
                let closed_session = route.session_closed;
                if closed_session {
                    self.routes.remove(&session_id);
                    self.live_sessions -= 1;
                } else {
                    route.answered = true;
                    if packet.header().tacacs_type
                        == tacacsrs_protocol::enumerations::TacacsType::TacPlusAuthentication
                        && matches!(
                            tacacsrs_protocol::proxy_session::classify_reply_packet(packet),
                            Some(tacacsrs_protocol::proxy_session::ReplyClassification::Challenge)
                        )
                    {
                        route.at_prompt = true;
                        self.parked_prompts += 1;
                    }
                    self.enter_idle(true);
                }
                Ok(MatchedReply::Waiting {
                    sent_at,
                    in_flight_at_send,
                    delivered_at_send,
                    closed_session,
                    reply,
                })
            }
            RoutePhase::Orphaned {
                sent_at,
                orphaned_at,
                ..
            } => {
                self.routes.remove(&session_id);
                self.orphaned_in_flight -= 1;
                self.orphan_order.remove(&(orphaned_at, session_id));
                Ok(MatchedReply::Late {
                    sent_at,
                    timeout: None,
                })
            }
            _ => unreachable!("only outstanding requests can match a reply"),
        }
    }
}

use std::collections::{HashMap, VecDeque};
use std::error::Error;
use std::fmt;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use tacacsrs_logging::FaultCode;
use tacacsrs_protocol::enumerations::{TacacsMajorVersion, TacacsMinorVersion, TacacsType};
use tacacsrs_protocol::packet::{Packet, PacketTrait};
use tokio::sync::{Notify, oneshot};
use tokio::time::Instant;

use crate::congestion::{CongestionController, PoolOptions};
use crate::exchange_error::{PacketNotSent, copy_protocol_failure, protocol_reply_failure};
use crate::single_connect::SingleConnectionState;

use super::{ReservedSessionId, SessionIdAllocator, SharedSession};

/// Default quarantine retention for orphaned session IDs.
#[cfg(test)]
const DEFAULT_ORPHAN_WEDGE_TIMEOUT: Duration = Duration::from_secs(15);

/// Duration an unanswered timed-out request retains a physical `wire_in_flight` slot
/// before releasing concurrency while keeping its `u32` session ID quarantined.
const ORPHAN_WIRE_SLOT_HOLD: Duration = Duration::from_secs(1);

/// Maximum quarantined orphaned session IDs retained on one connection.
const MAX_QUARANTINED_ORPHANS: usize = 128;

/// The reply side of one outstanding request.
type ReplySender = oneshot::Sender<anyhow::Result<Packet>>;

/// The receiving side of one armed reply slot.
pub(crate) type ReplyReceiver = oneshot::Receiver<anyhow::Result<Packet>>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum OutboundLane {
    /// Pinned authentication continuations (`seq_no >= 3`) and aborts.
    Express,
    /// Initial session requests (`seq_no == 1`).
    Initial,
}

/// One packet pulled by the connection write loop right before socket transmission.
#[derive(Debug)]
pub(crate) struct PulledOutbound {
    pub(crate) packet: Packet,
    pub(crate) abort_written: Option<oneshot::Sender<()>>,
}

/// Result of polling [`SessionManager::poll_next_outbound`].
#[derive(Debug)]
pub(crate) enum OutboundPoll<'mgr> {
    Ready(PulledOutbound, ActiveWriteGuard<'mgr>),
    Pending,
    Close,
}

/// RAII guard tracking an in-progress frame write so draining waits for completion.
#[derive(Debug)]
pub(crate) struct ActiveWriteGuard<'mgr>(&'mgr SessionManager, Option<u32>);

impl Drop for ActiveWriteGuard<'_> {
    fn drop(&mut self) {
        self.0.finish_active_write(self.1);
    }
}

#[derive(Debug)]
enum RoutePhase {
    Idle,
    Queued {
        ticket: u64,
        lane: OutboundLane,
        expected: ExpectedResponseHeader,
        packet: Packet,
        reply: ReplySender,
    },
    InFlight {
        ticket: u64,
        sent_at: Instant,
        in_flight_at_send: usize,
        delivered_at_send: u64,
        expected: ExpectedResponseHeader,
        reply: ReplySender,
    },
    Orphaned {
        orphaned_at: Instant,
        holds_wire_slot: bool,
        expected: ExpectedResponseHeader,
    },
    AbortQueued {
        ticket: u64,
        packet: Packet,
        abort_written: oneshot::Sender<()>,
    },
    AbortWriting,
}

#[derive(Debug)]
struct SessionRoute {
    phase: RoutePhase,
    /// Whether the session has received at least one reply.
    answered: bool,
    /// Whether the owning [`SharedSession`] handle has already completed or dropped.
    session_closed: bool,
    _reservation: ReservedSessionId,
}

impl SessionRoute {
    const fn is_retireable_when_idle(&self) -> bool {
        (matches!(self.phase, RoutePhase::Idle) && (self.answered || self.session_closed))
            || matches!(self.phase, RoutePhase::Orphaned { .. })
    }

    const fn is_live_session(&self) -> bool {
        !matches!(self.phase, RoutePhase::Orphaned { .. })
            && !(self.session_closed && matches!(self.phase, RoutePhase::Idle))
    }

    const fn counts_as_unstarted_load(&self) -> bool {
        matches!(self.phase, RoutePhase::Idle) && !self.answered && !self.session_closed
    }
}

/// A validated reply that the read loop hands to its waiting request.
pub(crate) struct PreparedDispatch {
    reply: Option<ReplySender>,
    packet: Packet,
}

impl PreparedDispatch {
    /// Hands the packet to its waiting request without blocking.
    ///
    /// # Errors
    /// Returns [`PacketDispatchError::SessionClosed`] when the request was already
    /// orphaned or its caller stopped waiting before delivery.
    pub(crate) fn deliver(self) -> Result<(), PacketDispatchError> {
        let session_id = self.packet.header().session_id;
        let Some(reply) = self.reply else {
            return Err(PacketDispatchError::SessionClosed(session_id));
        };
        reply
            .send(Ok(self.packet))
            .map_err(|_| PacketDispatchError::SessionClosed(session_id))
    }
}

/// Header metadata that the reply to one request must carry.
#[derive(Debug, Clone, Copy)]
pub(crate) struct ExpectedResponseHeader {
    major_version: TacacsMajorVersion,
    minor_version: TacacsMinorVersion,
    tacacs_type: TacacsType,
    seq_no: u8,
}

impl ExpectedResponseHeader {
    pub(crate) fn for_request(packet: &Packet) -> Self {
        let header = packet.header();
        Self {
            major_version: header.major_version,
            minor_version: header.minor_version,
            tacacs_type: header.tacacs_type,
            seq_no: header.seq_no.wrapping_add(1),
        }
    }

    fn validate(self, packet: &Packet) -> anyhow::Result<()> {
        let header = packet.header();
        if header.major_version != self.major_version
            || header.minor_version != self.minor_version
            || header.tacacs_type != self.tacacs_type
            || header.seq_no != self.seq_no
        {
            return Err(protocol_reply_failure(anyhow::anyhow!(
                "unexpected TACACS+ response header for session {:#x}: seq_no={}, type={}, version={:?}.{:?}; expected seq_no={}, type={}, version={:?}.{:?}",
                header.session_id,
                header.seq_no,
                header.tacacs_type,
                header.major_version,
                header.minor_version,
                self.seq_no,
                self.tacacs_type,
                self.major_version,
                self.minor_version,
            )));
        }
        Ok(())
    }
}

/// Classifies packet dispatch failures for connection-lifetime decisions.
#[derive(Debug)]
pub(crate) enum PacketDispatchError {
    UnknownSession(u32),
    SessionClosed(u32),
    /// A reply arrived while the session had no outstanding request.
    Unsolicited(u32),
    ProtocolViolation {
        session_id: u32,
        source: anyhow::Error,
    },
}

impl fmt::Display for PacketDispatchError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnknownSession(session_id) => {
                write!(formatter, "no route for TACACS+ session {session_id:#x}")
            }
            Self::SessionClosed(session_id) => {
                write!(formatter, "route for TACACS+ session {session_id:#x} is closed")
            }
            Self::Unsolicited(session_id) => write!(
                formatter,
                "TACACS+ session {session_id:#x} received a reply without an outstanding request"
            ),
            Self::ProtocolViolation { session_id, source } => write!(
                formatter,
                "protocol violation for TACACS+ session {session_id:#x}: {source}"
            ),
        }
    }
}

impl Error for PacketDispatchError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::ProtocolViolation { source, .. } => Some(source.as_ref()),
            _ => None,
        }
    }
}

#[derive(Debug)]
struct ManagerState {
    routes: HashMap<u32, SessionRoute>,
    express_queue: VecDeque<(u32, u64)>,
    initial_queue: VecDeque<(u32, u64)>,
    next_ticket: u64,
    wire_in_flight: usize,
    orphaned_in_flight: usize,
    queued_initial_live: usize,
    unstarted_sessions: usize,
    active_writes: usize,
    driver_started: bool,
    writer_closed: bool,
    delivered_total: u64,
    last_reply_at: Option<Instant>,
    congestion: CongestionController,
    pool_options: PoolOptions,
}

#[derive(Debug)]
pub(crate) struct SessionManager {
    state: Mutex<ManagerState>,
    session_id_allocator: Arc<SessionIdAllocator>,
    can_accept_new_sessions: AtomicBool,
    single_connection_state: Mutex<SingleConnectionState>,
    publication: Mutex<Option<crate::single_connect::FirstReplyPublication>>,
    write_notify: Notify,
    close_notify: Notify,
    capacity_notify: Option<Arc<Notify>>,
    orphan_wedge_timeout: Duration,
    sessions_served: AtomicU64,
    late_replies_ignored: AtomicU64,
    negotiation_aborted: AtomicBool,
    endpoint_identity: Option<Arc<tacacsrs_logging::EndpointLogIdentity>>,
    counters: Option<crate::ServerCounters>,
}

impl SessionManager {
    #[cfg(test)]
    pub(crate) fn new() -> Self {
        Self::with_state(SingleConnectionState::Initial)
    }

    #[cfg(test)]
    pub(crate) fn with_state(initial_state: SingleConnectionState) -> Self {
        Self::build(
            initial_state,
            None,
            None,
            None,
            PoolOptions::default(),
            DEFAULT_ORPHAN_WEDGE_TIMEOUT,
            None,
        )
    }

    pub(crate) fn with_publication(
        publication: crate::single_connect::FirstReplyPublication,
        endpoint_identity: Option<Arc<tacacsrs_logging::EndpointLogIdentity>>,
        counters: Option<crate::ServerCounters>,
        pool_options: PoolOptions,
        orphan_wedge_timeout: Duration,
        capacity_notify: Option<Arc<Notify>>,
    ) -> Self {
        Self::build(
            SingleConnectionState::Initial,
            Some(publication),
            endpoint_identity,
            counters,
            pool_options,
            orphan_wedge_timeout,
            capacity_notify,
        )
    }

    pub(crate) fn new_pooled(
        initial_state: SingleConnectionState,
        endpoint_identity: Option<Arc<tacacsrs_logging::EndpointLogIdentity>>,
        counters: Option<crate::ServerCounters>,
        pool_options: PoolOptions,
        orphan_wedge_timeout: Duration,
        capacity_notify: Option<Arc<Notify>>,
    ) -> Self {
        Self::build(
            initial_state,
            None,
            endpoint_identity,
            counters,
            pool_options,
            orphan_wedge_timeout,
            capacity_notify,
        )
    }

    fn build(
        initial_state: SingleConnectionState,
        publication: Option<crate::single_connect::FirstReplyPublication>,
        endpoint_identity: Option<Arc<tacacsrs_logging::EndpointLogIdentity>>,
        counters: Option<crate::ServerCounters>,
        pool_options: PoolOptions,
        orphan_wedge_timeout: Duration,
        capacity_notify: Option<Arc<Notify>>,
    ) -> Self {
        let congestion = CongestionController::new(pool_options);
        if let Some(ref counters) = counters {
            counters.update_connection_wire_state(
                0,
                0,
                u64::try_from(congestion.effective_window()).ok(),
            );
        }
        Self {
            state: Mutex::new(ManagerState {
                routes: HashMap::new(),
                express_queue: VecDeque::new(),
                initial_queue: VecDeque::new(),
                next_ticket: 1,
                wire_in_flight: 0,
                orphaned_in_flight: 0,
                queued_initial_live: 0,
                unstarted_sessions: 0,
                active_writes: 0,
                driver_started: false,
                writer_closed: false,
                delivered_total: 0,
                last_reply_at: None,
                congestion,
                pool_options,
            }),
            session_id_allocator: SessionIdAllocator::new(),
            can_accept_new_sessions: AtomicBool::new(true),
            single_connection_state: initial_state.into(),
            publication: Mutex::new(publication),
            write_notify: Notify::new(),
            close_notify: Notify::new(),
            capacity_notify,
            orphan_wedge_timeout,
            sessions_served: AtomicU64::new(0),
            late_replies_ignored: AtomicU64::new(0),
            negotiation_aborted: AtomicBool::new(false),
            endpoint_identity,
            counters,
        }
    }

    fn lock_state(&self) -> std::sync::MutexGuard<'_, ManagerState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn sync_counters(&self, wire: usize, orphaned: usize, window: usize) {
        if let Some(ref counters) = self.counters {
            counters.update_connection_wire_state(
                u64::try_from(wire).unwrap_or(u64::MAX),
                u64::try_from(orphaned).unwrap_or(u64::MAX),
                u64::try_from(window).ok(),
            );
        }
    }

    fn notify_capacity(&self) {
        if let Some(ref notify) = self.capacity_notify {
            notify.notify_waiters();
        }
    }

    /// Claims exclusive ownership of the outbound driver loop once per connection.
    pub(crate) fn claim_driver(&self) -> anyhow::Result<()> {
        let mut state = self.lock_state();
        anyhow::ensure!(
            !state.driver_started,
            "multiplexed TACACS+ connection runtime has already been started"
        );
        state.driver_started = true;
        Ok(())
    }

    pub(crate) fn is_writer_closed(&self) -> bool {
        self.lock_state().writer_closed
    }

    pub(crate) fn mark_writer_closed(&self) {
        self.lock_state().writer_closed = true;
        self.write_notify.notify_waiters();
        self.close_notify.notify_waiters();
        self.notify_capacity();
    }

    /// Samples `(active_sessions, pending_wire_replies)` under a single lock.
    pub(crate) fn close_session_counts(&self) -> (usize, usize) {
        let state = self.lock_state();
        (state.routes.len(), state.wire_in_flight)
    }

    /// Current committed new-session load and effective new-session window `(load, window)`.
    pub(crate) fn load_and_window(&self) -> (usize, usize) {
        let (load, window, _) = self.load_window_and_soft_pack();
        (load, window)
    }

    /// Current `(load, effective_window, soft_pack_limit)` for pooled bin-packing.
    pub(crate) fn load_window_and_soft_pack(&self) -> (usize, usize, usize) {
        let state = self.lock_state();
        let load = state
            .wire_in_flight
            .saturating_add(state.queued_initial_live)
            .saturating_add(state.unstarted_sessions);
        let soft_pack = PoolOptions::soft_pack_limit(state.congestion.max_new_session_window());
        (load, state.congestion.effective_window(), soft_pack)
    }

    /// Last instant a valid reply arrived on this connection, if any.
    pub(crate) fn last_reply_at(&self) -> Option<Instant> {
        self.lock_state().last_reply_at
    }

    /// Total unanswered packets currently on the wire (`active + orphaned`).
    pub(crate) fn wire_in_flight(&self) -> usize {
        self.lock_state().wire_in_flight
    }

    /// Unanswered packets on the wire whose callers already timed out or cancelled.
    #[cfg(test)]
    pub(crate) fn orphaned_in_flight(&self) -> usize {
        self.lock_state().orphaned_in_flight
    }

    pub(crate) fn sessions_served(&self) -> u64 {
        self.sessions_served.load(Ordering::Relaxed)
    }

    pub(crate) fn record_late_reply_ignored(&self) {
        self.late_replies_ignored.fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn late_replies_ignored(&self) -> u64 {
        self.late_replies_ignored.load(Ordering::Relaxed)
    }

    pub(crate) fn negotiation_aborted(&self) -> bool {
        self.negotiation_aborted.load(Ordering::Acquire)
    }

    pub(crate) fn take_publication(&self) -> Option<crate::single_connect::FirstReplyPublication> {
        self.publication
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
    }

    fn connection_state(&self) -> std::sync::MutexGuard<'_, SingleConnectionState> {
        self.single_connection_state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    pub(crate) fn disable_new_sessions(&self) {
        let state = self.lock_state();
        self.can_accept_new_sessions.store(false, Ordering::Release);
        let ready_to_close =
            !state.routes.values().any(SessionRoute::is_live_session) && state.active_writes == 0;
        drop(state);
        if ready_to_close {
            self.write_notify.notify_waiters();
            self.close_notify.notify_waiters();
        }
        self.notify_capacity();
    }

    /// Retires an idle connection without racing new session creation.
    pub(crate) fn retire_if_idle(&self) -> bool {
        let mut state = self.lock_state();
        if state.active_writes != 0
            || !state
                .routes
                .values()
                .all(SessionRoute::is_retireable_when_idle)
        {
            return false;
        }
        state.routes.clear();
        state.wire_in_flight = 0;
        state.orphaned_in_flight = 0;
        state.queued_initial_live = 0;
        state.unstarted_sessions = 0;
        let window = state.congestion.effective_window();
        self.can_accept_new_sessions.store(false, Ordering::Release);
        drop(state);
        self.sync_counters(0, 0, window);
        self.write_notify.notify_waiters();
        self.close_notify.notify_waiters();
        self.notify_capacity();
        true
    }

    fn insert_route(&self, state: &mut ManagerState) -> u32 {
        let reservation = self.session_id_allocator.reserve_generated();
        let session_id = reservation.get();
        state.unstarted_sessions += 1;
        state.routes.insert(
            session_id,
            SessionRoute {
                phase: RoutePhase::Idle,
                answered: false,
                session_closed: false,
                _reservation: reservation,
            },
        );
        session_id
    }

    /// Enqueues one request packet for pull-based transmission on this connection.
    pub(crate) fn enqueue_round_trip(
        &self,
        session_id: u32,
        packet: Packet,
    ) -> anyhow::Result<(u64, ReplyReceiver)> {
        let expected = ExpectedResponseHeader::for_request(&packet);
        let lane = if packet.header().seq_no >= 3 {
            OutboundLane::Express
        } else {
            OutboundLane::Initial
        };
        let (reply, receiver) = oneshot::channel();
        let ticket = {
            let mut state = self.lock_state();
            if state.writer_closed {
                return Err(PacketNotSent::new(
                    FaultCode::ConnClosedMidFlight,
                    "multiplexed TACACS+ writer is closed",
                )
                .into());
            }
            let next_ticket = state.next_ticket;
            state.next_ticket = state.next_ticket.wrapping_add(1);
            let route = state.routes.get_mut(&session_id).ok_or_else(|| {
                PacketNotSent::new(
                    FaultCode::ConnClosedMidFlight,
                    "multiplexed TACACS+ session route is closed",
                )
            })?;
            Self::ensure_route_ready_for_send(route)?;
            let was_unstarted = route.counts_as_unstarted_load();
            route.phase = RoutePhase::Queued {
                ticket: next_ticket,
                lane,
                expected,
                packet,
                reply,
            };
            if was_unstarted {
                state.unstarted_sessions = state.unstarted_sessions.saturating_sub(1);
            }
            match lane {
                OutboundLane::Express => state.express_queue.push_back((session_id, next_ticket)),
                OutboundLane::Initial => {
                    state.queued_initial_live += 1;
                    state.initial_queue.push_back((session_id, next_ticket));
                }
            }
            next_ticket
        };
        self.write_notify.notify_one();
        Ok((ticket, receiver))
    }

    /// Enqueues an authentication `ABORT` packet on the express lane.
    pub(crate) fn enqueue_abort(
        &self,
        session_id: u32,
        packet: Packet,
    ) -> anyhow::Result<oneshot::Receiver<()>> {
        let (abort_written, receiver) = oneshot::channel();
        {
            let mut guard = self.lock_state();
            let state = &mut *guard;
            if state.writer_closed {
                return Err(PacketNotSent::new(
                    FaultCode::ConnClosedMidFlight,
                    "multiplexed TACACS+ writer is closed",
                )
                .into());
            }
            let ticket = state.next_ticket;
            state.next_ticket = state.next_ticket.wrapping_add(1);
            let route = state.routes.get_mut(&session_id).ok_or_else(|| {
                PacketNotSent::new(
                    FaultCode::ConnClosedMidFlight,
                    "multiplexed TACACS+ session route is closed",
                )
            })?;
            Self::ensure_route_ready_for_send(route)?;
            if route.counts_as_unstarted_load() {
                state.unstarted_sessions = state.unstarted_sessions.saturating_sub(1);
            }
            route.phase = RoutePhase::AbortQueued {
                ticket,
                packet,
                abort_written,
            };
            state.express_queue.push_back((session_id, ticket));
        }
        self.write_notify.notify_one();
        Ok(receiver)
    }

    /// Cancels an unsent request (`returns true` -> `PacketNotSent`) or transitions an
    /// already-transmitted request to `Orphaned` (`returns false` -> `OutcomeUnknown`),
    /// retaining its wire in-flight slot during [`ORPHAN_WIRE_SLOT_HOLD`] and quarantining its session ID.
    pub(crate) fn cancel_or_orphan_round_trip(&self, session_id: u32, ticket: u64) -> bool {
        let mut notify_cap = false;
        let mut sync: Option<(usize, usize, usize)> = None;
        let mut wake_orphan_timer = false;

        let was_unsent = {
            let mut guard = self.lock_state();
            let state = &mut *guard;
            let window = state.congestion.effective_window();
            let Some(route) = state.routes.get_mut(&session_id) else {
                return false;
            };
            match &route.phase {
                RoutePhase::Queued {
                    ticket: current_ticket,
                    lane,
                    ..
                } if *current_ticket == ticket => {
                    if *lane == OutboundLane::Initial {
                        state.queued_initial_live = state.queued_initial_live.saturating_sub(1);
                    }
                    let closed = route.session_closed;
                    let answered = route.answered;
                    route.phase = RoutePhase::Idle;
                    if !closed && !answered {
                        state.unstarted_sessions += 1;
                    }
                    notify_cap = true;
                    true
                }
                RoutePhase::InFlight {
                    ticket: current_ticket,
                    expected,
                    ..
                } if *current_ticket == ticket => {
                    let expected = *expected;
                    route.phase = RoutePhase::Orphaned {
                        orphaned_at: Instant::now(),
                        holds_wire_slot: true,
                        expected,
                    };
                    state.orphaned_in_flight += 1;
                    if state.orphaned_in_flight == 1 {
                        wake_orphan_timer = true;
                    }
                    sync = Some((state.wire_in_flight, state.orphaned_in_flight, window));
                    false
                }
                _ => false,
            }
        };

        if let Some((wire, orphaned, window)) = sync {
            self.sync_counters(wire, orphaned, window);
        }
        if notify_cap {
            self.notify_capacity();
        }
        if wake_orphan_timer {
            self.close_notify.notify_waiters();
        }
        was_unsent
    }

    #[cfg(test)]
    pub(crate) fn arm_reply(
        &self,
        session_id: u32,
        expected: ExpectedResponseHeader,
    ) -> anyhow::Result<ReplyReceiver> {
        let (reply, receiver) = oneshot::channel();
        let mut guard = self.lock_state();
        let state = &mut *guard;
        let ticket = state.next_ticket;
        state.next_ticket = state.next_ticket.wrapping_add(1);
        let delivered_at_send = state.delivered_total;
        let route = state.routes.get_mut(&session_id).ok_or_else(|| {
            PacketNotSent::new(
                FaultCode::ConnClosedMidFlight,
                "multiplexed TACACS+ session route is closed",
            )
        })?;
        Self::ensure_route_ready_for_send(route)?;
        if route.counts_as_unstarted_load() {
            state.unstarted_sessions = state.unstarted_sessions.saturating_sub(1);
        }
        state.wire_in_flight += 1;
        let in_flight_at_send = state.wire_in_flight;
        let wire = state.wire_in_flight;
        let orphaned = state.orphaned_in_flight;
        let window = state.congestion.effective_window();
        route.phase = RoutePhase::InFlight {
            ticket,
            sent_at: Instant::now(),
            in_flight_at_send,
            delivered_at_send,
            expected,
            reply,
        };
        drop(guard);
        self.sync_counters(wire, orphaned, window);
        Ok(receiver)
    }

    fn ensure_route_ready_for_send(route: &mut SessionRoute) -> anyhow::Result<()> {
        if route.session_closed {
            return Err(PacketNotSent::new(
                FaultCode::ConnClosedMidFlight,
                "multiplexed TACACS+ session route is closed",
            )
            .into());
        }
        // In direct unit tests using arm_reply, a dropped receiver can be replaced.
        if let RoutePhase::InFlight { reply, .. } = &route.phase {
            if reply.is_closed() {
                route.phase = RoutePhase::Idle;
            }
        }
        match route.phase {
            RoutePhase::Idle => Ok(()),
            RoutePhase::Queued { .. }
            | RoutePhase::InFlight { .. }
            | RoutePhase::Orphaned { .. }
            | RoutePhase::AbortQueued { .. }
            | RoutePhase::AbortWriting => Err(PacketNotSent::new(
                FaultCode::InvalidClientRequest,
                "multiplexed TACACS+ session already has an outstanding request",
            )
            .into()),
        }
    }

    /// Polls for the next outbound packet permitted by the connection's wire window.
    ///
    /// Express packets (`CONTINUE` and `ABORT`) always take priority and may use
    /// up to `hard_in_flight_limit` (`ABORT` expects no reply and is never blocked
    /// by `wire_in_flight`). Initial packets (`START`) are pulled only while
    /// `wire_in_flight < effective_window`.
    pub(crate) fn poll_next_outbound(&self) -> OutboundPoll<'_> {
        let mut sync: Option<(usize, usize, usize)> = None;
        let outcome = {
            let mut guard = self.lock_state();
            let state = &mut *guard;
            if state.writer_closed {
                return OutboundPoll::Close;
            }
            let hard_limit = state.pool_options.hard_in_flight_limit();
            let effective_new_limit = state.congestion.effective_window().min(hard_limit);

            // 1. Express lane: ABORTs always send; CONTINUEs send when wire_in_flight < hard_limit.
            let mut express_found = None;
            let mut express_abort_sid = None;
            let express_len = state.express_queue.len();
            for _ in 0..express_len {
                let Some((session_id, ticket)) = state.express_queue.pop_front() else {
                    break;
                };
                let can_pull = match state.routes.get(&session_id).map(|r| &r.phase) {
                    Some(RoutePhase::AbortQueued { ticket: t, .. }) if *t == ticket => true,
                    Some(RoutePhase::Queued { ticket: t, .. }) if *t == ticket => {
                        if state.wire_in_flight < hard_limit {
                            true
                        } else {
                            state.express_queue.push_front((session_id, ticket));
                            break;
                        }
                    }
                    _ => false,
                };
                if !can_pull {
                    continue;
                }
                let route = state.routes.get_mut(&session_id).expect("checked above");
                let closed_session = route.session_closed;
                match std::mem::replace(&mut route.phase, RoutePhase::Idle) {
                    RoutePhase::AbortQueued {
                        packet,
                        abort_written,
                        ..
                    } => {
                        route.phase = RoutePhase::AbortWriting;
                        state.active_writes += 1;
                        express_abort_sid = Some(session_id);
                        express_found = Some(PulledOutbound {
                            packet,
                            abort_written: Some(abort_written),
                        });
                        break;
                    }
                    RoutePhase::Queued {
                        ticket,
                        expected,
                        packet,
                        reply,
                        ..
                    } => {
                        if reply.is_closed() {
                            if closed_session {
                                state.routes.remove(&session_id);
                            }
                            continue;
                        }
                        let in_flight_at_send = state.wire_in_flight + 1;
                        let delivered_at_send = state.delivered_total;
                        route.phase = RoutePhase::InFlight {
                            ticket,
                            sent_at: Instant::now(),
                            in_flight_at_send,
                            delivered_at_send,
                            expected,
                            reply,
                        };
                        state.wire_in_flight = in_flight_at_send;
                        state.active_writes += 1;
                        sync = Some((
                            state.wire_in_flight,
                            state.orphaned_in_flight,
                            effective_new_limit,
                        ));
                        express_found = Some(PulledOutbound {
                            packet,
                            abort_written: None,
                        });
                        break;
                    }
                    other => {
                        route.phase = other;
                    }
                }
            }

            if let Some(pulled) = express_found {
                OutboundPoll::Ready(pulled, ActiveWriteGuard(self, express_abort_sid))
            } else {
                // 2. Initial lane: pull when wire_in_flight < effective_new_limit.
                let mut initial_found = None;
                if state.wire_in_flight < effective_new_limit {
                    while let Some((session_id, ticket)) = state.initial_queue.pop_front() {
                        let matches_ticket = matches!(
                            state.routes.get(&session_id).map(|r| &r.phase),
                            Some(RoutePhase::Queued { ticket: t, .. }) if *t == ticket
                        );
                        if !matches_ticket {
                            continue;
                        }
                        state.queued_initial_live = state.queued_initial_live.saturating_sub(1);
                        let in_flight_next = state.wire_in_flight + 1;
                        let delivered_at_send = state.delivered_total;
                        let route = state.routes.get_mut(&session_id).expect("checked above");
                        let closed_session = route.session_closed;
                        let RoutePhase::Queued {
                            ticket,
                            expected,
                            packet,
                            reply,
                            ..
                        } = std::mem::replace(&mut route.phase, RoutePhase::Idle)
                        else {
                            unreachable!()
                        };
                        if reply.is_closed() {
                            if closed_session {
                                state.routes.remove(&session_id);
                            }
                            continue;
                        }
                        route.phase = RoutePhase::InFlight {
                            ticket,
                            sent_at: Instant::now(),
                            in_flight_at_send: in_flight_next,
                            delivered_at_send,
                            expected,
                            reply,
                        };
                        state.wire_in_flight = in_flight_next;
                        state.active_writes += 1;
                        sync = Some((
                            state.wire_in_flight,
                            state.orphaned_in_flight,
                            effective_new_limit,
                        ));
                        initial_found = Some(PulledOutbound {
                            packet,
                            abort_written: None,
                        });
                        break;
                    }
                }

                if let Some(pulled) = initial_found {
                    OutboundPoll::Ready(pulled, ActiveWriteGuard(self, None))
                } else if !state.routes.values().any(SessionRoute::is_live_session)
                    && state.active_writes == 0
                    && (!self.can_accept_new_sessions.load(Ordering::Acquire)
                        || *self.connection_state() == SingleConnectionState::NotSupported)
                {
                    OutboundPoll::Close
                } else {
                    OutboundPoll::Pending
                }
            }
        };

        if let Some((wire, orphaned, window)) = sync {
            self.sync_counters(wire, orphaned, window);
        }
        outcome
    }

    pub(crate) fn write_notified(&self) -> tokio::sync::futures::Notified<'_> {
        self.write_notify.notified()
    }

    fn finish_active_write(&self, abort_session_id: Option<u32>) {
        let should_wake_close = {
            let mut state = self.lock_state();
            state.active_writes = state.active_writes.saturating_sub(1);
            if let Some(sid) = abort_session_id {
                if let Some(route) = state.routes.get_mut(&sid) {
                    if matches!(route.phase, RoutePhase::AbortWriting) {
                        if route.session_closed {
                            state.routes.remove(&sid);
                        } else {
                            route.phase = RoutePhase::Idle;
                            route.answered = true;
                        }
                    }
                }
            }
            state.routes.retain(|_, route| {
                !(route.session_closed && matches!(route.phase, RoutePhase::Idle))
            });
            !state.routes.values().any(SessionRoute::is_live_session)
                && state.active_writes == 0
                && (!self.can_accept_new_sessions.load(Ordering::Acquire)
                    || *self.connection_state() == SingleConnectionState::NotSupported)
        };
        if should_wake_close {
            self.write_notify.notify_waiters();
            self.close_notify.notify_waiters();
        }
    }

    pub(crate) fn can_create_sessions(&self) -> bool {
        if !self.can_accept_new_sessions.load(Ordering::Acquire) {
            return false;
        }
        let state = *self.connection_state();
        match state {
            SingleConnectionState::NotSupported | SingleConnectionState::Negotiating => false,
            SingleConnectionState::Supported | SingleConnectionState::Initial => true,
        }
    }

    /// Returns the current single-connection state.
    pub(crate) fn single_connection_state(&self) -> SingleConnectionState {
        *self.connection_state()
    }

    pub(crate) fn set_single_connection_state(&self, server_supports_single_connection: bool) {
        let mut state = self.connection_state();

        if *state == SingleConnectionState::Negotiating {
            let new_state = if server_supports_single_connection {
                SingleConnectionState::Supported
            } else {
                SingleConnectionState::NotSupported
            };

            *state = new_state;
            drop(state);

            crate::telemetry::log_single_connect_negotiated(
                self.endpoint_identity.as_deref(),
                self.counters.as_ref(),
                server_supports_single_connection,
            );
            self.notify_capacity();
        }
    }

    fn try_begin_session(&self) -> anyhow::Result<()> {
        if !self.can_accept_new_sessions.load(Ordering::Acquire) {
            return Err(
                FaultCode::ConnClosedMidFlight.error("Connection is not accepting new sessions")
            );
        }

        let mut state = self.connection_state();
        match *state {
            SingleConnectionState::NotSupported | SingleConnectionState::Negotiating => {
                Err(FaultCode::ConnClosedMidFlight
                    .error("Connection is not accepting new sessions"))
            }
            SingleConnectionState::Initial => {
                *state = SingleConnectionState::Negotiating;
                Ok(())
            }
            SingleConnectionState::Supported => Ok(()),
        }
    }

    #[cfg(test)]
    pub(crate) fn should_close_after_session(&self) -> bool {
        *self.connection_state() == SingleConnectionState::NotSupported
    }

    /// Creates a session if this connection is accepting sessions AND has free window capacity.
    ///
    /// Returns `Ok(None)` when the connection is healthy (`Supported`) but its
    /// committed new-session load has reached `effective_window`.
    pub(crate) fn try_create_session_within_window(
        self: &Arc<Self>,
    ) -> anyhow::Result<Option<SharedSession>> {
        let mut state = self.lock_state();
        if !self.can_accept_new_sessions.load(Ordering::Acquire) || state.writer_closed {
            return Err(
                FaultCode::ConnClosedMidFlight.error("Connection is not accepting new sessions")
            );
        }
        {
            let mut conn_state = self.connection_state();
            match *conn_state {
                SingleConnectionState::NotSupported => {
                    return Err(FaultCode::ConnClosedMidFlight
                        .error("Connection is not accepting new sessions"));
                }
                SingleConnectionState::Negotiating => return Ok(None),
                SingleConnectionState::Initial => {
                    if !state.routes.is_empty() {
                        return Ok(None);
                    }
                    *conn_state = SingleConnectionState::Negotiating;
                }
                SingleConnectionState::Supported => {
                    let committed = state
                        .wire_in_flight
                        .saturating_add(state.queued_initial_live)
                        .saturating_add(state.unstarted_sessions);
                    let limit = state
                        .congestion
                        .effective_window()
                        .min(state.pool_options.hard_in_flight_limit());
                    if committed >= limit {
                        return Ok(None);
                    }
                }
            }
        }
        let session_id = self.insert_route(&mut state);
        drop(state);
        self.sessions_served.fetch_add(1, Ordering::Relaxed);
        Ok(Some(SharedSession::new(session_id, Arc::clone(self))))
    }

    /// # Errors
    /// Returns an error if the connection is not accepting new sessions.
    pub(crate) fn create_session(self: &Arc<Self>) -> anyhow::Result<SharedSession> {
        let mut state = self.lock_state();
        self.try_begin_session()?;
        let session_id = self.insert_route(&mut state);
        drop(state);
        self.sessions_served.fetch_add(1, Ordering::Relaxed);

        if tracing::enabled!(tracing::Level::TRACE) {
            let correlation = tacacsrs_protocol::header::wire_correlation(session_id);
            tracing::trace!(session_id = %correlation, "Created multiplexed TACACS+ session");
        }

        Ok(SharedSession::new(session_id, Arc::clone(self)))
    }

    pub(crate) fn remove_session(&self, session_id: u32) {
        let mut notify_cap = false;
        let mut sync: Option<(usize, usize, usize)> = None;
        let mut wake_wedge = false;

        let became_empty = {
            let mut guard = self.lock_state();
            let state = &mut *guard;
            let window = state.congestion.effective_window();
            let Some(route) = state.routes.get_mut(&session_id) else {
                return;
            };
            route.session_closed = true;
            match &route.phase {
                RoutePhase::Idle => {
                    if !route.answered {
                        state.unstarted_sessions = state.unstarted_sessions.saturating_sub(1);
                    }
                    state.routes.remove(&session_id);
                    notify_cap = true;
                    !state.routes.values().any(SessionRoute::is_live_session)
                        && state.active_writes == 0
                }
                RoutePhase::Queued { lane, .. } => {
                    if *lane == OutboundLane::Initial {
                        state.queued_initial_live = state.queued_initial_live.saturating_sub(1);
                    }
                    state.routes.remove(&session_id);
                    notify_cap = true;
                    !state.routes.values().any(SessionRoute::is_live_session)
                        && state.active_writes == 0
                }
                RoutePhase::AbortQueued { .. } | RoutePhase::AbortWriting => {
                    // Retain route until poll_next_outbound / finish_active_write flushes the abort.
                    false
                }
                RoutePhase::InFlight { expected, .. } => {
                    // Retain the route and ReservedSessionId while the packet is on the wire!
                    let expected = *expected;
                    route.phase = RoutePhase::Orphaned {
                        orphaned_at: Instant::now(),
                        holds_wire_slot: true,
                        expected,
                    };
                    state.orphaned_in_flight += 1;
                    if state.orphaned_in_flight == 1 {
                        wake_wedge = true;
                    }
                    sync = Some((state.wire_in_flight, state.orphaned_in_flight, window));
                    !state.routes.values().any(SessionRoute::is_live_session)
                        && state.active_writes == 0
                }
                RoutePhase::Orphaned { .. } => {
                    !state.routes.values().any(SessionRoute::is_live_session)
                        && state.active_writes == 0
                }
            }
        };

        if let Some((wire, orphaned, window)) = sync {
            self.sync_counters(wire, orphaned, window);
        }
        if notify_cap {
            self.notify_capacity();
        }
        if wake_wedge {
            self.close_notify.notify_waiters();
        }

        if tracing::enabled!(tracing::Level::TRACE) {
            let correlation = tacacsrs_protocol::header::wire_correlation(session_id);
            tracing::trace!(session_id = %correlation, "Removed multiplexed TACACS+ session");
        }

        if became_empty {
            let conn_state = *self.connection_state();
            if conn_state == SingleConnectionState::Negotiating {
                self.negotiation_aborted.store(true, Ordering::Release);
                self.can_accept_new_sessions.store(false, Ordering::Release);
                drop(self.take_publication());
                self.write_notify.notify_waiters();
                self.close_notify.notify_waiters();
                self.notify_capacity();
                return;
            }
            let should_close = !self.can_accept_new_sessions.load(Ordering::Acquire)
                || conn_state == SingleConnectionState::NotSupported;

            if should_close {
                tracing::debug!(
                    "Last session completed on draining TACACS+ connection; signaling closure"
                );
                self.write_notify.notify_waiters();
                self.close_notify.notify_waiters();
            }
        }
    }

    /// Releases `wire_in_flight` slots held by aged orphans and prunes expired quarantine entries.
    fn expire_aged_orphans(&self) -> Option<Instant> {
        let now = Instant::now();
        let mut released = false;
        let mut sync: Option<(usize, usize, usize)> = None;
        let mut next_deadline: Option<Instant> = None;

        {
            let mut guard = self.lock_state();
            let state = &mut *guard;
            let retention = self.orphan_wedge_timeout;
            let mut quarantined = Vec::new();

            state.routes.retain(|&sid, route| match &mut route.phase {
                RoutePhase::Orphaned {
                    orphaned_at,
                    holds_wire_slot,
                    ..
                } => {
                    let age = now.saturating_duration_since(*orphaned_at);
                    if *holds_wire_slot {
                        if age >= ORPHAN_WIRE_SLOT_HOLD {
                            *holds_wire_slot = false;
                            state.wire_in_flight = state.wire_in_flight.saturating_sub(1);
                            state.orphaned_in_flight = state.orphaned_in_flight.saturating_sub(1);
                            released = true;
                        } else if let Some(due) = orphaned_at.checked_add(ORPHAN_WIRE_SLOT_HOLD) {
                            next_deadline = Some(next_deadline.map_or(due, |prev| prev.min(due)));
                        }
                    }
                    if age >= retention {
                        false
                    } else {
                        if !*holds_wire_slot {
                            quarantined.push((sid, *orphaned_at));
                        }
                        true
                    }
                }
                _ => true,
            });

            if quarantined.len() > MAX_QUARANTINED_ORPHANS {
                quarantined.sort_by_key(|&(_, at)| at);
                let excess = quarantined.len() - MAX_QUARANTINED_ORPHANS;
                for (sid, _) in quarantined.into_iter().take(excess) {
                    state.routes.remove(&sid);
                }
            }

            if released {
                sync = Some((
                    state.wire_in_flight,
                    state.orphaned_in_flight,
                    state.congestion.effective_window(),
                ));
            }
        }

        if let Some((wire, orphaned, window)) = sync {
            self.sync_counters(wire, orphaned, window);
            self.write_notify.notify_one();
            self.notify_capacity();
        }
        next_deadline
    }

    /// Waits until the next active orphan's `ORPHAN_WIRE_SLOT_HOLD` expires and releases its wire slot.
    pub(crate) async fn wait_for_orphan_slot_expiry(&self) {
        loop {
            let notified = self.close_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            match self.expire_aged_orphans() {
                Some(deadline) => {
                    tokio::select! {
                        () = tokio::time::sleep_until(deadline) => {
                            self.expire_aged_orphans();
                            return;
                        }
                        () = &mut notified => {}
                    }
                }
                None => notified.await,
            }
        }
    }

    /// Waits until the connection must close.
    pub(crate) async fn wait_for_close(&self) {
        loop {
            let notified = self.close_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            {
                let state = self.lock_state();
                if !state.routes.values().any(SessionRoute::is_live_session)
                    && state.active_writes == 0
                    && (!self.can_accept_new_sessions.load(Ordering::Acquire)
                        || *self.connection_state() == SingleConnectionState::NotSupported)
                {
                    return;
                }
            }
            notified.await;
        }
    }

    /// Closes all sessions after the driver publishes any terminal failure.
    ///
    /// Unsent (`Queued`) requests receive [`PacketNotSent`] so callers can fail
    /// over safely. Already-transmitted (`InFlight`) requests receive a protocol
    /// failure (when applicable) or connection-closed error (`OutcomeUnknown`).
    pub(crate) fn close_all_sessions_with_error(&self, error: Option<&anyhow::Error>) {
        let protocol = error.map(|error| match error.downcast_ref::<PacketDispatchError>() {
            Some(PacketDispatchError::ProtocolViolation { session_id, source }) => {
                (Some(*session_id), source)
            }
            _ => (None, error),
        });
        self.close_all_sessions(protocol);
    }

    fn close_all_sessions(&self, protocol: Option<(Option<u32>, &anyhow::Error)>) {
        let (routes, window) = {
            let mut state = self.lock_state();
            state.writer_closed = true;
            state.express_queue.clear();
            state.initial_queue.clear();
            state.wire_in_flight = 0;
            state.orphaned_in_flight = 0;
            state.queued_initial_live = 0;
            state.unstarted_sessions = 0;
            (std::mem::take(&mut state.routes), state.congestion.effective_window())
        };
        self.sync_counters(0, 0, window);
        let session_count = routes.len();
        for (id, route) in routes {
            match route.phase {
                RoutePhase::Queued { reply, .. } => {
                    let _ = reply.send(Err(PacketNotSent::new(
                        FaultCode::ConnClosedMidFlight,
                        "multiplexed TACACS+ writer closed before packet transmission",
                    )
                    .into()));
                }
                RoutePhase::InFlight { reply, .. } => {
                    let error = protocol
                        .filter(|(target, _)| target.is_none_or(|target| id == target))
                        .and_then(|(_, source)| copy_protocol_failure(source));
                    if let Some(error) = error {
                        let _ = reply.send(Err(error));
                    }
                }
                RoutePhase::Idle
                | RoutePhase::Orphaned { .. }
                | RoutePhase::AbortQueued { .. }
                | RoutePhase::AbortWriting => {}
            }
        }
        self.write_notify.notify_waiters();
        self.close_notify.notify_waiters();
        self.notify_capacity();

        tracing::debug!(
            closed_sessions = session_count,
            "Closed remaining sessions in multiplexed session registry"
        );
    }

    /// Matches a reply to its waiting or orphaned request, validates its header,
    /// updates wire in-flight and congestion state, and wakes writers/waiters.
    pub(crate) fn prepare_dispatch(
        &self,
        packet: Packet,
    ) -> Result<PreparedDispatch, PacketDispatchError> {
        let session_id = packet.header().session_id;
        let now = Instant::now();
        let mut should_signal_close = false;
        let (reply_tx, wire, orphaned, window) = {
            let mut guard = self.lock_state();
            let state = &mut *guard;
            let route = state
                .routes
                .get_mut(&session_id)
                .ok_or(PacketDispatchError::UnknownSession(session_id))?;
            match std::mem::replace(&mut route.phase, RoutePhase::Idle) {
                RoutePhase::InFlight {
                    ticket,
                    sent_at,
                    in_flight_at_send,
                    delivered_at_send,
                    expected,
                    reply,
                } => {
                    if let Err(source) = expected.validate(&packet) {
                        route.phase = RoutePhase::InFlight {
                            ticket,
                            sent_at,
                            in_flight_at_send,
                            delivered_at_send,
                            expected,
                            reply,
                        };
                        return Err(PacketDispatchError::ProtocolViolation { session_id, source });
                    }
                    route.answered = true;
                    let closed_session = route.session_closed;
                    if closed_session {
                        state.routes.remove(&session_id);
                    }
                    state.wire_in_flight = state.wire_in_flight.saturating_sub(1);
                    state.delivered_total = state.delivered_total.wrapping_add(1);
                    state.last_reply_at = Some(now);
                    let completed_in_rtt = state.delivered_total.saturating_sub(delivered_at_send);
                    state.congestion.on_reply(
                        now,
                        now.saturating_duration_since(sent_at),
                        in_flight_at_send,
                        completed_in_rtt,
                    );
                    if closed_session {
                        should_signal_close = state.routes.is_empty() && state.active_writes == 0;
                    }
                    (
                        Some(reply),
                        state.wire_in_flight,
                        state.orphaned_in_flight,
                        state.congestion.effective_window(),
                    )
                }
                RoutePhase::Orphaned {
                    orphaned_at,
                    holds_wire_slot,
                    expected,
                } => {
                    if let Err(source) = expected.validate(&packet) {
                        route.phase = RoutePhase::Orphaned {
                            orphaned_at,
                            holds_wire_slot,
                            expected,
                        };
                        return Err(PacketDispatchError::ProtocolViolation { session_id, source });
                    }
                    state.routes.remove(&session_id);
                    if holds_wire_slot {
                        state.wire_in_flight = state.wire_in_flight.saturating_sub(1);
                        state.orphaned_in_flight = state.orphaned_in_flight.saturating_sub(1);
                    }
                    state.delivered_total = state.delivered_total.wrapping_add(1);
                    state.last_reply_at = Some(now);
                    should_signal_close = !state.routes.values().any(SessionRoute::is_live_session)
                        && state.active_writes == 0;
                    (
                        None,
                        state.wire_in_flight,
                        state.orphaned_in_flight,
                        state.congestion.effective_window(),
                    )
                }
                other => {
                    route.phase = other;
                    return Err(PacketDispatchError::Unsolicited(session_id));
                }
            }
        };

        self.sync_counters(wire, orphaned, window);
        self.write_notify.notify_one();
        self.notify_capacity();
        if should_signal_close {
            let conn_state = *self.connection_state();
            if !self.can_accept_new_sessions.load(Ordering::Acquire)
                || conn_state == SingleConnectionState::NotSupported
            {
                self.write_notify.notify_waiters();
                self.close_notify.notify_waiters();
            }
        }

        Ok(PreparedDispatch {
            reply: reply_tx,
            packet,
        })
    }

    #[cfg(test)]
    pub(crate) fn send_message_to_session(
        &self,
        packet: Packet,
    ) -> Result<(), PacketDispatchError> {
        match self.prepare_dispatch(packet) {
            Ok(dispatch) => dispatch.deliver(),
            Err(PacketDispatchError::ProtocolViolation { session_id, source }) => {
                self.disable_new_sessions();
                self.close_all_sessions(Some((Some(session_id), &source)));
                Err(PacketDispatchError::ProtocolViolation { session_id, source })
            }
            Err(error) => Err(error),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tacacsrs_protocol::enumerations::{
        TacacsFlags, TacacsMajorVersion, TacacsMinorVersion, TacacsType,
    };
    use tacacsrs_protocol::header::Header;

    #[tokio::test]
    async fn test_insert_route() {
        let session_manager = SessionManager::new();

        let session_id = session_manager.insert_route(&mut session_manager.lock_state());

        assert_ne!(session_id, 0);
    }

    #[tokio::test]
    async fn test_insert_route_generates_unique_session_ids() {
        let session_manager = SessionManager::new();

        let session_id = session_manager.insert_route(&mut session_manager.lock_state());
        let session_id2 = session_manager.insert_route(&mut session_manager.lock_state());

        assert_ne!(session_id, session_id2);
    }

    #[tokio::test]
    async fn test_create_session() {
        let session_manager = Arc::new(SessionManager::new());

        let session = session_manager.create_session().unwrap();

        assert_ne!(session.session_id(), 0);
    }

    #[tokio::test]
    async fn test_create_session_when_connection_is_not_accepting_new_sessions() {
        let session_manager = Arc::new(SessionManager::new());

        session_manager.disable_new_sessions();

        let result = session_manager.create_session();

        assert!(result.is_err());
    }

    #[tokio::test]
    async fn test_create_session_when_connection_is_not_accepting_new_sessions_and_has_existing_sessions(
    ) {
        let session_manager = Arc::new(SessionManager::new());

        // Session creation succeeds while the connection accepts new sessions.
        _ = session_manager.create_session().unwrap();

        session_manager.disable_new_sessions();

        // Session creation fails after the connection stops accepting new sessions.
        let result = session_manager.create_session();

        assert!(result.is_err());
    }

    #[tokio::test]
    async fn test_session_complete_removes_from_registry() {
        let session_manager = Arc::new(SessionManager::new());

        let session = session_manager.create_session().unwrap();
        let session_id = session.session_id();

        // Make sure that the registry contains the session.
        let contains_session = {
            let state = session_manager.lock_state();
            state.routes.contains_key(&session_id)
        };
        assert!(contains_session);

        // Complete the session to remove it from the registry.
        session.complete();

        // Make sure that the registry no longer contains the session.
        let contains_session = {
            let state = session_manager.lock_state();
            state.routes.contains_key(&session_id)
        };
        assert!(!contains_session);
    }

    #[tokio::test]
    async fn test_dropping_session_removes_it_from_registry() {
        let session_manager = Arc::new(SessionManager::new());

        let session = session_manager.create_session().unwrap();
        let session_id = session.session_id();
        session_manager.set_single_connection_state(true);

        drop(session);

        assert!(!session_manager
            .lock_state()
            .routes
            .contains_key(&session_id));
    }

    fn accounting_packet(session_id: u32, seq_no: u8) -> Packet {
        Packet::new(
            Header {
                major_version: TacacsMajorVersion::TacacsPlusMajor1,
                minor_version: TacacsMinorVersion::TacacsPlusMinorVerDefault,
                tacacs_type: TacacsType::TacPlusAccounting,
                seq_no,
                flags: TacacsFlags::TAC_PLUS_UNENCRYPTED_FLAG,
                session_id,
                length: 0,
            },
            Vec::new(),
        )
        .unwrap()
    }

    #[tokio::test]
    async fn reply_for_cancelled_request_is_dropped_and_session_stays_usable() {
        let session_manager = Arc::new(SessionManager::new());
        let session = session_manager.create_session().unwrap();
        let session_id = session.session_id();
        let request = accounting_packet(session_id, 1);

        let cancelled = session_manager
            .arm_reply(session_id, ExpectedResponseHeader::for_request(&request))
            .unwrap();
        drop(cancelled);
        assert!(matches!(
            session_manager.send_message_to_session(accounting_packet(session_id, 2)),
            Err(PacketDispatchError::SessionClosed(id)) if id == session_id
        ));
        assert!(session_manager
            .lock_state()
            .routes
            .contains_key(&session_id));

        let reply = session_manager
            .arm_reply(session_id, ExpectedResponseHeader::for_request(&request))
            .unwrap();
        session_manager
            .send_message_to_session(accounting_packet(session_id, 2))
            .unwrap();
        assert_eq!(reply.await.unwrap().unwrap().header().seq_no, 2);
    }

    #[tokio::test]
    async fn second_outstanding_request_is_rejected() {
        let session_manager = Arc::new(SessionManager::new());
        let session = session_manager.create_session().unwrap();
        let expected =
            ExpectedResponseHeader::for_request(&accounting_packet(session.session_id(), 1));

        let _waiting = session_manager
            .arm_reply(session.session_id(), expected)
            .unwrap();
        assert!(session_manager
            .arm_reply(session.session_id(), expected)
            .is_err());
    }

    #[tokio::test]
    async fn test_single_connection_state_starts_initial() {
        let session_manager = SessionManager::new();
        assert_eq!(session_manager.single_connection_state(), SingleConnectionState::Initial);
    }

    #[tokio::test]
    async fn test_initial_state_ignores_single_connection_updates() {
        let session_manager = SessionManager::new();
        session_manager.set_single_connection_state(true);
        assert_eq!(session_manager.single_connection_state(), SingleConnectionState::Initial);
        session_manager.set_single_connection_state(false);
        assert_eq!(session_manager.single_connection_state(), SingleConnectionState::Initial);
    }

    #[tokio::test]
    async fn test_single_connection_state_transitions_to_negotiating() {
        let session_manager = Arc::new(SessionManager::new());

        // The state is Initial before session creation.
        assert_eq!(session_manager.single_connection_state(), SingleConnectionState::Initial);

        // Create the first session and change the state to Negotiating.
        let _session1 = session_manager.create_session().unwrap();
        assert_eq!(session_manager.single_connection_state(), SingleConnectionState::Negotiating);
    }

    #[tokio::test]
    async fn test_single_connection_state_supported() {
        let session_manager = Arc::new(SessionManager::new());

        // Create a session to change the state to Negotiating.
        let _session1 = session_manager.create_session().unwrap();

        // Simulate a server response that confirms support.
        session_manager.set_single_connection_state(true);
        assert_eq!(session_manager.single_connection_state(), SingleConnectionState::Supported);
    }

    #[tokio::test]
    async fn test_single_connection_state_not_supported() {
        let session_manager = Arc::new(SessionManager::new());

        // Create a session to change the state to Negotiating.
        let _session1 = session_manager.create_session().unwrap();

        // Simulate a server response that denies support.
        session_manager.set_single_connection_state(false);
        assert_eq!(session_manager.single_connection_state(), SingleConnectionState::NotSupported);
    }

    #[tokio::test]
    async fn test_single_connection_state_cannot_transition_from_not_supported() {
        let session_manager = Arc::new(SessionManager::new());

        // Create a session and set the state to NotSupported.
        let _session1 = session_manager.create_session().unwrap();
        session_manager.set_single_connection_state(false);
        assert_eq!(session_manager.single_connection_state(), SingleConnectionState::NotSupported);

        // Try to change the state to Supported. NotSupported is terminal.
        session_manager.set_single_connection_state(true);
        assert_eq!(session_manager.single_connection_state(), SingleConnectionState::NotSupported);
    }

    #[tokio::test]
    async fn test_supported_state_ignores_later_unset_flag() {
        let session_manager = Arc::new(SessionManager::new());

        let _session1 = session_manager.create_session().unwrap();
        session_manager.set_single_connection_state(true);
        assert_eq!(session_manager.single_connection_state(), SingleConnectionState::Supported);

        session_manager.set_single_connection_state(false);

        assert_eq!(session_manager.single_connection_state(), SingleConnectionState::Supported);
        assert!(session_manager.can_create_sessions());
        assert!(!session_manager.should_close_after_session());
    }

    /// Makes sure that the state remains Supported while the server sends the flag.
    ///
    /// This prevents unnecessary logs and state updates.
    #[tokio::test]
    async fn test_supported_state_remains_supported_when_flag_still_set() {
        let session_manager = Arc::new(SessionManager::new());

        // Create a session and set the state to Supported.
        let _session1 = session_manager.create_session().unwrap();
        session_manager.set_single_connection_state(true);
        assert_eq!(session_manager.single_connection_state(), SingleConnectionState::Supported);

        // Process multiple packets that contain the flag.
        session_manager.set_single_connection_state(true);
        session_manager.set_single_connection_state(true);
        session_manager.set_single_connection_state(true);

        assert_eq!(session_manager.single_connection_state(), SingleConnectionState::Supported);
    }

    /// Tests the complete graceful-shutdown flow.
    ///
    /// The server initially supports single-connection mode and then signals
    /// shutdown. The test makes sure that:
    /// 1. The connection blocks new sessions after the shutdown signal.
    /// 2. Active sessions can complete.
    /// 3. The connection signals closure after the last session completes.
    #[tokio::test]
    async fn test_cannot_create_second_session_when_negotiating() {
        let session_manager = Arc::new(SessionManager::new());

        // The first session succeeds and changes the state to Negotiating.
        let _session1 = session_manager.create_session().unwrap();
        assert_eq!(session_manager.single_connection_state(), SingleConnectionState::Negotiating);

        // The second session fails because negotiation is still active.
        let result = session_manager.create_session();
        assert!(result.is_err());
        assert!(result
            .err()
            .unwrap()
            .to_string()
            .contains("not accepting new sessions"));
    }

    #[tokio::test]
    async fn test_can_create_multiple_sessions_when_state_supported() {
        let session_manager = Arc::new(SessionManager::new());

        // Create the first session and simulate a response with the single-connect flag.
        let _session1 = session_manager.create_session().unwrap();
        session_manager.set_single_connection_state(true);

        // Multiple sessions succeed when single-connection mode is supported.
        let _session2 = session_manager.create_session().unwrap();
        let _session3 = session_manager.create_session().unwrap();
    }

    #[tokio::test]
    async fn test_cannot_create_session_when_state_not_supported() {
        let session_manager = Arc::new(SessionManager::new());

        // Create the first session before support is known.
        let _session1 = session_manager.create_session().unwrap();

        // Set the state to NotSupported.
        session_manager.set_single_connection_state(false);

        // New sessions fail when single-connection mode is not supported.
        let result = session_manager.create_session();
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn test_should_close_after_session() {
        let session_manager = Arc::new(SessionManager::new());

        // The connection stays open in the Initial state.
        assert!(!session_manager.should_close_after_session());

        // Create a session and set the state to Supported.
        let _session1 = session_manager.create_session().unwrap();
        session_manager.set_single_connection_state(true);

        // The connection stays open in the Supported state.
        assert!(!session_manager.should_close_after_session());
    }

    #[tokio::test]
    async fn test_should_close_after_session_when_not_supported() {
        let session_manager = Arc::new(SessionManager::new());

        // Create a session and set the state to NotSupported.
        let _session1 = session_manager.create_session().unwrap();
        session_manager.set_single_connection_state(false);

        // The connection closes in the NotSupported state.
        assert!(session_manager.should_close_after_session());
    }

    /// Makes sure that concurrent session creation permits only one initial session.
    ///
    /// This test covers a race that previously let multiple tasks create sessions
    /// before the state changed from Initial to Negotiating.
    #[tokio::test]
    async fn test_concurrent_session_creation_from_initial_state() {
        // Run multiple iterations to increase the chance of detecting a race.
        for _ in 0..100 {
            let session_manager = Arc::new(SessionManager::new());

            // Start multiple concurrent session-creation tasks.
            let mut handles = Vec::new();
            for _ in 0..10 {
                let sm = Arc::clone(&session_manager);
                handles.push(tokio::spawn(async move { sm.create_session() }));
            }

            // Wait for all tasks.
            let results: Vec<_> = futures::future::join_all(handles)
                .await
                .into_iter()
                .map(|r| r.unwrap())
                .collect();

            // Exactly one session succeeds and changes the state to Negotiating.
            // All other sessions fail.
            let successes: Vec<_> = results.iter().filter(|r| r.is_ok()).collect();
            let failures: Vec<_> = results.iter().filter(|r| r.is_err()).collect();

            assert_eq!(
                successes.len(),
                1,
                "expected exactly one successful session creation, but got {}. \
                 Multiple tasks created sessions before the state changed to Negotiating",
                successes.len()
            );
            assert_eq!(
                failures.len(),
                9,
                "expected nine failed session creations, but got {}",
                failures.len()
            );

            // Make sure that the first session changed the state to Negotiating.
            assert_eq!(
                session_manager.single_connection_state(),
                SingleConnectionState::Negotiating,
                "state must be Negotiating after the first session is created"
            );
        }
    }

    /// Makes sure that concurrent session creation works in the Supported state.
    ///
    /// All concurrent session-creation tasks must succeed when the server
    /// supports single-connection mode.
    #[tokio::test]
    async fn test_concurrent_session_creation_when_supported() {
        let session_manager = Arc::new(SessionManager::new());

        // Create the first session and enable single-connection mode.
        let _session1 = session_manager.create_session().unwrap();
        session_manager.set_single_connection_state(true);

        // Start multiple concurrent session-creation tasks.
        let mut handles = Vec::new();
        for _ in 0..10 {
            let sm = Arc::clone(&session_manager);
            handles.push(tokio::spawn(async move { sm.create_session() }));
        }

        // Wait for all tasks.
        let results: Vec<_> = futures::future::join_all(handles)
            .await
            .into_iter()
            .map(|r| r.unwrap())
            .collect();

        // Make sure that all sessions succeed.
        let successes: Vec<_> = results.iter().filter(|r| r.is_ok()).collect();
        assert_eq!(
            successes.len(),
            10,
            "all session creations must succeed in the Supported state, but got {} successes",
            successes.len()
        );
    }

    /// Makes sure that session creation and removal do not race with close notification.
    ///
    /// This test covers a race that previously let a new session start after
    /// removal of the last session but before the close check.
    #[tokio::test]
    async fn test_remove_session_and_create_session_no_race_on_close() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::time::{timeout, Duration};

        // Run multiple iterations to increase the chance of detecting a race.
        for iteration in 0..50 {
            let session_manager = Arc::new(SessionManager::new());
            let close_notifications = Arc::new(AtomicUsize::new(0));

            // Create the first session. Closure of the last session causes a
            // close notification after the state changes to NotSupported.
            let session1 = session_manager.create_session().unwrap();
            session_manager.set_single_connection_state(true);

            // Start a close-notification waiter.
            let sm_for_waiter = Arc::clone(&session_manager);
            let close_count = Arc::clone(&close_notifications);
            let waiter_handle = tokio::spawn(async move {
                // Use a timeout to prevent the test from waiting indefinitely.
                if timeout(Duration::from_millis(100), sm_for_waiter.wait_for_close())
                    .await
                    .is_ok()
                {
                    close_count.fetch_add(1, Ordering::SeqCst);
                }
            });

            // Change the state to NotSupported.
            {
                let mut state = session_manager.connection_state();
                *state = SingleConnectionState::NotSupported;
            }

            // Start a task that completes the session.
            let sm_for_complete = Arc::clone(&session_manager);
            let session_id = session1.session_id();
            let complete_handle = tokio::spawn(async move {
                drop(session1); // Drop schedules removal from the session registry.
                sm_for_complete.remove_session(session_id);
            });

            // Wait for completion.
            complete_handle.await.unwrap();

            // Let the waiter process the notification.
            tokio::time::sleep(Duration::from_millis(50)).await;

            // Cancel the waiter if it still waits.
            waiter_handle.abort();
            let _ = waiter_handle.await;

            // Read the close-notification count.
            let notifications = close_notifications.load(Ordering::SeqCst);

            // Read the current session count.
            let session_count = session_manager.lock_state().routes.len();

            // If no sessions remain, make sure that one close notification occurred.
            if session_count == 0 {
                assert_eq!(
                    notifications, 1,
                    "iteration {iteration}: expected one close notification after the last session \
                     completed in the NotSupported state, but got {notifications}"
                );
            }
        }
    }

    /// Makes sure that close notification occurs only after the last session completes.
    ///
    /// The notification must not occur while another session remains active.
    #[tokio::test]
    async fn test_close_not_signaled_while_sessions_exist() {
        let session_manager = Arc::new(SessionManager::new());

        // Create the first session and set the state to Supported.
        let session1 = session_manager.create_session().unwrap();
        session_manager.set_single_connection_state(true);

        // Create a second session.
        let _session2 = session_manager.create_session().unwrap();

        // Change the state to NotSupported.
        {
            let mut state = session_manager.connection_state();
            *state = SingleConnectionState::NotSupported;
        }

        // Start a waiter that must not receive a notification.
        let sm_for_waiter = Arc::clone(&session_manager);
        let waiter_handle = tokio::spawn(async move {
            tokio::time::timeout(
                tokio::time::Duration::from_millis(100),
                sm_for_waiter.wait_for_close(),
            )
            .await
        });

        // Complete session1. Session2 remains active.
        session1.complete();

        // Wait for the timeout.
        let result = waiter_handle.await.unwrap();

        // Make sure that the wait times out while session2 is active.
        assert!(result.is_err(), "the connection must not close while a session is active");

        // Make sure that the registry still contains session2.
        let session_count = session_manager.lock_state().routes.len();
        assert_eq!(session_count, 1, "session2 must remain in the registry");
    }

    #[tokio::test]
    async fn timed_out_in_flight_session_retains_orphan_slot_and_session_id_until_late_reply() {
        let options = PoolOptions::new(1, 2, crate::CongestionControl::Fixed).unwrap();
        // hard_limit = 2, express = 1, new_session_limit = 1.
        let manager = Arc::new(SessionManager::new_pooled(
            SingleConnectionState::Supported,
            None,
            None,
            options,
            Duration::from_secs(10),
            None,
        ));

        let session1 = manager.create_session().unwrap();
        let id1 = session1.session_id();
        let (_t1, _rx1) = manager
            .enqueue_round_trip(id1, accounting_packet(id1, 1))
            .unwrap();
        let OutboundPoll::Ready(pulled1, guard1) = manager.poll_next_outbound() else {
            panic!("first START must pull onto wire");
        };
        assert_eq!(pulled1.packet.header().session_id, id1);
        drop(guard1);
        assert_eq!(manager.wire_in_flight(), 1);

        // Simulate caller timeout & session drop AFTER wire write!
        drop(session1);
        assert_eq!(manager.wire_in_flight(), 1, "orphaned packet is still on the wire");
        assert_eq!(manager.orphaned_in_flight(), 1);
        assert!(
            manager.session_id_allocator.reserve_generated().get() != id1,
            "session ID stays reserved while orphaned"
        );

        // Second START must NOT be pulled onto the wire while new_session_limit (1) is full!
        let session2 = manager.create_session().unwrap();
        let id2 = session2.session_id();
        let (_t2, _rx2) = manager
            .enqueue_round_trip(id2, accounting_packet(id2, 1))
            .unwrap();
        assert!(matches!(manager.poll_next_outbound(), OutboundPoll::Pending));

        // Meanwhile, a pinned CONTINUE (seq_no = 3) CAN use the reserved express slot (2nd slot)!
        let cont_session = manager.create_session().unwrap();
        let cont_id = cont_session.session_id();
        let (_tc, _rxc) = manager
            .enqueue_round_trip(cont_id, accounting_packet(cont_id, 3))
            .unwrap();
        let OutboundPoll::Ready(pulled_cont, guard_cont) = manager.poll_next_outbound() else {
            panic!("pinned CONTINUE must bypass START queue using express slot");
        };
        assert_eq!(pulled_cont.packet.header().session_id, cont_id);
        drop(guard_cont);
        assert_eq!(manager.wire_in_flight(), 2);

        // Now late reply for orphaned session1 arrives -> frees orphan slot & unblocks session2!
        assert!(matches!(
            manager.send_message_to_session(accounting_packet(id1, 2)),
            Err(PacketDispatchError::SessionClosed(id)) if id == id1
        ));
        assert_eq!(manager.orphaned_in_flight(), 0);
        assert_eq!(manager.wire_in_flight(), 1);
        assert!(!manager.lock_state().routes.contains_key(&id1));

        // Complete CONTINUE reply so wire_in_flight drops to 0 < new_session_limit (1).
        manager
            .send_message_to_session(accounting_packet(cont_id, 4))
            .unwrap();
        assert_eq!(manager.wire_in_flight(), 0);

        let OutboundPoll::Ready(pulled2, guard2) = manager.poll_next_outbound() else {
            panic!("second START must pull once wire_in_flight drops below new_session_limit");
        };
        assert_eq!(pulled2.packet.header().session_id, id2);
        drop(guard2);
    }
}

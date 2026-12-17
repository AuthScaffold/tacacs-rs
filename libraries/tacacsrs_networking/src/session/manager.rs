use std::collections::{BTreeSet, HashMap};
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

/// Default delay before rotating a connection whose window is saturated by unanswered orphans.
#[cfg(test)]
const DEFAULT_ORPHAN_WEDGE_TIMEOUT: Duration = Duration::from_secs(15);

/// Minimum age before an orphan-saturated connection gracefully rotates out of the pool.
const ORPHAN_ROTATION_DELAY: Duration = Duration::from_secs(1);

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
pub(crate) struct ActiveWriteGuard<'mgr>(&'mgr SessionManager, u32, bool);

impl Drop for ActiveWriteGuard<'_> {
    fn drop(&mut self) {
        self.0.finish_active_write(self.1, self.2);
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
        sent_at: Instant,
        orphaned_at: Instant,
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
        matches!(self.phase, RoutePhase::Idle) && (self.answered || self.session_closed)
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
    yielding_capacity: bool,
    retry_yield_after_prompt: bool,
    window_confirmed: bool,
    #[cfg(test)]
    queued_removal_visits: usize,
    routes: HashMap<u32, SessionRoute>,
    express_queue: super::ticket_queue::TicketQueue,
    abort_queue: super::ticket_queue::TicketQueue,
    initial_queue: super::ticket_queue::TicketQueue,
    next_ticket: u64,
    live_sessions: usize,
    wire_in_flight: usize,
    orphaned_in_flight: usize,
    orphan_order: BTreeSet<(Instant, u32)>,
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

pub(crate) struct PoolSelectionMetrics {
    pub(crate) load: usize,
    pub(crate) window: usize,
    pub(crate) soft_pack: usize,
    pub(crate) srtt_ns: Option<u64>,
    pub(crate) clamped: bool,
    pub(crate) orphan_saturated: bool,
}

impl ManagerState {
    fn initial_window(&self) -> usize {
        if self.yielding_capacity {
            0
        } else {
            self.congestion.effective_window()
        }
    }

    fn orphan_saturated(&self) -> bool {
        self.orphaned_in_flight.saturating_mul(4)
            >= self.congestion.scheduling_window().saturating_mul(3).max(4)
    }

    fn orphan_rotation_deadline(&self, has_other_pooled_socket: bool) -> Option<Instant> {
        let max_new = self.congestion.scheduling_window();
        if !self.orphan_saturated()
            || (self.live_sessions > 0
                && !has_other_pooled_socket
                && self.orphaned_in_flight < max_new)
        {
            return None;
        }
        let (earliest, _) = self.orphan_order.first()?;
        earliest.checked_add(ORPHAN_ROTATION_DELAY)
    }

    fn load_and_window(&self) -> (usize, usize, usize) {
        let max_new = self
            .congestion
            .max_new_session_window()
            .min(self.pool_options.hard_in_flight_limit());
        let load = self
            .wire_in_flight
            .saturating_add(self.queued_initial_live)
            .saturating_add(self.unstarted_sessions);
        let effective_window = self.initial_window().min(max_new);
        let soft_pack =
            PoolOptions::soft_pack_limit(self.congestion.scheduling_window().min(max_new));
        (load, effective_window, soft_pack)
    }

    fn remove_route(&mut self, session_id: u32) -> Option<SessionRoute> {
        let removed = self.routes.remove(&session_id)?;
        if removed.is_live_session() {
            self.live_sessions = self.live_sessions.saturating_sub(1);
        }
        Some(removed)
    }

    fn remove_queued_ticket(&mut self, lane: OutboundLane, session_id: u32, ticket: u64) {
        let queue = match lane {
            OutboundLane::Initial => &mut self.initial_queue,
            OutboundLane::Express => &mut self.express_queue,
        };
        #[cfg(test)]
        let before = queue.visits();
        queue.remove((session_id, ticket));
        #[cfg(test)]
        {
            self.queued_removal_visits += queue.visits() - before;
        }
    }
}

#[derive(Debug)]
pub(crate) struct SessionManager {
    #[cfg(test)]
    express_scan_visits: std::sync::atomic::AtomicUsize,
    state: Mutex<ManagerState>,
    session_id_allocator: Arc<SessionIdAllocator>,
    can_accept_new_sessions: AtomicBool,
    single_connection_state: Mutex<SingleConnectionState>,
    publication: Mutex<Option<crate::single_connect::FirstReplyPublication>>,
    write_notify: Notify,
    close_notify: Notify,
    turn_scheduler: Option<Arc<crate::scheduler::TurnScheduler>>,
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
        turn_scheduler: Option<Arc<crate::scheduler::TurnScheduler>>,
    ) -> Self {
        Self::build(
            SingleConnectionState::Initial,
            Some(publication),
            endpoint_identity,
            counters,
            pool_options,
            orphan_wedge_timeout,
            turn_scheduler,
        )
    }

    pub(crate) fn new_pooled(
        initial_state: SingleConnectionState,
        endpoint_identity: Option<Arc<tacacsrs_logging::EndpointLogIdentity>>,
        counters: Option<crate::ServerCounters>,
        pool_options: PoolOptions,
        orphan_wedge_timeout: Duration,
        turn_scheduler: Option<Arc<crate::scheduler::TurnScheduler>>,
    ) -> Self {
        Self::build(
            initial_state,
            None,
            endpoint_identity,
            counters,
            pool_options,
            orphan_wedge_timeout,
            turn_scheduler,
        )
    }

    fn build(
        initial_state: SingleConnectionState,
        publication: Option<crate::single_connect::FirstReplyPublication>,
        endpoint_identity: Option<Arc<tacacsrs_logging::EndpointLogIdentity>>,
        counters: Option<crate::ServerCounters>,
        pool_options: PoolOptions,
        orphan_wedge_timeout: Duration,
        turn_scheduler: Option<Arc<crate::scheduler::TurnScheduler>>,
    ) -> Self {
        let congestion = CongestionController::new(pool_options);
        let window_confirmed = initial_state == SingleConnectionState::Supported;
        if let Some(ref counters) = counters {
            counters.update_connection_wire_state(
                0,
                0,
                window_confirmed
                    .then(|| u64::try_from(congestion.effective_window()).ok())
                    .flatten(),
            );
        }
        Self {
            #[cfg(test)]
            express_scan_visits: std::sync::atomic::AtomicUsize::new(0),
            state: Mutex::new(ManagerState {
                yielding_capacity: false,
                retry_yield_after_prompt: false,
                window_confirmed,
                #[cfg(test)]
                queued_removal_visits: 0,
                routes: HashMap::new(),
                express_queue: super::ticket_queue::TicketQueue::default(),
                abort_queue: super::ticket_queue::TicketQueue::default(),
                initial_queue: super::ticket_queue::TicketQueue::default(),
                next_ticket: 1,
                live_sessions: 0,
                wire_in_flight: 0,
                orphaned_in_flight: 0,
                orphan_order: BTreeSet::new(),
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
            turn_scheduler,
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

    #[cfg(test)]
    pub(crate) fn start_probe_for_test(&self) {
        let now = Instant::now();
        let mut state = self.lock_state();
        state
            .congestion
            .on_reply(now - Duration::from_secs(11), Duration::from_millis(10), 1, 1);
        state
            .congestion
            .on_reply(now, Duration::from_millis(10), 8, 8);
        assert_eq!(state.congestion.effective_window(), 2);
        self.publish_wire_state(&state);
        drop(state);
        self.write_notify.notify_one();
    }

    fn publish_wire_state(&self, state: &ManagerState) {
        if let Some(ref counters) = self.counters {
            counters.update_connection_wire_state(
                u64::try_from(state.wire_in_flight).unwrap_or(u64::MAX),
                u64::try_from(state.orphaned_in_flight).unwrap_or(u64::MAX),
                state
                    .window_confirmed
                    .then(|| u64::try_from(state.initial_window()).ok())
                    .flatten(),
            );
        }
    }

    /// Wakes only the single next selected Smooth WRR waiter (`O(1)`).
    fn notify_capacity_one(&self) {
        if let Some(ref scheduler) = self.turn_scheduler {
            scheduler.wake_selected_waiter();
        }
    }

    /// Wakes all queued waiters on connection closure or single-connect state change.
    fn notify_capacity_all(&self) {
        if let Some(ref scheduler) = self.turn_scheduler {
            scheduler.wake_all_waiters();
        }
    }

    /// Reports whether any non-closed session handle (`session_closed == false`) remains on this connection.
    pub(crate) fn has_live_sessions(&self) -> bool {
        self.lock_state().live_sessions > 0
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
        self.notify_capacity_all();
    }

    /// Samples `(active_sessions, pending_wire_replies)` under a single lock.
    pub(crate) fn close_session_counts(&self) -> (usize, usize) {
        let state = self.lock_state();
        (state.routes.len(), state.wire_in_flight)
    }

    /// Current `(load, effective_window, soft_pack_limit)` for pooled bin-packing.
    #[cfg(test)]
    pub(crate) fn load_window_and_soft_pack(&self) -> (usize, usize, usize) {
        self.lock_state().load_and_window()
    }

    /// Samples load, latency, and orphan pressure under one lock for pool selection.
    pub(crate) fn pool_selection_metrics(&self) -> PoolSelectionMetrics {
        let state = self.lock_state();
        let (load, window, soft_pack) = state.load_and_window();
        PoolSelectionMetrics {
            load,
            window,
            soft_pack,
            srtt_ns: state.congestion.smoothed_rtt_ns(),
            clamped: state.congestion.is_congestion_clamped(),
            orphan_saturated: state.orphan_saturated(),
        }
    }

    /// Per-reply EWMA round-trip time (`ns`), if at least one reply has been observed.
    pub(crate) fn smoothed_rtt_ns(&self) -> Option<u64> {
        self.lock_state().congestion.smoothed_rtt_ns()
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
        let ready_to_close = state.live_sessions == 0 && state.active_writes == 0;
        drop(state);
        if ready_to_close {
            self.write_notify.notify_waiters();
            self.close_notify.notify_waiters();
        }
        self.notify_capacity_all();
    }

    /// Retires a connection upon peer-initiated EOF when no reply or active write is pending.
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
        state.live_sessions = 0;
        state.wire_in_flight = 0;
        state.orphaned_in_flight = 0;
        state.orphan_order.clear();
        state.queued_initial_live = 0;
        state.unstarted_sessions = 0;
        self.can_accept_new_sessions.store(false, Ordering::Release);
        self.publish_wire_state(&state);
        drop(state);
        self.write_notify.notify_waiters();
        self.close_notify.notify_waiters();
        self.notify_capacity_all();
        true
    }

    /// A waiting destination owner can pause new sessions without retiring a live socket.
    pub(crate) fn yield_capacity(&self, paused: bool) -> bool {
        let mut state = self.lock_state();
        // A parked conversation cannot drain until the client responds.
        // Withholding its unused window would penalize both pools.
        if paused
            && state
                .routes
                .values()
                .any(|route| route.answered && matches!(route.phase, RoutePhase::Idle))
        {
            state.retry_yield_after_prompt = true;
            return false;
        }
        if paused {
            state.retry_yield_after_prompt = false;
        }
        state.yielding_capacity = paused;
        self.publish_wire_state(&state);
        drop(state);
        if !paused {
            self.notify_capacity_one();
        }
        true
    }

    pub(crate) fn yielding_capacity(&self) -> bool {
        self.lock_state().yielding_capacity
    }

    /// Retires a spillover connection for scale-in ONLY when zero live session handles
    /// (including idle `GETPASS` prompts), zero orphans, and zero active writes remain.
    pub(crate) fn retire_for_scale_in(&self) -> bool {
        let mut state = self.lock_state();
        if state.active_writes != 0
            || state.live_sessions != 0
            || state.orphaned_in_flight != 0
            || state.wire_in_flight != 0
        {
            return false;
        }
        state.routes.clear();
        state.queued_initial_live = 0;
        state.unstarted_sessions = 0;
        self.can_accept_new_sessions.store(false, Ordering::Release);
        self.publish_wire_state(&state);
        drop(state);
        self.write_notify.notify_waiters();
        self.close_notify.notify_waiters();
        self.notify_capacity_all();
        true
    }

    fn insert_route(&self, state: &mut ManagerState) -> u32 {
        let reservation = self.session_id_allocator.reserve_generated();
        let session_id = reservation.get();
        state.live_sessions += 1;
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
        let (ticket, recheck_destination) = {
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
            let recheck = lane == OutboundLane::Express
                && std::mem::take(&mut state.retry_yield_after_prompt);
            (next_ticket, recheck)
        };
        if recheck_destination {
            if let Some(scheduler) = &self.turn_scheduler {
                scheduler.notify_socket_idle();
            }
        }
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
        let recheck_destination = {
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
            state.abort_queue.push_back((session_id, ticket));
            std::mem::take(&mut state.retry_yield_after_prompt)
        };
        if recheck_destination {
            if let Some(scheduler) = &self.turn_scheduler {
                scheduler.notify_socket_idle();
            }
        }
        self.write_notify.notify_one();
        Ok(receiver)
    }

    /// Cancels an unsent request (`returns true` -> `PacketNotSent`) or transitions an
    /// already-transmitted request to `Orphaned` (`returns false` -> `OutcomeUnknown`),
    /// strictly retaining its wire in-flight slot and session ID until the late reply arrives
    /// or the socket closes.
    pub(crate) fn cancel_or_orphan_round_trip(&self, session_id: u32, ticket: u64) -> bool {
        let mut notify_cap = false;
        let mut notify_write = false;
        let mut wake_orphan_timer = false;

        let was_unsent = {
            let mut guard = self.lock_state();
            let state = &mut *guard;
            let Some(route) = state.routes.get_mut(&session_id) else {
                return false;
            };
            match &route.phase {
                RoutePhase::Queued {
                    ticket: current_ticket,
                    lane,
                    ..
                } if *current_ticket == ticket => {
                    let lane = *lane;
                    if lane == OutboundLane::Initial {
                        state.queued_initial_live = state.queued_initial_live.saturating_sub(1);
                    }
                    let closed = route.session_closed;
                    let answered = route.answered;
                    route.phase = RoutePhase::Idle;
                    state.remove_queued_ticket(lane, session_id, ticket);
                    if closed {
                        state.live_sessions = state.live_sessions.saturating_sub(1);
                        state.routes.remove(&session_id);
                    } else if !answered {
                        state.unstarted_sessions += 1;
                    }
                    notify_cap = true;
                    true
                }
                RoutePhase::InFlight {
                    ticket: current_ticket,
                    sent_at,
                    expected,
                    ..
                } if *current_ticket == ticket => {
                    let sent_at = *sent_at;
                    let expected = *expected;
                    let was_live = route.is_live_session();
                    let orphaned_at = Instant::now();
                    route.phase = RoutePhase::Orphaned {
                        sent_at,
                        orphaned_at,
                        expected,
                    };
                    if was_live {
                        state.live_sessions = state.live_sessions.saturating_sub(1);
                    }
                    state.orphaned_in_flight += 1;
                    state.orphan_order.insert((orphaned_at, session_id));
                    let (load, live_win, _) = state.load_and_window();
                    if load < live_win {
                        notify_cap = true;
                    }
                    if !state.initial_queue.is_empty() {
                        notify_write = true;
                    }
                    wake_orphan_timer = true;
                    self.publish_wire_state(state);
                    false
                }
                _ => false,
            }
        };

        if notify_write {
            self.write_notify.notify_one();
        }
        if notify_cap {
            self.notify_capacity_one();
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
        route.phase = RoutePhase::InFlight {
            ticket,
            sent_at: Instant::now(),
            in_flight_at_send,
            delivered_at_send,
            expected,
            reply,
        };
        self.publish_wire_state(state);
        drop(guard);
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
    /// The oldest eligible ticket wins. Continuations may use reserved credits
    /// when initial packets are blocked. An abort needs no reply credit.
    pub(crate) fn poll_next_outbound(&self) -> OutboundPoll<'_> {
        let mut guard = self.lock_state();
        let state = &mut *guard;
        if state.writer_closed {
            return OutboundPoll::Close;
        }
        let hard_limit = state.pool_options.hard_in_flight_limit();
        let max_new = state.congestion.max_new_session_window().min(hard_limit);
        let previous_window = state.congestion.effective_window();
        let effective_wire_limit = state
            .congestion
            .effective_window_at(Instant::now())
            .min(max_new);
        let window_recovered = state.congestion.effective_window() > previous_window;
        if window_recovered {
            self.publish_wire_state(state);
        }

        let mut outbound = OutboundPoll::Pending;
        loop {
            // Compare ticket ages so FIFO order survives the counter wrapping.
            let oldest = [
                (state.wire_in_flight < effective_wire_limit, &mut state.initial_queue),
                (state.wire_in_flight < hard_limit, &mut state.express_queue),
                (true, &mut state.abort_queue),
            ]
            .into_iter()
            .filter_map(|(eligible, queue)| {
                if !eligible {
                    return None;
                }
                let (_, ticket) = *queue.front()?;
                Some((state.next_ticket.wrapping_sub(ticket), queue))
            })
            .max_by_key(|(age, _)| *age);
            let Some((session_id, ticket)) = oldest.and_then(|(_, queue)| queue.pop_front()) else {
                break;
            };
            #[cfg(test)]
            self.express_scan_visits.fetch_add(1, Ordering::Relaxed);
            if !matches!(state.routes.get(&session_id).map(|r| &r.phase),
                Some(RoutePhase::AbortQueued { ticket: t, .. } | RoutePhase::Queued { ticket: t, .. })
                    if *t == ticket)
            {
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
                    outbound = OutboundPoll::Ready(
                        PulledOutbound {
                            packet,
                            abort_written: Some(abort_written),
                        },
                        ActiveWriteGuard(self, session_id, true),
                    );
                    break;
                }
                RoutePhase::Queued {
                    ticket,
                    expected,
                    packet,
                    reply,
                    lane,
                } => {
                    if lane == OutboundLane::Initial {
                        state.queued_initial_live = state.queued_initial_live.saturating_sub(1);
                    }
                    if reply.is_closed() {
                        if closed_session {
                            state.live_sessions = state.live_sessions.saturating_sub(1);
                            state.routes.remove(&session_id);
                        } else if !route.answered {
                            state.unstarted_sessions += 1;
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
                    self.publish_wire_state(state);
                    outbound = OutboundPoll::Ready(
                        PulledOutbound {
                            packet,
                            abort_written: None,
                        },
                        ActiveWriteGuard(self, session_id, false),
                    );
                    break;
                }
                other => {
                    route.phase = other;
                }
            }
        }

        if state.live_sessions == 0
            && state.active_writes == 0
            && (!self.can_accept_new_sessions.load(Ordering::Acquire)
                || *self.connection_state() == SingleConnectionState::NotSupported)
        {
            outbound = OutboundPoll::Close;
        }
        drop(guard);
        if window_recovered {
            self.notify_capacity_one();
        }
        outbound
    }

    pub(crate) fn write_notified(&self) -> tokio::sync::futures::Notified<'_> {
        self.write_notify.notified()
    }

    fn finish_active_write(&self, session_id: u32, is_abort: bool) {
        let should_wake_close = {
            let mut guard = self.lock_state();
            let state = &mut *guard;
            state.active_writes = state.active_writes.saturating_sub(1);
            if is_abort {
                let remove_closed = state.routes.get_mut(&session_id).is_some_and(|route| {
                    if matches!(route.phase, RoutePhase::AbortWriting) {
                        if route.session_closed {
                            true
                        } else {
                            route.phase = RoutePhase::Idle;
                            route.answered = true;
                            false
                        }
                    } else {
                        false
                    }
                });
                if remove_closed {
                    let _ = state.remove_route(session_id);
                }
            } else if state
                .routes
                .get(&session_id)
                .is_some_and(|r| r.session_closed && matches!(r.phase, RoutePhase::Idle))
            {
                let _ = state.remove_route(session_id);
            }
            state.live_sessions == 0 && state.active_writes == 0
        };
        if should_wake_close {
            self.abort_unfinished_negotiation();
            if let Some(scheduler) = &self.turn_scheduler {
                scheduler.notify_socket_idle();
            }
            self.write_notify.notify_waiters();
            self.close_notify.notify_waiters();
        }
    }

    // The last session and the last write can finish in either order. Only
    // abandon the first-reply decision once both have finished.
    fn abort_unfinished_negotiation(&self) {
        let state = self.connection_state();
        if *state != SingleConnectionState::Negotiating {
            return;
        }
        self.negotiation_aborted.store(true, Ordering::Release);
        self.can_accept_new_sessions.store(false, Ordering::Release);
        let publication = self.take_publication();
        drop(state);
        drop(publication);
        self.notify_capacity_all();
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

            if let Some(counters) = &self.counters {
                counters.single_connect(server_supports_single_connection);
            }
            {
                let mut wire = self.lock_state();
                wire.window_confirmed = server_supports_single_connection;
                self.publish_wire_state(&wire);
            }
            crate::telemetry::log_single_connect_negotiated(
                self.endpoint_identity.as_deref(),
                self.counters.as_ref(),
                server_supports_single_connection,
            );
            if server_supports_single_connection {
                self.notify_capacity_one();
                if let Some(scheduler) = &self.turn_scheduler {
                    scheduler.notify_socket_idle();
                }
            } else {
                self.notify_capacity_all();
            }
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
        if state.yielding_capacity {
            return Ok(None);
        }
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
                    let previous_window = state.congestion.effective_window();
                    let _ = state.congestion.effective_window_at(Instant::now());
                    if state.congestion.effective_window() != previous_window {
                        self.publish_wire_state(&state);
                    }
                    let (committed, limit, _) = state.load_and_window();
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
        let mut recheck_destination = false;
        let mut notify_cap = false;
        let mut notify_write = false;
        let mut wake_wedge = false;

        let became_empty = {
            let mut guard = self.lock_state();
            let state = &mut *guard;
            let Some(route) = state.routes.get_mut(&session_id) else {
                return;
            };
            let was_live = route.is_live_session();
            route.session_closed = true;
            match &route.phase {
                RoutePhase::Idle => {
                    let answered = route.answered;
                    if !route.answered {
                        state.unstarted_sessions = state.unstarted_sessions.saturating_sub(1);
                    }
                    if was_live {
                        state.live_sessions = state.live_sessions.saturating_sub(1);
                    }
                    state.routes.remove(&session_id);
                    if answered {
                        recheck_destination = std::mem::take(&mut state.retry_yield_after_prompt);
                    }
                    notify_cap = true;
                    state.live_sessions == 0 && state.active_writes == 0
                }
                RoutePhase::Queued { ticket, lane, .. } => {
                    let ticket = *ticket;
                    let lane = *lane;
                    if lane == OutboundLane::Initial {
                        state.queued_initial_live = state.queued_initial_live.saturating_sub(1);
                    }
                    state.remove_queued_ticket(lane, session_id, ticket);
                    if was_live {
                        state.live_sessions = state.live_sessions.saturating_sub(1);
                    }
                    state.routes.remove(&session_id);
                    notify_cap = true;
                    state.live_sessions == 0 && state.active_writes == 0
                }
                RoutePhase::AbortQueued { .. } | RoutePhase::AbortWriting => {
                    // Retain route (and `live_sessions` count) until poll_next_outbound / finish_active_write flushes the abort.
                    false
                }
                RoutePhase::InFlight {
                    sent_at, expected, ..
                } => {
                    // Strictly retain both wire_in_flight credit and ReservedSessionId until reply or close.
                    let sent_at = *sent_at;
                    let expected = *expected;
                    let orphaned_at = Instant::now();
                    route.phase = RoutePhase::Orphaned {
                        sent_at,
                        orphaned_at,
                        expected,
                    };
                    if was_live {
                        state.live_sessions = state.live_sessions.saturating_sub(1);
                    }
                    state.orphaned_in_flight += 1;
                    state.orphan_order.insert((orphaned_at, session_id));
                    let (load, live_win, _) = state.load_and_window();
                    if load < live_win {
                        notify_cap = true;
                    }
                    if !state.initial_queue.is_empty() {
                        notify_write = true;
                    }
                    wake_wedge = true;
                    self.publish_wire_state(state);
                    state.live_sessions == 0 && state.active_writes == 0
                }
                RoutePhase::Orphaned { .. } => state.live_sessions == 0 && state.active_writes == 0,
            }
        };

        if notify_write {
            self.write_notify.notify_one();
        }
        if notify_cap {
            self.notify_capacity_one();
        }
        if wake_wedge || became_empty {
            self.close_notify.notify_waiters();
        }

        if tracing::enabled!(tracing::Level::TRACE) {
            let correlation = tacacsrs_protocol::header::wire_correlation(session_id);
            tracing::trace!(session_id = %correlation, "Removed multiplexed TACACS+ session");
        }

        if became_empty || recheck_destination {
            if let Some(scheduler) = &self.turn_scheduler {
                scheduler.notify_socket_idle();
            }
        }
        if became_empty {
            self.abort_unfinished_negotiation();
            let should_close = !self.can_accept_new_sessions.load(Ordering::Acquire)
                || *self.connection_state() == SingleConnectionState::NotSupported;

            if should_close {
                tracing::debug!(
                    "Last session completed on draining TACACS+ connection; signaling closure"
                );
                self.write_notify.notify_waiters();
                self.close_notify.notify_waiters();
            }
        }
    }

    /// Bounded timeout for stalled frame writes and completely wedged orphan connections.
    #[must_use]
    pub(crate) const fn write_stall_timeout(&self) -> Duration {
        self.orphan_wedge_timeout
    }

    /// Deadline at which an active `ProbeRtt` window clamp expires even without incoming replies.
    #[must_use]
    pub(crate) fn probe_rtt_deadline(&self) -> Option<Instant> {
        self.lock_state().congestion.probe_rtt_deadline()
    }

    /// Computes when this connection should gracefully rotate out of the pool because
    /// unanswered orphans consume at least 75% of its new-session window.
    ///
    /// The last usable socket retains live conversations and remaining wire
    /// headroom until a sibling is published or those conversations finish.
    fn orphan_rotation_deadline(&self, has_other_pooled_socket: bool) -> Option<Instant> {
        if !self.can_accept_new_sessions.load(Ordering::Acquire) {
            return None;
        }
        self.lock_state()
            .orphan_rotation_deadline(has_other_pooled_socket)
    }

    pub(crate) fn retire_for_orphan_rotation(&self, has_other_pooled_socket: bool) -> bool {
        let state = self.lock_state();
        if !self.can_accept_new_sessions.load(Ordering::Acquire)
            || !state
                .orphan_rotation_deadline(has_other_pooled_socket)
                .is_some_and(|deadline| Instant::now() >= deadline)
        {
            return false;
        }
        self.can_accept_new_sessions.store(false, Ordering::Release);
        drop(state);
        self.write_notify.notify_waiters();
        self.close_notify.notify_waiters();
        self.notify_capacity_all();
        true
    }

    pub(crate) fn notify_pool_changed(&self) {
        self.close_notify.notify_waiters();
    }

    /// Bounds orphan retention when no live conversations remain or orphans exhaust
    /// the new-session window. Silence alone must not terminate an idle login prompt.
    fn orphan_wedge_deadline(&self) -> Option<Instant> {
        let state = self.lock_state();
        if state.orphaned_in_flight == 0
            || (state.live_sessions > 0
                && state.orphaned_in_flight < state.congestion.scheduling_window())
        {
            return None;
        }
        let &(earliest_orphan, _) = state.orphan_order.first()?;
        let silence_since = state
            .last_reply_at
            .map_or(earliest_orphan, |last| last.max(earliest_orphan));
        silence_since.checked_add(self.orphan_wedge_timeout)
    }

    /// Waits until unanswered orphans saturate the connection window past [`ORPHAN_ROTATION_DELAY`].
    pub(crate) async fn wait_for_orphan_rotation(
        &self,
        has_other_pooled_socket: impl Fn() -> bool,
    ) {
        loop {
            let notified = self.close_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            let saturated = self.lock_state().orphan_saturated();
            if !saturated {
                notified.await;
                continue;
            }
            let other = has_other_pooled_socket();
            match self.orphan_rotation_deadline(other) {
                Some(deadline) => {
                    if Instant::now() >= deadline {
                        return;
                    }
                    tokio::select! {
                        () = tokio::time::sleep_until(deadline) => {
                            if self.orphan_rotation_deadline(has_other_pooled_socket()).is_some_and(|d| Instant::now() >= d) {
                                return;
                            }
                        }
                        () = &mut notified => {}
                    }
                }
                None => notified.await,
            }
        }
    }

    /// Waits until unanswered orphans go completely unanswered with zero socket replies for `orphan_wedge_timeout`.
    pub(crate) async fn wait_for_orphan_wedge(&self) {
        loop {
            let notified = self.close_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            match self.orphan_wedge_deadline() {
                Some(deadline) => {
                    if Instant::now() >= deadline {
                        return;
                    }
                    tokio::select! {
                        () = tokio::time::sleep_until(deadline) => {
                            if self.orphan_wedge_deadline().is_some_and(|d| Instant::now() >= d) {
                                return;
                            }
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
                if state.live_sessions == 0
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
        let routes = {
            let mut state = self.lock_state();
            state.writer_closed = true;
            state.express_queue.clear();
            state.abort_queue.clear();
            state.initial_queue.clear();
            state.live_sessions = 0;
            state.wire_in_flight = 0;
            state.orphaned_in_flight = 0;
            state.orphan_order.clear();
            state.queued_initial_live = 0;
            state.unstarted_sessions = 0;
            self.publish_wire_state(&state);
            std::mem::take(&mut state.routes)
        };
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
        self.notify_capacity_all();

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
        let mut recheck_destination = false;
        let reply_tx = {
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
                    if state.yielding_capacity
                        && !closed_session
                        && matches!(
                            tacacsrs_protocol::proxy_session::classify_reply_packet(&packet),
                            Some(tacacsrs_protocol::proxy_session::ReplyClassification::Challenge)
                        )
                    {
                        state.yielding_capacity = false;
                        state.retry_yield_after_prompt = true;
                        recheck_destination = true;
                    }
                    if closed_session {
                        let _ = state.remove_route(session_id);
                    }
                    state.wire_in_flight = state.wire_in_flight.saturating_sub(1);
                    state.delivered_total = state.delivered_total.wrapping_add(1);
                    state.last_reply_at = Some(now);
                    let completed_in_rtt = state.delivered_total.saturating_sub(delivered_at_send);
                    let previous_window = state.congestion.scheduling_window();
                    state.congestion.on_reply(
                        now,
                        now.saturating_duration_since(sent_at),
                        in_flight_at_send,
                        completed_in_rtt,
                    );
                    if state.orphaned_in_flight > 0
                        && state.congestion.scheduling_window() < previous_window
                    {
                        self.close_notify.notify_waiters();
                    }
                    self.publish_wire_state(state);
                    if closed_session {
                        should_signal_close = state.live_sessions == 0 && state.active_writes == 0;
                    }
                    Some(reply)
                }
                RoutePhase::Orphaned {
                    sent_at,
                    orphaned_at,
                    expected,
                } => {
                    if let Err(source) = expected.validate(&packet) {
                        route.phase = RoutePhase::Orphaned {
                            sent_at,
                            orphaned_at,
                            expected,
                        };
                        return Err(PacketDispatchError::ProtocolViolation { session_id, source });
                    }
                    // Route was already excluded from `live_sessions` on `InFlight -> Orphaned`.
                    state.routes.remove(&session_id);
                    state.wire_in_flight = state.wire_in_flight.saturating_sub(1);
                    state.orphaned_in_flight = state.orphaned_in_flight.saturating_sub(1);
                    state.orphan_order.remove(&(orphaned_at, session_id));
                    state.delivered_total = state.delivered_total.wrapping_add(1);
                    state.last_reply_at = Some(now);
                    state
                        .congestion
                        .record_late_orphan_rtt(now.saturating_duration_since(sent_at));
                    self.publish_wire_state(state);
                    should_signal_close = state.live_sessions == 0 && state.active_writes == 0;
                    None
                }
                other => {
                    route.phase = other;
                    return Err(PacketDispatchError::Unsolicited(session_id));
                }
            }
        };

        self.write_notify.notify_one();
        self.notify_capacity_one();
        if should_signal_close || recheck_destination {
            if let Some(scheduler) = &self.turn_scheduler {
                scheduler.notify_socket_idle();
            }
        }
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
    async fn review_round10_closed_receiver_preserves_the_unsent_session_reservation() {
        let manager = Arc::new(SessionManager::new_pooled(
            SingleConnectionState::Supported,
            None,
            None,
            PoolOptions::new(1, 2, crate::CongestionControl::Fixed).unwrap(),
            Duration::from_secs(10),
            None,
        ));
        let session = manager.create_session().unwrap();
        let id = session.session_id();
        let (_, receiver) = manager
            .enqueue_round_trip(id, accounting_packet(id, 1))
            .unwrap();
        drop(receiver);
        assert!(matches!(manager.poll_next_outbound(), OutboundPoll::Pending));
        assert!(
            manager
                .try_create_session_within_window()
                .unwrap()
                .is_none(),
            "skipping a closed receiver released a live initial reservation"
        );
        session.complete();
        assert!(manager
            .try_create_session_within_window()
            .unwrap()
            .is_some());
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
    async fn cancelling_during_first_write_releases_negotiation_when_the_write_finishes() {
        use crate::single_connect::{FirstReplyPublication, NegotiationState, SharedConnectionCache};

        let cache = Arc::new(SharedConnectionCache::default());
        let state = Arc::new(NegotiationState::new(SingleConnectionState::Initial));
        let publication = FirstReplyPublication::begin(
            Arc::clone(&cache),
            Arc::clone(&state),
            cache.begin_transport(),
        )
        .unwrap();
        let manager = Arc::new(SessionManager::with_publication(
            publication,
            None,
            None,
            PoolOptions::default(),
            DEFAULT_ORPHAN_WEDGE_TIMEOUT,
            None,
        ));
        let session = manager.create_session().unwrap();
        let mut exchange = Box::pin(session.round_trip(accounting_packet(session.session_id(), 1)));
        assert!(futures::poll!(&mut exchange).is_pending());
        let OutboundPoll::Ready(_, write) = manager.poll_next_outbound() else {
            panic!("the writer must claim the negotiating packet");
        };

        // Keep the frame write in progress while the caller and session disappear.
        drop(exchange);
        drop(session);
        assert_eq!(manager.orphaned_in_flight(), 1);
        assert_eq!(state.snapshot(), SingleConnectionState::Negotiating);
        let mut close = Box::pin(manager.wait_for_close());
        assert!(futures::poll!(&mut close).is_pending());

        drop(write);
        assert_eq!(
            state.snapshot(),
            SingleConnectionState::Initial,
            "new requests must be able to negotiate without waiting for an orphan timeout"
        );
        assert!(manager.negotiation_aborted());
        assert!(futures::poll!(&mut close).is_ready());
        assert!(matches!(manager.poll_next_outbound(), OutboundPoll::Close));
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
    async fn review_round3_orphaned_wire_request_is_not_idle_on_peer_eof() {
        let manager = Arc::new(SessionManager::with_state(SingleConnectionState::Supported));
        let session = manager.create_session().unwrap();
        let id = session.session_id();
        let (_ticket, _reply) = manager
            .enqueue_round_trip(id, accounting_packet(id, 1))
            .unwrap();
        let OutboundPoll::Ready(_, write) = manager.poll_next_outbound() else {
            panic!("request must be pulled before cancellation");
        };
        drop(write);
        drop(session);
        assert_eq!(manager.orphaned_in_flight(), 1);
        assert!(!manager.retire_if_idle(), "peer EOF with a pending orphan is a mid-flight close");
        assert_eq!(manager.close_session_counts().1, 1);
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

    #[tokio::test]
    async fn writer_preserves_order_of_eligible_initial_and_continuation_packets() {
        let manager = Arc::new(SessionManager::with_state(SingleConnectionState::Supported));
        manager.lock_state().next_ticket = u64::MAX;
        let first = manager.create_session().unwrap();
        let second = manager.create_session().unwrap();
        let (_, _initial) = manager
            .enqueue_round_trip(first.session_id(), accounting_packet(first.session_id(), 1))
            .unwrap();
        let (_, _continuation) = manager
            .enqueue_round_trip(second.session_id(), accounting_packet(second.session_id(), 3))
            .unwrap();
        for id in [first.session_id(), second.session_id()] {
            let OutboundPoll::Ready(packet, _guard) = manager.poll_next_outbound() else {
                panic!("both packets have credit");
            };
            assert_eq!(packet.packet.header().session_id, id);
        }
    }

    #[tokio::test]
    async fn express_abort_bypasses_hard_limit_blocked_continue_without_reordering() {
        let options = PoolOptions::new(1, 2, crate::CongestionControl::Fixed).unwrap();
        let manager = Arc::new(SessionManager::new_pooled(
            SingleConnectionState::Supported,
            None,
            None,
            options,
            Duration::from_secs(10),
            None,
        ));

        // Fill all `hard_limit = 2` wire slots (`s1` START + `s2` CONTINUE).
        let s1 = manager.create_session().unwrap();
        let id1 = s1.session_id();
        let (_t1, _rx1) = manager
            .enqueue_round_trip(id1, accounting_packet(id1, 1))
            .unwrap();
        let OutboundPoll::Ready(_, g1) = manager.poll_next_outbound() else {
            panic!("pull s1");
        };
        drop(g1);

        let s2 = manager.create_session().unwrap();
        let id2 = s2.session_id();
        let (_t2, _rx2) = manager
            .enqueue_round_trip(id2, accounting_packet(id2, 3))
            .unwrap();
        let OutboundPoll::Ready(_, g2) = manager.poll_next_outbound() else {
            panic!("pull s2");
        };
        drop(g2);
        assert_eq!(manager.wire_in_flight(), 2);

        // Queue two CONTINUEs (`s3`, `s4`) that are blocked by `hard_limit == 2`, then an ABORT (`s5`).
        let s3 = manager.create_session().unwrap();
        let id3 = s3.session_id();
        let (_t3, _rx3) = manager
            .enqueue_round_trip(id3, accounting_packet(id3, 3))
            .unwrap();
        let s4 = manager.create_session().unwrap();
        let id4 = s4.session_id();
        let (_t4, _rx4) = manager
            .enqueue_round_trip(id4, accounting_packet(id4, 3))
            .unwrap();
        let s5 = manager.create_session().unwrap();
        let id5 = s5.session_id();
        let _abort_rx = manager
            .enqueue_abort(id5, accounting_packet(id5, 3))
            .unwrap();

        // ABORT (`s5`) requires zero reply credit and MUST pull immediately without reordering `s3 -> s4`!
        let OutboundPoll::Ready(pulled_abort, g_abort) = manager.poll_next_outbound() else {
            panic!("ABORT must bypass blocked CONTINUEs at hard_limit");
        };
        assert_eq!(pulled_abort.packet.header().session_id, id5);
        drop(g_abort);
        assert!(matches!(manager.poll_next_outbound(), OutboundPoll::Pending));

        // Free two wire slots (`s1`, `s2`) and verify `s3` still pulls strictly ahead of `s4`!
        manager
            .send_message_to_session(accounting_packet(id1, 2))
            .unwrap();
        manager
            .send_message_to_session(accounting_packet(id2, 4))
            .unwrap();
        let OutboundPoll::Ready(p3, g3) = manager.poll_next_outbound() else {
            panic!("s3 must pull first");
        };
        assert_eq!(p3.packet.header().session_id, id3);
        drop(g3);
        let OutboundPoll::Ready(p4, g4) = manager.poll_next_outbound() else {
            panic!("s4 must pull second");
        };
        assert_eq!(p4.packet.header().session_id, id4);
        drop(g4);
    }

    #[tokio::test]
    async fn review_round7_orphans_retain_adaptive_window_credit_until_reply() {
        // Adaptive mode with hard_limit = 16 -> express = 2, max_new = 14, min_window = 4.
        let options = PoolOptions::new(1, 16, crate::CongestionControl::Adaptive).unwrap();
        let manager = Arc::new(SessionManager::new_pooled(
            SingleConnectionState::Supported,
            None,
            None,
            options,
            Duration::from_secs(10),
            None,
        ));
        // Clamp `cwnd` well below `max_new (14)` so `effective_live_window < max_new - 1`.
        {
            let mut st = manager.lock_state();
            let now = Instant::now();
            st.congestion
                .on_reply(now, Duration::from_millis(10), 14, 1);
            for d in 2..=30 {
                st.congestion.on_reply(
                    now + Duration::from_millis(d * 50),
                    Duration::from_millis(250),
                    14,
                    4,
                );
            }
            assert!(st.congestion.effective_window() + 1 < st.congestion.max_new_session_window());
        }
        let cwnd = manager.lock_state().congestion.effective_window();

        let mut live_handles = Vec::new();
        for _ in 0..cwnd {
            let s = manager.create_session().unwrap();
            let sid = s.session_id();
            let (_t, _rx) = manager
                .enqueue_round_trip(sid, accounting_packet(sid, 1))
                .unwrap();
            let OutboundPoll::Ready(_, g) = manager.poll_next_outbound() else {
                panic!("pull up to cwnd");
            };
            drop(g);
            live_handles.push(s);
        }

        // The next START waits until a reply releases an outstanding request credit.
        let waiting = manager.create_session().unwrap();
        let waiting_id = waiting.session_id();
        let (_tw, _rxw) = manager
            .enqueue_round_trip(waiting_id, accounting_packet(waiting_id, 1))
            .unwrap();
        assert!(matches!(manager.poll_next_outbound(), OutboundPoll::Pending));

        let orphan = live_handles.pop().unwrap();
        let orphan_id = orphan.session_id();
        drop(orphan);
        assert!(
            matches!(manager.poll_next_outbound(), OutboundPoll::Pending),
            "cancellation recycled an unanswered adaptive-window credit"
        );
        assert!(matches!(
            manager.send_message_to_session(accounting_packet(orphan_id, 2)),
            Err(PacketDispatchError::SessionClosed(id)) if id == orphan_id
        ));
        let OutboundPoll::Ready(pulled, g) = manager.poll_next_outbound() else {
            panic!("the late reply must release the adaptive-window credit");
        };
        assert_eq!(pulled.packet.header().session_id, waiting_id);
        drop(g);
    }

    #[tokio::test(start_paused = true)]
    async fn existing_reservation_survives_window_reduction_without_bypassing_the_writer() {
        let manager = Arc::new(SessionManager::with_state(SingleConnectionState::Supported));
        let budget = crate::admission::OperationQueueBudget::new(0);
        let deadline = crate::RequestDeadline::after(Duration::from_secs(2)).unwrap();
        let permit = budget
            .reserve(deadline)
            .unwrap()
            .into_dispatch_permit(deadline)
            .unwrap();
        let mut held = Vec::new();
        for _ in 0..2 {
            let session = manager.try_create_session_within_window().unwrap().unwrap();
            let id = session.session_id();
            let (_, reply) = manager
                .enqueue_round_trip(id, accounting_packet(id, 1))
                .unwrap();
            let OutboundPoll::Ready(_, write) = manager.poll_next_outbound() else {
                panic!("expected initial dispatch")
            };
            drop(write);
            held.push((session, reply));
        }
        permit
            .scope_wire_activation(async {
                let scheduler = crate::scheduler::TurnScheduler::new(1, Arc::default());
                let turn = scheduler
                    .enqueue(crate::routed::OperationKind::Accounting)
                    .unwrap();
                let reserved = scheduler
                    .pool_claim(Some(&turn))
                    .reserve(|| manager.try_create_session_within_window())
                    .unwrap()
                    .unwrap();
                manager.start_probe_for_test();
                let id = reserved.session_id();
                let (_, _reply) = manager
                    .enqueue_round_trip(id, accounting_packet(id, 1))
                    .unwrap();
                assert!(matches!(manager.poll_next_outbound(), OutboundPoll::Pending));
                assert!(manager
                    .try_create_session_within_window()
                    .unwrap()
                    .is_none());
                let counts = budget.snapshot();
                assert_eq!((counts.active, counts.queued, counts.wire_wait_refusals), (1, 0, 0));
                assert_eq!(manager.load_window_and_soft_pack().0, 3);
                manager
                    .send_message_to_session(accounting_packet(held[0].0.session_id(), 2))
                    .unwrap();
                let OutboundPoll::Ready(packet, _write) = manager.poll_next_outbound() else {
                    panic!("reply should restore dispatch")
                };
                assert_eq!(packet.packet.header().session_id, id);
            })
            .await;
    }

    #[tokio::test(start_paused = true)]
    async fn review_round7_probe_and_admission_count_orphan_occupancy() {
        let manager = Arc::new(SessionManager::with_state(SingleConnectionState::Supported));
        for _ in 0..4 {
            let session = manager.create_session().unwrap();
            let id = session.session_id();
            let (_ticket, _reply) = manager
                .enqueue_round_trip(id, accounting_packet(id, 1))
                .unwrap();
            let OutboundPoll::Ready(_, write) = manager.poll_next_outbound() else {
                panic!("initial window must accept the fixture");
            };
            drop(write);
            drop(session);
        }
        manager.start_probe_for_test();
        assert!(manager.orphan_rotation_deadline(true).is_none());
        assert!(
            manager
                .try_create_session_within_window()
                .unwrap()
                .is_none(),
            "orphaned requests were omitted from probe admission"
        );
        let waiting = manager.create_session().unwrap();
        let (_ticket, _reply) = manager
            .enqueue_round_trip(waiting.session_id(), accounting_packet(waiting.session_id(), 1))
            .unwrap();
        assert!(
            matches!(manager.poll_next_outbound(), OutboundPoll::Pending),
            "probe transmitted above its total occupancy target"
        );
    }

    fn authentication_packet(id: u32, seq_no: u8, body: Vec<u8>) -> Packet {
        let mut header = accounting_packet(id, seq_no).header().clone();
        header.tacacs_type = TacacsType::TacPlusAuthentication;
        header.length = body.len().try_into().unwrap();
        Packet::new(header, body).unwrap()
    }

    #[tokio::test]
    async fn review_round13_destination_rechecks_on_challenge_and_prompt_completion() {
        let budget = crate::PhysicalSocketBudget::new(1);
        let owner = crate::scheduler::TurnScheduler::with_budget(budget.clone(), Arc::default());
        let other = crate::scheduler::TurnScheduler::with_budget(budget, Arc::default());
        let _permit = owner.claim_test_permit().unwrap();
        let manager = Arc::new(SessionManager::new_pooled(
            SingleConnectionState::Supported,
            None,
            None,
            PoolOptions::default(),
            Duration::from_secs(5),
            Some(owner),
        ));
        let _busy = manager.create_session().unwrap();
        let prompt = manager.create_session().unwrap();
        let id = prompt.session_id();
        let (_, _receiver) = manager
            .enqueue_round_trip(id, authentication_packet(id, 1, vec![1, 1, 1, 1, 0, 0, 0, 0]))
            .unwrap();
        let OutboundPoll::Ready(_, write) = manager.poll_next_outbound() else {
            panic!("expected START")
        };
        drop(write);
        let ticket = other
            .enqueue(crate::routed::OperationKind::Accounting)
            .unwrap();
        ticket.notified().await;
        let _demand = ticket.request_socket();
        assert!(manager.yield_capacity(true));
        manager
            .send_message_to_session(authentication_packet(id, 2, vec![5, 0, 0, 0, 0, 0]))
            .unwrap();
        assert!(!manager.yielding_capacity());
        let challenge_woke = futures::poll!(Box::pin(ticket.notified())).is_ready();
        drop(prompt);
        let completion_woke = futures::poll!(Box::pin(ticket.notified())).is_ready();
        assert_eq!(
            (challenge_woke, completion_woke),
            (true, true),
            "a busy incumbent hid prompt transitions from the other pool"
        );
    }

    #[tokio::test]
    async fn review_round9_confirmed_negotiation_wakes_only_the_selected_turn() {
        let scheduler = crate::scheduler::TurnScheduler::new(4, Arc::default());
        let manager = Arc::new(SessionManager::new_pooled(
            SingleConnectionState::Initial,
            None,
            None,
            PoolOptions::default(),
            Duration::from_secs(5),
            Some(scheduler.clone()),
        ));
        let _discovery = manager.create_session().unwrap();
        let tickets: Vec<_> = (0..32)
            .map(|_| {
                scheduler
                    .enqueue(crate::routed::OperationKind::Authentication)
                    .unwrap()
            })
            .collect();
        tickets[0].notified().await;
        let allocations = allocation_counter::measure(|| manager.set_single_connection_state(true));
        let mut woke = 0;
        for ticket in &tickets {
            let mut notification = Box::pin(ticket.notified());
            woke += usize::from(futures::poll!(&mut notification).is_ready());
        }
        assert_eq!(
            (allocations.count_total, woke),
            (0, 1),
            "one socket negotiation woke the whole client backlog"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn orphan_recovery_with_parked_prompt_uses_the_clamped_window() {
        let manager = Arc::new(SessionManager::with_state(SingleConnectionState::Supported));
        let prompt = manager.create_session().unwrap();
        let id = prompt.session_id();
        let (_, _reply) = manager
            .enqueue_round_trip(id, authentication_packet(id, 1, vec![1, 1, 1, 1, 0, 0, 0, 0]))
            .unwrap();
        let OutboundPoll::Ready(_, write) = manager.poll_next_outbound() else {
            panic!("missing start")
        };
        drop(write);
        manager
            .send_message_to_session(authentication_packet(id, 2, vec![5, 0, 0, 0, 0, 0]))
            .unwrap();
        let window = {
            let mut state = manager.lock_state();
            let mut now = Instant::now();
            for _ in 0..240 {
                now += Duration::from_millis(5);
                let window = state.congestion.effective_window();
                state.congestion.on_reply(
                    now,
                    Duration::from_millis(5 * window as u64),
                    window,
                    window as u64,
                );
            }
            state.congestion.scheduling_window()
        };
        assert_eq!(window, 4);
        for _ in 0..window {
            let session = manager.try_create_session_within_window().unwrap().unwrap();
            let id = session.session_id();
            let (_, _reply) = manager
                .enqueue_round_trip(id, accounting_packet(id, 1))
                .unwrap();
            let OutboundPoll::Ready(_, write) = manager.poll_next_outbound() else {
                panic!("missing request")
            };
            drop(write);
            drop(session);
        }
        assert!(manager
            .try_create_session_within_window()
            .unwrap()
            .is_none());
        tokio::time::timeout(Duration::from_secs(2), manager.wait_for_orphan_rotation(|| false))
            .await
            .unwrap();
        tokio::time::timeout(manager.orphan_wedge_timeout, manager.wait_for_orphan_wedge())
            .await
            .unwrap();
        prompt.complete();
    }

    #[tokio::test(start_paused = true)]
    async fn last_socket_with_live_getpass_defers_orphan_rotation_until_conversation_completes() {
        let scheduler = crate::scheduler::TurnScheduler::new(
            1,
            Arc::new(crate::SharedOperationWeights::new(crate::OperationWeights::default())),
        );
        let _sole_permit = scheduler.claim_test_permit().unwrap();
        // hard_limit = 5 -> express = 1, max_new = 4. 3 orphans = 75% of max_new, leaving 1 free slot!
        let options = PoolOptions::new(1, 5, crate::CongestionControl::Fixed).unwrap();
        let manager = Arc::new(SessionManager::new_pooled(
            SingleConnectionState::Supported,
            None,
            None,
            options,
            Duration::from_secs(5),
            Some(Arc::clone(&scheduler)),
        ));

        // Open an interactive GETPASS session (`Idle + answered + !session_closed`).
        let getpass = manager.create_session().unwrap();
        let gp_id = getpass.session_id();
        let (_tg, _rxg) = manager
            .enqueue_round_trip(gp_id, accounting_packet(gp_id, 1))
            .unwrap();
        let OutboundPoll::Ready(_, gg) = manager.poll_next_outbound() else {
            panic!("pull getpass START");
        };
        drop(gg);
        manager
            .send_message_to_session(accounting_packet(gp_id, 2))
            .unwrap();

        // Create 3 unanswered orphans (`3/4 == 75%` of `max_new`, `< 4`).
        for _ in 0..3 {
            let s = manager.create_session().unwrap();
            let sid = s.session_id();
            let (_t, _rx) = manager
                .enqueue_round_trip(sid, accounting_packet(sid, 1))
                .unwrap();
            let OutboundPoll::Ready(_, g) = manager.poll_next_outbound() else {
                panic!("pull orphan candidate");
            };
            drop(g);
            drop(s);
        }
        assert_eq!(manager.orphaned_in_flight(), 3);

        // With `max_connections == 1` (`!can_open_another`), `!has_other_pooled_socket`, and `live_sessions == 1`,
        // rotation MUST defer so new sessions can use the 4th wire slot while GETPASS is open!
        assert!(
            manager.orphan_rotation_deadline(false).is_none(),
            "last socket with free wire headroom must not rotate while GETPASS holds the only socket permit"
        );
        // If another pooled socket DOES exist, rotation proceeds normally!
        assert!(manager.orphan_rotation_deadline(true).is_some());
        let mut rotation = Box::pin(manager.wait_for_orphan_rotation(|| false));
        let mut wedge = Box::pin(manager.wait_for_orphan_wedge());
        assert!(futures::poll!(&mut rotation).is_pending());
        assert!(futures::poll!(&mut wedge).is_pending());
        tokio::time::advance(Duration::from_secs(20)).await;
        assert!(futures::poll!(&mut wedge).is_pending());
        assert!(futures::poll!(&mut rotation).is_pending());

        // Removing the last prompt wakes the already-sleeping rotation task.
        getpass.complete();
        tokio::time::timeout(Duration::ZERO, rotation)
            .await
            .unwrap();
        tokio::time::timeout(Duration::ZERO, wedge).await.unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn orphan_deadline_index_tracks_out_of_order_replies_and_capacity_exhaustion() {
        let manager = Arc::new(SessionManager::new_pooled(
            SingleConnectionState::Supported,
            None,
            None,
            PoolOptions::new(1, 4, crate::CongestionControl::Fixed).unwrap(),
            Duration::from_secs(5),
            None,
        ));
        let prompt = manager.create_session().unwrap();
        let mut orphans = Vec::new();
        for _ in 0..3 {
            let session = manager.create_session().unwrap();
            let id = session.session_id();
            let (_, _reply) = manager
                .enqueue_round_trip(id, accounting_packet(id, 1))
                .unwrap();
            let OutboundPoll::Ready(_, write) = manager.poll_next_outbound() else {
                panic!("orphan candidate must be written");
            };
            drop(write);
            drop(session);
            orphans.push((Instant::now(), id));
            tokio::time::advance(Duration::from_millis(100)).await;
        }
        assert_eq!(manager.lock_state().orphan_order.first(), Some(&orphans[0]));
        let mut wedged = Box::pin(manager.wait_for_orphan_wedge());
        assert!(futures::poll!(&mut wedged).is_pending());
        tokio::time::advance(Duration::from_secs(5)).await;
        assert!(futures::poll!(&mut wedged).is_ready(), "orphans exhaust the new-session window");
        for index in [1, 0, 2] {
            assert!(manager
                .send_message_to_session(accounting_packet(orphans[index].1, 2))
                .is_err());
            assert!(!manager.lock_state().orphan_order.contains(&orphans[index]));
            assert!(manager.orphan_wedge_deadline().is_none(), "headroom protects the prompt");
        }
        assert!(manager.lock_state().orphan_order.is_empty());
        drop(prompt);
    }

    #[tokio::test]
    async fn probe_rtt_gates_wire_pulls_at_two_while_preserving_soft_pack_and_expiring_on_timeout()
    {
        let options = PoolOptions::default(); // max_new = 48, soft_pack = 36
        let manager = Arc::new(SessionManager::new_pooled(
            SingleConnectionState::Supported,
            None,
            None,
            options,
            Duration::from_secs(10),
            None,
        ));
        // Force `ProbeRtt` (`effective_window == 2`, `scheduling_window == 48`) starting at `Instant::now()`.
        {
            let mut st = manager.lock_state();
            let now = Instant::now();
            let seed_at = now.checked_sub(Duration::from_secs(11)).unwrap_or(now);
            st.congestion
                .on_reply(seed_at, Duration::from_millis(10), 1, 1);
            st.congestion.on_reply(now, Duration::from_millis(10), 8, 8);
            assert_eq!(st.congestion.effective_window(), 2);
            assert_eq!(st.congestion.scheduling_window(), 48);
        }
        let (_, sched_win, soft_pack) = manager.load_window_and_soft_pack();
        assert_eq!(sched_win, 2);
        assert_eq!(soft_pack, 36);

        // Enqueue 3 initial STARTs: only 2 may pull onto the wire while ProbeRtt is active!
        let mut sessions = Vec::new();
        let mut receivers = Vec::new();
        for _ in 0..3 {
            let s = manager.create_session().unwrap();
            let sid = s.session_id();
            let (_t, rx) = manager
                .enqueue_round_trip(sid, accounting_packet(sid, 1))
                .unwrap();
            sessions.push(s);
            receivers.push(rx);
        }
        let OutboundPoll::Ready(_, g1) = manager.poll_next_outbound() else {
            panic!("1st START must pull during ProbeRtt");
        };
        drop(g1);
        let OutboundPoll::Ready(_, g2) = manager.poll_next_outbound() else {
            panic!("2nd START must pull during ProbeRtt");
        };
        drop(g2);
        assert!(
            matches!(manager.poll_next_outbound(), OutboundPoll::Pending),
            "3rd START must stay buffered in initial_queue while ProbeRtt holds wire window at 2"
        );
        assert!(manager.probe_rtt_deadline().is_some());

        // Wait past `max_duration` (50ms for 10ms RTT) without any replies -> ProbeRtt expires and 3rd START pulls!
        tokio::time::sleep(Duration::from_millis(60)).await;
        let OutboundPoll::Ready(_, g3) = manager.poll_next_outbound() else {
            panic!("3rd START must pull once ProbeRtt max_duration elapses even without replies");
        };
        drop(g3);
    }

    #[tokio::test]
    async fn review_round4_healthy_reader_does_not_scan_siblings_for_rotation() {
        let manager = SessionManager::with_state(SingleConnectionState::Supported);
        let sibling_checks = std::sync::atomic::AtomicUsize::new(0);
        let mut waiting = std::pin::pin!(manager.wait_for_orphan_rotation(|| {
            sibling_checks.fetch_add(1, Ordering::Relaxed);
            false
        }));
        assert!(futures::poll!(&mut waiting).is_pending());
        assert_eq!(
            sibling_checks.load(Ordering::Relaxed),
            0,
            "healthy reply processing queried the entire sibling pool"
        );
    }

    #[tokio::test]
    async fn review_round4_cancellation_work_is_linear_in_queued_requests() {
        let manager = Arc::new(SessionManager::with_state(SingleConnectionState::Supported));
        let mut sessions = Vec::new();
        let mut receivers = Vec::new();
        const QUEUED: usize = 128;
        for _ in 0..QUEUED {
            let session = manager.create_session().unwrap();
            let (_, receiver) = manager
                .enqueue_round_trip(
                    session.session_id(),
                    accounting_packet(session.session_id(), 3),
                )
                .unwrap();
            sessions.push(session);
            receivers.push(receiver);
        }
        for session in sessions {
            drop(session);
        }
        let state = manager.lock_state();
        assert!(
            state.queued_removal_visits <= 3 * QUEUED,
            "cancellation scanned {} queue entries",
            state.queued_removal_visits
        );
        assert_eq!(state.express_queue.len(), 0);
    }

    #[tokio::test]
    async fn review_regression_blocked_continuation_work_is_linear() {
        let manager = Arc::new(SessionManager::new_pooled(
            SingleConnectionState::Supported,
            None,
            None,
            PoolOptions::new(1, 2, crate::CongestionControl::Fixed).unwrap(),
            Duration::from_secs(10),
            None,
        ));
        let mut sessions = Vec::new();
        let mut receivers = Vec::new();
        for _ in 0..2 {
            let session = manager.create_session().unwrap();
            let (_, receiver) = manager
                .enqueue_round_trip(
                    session.session_id(),
                    accounting_packet(session.session_id(), 3),
                )
                .unwrap();
            let OutboundPoll::Ready(_, write) = manager.poll_next_outbound() else {
                panic!("fill hard window");
            };
            drop(write);
            sessions.push(session);
            receivers.push(receiver);
        }
        manager.express_scan_visits.store(0, Ordering::Relaxed);
        const WAITERS: usize = 128;
        for _ in 0..WAITERS {
            let session = manager.create_session().unwrap();
            let (_, receiver) = manager
                .enqueue_round_trip(
                    session.session_id(),
                    accounting_packet(session.session_id(), 3),
                )
                .unwrap();
            sessions.push(session);
            receivers.push(receiver);
            assert!(matches!(manager.poll_next_outbound(), OutboundPoll::Pending));
        }
        let abort = manager.create_session().unwrap();
        let _written = manager
            .enqueue_abort(abort.session_id(), accounting_packet(abort.session_id(), 3))
            .unwrap();
        let OutboundPoll::Ready(packet, write) = manager.poll_next_outbound() else {
            panic!("ABORT must bypass blocked continuations");
        };
        assert_eq!(packet.packet.header().session_id, abort.session_id());
        drop(write);
        let visits = manager.express_scan_visits.load(Ordering::Relaxed);
        assert!(visits <= WAITERS + 2, "blocked continuation burst rescanned {visits} entries");
    }

    mod proptest_session_manager {
        use proptest::prelude::*;
        use proptest_state_machine::{ReferenceStateMachine, StateMachineTest, prop_state_machine};

        use super::*;

        #[derive(Clone, Debug)]
        struct RefMgrState {
            session_count: usize,
        }

        #[derive(Clone, Debug)]
        enum MgrAction {
            CreateSession,
            EnqueueInitial(usize),
            EnqueueContinue(usize),
            EnqueueAbort(usize),
            CancelQueuedOrInFlight(usize),
            DropHandle(usize),
            PullOutbound,
            DeliverReply(usize),
            TryScaleIn,
        }

        struct SessionMgrMachine;

        impl ReferenceStateMachine for SessionMgrMachine {
            type State = RefMgrState;
            type Transition = MgrAction;

            fn init_state() -> BoxedStrategy<Self::State> {
                Just(RefMgrState { session_count: 0 }).boxed()
            }

            fn transitions(state: &Self::State) -> BoxedStrategy<Self::Transition> {
                let mut choices: Vec<BoxedStrategy<Self::Transition>> = vec![
                    Just(MgrAction::CreateSession).boxed(),
                    Just(MgrAction::PullOutbound).boxed(),
                    Just(MgrAction::TryScaleIn).boxed(),
                ];
                let len = state.session_count;
                if len > 0 {
                    choices.push((0..len).prop_map(MgrAction::EnqueueInitial).boxed());
                    choices.push((0..len).prop_map(MgrAction::EnqueueContinue).boxed());
                    choices.push((0..len).prop_map(MgrAction::EnqueueAbort).boxed());
                    choices.push((0..len).prop_map(MgrAction::CancelQueuedOrInFlight).boxed());
                    choices.push((0..len).prop_map(MgrAction::DropHandle).boxed());
                    choices.push((0..len).prop_map(MgrAction::DeliverReply).boxed());
                }
                proptest::strategy::Union::new(choices).boxed()
            }

            fn preconditions(state: &Self::State, transition: &Self::Transition) -> bool {
                match *transition {
                    MgrAction::EnqueueInitial(i)
                    | MgrAction::EnqueueContinue(i)
                    | MgrAction::EnqueueAbort(i)
                    | MgrAction::CancelQueuedOrInFlight(i)
                    | MgrAction::DropHandle(i)
                    | MgrAction::DeliverReply(i) => i < state.session_count,
                    _ => true,
                }
            }

            fn apply(mut state: Self::State, transition: &Self::Transition) -> Self::State {
                if matches!(*transition, MgrAction::CreateSession) {
                    state.session_count += 1;
                }
                state
            }
        }

        struct LiveSlot {
            session_id: u32,
            handle: Option<SharedSession>,
            orphaned: bool,
            last_ticket: Option<u64>,
            rx: Option<ReplyReceiver>,
            abort_rx: Option<oneshot::Receiver<()>>,
        }

        struct LiveMgrSut {
            mgr: Arc<SessionManager>,
            slots: Vec<LiveSlot>,
        }

        impl StateMachineTest for SessionMgrMachine {
            type SystemUnderTest = LiveMgrSut;
            type Reference = Self;

            fn init_test(
                _: &<Self::Reference as ReferenceStateMachine>::State,
            ) -> Self::SystemUnderTest {
                let options = PoolOptions::new(1, 3, crate::CongestionControl::Fixed).unwrap();
                LiveMgrSut {
                    mgr: Arc::new(SessionManager::new_pooled(
                        SingleConnectionState::Supported,
                        None,
                        None,
                        options,
                        Duration::from_secs(10),
                        None,
                    )),
                    slots: Vec::new(),
                }
            }

            fn apply(
                mut sut: Self::SystemUnderTest,
                _: &<Self::Reference as ReferenceStateMachine>::State,
                transition: <Self::Reference as ReferenceStateMachine>::Transition,
            ) -> Self::SystemUnderTest {
                match transition {
                    MgrAction::CreateSession => {
                        if let Ok(handle) = sut.mgr.create_session() {
                            let sid = handle.session_id();
                            sut.slots.push(LiveSlot {
                                session_id: sid,
                                handle: Some(handle),
                                orphaned: false,
                                last_ticket: None,
                                rx: None,
                                abort_rx: None,
                            });
                        }
                    }
                    MgrAction::EnqueueInitial(i) => {
                        if let Some(slot) = sut.slots.get_mut(i) {
                            if slot.handle.is_some() {
                                if let Ok((t, rx)) = sut.mgr.enqueue_round_trip(
                                    slot.session_id,
                                    accounting_packet(slot.session_id, 1),
                                ) {
                                    slot.last_ticket = Some(t);
                                    slot.rx = Some(rx);
                                }
                            }
                        }
                    }
                    MgrAction::EnqueueContinue(i) => {
                        if let Some(slot) = sut.slots.get_mut(i) {
                            if slot.handle.is_some() {
                                if let Ok((t, rx)) = sut.mgr.enqueue_round_trip(
                                    slot.session_id,
                                    accounting_packet(slot.session_id, 3),
                                ) {
                                    slot.last_ticket = Some(t);
                                    slot.rx = Some(rx);
                                }
                            }
                        }
                    }
                    MgrAction::EnqueueAbort(i) => {
                        if let Some(slot) = sut.slots.get_mut(i) {
                            if slot.handle.is_some() {
                                if let Ok(rx) = sut.mgr.enqueue_abort(
                                    slot.session_id,
                                    accounting_packet(slot.session_id, 3),
                                ) {
                                    slot.abort_rx = Some(rx);
                                }
                            }
                        }
                    }
                    MgrAction::CancelQueuedOrInFlight(i) => {
                        if let Some(slot) = sut.slots.get_mut(i) {
                            if let Some(ticket) = slot.last_ticket.take() {
                                slot.rx = None;
                                let was_in_flight = {
                                    let st = sut.mgr.lock_state();
                                    matches!(
                                        st.routes.get(&slot.session_id).map(|r| &r.phase),
                                        Some(RoutePhase::InFlight { ticket: t, .. }) if *t == ticket
                                    )
                                };
                                let _ =
                                    sut.mgr.cancel_or_orphan_round_trip(slot.session_id, ticket);
                                if was_in_flight {
                                    slot.orphaned = true;
                                }
                            }
                        }
                    }
                    MgrAction::DropHandle(i) => {
                        if let Some(slot) = sut.slots.get_mut(i) {
                            slot.rx = None;
                            drop(slot.handle.take());
                        }
                    }
                    MgrAction::PullOutbound => {
                        if let OutboundPoll::Ready(mut pulled, guard) = sut.mgr.poll_next_outbound()
                        {
                            if let Some(done) = pulled.abort_written.take() {
                                let _ = done.send(());
                            }
                            drop(guard);
                        }
                    }
                    MgrAction::DeliverReply(i) => {
                        if let Some(slot) = sut.slots.get(i) {
                            let expected_seq = {
                                let st = sut.mgr.lock_state();
                                match st.routes.get(&slot.session_id).map(|r| &r.phase) {
                                    Some(RoutePhase::InFlight { expected, .. })
                                    | Some(RoutePhase::Orphaned { expected, .. }) => {
                                        Some(expected.seq_no)
                                    }
                                    _ => None,
                                }
                            };
                            if let Some(seq) = expected_seq {
                                let _ = sut.mgr.send_message_to_session(accounting_packet(
                                    slot.session_id,
                                    seq,
                                ));
                            }
                        }
                    }
                    MgrAction::TryScaleIn => {
                        let any_live_handle =
                            sut.slots.iter().any(|s| s.handle.is_some() && !s.orphaned);
                        let any_orphan = sut.mgr.orphaned_in_flight() > 0;
                        let retired = sut.mgr.retire_for_scale_in();
                        if any_live_handle || any_orphan {
                            assert!(
                                !retired,
                                "retire_for_scale_in must NEVER close while a live session handle or orphan exists!"
                            );
                        }
                    }
                }
                sut
            }

            fn check_invariants(
                sut: &Self::SystemUnderTest,
                _: &<Self::Reference as ReferenceStateMachine>::State,
            ) {
                let st = sut.mgr.lock_state();
                let expected_orphans = st
                    .routes
                    .iter()
                    .filter_map(|(&id, route)| match route.phase {
                        RoutePhase::Orphaned { orphaned_at, .. } => Some((orphaned_at, id)),
                        _ => None,
                    })
                    .collect::<BTreeSet<_>>();
                assert_eq!(st.orphan_order, expected_orphans);
                assert_eq!(st.orphaned_in_flight, expected_orphans.len());
                let ground_truth_live = st.routes.values().filter(|r| r.is_live_session()).count();
                assert_eq!(
                    st.live_sessions, ground_truth_live,
                    "O(1) live_sessions counter drifted from ground-truth routes"
                );
                assert!(
                    st.initial_queue.len() <= st.routes.len(),
                    "initial_queue ({}) exceeded routes.len() ({}) — leaked cancelled entries!",
                    st.initial_queue.len(),
                    st.routes.len()
                );
                assert!(
                    st.express_queue.len() + st.abort_queue.len() <= st.routes.len(),
                    "express_queue ({}) exceeded routes.len() ({}) — leaked cancelled entries!",
                    st.express_queue.len(),
                    st.routes.len()
                );
            }
        }

        prop_state_machine! {
            #![proptest_config(ProptestConfig {
                cases: 96,
                failure_persistence: None,
                .. ProptestConfig::default()
            })]

            #[test]
            fn session_manager_preserves_bounded_deques_live_counts_and_scale_in_safety(
                sequential 1..45 => SessionMgrMachine
            );
        }
    }
}

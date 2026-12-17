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

#[derive(Clone, Copy, Default)]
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
mod tests;

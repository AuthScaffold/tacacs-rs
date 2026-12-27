use std::error::Error;
use std::fmt;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use tacacsrs_logging::{FaultClassified as _, FaultCode};
use tacacsrs_protocol::enumerations::{TacacsMajorVersion, TacacsMinorVersion, TacacsType};
use tacacsrs_protocol::packet::{Packet, PacketTrait};
use tokio::sync::{Notify, oneshot};
use tokio::time::Instant;

use crate::PoolOptions;
use crate::congestion::CongestionController;
use crate::exchange_error::{PacketNotSent, copy_protocol_failure, protocol_reply_failure};
use crate::single_connect::SingleConnectionState;

use super::{SessionIdAllocator, SharedSession};

mod route_table;
use route_table::{MatchedReply, RouteChange, RoutePhase, RouteTable, Withdrawal};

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

struct WithdrawalResult {
    change: RouteChange,
    became_empty: bool,
    recheck_destination: bool,
}

/// A validated reply that the read loop hands to its waiting request.
pub(crate) enum PreparedDispatch {
    Timely {
        reply: ReplySender,
        packet: Packet,
    },
    Late {
        session_id: u32,
        timeout: Option<(ReplySender, crate::DeadlineElapsed)>,
    },
}

impl PreparedDispatch {
    /// Hands the packet to its waiting request without blocking.
    ///
    /// # Errors
    /// Returns [`PacketDispatchError::SessionClosed`] if the reply arrived too late
    /// or the caller stopped waiting before delivery.
    pub(crate) fn deliver(self) -> Result<(), PacketDispatchError> {
        match self {
            Self::Timely { reply, packet } => {
                let session_id = packet.header().session_id;
                reply
                    .send(Ok(packet))
                    .map_err(|_| PacketDispatchError::SessionClosed(session_id))
            }
            Self::Late {
                session_id,
                timeout,
            } => {
                if let Some((reply, elapsed)) = timeout {
                    let _ = reply.send(Err(elapsed.into()));
                }
                Err(PacketDispatchError::SessionClosed(session_id))
            }
        }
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
    table: RouteTable,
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
    fn idle(&self) -> bool {
        self.table.live_sessions == 0 && self.active_writes == 0
    }

    fn initial_window(&self) -> usize {
        if self.yielding_capacity {
            0
        } else {
            self.congestion.effective_window()
        }
    }

    fn orphan_saturated(&self) -> bool {
        self.table.orphaned_in_flight.saturating_mul(4)
            >= self.congestion.scheduling_window().saturating_mul(3).max(4)
    }

    fn orphan_rotation_deadline(&self, has_other_pooled_socket: bool) -> Option<Instant> {
        let max_new = self.congestion.scheduling_window();
        if !self.orphan_saturated()
            || (self.table.live_sessions > 0
                && !has_other_pooled_socket
                && self.table.orphaned_in_flight < max_new)
        {
            return None;
        }
        let (earliest, _) = self.table.orphan_order.first()?;
        earliest.checked_add(ORPHAN_ROTATION_DELAY)
    }

    fn load_and_window(&self) -> (usize, usize, usize) {
        let max_new = self
            .congestion
            .max_new_session_window()
            .min(self.pool_options.hard_in_flight_limit());
        let load = self.table.load();
        let effective_window = self.initial_window().min(max_new);
        let soft_pack =
            PoolOptions::soft_pack_limit(self.congestion.scheduling_window().min(max_new));
        (load, effective_window, soft_pack)
    }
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
            state: Mutex::new(ManagerState {
                yielding_capacity: false,
                retry_yield_after_prompt: false,
                window_confirmed,
                table: RouteTable::new(),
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
        #[cfg(test)]
        crate::model_check::wire::window(state.congestion.probe_rtt_deadline().is_some());
        if let Some(ref counters) = self.counters {
            counters.update_connection_wire_state(
                u64::try_from(state.table.wire_in_flight).unwrap_or(u64::MAX),
                u64::try_from(state.table.orphaned_in_flight).unwrap_or(u64::MAX),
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

    /// A pool failure or a published capability denial affects every turn.
    pub(crate) fn notify_pool_unavailable(&self) {
        if let Some(ref scheduler) = self.turn_scheduler {
            scheduler.wake_all_waiters();
        }
    }

    /// Reports whether a live session or pending ABORT remains on this connection.
    pub(crate) fn has_live_sessions(&self) -> bool {
        self.lock_state().table.live_sessions > 0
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

    /// Stop both admission and submission before releasing publication.
    /// The final route drain sends the driver and pool notifications together.
    pub(crate) fn begin_driver_close(&self) {
        let mut state = self.lock_state();
        self.can_accept_new_sessions.store(false, Ordering::Release);
        state.writer_closed = true;
    }

    /// Samples `(active_sessions, pending_wire_replies)` under a single lock.
    pub(crate) fn close_session_counts(&self) -> (usize, usize) {
        let state = self.lock_state();
        (state.table.live_sessions, state.table.wire_in_flight)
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
        self.lock_state().table.wire_in_flight
    }

    /// Unanswered packets on the wire whose callers already timed out or cancelled.
    #[cfg(test)]
    pub(crate) fn orphaned_in_flight(&self) -> usize {
        self.lock_state().table.orphaned_in_flight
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
        let ready_to_close = state.idle();
        drop(state);
        if ready_to_close {
            self.write_notify.notify_waiters();
            self.close_notify.notify_waiters();
        }
        self.notify_capacity_one();
    }

    /// Retires a connection upon peer-initiated EOF when no reply or active write is pending.
    pub(crate) fn retire_if_idle(&self) -> bool {
        let mut state = self.lock_state();
        if state.active_writes != 0 || !state.table.retireable() {
            return false;
        }
        drop(state.table.drain());
        self.can_accept_new_sessions.store(false, Ordering::Release);
        self.publish_wire_state(&state);
        drop(state);
        self.write_notify.notify_waiters();
        self.close_notify.notify_waiters();
        self.notify_capacity_one();
        true
    }

    /// A waiting destination owner can pause new sessions without retiring a live socket.
    pub(crate) fn yield_capacity(&self, paused: bool) -> bool {
        let mut state = self.lock_state();
        // A parked conversation cannot drain until the client responds.
        // Withholding its unused window would penalize both pools.
        if paused && state.table.answered_idle != 0 {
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

    pub(crate) fn has_parked_prompt(&self) -> bool {
        let parked = self.lock_state().table.parked_prompts != 0;
        // Orphan rotation stops new sessions but does not force a prompt to
        // close. Only a scheduled force-close guarantees permit release.
        parked
            && self
                .turn_scheduler
                .as_ref()
                .is_none_or(|owner| !owner.bounded_drain())
    }

    /// Retires a spillover connection for scale-in ONLY when zero live session handles
    /// (including idle `GETPASS` prompts), zero orphans, and zero active writes remain.
    pub(crate) fn retire_for_scale_in(&self) -> bool {
        let mut state = self.lock_state();
        if !state.idle() || state.table.wire_in_flight != 0 {
            return false;
        }
        drop(state.table.drain());
        self.can_accept_new_sessions.store(false, Ordering::Release);
        self.publish_wire_state(&state);
        drop(state);
        self.write_notify.notify_waiters();
        self.close_notify.notify_waiters();
        self.notify_capacity_one();
        true
    }

    fn insert_route(&self, state: &mut ManagerState) -> u32 {
        state
            .table
            .insert(self.session_id_allocator.reserve_generated())
    }

    fn enqueue<T>(
        &self,
        lane: OutboundLane,
        submit: impl FnOnce(&mut RouteTable) -> anyhow::Result<T>,
    ) -> anyhow::Result<T> {
        let mut state = self.lock_state();
        if state.writer_closed {
            return Err(PacketNotSent::new(
                FaultCode::ConnClosedMidFlight,
                "multiplexed TACACS+ writer is closed",
            )
            .into());
        }
        let result = submit(&mut state.table)?;
        let recheck_destination =
            lane == OutboundLane::Express && std::mem::take(&mut state.retry_yield_after_prompt);
        drop(state);
        if recheck_destination {
            if let Some(scheduler) = &self.turn_scheduler {
                scheduler.notify_socket_idle();
            }
        }
        self.write_notify.notify_one();
        Ok(result)
    }

    #[cfg(test)]
    pub(crate) fn enqueue_round_trip(
        &self,
        session_id: u32,
        packet: Packet,
    ) -> anyhow::Result<(u64, ReplyReceiver)> {
        self.enqueue_round_trip_until(session_id, packet, None)
    }

    /// Enqueues a packet with the same absolute deadline used by its caller.
    pub(crate) fn enqueue_round_trip_until(
        &self,
        session_id: u32,
        packet: Packet,
        deadline: Option<crate::ExchangeDeadline>,
    ) -> anyhow::Result<(u64, ReplyReceiver)> {
        let expected = ExpectedResponseHeader::for_request(&packet);
        let lane = if packet.header().seq_no >= 3 {
            OutboundLane::Express
        } else {
            OutboundLane::Initial
        };
        let (reply, receiver) = oneshot::channel();
        let ticket = self.enqueue(lane, |table| {
            table.enqueue(session_id, lane, expected, packet, reply, deadline)
        })?;
        Ok((ticket, receiver))
    }

    /// Enqueues an authentication `ABORT` packet on the express lane.
    pub(crate) fn enqueue_abort(
        &self,
        session_id: u32,
        packet: Packet,
    ) -> anyhow::Result<oneshot::Receiver<()>> {
        let (abort_written, receiver) = oneshot::channel();
        self.enqueue(OutboundLane::Express, |table| {
            table.enqueue_abort(session_id, packet, abort_written)
        })?;
        Ok(receiver)
    }

    /// Cancels an unsent request (`returns true` -> `PacketNotSent`) or transitions an
    /// already-transmitted request to `Orphaned` (`returns false` -> `OutcomeUnknown`),
    /// strictly retaining its wire in-flight slot and session ID until the late reply arrives
    /// or the socket closes.
    pub(crate) fn cancel_or_orphan_round_trip(&self, session_id: u32, ticket: u64) -> bool {
        matches!(
            self.withdraw(session_id, Withdrawal::CancelTicket(ticket)),
            Some(WithdrawalResult {
                change: RouteChange::Unsent,
                ..
            })
        )
    }

    fn withdraw(&self, session_id: u32, reason: Withdrawal) -> Option<WithdrawalResult> {
        let mut state = self.lock_state();
        let change = state.table.withdraw(session_id, reason)?;
        let recheck_destination = matches!(change, RouteChange::IdleRemoved { answered: true })
            && std::mem::take(&mut state.retry_yield_after_prompt);
        let became_empty = matches!(reason, Withdrawal::CloseSession) && state.idle();
        let orphaned = matches!(change, RouteChange::Orphaned);
        let notify_write = orphaned && !state.table.queues.initial.is_empty();
        let notify_cap = match change {
            RouteChange::Orphaned => {
                #[cfg(test)]
                crate::model_check::wire::orphan(
                    std::ptr::from_ref(self).addr(),
                    session_id,
                    state.table.wire_in_flight,
                );
                self.publish_wire_state(&state);
                let (load, window, _) = state.load_and_window();
                load < window
            }
            RouteChange::Unsent | RouteChange::IdleRemoved { .. } => true,
            RouteChange::Retained => false,
        };
        drop(state);

        if notify_write {
            self.write_notify.notify_one();
        }
        if notify_cap {
            self.notify_capacity_one();
        }
        if orphaned || became_empty {
            self.close_notify.notify_waiters();
        }
        Some(WithdrawalResult {
            change,
            became_empty,
            recheck_destination,
        })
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
        state
            .table
            .arm_reply(session_id, expected, reply, state.delivered_total)?;
        self.publish_wire_state(state);
        drop(guard);
        Ok(receiver)
    }

    /// Polls for the next outbound packet permitted by the connection's wire window.
    ///
    /// The oldest eligible ticket wins. Continuations may use reserved credits
    /// when initial packets are blocked. An abort needs no reply credit.
    pub(crate) fn poll_next_outbound(&self) -> OutboundPoll<'_> {
        #[cfg(test)]
        crate::model_check::wire::step("writer");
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
        if let Some((session_id, pulled)) =
            state
                .table
                .pull(effective_wire_limit, hard_limit, state.delivered_total)
        {
            state.active_writes += 1;
            let is_abort = pulled.abort_written.is_some();
            if !is_abort {
                #[cfg(test)]
                crate::model_check::wire::claim(
                    std::ptr::from_ref(self).addr(),
                    &pulled.packet,
                    effective_wire_limit,
                    hard_limit,
                    state.table.wire_in_flight,
                );
                self.publish_wire_state(state);
            }
            outbound = OutboundPoll::Ready(pulled, ActiveWriteGuard(self, session_id, is_abort));
        }

        if state.idle()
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
            state.table.finish_write(session_id, is_abort);
            state.idle()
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
        self.notify_capacity_one();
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

            {
                let mut wire = self.lock_state();
                wire.window_confirmed = server_supports_single_connection;
                if let Some(counters) = &self.counters {
                    counters
                        .single_connect(server_supports_single_connection, wire.initial_window());
                }
            }
            crate::telemetry::log_single_connect_negotiated(
                self.endpoint_identity.as_deref(),
                self.counters.as_ref(),
                server_supports_single_connection,
            );
            self.notify_capacity_one();
            if server_supports_single_connection {
                if let Some(scheduler) = &self.turn_scheduler {
                    scheduler.notify_socket_idle();
                }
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
                    if !state.table.routes.is_empty() {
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
        let Some(WithdrawalResult {
            became_empty,
            recheck_destination,
            ..
        }) = self.withdraw(session_id, Withdrawal::CloseSession)
        else {
            return;
        };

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
        self.notify_capacity_one();
        true
    }

    pub(crate) fn notify_pool_changed(&self) {
        self.close_notify.notify_waiters();
    }

    /// Bounds orphan retention when no live conversations remain or orphans exhaust
    /// the new-session window. Silence alone must not terminate an idle login prompt.
    fn orphan_wedge_deadline(&self) -> Option<Instant> {
        let state = self.lock_state();
        if state.table.orphaned_in_flight == 0
            || (state.table.live_sessions > 0
                && state.table.orphaned_in_flight < state.congestion.scheduling_window())
        {
            return None;
        }
        let &(earliest_orphan, _) = state.table.orphan_order.first()?;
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
                if state.idle()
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
            #[cfg(test)]
            crate::model_check::wire::close(
                std::ptr::from_ref(self).addr(),
                state.table.wire_in_flight,
            );
            let routes = state.table.drain();
            self.publish_wire_state(&state);
            routes
        };
        let session_count = routes.len();
        for (id, route) in routes {
            match route.phase {
                RoutePhase::Expired { reply, elapsed, .. } => {
                    let _ =
                        reply.send(Err(
                            PacketNotSent::from_source(elapsed.fault_code(), elapsed).into()
                        ));
                }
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
        // Draining one driver's routes does not imply loss of the pool.
        self.notify_capacity_one();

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
        let now = Instant::now();
        let should_signal_close;
        let mut recheck_destination = false;
        let first_prompt;
        let dispatch = {
            let mut guard = self.lock_state();
            let state = &mut *guard;
            let previous_prompts = state.table.parked_prompts;
            let matched = state.table.match_reply(&packet, now)?;
            #[cfg(test)]
            let observation = (
                packet.header().session_id,
                packet.header().seq_no,
                state.congestion.scheduling_window(),
            );
            first_prompt = previous_prompts == 0 && state.table.parked_prompts != 0;
            state.delivered_total = state.delivered_total.wrapping_add(1);
            state.last_reply_at = Some(now);
            let reply = match matched {
                MatchedReply::Waiting {
                    sent_at,
                    in_flight_at_send,
                    delivered_at_send,
                    closed_session,
                    reply,
                } => {
                    if state.yielding_capacity && first_prompt {
                        state.yielding_capacity = false;
                        state.retry_yield_after_prompt = true;
                        recheck_destination = true;
                    }
                    let completed_in_rtt = state.delivered_total.saturating_sub(delivered_at_send);
                    let previous_window = state.congestion.scheduling_window();
                    state.congestion.on_reply(
                        now,
                        now.saturating_duration_since(sent_at),
                        in_flight_at_send,
                        completed_in_rtt,
                    );
                    if state.table.orphaned_in_flight > 0
                        && state.congestion.scheduling_window() < previous_window
                    {
                        self.close_notify.notify_waiters();
                    }
                    should_signal_close = closed_session && state.idle();
                    PreparedDispatch::Timely { reply, packet }
                }
                MatchedReply::Late { sent_at, timeout } => {
                    state
                        .congestion
                        .record_late_orphan_rtt(now.saturating_duration_since(sent_at));
                    should_signal_close = state.idle();
                    PreparedDispatch::Late {
                        session_id: packet.header().session_id,
                        timeout,
                    }
                }
            };
            #[cfg(test)]
            crate::model_check::wire::reply(
                std::ptr::from_ref(self).addr(),
                observation.0,
                observation.1,
                state.table.wire_in_flight,
                observation.2,
                state.congestion.scheduling_window(),
            );
            self.publish_wire_state(state);
            reply
        };

        self.write_notify.notify_one();
        self.notify_capacity_one();
        if first_prompt {
            if let Some(scheduler) = &self.turn_scheduler {
                scheduler.notify_prompt_pinned();
            }
        }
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

        Ok(dispatch)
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

use std::collections::HashMap;
use std::error::Error;
use std::fmt;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use tacacsrs_logging::FaultCode;
use tacacsrs_protocol::enumerations::{TacacsMajorVersion, TacacsMinorVersion, TacacsType};
use tacacsrs_protocol::packet::{Packet, PacketTrait};
use tokio::sync::{Notify, mpsc, oneshot};

use crate::exchange_error::{PacketNotSent, copy_protocol_failure, protocol_reply_failure};
use crate::single_connect::SingleConnectionState;

use super::{ReservedSessionId, SessionIdAllocator, SharedSession};

/// Outbound packet queue depth for one multiplexed connection.
///
/// This matches the local agent's default concurrent request limit, so a full
/// queue reflects real admission pressure instead of an unrelated bound.
const CONNECTION_QUEUE_CAPACITY: usize = 64;

/// The reply side of one outstanding request.
type ReplySender = oneshot::Sender<anyhow::Result<Packet>>;

/// The receiving side of one armed reply slot.
pub(crate) type ReplyReceiver = oneshot::Receiver<anyhow::Result<Packet>>;

#[derive(Debug)]
pub(crate) struct OutboundPacket {
    pub(crate) packet: Packet,
    pub(crate) abort_written: Option<oneshot::Sender<()>>,
}

#[derive(Debug)]
struct SessionRoute {
    /// The slot for the reply to the one outstanding request, if any.
    pending: Option<PendingReply>,
    /// Whether the session has received at least one reply.
    answered: bool,
    abort_in_progress: bool,
    _reservation: ReservedSessionId,
}

impl SessionRoute {
    const fn is_idle(&self) -> bool {
        self.pending.is_none() && self.answered && !self.abort_in_progress
    }
}

#[derive(Debug)]
struct PendingReply {
    expected: ExpectedResponseHeader,
    reply: ReplySender,
}

/// A validated reply that the read loop hands to its waiting request.
pub(crate) struct PreparedDispatch {
    reply: ReplySender,
    packet: Packet,
}

impl PreparedDispatch {
    /// Hands the packet to its waiting request without blocking.
    ///
    /// # Errors
    /// Returns [`PacketDispatchError::SessionClosed`] when the request stopped
    /// waiting, for example after its caller cancelled it.
    pub(crate) fn deliver(self) -> Result<(), PacketDispatchError> {
        let session_id = self.packet.header().session_id;
        self.reply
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
pub(crate) struct SessionManager {
    routes: Mutex<HashMap<u32, SessionRoute>>,
    outbound: mpsc::Sender<OutboundPacket>,
    receiver: Mutex<Option<mpsc::Receiver<OutboundPacket>>>,
    session_id_allocator: Arc<SessionIdAllocator>,

    can_accept_new_sessions: AtomicBool,

    /// Tracks whether the server supports single-connection mode.
    /// This state is `Initial` until the first session starts.
    single_connection_state: Mutex<SingleConnectionState>,

    /// One-shot capability publication settled on the first validated reply.
    publication: Mutex<Option<crate::single_connect::FirstReplyPublication>>,

    /// Notifies waiters when they must close the connection.
    /// Closure follows retirement or unsupported single-connect mode once all sessions finish.
    close_notify: Notify,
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
        Self::build(initial_state, None, None, None)
    }

    pub(crate) fn with_publication(
        publication: crate::single_connect::FirstReplyPublication,
        endpoint_identity: Option<Arc<tacacsrs_logging::EndpointLogIdentity>>,
        counters: Option<crate::ServerCounters>,
    ) -> Self {
        Self::build(SingleConnectionState::Initial, Some(publication), endpoint_identity, counters)
    }

    fn build(
        initial_state: SingleConnectionState,
        publication: Option<crate::single_connect::FirstReplyPublication>,
        endpoint_identity: Option<Arc<tacacsrs_logging::EndpointLogIdentity>>,
        counters: Option<crate::ServerCounters>,
    ) -> Self {
        let (outbound, receiver) = mpsc::channel(CONNECTION_QUEUE_CAPACITY);

        Self {
            routes: HashMap::new().into(),
            outbound,
            receiver: Some(receiver).into(),
            session_id_allocator: SessionIdAllocator::new(),
            can_accept_new_sessions: AtomicBool::new(true),
            single_connection_state: initial_state.into(),
            publication: Mutex::new(publication),
            close_notify: Notify::new(),
            sessions_served: AtomicU64::new(0),
            late_replies_ignored: AtomicU64::new(0),
            negotiation_aborted: AtomicBool::new(false),
            endpoint_identity,
            counters,
        }
    }

    /// Samples `(active_sessions, pending_replies)` under a single route lock.
    pub(crate) fn close_session_counts(&self) -> (usize, usize) {
        let routes = self.routes();
        let active = routes.len();
        let pending = routes
            .values()
            .filter(|route| route.pending.is_some())
            .count();
        (active, pending)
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

    fn routes(&self) -> std::sync::MutexGuard<'_, HashMap<u32, SessionRoute>> {
        self.routes.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn connection_state(&self) -> std::sync::MutexGuard<'_, SingleConnectionState> {
        self.single_connection_state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    pub(crate) fn disable_new_sessions(&self) {
        let routes = self.routes();
        self.can_accept_new_sessions.store(false, Ordering::Release);
        if routes.is_empty() {
            self.close_notify.notify_waiters();
        }
    }

    /// Retires an idle connection without racing new session creation.
    pub(crate) fn retire_if_idle(&self) -> bool {
        let mut routes = self.routes();
        let all_idle = routes.values().all(SessionRoute::is_idle);
        if !all_idle {
            return false;
        }
        routes.clear();
        self.can_accept_new_sessions.store(false, Ordering::Release);
        self.close_notify.notify_waiters();
        true
    }

    fn insert_route(&self, routes: &mut HashMap<u32, SessionRoute>) -> u32 {
        let reservation = self.session_id_allocator.reserve_generated();
        let session_id = reservation.get();
        routes.insert(
            session_id,
            SessionRoute {
                pending: None,
                answered: false,
                abort_in_progress: false,
                _reservation: reservation,
            },
        );
        session_id
    }

    /// Arms the reply slot for the next request of one session.
    ///
    /// A session has at most one outstanding request, so a session holds at
    /// most one slot. A slot whose waiter was cancelled can be replaced.
    ///
    /// # Errors
    /// Returns an error if the session has no route or already waits for a reply.
    pub(crate) fn arm_reply(
        &self,
        session_id: u32,
        expected: ExpectedResponseHeader,
    ) -> anyhow::Result<ReplyReceiver> {
        let mut routes = self.routes();
        let route = Self::route_for_send(&mut routes, session_id)?;
        let (reply, receiver) = oneshot::channel();
        route.pending = Some(PendingReply { expected, reply });
        Ok(receiver)
    }

    pub(crate) fn begin_abort(&self, session_id: u32) -> anyhow::Result<()> {
        let mut routes = self.routes();
        let route = Self::route_for_send(&mut routes, session_id)?;
        route.abort_in_progress = true;
        Ok(())
    }

    fn route_for_send(
        routes: &mut HashMap<u32, SessionRoute>,
        session_id: u32,
    ) -> anyhow::Result<&mut SessionRoute> {
        let route = routes.get_mut(&session_id).ok_or_else(|| {
            PacketNotSent::new(
                FaultCode::ConnClosedMidFlight,
                "multiplexed TACACS+ session route is closed",
            )
        })?;
        if route.abort_in_progress
            || route
                .pending
                .as_ref()
                .is_some_and(|pending| !pending.reply.is_closed())
        {
            return Err(PacketNotSent::new(
                FaultCode::InvalidClientRequest,
                "multiplexed TACACS+ session already has an outstanding request",
            )
            .into());
        }
        Ok(route)
    }

    pub(crate) fn can_create_sessions(&self) -> bool {
        if !self.can_accept_new_sessions.load(Ordering::Acquire) {
            return false;
        }

        // Check the single-connection state.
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

    /// Sets the single-connection state from the server response.
    ///
    /// Call this function when a packet arrives from the server.
    ///
    /// ## State transition rules
    ///
    /// - `Negotiating` → `Supported` or `NotSupported` (based on flag)
    /// - `Supported` → (terminal for this connection)
    /// - `NotSupported` → (terminal, no transitions allowed)
    /// - `Initial` → (ignored, must go through `Negotiating` first)
    ///
    /// ```text
    /// [Initial]
    ///     |
    ///     | try_begin_session
    ///     v
    /// [Negotiating]
    ///     |
    ///     +-- server flag set ----> [Supported]
    ///     |
    ///     +-- server flag absent -> [NotSupported]
    ///
    /// [Supported] and [NotSupported] are terminal for this connection.
    /// ```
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
        }
    }

    /// Checks session creation and starts negotiation in one atomic operation.
    ///
    /// This prevents concurrent tasks from passing the session check before the
    /// state changes to `Negotiating`.
    ///
    /// Returns `Ok(())` if a session can be created.
    fn try_begin_session(&self) -> anyhow::Result<()> {
        // First, check whether the connection accepts new sessions.
        if !self.can_accept_new_sessions.load(Ordering::Acquire) {
            return Err(
                FaultCode::ConnClosedMidFlight.error("Connection is not accepting new sessions")
            );
        }

        // Check and change the state while holding one lock.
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

    /// Returns `true` if the server does not support single-connection mode.
    ///
    /// Close the connection after the current session completes when this
    /// function returns `true`.
    #[cfg(test)]
    pub(crate) fn should_close_after_session(&self) -> bool {
        *self.connection_state() == SingleConnectionState::NotSupported
    }

    /// # Errors
    /// Returns an error if the connection is not accepting new sessions.
    pub(crate) fn create_session(self: &Arc<Self>) -> anyhow::Result<SharedSession> {
        // Check session creation and start negotiation in one atomic operation.
        let mut routes = self.routes();
        self.try_begin_session()?;
        let session_id = self.insert_route(&mut routes);
        drop(routes);
        self.sessions_served.fetch_add(1, Ordering::Relaxed);

        if tracing::enabled!(tracing::Level::TRACE) {
            let correlation = tacacsrs_protocol::header::wire_correlation(session_id);
            tracing::trace!(session_id = %correlation, "Created multiplexed TACACS+ session");
        }

        Ok(SharedSession::new(session_id, self.outbound.clone(), Arc::clone(self)))
    }

    pub(crate) fn remove_session(&self, session_id: u32) {
        let mut routes = self.routes();
        if routes.remove(&session_id).is_some() {
            if tracing::enabled!(tracing::Level::TRACE) {
                let correlation = tacacsrs_protocol::header::wire_correlation(session_id);
                tracing::trace!(session_id = %correlation, "Removed multiplexed TACACS+ session");
            }

            // Check whether to signal connection closure. Hold the registry lock
            // during this check. This prevents creation of a session between the
            // empty-registry check and the close signal.
            if routes.is_empty() {
                let state = *self.connection_state();
                if state == SingleConnectionState::Negotiating {
                    self.negotiation_aborted.store(true, Ordering::Release);
                    self.can_accept_new_sessions.store(false, Ordering::Release);
                    drop(routes);
                    drop(self.take_publication());
                    self.close_notify.notify_waiters();
                    return;
                }
                let should_close = !self.can_accept_new_sessions.load(Ordering::Acquire)
                    || state == SingleConnectionState::NotSupported;
                drop(routes);

                if should_close {
                    tracing::debug!(
                        "Last session completed on draining TACACS+ connection; signaling closure"
                    );
                    self.close_notify.notify_waiters();
                }
            }
        }
    }

    /// Waits until the connection must close.
    ///
    /// Returns after all sessions finish on a retired or unsupported connection.
    pub(crate) async fn wait_for_close(&self) {
        loop {
            let notified = self.close_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            {
                let routes = self.routes();
                if routes.is_empty()
                    && (!self.can_accept_new_sessions.load(Ordering::Acquire)
                        || *self.connection_state() == SingleConnectionState::NotSupported)
                {
                    return;
                }
            }
            notified.await;
        }
    }

    pub(crate) fn take_receiver(&self) -> Option<mpsc::Receiver<OutboundPacket>> {
        self.receiver
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
    }

    /// Closes all sessions after the driver publishes any terminal failure.
    ///
    /// A routable protocol failure reaches only the affected session. An
    /// unrouteable protocol failure reaches all sessions. Other failures close
    /// their reply slots without a protocol error.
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
        let routes = std::mem::take(&mut *self.routes());
        let session_count = routes.len();
        for (id, route) in routes {
            let error = protocol
                .filter(|(target, _)| target.is_none_or(|target| id == target))
                .and_then(|(_, source)| copy_protocol_failure(source));
            if let (Some(pending), Some(error)) = (route.pending, error) {
                let _ = pending.reply.send(Err(error));
            }
        }

        tracing::debug!(
            closed_sessions = session_count,
            "Closed remaining sessions in multiplexed session registry"
        );
    }

    /// Matches a reply to its waiting request and validates its header.
    ///
    /// The routes lock is released before the caller delivers the reply.
    ///
    /// # Errors
    /// Returns an error when the session is unknown, has no outstanding
    /// request, or the reply header does not match the request.
    pub(crate) fn prepare_dispatch(
        &self,
        packet: Packet,
    ) -> Result<PreparedDispatch, PacketDispatchError> {
        let session_id = packet.header().session_id;
        let mut routes = self.routes();
        let route = routes
            .get_mut(&session_id)
            .ok_or(PacketDispatchError::UnknownSession(session_id))?;
        let pending = route
            .pending
            .take()
            .ok_or(PacketDispatchError::Unsolicited(session_id))?;
        if let Err(source) = pending.expected.validate(&packet) {
            route.pending = Some(pending);
            return Err(PacketDispatchError::ProtocolViolation { session_id, source });
        }
        route.answered = true;
        Ok(PreparedDispatch {
            reply: pending.reply,
            packet,
        })
    }

    /// Dispatches one reply as the read loop does.
    ///
    /// # Errors
    /// Returns the dispatch or delivery error for the reply.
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

        let session_id = session_manager.insert_route(&mut session_manager.routes());

        assert_ne!(session_id, 0);
    }

    #[tokio::test]
    async fn test_insert_route_generates_unique_session_ids() {
        let session_manager = SessionManager::new();

        let session_id = session_manager.insert_route(&mut session_manager.routes());
        let session_id2 = session_manager.insert_route(&mut session_manager.routes());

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
            let channels = session_manager.routes();
            channels.contains_key(&session_id)
        };
        assert!(contains_session);

        // Complete the session to remove it from the registry.
        session.complete();

        // Make sure that the registry no longer contains the session.
        let contains_session = {
            let channels = session_manager.routes();
            channels.contains_key(&session_id)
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

        assert!(!session_manager.routes().contains_key(&session_id));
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
        assert!(session_manager.routes().contains_key(&session_id));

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
            let session_count = session_manager.routes().len();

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
        let session_count = session_manager.routes().len();
        assert_eq!(session_count, 1, "session2 must remain in the registry");
    }
}

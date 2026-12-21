//! Multiplexed TACACS+ packet connection runtime.
//!
//! This module drives a confirmed single-connection transport and manages the
//! lifecycle of multiple TACACS+ sessions over it.
//!
//! An idle peer can close a connection between packets. The runtime retires that connection without a shutdown error. EOF during an active session or a partial packet remains an error.
//!
//! # Architecture
//!
//! The connection handler separates these functions:
//! - **Transport**: The underlying TCP or TLS connection. See
//!   [`transport`](crate::transport).
//! - **Session management**: This module creates and tracks sessions.
//! - **Packet I/O**: [`PacketReader`] and [`PacketWriter`] read and write packets.
//!
//! This module is crate-private. External callers must create
//! [`TacacsClient`](crate::TacacsClient) and run higher-level
//! flows over the returned session object.

use std::sync::{Arc, OnceLock, Weak};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use tacacsrs_logging::{FaultCode, ResultFaultExt};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncWrite, BufReader};
use tokio::sync::oneshot;
use tacacsrs_secrets::SecretBytes;
use crate::PoolOptions;
use crate::connection::failure::ConnectionFailure;
use crate::connection::task::DriverTask;

use crate::codec::{PacketReadResult, PacketReader, PacketWriter};
use crate::exchange_error::{ProtocolFailure, protocol_frame_failure};

mod write_loop;

use crate::single_connect::{SingleConnectFlag, SingleConnectionState};
use crate::session::{PacketDispatchError, SessionManager, SharedSession};
use crate::transport::{BoxedTransport, Transport};

pub(crate) use self::write_loop::CLEAN_WRITER_SHUTDOWN_TIMEOUT;
use self::write_loop::run_write_loop;

/// A multiplexed TACACS+ connection runtime.
///
/// `MultiplexedConnection` manages many TACACS+ sessions over one connection.
/// It handles:
///
/// - Concurrent packet reading and writing
/// - Session creation and management
/// - Single-connect mode negotiation
/// - Connection shutdown coordination
///
/// Wrap the connection in an `Arc` to share it across tasks.
pub(crate) struct MultiplexedConnection {
    session_manager: Arc<SessionManager>,
    runtime: Arc<ConnectionRuntime>,
    created_at: tokio::time::Instant,
    driver: OnceLock<DriverTask>,
    driver_exited: AtomicBool,
    driver_exited_notify: tokio::sync::Notify,
    transport_origin: crate::TransportOrigin,
    cache_eviction: Option<(
        Weak<crate::single_connect::SharedConnectionCache>,
        Weak<crate::single_connect::NegotiationState>,
    )>,
}

struct ConnectionRuntime {
    session_manager: Arc<SessionManager>,
    packet_reader: PacketReader,
    packet_writer: PacketWriter,
    negotiate_single_connect: bool,
    abrupt_close: AtomicBool,
    endpoint_identity: Option<Arc<tacacsrs_logging::EndpointLogIdentity>>,
    pooled_permit: OnceLock<Weak<crate::scheduler::ConnectionSlotPermit>>,
}

struct DriverQueue {
    sessions: Arc<SessionManager>,
    abort_written: Option<oneshot::Sender<()>>,
    started_at: Option<tokio::time::Instant>,
    endpoint_identity: Option<Arc<tacacsrs_logging::EndpointLogIdentity>>,
    counters: Option<crate::ServerCounters>,
}

impl DriverQueue {
    fn new(sessions: &Arc<SessionManager>) -> anyhow::Result<Self> {
        sessions.claim_driver()?;
        Ok(Self {
            sessions: Arc::clone(sessions),
            abort_written: None,
            started_at: None,
            endpoint_identity: None,
            counters: None,
        })
    }

    fn arm_close_telemetry(
        &mut self,
        started_at: tokio::time::Instant,
        endpoint_identity: Option<Arc<tacacsrs_logging::EndpointLogIdentity>>,
        counters: Option<crate::ServerCounters>,
    ) {
        self.started_at = Some(started_at);
        self.endpoint_identity = endpoint_identity;
        self.counters = counters;
    }

    fn finish_and_log(
        &mut self,
        clean_reason: Option<crate::telemetry::MultiplexedCloseReason>,
        error: Option<&anyhow::Error>,
    ) {
        let age = self
            .started_at
            .take()
            .map_or(std::time::Duration::ZERO, |started| started.elapsed());
        let (active_sessions, pending_replies) = self.sessions.close_session_counts();
        let single_connect = match self.sessions.single_connection_state() {
            SingleConnectionState::Supported => Some("supported"),
            SingleConnectionState::NotSupported => Some("not_supported"),
            SingleConnectionState::Initial | SingleConnectionState::Negotiating => None,
        };
        let metrics = crate::telemetry::MultiplexedCloseMetrics {
            single_connect,
            active_sessions,
            pending_replies,
            late_replies_ignored: self.sessions.late_replies_ignored(),
            sessions_served: self.sessions.sessions_served(),
            age,
        };
        crate::telemetry::log_multiplexed_closed(
            self.endpoint_identity.as_deref(),
            self.counters.as_ref(),
            metrics,
            clean_reason,
            error,
        );
        self.close(error);
    }

    fn close(&mut self, error: Option<&anyhow::Error>) {
        self.sessions.begin_driver_close();
        drop(self.abort_written.take());
        drop(self.sessions.take_publication());
        self.sessions.close_all_sessions_with_error(error);
    }
}

impl Drop for DriverQueue {
    fn drop(&mut self) {
        if let Some(started_at) = self.started_at.take() {
            let (active_sessions, pending_replies) = self.sessions.close_session_counts();
            let single_connect = match self.sessions.single_connection_state() {
                SingleConnectionState::Supported => Some("supported"),
                SingleConnectionState::NotSupported => Some("not_supported"),
                SingleConnectionState::Initial | SingleConnectionState::Negotiating => None,
            };
            let metrics = crate::telemetry::MultiplexedCloseMetrics {
                single_connect,
                active_sessions,
                pending_replies,
                late_replies_ignored: self.sessions.late_replies_ignored(),
                sessions_served: self.sessions.sessions_served(),
                age: started_at.elapsed(),
            };
            crate::telemetry::log_multiplexed_closed(
                self.endpoint_identity.as_deref(),
                self.counters.as_ref(),
                metrics,
                Some(crate::telemetry::MultiplexedCloseReason::ForceAborted),
                None,
            );
        }
        if !self.sessions.is_writer_closed() {
            self.close(None);
        }
    }
}

impl MultiplexedConnection {
    #[cfg(test)]
    pub(crate) fn start_probe_for_test(&self) {
        self.session_manager.start_probe_for_test();
    }

    #[cfg(test)]
    #[must_use]
    pub(crate) fn new(obfuscation_key: Option<&[u8]>) -> Self {
        Self::with_manager(
            Arc::new(SessionManager::new()),
            None,
            obfuscation_key.map(|key| SecretBytes::new(key.to_vec())),
            crate::PacketBodyLimit::default(),
            None,
            false,
            None,
        )
    }

    /// Creates a connection that negotiates single-connection support on its first reply.
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new_negotiating(
        endpoint_identity: Option<Arc<tacacsrs_logging::EndpointLogIdentity>>,
        obfuscation_key: Option<SecretBytes>,
        max_body_length: crate::PacketBodyLimit,
        counters: Option<crate::ServerCounters>,
        publication: crate::single_connect::FirstReplyPublication,
        shared_connection: Weak<crate::single_connect::SharedConnectionCache>,
        negotiation_state: Weak<crate::single_connect::NegotiationState>,
        transport_origin: crate::TransportOrigin,
        pool_options: PoolOptions,
        orphan_wedge_timeout: Duration,
        turn_scheduler: Option<Arc<crate::scheduler::TurnScheduler>>,
    ) -> Self {
        let mut connection = Self::with_manager(
            Arc::new(SessionManager::with_publication(
                publication,
                endpoint_identity.clone(),
                counters.clone(),
                pool_options,
                orphan_wedge_timeout,
                turn_scheduler,
            )),
            endpoint_identity,
            obfuscation_key,
            max_body_length,
            counters,
            true,
            Some((shared_connection, negotiation_state)),
        );
        connection.transport_origin = transport_origin;
        connection
    }

    /// Creates an additional pooled multiplexed connection once single-connect support is known.
    ///
    /// Per RFC 8907 §4.3, each TCP connection negotiates `TAC_PLUS_SINGLE_CONNECT_FLAG`
    /// independently on its own first packet and first reply.
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new_scale_out(
        endpoint_identity: Option<Arc<tacacsrs_logging::EndpointLogIdentity>>,
        obfuscation_key: Option<SecretBytes>,
        max_body_length: crate::PacketBodyLimit,
        counters: Option<crate::ServerCounters>,
        shared_connection: Weak<crate::single_connect::SharedConnectionCache>,
        negotiation_state: Weak<crate::single_connect::NegotiationState>,
        transport_origin: crate::TransportOrigin,
        pool_options: PoolOptions,
        orphan_wedge_timeout: Duration,
        turn_scheduler: Option<Arc<crate::scheduler::TurnScheduler>>,
    ) -> Self {
        let mut connection = Self::with_manager(
            Arc::new(SessionManager::new_pooled(
                SingleConnectionState::Initial,
                endpoint_identity.clone(),
                counters.clone(),
                pool_options,
                orphan_wedge_timeout,
                turn_scheduler,
            )),
            endpoint_identity,
            obfuscation_key,
            max_body_length,
            counters,
            true,
            Some((shared_connection, negotiation_state)),
        );
        connection.transport_origin = transport_origin;
        connection
    }

    /// Creates a connection whose single-connect support has already been confirmed.
    #[cfg(test)]
    #[must_use]
    pub(crate) fn new_single_connect_confirmed(
        obfuscation_key: Option<SecretBytes>,
        counters: Option<crate::ServerCounters>,
    ) -> Self {
        Self::with_manager(
            Arc::new(SessionManager::with_state(SingleConnectionState::Supported)),
            None,
            obfuscation_key,
            crate::PacketBodyLimit::default(),
            counters,
            false,
            None,
        )
    }

    fn with_manager(
        session_manager: Arc<SessionManager>,
        endpoint_identity: Option<Arc<tacacsrs_logging::EndpointLogIdentity>>,
        obfuscation_key: Option<SecretBytes>,
        max_body_length: crate::PacketBodyLimit,
        counters: Option<crate::ServerCounters>,
        negotiate_single_connect: bool,
        cache_eviction: Option<(
            Weak<crate::single_connect::SharedConnectionCache>,
            Weak<crate::single_connect::NegotiationState>,
        )>,
    ) -> Self {
        Self {
            runtime: Arc::new(ConnectionRuntime {
                session_manager: Arc::clone(&session_manager),
                packet_reader: PacketReader::new(obfuscation_key.clone())
                    .with_max_body_length(max_body_length)
                    .with_counters(counters.clone())
                    .with_endpoint_identity(endpoint_identity.clone()),
                packet_writer: PacketWriter::new(obfuscation_key).with_counters(counters),
                negotiate_single_connect,
                abrupt_close: AtomicBool::new(false),
                endpoint_identity,
                pooled_permit: OnceLock::new(),
            }),
            session_manager,
            created_at: tokio::time::Instant::now(),
            driver: OnceLock::new(),
            driver_exited: AtomicBool::new(false),
            driver_exited_notify: tokio::sync::Notify::new(),
            transport_origin: crate::TransportOrigin::fixed(None),
            cache_eviction,
        }
    }

    pub(crate) fn run(self: &Arc<Self>, transport: BoxedTransport) {
        if let Some(permit) = transport
            .control()
            .and_then(|control| control.upgrade()?.pooled_permit())
        {
            let _ = self.runtime.pooled_permit.set(permit);
        }
        let (reader, writer) = transport.split();
        self.run_with_halves(reader, writer);
    }

    pub(crate) fn run_with_halves<R, W>(self: &Arc<Self>, reader: R, writer: W)
    where
        R: AsyncRead + Unpin + Send + 'static,
        W: AsyncWrite + Unpin + Send + 'static,
    {
        let runtime = Arc::clone(&self.runtime);
        let owner = Arc::downgrade(self);
        let exit_owner = Arc::downgrade(self);
        self.driver.get_or_init(|| {
            let queue = DriverQueue::new(&self.session_manager);
            DriverTask::spawn(async move {
                let res = runtime
                    .handle_connection_with_halves(reader, writer, Some(owner), queue?)
                    .await
                    .map_err(|error| error.context(ConnectionFailure));
                if let Some(conn) = exit_owner.upgrade() {
                    conn.driver_exited.store(true, Ordering::Release);
                    conn.driver_exited_notify.notify_waiters();
                }
                res
            })
        });
    }

    pub(crate) fn transport_origin(&self) -> crate::TransportOrigin {
        self.transport_origin.clone()
    }

    /// Publishes this connection's transport failure unless healthy pooled siblings survive.
    fn record_transport_failure(&self) {
        if let Some((cache, _)) = &self.cache_eviction {
            if let Some(cache) = cache.upgrade() {
                cache.record_connection_failure(self, &self.transport_origin);
            }
        }
    }

    pub(crate) fn record_eviction(&self) {
        if let Some(permit) = self.pooled_permit().and_then(Weak::upgrade) {
            permit.record_eviction();
        }
    }

    pub(crate) fn pooled_permit(&self) -> Option<&Weak<crate::scheduler::ConnectionSlotPermit>> {
        self.runtime.pooled_permit.get()
    }

    fn note_peer_idle_eof(&self) {
        if let Some((cache, _)) = &self.cache_eviction {
            if let Some(cache) = cache.upgrade() {
                cache.note_peer_idle_eof(self);
            }
        }
    }

    async fn rotate_orphan_saturated_from_cache(self: &Arc<Self>) {
        if let Some((cache, state)) = &self.cache_eviction {
            if let (Some(cache), Some(state)) = (cache.upgrade(), state.upgrade()) {
                cache
                    .retire_draining_if_same(self, || state.update(SingleConnectionState::Initial))
                    .await;
                return;
            }
        }
        self.session_manager.disable_new_sessions();
    }

    fn has_other_pooled_sibling(&self) -> bool {
        self.cache_eviction
            .as_ref()
            .and_then(|(cache, _)| cache.upgrade())
            .is_some_and(|cache| cache.live_pooled_count() > 1)
    }

    async fn evict_from_cache(self: &Arc<Self>) {
        if let Some((cache, state)) = &self.cache_eviction {
            if let (Some(cache), Some(state)) = (cache.upgrade(), state.upgrade()) {
                cache
                    .evict_if_same(self, || state.update(SingleConnectionState::Initial))
                    .await;
            }
        }
    }

    pub(crate) fn record_negotiation_timeout(&self) {
        if self.session_manager.single_connection_state() == SingleConnectionState::Negotiating {
            if let Some(counters) = self.runtime.packet_writer.counters() {
                counters.disconnect_reason(crate::DisconnectReason::NoResponse);
            }
        }
    }

    pub(crate) async fn close_and_join(
        &self,
        deadline: crate::RequestDeadline,
    ) -> anyhow::Result<()> {
        self.session_manager.disable_new_sessions();
        if let Some(driver) = self.driver.get() {
            driver.join_until(deadline).await?;
        }
        Ok(())
    }

    pub(crate) fn driver_finished(&self) -> bool {
        self.driver_exited.load(Ordering::Acquire)
            || self.driver.get().is_none_or(DriverTask::is_finished)
    }

    pub(crate) fn try_join_finished(&self) -> Option<anyhow::Result<()>> {
        self.driver
            .get()
            .map_or(Some(Ok(())), DriverTask::try_join_finished)
    }

    #[cfg(test)]
    async fn handle_connection_with_halves<R, W>(&self, reader: R, writer: W) -> anyhow::Result<()>
    where
        R: AsyncRead + Unpin + Send,
        W: AsyncWrite + Unpin + Send,
    {
        self.runtime
            .handle_connection_with_halves(
                reader,
                writer,
                None,
                DriverQueue::new(&self.session_manager)?,
            )
            .await
    }
}

impl ConnectionRuntime {
    async fn handle_connection_with_halves<R, W>(
        &self,
        reader: R,
        mut writer: W,
        owner: Option<Weak<MultiplexedConnection>>,
        queue: DriverQueue,
    ) -> anyhow::Result<()>
    where
        R: AsyncRead + Unpin + Send,
        W: AsyncWrite + Unpin + Send,
    {
        let mut reader = BufReader::new(reader);
        let result = self
            .handle_connection_halves(&mut reader, &mut writer, owner.as_ref(), queue)
            .await;
        if result
            .as_ref()
            .is_err_and(|error| error.is::<ProtocolFailure>() || error.is::<PacketDispatchError>())
        {
            drop((reader, writer));
            if let Some(connection) = owner.as_ref().and_then(Weak::upgrade) {
                connection.evict_from_cache().await;
            }
        }
        result
    }

    async fn handle_connection_halves<R, W>(
        &self,
        reader: &mut R,
        writer: &mut W,
        owner: Option<&Weak<MultiplexedConnection>>,
        mut queue: DriverQueue,
    ) -> anyhow::Result<()>
    where
        R: AsyncBufRead + Unpin + Send,
        W: AsyncWrite + Unpin + Send,
    {
        let started_at = tokio::time::Instant::now();
        queue.arm_close_telemetry(
            started_at,
            self.endpoint_identity.clone(),
            self.packet_writer.counters(),
        );
        // The branches borrow the queue and any pending abort acknowledgment so
        // try_join cannot drop either before we publish a terminal failure.
        let write_future = async {
            // A failed first write must publish the transport failure before
            // releasing the guard can wake callers waiting for negotiation.
            let mut active_write = None;
            match run_write_loop(
                &self.packet_writer,
                &mut queue.abort_written,
                &mut active_write,
                writer,
                &self.session_manager,
                self.negotiate_single_connect,
            )
            .await
            {
                Ok(()) => Ok(()),
                Err(error) => {
                    self.publish_driver_failure(owner);
                    Err(error)
                }
            }
        };

        let read_future = async {
            match self.read_handler(reader, owner).await {
                Ok(reason) => Ok(reason),
                Err(error) => {
                    self.publish_driver_failure(owner);
                    Err(error)
                }
            }
        };

        let result = tokio::try_join!(write_future, read_future);
        let clean_reason = result.as_ref().ok().map(|((), reason)| *reason);
        let immediate_cap_eof =
            matches!(clean_reason, Some(crate::telemetry::MultiplexedCloseReason::IdleEof))
                && self.session_manager.sessions_served() == 0
                && started_at.elapsed() < Duration::from_secs(2);
        if result.is_err() || immediate_cap_eof {
            self.abrupt_close.store(true, Ordering::Release);
        }
        queue.finish_and_log(clean_reason, result.as_ref().err());
        result.map(|_| ())
    }

    fn publish_driver_failure(&self, owner: Option<&Weak<MultiplexedConnection>>) {
        // Publish before try_join drops the other branch, which may hold the
        // first reply and the pending single-connect publication.
        if let Some(connection) = owner.and_then(Weak::upgrade) {
            connection.record_transport_failure();
        }
        self.session_manager.disable_new_sessions();
    }

    /// Internal read handler loop.
    ///
    /// Reads packets from the connection and sends them to the correct session.
    ///
    /// This loop also observes the first reply that established single-connect
    /// mode. RFC 8907 requires later packets to ignore this flag.
    ///
    /// ```text
    /// confirmed shared connection starts as Supported
    ///     |
    ///     v
    /// read server packet
    ///     |
    ///     +-- ignore single-connect flag and keep accepting shared sessions
    ///
    /// transport EOF or read error
    ///     |
    ///     v
    /// runtime disables new sessions and closes active sessions
    ///     |
    ///     v
    /// owning TacacsClient clears the cache on the next create_session
    /// and renegotiates unless the connection state is already NotSupported
    /// ```
    async fn read_handler<R: AsyncBufRead + Unpin + Send>(
        &self,
        reader: &mut R,
        owner: Option<&Weak<MultiplexedConnection>>,
    ) -> anyhow::Result<crate::telemetry::MultiplexedCloseReason> {
        use crate::telemetry::MultiplexedCloseReason;

        loop {
            let read_frame = async {
                match reader.fill_buf().await {
                    Ok([]) => {
                        // Record peer-FIN before `retire_if_idle` disables new sessions so a
                        // concurrent selector cannot prune the incumbent into `retiring` first.
                        if let Some(conn) = owner.and_then(Weak::upgrade) {
                            conn.note_peer_idle_eof();
                        }
                        if self.session_manager.retire_if_idle() {
                            None
                        } else {
                            Some(self.packet_reader.read_packet(reader).await)
                        }
                    }
                    Ok(_) => Some(self.packet_reader.read_packet(reader).await),
                    Err(error) => {
                        self.packet_reader.record_io_error(&error);
                        Some(PacketReadResult::HeaderReadError(error))
                    }
                }
            };
            tokio::pin!(read_frame);

            let read_result = loop {
                tokio::select! {
                    () = self.session_manager.wait_for_close() => {
                        if self.session_manager.negotiation_aborted() {
                            return Ok(MultiplexedCloseReason::SingleConnectNegotiationAborted);
                        }
                        if self.session_manager.single_connection_state() == SingleConnectionState::NotSupported {
                            return Ok(MultiplexedCloseReason::SingleConnectUnsupported);
                        }
                        return Ok(MultiplexedCloseReason::Retired);
                    }

                    () = self.session_manager.wait_for_orphan_rotation(|| {
                        owner
                            .and_then(Weak::upgrade)
                            .is_some_and(|conn| conn.has_other_pooled_sibling())
                    }) => {
                        if let Some(conn) = owner.and_then(Weak::upgrade) {
                            conn.rotate_orphan_saturated_from_cache().await;
                        } else {
                            self.session_manager.disable_new_sessions();
                        }
                    }

                    () = self.session_manager.wait_for_orphan_wedge() => {
                        if let Some(counters) = self.packet_writer.counters() {
                            counters.disconnect_reason(crate::DisconnectReason::NoResponse);
                        }
                        return Err(FaultCode::ServerTimeout.error(
                            "multiplexed TACACS+ connection wedged with unanswered orphaned sessions",
                        ));
                    }

                    result = &mut read_frame => break result,
                }
            };

            let Some(read_result) = read_result else {
                return Ok(MultiplexedCloseReason::IdleEof);
            };
            let packet = match read_result {
                PacketReadResult::Success(packet) => packet,
                PacketReadResult::HeaderReadError(error) => {
                    return Err(error).fault_context(
                        FaultCode::ConnClosedMidFlight,
                        "failed to read TACACS+ packet header",
                    );
                }
                PacketReadResult::HeaderParseError(error) => {
                    return Err(protocol_frame_failure(
                        error.context("failed to parse TACACS+ packet header"),
                    ));
                }
                PacketReadResult::BodyLengthExceeded {
                    session_id,
                    body_length,
                    max_length,
                } => {
                    return Err(PacketDispatchError::ProtocolViolation {
                        session_id,
                        source: protocol_frame_failure(anyhow::anyhow!(
                            "Packet body length {body_length} exceeds maximum {max_length}"
                        )),
                    }
                    .into());
                }
                PacketReadResult::UnencryptedPacket { session_id } => {
                    return Err(PacketDispatchError::ProtocolViolation {
                        session_id,
                        source: protocol_frame_failure(anyhow::anyhow!(
                            "rejected unencrypted TACACS+ response: a shared secret requires body obfuscation"
                        )),
                    }.into());
                }
                PacketReadResult::BodyReadError { error, .. } => {
                    return Err(error).fault_context(
                        FaultCode::ConnClosedMidFlight,
                        "failed to read TACACS+ packet body",
                    );
                }
                PacketReadResult::PacketCreateError { session_id, error } => {
                    crate::telemetry::log_packet_discarded(
                        self.endpoint_identity.as_deref(),
                        self.packet_writer.counters().as_ref(),
                        "upstream.packet.discarded",
                        FaultCode::ProtocolFrameInvalid,
                        Some(session_id),
                        &error,
                        "Failed to construct incoming TACACS+ packet",
                    );
                    continue;
                }
            };

            let flag = SingleConnectFlag::from_packet(&packet);

            match self.session_manager.prepare_dispatch(packet) {
                Ok(dispatch) => {
                    if !flag.is_set()
                        && self.session_manager.single_connection_state()
                            == SingleConnectionState::Negotiating
                    {
                        if let Some(permit) = self.pooled_permit.get().and_then(Weak::upgrade) {
                            permit.release(false);
                        }
                    }
                    self.session_manager
                        .set_single_connection_state(flag.is_set());
                    if flag.is_set() {
                        if let Some(conn) = owner.and_then(Weak::upgrade) {
                            conn.transport_origin().confirm_shared();
                        }
                    }
                    if let Some(publication) = self.session_manager.take_publication() {
                        if let Some(conn) = owner.and_then(Weak::upgrade) {
                            publication.settle(&conn, flag).await;
                        }
                    }
                    if dispatch.deliver().is_err() {
                        self.session_manager.record_late_reply_ignored();
                        tracing::debug!("Ignoring response for a session that is no longer active");
                    }
                }
                Err(
                    PacketDispatchError::UnknownSession(_) | PacketDispatchError::SessionClosed(_),
                ) => {
                    self.session_manager.record_late_reply_ignored();
                    tracing::debug!("Ignoring response for a session that is no longer active");
                }
                Err(error @ PacketDispatchError::Unsolicited(session_id)) => {
                    crate::telemetry::log_packet_discarded(
                        self.endpoint_identity.as_deref(),
                        self.packet_writer.counters().as_ref(),
                        "upstream.packet.unsolicited",
                        FaultCode::ProtocolReplyInvalid,
                        Some(session_id),
                        &error,
                        "Discarded unsolicited upstream TACACS+ packet",
                    );
                }
                Err(error @ PacketDispatchError::ProtocolViolation { .. }) => {
                    if let Some(counters) = self.packet_writer.counters() {
                        counters.disconnect_reason(crate::DisconnectReason::MalformedPacket);
                    }
                    return Err(error.into());
                }
            }
        }
    }
}

impl MultiplexedConnection {
    pub(crate) fn retire_for_orphan_rotation(&self, has_other_pooled_socket: bool) -> bool {
        self.session_manager
            .retire_for_orphan_rotation(has_other_pooled_socket)
    }

    pub(crate) fn notify_pool_changed(&self) {
        self.session_manager.notify_pool_changed();
    }

    pub(crate) fn can_create_sessions(self: &Arc<Self>) -> bool {
        self.session_manager.can_create_sessions()
    }

    pub(crate) fn disable_new_sessions(&self) {
        self.session_manager.disable_new_sessions();
    }

    pub(crate) fn notify_pool_unavailable(&self) {
        self.session_manager.notify_pool_unavailable();
    }

    pub(crate) fn retire_for_scale_in(&self) -> bool {
        self.session_manager.retire_for_scale_in()
    }

    pub(crate) fn yield_capacity(&self, paused: bool) -> bool {
        self.session_manager.yield_capacity(paused)
    }

    pub(crate) fn yielding_capacity(&self) -> bool {
        self.session_manager.yielding_capacity()
    }

    pub(crate) fn has_parked_prompt(&self) -> bool {
        self.session_manager.has_parked_prompt()
    }

    pub(crate) fn has_live_sessions(&self) -> bool {
        self.session_manager.has_live_sessions()
    }

    pub(crate) fn abrupt_close(&self) -> bool {
        self.runtime.abrupt_close.load(Ordering::Acquire)
    }

    pub(crate) async fn wait_driver_exited(&self) {
        loop {
            let notified = self.driver_exited_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.driver_finished() {
                return;
            }
            notified.await;
        }
    }

    pub(crate) fn pool_selection_metrics(&self) -> crate::session::PoolSelectionMetrics {
        self.session_manager.pool_selection_metrics()
    }

    pub(crate) fn smoothed_rtt_ns(&self) -> Option<u64> {
        self.session_manager.smoothed_rtt_ns()
    }

    pub(crate) fn idle_since(&self) -> tokio::time::Instant {
        self.last_reply_at().unwrap_or(self.created_at)
    }

    pub(crate) fn age(&self) -> Duration {
        self.created_at.elapsed()
    }

    pub(crate) fn wire_in_flight(&self) -> usize {
        self.session_manager.wire_in_flight()
    }

    pub(crate) fn last_reply_at(&self) -> Option<tokio::time::Instant> {
        self.session_manager.last_reply_at()
    }

    pub(crate) fn try_create_session_within_window(
        self: &Arc<Self>,
    ) -> anyhow::Result<Option<SharedSession>> {
        match self.session_manager.try_create_session_within_window()? {
            Some(mut session) => {
                session.connection_owner = Some(Arc::clone(self));
                Ok(Some(session))
            }
            None => Ok(None),
        }
    }

    pub(crate) fn create_session(self: &Arc<Self>) -> anyhow::Result<SharedSession> {
        let mut session = self.session_manager.create_session()?;
        session.connection_owner = Some(Arc::clone(self));
        Ok(session)
    }

    pub(crate) fn single_connection_state(self: &Arc<Self>) -> SingleConnectionState {
        self.session_manager.single_connection_state()
    }
}

#[cfg(test)]
mod tests;

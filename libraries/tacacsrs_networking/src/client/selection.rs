//! Session selection and the TACACS+ single-connection state machine.
//!
//! These [`TacacsClient`] methods choose a dedicated or shared session for each
//! operation and drive the single-connection capability state. The client holds
//! the shared-connection cache as a capability; the
//! [`single_connect`](crate::single_connect) module owns the cache slot, epoch,
//! closed flag, and the publication fence.

use std::sync::{Arc, PoisonError};
use std::time::Duration;

use tacacsrs_logging::FaultClassified as _;

use crate::ExchangeDeadline;
use crate::connection::MultiplexedConnection;
use crate::connection::task::DriverTask;
use crate::exchange_error::PacketNotSent;
use crate::routed::OperationKind;
use crate::scheduler::DedicatedSlotPermit;
use crate::session::{ClientConversation, ClientSession, DedicatedSession};
use crate::single_connect::{FirstReplyPublication, PooledAcquire, SingleConnectionState};
use crate::transport::{BoxedTransport, Transport};
use crate::transport_observation::SetupProgress;

use super::TacacsClient;

/// Cooldown before retrying pool scale-out after a secondary connection dial is rejected.
const SCALE_OUT_FAILURE_COOLDOWN: Duration = Duration::from_secs(30);

/// Idle duration after which non-primary (`index > 0`) spillover connections retire cleanly.
const EXTRA_CONNECTION_IDLE_TIMEOUT: Duration = Duration::from_secs(15);

struct ConnectAttemptGuard<'client> {
    client: &'client TacacsClient,
    attempt: Arc<SetupProgress>,
}

impl Drop for ConnectAttemptGuard<'_> {
    fn drop(&mut self) {
        self.attempt
            .release(self.client.lifecycle.ensure_open().is_ok());
    }
}

impl TacacsClient {
    fn orphan_wedge_timeout(&self) -> Duration {
        self.endpoint
            .connection_timeout()
            .map_or(Duration::from_secs(15), |t| {
                t.saturating_mul(2)
                    .clamp(Duration::from_secs(2), Duration::from_secs(30))
            })
    }

    pub(super) async fn create_session(&self) -> anyhow::Result<ClientSession> {
        self.create_session_for_operation(OperationKind::Authentication, None, None)
            .await
    }

    pub(super) async fn create_session_for_kind(
        &self,
        operation: OperationKind,
    ) -> anyhow::Result<ClientSession> {
        self.create_session_for_operation(operation, None, None)
            .await
    }

    #[cfg(test)]
    pub(super) async fn create_session_until(
        &self,
        deadline: crate::RequestDeadline,
    ) -> anyhow::Result<ClientSession> {
        self.create_session_for_operation(
            OperationKind::Authentication,
            Some(deadline.into()),
            None,
        )
        .await
    }

    pub(super) async fn create_session_observed_until(
        &self,
        operation: OperationKind,
        deadline: ExchangeDeadline,
        observation: &crate::TransportObservation,
    ) -> anyhow::Result<ClientSession> {
        self.create_session_for_operation(operation, Some(deadline), Some(observation))
            .await
    }

    pub(super) async fn create_session_for_operation(
        &self,
        operation: OperationKind,
        deadline: Option<ExchangeDeadline>,
        observation: Option<&crate::TransportObservation>,
    ) -> anyhow::Result<ClientSession> {
        self.lifecycle.ensure_open()?;
        let session = self
            .create_open_session(operation, deadline, observation)
            .await?;
        if let Some(observation) = observation {
            observation.session(session.transport_origin())?;
        }
        self.lifecycle.ensure_open()?;
        crate::admission::notify_wire_slot_acquired();
        Ok(session.with_counters(self.endpoint.counters()))
    }

    fn check_recorded_transport_failure(
        &self,
        observation: Option<&crate::TransportObservation>,
    ) -> anyhow::Result<()> {
        if self.report_transport_failure {
            if let Some(origin) = self.shared_connection.current_transport_failure_origin() {
                if let Some(observation) = observation {
                    observation.transport(origin)?;
                }
                anyhow::bail!(
                    "The TACACS+ transport failed; routed selection must choose another endpoint"
                );
            }
        }
        Ok(())
    }

    async fn acquire_dedicated_slot(
        &self,
        operation: OperationKind,
        deadline: Option<ExchangeDeadline>,
        observation: Option<&crate::TransportObservation>,
    ) -> anyhow::Result<DedicatedSlotPermit> {
        if let Some(permit) = self.turn_scheduler.try_acquire_dedicated_fast() {
            return Ok(permit);
        }
        crate::admission::enter_wire_wait_queue(deadline)?;
        let _ticket = self.turn_scheduler.enqueue(operation)?;
        loop {
            let notified = self.turn_scheduler.notify_handle().notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            self.lifecycle.ensure_open()?;
            self.check_recorded_transport_failure(observation)?;
            if let Some(deadline) = deadline {
                if let Err(elapsed) = deadline.check() {
                    return Err(PacketNotSent::from_source(elapsed.fault_code(), elapsed).into());
                }
            }
            if let Some(permit) = self
                .turn_scheduler
                .try_claim_dedicated_for_turn(operation, _ticket.id())?
            {
                return Ok(permit);
            }
            match deadline {
                Some(deadline) => {
                    if let Err(elapsed) = deadline.run(&mut notified).await {
                        return Err(
                            PacketNotSent::from_source(elapsed.fault_code(), elapsed).into()
                        );
                    }
                }
                None => notified.await,
            }
        }
    }

    fn maybe_spawn_scale_out(&self) {
        let now = tokio::time::Instant::now();
        let expected_generation = self.shared_connection.generation();
        let live_count = self.shared_connection.live_pooled_count();
        let mut scale = self
            .scale_out
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        scale.tasks.retain(|task| !task.is_finished());
        if scale.backoff_until.is_some_and(|until| now >= until) {
            scale.backoff_until = None;
            scale.dynamic_max = scale.configured_max;
            if let Ok(cap) = u16::try_from(scale.dynamic_max) {
                self.endpoint.counters().set_effective_max_connections(cap);
            }
        }
        if scale.dialling
            || live_count == 0
            || live_count >= scale.dynamic_max
            || self.lifecycle.ensure_open().is_err()
        {
            return;
        }
        scale.dialling = true;
        let max_connections = scale.dynamic_max;

        let endpoint = self.endpoint.clone();
        let lifecycle = Arc::clone(&self.lifecycle);
        let shared_connection = Arc::clone(&self.shared_connection);
        let single_state = Arc::clone(&self.single_connection_state);
        let capacity_notify = Arc::clone(&self.capacity_notify);
        let scale_out_arc = Arc::clone(&self.scale_out);
        let wedge_timeout = self.orphan_wedge_timeout();

        let task = Arc::new(DriverTask::spawn(async move {
            let setup_deadline = endpoint
                .connection_timeout()
                .and_then(|t| crate::RequestDeadline::after(t).ok())
                .map(ExchangeDeadline::from);
            let setup = Arc::new(SetupProgress::dedicated(setup_deadline, None));
            let result = lifecycle.establish(endpoint.clone(), setup).await;

            match result {
                Ok(transport) => {
                    let Some(origin) = shared_connection.begin_sibling_transport() else {
                        let mut guard =
                            scale_out_arc.lock().unwrap_or_else(PoisonError::into_inner);
                        guard.dialling = false;
                        return Ok(());
                    };
                    let counters = transport.counters();
                    let conn = Arc::new(MultiplexedConnection::new_scale_out(
                        Some(Arc::clone(endpoint.log_identity())),
                        endpoint.obfuscation_key.clone(),
                        endpoint.packet_body_limit(),
                        counters,
                        Arc::downgrade(&shared_connection),
                        Arc::downgrade(&single_state),
                        origin,
                        endpoint.pool_options(),
                        wedge_timeout,
                        Some(Arc::clone(&capacity_notify)),
                    ));
                    let (reader, writer) = transport.split();
                    conn.run_with_halves(reader, writer);
                    let published = shared_connection
                        .publish_scale_out_if_current(
                            expected_generation,
                            Arc::clone(&conn),
                            max_connections,
                        )
                        .await;
                    {
                        let mut guard =
                            scale_out_arc.lock().unwrap_or_else(PoisonError::into_inner);
                        guard.dialling = false;
                    }
                    capacity_notify.notify_waiters();

                    if published {
                        // Monitor non-primary spillover connection: scale back in when idle,
                        // and clamp dynamic_max if the peer immediately closes/resets it before
                        // serving any reply (connection-cap enforcement after TCP accept).
                        let weak_conn = Arc::downgrade(&conn);
                        let weak_cache = Arc::downgrade(&shared_connection);
                        drop(conn);
                        loop {
                            let notified = capacity_notify.notified();
                            tokio::select! {
                                () = tokio::time::sleep(EXTRA_CONNECTION_IDLE_TIMEOUT / 3) => {}
                                () = notified => {}
                            }
                            let (Some(conn), Some(cache)) =
                                (weak_conn.upgrade(), weak_cache.upgrade())
                            else {
                                break;
                            };
                            if conn.driver_finished() {
                                if conn.last_reply_at().is_none() {
                                    let _ = cache.evict_if_same(&conn, || {}).await;
                                    let surviving = cache.live_pooled_count();
                                    if surviving > 0 {
                                        let clamped = surviving.max(1);
                                        let mut guard = scale_out_arc
                                            .lock()
                                            .unwrap_or_else(PoisonError::into_inner);
                                        guard.dynamic_max = guard.dynamic_max.min(clamped);
                                        guard.backoff_until = Some(
                                            tokio::time::Instant::now()
                                                + SCALE_OUT_FAILURE_COOLDOWN,
                                        );
                                        if let Ok(cap) = u16::try_from(guard.dynamic_max) {
                                            endpoint.counters().set_effective_max_connections(cap);
                                        }
                                    }
                                }
                                break;
                            }
                            let idle_long_enough = conn.wire_in_flight() == 0
                                && conn.last_reply_at().is_some_and(|at| {
                                    at.elapsed() >= EXTRA_CONNECTION_IDLE_TIMEOUT
                                });
                            if idle_long_enough && cache.retire_extra_if_idle(&conn).await {
                                break;
                            }
                        }
                    }
                }
                Err(error) => {
                    let surviving = shared_connection.live_pooled_count();
                    {
                        let mut guard =
                            scale_out_arc.lock().unwrap_or_else(PoisonError::into_inner);
                        guard.dialling = false;
                        if surviving > 0 {
                            let clamped = surviving.max(1);
                            guard.dynamic_max = clamped;
                            guard.backoff_until =
                                Some(tokio::time::Instant::now() + SCALE_OUT_FAILURE_COOLDOWN);
                            if let Ok(cap) = u16::try_from(clamped) {
                                endpoint.counters().set_effective_max_connections(cap);
                            }
                            tracing::debug!(
                                server.name = endpoint.server_name(),
                                server.addr = %endpoint.address(),
                                clamped_max_connections = clamped,
                                error = %format_args!("{error:#}"),
                                "Isolated scale-out connection failure; keeping active pooled connections"
                            );
                        }
                    }
                    capacity_notify.notify_waiters();
                }
            }
            Ok(())
        }));
        scale.tasks.push(task);
    }

    async fn create_open_session(
        &self,
        operation: OperationKind,
        deadline: Option<ExchangeDeadline>,
        observation: Option<&crate::TransportObservation>,
    ) -> anyhow::Result<ClientSession> {
        if !self.endpoint.single_connection() {
            self.check_recorded_transport_failure(observation)?;
            let permit = self
                .acquire_dedicated_slot(operation, deadline, observation)
                .await?;
            let session = self
                .create_fresh_dedicated_session(deadline, observation)
                .await?;
            return Ok(ClientSession::dedicated_with_permit(session, Some(permit)));
        }

        loop {
            self.lifecycle.ensure_open()?;
            self.check_recorded_transport_failure(observation)?;
            if let Some(deadline) = deadline {
                deadline.check()?;
            }

            match self.single_connection_state() {
                SingleConnectionState::NotSupported => {
                    let permit = self
                        .acquire_dedicated_slot(operation, deadline, observation)
                        .await?;
                    let session = self
                        .create_fresh_dedicated_session(deadline, observation)
                        .await?;
                    return Ok(ClientSession::dedicated_with_permit(session, Some(permit)));
                }
                SingleConnectionState::Supported => {
                    if !self.turn_scheduler.has_waiters() {
                        match self
                            .shared_connection
                            .acquire_pooled_session(|last| {
                                self.update_state_after_shared_connection_rejection(last);
                            })
                            .await
                        {
                            PooledAcquire::Acquired {
                                session,
                                should_scale_out,
                            } => {
                                if should_scale_out {
                                    self.maybe_spawn_scale_out();
                                }
                                return Ok(ClientSession::shared(session));
                            }
                            PooledAcquire::Busy { should_scale_out } => {
                                if should_scale_out {
                                    self.maybe_spawn_scale_out();
                                }
                            }
                            PooledAcquire::Empty => {}
                        }
                    }

                    if self.single_connection_state() == SingleConnectionState::Supported
                        && self.shared_connection.live_pooled_count() > 0
                    {
                        crate::admission::enter_wire_wait_queue(deadline)?;
                        let mut ticket = self.turn_scheduler.enqueue(operation)?;
                        let waited = loop {
                            let notified = self.capacity_notify.notified();
                            tokio::pin!(notified);
                            notified.as_mut().enable();
                            self.lifecycle.ensure_open()?;
                            self.check_recorded_transport_failure(observation)?;
                            if self.single_connection_state() != SingleConnectionState::Supported {
                                self.turn_scheduler.finish_turn(&mut ticket);
                                break None;
                            }
                            if self
                                .turn_scheduler
                                .is_turn(ticket.operation(), ticket.id())?
                            {
                                match self
                                    .shared_connection
                                    .acquire_pooled_session(|last| {
                                        self.update_state_after_shared_connection_rejection(last);
                                    })
                                    .await
                                {
                                    PooledAcquire::Acquired {
                                        session,
                                        should_scale_out,
                                    } => {
                                        self.turn_scheduler.finish_turn(&mut ticket);
                                        if should_scale_out {
                                            self.maybe_spawn_scale_out();
                                        }
                                        break Some(ClientSession::shared(session));
                                    }
                                    PooledAcquire::Busy { should_scale_out } => {
                                        if should_scale_out {
                                            self.maybe_spawn_scale_out();
                                        }
                                    }
                                    PooledAcquire::Empty => {
                                        self.turn_scheduler.finish_turn(&mut ticket);
                                        break None;
                                    }
                                }
                            }
                            match deadline {
                                Some(deadline) => {
                                    if let Err(elapsed) = deadline.run(&mut notified).await {
                                        return Err(PacketNotSent::from_source(
                                            elapsed.fault_code(),
                                            elapsed,
                                        )
                                        .into());
                                    }
                                }
                                None => notified.await,
                            }
                        };
                        if let Some(session) = waited {
                            return Ok(session);
                        }
                        if self.single_connection_state() != SingleConnectionState::Initial
                            && self.shared_connection.live_pooled_count() > 0
                        {
                            continue;
                        }
                    }
                }
                SingleConnectionState::Negotiating => {
                    let Some((id, origin)) = self.single_connection_state.active_negotiation()
                    else {
                        continue;
                    };
                    if let Some(observation) = observation {
                        observation.transport(origin)?;
                    }
                    crate::admission::enter_wire_wait_queue(deadline)?;
                    self.single_connection_state
                        .wait_for_negotiation(id, || self.lifecycle.ensure_open(), deadline)
                        .await?;
                    continue;
                }
                SingleConnectionState::Initial => {}
            }

            let (attempt, owner) = {
                let mut pending = self
                    .pending_connect
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                if let Some(attempt) = pending.as_ref() {
                    (Arc::clone(attempt), false)
                } else {
                    match self.single_connection_state() {
                        SingleConnectionState::NotSupported
                        | SingleConnectionState::Negotiating => {
                            drop(pending);
                            continue;
                        }
                        SingleConnectionState::Initial | SingleConnectionState::Supported => {
                            let attempt = Arc::new(SetupProgress::shared(
                                &self.shared_connection,
                                &self.pending_connect,
                                deadline,
                            ));
                            *pending = Some(Arc::clone(&attempt));
                            (attempt, true)
                        }
                    }
                }
            };

            if !owner {
                crate::admission::enter_wire_wait_queue(deadline)?;
                attempt
                    .wait(
                        || self.lifecycle.ensure_open().is_ok(),
                        deadline,
                        || match observation {
                            Some(observation) => observation.pending(Arc::clone(&attempt)),
                            None => Ok(()),
                        },
                    )
                    .await?;
                continue;
            }

            let _guard = ConnectAttemptGuard {
                client: self,
                attempt: Arc::clone(&attempt),
            };

            self.lifecycle.ensure_open()?;
            if let Some(deadline) = deadline {
                deadline.check()?;
            }

            if self.single_connection_state() == SingleConnectionState::Supported {
                if let PooledAcquire::Acquired { session, .. } = self
                    .shared_connection
                    .acquire_pooled_session(|last| {
                        self.update_state_after_shared_connection_rejection(last);
                    })
                    .await
                {
                    return Ok(ClientSession::shared(session));
                }
            }

            let origin = if self.report_transport_failure {
                match self.shared_connection.begin_transport_unless_failed() {
                    Ok(origin) => origin,
                    Err(failed) => {
                        if let Some(observation) = observation {
                            observation.transport(failed)?;
                        }
                        anyhow::bail!(
                            "The shared TACACS+ transport failed; routed selection must choose another endpoint"
                        );
                    }
                }
            } else {
                self.shared_connection.begin_transport()
            };
            attempt.start(origin.clone())?;
            if let Some(observation) = observation {
                observation.pending(Arc::clone(&attempt))?;
            }
            let transport = self
                .lifecycle
                .establish(self.endpoint.clone(), attempt)
                .await;
            if let Some(deadline) = deadline {
                deadline.check()?;
            }

            let session = self.start_negotiating_session_with_transport(transport?, origin)?;
            return Ok(session);
        }
    }

    /// Opens a sequential packet conversation for transparent proxying and
    /// interactive TACACS+ authentication.
    ///
    /// # Errors
    /// Returns an error when a dedicated or shared session cannot be created.
    pub async fn open_conversation(&self) -> anyhow::Result<ClientConversation> {
        self.create_session().await.map(ClientConversation::new)
    }

    /// Opens a conversation scheduled under `operation` and captures its transport origin.
    ///
    /// # Errors
    /// Returns session creation failures or an observation already bound to another transport.
    pub(crate) async fn open_conversation_observed_for(
        &self,
        operation: OperationKind,
        observation: &crate::TransportObservation,
        deadline: ExchangeDeadline,
    ) -> anyhow::Result<ClientConversation> {
        self.create_session_for_operation(operation, Some(deadline), Some(observation))
            .await
            .map(ClientConversation::new)
    }

    #[allow(dead_code)]
    pub(crate) async fn open_conversation_observed(
        &self,
        observation: &crate::TransportObservation,
        deadline: ExchangeDeadline,
    ) -> anyhow::Result<ClientConversation> {
        self.open_conversation_observed_for(OperationKind::Authentication, observation, deadline)
            .await
    }

    #[cfg(test)]
    pub(super) async fn create_single_connect_negotiation_session(
        &self,
        deadline: Option<crate::RequestDeadline>,
    ) -> anyhow::Result<ClientSession> {
        let transport = self
            .lifecycle
            .establish(
                self.endpoint.clone(),
                Arc::new(SetupProgress::dedicated(deadline.map(Into::into), None)),
            )
            .await?;
        self.start_negotiating_session_with_transport(
            transport,
            self.shared_connection.begin_transport(),
        )
    }

    fn start_negotiating_session_with_transport(
        &self,
        transport: BoxedTransport,
        origin: crate::TransportOrigin,
    ) -> anyhow::Result<ClientSession> {
        let Some(publication) = FirstReplyPublication::begin(
            Arc::clone(&self.shared_connection),
            Arc::clone(&self.single_connection_state),
            origin.clone(),
        ) else {
            return Ok(ClientSession::dedicated(
                self.create_dedicated_session_with_transport(transport),
            ));
        };

        let counters = transport.counters();
        let connection = Arc::new(MultiplexedConnection::new_negotiating(
            Some(Arc::clone(self.endpoint.log_identity())),
            self.endpoint.obfuscation_key.clone(),
            self.endpoint.packet_body_limit(),
            counters,
            publication,
            Arc::downgrade(&self.shared_connection),
            Arc::downgrade(&self.single_connection_state),
            origin,
            self.endpoint.pool_options(),
            self.orphan_wedge_timeout(),
            Some(Arc::clone(&self.capacity_notify)),
        ));
        let session = connection.create_session().map(ClientSession::shared)?;
        let (reader, writer) = transport.split();
        connection.run_with_halves(reader, writer);
        Ok(session)
    }

    pub(super) fn single_connection_state(&self) -> SingleConnectionState {
        self.single_connection_state.snapshot()
    }

    pub(super) fn update_single_connection_state(&self, new_state: SingleConnectionState) {
        self.single_connection_state.update(new_state);
        self.capacity_notify.notify_waiters();
    }

    fn update_state_after_shared_connection_rejection(
        &self,
        connection: &Arc<MultiplexedConnection>,
    ) {
        match connection.single_connection_state() {
            SingleConnectionState::NotSupported => {
                self.update_single_connection_state(SingleConnectionState::NotSupported);
            }
            SingleConnectionState::Initial
            | SingleConnectionState::Negotiating
            | SingleConnectionState::Supported => {
                self.update_single_connection_state(SingleConnectionState::Initial);
            }
        }
    }

    #[cfg(test)]
    async fn clear_shared_connection(&self, connection: &Arc<MultiplexedConnection>) {
        self.shared_connection
            .clear_if_same(connection, || {
                self.update_state_after_shared_connection_rejection(connection)
            })
            .await;
    }

    async fn create_fresh_dedicated_session(
        &self,
        deadline: Option<ExchangeDeadline>,
        observation: Option<&crate::TransportObservation>,
    ) -> anyhow::Result<DedicatedSession> {
        if let Some(deadline) = deadline {
            deadline.check()?;
        }
        let cache = self
            .report_transport_failure
            .then_some(&self.shared_connection);
        let setup = Arc::new(SetupProgress::dedicated(deadline, cache));
        if let Some(observation) = observation {
            observation.pending(Arc::clone(&setup))?;
        }
        let transport = self
            .lifecycle
            .establish(self.endpoint.clone(), setup)
            .await?;
        if let Some(deadline) = deadline {
            deadline.check()?;
        }

        Ok(self.create_dedicated_session_with_transport(transport))
    }

    fn create_dedicated_session_with_transport(
        &self,
        transport: BoxedTransport,
    ) -> DedicatedSession {
        let obfuscation_key = self
            .endpoint
            .obfuscation_key
            .as_ref()
            .map(tacacsrs_secrets::SecretBytes::expose_secret);
        DedicatedSession::new_with_limit(
            transport,
            obfuscation_key,
            self.endpoint.packet_body_limit(),
            Some(Arc::clone(self.endpoint.log_identity())),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn stale_transport_failure_does_not_block_a_replacement_session() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let client = TacacsClient::connect_prepared(crate::PreparedEndpoint::new(
            listener.local_addr().unwrap().try_into().unwrap(),
            crate::PreparedTransport::Tcp,
            true,
            None,
            crate::ConnectOptions::default(),
        ))
        .await
        .unwrap()
        .with_routed_failover();
        let first = client.open_conversation().await.unwrap();
        let (peer, _) = listener.accept().await.unwrap();
        drop(peer);
        tokio::time::timeout(std::time::Duration::from_secs(2), async {
            while client.transport_failure_origin().is_none() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("the active transport failure must be recorded");
        assert!(client.open_conversation().await.is_err());

        let _replacement_origin = client.shared_connection.begin_transport();
        let replacement = client.open_conversation().await.unwrap();
        let (_replacement_peer, _) = listener.accept().await.unwrap();
        drop(replacement);
        drop(first);
    }

    #[test]
    fn recorded_failure_blocks_replacement_transport_until_superseded() {
        let cache = crate::single_connect::SharedConnectionCache::default();
        let failed = cache.begin_transport();
        cache.record_transport_failure(&failed);

        let blocked = cache
            .begin_transport_unless_failed()
            .expect_err("a recorded failure of the current transport must block a replacement");
        assert!(blocked.same_source(&failed));

        let _superseded = cache.begin_transport();
        cache.record_transport_failure(&failed);
        assert!(
            cache.begin_transport_unless_failed().is_ok(),
            "a failure fenced out by a newer transport must not block setup"
        );
    }

    #[tokio::test]
    async fn stale_shared_rejection_preserves_replacement_and_capability() {
        let client = TacacsClient::from_prepared(crate::PreparedEndpoint::new(
            crate::ServerAddress::parse("127.0.0.1:49", 49).unwrap(),
            crate::PreparedTransport::Tcp,
            true,
            None,
            crate::ConnectOptions::default(),
        ));
        let stale = Arc::new(MultiplexedConnection::new_single_connect_confirmed(None, None));
        let replacement = Arc::new(MultiplexedConnection::new_single_connect_confirmed(None, None));
        client
            .shared_connection
            .store_for_test(replacement.clone())
            .await;
        client.update_single_connection_state(SingleConnectionState::Supported);

        for (connection, expected) in [
            (&stale, SingleConnectionState::Supported),
            (&replacement, SingleConnectionState::Initial),
        ] {
            let locked_cache = client.shared_connection.lock_for_test().await;
            let mut rejection = Box::pin(client.clear_shared_connection(connection));
            assert!(futures::poll!(&mut rejection).is_pending());
            assert_eq!(client.single_connection_state(), SingleConnectionState::Supported);
            drop(locked_cache);
            rejection.await;
            assert_eq!(client.single_connection_state(), expected);
            if expected == SingleConnectionState::Supported {
                assert!(Arc::ptr_eq(
                    &client.shared_connection.current().await.unwrap(),
                    &replacement
                ));
                assert!(replacement.can_create_sessions());
            } else {
                assert!(client.shared_connection.current().await.is_none());
            }
        }
    }
}

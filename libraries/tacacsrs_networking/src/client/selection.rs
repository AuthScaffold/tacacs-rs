//! Session selection and the TACACS+ single-connection state machine.
//!
//! These [`TacacsClient`] methods choose a dedicated or shared session for each
//! operation and drive the single-connection capability state. The client holds
//! the shared-connection cache as a capability; the
//! [`single_connect`](crate::single_connect) module owns the cache slot, epoch,
//! closed flag, and the publication fence.
//!
//! ## Lock Ordering
//!
//! Synchronous mutexes across `tacacsrs-networking` obey a strict DAG without cycles:
//! - `SharedConnectionCache::slots` (`tokio::sync::RwLock`) -> `TransportEpoch::current`
//!   -> `SharedConnectionCache::transport_failure` / `ClientLifecycle::state` / `PoolTasks` (leaf).
//! - `SessionManager::state` -> `ServerCounters` (leaf) / `QueueBudgetInner::state` (leaf).
//! - `SharedConnectionCache::slots` -> optional least-outstanding cursor
//!   -> `TurnScheduler::state` -> `SessionManager::state`.
//! - `PendingConnect` (`std::sync::Mutex`) -> `TurnScheduler::state`
//!   -> `PhysicalSocketBudget::state` / `QueueBudgetInner::state` (leaf).
//! - `PoolTasks` (`TacacsClient::pool_tasks`) is a strict leaf lock: never acquire
//!   `TransportEpoch`, `TurnScheduler`, `ClientLifecycle`, or `ServerCounters` while holding it.

use std::future::Future;
use std::sync::{Arc, PoisonError};
use std::time::Duration;

use tacacsrs_logging::FaultClassified as _;

use crate::ExchangeDeadline;
use crate::admission::AdmissionContext;
use crate::connection::MultiplexedConnection;
use crate::exchange_error::PacketNotSent;
use crate::routed::OperationKind;
use crate::scheduler::{CapacityWait, ConnectionSlotPermit, SocketDemand, TurnTicket};
use crate::session::{ClientConversation, ClientSession, DedicatedSession};
use crate::single_connect::{
    FirstReplyPublication, PooledAcquire, ReplacementDialGuard, SingleConnectionState,
};
use crate::transport::{BoxedTransport, Transport};
use crate::transport_observation::SetupProgress;

use super::maintenance::PoolSetupGuard;
use super::TacacsClient;

/// The pool owns one published dial. A routed reservation has no progress
/// or deadline to publish until the caller actually activates its grant.
struct SetupLease<'client> {
    client: &'client TacacsClient,
    attempt: Arc<SetupProgress>,
    _owner: PoolSetupGuard,
}

impl<'client> SetupLease<'client> {
    fn publish(
        client: &'client TacacsClient,
        pending: &mut Option<Arc<SetupProgress>>,
        owner: PoolSetupGuard,
        deadline: Option<ExchangeDeadline>,
    ) -> Self {
        debug_assert!(pending.is_none());
        let attempt = Arc::new(SetupProgress::shared(
            &client.shared_connection,
            &client.pending_connect,
            deadline,
        ));
        *pending = Some(Arc::clone(&attempt));
        owner.publish();
        Self {
            client,
            attempt,
            _owner: owner,
        }
    }
}

enum ConnectionSlotAcquisition {
    Permit(ConnectionSlotPermit),
    Restored,
    Dedicated,
}

enum SessionChoice {
    Dedicated,
    Negotiating,
    Shared(ClientSession),
    Busy(Option<tokio::time::Instant>),
    Setup,
}

async fn wait_for_capacity(
    changed: impl Future<Output = ()>,
    retry_at: Option<tokio::time::Instant>,
) {
    if let Some(until) = retry_at {
        let _ = tokio::time::timeout_at(until, changed).await;
    } else {
        changed.await;
    }
}

enum SetupChoice {
    Dedicated,
    Negotiating,
    Restored,
    Busy,
    Owner(PoolSetupGuard),
}

enum SetupSocket {
    Ready(ConnectionSlotPermit),
    Waiting(SocketDemand),
}

enum DirectSetup<'client> {
    Rescan,
    WaitForTurn,
    Follow(Arc<SetupProgress>),
    Establish(SetupLease<'client>, SetupSocket),
}

pub(crate) enum DispatchGrant {
    Shared(ClientSession),
    Dedicated,
    Setup(PoolSetupGuard, ConnectionSlotPermit),
}

pub(crate) enum DispatchCapacity {
    Granted(DispatchGrant),
    Busy(CapacityWait),
}

impl Drop for SetupLease<'_> {
    fn drop(&mut self) {
        self.attempt
            .release(self.client.lifecycle.ensure_open().is_ok());
    }
}

impl TacacsClient {
    pub(super) fn orphan_wedge_timeout(&self) -> Duration {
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
        let admission = AdmissionContext::current();
        let mut session = self
            .create_open_session(operation, deadline, observation, &admission)
            .await?;
        if let Some(observation) = observation {
            session.observe(observation)?;
        }
        self.lifecycle.ensure_open()?;
        admission.activate();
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

    /// Acquires setup capacity or a session from a concurrently restored pool.
    async fn acquire_connection_slot(
        &self,
        deadline: Option<ExchangeDeadline>,
        observation: Option<&crate::TransportObservation>,
        ticket: &TurnTicket<'_>,
        mut demand: SocketDemand,
    ) -> anyhow::Result<ConnectionSlotAcquisition> {
        let operation = ticket.operation();
        loop {
            let notified = ticket.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            self.lifecycle.ensure_open()?;
            self.check_recorded_transport_failure(observation)?;
            if self.single_connection_state() == SingleConnectionState::NotSupported {
                self.turn_scheduler.finish_turn(ticket);
                return Ok(ConnectionSlotAcquisition::Dedicated);
            }
            if let Some(deadline) = deadline {
                if let Err(elapsed) = deadline.check() {
                    return Err(PacketNotSent::from_source(elapsed.fault_code(), elapsed).into());
                }
            }
            if self.shared_connection.live_pooled_count() > 0 {
                return Ok(ConnectionSlotAcquisition::Restored);
            } else if let Some(permit) = self
                .turn_scheduler
                .try_claim_connection_for_turn(operation, ticket.id())?
            {
                return Ok(ConnectionSlotAcquisition::Permit(permit));
            } else {
                demand.reclaim();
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

    async fn acquire_pooled(&self, ticket: Option<&TurnTicket<'_>>) -> PooledAcquire {
        self.shared_connection
            .acquire_pooled_session(&self.turn_scheduler.pool_claim(ticket), |last| {
                // Direct callers honor a capability denial. Routed probes rediscover it.
                let next = if ticket.is_some() {
                    Self::state_after_rejection(last)
                } else {
                    SingleConnectionState::Initial
                };
                self.update_single_connection_state(next);
            })
            .await
    }

    /// Decide what can proceed now. Callers own notification registration and waiting.
    async fn choose_session(
        &self,
        ticket: Option<&TurnTicket<'_>>,
        deadline: Option<ExchangeDeadline>,
        observation: Option<&crate::TransportObservation>,
        before_scan: impl FnOnce(),
    ) -> anyhow::Result<SessionChoice> {
        self.lifecycle.ensure_open()?;
        self.check_recorded_transport_failure(observation)?;
        if let Some(deadline) = deadline {
            deadline.check()?;
        }
        match self.single_connection_state() {
            SingleConnectionState::NotSupported => return Ok(SessionChoice::Dedicated),
            SingleConnectionState::Negotiating => return Ok(SessionChoice::Negotiating),
            SingleConnectionState::Initial => return Ok(SessionChoice::Setup),
            SingleConnectionState::Supported => {}
        }

        before_scan();
        let eligible = match ticket {
            Some(ticket) => self
                .turn_scheduler
                .is_turn(ticket.operation(), ticket.id())?,
            None => true,
        };
        let mut retry_at = None;
        if eligible {
            match self.acquire_pooled(ticket).await {
                PooledAcquire::Acquired {
                    session,
                    should_scale_out,
                } => {
                    if should_scale_out {
                        self.maybe_spawn_scale_out();
                    }
                    return Ok(SessionChoice::Shared(ClientSession::shared(session)));
                }
                PooledAcquire::Busy { should_scale_out } => {
                    if should_scale_out {
                        retry_at = self.maybe_spawn_scale_out();
                    }
                    if ticket.is_none() {
                        return Ok(SessionChoice::Busy(retry_at));
                    }
                }
                PooledAcquire::Empty if ticket.is_none() => return Ok(SessionChoice::Setup),
                PooledAcquire::Empty => {}
            }
        }
        // A direct turn waits here only while there is still a live pool.
        // Routed probes use the scan result and recheck after claiming setup.
        if self.single_connection_state() == SingleConnectionState::Supported
            && self.shared_connection.live_pooled_count() > 0
        {
            Ok(SessionChoice::Busy(retry_at))
        } else {
            Ok(SessionChoice::Setup)
        }
    }

    fn choose_setup(&self, ticket: Option<&TurnTicket<'_>>) -> anyhow::Result<SetupChoice> {
        if let Some(ticket) = ticket {
            if !self
                .turn_scheduler
                .is_turn(ticket.operation(), ticket.id())?
            {
                return Ok(SetupChoice::Busy);
            }
        }
        let Some(owner) = PoolSetupGuard::try_acquire(&self.pool_tasks, &self.turn_scheduler, true)
        else {
            return Ok(SetupChoice::Busy);
        };
        // A sibling may have restored capacity between the scan and the setup claim.
        Ok(match self.single_connection_state() {
            SingleConnectionState::NotSupported => SetupChoice::Dedicated,
            SingleConnectionState::Negotiating => SetupChoice::Negotiating,
            SingleConnectionState::Supported if self.shared_connection.live_pooled_count() != 0 => {
                SetupChoice::Restored
            }
            SingleConnectionState::Initial | SingleConnectionState::Supported => {
                SetupChoice::Owner(owner)
            }
        })
    }

    fn direct_setup(
        &self,
        ticket: &TurnTicket<'_>,
        deadline: Option<ExchangeDeadline>,
        admission: &crate::admission::AdmissionContext,
        waiting: &mut Option<crate::admission::WireWaitGuard>,
    ) -> anyhow::Result<DirectSetup<'_>> {
        let mut pending = self
            .pending_connect
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(attempt) = pending.as_ref() {
            return Ok(DirectSetup::Follow(Arc::clone(attempt)));
        }
        let owner = match self.choose_setup(Some(ticket))? {
            SetupChoice::Owner(owner) => owner,
            SetupChoice::Busy => {
                admission.enter_or_resume(waiting, deadline)?;
                return Ok(DirectSetup::WaitForTurn);
            }
            SetupChoice::Dedicated | SetupChoice::Negotiating | SetupChoice::Restored => {
                return Ok(DirectSetup::Rescan)
            }
        };
        let claim = ticket.request_socket();
        let socket = match self
            .turn_scheduler
            .try_claim_connection_for_turn(ticket.operation(), ticket.id())?
        {
            Some(permit) => SetupSocket::Ready(permit),
            None => {
                admission.enter_or_resume(waiting, deadline)?;
                SetupSocket::Waiting(claim)
            }
        };
        Ok(DirectSetup::Establish(SetupLease::publish(self, &mut pending, owner, deadline), socket))
    }

    /// A routed queue head probes each pool without joining a server queue.
    /// Register the notification before inspecting capacity so a concurrent
    /// reply cannot be missed between the probe and the global wait.
    pub(crate) async fn try_dispatch_session(
        &self,
        observation: &crate::TransportObservation,
    ) -> anyhow::Result<DispatchCapacity> {
        let changed = self.turn_scheduler.capacity_changed();
        let negotiated = self.single_connection_state.changed();
        match self
            .choose_session(None, None, Some(observation), || {})
            .await?
        {
            SessionChoice::Dedicated => Ok(DispatchCapacity::Granted(DispatchGrant::Dedicated)),
            SessionChoice::Negotiating => Ok(DispatchCapacity::Busy(CapacityWait::new(negotiated))),
            SessionChoice::Shared(session) => {
                let mut session = session.with_counters(self.endpoint.counters());
                session.observe(observation)?;
                Ok(DispatchCapacity::Granted(DispatchGrant::Shared(session)))
            }
            SessionChoice::Busy(retry_at) => {
                Ok(DispatchCapacity::Busy(CapacityWait::new(wait_for_capacity(changed, retry_at))))
            }
            SessionChoice::Setup => self.try_dispatch_setup(changed),
        }
    }

    fn try_dispatch_setup(
        &self,
        changed: tokio::sync::futures::OwnedNotified,
    ) -> anyhow::Result<DispatchCapacity> {
        let negotiated = self.single_connection_state.changed();
        Ok(match self.choose_setup(None)? {
            SetupChoice::Dedicated => DispatchCapacity::Granted(DispatchGrant::Dedicated),
            SetupChoice::Negotiating => DispatchCapacity::Busy(CapacityWait::new(negotiated)),
            SetupChoice::Restored | SetupChoice::Busy => {
                DispatchCapacity::Busy(CapacityWait::new(changed))
            }
            SetupChoice::Owner(owner) => {
                // A cancelled owner can leave one transport poll settling.
                // Do not replace its publication until the poll releases it.
                if let Some(previous) = self
                    .pending_connect
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .clone()
                {
                    return Ok(DispatchCapacity::Busy(CapacityWait::new(async move {
                        tokio::select! {
                            () = previous.wait_released() => {}
                            () = changed => {}
                        }
                    })));
                }
                match self.turn_scheduler.try_dispatch_socket() {
                    Ok(permit) => DispatchCapacity::Granted(DispatchGrant::Setup(owner, permit)),
                    Err(handoff) => {
                        DispatchCapacity::Busy(self.turn_scheduler.socket_wait(changed, handoff))
                    }
                }
            }
        })
    }

    pub(crate) async fn open_grant(
        &self,
        grant: DispatchGrant,
        deadline: ExchangeDeadline,
        observation: &crate::TransportObservation,
        admission: &AdmissionContext,
    ) -> anyhow::Result<ClientSession> {
        deadline.check()?;
        self.lifecycle.ensure_open()?;
        let mut session = match grant {
            DispatchGrant::Shared(session) => return Ok(session),
            DispatchGrant::Dedicated => ClientSession::dedicated(
                self.create_fresh_dedicated_session(Some(deadline), Some(observation), admission)
                    .await?,
            ),
            DispatchGrant::Setup(owner, permit) => {
                let lease = {
                    let mut pending = self
                        .pending_connect
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner);
                    SetupLease::publish(self, &mut pending, owner, Some(deadline))
                };
                // Direct callers that encountered the unactivated reservation
                // can now follow the published setup.
                self.turn_scheduler.wake_selected_waiter();
                lease.activate(permit, Some(observation), admission).await?
            }
        };
        session.observe(observation)?;
        Ok(session.with_counters(self.endpoint.counters()))
    }

    async fn create_open_session(
        &self,
        operation: OperationKind,
        deadline: Option<ExchangeDeadline>,
        observation: Option<&crate::TransportObservation>,
        admission: &AdmissionContext,
    ) -> anyhow::Result<ClientSession> {
        if !self.endpoint.single_connection() {
            self.check_recorded_transport_failure(observation)?;
            let session = self
                .create_fresh_dedicated_session(deadline, observation, admission)
                .await?;
            return Ok(ClientSession::dedicated(session));
        }

        let mut session_wait_guard = None;
        let turn = self
            .turn_scheduler
            .enqueue_admitted(operation, admission.clone())?;
        let ticket = &turn;

        loop {
            {
                let notified = ticket.notified();
                tokio::pin!(notified);
                let choice = self
                    .choose_session(Some(ticket), deadline, observation, || {
                        notified.as_mut().enable();
                    })
                    .await?;
                match choice {
                    SessionChoice::Dedicated => {
                        let session = self
                            .create_fresh_dedicated_session(deadline, observation, admission)
                            .await?;
                        return Ok(ClientSession::dedicated(session));
                    }
                    SessionChoice::Shared(session) => return Ok(session),
                    SessionChoice::Busy(retry_at) => {
                        admission.enter_or_resume(&mut session_wait_guard, deadline)?;
                        let wait = wait_for_capacity(&mut notified, retry_at);
                        match deadline {
                            Some(deadline) => deadline.run(wait).await.map_err(|elapsed| {
                                PacketNotSent::from_source(elapsed.fault_code(), elapsed)
                            })?,
                            None => wait.await,
                        }
                        continue;
                    }
                    SessionChoice::Negotiating => {
                        let Some((id, origin)) = self.single_connection_state.active_negotiation()
                        else {
                            continue;
                        };
                        if let Some(observation) = observation {
                            observation.transport(origin)?;
                        }
                        admission.enter_or_resume(&mut session_wait_guard, deadline)?;
                        self.single_connection_state
                            .wait_for_negotiation(id, || self.lifecycle.ensure_open(), deadline)
                            .await?;
                        continue;
                    }
                    SessionChoice::Setup => {}
                }
            }

            let (lease, socket) =
                match self.direct_setup(ticket, deadline, admission, &mut session_wait_guard)? {
                    DirectSetup::Rescan => continue,
                    DirectSetup::Establish(lease, socket) => (lease, socket),
                    DirectSetup::WaitForTurn => {
                        match deadline {
                            Some(deadline) => deadline.run(ticket.notified()).await?,
                            None => ticket.notified().await,
                        }
                        continue;
                    }
                    DirectSetup::Follow(attempt) => {
                        admission.enter_or_resume(&mut session_wait_guard, deadline)?;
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
                };

            #[cfg(test)]
            super::test_hooks::PoolHooks::pause(
                &self.pool_tasks,
                |hooks| hooks.owner_recheck_pause.take(),
                (),
            )
            .await;

            self.lifecycle.ensure_open()?;
            if let Some(deadline) = deadline {
                deadline.check()?;
            }

            if self.single_connection_state() == SingleConnectionState::Supported {
                if let PooledAcquire::Acquired { session, .. } =
                    self.acquire_pooled(Some(ticket)).await
                {
                    return Ok(ClientSession::shared(session));
                }
            }

            if self.single_connection_state() == SingleConnectionState::NotSupported {
                drop(socket);
                drop(lease);
                let session = self
                    .create_fresh_dedicated_session(deadline, observation, admission)
                    .await?;
                return Ok(ClientSession::dedicated(session));
            }

            let slot_permit = match socket {
                SetupSocket::Ready(permit) => permit,
                SetupSocket::Waiting(demand) => {
                    match self
                        .acquire_connection_slot(deadline, observation, ticket, demand)
                        .await?
                    {
                        ConnectionSlotAcquisition::Permit(permit) => permit,
                        ConnectionSlotAcquisition::Restored => continue,
                        ConnectionSlotAcquisition::Dedicated => {
                            drop(lease);
                            let session = self
                                .create_fresh_dedicated_session(deadline, observation, admission)
                                .await?;
                            return Ok(ClientSession::dedicated(session));
                        }
                    }
                }
            };

            // A sibling may have restored the pool while this owner waited for a
            // physical permit. Release the unused permit before resuming selection.
            if self.shared_connection.live_pooled_count() > 0 {
                drop(slot_permit);
                drop(lease);
                continue;
            }

            let session = lease.activate(slot_permit, observation, admission).await?;
            self.turn_scheduler.finish_turn(ticket);
            return Ok(session);
        }
    }
}

impl SetupLease<'_> {
    async fn activate(
        &self,
        slot_permit: ConnectionSlotPermit,
        observation: Option<&crate::TransportObservation>,
        admission: &AdmissionContext,
    ) -> anyhow::Result<ClientSession> {
        let deadline = self.attempt.exchange_deadline();
        let replacement_dial_guard = self.client.shared_connection.begin_replacement_dial();
        let origin = if self.client.report_transport_failure {
            match self
                .client
                .shared_connection
                .join_or_begin_transport_unless_failed()
            {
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
            self.client.shared_connection.join_or_begin_transport()
        };
        self.attempt.start(origin.clone())?;
        if let Some(observation) = observation {
            observation.pending(Arc::clone(&self.attempt))?;
        }
        // A speculative permit can still be returned to a restored pool.
        // Release the queue reservation only when committing to this dial.
        admission.activate();
        let endpoint = self.client.endpoint.for_dial();
        let transport = self
            .client
            .lifecycle
            .establish(endpoint.clone(), Arc::clone(&self.attempt), Some(slot_permit))
            .await;
        if let Some(deadline) = deadline {
            deadline.check()?;
        }

        self.client.start_negotiating_session_with_transport(
            transport?,
            origin,
            Some(replacement_dial_guard),
            &endpoint,
        )
    }
}

impl TacacsClient {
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
        let permit = self.turn_scheduler.claim_test_permit();
        let transport = self
            .lifecycle
            .establish(
                self.endpoint.clone(),
                Arc::new(SetupProgress::dedicated(deadline.map(Into::into), None)),
                permit,
            )
            .await?;
        self.start_negotiating_session_with_transport(
            transport,
            self.shared_connection.begin_transport(),
            None,
            &self.endpoint,
        )
    }

    fn start_negotiating_session_with_transport(
        &self,
        transport: BoxedTransport,
        origin: crate::TransportOrigin,
        replacement_dial: Option<ReplacementDialGuard>,
        endpoint: &crate::PreparedEndpoint,
    ) -> anyhow::Result<ClientSession> {
        let Some(publication) = FirstReplyPublication::begin(
            Arc::clone(&self.shared_connection),
            Arc::clone(&self.single_connection_state),
            origin.clone(),
        )
        .map(|pub_handle| pub_handle.with_replacement_dial(replacement_dial)) else {
            return Ok(ClientSession::dedicated(
                self.create_dedicated_session_with_transport(transport, endpoint),
            ));
        };

        let counters = transport.counters();
        let connection = Arc::new(MultiplexedConnection::new_negotiating(
            Some(Arc::clone(endpoint.log_identity())),
            self.endpoint.obfuscation_key.clone(),
            self.endpoint.packet_body_limit(),
            counters,
            publication,
            Arc::downgrade(&self.shared_connection),
            Arc::downgrade(&self.single_connection_state),
            origin,
            self.endpoint.pool_options(),
            self.orphan_wedge_timeout(),
            Some(Arc::clone(&self.turn_scheduler)),
        ));
        let session = connection.create_session().map(ClientSession::shared)?;
        self.shared_connection
            .start_driver(&connection, transport)?;
        self.turn_scheduler.register_member(&connection);
        Ok(session)
    }

    pub(super) fn single_connection_state(&self) -> SingleConnectionState {
        self.single_connection_state.snapshot()
    }

    pub(super) fn update_single_connection_state(&self, new_state: SingleConnectionState) {
        self.single_connection_state.update(new_state);
        self.turn_scheduler.wake_all_waiters();
    }

    pub(super) fn state_after_rejection(
        connection: &Arc<MultiplexedConnection>,
    ) -> SingleConnectionState {
        match connection.single_connection_state() {
            SingleConnectionState::NotSupported => SingleConnectionState::NotSupported,
            _ => SingleConnectionState::Initial,
        }
    }

    #[cfg(test)]
    async fn clear_shared_connection(&self, connection: &Arc<MultiplexedConnection>) {
        self.shared_connection
            .clear_if_same(connection, || {
                self.update_single_connection_state(Self::state_after_rejection(connection))
            })
            .await;
    }

    async fn create_fresh_dedicated_session(
        &self,
        deadline: Option<ExchangeDeadline>,
        observation: Option<&crate::TransportObservation>,
        admission: &AdmissionContext,
    ) -> anyhow::Result<DedicatedSession> {
        if let Some(deadline) = deadline {
            deadline.check()?;
        }
        admission.activate();
        let cache = self
            .report_transport_failure
            .then_some(&self.shared_connection);
        let setup = Arc::new(SetupProgress::dedicated(deadline, cache));
        if let Some(observation) = observation {
            observation.pending(Arc::clone(&setup))?;
        }
        let endpoint = self.endpoint.for_dial();
        let transport = self
            .lifecycle
            .establish(endpoint.clone(), setup, None)
            .await?;
        if let Some(deadline) = deadline {
            deadline.check()?;
        }

        Ok(self.create_dedicated_session_with_transport(transport, &endpoint))
    }

    fn create_dedicated_session_with_transport(
        &self,
        transport: BoxedTransport,
        endpoint: &crate::PreparedEndpoint,
    ) -> DedicatedSession {
        if let Some(control) = transport.control().and_then(|control| control.upgrade()) {
            control.release_pooled_permit();
        }
        let obfuscation_key = self
            .endpoint
            .obfuscation_key
            .as_ref()
            .map(tacacsrs_secrets::SecretBytes::expose_secret);
        DedicatedSession::new_with_limit(
            transport,
            obfuscation_key,
            self.endpoint.packet_body_limit(),
            Some(Arc::clone(endpoint.log_identity())),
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

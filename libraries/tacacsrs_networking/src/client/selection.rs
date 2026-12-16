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
//! - `SharedConnectionCache::slots` -> `TurnScheduler::state` -> `SessionManager::state`.
//! - `PendingConnect` (`std::sync::Mutex`) -> `TurnScheduler::state`
//!   -> `PhysicalSocketBudget::state` / `QueueBudgetInner::state` (leaf).
//! - `PoolTasks` (`TacacsClient::pool_tasks`) is a strict leaf lock: never acquire
//!   `TransportEpoch`, `TurnScheduler`, `ClientLifecycle`, or `ServerCounters` while holding it.

use std::sync::{Arc, Mutex, PoisonError, Weak};
use std::time::Duration;

use tacacsrs_logging::FaultClassified as _;

use crate::ExchangeDeadline;
use crate::connection::MultiplexedConnection;
use crate::exchange_error::PacketNotSent;
use crate::routed::OperationKind;
use crate::scheduler::{ConnectionSlotPermit, SocketDemand, TurnTicket};
use crate::session::{ClientConversation, ClientSession, DedicatedSession};
use crate::single_connect::{
    FirstReplyPublication, PooledAcquire, ReplacementDialGuard, SingleConnectionState,
};
use crate::transport::{BoxedTransport, Transport};
use crate::transport_observation::SetupProgress;

use super::{PoolTaskKind, PoolTasks, TacacsClient};

/// Idle duration after which non-primary (`index > 0`) spillover connections retire cleanly.
const EXTRA_CONNECTION_IDLE_TIMEOUT: Duration = Duration::from_secs(15);

/// One pooled setup owner, shared by initial/replacement and scale-out dials.
pub(crate) struct PoolSetupGuard {
    state: Option<Arc<Mutex<PoolTasks>>>,
    scheduler: Weak<crate::scheduler::TurnScheduler>,
}

impl PoolSetupGuard {
    fn try_acquire(
        state: &Arc<Mutex<PoolTasks>>,
        scheduler: &Arc<crate::scheduler::TurnScheduler>,
        defer_setup: bool,
    ) -> Option<Self> {
        let mut tasks = state.lock().unwrap_or_else(PoisonError::into_inner);
        if tasks.closed {
            return None;
        }
        if tasks.dialling {
            tasks.deferred_setup |= defer_setup;
            return None;
        }
        tasks.tasks.retain(|task| !task.is_finished());
        tasks.dialling = true;
        Some(Self {
            state: Some(Arc::clone(state)),
            scheduler: Arc::downgrade(scheduler),
        })
    }

    fn take(&mut self) -> Self {
        Self {
            state: self.state.take(),
            scheduler: self.scheduler.clone(),
        }
    }
}

impl Drop for PoolSetupGuard {
    fn drop(&mut self) {
        if let Some(state) = self.state.take() {
            let deferred = {
                let mut state = state.lock().unwrap_or_else(PoisonError::into_inner);
                state.dialling = false;
                std::mem::take(&mut state.deferred_setup)
            };
            if deferred {
                if let Some(scheduler) = self.scheduler.upgrade() {
                    scheduler.wake_selected_waiter();
                }
            }
        }
    }
}

struct ConnectAttemptGuard<'client> {
    client: &'client TacacsClient,
    attempt: Arc<SetupProgress>,
}

enum ConnectionSlotAcquisition {
    Permit(ConnectionSlotPermit),
    Restored,
    Dedicated,
}

pub(crate) enum DispatchGrant {
    Shared(ClientSession),
    Dedicated,
    Setup(PoolSetupGuard, ConnectionSlotPermit),
}

pub(crate) type CapacityWait = std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>>;

pub(crate) enum DispatchCapacity {
    Granted(DispatchGrant),
    Busy(CapacityWait),
}

impl Drop for ConnectAttemptGuard<'_> {
    fn drop(&mut self) {
        self.attempt
            .release(self.client.lifecycle.ensure_open().is_ok());
        self.client.turn_scheduler.wake_selected_waiter();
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
        let mut session = self
            .create_open_session(operation, deadline, observation)
            .await?;
        if let Some(observation) = observation {
            session.observe(observation)?;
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

    /// Acquires setup capacity or a session from a concurrently restored pool.
    async fn acquire_connection_slot(
        &self,
        deadline: Option<ExchangeDeadline>,
        observation: Option<&crate::TransportObservation>,
        ticket: &TurnTicket<'_>,
        mut demand: SocketDemand<'_>,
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

    pub(super) fn maybe_spawn_scale_out(&self) {
        if self.lifecycle.ensure_open().is_err() || self.shared_connection.live_pooled_count() == 0
        {
            return;
        }
        if !self.endpoint.socket_budget().has_scale_out_headroom() {
            return;
        }

        let Some(dial_guard) =
            PoolSetupGuard::try_acquire(&self.pool_tasks, &self.turn_scheduler, false)
        else {
            return;
        };

        if self.lifecycle.ensure_open().is_err() || self.shared_connection.live_pooled_count() == 0
        {
            return;
        }
        let expected_generation = self.shared_connection.generation();
        let Some(slot_permit) = self.turn_scheduler.try_acquire_scale_out_slot() else {
            return;
        };
        let Some(origin) = self.shared_connection.begin_sibling_transport() else {
            return;
        };
        let sibling_dial_guard = self.shared_connection.begin_sibling_dial(&origin);
        let socket_budget = self.endpoint.socket_budget();

        let endpoint = self.endpoint.for_dial();
        let lifecycle = Arc::clone(&self.lifecycle);
        let shared_connection = Arc::clone(&self.shared_connection);
        let single_state = Arc::clone(&self.single_connection_state);
        let turn_scheduler = Arc::clone(&self.turn_scheduler);
        let scale_out_arc = Arc::clone(&self.pool_tasks);
        let wedge_timeout = self.orphan_wedge_timeout();

        let _ = PoolTasks::spawn(&self.pool_tasks, PoolTaskKind::ScaleOut, async move {
            let mut task_dial_guard = dial_guard;
            let mut sibling_dial_guard = sibling_dial_guard;
            let setup_deadline = endpoint
                .connection_timeout()
                .and_then(|t| crate::RequestDeadline::after(t).ok())
                .map(ExchangeDeadline::for_server);
            let setup = Arc::new(SetupProgress::sibling(origin.clone(), setup_deadline));
            let result = lifecycle
                .establish(endpoint.clone(), setup, Some(slot_permit))
                .await;

            #[cfg(test)]
            {
                let pause = scale_out_arc.lock().unwrap().scale_out_result_pause.take();
                if let Some((observed, resume)) = pause {
                    let _ = observed.send(());
                    let _ = resume.await;
                }
            }

            match result {
                Ok(transport) => {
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
                        Some(Arc::clone(&turn_scheduler)),
                    ));
                    if shared_connection.start_driver(&conn, transport).is_err() {
                        // Closure won the registration fence. Dropping the transport
                        // returns the permit and wakes the next destination claimant.
                        return Ok(());
                    }
                    let published = shared_connection
                        .publish_scale_out_if_current(
                            expected_generation,
                            Arc::clone(&conn),
                            &socket_budget,
                            &mut sibling_dial_guard,
                            || single_state.update(SingleConnectionState::Supported),
                        )
                        .await;
                    drop(sibling_dial_guard);
                    drop(task_dial_guard.take());
                    turn_scheduler.wake_selected_waiter();

                    if published {
                        turn_scheduler.register_member(&conn);
                        // 1. Spawn at most ONE sleeping periodic scale-in pruner per pool (never hot-spinning!).
                        let start_pruner = {
                            let scale =
                                scale_out_arc.lock().unwrap_or_else(PoisonError::into_inner);
                            !scale.closed && !scale.pruner_running
                        };
                        if start_pruner {
                            let pruner_cache = Arc::downgrade(&shared_connection);
                            let pruner_state = Arc::downgrade(&single_state);
                            let pruner_sched = Arc::downgrade(&turn_scheduler);
                            let pruner_scale = Arc::clone(&scale_out_arc);
                            let _ = PoolTasks::spawn(
                                &scale_out_arc,
                                PoolTaskKind::Pruner,
                                async move {
                                    struct PrunerGuard(Arc<Mutex<PoolTasks>>);
                                    impl Drop for PrunerGuard {
                                        fn drop(&mut self) {
                                            self.0
                                                .lock()
                                                .unwrap_or_else(PoisonError::into_inner)
                                                .pruner_running = false;
                                        }
                                    }
                                    let _pruner_guard = PrunerGuard(Arc::clone(&pruner_scale));
                                    loop {
                                        tokio::time::sleep(EXTRA_CONNECTION_IDLE_TIMEOUT / 3).await;
                                        let Some(cache) = pruner_cache.upgrade() else {
                                            break;
                                        };
                                        let _remaining = cache
                                            .prune_idle_non_best_connections(
                                                EXTRA_CONNECTION_IDLE_TIMEOUT,
                                                |last| {
                                                    if let Some(st) = pruner_state.upgrade() {
                                                        let next = match last
                                                            .single_connection_state()
                                                        {
                                                            SingleConnectionState::NotSupported => {
                                                                SingleConnectionState::NotSupported
                                                            }
                                                            _ => SingleConnectionState::Initial,
                                                        };
                                                        st.update(next);
                                                    }
                                                    if let Some(sched) = pruner_sched.upgrade() {
                                                        sched.wake_all_waiters();
                                                    }
                                                },
                                            )
                                            .await;
                                        #[cfg(test)]
                                        {
                                            let pause = pruner_scale
                                                .lock()
                                                .unwrap_or_else(PoisonError::into_inner)
                                                .prune_pause
                                                .take();
                                            if let Some((observed, resume)) = pause {
                                                let _ = observed.send(_remaining);
                                                let _ = resume.await;
                                            }
                                        }
                                    }
                                    Ok(())
                                },
                            );
                        }

                        // 2. One-shot <= 2s check for immediate zero-reply cap resets on this newly opened socket.
                        let weak_conn = Arc::downgrade(&conn);
                        let weak_cache = Arc::downgrade(&shared_connection);
                        drop(conn);
                        if let Some(conn) = weak_conn.upgrade() {
                            tokio::select! {
                                () = tokio::time::sleep(Duration::from_secs(2)) => {}
                                () = conn.wait_driver_exited() => {}
                            }
                            if conn.driver_finished()
                                && conn.abrupt_close()
                                && conn.last_reply_at().is_none()
                            {
                                if let Some(cache) = weak_cache.upgrade() {
                                    let _ = cache.evict_if_same(&conn, || {}).await;
                                    let surviving = cache.live_pooled_count();
                                    if surviving > 0 {
                                        turn_scheduler.clamp_after_capacity_failure();
                                    }
                                }
                            }
                        }
                    } else {
                        let _ = conn.retire_for_scale_in();
                    }
                }
                Err(error) => {
                    drop(sibling_dial_guard);
                    let surviving = shared_connection.live_pooled_count();
                    let clamped =
                        (surviving > 0).then(|| turn_scheduler.clamp_after_capacity_failure());
                    drop(task_dial_guard.take());
                    if let Some(clamped) = clamped {
                        tracing::debug!(
                            server.name = endpoint.server_name(),
                            server.addr = %endpoint.address(),
                            clamped_max_connections = clamped,
                            error = %format_args!("{error:#}"),
                            "Isolated scale-out connection failure; keeping active pooled connections"
                        );
                    }
                    turn_scheduler.wake_selected_waiter();
                }
            }
            Ok(())
        });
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
        self.lifecycle.ensure_open()?;
        self.check_recorded_transport_failure(Some(observation))?;
        match self.single_connection_state() {
            SingleConnectionState::NotSupported => {
                return Ok(DispatchCapacity::Granted(DispatchGrant::Dedicated))
            }
            SingleConnectionState::Initial => return Ok(self.try_dispatch_setup(changed)),
            SingleConnectionState::Negotiating => {
                return Ok(DispatchCapacity::Busy(Box::pin(negotiated)))
            }
            SingleConnectionState::Supported => {}
        }
        let acquired = self
            .shared_connection
            .acquire_pooled_session(&self.turn_scheduler.pool_claim(None), |_| {
                self.update_single_connection_state(SingleConnectionState::Initial)
            })
            .await;
        match acquired {
            PooledAcquire::Acquired {
                session,
                should_scale_out,
            } => {
                if should_scale_out {
                    self.maybe_spawn_scale_out();
                }
                let session =
                    ClientSession::shared(session).with_counters(self.endpoint.counters());
                observation.transport(session.transport_origin())?;
                Ok(DispatchCapacity::Granted(DispatchGrant::Shared(session)))
            }
            PooledAcquire::Busy { should_scale_out } => {
                if should_scale_out {
                    self.maybe_spawn_scale_out();
                }
                Ok(DispatchCapacity::Busy(Box::pin(changed)))
            }
            PooledAcquire::Empty => Ok(self.try_dispatch_setup(changed)),
        }
    }

    fn try_dispatch_setup(&self, changed: tokio::sync::futures::OwnedNotified) -> DispatchCapacity {
        let Some(owner) = PoolSetupGuard::try_acquire(&self.pool_tasks, &self.turn_scheduler, true)
        else {
            return DispatchCapacity::Busy(Box::pin(changed));
        };
        let negotiated = self.single_connection_state.changed();
        match self.single_connection_state() {
            SingleConnectionState::NotSupported => {
                return DispatchCapacity::Granted(DispatchGrant::Dedicated)
            }
            SingleConnectionState::Negotiating => {
                return DispatchCapacity::Busy(Box::pin(negotiated))
            }
            SingleConnectionState::Supported if self.shared_connection.live_pooled_count() != 0 => {
                return DispatchCapacity::Busy(Box::pin(changed));
            }
            SingleConnectionState::Initial | SingleConnectionState::Supported => {}
        }
        if let Some(permit) = self.turn_scheduler.try_dispatch_socket() {
            return DispatchCapacity::Granted(DispatchGrant::Setup(owner, permit));
        }
        let scheduler = Arc::clone(&self.turn_scheduler);
        DispatchCapacity::Busy(Box::pin(async move {
            scheduler.wait_for_socket(changed).await;
        }))
    }

    pub(crate) async fn open_grant(
        &self,
        grant: DispatchGrant,
        deadline: ExchangeDeadline,
        observation: &crate::TransportObservation,
    ) -> anyhow::Result<ClientSession> {
        deadline.check()?;
        self.lifecycle.ensure_open()?;
        let mut session = match grant {
            DispatchGrant::Shared(mut session) => {
                session.observe_reservation(observation);
                return Ok(session);
            }
            DispatchGrant::Dedicated => ClientSession::dedicated(
                self.create_fresh_dedicated_session(Some(deadline), Some(observation))
                    .await?,
            ),
            DispatchGrant::Setup(_owner, permit) => {
                let attempt = Arc::new(SetupProgress::shared(
                    &self.shared_connection,
                    &self.pending_connect,
                    Some(deadline),
                ));
                let _guard = ConnectAttemptGuard {
                    client: self,
                    attempt: Arc::clone(&attempt),
                };
                self.establish_negotiating_session(
                    attempt,
                    permit,
                    Some(deadline),
                    Some(observation),
                )
                .await?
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
    ) -> anyhow::Result<ClientSession> {
        if !self.endpoint.single_connection() {
            self.check_recorded_transport_failure(observation)?;
            let session = self
                .create_fresh_dedicated_session(deadline, observation)
                .await?;
            return Ok(ClientSession::dedicated(session));
        }

        let mut session_wait_guard: Option<crate::admission::WireWaitGuard> = None;
        let turn = self.turn_scheduler.enqueue(operation)?;
        let ticket = &turn;

        loop {
            self.lifecycle.ensure_open()?;
            self.check_recorded_transport_failure(observation)?;
            if let Some(deadline) = deadline {
                deadline.check()?;
            }

            match self.single_connection_state() {
                SingleConnectionState::NotSupported => {
                    let session = self
                        .create_fresh_dedicated_session(deadline, observation)
                        .await?;
                    return Ok(ClientSession::dedicated(session));
                }
                SingleConnectionState::Supported => {
                    let notified = ticket.notified();
                    tokio::pin!(notified);
                    notified.as_mut().enable();
                    if self.turn_scheduler.is_turn(operation, ticket.id())? {
                        match self
                            .shared_connection
                            .acquire_pooled_session(
                                &self.turn_scheduler.pool_claim(Some(ticket)),
                                |last| self.update_state_after_shared_connection_rejection(last),
                            )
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
                        crate::admission::WireWaitGuard::enter_or_resume(
                            &mut session_wait_guard,
                            deadline,
                        )?;
                        match deadline {
                            Some(deadline) => {
                                deadline.run(&mut notified).await.map_err(|elapsed| {
                                    PacketNotSent::from_source(elapsed.fault_code(), elapsed)
                                })?
                            }
                            None => notified.await,
                        }
                        continue;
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
                    crate::admission::WireWaitGuard::enter_or_resume(
                        &mut session_wait_guard,
                        deadline,
                    )?;
                    self.single_connection_state
                        .wait_for_negotiation(id, || self.lifecycle.ensure_open(), deadline)
                        .await?;
                    continue;
                }
                SingleConnectionState::Initial => {}
            }

            let mut demand = None;
            let acquisition = {
                let mut pending = self
                    .pending_connect
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                if let Some(attempt) = pending.as_ref() {
                    Some((Arc::clone(attempt), false, None, None))
                } else {
                    match self.single_connection_state() {
                        SingleConnectionState::NotSupported
                        | SingleConnectionState::Negotiating => {
                            drop(pending);
                            continue;
                        }
                        SingleConnectionState::Initial | SingleConnectionState::Supported => {
                            let setup = if self.turn_scheduler.is_turn(operation, ticket.id())? {
                                PoolSetupGuard::try_acquire(
                                    &self.pool_tasks,
                                    &self.turn_scheduler,
                                    true,
                                )
                            } else {
                                None
                            };
                            if let Some(setup) = setup {
                                let claim = ticket.request_socket();
                                let permit = self
                                    .turn_scheduler
                                    .try_claim_connection_for_turn(operation, ticket.id())?;
                                if permit.is_none() {
                                    demand = Some(claim);
                                    crate::admission::WireWaitGuard::enter_or_resume(
                                        &mut session_wait_guard,
                                        deadline,
                                    )?;
                                }
                                let attempt = Arc::new(SetupProgress::shared(
                                    &self.shared_connection,
                                    &self.pending_connect,
                                    deadline,
                                ));
                                *pending = Some(Arc::clone(&attempt));
                                Some((attempt, true, permit, Some(setup)))
                            } else {
                                crate::admission::WireWaitGuard::enter_or_resume(
                                    &mut session_wait_guard,
                                    deadline,
                                )?;
                                None
                            }
                        }
                    }
                }
            };
            let Some((attempt, owner, permit, _setup_guard)) = acquisition else {
                match deadline {
                    Some(deadline) => deadline.run(ticket.notified()).await?,
                    None => ticket.notified().await,
                }
                continue;
            };

            if !owner {
                crate::admission::WireWaitGuard::enter_or_resume(
                    &mut session_wait_guard,
                    deadline,
                )?;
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

            #[cfg(test)]
            {
                let pause = self.pool_tasks.lock().unwrap().owner_recheck_pause.take();
                if let Some((observed, resume)) = pause {
                    let _ = observed.send(());
                    let _ = resume.await;
                }
            }

            self.lifecycle.ensure_open()?;
            if let Some(deadline) = deadline {
                deadline.check()?;
            }

            if self.single_connection_state() == SingleConnectionState::Supported {
                if let PooledAcquire::Acquired { session, .. } = self
                    .shared_connection
                    .acquire_pooled_session(&self.turn_scheduler.pool_claim(Some(ticket)), |last| {
                        self.update_state_after_shared_connection_rejection(last)
                    })
                    .await
                {
                    return Ok(ClientSession::shared(session));
                }
            }

            if self.single_connection_state() == SingleConnectionState::NotSupported {
                drop(permit);
                drop(_guard);
                let session = self
                    .create_fresh_dedicated_session(deadline, observation)
                    .await?;
                return Ok(ClientSession::dedicated(session));
            }

            let slot_permit = match permit {
                Some(permit) => permit,
                None => {
                    match self
                        .acquire_connection_slot(
                            deadline,
                            observation,
                            ticket,
                            demand.expect(
                                "a setup owner without a permit retains destination demand",
                            ),
                        )
                        .await?
                    {
                        ConnectionSlotAcquisition::Permit(permit) => permit,
                        ConnectionSlotAcquisition::Restored => continue,
                        ConnectionSlotAcquisition::Dedicated => {
                            drop(_guard);
                            let session = self
                                .create_fresh_dedicated_session(deadline, observation)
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
                drop(_guard);
                continue;
            }

            let session = self
                .establish_negotiating_session(attempt, slot_permit, deadline, observation)
                .await?;
            self.turn_scheduler.finish_turn(ticket);
            return Ok(session);
        }
    }

    async fn establish_negotiating_session(
        &self,
        attempt: Arc<SetupProgress>,
        slot_permit: ConnectionSlotPermit,
        deadline: Option<ExchangeDeadline>,
        observation: Option<&crate::TransportObservation>,
    ) -> anyhow::Result<ClientSession> {
        let replacement_dial_guard = self.shared_connection.begin_replacement_dial();
        let origin = if self.report_transport_failure {
            match self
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
            self.shared_connection.join_or_begin_transport()
        };
        attempt.start(origin.clone())?;
        if let Some(observation) = observation {
            observation.pending(Arc::clone(&attempt))?;
        }
        // A speculative permit can still be returned to a restored pool.
        // Release the queue reservation only when committing to this dial.
        crate::admission::notify_wire_slot_acquired();
        let endpoint = self.endpoint.for_dial();
        let transport = self
            .lifecycle
            .establish(endpoint.clone(), attempt, Some(slot_permit))
            .await;
        if let Some(deadline) = deadline {
            deadline.check()?;
        }

        self.start_negotiating_session_with_transport(
            transport?,
            origin,
            Some(replacement_dial_guard),
            &endpoint,
        )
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
        crate::admission::notify_wire_slot_acquired();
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

//! Endpoint-owned cache, binding, retirement, and reconnect state.

use std::future::Future;
use std::sync::{Arc, Mutex, MutexGuard, Weak};
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use tokio::time::Instant;

use tacacsrs_logging::{FaultClassified as _, FaultCode};

use super::{ConnectionRetirementReason, Endpoint, EndpointConnector, OperationKind};
use super::catalog::{Catalog, Catalogs};
use super::circuit::OperationCircuit;
use super::diagnostics::RetirementRecord;
use super::health::EndpointHealth;
use super::lifecycle::{EndpointLifecycle, PendingConnection, RouteCutoff, RoutingRuntime};

pub(super) struct CachedConnection<Connection: ?Sized> {
    pub(super) generation: u64,
    pub(super) connection: Arc<Connection>,
}

pub(super) enum Acquisition<Connection: ?Sized> {
    Ready(CachedConnection<Connection>),
    Busy(crate::scheduler::CapacityWait),
    Unavailable,
}

pub(super) enum AcquireFailureKind {
    Establishment,
    Cached(crate::TransportOrigin),
    AdmissionRejected,
    SetupWaitTimeout,
}

pub(super) struct AcquireFailure {
    pub(super) generation: u64,
    pub(super) source: anyhow::Error,
    pub(super) kind: AcquireFailureKind,
}

pub(super) struct EndpointState<Connection: ?Sized> {
    pub(super) connection: Option<CachedConnection<Connection>>,
    pub(super) completed_connect_attempts: u64,
    pub(super) bindings: usize,
    pub(super) unused_since: Option<Instant>,
    pub(super) eviction_epoch: u64,
    pub(super) last_retirement: Option<RetirementRecord>,
    pub(super) health: EndpointHealth,
}

impl<Connection: ?Sized> Default for EndpointState<Connection> {
    fn default() -> Self {
        Self {
            connection: None,
            completed_connect_attempts: 0,
            bindings: 0,
            unused_since: None,
            eviction_epoch: 0,
            last_retirement: None,
            health: EndpointHealth::default(),
        }
    }
}

impl<Connection: ?Sized> EndpointState<Connection> {
    fn setup_failure(
        &mut self,
        generation: u64,
        recovery_interval: Duration,
        source: anyhow::Error,
    ) -> AcquireFailure {
        if source.is::<crate::client::PreflightCapacityTimeout>() {
            return AcquireFailure {
                generation,
                source,
                kind: AcquireFailureKind::SetupWaitTimeout,
            };
        }
        if let Some(elapsed) = source.chain().find_map(|cause| {
            cause
                .downcast_ref::<crate::DeadlineElapsed>()
                .copied()
                .filter(|elapsed| !elapsed.is_server_authoritative())
        }) {
            return AcquireFailure {
                generation,
                source: elapsed.into(),
                kind: AcquireFailureKind::AdmissionRejected,
            };
        }
        let admission_closed = source.chain().any(|cause| {
            cause
                .downcast_ref::<crate::PacketNotSent>()
                .is_some_and(|error| error.fault_code() == FaultCode::ServiceClosed)
        });
        let kind = if admission_closed
            || matches!(
                super::binding::classify_anyhow_exchange_error(&source),
                super::binding::ExchangeFailure::LocalRejection
            ) {
            AcquireFailureKind::AdmissionRejected
        } else {
            // Arm backoff before releasing the factory lock so a fresh caller cannot
            // overtake a failed dial. A local wait does not count as a dial.
            self.completed_connect_attempts = self.completed_connect_attempts.wrapping_add(1);
            self.health.transport_failure(generation, recovery_interval);
            AcquireFailureKind::Establishment
        };
        AcquireFailure {
            generation,
            source,
            kind,
        }
    }

    pub(super) fn lease(&mut self) -> Option<CachedConnection<Connection>> {
        let cached = self.connection.as_ref()?;
        let lease = CachedConnection {
            generation: cached.generation,
            connection: Arc::clone(&cached.connection),
        };
        self.bindings += 1;
        self.cancel_idle();
        Some(lease)
    }

    pub(super) fn adopt(
        &mut self,
        generation: u64,
        connection: Arc<Connection>,
    ) -> CachedConnection<Connection> {
        self.connection = Some(CachedConnection {
            generation,
            connection: Arc::clone(&connection),
        });
        self.bindings += 1;
        self.cancel_idle();
        CachedConnection {
            generation,
            connection,
        }
    }

    pub(super) fn release(&mut self) -> bool {
        self.bindings -= 1;
        self.bindings == 0
    }

    pub(super) fn cancel_idle(&mut self) {
        self.unused_since = None;
        self.eviction_epoch = self.eviction_epoch.wrapping_add(1);
    }

    pub(super) fn start_idle(&mut self, reschedule: bool) -> Option<(Instant, u64)> {
        if self.unused_since.is_some() && !reschedule {
            return None;
        }
        let since = *self.unused_since.get_or_insert_with(Instant::now);
        self.eviction_epoch = self.eviction_epoch.wrapping_add(1);
        Some((since, self.eviction_epoch))
    }

    pub(super) fn retirement_reported(&self, generation: u64) -> bool {
        self.last_retirement
            .is_some_and(|record| record.generation == generation)
    }

    pub(super) fn record_retirement(
        &mut self,
        generation: u64,
        reason: ConnectionRetirementReason,
    ) -> bool {
        if self.retirement_reported(generation) {
            return false;
        }
        self.last_retirement = Some(RetirementRecord {
            generation,
            reason,
            at: Instant::now(),
        });
        true
    }

    pub(super) fn detach(
        &mut self,
        reason: ConnectionRetirementReason,
    ) -> Option<CachedConnection<Connection>> {
        let cached = self.connection.take()?;
        self.record_retirement(cached.generation, reason);
        self.cancel_idle();
        Some(cached)
    }
}

/// Shared state for one endpoint across catalog publications.
pub(super) struct EndpointSlot<Connector: EndpointConnector> {
    pub(super) endpoint: Endpoint,
    pub(super) cutoff: RouteCutoff,
    circuits: [Arc<OperationCircuit>; 3],
    pool: Arc<TransportPool<Connector>>,
}

/// Connection state is shared across compatible routes; circuits belong to the route.
pub(super) struct TransportPool<Connector: EndpointConnector> {
    pub(super) log_identity: crate::endpoint::PoolLogIdentity,
    state: Mutex<EndpointState<Connector::Connection>>,
    connect_lock: Arc<tokio::sync::Mutex<()>>,
    setup_changed: Arc<tokio::sync::Notify>,
    // Route commits check these fences without acquiring endpoint locks while
    // holding several transport-origin locks. All writes hold the state lock.
    generation: AtomicU64,
    failed_generation: AtomicU64,
    pub(super) lifecycle: Arc<EndpointLifecycle<Connector>>,
    runtime: Weak<RoutingRuntime<Connector>>,
}

/// Unlock before broadcasting. A woken queue head can then probe the pool
/// without joining another FIFO behind the connection factory.
struct FactoryOwner {
    guard: Option<tokio::sync::OwnedMutexGuard<()>>,
    changed: Arc<tokio::sync::Notify>,
}

impl Drop for FactoryOwner {
    fn drop(&mut self) {
        drop(self.guard.take());
        self.changed.notify_waiters();
    }
}

impl<Connector: EndpointConnector> TransportPool<Connector> {
    pub(super) fn pool_log_identity(&self) -> Arc<tacacsrs_logging::EndpointLogIdentity> {
        self.log_identity
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    pub(super) fn state(&self) -> MutexGuard<'_, EndpointState<Connector::Connection>> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    pub(super) fn generation(&self) -> u64 {
        self.generation.load(Ordering::Acquire)
    }

    fn publish_setup(
        &self,
        generation: u64,
        operation: OperationKind,
        recovery_interval: Duration,
        result: anyhow::Result<PendingConnection<Connector>>,
    ) {
        let mut state = self.state();
        if self.generation() != generation || self.lifecycle.ensure_open().is_err() {
            return;
        }
        let failure = match result {
            Ok(pending) => {
                state.completed_connect_attempts = state.completed_connect_attempts.wrapping_add(1);
                state.connection = Some(CachedConnection {
                    generation,
                    connection: pending.adopt(),
                });
                state.cancel_idle();
                None
            }
            Err(error) => {
                let failure = state.setup_failure(generation, recovery_interval, error);
                if !matches!(failure.kind, AcquireFailureKind::Establishment) {
                    return;
                }
                Some(failure.source)
            }
        };
        drop(state);
        let Some(runtime) = self.runtime.upgrade() else {
            return;
        };
        let retained = runtime.with_catalogs(|catalogs| {
            catalogs.live().rev().find_map(|catalog| {
                catalog
                    .endpoints
                    .iter()
                    .find(|slot| std::ptr::eq(slot.pool.as_ref(), self))
                    .cloned()
            })
        });
        if let Some(error) = failure {
            if let Some(slot) = retained {
                slot.note_factory_failure(&runtime, operation, generation, recovery_interval);
            }
            tracing::debug!(server.name = %self.lifecycle.endpoint_name, error = %error,
                    "Upstream pool setup did not complete");
        } else if let Some(slot) = retained {
            slot.schedule_unused(None, false);
        }
    }
}

impl<Connector: EndpointConnector> std::ops::Deref for EndpointSlot<Connector> {
    type Target = TransportPool<Connector>;
    fn deref(&self) -> &Self::Target {
        &self.pool
    }
}

impl<Connector: EndpointConnector> EndpointSlot<Connector> {
    pub(super) fn new(
        endpoint: Endpoint,
        lifecycle: Arc<EndpointLifecycle<Connector>>,
        runtime: Weak<RoutingRuntime<Connector>>,
    ) -> Self {
        let log_identity =
            Arc::new(std::sync::RwLock::new(endpoint.prepared().log_identity().clone()));
        Self {
            endpoint,
            cutoff: RouteCutoff::default(),
            circuits: Default::default(),
            pool: Arc::new(TransportPool {
                log_identity,
                state: Mutex::new(EndpointState::default()),
                connect_lock: Arc::default(),
                setup_changed: Arc::default(),
                generation: AtomicU64::new(0),
                failed_generation: AtomicU64::new(u64::MAX),
                lifecycle,
                runtime,
            }),
        }
    }

    pub(super) fn alias(&self, endpoint: Endpoint) -> Self {
        Self {
            endpoint,
            cutoff: RouteCutoff::default(),
            circuits: Default::default(),
            pool: Arc::clone(&self.pool),
        }
    }

    pub(super) fn shares_pool(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.pool, &other.pool)
    }

    pub(super) fn runtime(&self) -> Option<Arc<RoutingRuntime<Connector>>> {
        self.runtime.upgrade()
    }

    pub(super) fn circuit(&self, operation: OperationKind) -> &Arc<OperationCircuit> {
        &self.circuits[operation.index()]
    }

    pub(super) fn is_open(&self) -> bool {
        self.lifecycle.ensure_open().is_ok()
            && self.cutoff.get().is_none_or(|at| at > Instant::now())
    }

    pub(super) fn can_rebind(&self, generation: u64) -> bool {
        self.is_open()
            && self
                .state()
                .connection
                .as_ref()
                .is_none_or(|cached| cached.generation != generation)
    }

    pub(super) fn is_current(&self, generation: u64) -> bool {
        self.generation() == generation
            && self.failed_generation.load(Ordering::Acquire) != generation
    }

    pub(super) fn begin_connect(
        &self,
        state: &mut EndpointState<Connector::Connection>,
        interval: Duration,
    ) -> Option<u64> {
        let generation = self.generation().wrapping_add(1);
        if !state.health.begin_connect(generation, interval) {
            return None;
        }
        self.generation.store(generation, Ordering::Release);
        Some(generation)
    }

    pub(super) fn detach_failed(
        &self,
        state: &mut EndpointState<Connector::Connection>,
        generation: u64,
        reason: ConnectionRetirementReason,
    ) -> Option<CachedConnection<Connector::Connection>> {
        self.failed_generation.store(generation, Ordering::Release);
        state.detach(reason)
    }

    pub(super) fn record_completed(
        &self,
        generation: u64,
        operation: OperationKind,
        origin: &crate::TransportOrigin,
        operation_health: bool,
    ) -> bool {
        let mut state = self.state();
        if !self.is_current(generation)
            || state
                .connection
                .as_ref()
                .is_none_or(|cached| cached.generation != generation)
        {
            return false;
        }
        origin
            .with_current(|| {
                if operation_health {
                    state.health.completed(
                        generation,
                        origin.shared_epoch(),
                        operation,
                        origin.connected_at(),
                    );
                }
            })
            .is_some()
    }

    fn lease(
        &self,
        connector: &Connector,
    ) -> Result<Option<CachedConnection<Connector::Connection>>, AcquireFailure> {
        let mut state = self.state();
        let Some(cached) = state.connection.as_ref() else {
            return Ok(None);
        };
        if let Some(origin) = connector.transport_failure_origin(&cached.connection) {
            if origin
                .with_current(|| {
                    connector
                        .transport_failure_origin(&cached.connection)
                        .is_some_and(|recorded| recorded.same_source(&origin))
                })
                .unwrap_or(false)
            {
                return Err(AcquireFailure {
                    generation: cached.generation,
                    source: anyhow::anyhow!("The cached TACACS+ transport failed"),
                    kind: AcquireFailureKind::Cached(origin),
                });
            }
        }
        let lease = state.lease();
        self.lifecycle.cancel_eviction();
        Ok(lease)
    }

    /// Leases the cached owner or serializes one connection attempt.
    pub(super) async fn acquire(
        &self,
        connector: &Connector,
        operation: OperationKind,
        recovery_interval: Duration,
        catalog: &Catalog<Connector>,
        admission: &crate::admission::AdmissionContext,
    ) -> Result<Acquisition<Connector::Connection>, AcquireFailure> {
        self.lifecycle
            .ensure_open()
            .map_err(|source| AcquireFailure {
                generation: self.generation(),
                source,
                kind: AcquireFailureKind::Establishment,
            })?;
        if let Some(cached) = self.lease(connector)? {
            return Ok(Acquisition::Ready(cached));
        }
        let previous = self.state().completed_connect_attempts;
        let changed = self.setup_changed.clone().notified_owned();
        let guard = match self.connect_lock.clone().try_lock_owned() {
            Ok(guard) => guard,
            Err(_) if admission.mode == crate::admission::AcquisitionMode::Probe => {
                return Ok(Acquisition::Busy(crate::scheduler::CapacityWait::new(changed)));
            }
            Err(_) => {
                let server_dl = self
                    .endpoint
                    .prepared()
                    .connection_timeout()
                    .and_then(|d| crate::RequestDeadline::after(d).ok());
                let stage_dl = admission.setup_deadline(server_dl);
                let wait_guard = admission.wait(stage_dl).map_err(|source| AcquireFailure {
                    generation: self.generation(),
                    source,
                    kind: AcquireFailureKind::AdmissionRejected,
                })?;
                let lock_fut = self.connect_lock.clone().lock_owned();
                let guard = match stage_dl {
                    Some(dl) => dl.run(lock_fut).await.map_err(|elapsed| AcquireFailure {
                        generation: self.generation(),
                        source: elapsed.into(),
                        kind: AcquireFailureKind::SetupWaitTimeout,
                    })?,
                    None => lock_fut.await,
                };
                wait_guard.finish_pre_session_wait();
                guard
            }
        };
        let owner = FactoryOwner {
            guard: Some(guard),
            changed: Arc::clone(&self.setup_changed),
        };
        self.lifecycle
            .ensure_open()
            .map_err(|source| AcquireFailure {
                generation: self.generation(),
                source,
                kind: AcquireFailureKind::Establishment,
            })?;
        if let Some(cached) = self.lease(connector)? {
            return Ok(Acquisition::Ready(cached));
        }
        if self.state().completed_connect_attempts != previous {
            return Ok(Acquisition::Unavailable);
        }
        let generation = {
            let mut state = self.state();
            let Some(generation) = self.begin_connect(&mut state, recovery_interval) else {
                tracing::debug!(
                    server.name = self.endpoint.name(),
                    server.addr = %self.endpoint.prepared().address(),
                    "Deferring shared reconnect until recovery interval elapses"
                );
                return Ok(Acquisition::Unavailable);
            };
            generation
        };
        admission.begin_alternate_selection();
        let mut prepared = self.endpoint.prepared().clone();
        prepared.pool_identity = Some(Arc::clone(&self.log_identity));
        if catalog.endpoints.iter().any(|member| {
            member.shares_pool(self)
                && member.endpoint.supports(OperationKind::Accounting)
                && member.endpoint.prepared().supports_accounting()
        }) {
            prepared = prepared.with_supports_accounting(true);
        }
        let result = if admission.mode == crate::admission::AcquisitionMode::Probe {
            // A lazy native client is usually ready in one poll. If it needs
            // preflight or cleanup, the pool finishes it independently of the
            // request that discovered the cold endpoint.
            let mut factory = Box::pin(crate::admission::pool_factory(
                self.lifecycle.factory(prepared, operation),
            ));
            match factory
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop()))
            {
                Poll::Ready(result) => result,
                Poll::Pending => {
                    let pool = Arc::downgrade(&self.pool);
                    self.lifecycle
                        .spawn_setup(async move {
                            let _owner = owner;
                            let result = factory.await;
                            if let Some(pool) = pool.upgrade() {
                                pool.publish_setup(
                                    generation,
                                    operation,
                                    recovery_interval,
                                    result,
                                );
                            }
                            Ok(())
                        })
                        .map_err(|source| AcquireFailure {
                            generation,
                            source,
                            kind: AcquireFailureKind::Establishment,
                        })?;
                    return Ok(Acquisition::Busy(crate::scheduler::CapacityWait::new(changed)));
                }
            }
        } else {
            self.lifecycle.connect(prepared, operation, admission).await
        };
        let mut state = self.state();
        let pending =
            result.map_err(|source| state.setup_failure(generation, recovery_interval, source))?;
        state.completed_connect_attempts = state.completed_connect_attempts.wrapping_add(1);
        self.lifecycle
            .ensure_open()
            .map_err(|source| AcquireFailure {
                generation,
                source,
                kind: AcquireFailureKind::Establishment,
            })?;
        Ok(Acquisition::Ready(state.adopt(generation, pending.adopt())))
    }

    /// Starts or reschedules eviction from the original unused-since instant.
    pub(super) fn schedule_unused(
        self: &Arc<Self>,
        fallback_catalog: Option<&Arc<Catalog<Connector>>>,
        reschedule: bool,
    ) {
        let Some(runtime) = self.runtime.upgrade() else {
            return;
        };
        let timeout = runtime.idle_timeout();
        runtime.with_catalogs(|catalogs| {
            self.pool.schedule_unused_with_activity(
                self.pool.is_preferred(catalogs, fallback_catalog),
                fallback_catalog.map(Arc::downgrade),
                timeout,
                reschedule,
            );
        });
    }
}

impl<Connector: EndpointConnector> TransportPool<Connector> {
    fn is_preferred(
        &self,
        catalogs: &Catalogs<Connector>,
        fallback: Option<&Arc<Catalog<Connector>>>,
    ) -> bool {
        // A reload can replace every logical alias without replacing the physical pool.
        let preference = |catalog: &Arc<Catalog<Connector>>| {
            catalog
                .endpoints
                .iter()
                .position(|slot| std::ptr::eq(slot.pool.as_ref(), self))
                .map(|index| catalog.is_active_anywhere(index))
        };
        catalogs
            .live()
            .rev()
            .find_map(|catalog| preference(&catalog))
            .or_else(|| {
                fallback
                    .filter(|catalog| !catalogs.is_published(catalog))
                    .and_then(preference)
            })
            .unwrap_or(false)
    }

    fn schedule_unused_with_activity(
        self: &Arc<Self>,
        active: bool,
        fallback_catalog: Option<Weak<Catalog<Connector>>>,
        timeout: Duration,
        reschedule: bool,
    ) {
        let mut state = self.state();
        if state.connection.is_none() || active || state.bindings != 0 {
            state.cancel_idle();
            self.lifecycle.cancel_eviction();
            return;
        }
        let Some((since, epoch)) = state.start_idle(reschedule) else {
            return;
        };
        let pool = Arc::downgrade(self);
        let generation = self.generation();
        self.lifecycle.schedule_eviction(async move {
            let deadline = since.checked_add(timeout).ok_or_else(|| {
                anyhow::anyhow!("The upstream idle deadline exceeds the monotonic clock")
            })?;
            tokio::time::sleep_until(deadline).await;
            let Some(pool) = pool.upgrade() else {
                return Ok(());
            };
            let Some(runtime) = pool.runtime.upgrade() else {
                return Ok(());
            };
            let detached = runtime.with_catalogs(|catalogs| {
                let fallback = fallback_catalog.as_ref().and_then(Weak::upgrade);
                let active = pool.is_preferred(catalogs, fallback.as_ref());
                let mut state = pool.state();
                if state.unused_since != Some(since)
                    || state.eviction_epoch != epoch
                    || pool.generation() != generation
                    || state.bindings != 0
                    || active
                {
                    return None;
                }
                let reported = state.retirement_reported(generation);
                state
                    .detach(ConnectionRetirementReason::IdleExpiry)
                    .map(|cached| (cached, reported))
            });
            if let Some((detached, reported)) = detached {
                if !reported {
                    crate::telemetry::log_connection_retired(
                        &pool.pool_log_identity(),
                        detached.generation,
                        ConnectionRetirementReason::IdleExpiry,
                        None,
                        None,
                        None,
                    );
                }
                pool.lifecycle
                    .retire_detached(detached.connection, super::lifecycle::Drain::Idle);
            }
            Ok(())
        });
    }
}

impl<Connector: EndpointConnector> Drop for TransportPool<Connector> {
    fn drop(&mut self) {
        if let Some(runtime) = self.runtime.upgrade() {
            runtime.discard_idle(&self.lifecycle);
        }
    }
}

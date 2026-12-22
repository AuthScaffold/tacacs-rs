//! Endpoint setup ownership and deadline-bound retirement across catalogs.

use std::sync::{Arc, Mutex, RwLock};

use anyhow::{Context, ensure};
use tokio::sync::{oneshot, watch};
use tokio::time::Instant;

use crate::{PreparedEndpoint, RequestDeadline};
use crate::connection::failure::{combine_results, record_failure};
use crate::connection::task::DriverTask;

use super::{Endpoint, EndpointConnector, OperationKind};
use super::catalog::{Catalog, Catalogs};

/// Maximum graceful retirement wait before forcing connector cleanup.
const FAILURE_RETIREMENT_BUDGET: std::time::Duration = std::time::Duration::from_secs(1);

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Drain {
    Idle,
    Failed,
}

#[derive(Clone)]
pub(super) struct RouteCutoff(watch::Sender<Option<Instant>>);

impl Default for RouteCutoff {
    fn default() -> Self {
        Self(watch::Sender::new(None))
    }
}

impl RouteCutoff {
    pub(super) fn get(&self) -> Option<Instant> {
        *self.0.borrow()
    }

    pub(super) fn shorten(&self, deadline: RequestDeadline) {
        let expiry = deadline.expires_at();
        self.0.send_if_modified(|current| {
            if current.is_some_and(|at| at <= expiry) {
                return false;
            }
            *current = Some(expiry);
            true
        });
    }

    pub(super) async fn expired(&self) {
        let mut updates = self.0.subscribe();
        loop {
            let expiry = *updates.borrow_and_update();
            if let Some(at) = expiry {
                if at <= Instant::now()
                    || tokio::time::timeout_at(at, updates.changed())
                        .await
                        .is_err()
                {
                    return;
                }
            } else {
                let _ = updates.changed().await;
            }
        }
    }
}

struct State<Connection: ?Sized> {
    retired_routes: Vec<(String, RouteCutoff)>,
    closed: bool,
    cutoff: Option<RequestDeadline>,
    connections: Vec<Arc<Connection>>,
    setups: Vec<Arc<DriverTask>>,
    cleanups: Vec<Arc<DriverTask>>,
    runtime: Option<tokio::runtime::Handle>,
    retirement: Option<Arc<DriverTask>>,
    eviction: Option<Arc<DriverTask>>,
}

pub(super) struct EndpointLifecycle<Connector: EndpointConnector> {
    pub(super) endpoint_name: String,
    endpoint_identity: Option<Arc<()>>,
    connector: Arc<Connector>,
    state: Mutex<State<Connector::Connection>>,
    closed: tokio::sync::Notify,
    _payload: crate::PreparationPayload,
}

struct SetupGuard(Arc<DriverTask>);

pub(super) struct PendingConnection<Connector: EndpointConnector> {
    owner: Arc<EndpointLifecycle<Connector>>,
    connection: Arc<Connector::Connection>,
    adopted: bool,
}

impl<Connector: EndpointConnector> PendingConnection<Connector> {
    pub(super) fn adopt(mut self) -> Arc<Connector::Connection> {
        self.adopted = true;
        self.connection.clone()
    }
}

impl<Connector: EndpointConnector> Drop for PendingConnection<Connector> {
    fn drop(&mut self) {
        if !self.adopted {
            self.owner.abandon(self.connection.clone());
        }
    }
}

impl Drop for SetupGuard {
    fn drop(&mut self) {
        self.0.abort();
    }
}

impl<Connector: EndpointConnector> EndpointLifecycle<Connector> {
    pub(super) fn new(connector: Arc<Connector>, endpoint_name: &str) -> Self {
        Self {
            endpoint_name: endpoint_name.to_owned(),
            endpoint_identity: None,
            connector,
            state: Mutex::new(State {
                retired_routes: Vec::new(),
                closed: false,
                cutoff: None,
                connections: Vec::new(),
                setups: Vec::new(),
                cleanups: Vec::new(),
                runtime: None,
                retirement: None,
                eviction: None,
            }),
            closed: tokio::sync::Notify::new(),
            _payload: crate::PreparationPayload::default(),
        }
    }

    pub(super) fn for_endpoint(connector: Arc<Connector>, endpoint: &Endpoint) -> Self {
        let mut lifecycle = Self::new(connector, endpoint.name());
        lifecycle.endpoint_identity = Some(endpoint.identity());
        lifecycle._payload = endpoint.prepared().preparation_payload.clone();
        lifecycle
    }

    pub(super) fn record_retired_route(&self, name: &str, cutoff: &RouteCutoff) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !state
            .retired_routes
            .iter()
            .any(|(_, old)| old.0.same_channel(&cutoff.0))
        {
            state.retired_routes.push((name.to_owned(), cutoff.clone()));
        }
    }

    pub(super) fn shorten_routes(
        self: &Arc<Self>,
        deadline: &mut impl FnMut(&str) -> RequestDeadline,
    ) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        // Once the pool itself drains, its cleanup deadline must remain selectable
        // even if the last catalog has already dropped.
        let draining = state.cutoff.is_some();
        if !draining {
            state
                .retired_routes
                .retain(|(_, cutoff)| cutoff.0.sender_count() > 1);
        }
        let routes = state.retired_routes.clone();
        drop(state);
        for (name, cutoff) in routes {
            cutoff.shorten(deadline(&name));
        }
        if draining {
            self.retire_pool();
        }
    }

    pub(super) fn reusable(&self) -> bool {
        let state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        !state.closed && state.cutoff.is_none()
    }

    pub(super) fn retire_pool(self: &Arc<Self>) {
        let last = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .retired_routes
            .iter()
            .filter_map(|(_, cutoff)| cutoff.get())
            .max();
        if let Some(at) = last {
            // An immediate cutoff must reject work on existing handles before
            // publication returns, even if the cleanup task has not run yet.
            if at <= Instant::now() {
                self.close();
            }
            self.retire(RequestDeadline::at(at));
        }
    }

    pub(super) fn connector(&self) -> &Connector {
        &self.connector
    }

    pub(super) fn ensure_open(&self) -> anyhow::Result<()> {
        let state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        ensure!(
            !state.closed && state.cutoff.is_none_or(|deadline| deadline.check().is_ok()),
            "The TACACS+ endpoint is retired"
        );
        Ok(())
    }

    pub(super) fn retirement_snapshot(
        &self,
        now: tokio::time::Instant,
    ) -> (bool, Option<std::time::Duration>) {
        let state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let remaining = state
            .cutoff
            .map(|deadline| deadline.expires_at().saturating_duration_since(now));
        (state.closed || remaining.is_some_and(|time| time.is_zero()), remaining)
    }

    pub(super) fn factory(
        self: &Arc<Self>,
        endpoint: PreparedEndpoint,
        operation: OperationKind,
    ) -> impl std::future::Future<Output = anyhow::Result<PendingConnection<Connector>>> + Send + 'static
    {
        let owner = Arc::downgrade(self);
        let connector = Arc::clone(&self.connector);
        async move {
            if let Some(owner) = owner.upgrade() {
                owner.reap_unused_connections().await;
            }
            let connection = connector.connect(endpoint, operation).await?;
            let Some(owner) = owner.upgrade() else {
                connector.close(&connection);
                anyhow::bail!("The TACACS+ endpoint owner was dropped");
            };
            {
                let mut state = owner
                    .state
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if state.closed {
                    drop(state);
                    connector.close(&connection);
                    anyhow::bail!("The TACACS+ endpoint is retired");
                }
                state.runtime = Some(tokio::runtime::Handle::current());
                state.connections.push(connection.clone());
            }
            let pending = PendingConnection {
                owner,
                connection,
                adopted: false,
            };
            pending.owner.ensure_open()?;
            Ok(pending)
        }
    }

    pub(super) fn spawn_setup(
        &self,
        setup: impl std::future::Future<Output = anyhow::Result<()>> + Send + 'static,
    ) -> anyhow::Result<Arc<DriverTask>> {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        ensure!(
            !state.closed && state.cutoff.is_none_or(|deadline| deadline.check().is_ok()),
            "The TACACS+ endpoint is retired"
        );
        state.setups.retain(|task| !task.is_finished());
        state.runtime = Some(tokio::runtime::Handle::current());
        let task = Arc::new(DriverTask::spawn(setup));
        state.setups.push(task.clone());
        Ok(task)
    }

    pub(super) async fn connect(
        self: &Arc<Self>,
        endpoint: PreparedEndpoint,
        operation: OperationKind,
        admission: &crate::admission::AdmissionContext,
    ) -> anyhow::Result<PendingConnection<Connector>> {
        let (sender, receiver) = oneshot::channel();
        let factory = self.factory(endpoint, operation);
        let task = self.spawn_setup(admission.caller_setup(async move {
            let _delivered = sender.send(factory.await);
            Ok(())
        }))?;
        let _setup = SetupGuard(task);
        let connection = receiver
            .await
            .context("TACACS+ endpoint setup was cancelled")??;
        self.ensure_open()?;
        Ok(connection)
    }

    fn abandon(self: &Arc<Self>, connection: Arc<Connector::Connection>) {
        self.connector.close(&connection);
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if state.closed
            || !state
                .connections
                .iter()
                .any(|current| Arc::ptr_eq(current, &connection))
        {
            return;
        }
        state.cleanups.retain(|task| !task.is_finished());
        let Some(runtime) = state.runtime.clone() else {
            return;
        };
        let owner = Arc::downgrade(self);
        let connector = self.connector.clone();
        state
            .cleanups
            .push(Arc::new(DriverTask::spawn_on(&runtime, async move {
                let result = connector
                    .close_and_join(&connection, RequestDeadline::at(tokio::time::Instant::now()))
                    .await;
                if let Some(owner) = owner.upgrade() {
                    owner
                        .state
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .connections
                        .retain(|current| !Arc::ptr_eq(current, &connection));
                }
                result
            })));
    }

    /// Gives established sessions a bounded grace period on a detached connection.
    pub(super) fn retire_detached(&self, connection: Arc<Connector::Connection>, drain: Drain) {
        match drain {
            Drain::Idle => self.connector.close(&connection),
            Drain::Failed => self.connector.close_for_bounded_drain(&connection),
        }
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if state.closed {
            return;
        }
        state.cleanups.retain(|task| !task.is_finished());
        let Some(runtime) = state.runtime.clone() else {
            return;
        };
        let connector = self.connector.clone();
        let deadline = RequestDeadline::at(Instant::now() + FAILURE_RETIREMENT_BUDGET);
        state
            .cleanups
            .push(Arc::new(DriverTask::spawn_on(&runtime, async move {
                // Idle eviction need not interrupt a direct conversation. On a
                // failed generation, even a parked prompt must release its socket.
                let retired = deadline.run(connector.retire(&connection)).await;
                if drain == Drain::Failed || retired.is_err() {
                    connector.close_and_join(&connection, deadline).await?;
                }
                Ok(())
            })));
    }

    async fn reap_unused_connections(&self) {
        let unused = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .connections
            .iter()
            .filter(|connection| Arc::strong_count(connection) == 1)
            .cloned()
            .collect::<Vec<_>>();
        for connection in unused {
            self.connector.close(&connection);
            if let Err(error) = self
                .connector
                .close_and_join(&connection, RequestDeadline::at(tokio::time::Instant::now()))
                .await
            {
                tracing::debug!(
                    endpoint = %self.endpoint_name,
                    error = %format_args!("{error:#}"),
                    "Retired connection cleanup reported error"
                );
            }
            self.state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .connections
                .retain(|current| !Arc::ptr_eq(current, &connection));
        }
    }

    pub(super) fn close(&self) {
        let connections = {
            let mut state = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            state.closed = true;
            self.closed.notify_waiters();
            if let Some(eviction) = &state.eviction {
                eviction.abort();
            }
            for setup in &state.setups {
                setup.abort();
            }
            state.connections.clone()
        };
        for connection in connections {
            self.connector.close(&connection);
        }
    }

    pub(super) async fn wait_closed(&self) {
        loop {
            let closed = self.closed.notified();
            tokio::pin!(closed);
            closed.as_mut().enable();
            if self.ensure_open().is_err() {
                return;
            }
            closed.await;
        }
    }

    async fn join_connections(&self, deadline: RequestDeadline) -> anyhow::Result<()> {
        self.close();
        let setups = {
            let state = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            state.setups.clone()
        };
        let mut failure = None;
        for task in setups {
            if let Err(error) = task.join_until(deadline).await {
                record_failure(&mut failure, error);
            }
        }
        let (mut cleanups, connections) = {
            let state = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            (state.cleanups.clone(), state.connections.clone())
        };
        if let Some(eviction) = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .eviction
            .take()
        {
            cleanups.push(eviction);
        }
        for task in cleanups {
            if let Err(error) = task.join_until(deadline).await {
                record_failure(&mut failure, error);
            }
        }
        for connection in connections {
            if let Err(error) = self.connector.close_and_join(&connection, deadline).await {
                record_failure(&mut failure, error);
            }
        }
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.connections.clear();
        state.setups.retain(|task| !task.is_finished());
        state.cleanups.retain(|task| !task.is_finished());
        failure.map_or(Ok(()), Err)
    }

    pub(super) fn cancel_eviction(&self) {
        let state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(task) = &state.eviction {
            task.abort();
        }
    }

    pub(super) fn schedule_eviction(
        &self,
        future: impl std::future::Future<Output = anyhow::Result<()>> + Send + 'static,
    ) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(previous) = state.eviction.take() {
            previous.abort();
            state.cleanups.push(previous);
        }
        state.cleanups.retain(|task| !task.is_finished());
        if !state.closed {
            if let Some(runtime) = &state.runtime {
                state.eviction = Some(Arc::new(DriverTask::spawn_on(runtime, future)));
            }
        }
    }

    pub(super) fn retire(self: &Arc<Self>, deadline: RequestDeadline) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if state
            .cutoff
            .is_some_and(|current| current.expires_at() <= deadline.expires_at())
        {
            return;
        }
        if let Some(previous) = state.retirement.take() {
            previous.abort();
        }
        state.cutoff = Some(deadline);
        let owner = Arc::downgrade(self);
        state.retirement = Some(Arc::new(DriverTask::spawn(async move {
            tokio::time::sleep_until(deadline.expires_at()).await;
            if let Some(owner) = owner.upgrade() {
                owner.join_connections(deadline).await?;
            }
            Ok(())
        })));
    }

    fn finish_retirement(self: &Arc<Self>) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let (Some(cutoff), Some(runtime)) = (state.cutoff, state.runtime.clone()) else {
            return;
        };
        if state.closed || cutoff.check().is_err() {
            return;
        }
        // No catalog can bind here again. Start draining now, but leave time
        // for a clean writer shutdown without extending the original cutoff.
        if let Some(timer) = state.retirement.take() {
            timer.abort();
        }
        let owner = Arc::downgrade(self);
        state.retirement = Some(Arc::new(DriverTask::spawn_on(&runtime, async move {
            if let Some(owner) = owner.upgrade() {
                owner.join_connections(cutoff).await?;
            }
            Ok(())
        })));
    }

    pub(super) async fn close_and_join(&self, deadline: RequestDeadline) -> anyhow::Result<()> {
        let result = self.join_connections(deadline).await;
        let retirement = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .retirement
            .clone();
        if let Some(task) = retirement {
            task.abort();
            let joined = task.join_until(deadline).await;
            return combine_results(result, joined);
        }
        result
    }

    fn is_unused(&self) -> bool {
        let state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.cutoff.is_none()
            && state.connections.is_empty()
            && state.setups.iter().all(|task| task.is_finished())
            && state.cleanups.iter().all(|task| task.is_finished())
    }

    fn is_retiring(&self) -> bool {
        let state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        !state.retired_routes.is_empty()
            && (!state.closed
                || state
                    .retirement
                    .as_ref()
                    .is_some_and(|task| !task.is_finished()))
    }

    fn finished(&self) -> bool {
        let state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.closed
            && state
                .retirement
                .as_ref()
                .is_some_and(|task| task.is_finished())
    }
}

impl<Connector: EndpointConnector> Drop for EndpointLifecycle<Connector> {
    fn drop(&mut self) {
        self.close();
    }
}

pub(super) struct RoutingRuntime<Connector: EndpointConnector> {
    state: Mutex<(bool, Vec<Arc<EndpointLifecycle<Connector>>>)>,
    publication: RwLock<Catalogs<Connector>>,
    idle_timeout: Mutex<std::time::Duration>,
}

impl<Connector: EndpointConnector> Default for RoutingRuntime<Connector> {
    fn default() -> Self {
        Self {
            state: Mutex::new((false, Vec::new())),
            publication: RwLock::default(),
            idle_timeout: Mutex::new(std::time::Duration::from_secs(60)),
        }
    }
}

impl<Connector: EndpointConnector> RoutingRuntime<Connector> {
    pub(super) fn idle_timeout(&self) -> std::time::Duration {
        *self
            .idle_timeout
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    pub(super) fn set_idle_timeout(&self, timeout: std::time::Duration) {
        *self
            .idle_timeout
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = timeout;
    }

    pub(super) fn set_initial_catalog(&self, catalog: &Arc<Catalog<Connector>>) {
        self.publication
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .publish(None, catalog);
    }

    pub(super) fn publish_replacement(
        &self,
        previous: &Arc<Catalog<Connector>>,
        replacement: &Arc<Catalog<Connector>>,
    ) {
        self.publication
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .publish(Some(previous), replacement);
    }

    /// Runs settlement against one publication before another catalog can replace it.
    pub(super) fn with_catalogs<Output>(
        &self,
        apply: impl FnOnce(&Catalogs<Connector>) -> Output,
    ) -> Output {
        let published = self
            .publication
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        apply(&published)
    }

    pub(super) fn discard_idle(&self, endpoint: &Arc<EndpointLifecycle<Connector>>) {
        endpoint.finish_retirement();
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .1
            .retain(|lifecycle| !Arc::ptr_eq(endpoint, lifecycle) || !lifecycle.is_unused());
    }

    pub(super) fn retains_endpoint(&self, endpoint: &Endpoint) -> bool {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .1
            .iter()
            .any(|lifecycle| {
                lifecycle
                    .endpoint_identity
                    .as_ref()
                    .is_some_and(|retained| Arc::ptr_eq(retained, &endpoint.identity()))
                    && !lifecycle.finished()
            })
    }

    pub(super) fn retiring_endpoints(&self) -> Vec<Arc<EndpointLifecycle<Connector>>> {
        let endpoints = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .1
            .clone();
        endpoints
            .into_iter()
            .filter(|endpoint| endpoint.is_retiring())
            .collect()
    }

    pub(super) fn register(&self, endpoint: Arc<EndpointLifecycle<Connector>>) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.1.retain(|endpoint| !endpoint.finished());
        if state.0 {
            endpoint.close();
        }
        state.1.push(endpoint);
    }

    pub(super) fn ensure_open(&self) -> anyhow::Result<()> {
        ensure!(
            !self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .0,
            "The routed TACACS+ client is closed"
        );
        Ok(())
    }

    pub(super) fn close(&self) {
        let endpoints = {
            let mut state = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            state.0 = true;
            state.1.clone()
        };
        for endpoint in endpoints {
            endpoint.close();
        }
    }

    pub(super) fn cancel(&self) {
        self.close();
        let endpoints = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .1
            .clone();
        for endpoint in endpoints {
            endpoint.retire(RequestDeadline::at(tokio::time::Instant::now()));
        }
    }

    pub(super) async fn close_and_join(&self, deadline: RequestDeadline) -> anyhow::Result<()> {
        self.close();
        let endpoints = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .1
            .clone();
        let mut failure = None;
        for endpoint in endpoints {
            if let Err(error) = endpoint.close_and_join(deadline).await {
                record_failure(&mut failure, error);
            }
        }
        failure.map_or(Ok(()), Err)
    }
}

#[cfg(test)]
mod tests {
    use std::future::Future;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    use async_trait::async_trait;

    use super::*;
    use crate::ConnectOptions;

    #[derive(Default)]
    struct CleanupConnector {
        joined: AtomicUsize,
    }

    struct CleanupAttempt;

    impl crate::routed::EndpointAttempt for CleanupAttempt {
        fn observed_transport(&self) -> Option<crate::ObservedTransport> {
            Some(crate::ObservedTransport {
                origin: crate::TransportOrigin::fixed(Some(0)),
                phase: crate::TransportPhase::Session,
            })
        }
    }

    #[async_trait]
    impl EndpointConnector for CleanupConnector {
        type Connection = ();
        type Attempt = CleanupAttempt;

        async fn connect(&self, _: PreparedEndpoint, _: OperationKind) -> anyhow::Result<Arc<()>> {
            Ok(Arc::new(()))
        }

        fn start_attempt(&self, _: &Arc<()>) -> Arc<CleanupAttempt> {
            Arc::new(CleanupAttempt)
        }

        fn transport_failure_origin(&self, _: &()) -> Option<crate::TransportOrigin> {
            None
        }

        fn shared_transport_epoch(&self, _: &()) -> Option<u64> {
            Some(0)
        }

        async fn retire(&self, (): &()) {}

        fn close(&self, (): &()) {}

        async fn close_and_join(&self, (): &(), _: RequestDeadline) -> anyhow::Result<()> {
            self.joined.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
    }

    #[tokio::test]
    async fn unclaimed_successful_setup_is_cleaned_without_another_bind() {
        let connector = Arc::new(CleanupConnector::default());
        let lifecycle = Arc::new(EndpointLifecycle::new(connector.clone(), "test"));
        let endpoint = PreparedEndpoint::new(
            crate::ServerAddress::parse("127.0.0.1:49", 49).unwrap(),
            crate::PreparedTransport::Tcp,
            false,
            None,
            ConnectOptions::default(),
        );
        let admission = crate::admission::AdmissionContext::current();
        let mut pending =
            Box::pin(lifecycle.connect(endpoint, OperationKind::Accounting, &admission));
        std::future::poll_fn(|context| {
            assert!(pending.as_mut().poll(context).is_pending());
            std::task::Poll::Ready(())
        })
        .await;
        let task = lifecycle.state.lock().unwrap().setups[0].clone();
        task.join_until(RequestDeadline::after(Duration::from_secs(1)).unwrap())
            .await
            .unwrap();
        assert_eq!(lifecycle.state.lock().unwrap().connections.len(), 1);
        drop(pending);
        tokio::time::timeout(Duration::from_secs(1), async {
            while connector.joined.load(Ordering::SeqCst) == 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("unclaimed connection cleanup must finish independently");
        assert!(lifecycle.state.lock().unwrap().connections.is_empty());
    }

    #[test]
    fn pending_connection_can_be_dropped_outside_runtime_context() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let connector = Arc::new(CleanupConnector::default());
        let lifecycle = Arc::new(EndpointLifecycle::new(connector.clone(), "test"));
        let pending = runtime
            .block_on(lifecycle.connect(
                PreparedEndpoint::new(
                    crate::ServerAddress::parse("127.0.0.1:49", 49).unwrap(),
                    crate::PreparedTransport::Tcp,
                    false,
                    None,
                    ConnectOptions::default(),
                ),
                OperationKind::Accounting,
                &crate::admission::AdmissionContext::current(),
            ))
            .unwrap();
        drop(pending);
        runtime.block_on(async {
            tokio::time::timeout(Duration::from_secs(1), async {
                while connector.joined.load(Ordering::SeqCst) == 0 {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .unwrap();
        });
        assert!(lifecycle.state.lock().unwrap().connections.is_empty());
    }

    #[tokio::test]
    async fn unclaimed_watchdog_connection_closes_its_socket_and_owner() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tacacsrs_protocol::accounting::reply::AccountingReply;
        use tacacsrs_protocol::enumerations::{TacacsAccountingStatus, TacacsFlags};
        use tacacsrs_protocol::packet::{Packet, PacketTrait};
        use tacacsrs_protocol::body::TacacsBodyTrait;
        use crate::{ConnectPreflight, PacketReader, PacketReadResult};

        tokio::time::timeout(Duration::from_secs(2), async {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let lifecycle = Arc::new(EndpointLifecycle::new(
                Arc::new(super::super::NativeConnector::new()),
                "test",
            ));
            let endpoint = PreparedEndpoint::new(
                listener.local_addr().unwrap().try_into().unwrap(),
                crate::PreparedTransport::Tcp,
                true,
                None,
                ConnectOptions::default().with_preflight(ConnectPreflight::AccountingWatchdog),
            );
            let admission = crate::admission::AdmissionContext::current();
            let mut pending =
                Box::pin(lifecycle.connect(endpoint, OperationKind::Accounting, &admission));
            std::future::poll_fn(|context| {
                assert!(pending.as_mut().poll(context).is_pending());
                std::task::Poll::Ready(())
            })
            .await;
            let (mut peer, _) = listener.accept().await.unwrap();
            let PacketReadResult::Success(request) =
                PacketReader::new(None).read_packet(&mut peer).await
            else {
                panic!("watchdog request expected");
            };
            assert!(request
                .header()
                .flags
                .contains(TacacsFlags::TAC_PLUS_SINGLE_CONNECT_FLAG));
            let body = AccountingReply {
                status: TacacsAccountingStatus::TacPlusAcctStatusSuccess,
                server_msg: String::new(),
                data: String::new(),
            }
            .to_bytes()
            .unwrap();
            let mut header = request.header().clone();
            header.seq_no += 1;
            header.length = u32::try_from(body.len()).unwrap();
            peer.write_all(&Packet::new(header, body).unwrap().to_bytes())
                .await
                .unwrap();
            let task = lifecycle.state.lock().unwrap().setups[0].clone();
            task.join_until(RequestDeadline::after(Duration::from_secs(1)).unwrap())
                .await
                .unwrap();
            let connection = Arc::downgrade(&lifecycle.state.lock().unwrap().connections[0]);
            drop(pending);
            assert_eq!(peer.read(&mut [0; 1]).await.unwrap(), 0);
            while connection.upgrade().is_some() {
                tokio::task::yield_now().await;
            }
            assert!(lifecycle.state.lock().unwrap().connections.is_empty());
        })
        .await
        .expect("unclaimed promoted connection must be cleaned independently");
    }
}

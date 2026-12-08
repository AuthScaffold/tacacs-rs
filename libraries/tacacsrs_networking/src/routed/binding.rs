//! Captured endpoint bindings and generation-fenced upstream outcome reports.

use std::sync::{Arc, Mutex};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use super::{Endpoint, EndpointConnector, NativeConnector, OperationKind, RoutedClient};
use super::catalog::CachedConnection;
use super::circuit::RecoveryPermit;
use super::client::{FailureKind, FailureReport};
use super::request::{AttemptState, RejectedEndpoint};

/// Classification of an exchange error returned inside [`BoundEndpoint::run_exchange_deadlines`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExchangeFailure {
    /// Local validation rejected the request before upstream transmission.
    LocalRejection,
    /// The exchange enforced its execution deadline or timer and timed out.
    TimedOut,
    /// Upstream transport or protocol I/O failed.
    Upstream,
}

/// Returns `true` when `error`'s causal chain contains an elapsed deadline or timeout.
#[must_use]
pub fn is_anyhow_timeout(error: &anyhow::Error) -> bool {
    error.chain().any(|cause| {
        cause.is::<crate::DeadlineElapsed>()
            || cause.is::<tokio::time::error::Elapsed>()
            || cause
                .downcast_ref::<std::io::Error>()
                .is_some_and(|io| io.kind() == std::io::ErrorKind::TimedOut)
    })
}

/// Classifies an [`anyhow::Error`] from a conversation or transport operation.
#[must_use]
pub fn classify_anyhow_exchange_error(error: &anyhow::Error) -> ExchangeFailure {
    if error.is::<crate::InvalidConversationRequest>() {
        ExchangeFailure::LocalRejection
    } else if is_anyhow_timeout(error) {
        ExchangeFailure::TimedOut
    } else {
        ExchangeFailure::Upstream
    }
}

/// How a binding with an open circuit can close that circuit.
pub(super) enum RecoveryClaim {
    Trial(RecoveryPermit),
    LastResort(RecoveryPermit),
}

struct BindingReport {
    reported: AtomicBool,
    completed: AtomicBool,
    revision: AtomicU64,
    recovery: Option<RecoveryClaim>,
    request: Arc<Mutex<AttemptState>>,
    transport: crate::TransportObservation,
}

impl BindingReport {
    fn fail_recovery(&self) {
        if let Some(RecoveryClaim::Trial(permit) | RecoveryClaim::LastResort(permit)) =
            &self.recovery
        {
            if let Some(origin) = self.transport.origin() {
                let _current = origin.with_current(|| permit.fail());
            }
        }
    }

    fn origin(&self) -> Option<crate::TransportOrigin> {
        let origin = self.transport.origin();
        if origin.is_none() {
            log::debug!("Ignoring a routed outcome without an observed session or started transport attempt");
        }
        origin
    }
}

/// Reports an upstream attempt that its deadline interrupted.
///
/// Call [`Self::disarm`] after a valid reply or a local validation failure.
/// Call [`Self::fail`] after an upstream I/O failure.
///
/// Dropping an armed observation after its deadline records a server timeout.
/// Dropping it before its deadline records nothing, because caller cancellation
/// does not prove that the server failed. Arm it only during upstream I/O.
///
/// Each binding records at most one failure. The first report from the
/// binding or any of its observations decides the effect. Reports update the
/// captured connection generation synchronously. The endpoint lifecycle owns
/// connection retirement.
pub struct FailureObservation<Connector: EndpointConnector> {
    client: RoutedClient<Connector>,
    index: usize,
    operation: OperationKind,
    generation: u64,
    report: Arc<BindingReport>,
    deadline: crate::RequestDeadline,
    armed: bool,
}

impl<Connector: EndpointConnector> FailureObservation<Connector> {
    /// Marks a valid response or local validation failure as non-interrupted.
    pub fn disarm(&mut self) {
        self.armed = false;
    }

    /// Records an upstream I/O failure now.
    ///
    /// A transport failure detaches the shared connection and opens the
    /// endpoint's circuits for every supported operation. An elapsed server
    /// deadline initially affects this operation; aggregate failures can retire the generation.
    pub fn fail(mut self) {
        self.armed = false;
        let kind = if self.deadline.check().is_err() {
            FailureKind::Server
        } else {
            FailureKind::Transport
        };
        self.record_failure(kind);
    }

    fn fail_with_kind(mut self, kind: FailureKind) {
        self.armed = false;
        self.record_failure(kind);
    }

    fn record_failure(&self, kind: FailureKind) {
        if self.report.reported.swap(true, Ordering::AcqRel) {
            return;
        }
        let detached = self.client.invalidate_failure(
            self.index,
            self.operation,
            FailureReport {
                generation: self.generation,
                kind,
                revision: self.report.revision.load(Ordering::Acquire),
                origin: self.report.origin(),
            },
            &self.report.request,
        );
        self.report.fail_recovery();
        if let Some(connection) = detached {
            self.client.catalog.endpoints[self.index]
                .lifecycle
                .retire_detached(connection);
        }
    }
}

impl<Connector: EndpointConnector> Drop for FailureObservation<Connector> {
    fn drop(&mut self) {
        if self.armed && self.deadline.check().is_err() {
            self.record_failure(FailureKind::Server);
        }
    }
}

/// Connection and outcome-reporting identity for one selected endpoint.
///
/// The client retains the shared connection while any binding holds it.
pub struct BoundEndpoint<Connector: EndpointConnector = NativeConnector> {
    client: RoutedClient<Connector>,
    index: usize,
    operation: OperationKind,
    cached: CachedConnection<Connector::Connection>,
    report: Arc<BindingReport>,
}

impl<Connector: EndpointConnector> BoundEndpoint<Connector> {
    pub(super) fn new(
        client: RoutedClient<Connector>,
        index: usize,
        operation: OperationKind,
        cached: CachedConnection<Connector::Connection>,
        recovery: Option<RecoveryClaim>,
        revision: u64,
        request: Arc<Mutex<AttemptState>>,
    ) -> Self {
        let transport = client.connector.transport_observation(&cached.connection);
        Self {
            client,
            index,
            operation,
            cached,
            report: Arc::new(BindingReport {
                reported: AtomicBool::new(false),
                completed: AtomicBool::new(false),
                revision: AtomicU64::new(revision),
                recovery,
                request,
                transport,
            }),
        }
    }

    /// Arms failure reporting with the deadline that bounds upstream I/O.
    ///
    /// Do not keep the observation armed during downstream waits.
    #[must_use]
    pub fn observe_failure(
        &self,
        deadline: crate::RequestDeadline,
    ) -> FailureObservation<Connector> {
        FailureObservation {
            client: self.client.clone(),
            index: self.index,
            operation: self.operation,
            generation: self.cached.generation,
            report: Arc::clone(&self.report),
            deadline,
            armed: true,
        }
    }

    /// Runs one upstream exchange bounded by `caller_deadline` and `server_deadline`.
    ///
    /// Execution cancels at the earlier of `caller_deadline` and `server_deadline`,
    /// while a server timeout failure is recorded only when `server_deadline`
    /// came first (or tied with `caller_deadline`) and elapsed. Caller-first
    /// cancellation — including timeout errors returned by an exchange that
    /// enforces `exec_deadline` itself, or late polling after both deadlines —
    /// disarms failure reporting while preserving upstream transport/protocol
    /// failure reports that occurred before execution expiry.
    ///
    /// # Errors
    /// Returns [`crate::DeadlineElapsed`] if the combined execution deadline expires.
    pub async fn run_exchange_deadlines<Output, Error, Fut>(
        &self,
        caller_deadline: crate::RequestDeadline,
        server_deadline: crate::RequestDeadline,
        classify_error: impl FnOnce(&Error) -> ExchangeFailure,
        make_exchange: impl FnOnce(crate::RequestDeadline) -> Fut,
    ) -> Result<Result<Output, Error>, crate::DeadlineElapsed>
    where
        Fut: std::future::Future<Output = Result<Output, Error>>,
    {
        let caller_first = caller_deadline.expires_at() < server_deadline.expires_at();
        let exec_deadline = if caller_first {
            caller_deadline
        } else {
            server_deadline
        };
        exec_deadline
            .run(async {
                let mut observation = self.observe_failure(server_deadline);
                if caller_first {
                    observation.disarm();
                }
                let result = make_exchange(exec_deadline).await;
                match &result {
                    Ok(_) => observation.disarm(),
                    Err(error) => match classify_error(error) {
                        ExchangeFailure::LocalRejection => observation.disarm(),
                        ExchangeFailure::TimedOut
                            if caller_first && exec_deadline.check().is_err() =>
                        {
                            observation.disarm();
                        }
                        ExchangeFailure::TimedOut
                            if !caller_first && exec_deadline.check().is_err() =>
                        {
                            observation.fail_with_kind(FailureKind::Server);
                        }
                        ExchangeFailure::TimedOut | ExchangeFailure::Upstream if caller_first => {
                            observation.fail_with_kind(FailureKind::Transport);
                        }
                        ExchangeFailure::TimedOut | ExchangeFailure::Upstream => {
                            observation.fail();
                        }
                    },
                }
                result
            })
            .await
    }

    /// Runs one upstream exchange bounded by `caller_deadline` and a fresh `server_budget`.
    ///
    /// # Errors
    /// Returns [`crate::DeadlineElapsed`] if the combined execution deadline expires.
    pub async fn run_exchange<Output, Error, Fut>(
        &self,
        caller_deadline: crate::RequestDeadline,
        server_budget: std::time::Duration,
        classify_error: impl FnOnce(&Error) -> ExchangeFailure,
        make_exchange: impl FnOnce(crate::RequestDeadline) -> Fut,
    ) -> Result<Result<Output, Error>, crate::DeadlineElapsed>
    where
        Fut: std::future::Future<Output = Result<Output, Error>>,
    {
        let server_deadline =
            crate::RequestDeadline::after(server_budget).unwrap_or(caller_deadline);
        self.run_exchange_deadlines(caller_deadline, server_deadline, classify_error, make_exchange)
            .await
    }

    /// Returns the selected prepared endpoint.
    #[must_use]
    pub fn endpoint(&self) -> &Endpoint {
        &self.client.catalog.endpoints[self.index].endpoint
    }

    /// Returns the selected endpoint's catalog position.
    #[must_use]
    pub const fn index(&self) -> usize {
        self.index
    }

    /// Borrows the shared connection handle used to execute an exchange.
    #[must_use]
    pub fn connection(&self) -> &Arc<Connector::Connection> {
        &self.cached.connection
    }

    /// Returns the origin observation to pass to this binding's upstream exchange.
    ///
    /// Reconnecting connectors must capture the actual session or setup attempt
    /// before reporting replies, failures, or timeouts.
    #[must_use]
    pub fn transport_observation(&self) -> &crate::TransportObservation {
        &self.report.transport
    }

    /// Returns the connection attempt identity for diagnostics.
    #[must_use]
    pub const fn connection_generation(&self) -> u64 {
        self.cached.generation
    }

    /// Records an operation-scoped execution failure without aggregate evidence.
    ///
    /// The failure opens the circuit for this endpoint and operation, and
    /// advances its active route. Other operations retain the shared
    /// connection unless aggregate evidence retires it. Report validated `ERROR` through [`Self::note_server_error`]
    /// and transport errors through [`FailureObservation::fail`].
    ///
    /// Invalidation completes without yielding. The endpoint lifecycle owns
    /// retirement, which cannot extend the request deadline.
    #[allow(
        clippy::unused_async,
        reason = "Retain the async reporting API while committing failure state without yielding."
    )]
    pub async fn note_server_failure(&self) {
        if self.report.reported.swap(true, Ordering::AcqRel) {
            return;
        }
        let detached = self.client.invalidate_failure(
            self.index,
            self.operation,
            FailureReport {
                generation: self.cached.generation,
                kind: FailureKind::Operation,
                revision: self.report.revision.load(Ordering::Acquire),
                origin: self.report.origin(),
            },
            &self.report.request,
        );
        self.report.fail_recovery();
        if let Some(connection) = detached {
            self.client.catalog.endpoints[self.index]
                .lifecycle
                .retire_detached(connection);
        }
    }

    /// Records a validated request-level `ERROR` and aggregate failure evidence.
    ///
    /// Another attempt of this request can use an untried endpoint. Only a
    /// completed result on an alternative commits a fallback preference.
    /// Fresh failures across every supported operation can retire this generation.
    #[allow(clippy::unused_async, reason = "Outcome reporting never yields.")]
    pub async fn note_server_error(&self) {
        if self.report.reported.swap(true, Ordering::AcqRel) {
            return;
        }
        let Some(origin) = self.report.origin() else {
            return;
        };
        self.note_reply();
        self.report.fail_recovery();
        self.report
            .request
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .rejected
            .push(RejectedEndpoint {
                index: self.index,
                generation: self.cached.generation,
                revision: self.report.revision.load(Ordering::Acquire),
                origin: origin.clone(),
            });
        self.client.note_operation_error(
            self.index,
            self.operation,
            self.cached.generation,
            &self.report.request,
            &origin,
        );
    }

    /// Records valid transport activity without completing request execution.
    pub fn note_reply(&self) {
        let Some(origin) = self.report.origin() else {
            return;
        };
        let slot = &self.client.catalog.endpoints[self.index];
        let cache = slot
            .connection
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if cache
            .as_ref()
            .is_some_and(|cached| cached.generation == self.cached.generation)
        {
            let _current = origin.with_current(|| {
                slot.proven_generation
                    .store(self.cached.generation, Ordering::Release);
            });
        }
    }

    /// Records a valid exchange on this connection.
    ///
    /// A success on a recovery trial or last-resort binding closes its circuit.
    /// Completed fallback execution commits the operation preference when its
    /// captured route revision remains current. Unused alternatives enter idle retention.
    #[allow(
        clippy::unused_async,
        reason = "Retain the async reporting API while committing success state without yielding."
    )]
    pub async fn note_success(&self) {
        if self.report.reported.load(Ordering::Acquire)
            || self.report.completed.swap(true, Ordering::AcqRel)
        {
            return;
        }
        let Some(origin) = self.report.origin() else {
            return;
        };
        let slot = &self.client.catalog.endpoints[self.index];
        let circuit = &slot.operation(self.operation).circuit;
        {
            let cache = slot
                .connection
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if self.cached.generation != slot.connection_generation.load(Ordering::Acquire)
                || cache
                    .as_ref()
                    .is_none_or(|cached| cached.generation != self.cached.generation)
            {
                return;
            }
            if origin
                .with_current(|| {
                    slot.proven_generation
                        .store(self.cached.generation, Ordering::Release);
                    self.client.record_completed(
                        self.index,
                        self.operation,
                        self.cached.generation,
                        &origin,
                    );
                })
                .is_none()
            {
                return;
            }
        }
        self.client.complete_request(
            self.index,
            self.operation,
            self.cached.generation,
            &self.report.request,
            &origin,
            || {
                let closed = match &self.report.recovery {
                    None => {
                        return !circuit.is_open()
                            && circuit.revision() == self.report.revision.load(Ordering::Acquire);
                    }
                    Some(RecoveryClaim::Trial(permit) | RecoveryClaim::LastResort(permit)) => {
                        permit.succeed()
                    }
                };
                if closed {
                    self.report
                        .revision
                        .store(circuit.revision(), Ordering::Release);
                }
                closed
            },
        );
    }
}

impl<Connector: EndpointConnector> Drop for BoundEndpoint<Connector> {
    fn drop(&mut self) {
        let slot = &self.client.catalog.endpoints[self.index];
        let previous = {
            let _cache = slot
                .connection
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            slot.bindings.fetch_sub(1, Ordering::AcqRel)
        };
        if previous == 1 {
            self.client.retire_if_unused(self.index);
        }
    }
}

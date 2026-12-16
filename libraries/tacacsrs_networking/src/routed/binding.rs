//! Captured endpoint bindings and generation-fenced upstream outcome reports.

use std::sync::{Arc, Mutex};

use crate::ExchangeDeadline;
use crate::transport_observation::SetupCancelled;

use super::{
    Endpoint, EndpointAttempt, EndpointConnector, NativeConnector, OperationKind, RoutedClient,
};
use super::endpoint::CachedConnection;
use super::circuit::RecoveryPermit;
use super::outcome::{AttemptOutcome, ObservedOutcome, OutcomeReporter};
use super::request::AttemptState;

/// Classification of an exchange error returned inside [`BoundEndpoint::run_exchange_deadlines`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExchangeFailure {
    /// Local validation or setup cancellation ended the request before upstream transmission.
    LocalRejection,
    /// A correctly framed reply failed operation-level protocol validation.
    InvalidReply,
    /// The exchange enforced its execution deadline or timer and timed out.
    TimedOut,
    /// The deadline elapsed with positive evidence that the packet was never sent.
    UnsentTimeout,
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

/// Returns `true` when `error`'s causal chain contains a cancelled setup sentinel (`SetupCancelled`).
#[must_use]
pub fn is_anyhow_setup_cancelled(error: &anyhow::Error) -> bool {
    error.chain().any(|cause| cause.is::<SetupCancelled>())
}

/// Classifies an [`anyhow::Error`] from a conversation or transport operation.
#[must_use]
pub fn classify_anyhow_exchange_error(error: &anyhow::Error) -> ExchangeFailure {
    if error.chain().any(|cause| {
        cause.is::<crate::InvalidConversationRequest>()
            || cause.is::<SetupCancelled>()
            || cause.is::<crate::admission::QueueFullError>()
    }) {
        ExchangeFailure::LocalRejection
    } else if error.is::<crate::PacketNotSent>() && is_anyhow_timeout(error) {
        ExchangeFailure::UnsentTimeout
    } else if is_anyhow_timeout(error) {
        ExchangeFailure::TimedOut
    } else {
        ExchangeFailure::Upstream
    }
}

/// Reports an upstream attempt that its deadline interrupted.
///
/// The guard borrows its [`BoundEndpoint`] so an immediate observation cannot
/// outlive the connection lease.
///
/// Call [`Self::disarm`] after a valid reply or a local validation failure.
/// Call [`Self::fail`] after an upstream I/O failure.
///
/// Dropping an armed observation reports a definitive setup failure if setup
/// already recorded one. Otherwise, the deadline must expire before an armed
/// observation reports a server timeout or a transport setup failure. If a
/// setup poll is still active, it settles the server deadline when it returns.
/// Ordinary cancellation does not prove that the server failed. Arm the
/// observation only during upstream I/O.
///
/// Each binding records at most one terminal outcome. The first report from the
/// binding or any of its observations decides the effect. Reports update the
/// captured connection generation synchronously. The endpoint lifecycle owns
/// connection retirement.
pub struct FailureObservation<'binding, Connector: EndpointConnector = NativeConnector> {
    report: &'binding OutcomeReporter<Connector>,
    deadline: crate::RequestDeadline,
    server_authoritative: bool,
    armed: bool,
}

impl<Connector: EndpointConnector> FailureObservation<'_, Connector> {
    /// Marks a valid response or local validation failure as non-interrupted.
    pub fn disarm(&mut self) {
        self.armed = false;
    }

    /// Records an upstream I/O failure now.
    ///
    /// A transport failure detaches the shared connection and opens the
    /// endpoint's circuits for every supported operation. An elapsed server
    /// deadline during transport setup is a transport failure. On an
    /// established session it initially affects this operation, and aggregate
    /// failures can retire the generation.
    pub fn fail(mut self) {
        self.armed = false;
        if self.server_authoritative && self.deadline.check().is_err() {
            self.report
                .report(ObservedOutcome::ServerDeadline(self.deadline));
        } else {
            self.report.report(ObservedOutcome::TransportFailure);
        }
    }

    fn report(mut self, outcome: ObservedOutcome) {
        self.armed = false;
        self.report.report(outcome);
    }
}

impl<Connector: EndpointConnector> Drop for FailureObservation<'_, Connector> {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        if self.report.setup_failed() {
            self.report.report(ObservedOutcome::TransportFailure);
        } else if self.server_authoritative && self.deadline.check().is_err() {
            self.report
                .report(ObservedOutcome::ServerDeadline(self.deadline));
        }
    }
}

/// Connection and outcome-reporting identity for one selected endpoint.
///
/// The client retains the shared connection while any binding holds it.
pub struct BoundEndpoint<Connector: EndpointConnector = NativeConnector> {
    cached: CachedConnection<Connector::Connection>,
    report: OutcomeReporter<Connector>,
}

impl<Connector: EndpointConnector> BoundEndpoint<Connector> {
    pub(super) fn new(
        client: RoutedClient<Connector>,
        index: usize,
        operation: OperationKind,
        cached: CachedConnection<Connector::Connection>,
        recovery: Option<RecoveryPermit>,
        revision: u64,
        request: Arc<Mutex<AttemptState>>,
    ) -> Self {
        Self {
            report: OutcomeReporter::new(
                client, index, operation, &cached, request, revision, recovery,
            ),
            cached,
        }
    }

    pub(super) fn claim_recovery(&mut self) -> bool {
        self.report.claim_recovery()
    }

    /// Arms failure reporting with the deadline that bounds upstream I/O.
    ///
    /// Do not keep the observation armed during downstream waits.
    #[must_use]
    pub fn observe_failure(
        &self,
        deadline: crate::RequestDeadline,
    ) -> FailureObservation<'_, Connector> {
        FailureObservation {
            report: &self.report,
            deadline,
            server_authoritative: true,
            armed: true,
        }
    }

    /// Releases recovery-trial admission after a validated intermediate reply.
    ///
    /// The open circuit remains open and the released trial can still commit
    /// only if no newer recovery attempt changes its state.
    pub fn note_intermediate_reply(&self) {
        self.report_outcome(AttemptOutcome::Challenge);
    }

    /// Reports a validated upstream outcome. Only the first terminal report takes effect.
    pub fn report_outcome(&self, outcome: AttemptOutcome) {
        self.report.report(ObservedOutcome::Reply(outcome));
    }

    /// Unmarks this endpoint in `AttemptState` when its pre-reload cached connection
    /// was detached before transmission (`SetupCancelled`) while the endpoint's
    /// retirement grace deadline is still open.
    #[must_use]
    pub fn allow_rebind_after_setup_cancel(&self) -> bool {
        let slot = &self.report.client.catalog.endpoints[self.report.index];
        if slot.lifecycle.ensure_open().is_err() {
            return false;
        }
        let still_current = slot
            .state()
            .connection
            .as_ref()
            .is_some_and(|c| c.generation == self.cached.generation);
        if still_current {
            return false;
        }
        self.report
            .request
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .attempted
            .retain(|&idx| idx != self.report.index);
        true
    }

    /// Runs one upstream exchange bounded by `caller_deadline` and `server_deadline`.
    ///
    /// Execution cancels at the earlier of `caller_deadline` and `server_deadline`,
    /// while a server timeout failure is recorded only when `server_deadline`
    /// came first (or tied with `caller_deadline`) and elapsed. That failure is
    /// a transport failure when the attempt was still opening its TCP or TLS
    /// transport, a setup-scoped operation timeout when transport setup finished
    /// before `server_deadline` without entering a session, and a session
    /// timeout otherwise. Caller-first cancellation — including timeout errors
    /// returned by an exchange that enforces the execution deadline itself, or
    /// late polling after both deadlines — does not report a server timeout. A
    /// definitive setup failure remains reportable even if the caller stopped
    /// waiting for it.
    ///
    /// # Errors
    /// Returns [`crate::DeadlineElapsed`] if the combined execution deadline expires.
    pub async fn run_exchange_deadlines<Output, Error, Fut>(
        &self,
        caller_deadline: crate::RequestDeadline,
        server_deadline: crate::RequestDeadline,
        classify_error: impl FnOnce(&Error) -> ExchangeFailure,
        make_exchange: impl FnOnce(ExchangeDeadline) -> Fut,
    ) -> Result<Result<Output, Error>, crate::DeadlineElapsed>
    where
        Fut: std::future::Future<Output = Result<Output, Error>>,
    {
        let exec_deadline = ExchangeDeadline::earliest(caller_deadline, server_deadline);
        // Arm before run() checks expiry: setup and submission share one server deadline.
        let mut observation = self.observe_failure(server_deadline);
        observation.server_authoritative = exec_deadline.server_deadline().is_some();
        // Drop the bounded exchange before consuming or dropping its observer.
        // Setup cancellation either settles the outcome or leaves it with the live poll.
        let result = exec_deadline
            .run(async { make_exchange(exec_deadline).await })
            .await;
        if let Ok(result) = &result {
            match result {
                Ok(_) => observation.disarm(),
                Err(_) if self.report.setup_failed() => {
                    observation.report(ObservedOutcome::TransportFailure);
                }
                Err(error) => match classify_error(error) {
                    ExchangeFailure::LocalRejection => observation.disarm(),
                    ExchangeFailure::InvalidReply => {
                        observation
                            .report(ObservedOutcome::Reply(AttemptOutcome::OperationFailure));
                    }
                    ExchangeFailure::UnsentTimeout | ExchangeFailure::TimedOut
                        if exec_deadline.deadline().check().is_err()
                            && !observation.server_authoritative =>
                    {
                        observation.disarm();
                    }
                    ExchangeFailure::UnsentTimeout
                        if observation.server_authoritative
                            && server_deadline.check().is_err()
                            && self.report.attempt.observed_transport().is_some_and(
                                |observed| observed.phase == crate::TransportPhase::Session,
                            ) =>
                    {
                        observation.report(ObservedOutcome::UnsentDeadline);
                    }
                    ExchangeFailure::UnsentTimeout
                    | ExchangeFailure::TimedOut
                    | ExchangeFailure::Upstream => observation.fail(),
                },
            }
        }
        result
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
        make_exchange: impl FnOnce(ExchangeDeadline) -> Fut,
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
        &self.report.client.catalog.endpoints[self.report.index].endpoint
    }

    /// Returns the selected endpoint's catalog position.
    #[must_use]
    pub fn index(&self) -> usize {
        self.report.index
    }

    /// Borrows the attempt-scoped handle used to execute an exchange.
    #[must_use]
    pub fn attempt(&self) -> &Connector::Attempt {
        self.report.attempt.as_ref()
    }

    #[cfg(test)]
    pub(crate) fn cached_connection(&self) -> &Arc<Connector::Connection> {
        &self.cached.connection
    }

    /// Returns the connection attempt identity for diagnostics.
    #[must_use]
    pub const fn connection_generation(&self) -> u64 {
        self.cached.generation
    }

    /// Records an operation-scoped execution failure without aggregate evidence.
    ///
    /// Use this report when the server answers with a correctly framed reply
    /// that fails validation or that the caller cannot use. It records the
    /// same failure as [`ExchangeFailure::InvalidReply`] from
    /// [`Self::run_exchange_deadlines`]. The failure opens the circuit for this
    /// endpoint and operation, and advances its active route. Other operations
    /// retain the shared connection unless aggregate evidence retires it.
    /// Report validated `ERROR` through [`Self::note_server_error`] and
    /// transport errors through [`FailureObservation::fail`].
    ///
    /// Invalidation completes without yielding. The endpoint lifecycle owns
    /// retirement, which cannot extend the request deadline.
    #[allow(
        clippy::unused_async,
        reason = "Retain the async reporting API while committing failure state without yielding."
    )]
    pub async fn note_operation_failure(&self) {
        self.report_outcome(AttemptOutcome::OperationFailure);
    }

    /// Records a validated request-level `ERROR` and aggregate failure evidence.
    ///
    /// Another attempt of this request can use an untried endpoint. An ordinary
    /// closed-circuit `ERROR` stays provisional until an alternative completes
    /// on the current published catalog, while an active or challenge-released
    /// recovery trial restarts its recovery interval immediately. Fresh
    /// failures across every supported operation can retire this generation.
    #[allow(clippy::unused_async, reason = "Outcome reporting never yields.")]
    pub async fn note_server_error(&self) {
        self.report_outcome(AttemptOutcome::ServerError);
    }

    /// Records a valid exchange on this connection.
    ///
    /// A current recovery trial closes its circuit even if a reload retained
    /// the endpoint. A request's rejections can affect preference only on the
    /// current published catalog and route revision it captured. Newly
    /// displaced endpoints enter idle retention.
    #[allow(
        clippy::unused_async,
        reason = "Retain the async reporting API while committing success state without yielding."
    )]
    pub async fn note_success(&self) {
        self.report_outcome(AttemptOutcome::Completed);
    }
}

impl<Connector: EndpointConnector> Drop for BoundEndpoint<Connector> {
    fn drop(&mut self) {
        let slot = &self.report.client.catalog.endpoints[self.report.index];
        let last_binding = slot.state().release();
        if last_binding {
            self.report.client.retire_if_unused(self.report.index);
        }
    }
}

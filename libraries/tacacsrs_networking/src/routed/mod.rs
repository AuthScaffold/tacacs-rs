//! Operation-aware endpoint routing over prepared transport inputs.
//!
//! [`RoutedClient`] owns one catalog, operation cursors, circuit state, and
//! reconnect serialization. Clones retain that catalog across retries.
//! [`RoutedClient::with_endpoints`] builds a replacement without changing old
//! clients. Clone an [`Endpoint`] to preserve its cache identity; construct a
//! new endpoint when any prepared input or eligibility changes.
//!
//! Each endpoint has one cached connection. Every operation that routes to the
//! endpoint shares it. Circuits and active positions are kept per operation.
//!
//! Capture a [`RoutedRequest`] for all attempts of one operation. Report a validated
//! `ERROR` through [`BoundEndpoint::note_server_error`]. The endpoint is excluded
//! from that request without retiring a connection for an isolated operation error;
//! closed-circuit rejections remain provisional until an alternative completes on
//! the current published catalog, whereas an active or challenge-released recovery
//! trial restarts its recovery interval immediately. A terminal non-`ERROR` result
//! reported through [`BoundEndpoint::note_success`] commits the operation's
//! preference and opens circuits for bypassed servers on the current published
//! catalog. An all-error request on closed circuits does not commit a fallback
//! preference. [`crate::retry`] owns replay safety and the attempt budget.
//!
//! Use [`BoundEndpoint::attempt`] for typed exchanges or raw conversations. Each
//! attempt captures the session, setup, or detected transport-failure origin
//! and phase used for outcome reporting.
//! Report outcomes through the binding, not through a newly published catalog.
//! Arm [`BoundEndpoint::observe_failure`] only during upstream I/O, with the
//! deadline that bounds that I/O; the guard borrows the binding so it cannot
//! outlive the connection lease. Disarm it after a valid reply or local
//! validation failure. Call [`FailureObservation::fail`] after an upstream
//! I/O failure. An observed I/O failure invalidates the shared connection before the
//! next bind, opens circuits for the affected endpoint's operations, and schedules
//! owned retirement. A session timeout initially affects only its operation, and a
//! pre-session timeout after timely transport setup opens only its operation's
//! circuit without adding aggregate evidence. Clean idle closure reconnects on
//! demand without penalizing the endpoint. Intermediate authentication replies
//! release trial admission without changing the attempt's circuit revision or
//! committing a preference. Dropping an armed guard records a failure only after
//! its deadline expires, so caller cancellation does not open a circuit. Do not
//! keep it armed during downstream waits. Fresh errors or session-phase server
//! timeouts across every supported operation (at least two types) retire a
//! shared generation if no completed result intervened.
//! Optional probes can call [`RoutedRequest::exclude_operation_health`].
//! Failure evidence is scoped to the physical shared transport epoch.
//! When every eligible endpoint has an open circuit, [`RoutedClient::bind`]
//! can reuse warm endpoints as a last resort. Scheduled and last-resort trials
//! share admission. Cold connection failures impose endpoint-wide backoff, and
//! aggregate failures permit at most one later replacement trial per recovery
//! interval. A proven-unsent request on a failed pool member can reenter
//! scheduled selection on the same endpoint once.
//! When no operation route prefers
//! an endpoint and no binding holds its connection, its unused retention period
//! starts. [`RoutedClient::set_idle_timeout`] sets that interval, defaulting to
//! 60 seconds; zero evicts unused entries immediately. Reuse cancels expiry.
//! Combine bindings with [`crate::retry`] for conservative, bounded retries.
//! [`RoutedClient::bind_excluding`] excludes supplied endpoints in every selection
//! pass. Separate requests can
//! revisit an open circuit through live selection, including a due recovery trial.
//! Schedule [`RoutedClient::retire_replaced_until`] when publishing a replacement.
//! Removed endpoints remain usable by captured catalogs until that cutoff.
//! Use [`RoutedClient::retire_replaced_with_deadlines`] to select cutoffs per endpoint,
//! including already-retiring historical generations. Unpublished candidates are excluded.
//! [`RoutedClient::close_and_join`] closes the whole related catalog family,
//! including historical endpoints and owned setup tasks, under one deadline.
//! Custom connectors must honor their close/join contract. Request deadlines
//! remain caller-supplied through [`crate::RequestDeadline`].
//!
//! Run the agent-free loopback example with:
//! `cargo run -p tacacsrs-networking --example routed_accounting`.

mod binding;
mod attempt;
mod circuit;
mod catalog;
mod client;
mod connector;
mod endpoint;
mod lifecycle;
mod operation;
mod outcome;
mod request;
mod health;
mod diagnostics;

#[cfg(test)]
mod progress_model;

pub use catalog::Endpoint;
pub use binding::{
    BoundEndpoint, ExchangeFailure, FailureObservation, classify_anyhow_exchange_error,
    is_anyhow_setup_cancelled, is_anyhow_timeout,
};
pub use outcome::AttemptOutcome;
pub use attempt::{EndpointAttempt, NativeAttempt};
pub use client::RoutedClient;
pub use connector::{EndpointConnector, NativeConnector};
pub use operation::OperationKind;
pub use request::RoutedRequest;
pub use diagnostics::{
    CompletedResultSnapshot, ConnectionCacheState, ConnectionRetirementReason,
    ConnectionRetirementSnapshot, EndpointRoutingSnapshot, OperationFailureKind,
    OperationFailureSnapshot, OperationRoutingSnapshot, ReconnectBlockReason, ReconnectSnapshot,
};

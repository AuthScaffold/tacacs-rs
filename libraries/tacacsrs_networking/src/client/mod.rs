//! Client scope: TACACS+ transport setup and the dedicated-to-shared transition.
//!
//! [`TacacsClient`] is the client facade. It owns transport establishment, the
//! single-connection capability transition, and terminal shutdown. Callers run
//! typed request/reply descriptors with [`TacacsClient::execute`] or open a
//! mutable packet [`ClientConversation`](crate::session::ClientConversation) for
//! transparent proxying.
//!
//! # Module layout
//!
//! Client responsibilities are split across private submodules so each file owns
//! one concern:
//!
//! - [`selection`]: session selection and the single-connection state machine.
//! - [`exchange`]: fixed request/reply execution and reply-header validation.
//! - [`preflight`]: the configured connection preflight and discovery probe.
//! - [`lifecycle`]: terminal state, setup ownership, and transport lifetimes.
//!
//! # Scope boundaries
//!
//! The client holds the shared-connection cache and the single-connection state
//! as capabilities. It never reaches into the cache slot, epoch, or closed flag;
//! the [`single_connect`](crate::single_connect) module owns those fields and the
//! publication fence. The [`connection`](crate::connection) module owns the
//! packet runtimes a session drives, and the [`session`](crate::session) module
//! hides whether an operation uses a dedicated or shared transport.
//!
//! # Lifecycle
//!
//! [`TacacsClient::close`] permanently rejects new work.
//! [`TacacsClient::close_and_join`] drains existing sessions until its deadline,
//! then forces transport closure and joins owned tasks. Dropping the client
//! requests immediate cleanup; retained conversations do not extend its transport
//! lifetime.

use std::sync::{Arc, Mutex};

use crate::congestion::SharedOperationWeights;
use crate::connection::failure::combine_results;
use crate::connection::task::DriverTask;
use crate::endpoint::PreparedEndpoint;
use crate::scheduler::TurnScheduler;
use crate::single_connect::{NegotiationState, SharedConnectionCache, SingleConnectionState};

mod exchange;
mod lifecycle;
mod preflight;
mod selection;

#[cfg(test)]
mod tests;

use lifecycle::ClientLifecycle;
use crate::transport_observation::PendingConnect;

struct ScaleOutState {
    configured_max: usize,
    dynamic_max: usize,
    backoff_until: Option<tokio::time::Instant>,
    dialling: bool,
    tasks: Vec<Arc<DriverTask>>,
}

/// A configured TACACS+ client that manages a bounded connection pool and fair scheduler.
///
/// When the server configuration enables single-connection mode, the first
/// operation opens a negotiating multiplexed connection and waits for the first
/// reply to confirm single-connection support. Once confirmed, sessions pack
/// onto warm connection `0` under normal load and scale out up to
/// `max_connections` during load or latency spikes. If single-connection mode
/// is disabled or unsupported, dedicated connections are bounded by the same
/// `max_connections` limit and scheduled in Smooth WRR order.
///
/// [`Self::close`] permanently rejects new work. [`Self::close_and_join`]
/// drains existing sessions until its deadline, then forces transport closure
/// and joins owned tasks. Dropping the client requests immediate cleanup;
/// retained conversations do not extend the client's transport lifetime.
pub struct TacacsClient {
    endpoint: PreparedEndpoint,
    lifecycle: Arc<ClientLifecycle>,
    shared_connection: Arc<SharedConnectionCache>,
    single_connection_state: Arc<NegotiationState>,
    /// Coalesces concurrent initial transport establishment attempts before negotiation begins.
    pending_connect: Arc<PendingConnect>,
    capacity_notify: Arc<tokio::sync::Notify>,
    turn_scheduler: Arc<TurnScheduler>,
    weights: Arc<SharedOperationWeights>,
    scale_out: Arc<Mutex<ScaleOutState>>,
    report_transport_failure: bool,
}

impl Drop for TacacsClient {
    fn drop(&mut self) {
        self.close();
        self.lifecycle.force_close_transports();
    }
}

impl TacacsClient {
    /// Creates a client without opening a network connection.
    fn from_prepared(endpoint: PreparedEndpoint) -> Self {
        let single_connection_enabled = endpoint.single_connection();
        let max_conns = usize::from(endpoint.pool_options().max_connections().get());
        let max_dedicated = max_conns
            .saturating_mul(endpoint.pool_options().hard_in_flight_limit())
            .max(1);
        endpoint
            .counters()
            .set_effective_max_connections(endpoint.pool_options().max_connections().get());
        let capacity_notify = Arc::new(tokio::sync::Notify::new());
        let weights = endpoint.operation_weights().cloned().unwrap_or_default();
        let turn_scheduler =
            TurnScheduler::new(max_dedicated, Arc::clone(&weights), Arc::clone(&capacity_notify));
        Self {
            endpoint,
            lifecycle: Arc::default(),
            shared_connection: Arc::default(),
            single_connection_state: Arc::new(NegotiationState::new(
                if single_connection_enabled {
                    SingleConnectionState::Initial
                } else {
                    SingleConnectionState::NotSupported
                },
            )),
            pending_connect: Arc::default(),
            capacity_notify,
            turn_scheduler,
            weights,
            scale_out: Arc::new(Mutex::new(ScaleOutState {
                configured_max: max_conns,
                dynamic_max: max_conns,
                backoff_until: None,
                dialling: false,
                tasks: Vec::new(),
            })),
            report_transport_failure: false,
        }
    }

    /// Attaches live-updatable operation weights for Smooth WRR scheduling under contention.
    #[must_use]
    pub fn with_operation_weights(mut self, weights: Arc<SharedOperationWeights>) -> Self {
        let max_conns = usize::from(self.endpoint.pool_options().max_connections().get());
        self.turn_scheduler =
            TurnScheduler::new(max_conns, Arc::clone(&weights), Arc::clone(&self.capacity_notify));
        self.weights = weights;
        self
    }

    /// Synchronously reports whether an arriving request can claim wire/connection capacity immediately.
    #[must_use]
    pub fn has_immediate_capacity(&self) -> bool {
        if self.lifecycle.ensure_open().is_err() || self.turn_scheduler.has_waiters() {
            return false;
        }
        if !self.endpoint.single_connection() {
            return self.turn_scheduler.has_free_dedicated_slot();
        }
        match self.single_connection_state() {
            SingleConnectionState::NotSupported => self.turn_scheduler.has_free_dedicated_slot(),
            SingleConnectionState::Supported => {
                self.shared_connection.has_immediate_pooled_capacity()
            }
            SingleConnectionState::Negotiating => false,
            SingleConnectionState::Initial => self
                .pending_connect
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .is_none(),
        }
    }

    /// Creates a client and optionally performs the configured preflight.
    ///
    /// When accounting watchdog preflight is enabled and the server
    /// configuration requests single-connection mode, the preflight request also
    /// performs capability discovery. A server that echoes the single-connect
    /// flag promotes the preflight transport into the cached shared connection.
    ///
    /// # Errors
    ///
    /// Returns an error if the configured preflight fails.
    pub async fn connect_prepared(endpoint: PreparedEndpoint) -> anyhow::Result<Self> {
        let connection = Self::from_prepared(endpoint);
        connection.run_preflight().await?;
        Ok(connection)
    }

    /// Leaves setup failures and shared-transport reconnect decisions to routing.
    #[must_use]
    pub fn with_routed_failover(mut self) -> Self {
        self.report_transport_failure = true;
        self
    }

    /// Returns the origin of the most recently recorded setup or shared-driver failure.
    ///
    /// The origin can refer to an earlier transport if this client has reconnected.
    #[must_use]
    pub fn transport_failure_origin(&self) -> Option<crate::TransportOrigin> {
        self.shared_connection.transport_failure_origin()
    }

    /// Identifies the negotiated shared transport, excluding dedicated sessions.
    #[must_use]
    pub fn shared_transport_epoch(&self) -> Option<u64> {
        let epoch = self.shared_connection.transport_epoch();
        (self.single_connection_state() == SingleConnectionState::Supported && epoch != 0)
            .then_some(epoch)
    }

    /// Stops the cached shared connection from accepting new sessions.
    ///
    /// Dedicated sessions are opened per operation and have no cached state to
    /// drain. If a shared connection exists, it is removed from the cache and told
    /// to reject future session creation while already-created sessions finish.
    pub async fn stop_accepting_new_sessions(&self) {
        self.shared_connection.stop_accepting_new_sessions().await;
    }

    /// Permanently rejects new work and cancels in-progress connection setup.
    ///
    /// Existing sessions can finish until [`Self::close_and_join`] forces cleanup.
    /// Closing is idempotent. A closed client cannot be reopened.
    pub fn close(&self) {
        self.lifecycle.close();
        self.turn_scheduler.close();
        self.shared_connection.mark_closed();
        self.single_connection_state.wake_waiters();
        self.capacity_notify.notify_waiters();
        {
            let state = self
                .scale_out
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            for task in &state.tasks {
                task.abort();
            }
        }
        if let Some(attempt) = self
            .pending_connect
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_ref()
            .cloned()
        {
            attempt.wake_waiters();
        }
    }

    /// Closes the client, drains sessions, and joins setup and driver tasks.
    ///
    /// At `deadline`, remaining transports close even if callers retain idle
    /// conversations or do not poll their I/O futures. Cancelled joins can be retried;
    /// the client remains closed. Final client drop also requests immediate cleanup.
    ///
    /// # Errors
    /// Returns a setup or driver task failure after completing other cleanup.
    pub async fn close_and_join(&self, deadline: crate::RequestDeadline) -> anyhow::Result<()> {
        self.close();
        self.stop_accepting_new_sessions().await;
        let scale_tasks = {
            let mut state = self
                .scale_out
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            std::mem::take(&mut state.tasks)
        };
        for task in scale_tasks {
            let _ = task.join_until(deadline).await;
        }
        let setup_result = self.lifecycle.join_setups(deadline).await;
        let _drained = deadline.run(self.lifecycle.wait_for_transports()).await;
        let driver_result = self.retire_shared_until(deadline).await;
        self.lifecycle.force_close_transports();
        self.lifecycle.wait_for_transports().await;
        combine_results(setup_result, driver_result)
    }

    /// Retires and joins the currently cached and previously retired shared drivers.
    ///
    /// New sessions on those connections are disabled. Active sessions can drain
    /// until `deadline`; expiry aborts the drivers and waits for their cleanup.
    /// Cancellation retains the driver handles, so this method can be retried.
    ///
    /// This is shared-connection retirement, not client shutdown. Dedicated
    /// sessions and new session creation through this client remain permitted.
    /// The caller must quiesce new operations when using this as a shutdown step.
    /// Negotiations captured before retirement cannot repopulate the shared cache.
    ///
    /// # Errors
    /// Returns a driver I/O error or task failure after joining its task.
    pub async fn retire_shared_until(
        &self,
        deadline: crate::RequestDeadline,
    ) -> anyhow::Result<()> {
        self.shared_connection.stop_accepting_new_sessions().await;
        self.shared_connection.retire_all_until(deadline).await
    }
}

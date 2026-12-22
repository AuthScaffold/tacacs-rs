//! Request-scoped endpoint exclusions and provisional routing outcomes.

use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use super::{BoundEndpoint, EndpointConnector, OperationKind, RoutedClient};

#[derive(Clone)]
pub(super) struct RejectedEndpoint {
    pub(super) index: usize,
    pub(super) generation: u64,
    pub(super) revision: u64,
    pub(super) origin: crate::TransportOrigin,
}

pub(super) struct AttemptState {
    pub(super) route_revision: u64,
    pub(super) attempted: Vec<usize>,
    pub(super) rescheduled: Vec<usize>,
    pub(super) rejected: Vec<RejectedEndpoint>,
    pub(super) recovery_interval: Duration,
    pub(super) operation_health: bool,
    pub(super) setup_wait_error: Option<anyhow::Error>,
}

/// A scan includes both persistent request exclusions and temporarily busy endpoints.
/// Keep the first 64 bits inline and reuse any overflow words across wakes.
#[derive(Default)]
pub(super) struct ScanAttempts {
    first: u64,
    rest: Vec<u64>,
    pub(super) count: usize,
}

#[cfg(test)]
thread_local! {
    pub(super) static RESCAN_PROBES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

impl ScanAttempts {
    pub(super) fn contains(&self, index: usize) -> bool {
        #[cfg(test)]
        RESCAN_PROBES.set(RESCAN_PROBES.get() + 1);
        let word = match index / 64 {
            0 => self.first,
            n => self.rest.get(n - 1).copied().unwrap_or_default(),
        };
        word & (1 << (index % 64)) != 0
    }

    fn word(&mut self, index: usize) -> &mut u64 {
        let n = index / 64;
        if n == 0 {
            return &mut self.first;
        }
        if n > self.rest.len() {
            self.rest.resize(n, 0);
        }
        &mut self.rest[n - 1]
    }

    pub(super) fn insert(&mut self, index: usize) {
        *self.word(index) |= 1 << (index % 64);
        self.count += 1;
    }

    pub(super) fn remove(&mut self, index: usize) {
        *self.word(index) &= !(1 << (index % 64));
        self.count -= 1;
    }
}

/// One operation request, including all its safe retry attempts.
///
/// A failed pool member can release its endpoint for one more scheduled
/// attempt after proven non-delivery. A valid `ERROR` remains local to this
/// request until an alternative completes execution and commits a preference.
pub struct RoutedRequest<Connector: EndpointConnector> {
    pub(super) client: RoutedClient<Connector>,
    pub(super) operation: OperationKind,
    pub(super) state: Arc<Mutex<AttemptState>>,
    binding: tokio::sync::Mutex<()>,
}

impl<Connector: EndpointConnector> RoutedRequest<Connector> {
    pub(super) fn new(client: RoutedClient<Connector>, operation: OperationKind) -> Self {
        let route_revision = client.catalog.route(operation).revision();
        Self {
            client,
            operation,
            state: Arc::new(Mutex::new(AttemptState {
                route_revision,
                attempted: Vec::new(),
                rescheduled: Vec::new(),
                rejected: Vec::new(),
                recovery_interval: Duration::ZERO,
                operation_health: true,
                setup_wait_error: None,
            })),
            binding: tokio::sync::Mutex::new(()),
        }
    }

    /// Selects an untried endpoint within this request.
    ///
    /// # Errors
    /// Returns an error when no eligible, untried endpoint can be used.
    /// If local setup waits expired, preserves their last deadline error after
    /// trying alternatives rather than reporting endpoint unavailability.
    pub async fn bind(
        &self,
        recovery_interval: Duration,
    ) -> anyhow::Result<BoundEndpoint<Connector>> {
        let _binding = self.binding.lock().await;
        crate::RequestDeadline::after(recovery_interval)?;
        self.lock_state().recovery_interval = recovery_interval;
        let admission = crate::admission::AdmissionContext::current();
        if let Some(binding) = self
            .client
            .bind_attempt(self, recovery_interval, &admission)
            .await?
        {
            return Ok(binding);
        }

        let setup_wait_error = self.lock_state().setup_wait_error.take();
        if admission.wire_wait_refused() {
            return Err(crate::PacketNotSent::with_reason_and_source(
                tacacsrs_logging::FaultCode::AdmissionQueueFull,
                "The TACACS+ request admission queue is full",
                crate::admission::QueueFullError,
            )
            .into());
        }
        Err(setup_wait_error.unwrap_or_else(|| self.unavailable_error(recovery_interval)))
    }

    fn unavailable_error(&self, recovery_interval: Duration) -> anyhow::Error {
        let indices = &self.client.catalog.route(self.operation).indices;
        if indices.is_empty() {
            return anyhow::anyhow!("No TACACS+ server is available for {}", self.operation.name());
        }
        let attempted = self.lock_state().attempted.len();
        let now = tokio::time::Instant::now();
        let mut connection_backoff = 0usize;
        let mut refresh_cooldown = 0usize;
        let mut on_hold = 0usize;
        for &index in indices {
            let slot = &self.client.catalog.endpoints[index];
            if slot.circuit(self.operation).is_open() {
                on_hold += 1;
            }
            let block = slot
                .state()
                .health
                .snapshot(now, recovery_interval, None)
                .reconnect
                .blocked_by;
            match block {
                Some(super::ReconnectBlockReason::ConnectionBackoff) => connection_backoff += 1,
                Some(super::ReconnectBlockReason::RefreshCooldown) => refresh_cooldown += 1,
                Some(super::ReconnectBlockReason::EndpointRetired) | None => {}
            }
        }
        anyhow::anyhow!(
            "No TACACS+ server is available for {} (eligible={}, attempted={}, on_hold={}, connection_backoff={}, refresh_cooldown={})",
            self.operation.name(),
            indices.len(),
            attempted,
            on_hold,
            connection_backoff,
            refresh_cooldown,
        )
    }

    /// Reports whether a retry is worth attempting.
    ///
    /// This check claims no endpoint or recovery trial. [`Self::bind`] makes
    /// the selection. Another request or a reload can change eligibility
    /// between the check and selection.
    #[must_use]
    pub fn has_untried(&self) -> bool {
        let mut attempted = ScanAttempts::default();
        self.reset_attempts(&mut attempted);
        self.client.has_untried(self.operation, &attempted)
    }

    fn lock_state(&self) -> MutexGuard<'_, AttemptState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(super) fn exclude(&self, indices: &[usize]) {
        self.lock_state().attempted.extend_from_slice(indices);
    }

    pub(super) fn remember_setup_timeout(&self, error: anyhow::Error) {
        self.lock_state().setup_wait_error = Some(error);
    }

    pub(super) fn reset_attempts(&self, scan: &mut ScanAttempts) {
        scan.first = 0;
        scan.rest.fill(0);
        scan.count = 0;
        let state = self.lock_state();
        for &index in &state.attempted {
            if index < self.client.catalog.endpoints.len() {
                scan.insert(index);
            } else {
                // Ignore out-of-catalog exclusions for membership, but preserve
                // the caller's original attempt count for alternate selection.
                scan.count += 1;
            }
        }
    }

    /// Excludes this request's outcomes from aggregate operation health evidence.
    pub fn exclude_operation_health(&self) {
        self.lock_state().operation_health = false;
    }
}

//! Request-scoped endpoint exclusions and provisional routing outcomes.

use std::future::{Future, poll_fn};
use std::sync::{Arc, Mutex};
use std::task::Poll;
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
    /// If setup-lock waits expired, preserves their last deadline error after
    /// trying alternatives rather than reporting endpoint unavailability.
    pub async fn bind(
        &self,
        recovery_interval: Duration,
    ) -> anyhow::Result<BoundEndpoint<Connector>> {
        let _binding = self.binding.lock().await;
        crate::RequestDeadline::after(recovery_interval)?;
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .recovery_interval = recovery_interval;
        if let Some(binding) = self
            .client
            .bind_attempt(self.operation, recovery_interval, Arc::clone(&self.state))
            .await?
        {
            return Ok(binding);
        }

        loop {
            let attempted = self.attempted();
            let mut waiters = self
                .client
                .catalog
                .route(self.operation)
                .indices
                .iter()
                .filter_map(|&index| {
                    let slot = self.client.untried_endpoint(index, &attempted)?;
                    // `notify_waiters` reaches this notification from creation,
                    // even if the trial ends before the scan returns.
                    let changed = slot.operation(self.operation).circuit.trial_changed();
                    let wait = Box::pin(async move {
                        tokio::select! {
                            () = changed => {},
                            () = slot.lifecycle.wait_closed() => {},
                        }
                    });
                    Some((index, wait))
                })
                .collect::<Vec<_>>();
            if waiters.is_empty() {
                break;
            }
            if let Some(binding) = self
                .client
                .bind_attempt(self.operation, recovery_interval, Arc::clone(&self.state))
                .await?
            {
                return Ok(binding);
            }
            {
                let state = self
                    .state
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                waiters.retain(|(index, _)| !state.attempted.contains(index));
            }
            // Non-blockingly poll registered notifications first so a recovery trial that
            // completed right after `bind_attempt` rescans immediately without charging a wait
            // slot or falsely returning unavailable!
            let (already_ready, any_trial_active) = poll_fn(|cx| {
                let mut trial_active = false;
                for (index, waiter) in &mut waiters {
                    let slot = &self.client.catalog.endpoints[*index];
                    trial_active |= slot.operation(self.operation).circuit.trial_active();
                    if waiter.as_mut().poll(cx).is_ready() {
                        return Poll::Ready((true, true));
                    }
                }
                Poll::Ready((false, trial_active))
            })
            .await;
            if already_ready {
                continue;
            }
            if !any_trial_active {
                break;
            }
            let caller_dl =
                crate::admission::current_slot_deadline().map(crate::ExchangeDeadline::from);
            let wait_guard = crate::admission::enter_wire_wait_guard(caller_dl)?;
            let wait_fut = poll_fn(|cx| {
                let mut trial_active = false;
                for (index, waiter) in &mut waiters {
                    let slot = &self.client.catalog.endpoints[*index];
                    trial_active |= slot.operation(self.operation).circuit.trial_active();
                    if waiter.as_mut().poll(cx).is_ready() {
                        return Poll::Ready(true);
                    }
                }
                if trial_active {
                    Poll::Pending
                } else {
                    Poll::Ready(false)
                }
            });
            let retry = match caller_dl {
                Some(dl) => dl.run(wait_fut).await.map_err(anyhow::Error::from)?,
                None => wait_fut.await,
            };
            wait_guard.finish_pre_session_wait();
            if !retry {
                break;
            }
        }
        let setup_wait_error = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .setup_wait_error
            .take();
        if crate::admission::wire_wait_refused() {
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
        let attempted = self.attempted();
        let now = tokio::time::Instant::now();
        let mut connection_backoff = 0usize;
        let mut refresh_cooldown = 0usize;
        let mut on_hold = 0usize;
        for &index in indices {
            let slot = &self.client.catalog.endpoints[index];
            if slot.operation(self.operation).circuit.is_open() {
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
            attempted.len(),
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
        self.client.has_untried(self.operation, &self.attempted())
    }

    fn attempted(&self) -> Vec<usize> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .attempted
            .clone()
    }

    /// Excludes this request's outcomes from aggregate operation health evidence.
    pub fn exclude_operation_health(&self) {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .operation_health = false;
    }
}

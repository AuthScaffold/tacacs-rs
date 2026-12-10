//! Request-scoped endpoint exclusions and provisional routing outcomes.

use std::future::{Future, poll_fn};
use std::sync::{Arc, Mutex};
use std::task::Poll;
use std::time::Duration;

use super::{BoundEndpoint, EndpointConnector, OperationKind, RoutedClient};

/// No eligible, untried route can be selected for an operation.
#[derive(Debug)]
pub struct RoutingExhausted(pub OperationKind);

impl std::fmt::Display for RoutingExhausted {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "No TACACS+ server is available for {}", self.0.name())
    }
}

impl std::error::Error for RoutingExhausted {}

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
    pub(super) rejected: Vec<RejectedEndpoint>,
    pub(super) recovery_interval: Duration,
    pub(super) operation_health: bool,
}

/// One operation request, including all its safe retry attempts.
///
/// Each endpoint can be selected once. A valid `ERROR` remains local to this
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
                rejected: Vec::new(),
                recovery_interval: Duration::ZERO,
                operation_health: true,
            })),
            binding: tokio::sync::Mutex::new(()),
        }
    }

    /// Selects an untried endpoint within this request.
    ///
    /// # Errors
    /// Returns an error when no eligible, untried endpoint can be used.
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
            let retry = poll_fn(|cx| {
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
            })
            .await;
            if !retry {
                break;
            }
        }
        Err(RoutingExhausted(self.operation).into())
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

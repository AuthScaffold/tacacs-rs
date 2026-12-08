//! Request-scoped endpoint exclusions and provisional routing outcomes.

use std::sync::{Arc, Mutex};
use std::sync::atomic::Ordering;
use std::time::Duration;

use super::{BoundEndpoint, EndpointConnector, OperationKind, RoutedClient};

pub(super) struct RejectedEndpoint {
    pub(super) index: usize,
    pub(super) generation: u64,
    pub(super) revision: u64,
}

pub(super) struct AttemptState {
    pub(super) route_revision: u64,
    pub(super) attempted: Vec<usize>,
    pub(super) rejected: Vec<RejectedEndpoint>,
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
        let route_revision = client
            .catalog
            .route(operation)
            .revision
            .load(Ordering::Acquire);
        Self {
            client,
            operation,
            state: Arc::new(Mutex::new(AttemptState {
                route_revision,
                attempted: Vec::new(),
                rejected: Vec::new(),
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
        self.client
            .bind_attempt(self.operation, recovery_interval, Arc::clone(&self.state))
            .await
    }
}

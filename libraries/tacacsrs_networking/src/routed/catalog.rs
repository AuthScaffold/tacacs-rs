//! Catalog scope: endpoint identity and operation-scoped routing state.
//!
//! A [`Catalog`] is the per-publication routing table a
//! [`RoutedClient`](super::RoutedClient) captures. It maps each eligible
//! [`Endpoint`] to a slot that caches one connection shared by every
//! operation, and to per-operation slots that track circuit state:
//!
//! ```text
//! Catalog
//!   -> OperationRoute    (one per operation kind, with its active position)
//!   -> EndpointSlot    (one per endpoint, keyed by cloned Endpoint identity)
//!        -> CachedConnection    (shared by all operations until reconnect or retirement)
//!        -> OperationSlot    (one circuit per operation kind)
//! ```
//!
//! [`Endpoint`] identity is an opaque `Arc`: cloning reuses a cache slot across
//! replacement catalogs, while a fresh identity resets the cached connection and
//! circuit. The catalog does not own transport lifetime directly; the
//! [`lifecycle`](super::lifecycle) module owns setup and retirement, and the
//! [`connection`](crate::connection) runtimes own packet I/O.
//!
//! The final shared slot unregisters its unused lifecycle. Its weak runtime
//! reference creates no ownership cycle. Slot payload fields drop before the
//! lifecycle, whose name drops before its shared payload accounting guard.

use std::sync::{Arc, Mutex as StateMutex, Weak};
use std::sync::atomic::{AtomicU64, AtomicUsize};

use tokio::sync::Mutex;

use crate::PreparedEndpoint;

use super::OperationKind;
use super::EndpointConnector;
use super::lifecycle::{EndpointLifecycle, RoutingRuntime};
use super::circuit::OperationCircuit;

/// Prepared endpoint identity and explicit operation eligibility.
///
/// Cloning preserves identity for cache reuse across catalogs. Construct a new
/// value when credentials, transport settings, or eligibility change.
#[derive(Clone)]
pub struct Endpoint {
    inputs: Arc<EndpointInputs>,
}

struct EndpointInputs {
    identity: Arc<()>,
    name: String,
    prepared: PreparedEndpoint,
    operations: [bool; 3],
}

impl Endpoint {
    /// Creates an endpoint without I/O or source configuration access.
    pub fn new(
        name: impl Into<String>,
        prepared: PreparedEndpoint,
        operations: impl IntoIterator<Item = OperationKind>,
    ) -> Self {
        let mut eligible = [false; 3];
        for operation in operations {
            eligible[operation.index()] = true;
        }
        Self {
            inputs: Arc::new(EndpointInputs {
                identity: Arc::new(()),
                name: name.into(),
                prepared,
                operations: eligible,
            }),
        }
    }

    /// Returns the caller-assigned endpoint name.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.inputs.name
    }

    /// Returns the immutable prepared transport inputs.
    #[must_use]
    pub fn prepared(&self) -> &PreparedEndpoint {
        &self.inputs.prepared
    }

    /// Returns whether this endpoint supports the operation.
    #[must_use]
    pub fn supports(&self, operation: OperationKind) -> bool {
        self.inputs.operations[operation.index()]
    }

    pub(super) fn identity(&self) -> Arc<()> {
        Arc::clone(&self.inputs.identity)
    }

    /// Reports whether both endpoints share one prepared routing identity.
    #[must_use]
    pub fn same_identity(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.inputs, &other.inputs)
    }
}

pub(super) struct CachedConnection<Connection: ?Sized> {
    pub(super) generation: u64,
    pub(super) connection: Arc<Connection>,
}

/// Circuit state for one operation on one endpoint.
pub(super) struct OperationSlot {
    pub(super) circuit: Arc<OperationCircuit>,
}

impl Default for OperationSlot {
    fn default() -> Self {
        Self {
            circuit: Arc::new(OperationCircuit::default()),
        }
    }
}

/// One endpoint's shared connection and its per-operation circuits.
///
/// All operations that route to this endpoint share one cached connection.
/// Each operation keeps its own circuit, so an `ERROR` or a timeout for one
/// operation moves only that operation away from the endpoint.
pub(super) struct EndpointSlot<Connector: EndpointConnector> {
    pub(super) endpoint: Endpoint,
    pub(super) connection: StateMutex<Option<CachedConnection<Connector::Connection>>>,
    pub(super) connect_lock: Mutex<()>,
    pub(super) completed_connect_attempts: AtomicU64,
    pub(super) connection_generation: AtomicU64,
    pub(super) failed_generation: AtomicU64,
    pub(super) health: super::health::EndpointHealth,
    /// The latest connection generation that completed a valid exchange.
    pub(super) proven_generation: AtomicU64,
    /// Bindings that still hold a connection from this slot.
    ///
    /// Change this count only while holding the `connection` lock, so an
    /// unused-connection sweep cannot retire a connection that a new binding
    /// has just received.
    pub(super) bindings: AtomicUsize,
    pub(super) unused_since: StateMutex<Option<tokio::time::Instant>>,
    pub(super) eviction_epoch: AtomicU64,
    pub(super) last_retirement: StateMutex<Option<super::diagnostics::RetirementRecord>>,
    pub(super) operations: [OperationSlot; 3],
    pub(super) lifecycle: Arc<EndpointLifecycle<Connector>>,
    runtime: Weak<RoutingRuntime<Connector>>,
}

impl<Connector: EndpointConnector> EndpointSlot<Connector> {
    pub(super) fn new(
        endpoint: Endpoint,
        lifecycle: Arc<EndpointLifecycle<Connector>>,
        runtime: Weak<RoutingRuntime<Connector>>,
    ) -> Self {
        Self {
            endpoint,
            connection: StateMutex::new(None),
            connect_lock: Mutex::new(()),
            completed_connect_attempts: AtomicU64::new(0),
            connection_generation: AtomicU64::new(0),
            failed_generation: AtomicU64::new(u64::MAX),
            health: super::health::EndpointHealth::default(),
            proven_generation: AtomicU64::new(u64::MAX),
            bindings: AtomicUsize::new(0),
            unused_since: StateMutex::new(None),
            eviction_epoch: AtomicU64::new(0),
            last_retirement: StateMutex::new(None),
            lifecycle,
            operations: std::array::from_fn(|_| OperationSlot::default()),
            runtime,
        }
    }

    pub(super) fn operation(&self, operation: OperationKind) -> &OperationSlot {
        &self.operations[operation.index()]
    }

    pub(super) fn record_retirement(
        &self,
        generation: u64,
        reason: super::ConnectionRetirementReason,
    ) {
        let mut last = self
            .last_retirement
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if last.is_none_or(|record| record.generation != generation || record.reason != reason) {
            *last = Some(super::diagnostics::RetirementRecord {
                generation,
                reason,
                at: tokio::time::Instant::now(),
            });
        }
    }
}

impl<Connector: EndpointConnector> Drop for EndpointSlot<Connector> {
    fn drop(&mut self) {
        if let Some(runtime) = self.runtime.upgrade() {
            runtime.discard_idle(&self.lifecycle);
        }
    }
}

pub(super) struct Catalog<Connector: EndpointConnector> {
    pub(super) endpoints: Vec<Arc<EndpointSlot<Connector>>>,
    routes: [OperationRoute; 3],
    /// The catalog published after this one. Links point only to newer catalogs.
    successor: StateMutex<Option<Arc<Self>>>,
}

impl<Connector: EndpointConnector> Catalog<Connector> {
    pub(super) fn new(endpoints: Vec<Arc<EndpointSlot<Connector>>>) -> Self {
        let routes = OperationKind::ALL.map(|operation| OperationRoute {
            indices: endpoints
                .iter()
                .enumerate()
                .filter_map(|(index, slot)| slot.endpoint.supports(operation).then_some(index))
                .collect(),
            active_position: StateMutex::new(0),
            revision: AtomicU64::new(0),
        });
        Self {
            endpoints,
            routes,
            successor: StateMutex::new(None),
        }
    }

    /// Records the catalog that replaced this one after publication.
    pub(super) fn supersede(&self, successor: &Arc<Self>) {
        *self
            .successor
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(Arc::clone(successor));
    }

    /// Reports whether any operation routes to the slot in the newest catalog that retains it.
    ///
    /// Bindings from an older catalog use this check when they finish, so
    /// that a reload which moves every operation away from an endpoint can
    /// retire its connection.
    pub(super) fn routes_to(self: &Arc<Self>, slot: &Arc<EndpointSlot<Connector>>) -> bool {
        let current = self.latest_retaining(slot);
        current
            .endpoints
            .iter()
            .position(|other| Arc::ptr_eq(other, slot))
            .is_some_and(|index| current.is_active_anywhere(index))
    }

    pub(super) fn latest_retaining(
        self: &Arc<Self>,
        slot: &Arc<EndpointSlot<Connector>>,
    ) -> Arc<Self> {
        let mut current = Arc::clone(self);
        loop {
            let next = current
                .successor
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone();
            match next {
                Some(next) if next.endpoints.iter().any(|other| Arc::ptr_eq(other, slot)) => {
                    current = next;
                }
                _ => break,
            }
        }
        current
    }

    pub(super) fn route(&self, operation: OperationKind) -> &OperationRoute {
        &self.routes[operation.index()]
    }

    /// Reports whether any operation route currently prefers the endpoint.
    pub(super) fn is_active_anywhere(&self, index: usize) -> bool {
        self.routes
            .iter()
            .any(|route| route.active_index() == Some(index))
    }
}

pub(super) struct OperationRoute {
    pub(super) indices: Vec<usize>,
    pub(super) active_position: StateMutex<usize>,
    pub(super) revision: AtomicU64,
}

impl OperationRoute {
    pub(super) fn active_index(&self) -> Option<usize> {
        let active = *self
            .active_position
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        self.indices.get(active).copied()
    }

    pub(super) fn advance_if_active(&self, failed_index: usize) -> Option<(u64, u64)> {
        if self.indices.is_empty() {
            return None;
        }
        let mut active = self
            .active_position
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if self.indices[*active] == failed_index {
            *active = (*active + 1) % self.indices.len();
            let previous = self
                .revision
                .fetch_add(1, std::sync::atomic::Ordering::AcqRel);
            return Some((previous, previous.wrapping_add(1)));
        }
        None
    }
}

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
//! circuit. Each endpoint slot owns its cached owner, binding count, idle
//! eviction state, and aggregate health. The [`lifecycle`](super::lifecycle)
//! module owns setup and retirement tasks, and the
//! [`connection`](crate::connection) runtimes own packet I/O.
//!
//! The final shared slot unregisters its unused lifecycle. Its weak runtime
//! reference creates no ownership cycle. Slot payload fields drop before the
//! lifecycle, whose name drops before its shared payload accounting guard.

use std::sync::{Arc, Mutex as StateMutex, Weak};

use crate::PreparedEndpoint;

use super::OperationKind;
use super::EndpointConnector;
use super::endpoint::EndpointSlot;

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

pub(super) struct Catalog<Connector: EndpointConnector> {
    pub(super) endpoints: Vec<Arc<EndpointSlot<Connector>>>,
    routes: [OperationRoute; 3],
}

/// Published catalogs in order. Older entries exist only while callers still use them.
pub(super) struct Catalogs<Connector: EndpointConnector>(Vec<Weak<Catalog<Connector>>>);

impl<Connector: EndpointConnector> Default for Catalogs<Connector> {
    fn default() -> Self {
        Self(Vec::new())
    }
}

impl<Connector: EndpointConnector> Catalogs<Connector> {
    pub(super) fn current(&self) -> Option<Arc<Catalog<Connector>>> {
        self.0.last().and_then(Weak::upgrade)
    }

    fn is_current(&self, catalog: &Arc<Catalog<Connector>>) -> bool {
        self.0
            .last()
            .is_some_and(|current| current.as_ptr() == Arc::as_ptr(catalog))
    }

    pub(super) fn is_superseded(&self, catalog: &Arc<Catalog<Connector>>) -> bool {
        !self.is_current(catalog) && self.is_published(catalog)
    }

    pub(super) fn is_published(&self, catalog: &Arc<Catalog<Connector>>) -> bool {
        self.0
            .iter()
            .any(|entry| entry.as_ptr() == Arc::as_ptr(catalog))
    }

    pub(super) fn publish(
        &mut self,
        previous: Option<&Arc<Catalog<Connector>>>,
        next: &Arc<Catalog<Connector>>,
    ) {
        if let Some(previous) = previous {
            if !self.is_current(previous) || Arc::ptr_eq(previous, next) {
                return;
            }
            next.inherit_preferences(previous, true);
        }
        self.0.retain(|catalog| catalog.strong_count() != 0);
        self.0.push(Arc::downgrade(next));
    }

    pub(super) fn retaining<'a>(
        &'a self,
        slot: &'a Arc<EndpointSlot<Connector>>,
    ) -> impl DoubleEndedIterator<Item = (Arc<Catalog<Connector>>, usize)> + 'a {
        self.0
            .iter()
            .filter_map(Weak::upgrade)
            .filter_map(|catalog| {
                let index = catalog.endpoint_index(slot)?;
                Some((catalog, index))
            })
    }

    pub(super) fn newest_retaining(
        &self,
        slot: &Arc<EndpointSlot<Connector>>,
        captured: &Arc<Catalog<Connector>>,
    ) -> (Arc<Catalog<Connector>>, usize) {
        if self.is_superseded(captured) {
            if let Some(found) = self.retaining(slot).next_back() {
                return found;
            }
        }
        (
            Arc::clone(captured),
            captured
                .endpoint_index(slot)
                .expect("the captured catalog contains the slot"),
        )
    }
}

impl<Connector: EndpointConnector> Catalog<Connector> {
    pub(super) fn new(endpoints: Vec<Arc<EndpointSlot<Connector>>>) -> Self {
        let routes = OperationKind::ALL.map(|operation| OperationRoute {
            indices: endpoints
                .iter()
                .enumerate()
                .filter_map(|(index, slot)| slot.endpoint.supports(operation).then_some(index))
                .collect(),
            state: StateMutex::new(RouteState {
                position: 0,
                revision: 0,
            }),
        });
        Self { endpoints, routes }
    }

    pub(super) fn endpoint_index(&self, slot: &Arc<EndpointSlot<Connector>>) -> Option<usize> {
        self.endpoints
            .iter()
            .position(|current| Arc::ptr_eq(current, slot))
    }

    pub(super) fn inherit_preferences(&self, previous: &Self, publishing: bool) {
        for operation in OperationKind::ALL {
            let previous = previous
                .route(operation)
                .active_index()
                .map(|index| &previous.endpoints[index]);
            let route = self.route(operation);
            let mut state = route.state();
            if state.revision != 0 {
                continue;
            }
            // Keep the old preference only if there is no healthy endpoint before it.
            let position = route
                .indices
                .iter()
                .position(|index| {
                    let slot = &self.endpoints[*index];
                    previous.is_some_and(|previous| Arc::ptr_eq(previous, slot))
                        || !slot.operation(operation).circuit.is_open()
                })
                .unwrap_or(0);
            if state.position != position {
                state.position = position;
                if publishing {
                    state.revision = state.revision.wrapping_add(1);
                }
            }
        }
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
    state: StateMutex<RouteState>,
}

pub(super) struct RouteState {
    pub(super) position: usize,
    pub(super) revision: u64,
}

impl OperationRoute {
    pub(super) fn state(&self) -> std::sync::MutexGuard<'_, RouteState> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    pub(super) fn revision(&self) -> u64 {
        self.state().revision
    }

    pub(super) fn active_index(&self) -> Option<usize> {
        self.indices.get(self.state().position).copied()
    }

    pub(super) fn advance_if_active(&self, failed_index: usize) -> Option<(u64, u64)> {
        if self.indices.is_empty() {
            return None;
        }
        let mut state = self.state();
        if self.indices[state.position] == failed_index {
            state.position = (state.position + 1) % self.indices.len();
            let previous = state.revision;
            state.revision = previous.wrapping_add(1);
            return Some((previous, state.revision));
        }
        None
    }
}

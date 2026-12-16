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
//! Cloning an [`Endpoint`] retains its route and circuits across catalogs.
//! [`Endpoint::pool_alias`] creates a separate route that shares the transport
//! pool, binding count, idle eviction state, and aggregate health.
//! The [`lifecycle`](super::lifecycle)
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
        mut prepared: PreparedEndpoint,
        operations: impl IntoIterator<Item = OperationKind>,
    ) -> Self {
        let name = name.into();
        if prepared.server_name().is_none() {
            prepared = prepared.with_server_name(name.as_str());
        }
        let mut eligible = [false; 3];
        for operation in operations {
            eligible[operation.index()] = true;
        }
        Self {
            inputs: Arc::new(EndpointInputs {
                identity: Arc::new(()),
                name,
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

    /// Creates a distinct logical route to this endpoint's existing transport pool.
    ///
    /// Only the name and eligible operations change. Credentials, wire policy,
    /// connection counters and the physical capacity coordinator stay with the pool.
    #[must_use]
    pub fn pool_alias(
        &self,
        name: &str,
        operations: impl IntoIterator<Item = OperationKind>,
    ) -> Self {
        self.pool_alias_with_payload(name, operations, crate::PreparationPayload::default())
    }

    /// Creates an alias with its own candidate-ledger reservation for the route name.
    #[must_use]
    pub fn pool_alias_with_payload(
        &self,
        name: &str,
        operations: impl IntoIterator<Item = OperationKind>,
        payload: crate::PreparationPayload,
    ) -> Self {
        let mut eligible = [false; 3];
        for operation in operations {
            eligible[operation.index()] = true;
        }
        let prepared = self
            .prepared()
            .clone()
            .with_server_name(name)
            .with_route_payload(payload)
            .with_supports_accounting(eligible[OperationKind::Accounting.index()]);
        Self {
            inputs: Arc::new(EndpointInputs {
                identity: self.identity(),
                name: name.to_owned(),
                prepared,
                operations: eligible,
            }),
        }
    }

    /// Reports whether the routes share the same prepared transport owner.
    #[must_use]
    pub fn shares_pool(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.inputs.identity, &other.inputs.identity)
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
    pub(super) fn is_current(&self, catalog: &Arc<Catalog<Connector>>) -> bool {
        self.0
            .last()
            .is_some_and(|current| current.as_ptr() == Arc::as_ptr(catalog))
    }

    pub(super) fn is_published(&self, catalog: &Arc<Catalog<Connector>>) -> bool {
        self.0
            .iter()
            .any(|entry| entry.as_ptr() == Arc::as_ptr(catalog))
    }

    pub(super) fn live(&self) -> impl DoubleEndedIterator<Item = Arc<Catalog<Connector>>> + '_ {
        self.0.iter().filter_map(Weak::upgrade)
    }

    pub(super) fn publish(
        &mut self,
        previous: Option<&Arc<Catalog<Connector>>>,
        next: &Arc<Catalog<Connector>>,
    ) {
        if let Some(previous) = previous {
            if !self.is_current(previous) || self.is_published(next) {
                return;
            }
            next.inherit_preferences(previous, true);
        }
        self.0.retain(|catalog| catalog.strong_count() != 0);
        // Physical socket events use the first current name for a shared pool.
        // A speculative catalog must not relabel a live connection owner.
        for (index, slot) in next.endpoints.iter().enumerate() {
            if !next.endpoints[..index]
                .iter()
                .any(|prior| prior.shares_pool(slot))
            {
                *slot
                    .log_identity
                    .write()
                    .unwrap_or_else(std::sync::PoisonError::into_inner) =
                    Arc::clone(slot.endpoint.prepared().log_identity());
            }
        }
        self.0.push(Arc::downgrade(next));
    }

    pub(super) fn retaining<'a>(
        &'a self,
        slot: &'a Arc<EndpointSlot<Connector>>,
    ) -> impl DoubleEndedIterator<Item = (Arc<Catalog<Connector>>, usize)> + 'a {
        self.live().filter_map(|catalog| {
            let index = catalog.endpoint_index(slot)?;
            Some((catalog, index))
        })
    }
}

impl<Connector: EndpointConnector> Catalog<Connector> {
    pub(super) fn new(endpoints: Vec<Arc<EndpointSlot<Connector>>>) -> Self {
        let routes = OperationKind::ALL.map(|operation| OperationRoute {
            scheduled_attempts: endpoints
                .iter()
                .filter(|slot| slot.endpoint.supports(operation))
                .map(|slot| 1 + usize::from(slot.endpoint.prepared().single_connection()))
                .sum(),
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
            // Prefer the first closed circuit in eligible order; fall back to the
            // previous active endpoint only when every eligible circuit is open.
            let position = route
                .indices
                .iter()
                .position(|&index| !self.endpoints[index].operation(operation).circuit.is_open())
                .or_else(|| {
                    let previous = previous?;
                    route
                        .indices
                        .iter()
                        .position(|&index| Arc::ptr_eq(&self.endpoints[index], previous))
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

    /// Reports whether any operation route currently prefers this transport pool.
    pub(super) fn is_active_anywhere(&self, index: usize) -> bool {
        self.routes
            .iter()
            .filter_map(OperationRoute::active_index)
            .any(|active| self.endpoints[active].shares_pool(&self.endpoints[index]))
    }
}

pub(super) struct OperationRoute {
    pub(super) scheduled_attempts: usize,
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

    pub(super) fn advance_past_pool<C: EndpointConnector>(
        &self,
        entries: &[Arc<EndpointSlot<C>>],
        failed: &EndpointSlot<C>,
    ) -> Option<(u64, u64)> {
        let mut state = self.state();
        if !entries[*self.indices.get(state.position)?].shares_pool(failed) {
            return None;
        }
        for _ in 0..self.indices.len() {
            state.position = (state.position + 1) % self.indices.len();
            if !entries[self.indices[state.position]].shares_pool(failed) {
                break;
            }
        }
        let previous = state.revision;
        state.revision = previous.wrapping_add(1);
        Some((previous, state.revision))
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

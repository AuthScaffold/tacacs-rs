//! Listener factory contract and runtime facets injected into listeners.

use std::sync::Arc;

use crate::runtime::LocalServicesView;
use crate::{ClientApiHandle, RuntimeListenerService, TacacsClientService};

/// Creates one owned listener for the agent runtime without performing I/O.
///
/// The listener binds its endpoint in `serve`.
pub trait ListenerFactory: Send + Sync {
    /// Returns a stable, secret-free diagnostic name.
    fn name(&self) -> &'static str;

    /// Creates the listener, or returns `None` when the prepared runtime
    /// disables it.
    fn listener(&self) -> Option<Box<dyn RuntimeListenerService>>;
}

/// Client API facet of the prepared agent runtime.
///
/// [`HostApplicationBuilder`](super::HostApplicationBuilder) registers this
/// singleton so the client API listener can serve IPC operations without owning
/// shutdown authority.
#[derive(Clone)]
pub struct ClientApiAccess {
    /// Active local services view controlling the client API socket and limits.
    pub local_services: LocalServicesView,
    /// Handle that submits client API operations to the runtime.
    pub handle: ClientApiHandle,
}

/// Raw TACACS+ proxy facet of the prepared agent runtime.
#[derive(Clone)]
pub struct TacacsProxyAccess {
    service: Arc<TacacsClientService>,
}

impl TacacsProxyAccess {
    pub(crate) fn new(service: Arc<TacacsClientService>) -> Self {
        Self { service }
    }

    /// Creates the proxy listener following the active local services.
    #[must_use]
    pub fn listener(&self) -> Box<dyn RuntimeListenerService> {
        self.service.tacacs_proxy_listener()
    }
}

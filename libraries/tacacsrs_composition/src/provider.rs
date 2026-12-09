//! Validated service container modeled on `IServiceProvider` in
//! `Microsoft.Extensions.DependencyInjection`.

use std::any::type_name;
use std::sync::Arc;

use anyhow::Context;
use dill::{AllOf, Catalog, Maybe, OneOf};

use tacacsrs_lifecycle::HostedService;

/// Resolves validated singleton services on demand.
///
/// Dropping [`ServiceProvider`] drops the underlying catalog while keeping any
/// already-resolved `Arc<T>` instances alive.
pub struct ServiceProvider {
    catalog: Catalog,
}

impl ServiceProvider {
    pub(crate) const fn new(catalog: Catalog) -> Self {
        Self { catalog }
    }

    /// Resolves the one service registered for `T`.
    ///
    /// # Errors
    /// Returns an error when zero or multiple registrations provide `T`.
    pub fn get_required<T: ?Sized + Send + Sync + 'static>(&self) -> anyhow::Result<Arc<T>> {
        self.catalog
            .get::<OneOf<T>>()
            .with_context(|| format!("Could not resolve required service {}", type_name::<T>()))
    }

    /// Resolves the optional service registered for `T`, returning `Ok(None)`
    /// when `T` is not registered.
    ///
    /// # Errors
    /// Returns an error when multiple registrations provide `T`.
    pub fn get<T: ?Sized + Send + Sync + 'static>(&self) -> anyhow::Result<Option<Arc<T>>> {
        self.catalog
            .get::<Maybe<OneOf<T>>>()
            .with_context(|| format!("Could not resolve optional service {}", type_name::<T>()))
    }

    /// Resolves all services registered for `T` in registration order.
    ///
    /// # Errors
    /// Returns an error when constructing one of the services fails.
    pub fn get_all<T: ?Sized + Send + Sync + 'static>(&self) -> anyhow::Result<Vec<Arc<T>>> {
        self.catalog
            .get::<AllOf<T>>()
            .with_context(|| format!("Could not resolve services for {}", type_name::<T>()))
    }

    /// Resolves all registered [`HostedService`] instances in registration
    /// order.
    ///
    /// # Errors
    /// Returns an error when constructing one of the hosted services fails.
    pub fn hosted_services(&self) -> anyhow::Result<Vec<Arc<dyn HostedService>>> {
        self.get_all::<dyn HostedService>()
    }
}

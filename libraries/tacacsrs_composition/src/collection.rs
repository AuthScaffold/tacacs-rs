//! Service registration container modeled on `IServiceCollection` in
//! `Microsoft.Extensions.DependencyInjection`.

use std::any::{type_name, Any, TypeId};
use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use dill::{BuilderExt, CatalogBuilder, Singleton, TypedBuilder};

use tacacsrs_lifecycle::{
    HealthCheck, HealthRegistration, HealthRegistry, HostedService, COMPONENT_HEALTH_GROUP,
};

use crate::checks::{check_cycles, check_dependencies};
use crate::registry::{Collector, RegistryBuilder};
use crate::ServiceProvider;

/// Collects singleton service, hosted-service, and health-check registrations
/// before building a validated [`ServiceProvider`].
///
/// Registration methods are chainable and defer validation errors until
/// [`Self::build`], matching `ValidateOnBuild` in
/// `Microsoft.Extensions.DependencyInjection`. Every service registration uses
/// singleton scope, and [`Self::build`] verifies missing dependencies,
/// ambiguous single-value dependencies, and dependency cycles before any
/// constructor runs.
pub struct ServiceCollection {
    catalog: CatalogBuilder,
    registered: HashSet<TypeId>,
    instances: HashMap<TypeId, Arc<dyn Any + Send + Sync>>,
    health: Vec<Collector>,
    errors: Vec<String>,
}

impl Default for ServiceCollection {
    fn default() -> Self {
        Self::new()
    }
}

impl ServiceCollection {
    /// Creates an empty service collection.
    #[must_use]
    pub fn new() -> Self {
        Self {
            catalog: CatalogBuilder::new(),
            registered: HashSet::new(),
            instances: HashMap::new(),
            health: Vec::new(),
            errors: Vec::new(),
        }
    }

    /// Registers a pre-constructed singleton value `T` for `Arc<T>` injection.
    pub fn add_instance<T: Send + Sync + 'static>(&mut self, value: T) -> &mut Self {
        self.add_shared(Arc::new(value))
    }

    /// Registers a shared singleton `Arc<T>` for `Arc<T>` injection.
    pub fn add_shared<T: Send + Sync + 'static>(&mut self, value: Arc<T>) -> &mut Self {
        if self.add_builder_checked::<T, _>(value.clone()) {
            self.instances.insert(TypeId::of::<T>(), value);
        }
        self
    }

    /// Returns a pre-constructed instance registered with [`Self::add_instance`]
    /// or [`Self::add_shared`].
    #[must_use]
    pub fn get_instance<T: Send + Sync + 'static>(&self) -> Option<Arc<T>> {
        self.instances
            .get(&TypeId::of::<T>())?
            .clone()
            .downcast::<T>()
            .ok()
    }

    /// Returns `true` when concrete type `T` has been registered.
    #[must_use]
    pub fn contains<T: 'static>(&self) -> bool {
        self.registered.contains(&TypeId::of::<T>())
    }

    /// Registers singleton component `C` using its `#[dill::component]` builder.
    ///
    /// Any `#[dill::interface(...)]` declarations on `C` are bound automatically.
    pub fn add_singleton<C>(&mut self) -> &mut Self
    where
        C: dill::Component<Impl = C> + Send + Sync + 'static,
    {
        self.add_singleton_with(C::builder())
    }

    /// Registers singleton component `C` and verifies that it exposes interface `I`.
    pub fn add_singleton_as<I, C>(&mut self) -> &mut Self
    where
        I: ?Sized + Send + Sync + 'static,
        C: dill::Component<Impl = C> + Send + Sync + 'static,
    {
        self.add_singleton_as_with::<I, C, _>(C::builder())
    }

    /// Registers a singleton builder for `T`.
    pub fn add_singleton_with<T, B>(&mut self, builder: B) -> &mut Self
    where
        T: Send + Sync + 'static,
        B: TypedBuilder<T> + 'static,
    {
        self.add_builder_checked(builder);
        self
    }

    /// Registers a singleton builder for `T` and verifies that it exposes interface `I`.
    pub fn add_singleton_as_with<I, T, B>(&mut self, builder: B) -> &mut Self
    where
        I: ?Sized + Send + Sync + 'static,
        T: Send + Sync + 'static,
        B: TypedBuilder<T> + 'static,
    {
        if TypeId::of::<T>() != TypeId::of::<I>()
            && !builder.interfaces_contain_type_id(&TypeId::of::<I>())
        {
            self.errors.push(format!(
                "{} does not expose interface {}",
                type_name::<T>(),
                type_name::<I>()
            ));
            return self;
        }
        self.add_builder_checked(builder);
        self
    }

    /// Registers `S` as a [`HostedService`].
    pub fn add_hosted_service<S>(&mut self) -> &mut Self
    where
        S: HostedService + dill::Component<Impl = S>,
    {
        self.add_hosted_service_with(S::builder())
    }

    /// Registers `builder` as a [`HostedService`].
    pub fn add_hosted_service_with<S, B>(&mut self, builder: B) -> &mut Self
    where
        S: HostedService,
        B: TypedBuilder<S> + 'static,
    {
        self.add_singleton_as_with::<dyn HostedService, S, B>(builder)
    }

    /// Registers a pre-built [`HealthRegistration`] in the application
    /// [`HealthRegistry`].
    pub fn add_health_check(&mut self, registration: HealthRegistration) -> &mut Self {
        if self.validate_health_entry(registration.group(), registration.name()) {
            self.health.push(Collector::from_registration(registration));
        }
        self
    }

    /// Registers an injected singleton service `C` as a health check in
    /// [`COMPONENT_HEALTH_GROUP`].
    pub fn add_health_check_service<C>(&mut self, name: &'static str) -> &mut Self
    where
        C: HealthCheck + 'static,
    {
        self.add_health_check_service_in_group::<C>(COMPONENT_HEALTH_GROUP, name)
    }

    /// Registers an injected singleton service `C` as a health check in `group`.
    ///
    /// `C` is resolved from the [`ServiceProvider`] when [`HealthRegistry`] is
    /// constructed, so missing dependencies and cycles through `C` are validated
    /// during [`Self::build`].
    pub fn add_health_check_service_in_group<C>(
        &mut self,
        group: &'static str,
        name: &'static str,
    ) -> &mut Self
    where
        C: HealthCheck + 'static,
    {
        if self.validate_health_entry(group, name) {
            self.health.push(Collector::for_service::<C>(group, name));
        }
        self
    }

    fn validate_health_entry(&mut self, group: &'static str, name: &'static str) -> bool {
        if group.trim().is_empty() || name.trim().is_empty() {
            self.errors
                .push("A health check registration has an empty group or name".to_owned());
            return false;
        }
        if self
            .health
            .iter()
            .any(|existing| existing.group == group && existing.name == name)
        {
            self.errors
                .push(format!("Health group {group} has more than one check named {name}"));
            return false;
        }
        true
    }

    fn add_builder_checked<T, B>(&mut self, builder: B) -> bool
    where
        T: Send + Sync + 'static,
        B: TypedBuilder<T> + 'static,
    {
        let scope = builder.scope_type();
        if scope.id != TypeId::of::<Singleton>() {
            self.errors.push(format!(
                "{} uses scope {}; services must use Singleton scope",
                type_name::<T>(),
                scope.name
            ));
            return false;
        }
        if !self.registered.insert(TypeId::of::<T>()) {
            self.errors
                .push(format!("{} is registered more than once", type_name::<T>()));
            return false;
        }
        self.catalog.add_builder(builder);
        true
    }

    /// Validates all service registrations and returns a [`ServiceProvider`].
    ///
    /// Every [`ServiceProvider`] includes one [`HealthRegistry`] containing the
    /// checks added to this collection. No service constructor runs during
    /// [`Self::build`].
    ///
    /// # Errors
    /// Returns an error for a duplicate or non-singleton registration, an
    /// interface mismatch, a duplicate or empty health check name, an
    /// unregistered or ambiguous dependency, an opaque dependency override, or
    /// a dependency cycle.
    pub fn build(mut self) -> anyhow::Result<ServiceProvider> {
        let health = std::mem::take(&mut self.health);
        self.add_builder_checked::<HealthRegistry, _>(RegistryBuilder::new(health));
        if !self.errors.is_empty() {
            anyhow::bail!("Service registrations are not valid: {}", self.errors.join("; "));
        }
        self.catalog
            .validate()
            .map_err(|error| anyhow::anyhow!("Service dependencies are not valid: {error}"))?;
        let mut catalog_builder = self.catalog;
        let catalog = catalog_builder.build();
        check_dependencies(&catalog)?;
        check_cycles(&catalog)?;
        Ok(ServiceProvider::new(catalog))
    }
}

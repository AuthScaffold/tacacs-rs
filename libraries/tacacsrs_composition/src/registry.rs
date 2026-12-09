//! Dill singleton builder for the application [`HealthRegistry`].

use std::any::Any;
use std::sync::{Arc, Mutex};

use dill::{
    Builder, Catalog, CatalogBuilder, DependencyInfo, DependencySpec, InjectionContext,
    InjectionError, OneOf, Singleton, TypeInfo, TypedBuilder,
};

use tacacsrs_lifecycle::{HealthCheck, HealthRegistration, HealthRegistry};

type ResolveCheck = fn(
    &Catalog,
    &InjectionContext,
    &'static str,
    &'static str,
) -> Result<HealthRegistration, InjectionError>;

#[derive(Clone)]
enum Source {
    Static(HealthRegistration),
    Service {
        dependency: DependencyInfo,
        resolve: ResolveCheck,
    },
}

/// Resolves one registered health check when [`HealthRegistry`] is constructed.
#[derive(Clone)]
pub(crate) struct Collector {
    pub(crate) group: &'static str,
    pub(crate) name: &'static str,
    source: Source,
}

impl Collector {
    pub(crate) const fn from_registration(registration: HealthRegistration) -> Self {
        Self {
            group: registration.group(),
            name: registration.name(),
            source: Source::Static(registration),
        }
    }

    pub(crate) fn for_service<C: HealthCheck + 'static>(
        group: &'static str,
        name: &'static str,
    ) -> Self {
        Self {
            group,
            name,
            source: Source::Service {
                dependency: DependencyInfo::of::<C, OneOf<C>>(),
                resolve: |catalog, ctx, group, name| {
                    let ctx = ctx.push_resolve::<OneOf<C>>();
                    let check: Arc<dyn HealthCheck> = OneOf::<C>::get(catalog, &ctx)?;
                    Ok(HealthRegistration::from_arc(name, check).with_group(group))
                },
            },
        }
    }

    fn resolve(
        &self,
        catalog: &Catalog,
        ctx: &InjectionContext,
    ) -> Result<HealthRegistration, InjectionError> {
        match &self.source {
            Source::Static(registration) => Ok(registration.clone()),
            Source::Service { resolve, .. } => resolve(catalog, ctx, self.group, self.name),
        }
    }
}

/// Singleton Dill builder that constructs [`HealthRegistry`].
pub(crate) struct RegistryBuilder {
    collectors: Vec<Collector>,
    value: Mutex<Option<Arc<HealthRegistry>>>,
}

impl RegistryBuilder {
    pub(crate) const fn new(collectors: Vec<Collector>) -> Self {
        Self {
            collectors,
            value: Mutex::new(None),
        }
    }

    fn value(
        &self,
        catalog: &Catalog,
        ctx: &InjectionContext,
    ) -> Result<Arc<HealthRegistry>, InjectionError> {
        let mut value = self
            .value
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(registry) = value.as_ref() {
            return Ok(registry.clone());
        }
        let ctx = ctx.push_build(self);
        let mut registrations = Vec::with_capacity(self.collectors.len());
        for collector in &self.collectors {
            registrations.push(collector.resolve(catalog, &ctx)?);
        }
        let registry = Arc::new(
            HealthRegistry::new(registrations)
                .map_err(|_| InjectionError::ambiguous::<HealthRegistry>(&ctx))?,
        );
        *value = Some(registry.clone());
        Ok(registry)
    }
}

impl Builder for RegistryBuilder {
    fn instance_type(&self) -> TypeInfo {
        TypeInfo::of::<HealthRegistry>()
    }

    fn scope_type(&self) -> TypeInfo {
        TypeInfo::of::<Singleton>()
    }

    fn interfaces(&self, _clb: &mut dyn FnMut(&TypeInfo) -> bool) {}

    fn dependencies(&self, clb: &mut dyn FnMut(&DependencyInfo) -> bool) {
        for collector in &self.collectors {
            if let Source::Service { dependency, .. } = &collector.source {
                if !clb(dependency) {
                    return;
                }
            }
        }
    }

    fn metadata<'a>(&'a self, _clb: &mut dyn FnMut(&'a dyn Any) -> bool) {}

    fn get_any(
        &self,
        catalog: &Catalog,
        ctx: &InjectionContext,
    ) -> Result<Arc<dyn Any + Send + Sync>, InjectionError> {
        Ok(self.value(catalog, ctx)?)
    }
}

impl TypedBuilder<HealthRegistry> for RegistryBuilder {
    fn get_with_context(
        &self,
        catalog: &Catalog,
        ctx: &InjectionContext,
    ) -> Result<Arc<HealthRegistry>, InjectionError> {
        self.value(catalog, ctx)
    }

    fn bind_interfaces(&self, _cat: &mut CatalogBuilder) {}
}

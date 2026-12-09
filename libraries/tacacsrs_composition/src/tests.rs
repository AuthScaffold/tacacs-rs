//! Validation and resolution tests for [`ServiceCollection`] and [`ServiceProvider`].

use std::marker::PhantomData;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use async_trait::async_trait;
use dill::{component, Component};

use tacacsrs_lifecycle::{
    BoxError, HealthCheck, HealthCheckContext, HealthCheckResult, HealthRegistration,
    HealthRegistry, HealthStatus, HostedService, ShutdownSignal,
};

use crate::ServiceCollection;

#[derive(Default)]
struct Counter {
    constructed: AtomicUsize,
}

trait Greeting: Send + Sync {
    fn text(&self) -> &'static str;
}

#[component]
#[dill::scope(dill::Singleton)]
#[dill::interface(dyn Greeting)]
struct English;

impl Greeting for English {
    fn text(&self) -> &'static str {
        "hello"
    }
}

#[component]
#[dill::scope(dill::Singleton)]
#[dill::interface(dyn Greeting)]
struct French;

impl Greeting for French {
    fn text(&self) -> &'static str {
        "bonjour"
    }
}

struct Missing;

#[component]
#[dill::scope(dill::Singleton)]
#[allow(dead_code)]
struct NeedsMissing {
    missing: Arc<Missing>,
}

#[component]
#[dill::scope(dill::Singleton)]
struct NeedsGreeting {
    greeting: Arc<dyn Greeting>,
}

#[component]
#[dill::scope(dill::Singleton)]
struct NeedsOptionalGreeting {
    greeting: Option<Arc<dyn Greeting>>,
}

#[component]
#[dill::scope(dill::Singleton)]
struct NeedsAllGreetings {
    greetings: Vec<Arc<dyn Greeting>>,
}

#[component]
#[dill::scope(dill::Singleton)]
#[allow(dead_code)]
struct Left {
    right: Arc<Right>,
}

#[component]
#[dill::scope(dill::Singleton)]
#[allow(dead_code)]
struct Right {
    left: Arc<Left>,
}

#[component]
struct TransientService;

#[component]
#[dill::scope(dill::Singleton)]
struct UnboundService;

#[component]
#[dill::scope(dill::Singleton)]
#[dill::interface(dyn HostedService)]
struct FirstHosted;

#[async_trait]
impl HostedService for FirstHosted {
    fn name(&self) -> &'static str {
        "first"
    }

    async fn run(self: Arc<Self>, _shutdown: ShutdownSignal) -> anyhow::Result<()> {
        Ok(())
    }
}

#[component]
#[dill::scope(dill::Singleton)]
#[dill::interface(dyn HostedService)]
struct SecondHosted;

#[async_trait]
impl HostedService for SecondHosted {
    fn name(&self) -> &'static str {
        "second"
    }

    async fn run(self: Arc<Self>, _shutdown: ShutdownSignal) -> anyhow::Result<()> {
        Ok(())
    }
}

struct CountedCheck {
    counter: Arc<Counter>,
}

#[component]
#[dill::scope(dill::Singleton)]
impl CountedCheck {
    fn new(counter: Arc<Counter>) -> Self {
        counter.constructed.fetch_add(1, Ordering::AcqRel);
        Self { counter }
    }
}

#[async_trait]
impl HealthCheck for CountedCheck {
    async fn check(&self, _: &HealthCheckContext) -> Result<HealthCheckResult, BoxError> {
        let _ = &self.counter;
        Ok(HealthCheckResult::degraded().with_description("warming"))
    }
}

#[component]
#[dill::scope(dill::Singleton)]
#[allow(dead_code)]
struct CyclicCheck {
    registry: Arc<HealthRegistry>,
}

#[async_trait]
impl HealthCheck for CyclicCheck {
    async fn check(&self, _: &HealthCheckContext) -> Result<HealthCheckResult, BoxError> {
        Ok(HealthCheckResult::healthy())
    }
}

#[component]
#[dill::scope(dill::Singleton)]
struct GenericHolder<T> {
    value: Arc<T>,
    _marker: PhantomData<fn() -> T>,
}

fn build_error(services: ServiceCollection) -> String {
    match services.build() {
        Ok(_) => panic!("ServiceCollection::build must fail"),
        Err(error) => format!("{error:#}"),
    }
}

#[test]
fn missing_dependency_fails_on_build_before_construction() {
    let counter = Arc::new(Counter::default());
    let mut services = ServiceCollection::new();
    services
        .add_shared(counter.clone())
        .add_singleton::<CountedCheck>()
        .add_singleton::<NeedsMissing>();
    assert!(build_error(services).contains("not valid"));
    assert_eq!(counter.constructed.load(Ordering::Acquire), 0);
}

#[test]
fn single_dependency_resolves_one_and_rejects_ambiguity_on_build() {
    let mut services = ServiceCollection::new();
    services
        .add_singleton_as::<dyn Greeting, English>()
        .add_singleton::<NeedsGreeting>();
    let provider = services.build().unwrap();
    assert_eq!(
        provider
            .get_required::<NeedsGreeting>()
            .unwrap()
            .greeting
            .text(),
        "hello"
    );

    let mut ambiguous = ServiceCollection::new();
    ambiguous
        .add_singleton_as::<dyn Greeting, English>()
        .add_singleton_as::<dyn Greeting, French>()
        .add_singleton::<NeedsGreeting>();
    assert!(build_error(ambiguous).contains("2 registrations provide it"));
}

#[test]
fn optional_dependency_accepts_zero_or_one_and_rejects_multiple() {
    let mut empty = ServiceCollection::new();
    empty.add_singleton::<NeedsOptionalGreeting>();
    let provider = empty.build().unwrap();
    assert!(provider.get::<dyn Greeting>().unwrap().is_none());
    assert!(provider
        .get_required::<NeedsOptionalGreeting>()
        .unwrap()
        .greeting
        .is_none());

    let mut one = ServiceCollection::new();
    one.add_singleton_as::<dyn Greeting, French>()
        .add_singleton::<NeedsOptionalGreeting>();
    let provider = one.build().unwrap();
    assert_eq!(
        provider
            .get_required::<NeedsOptionalGreeting>()
            .unwrap()
            .greeting
            .as_ref()
            .unwrap()
            .text(),
        "bonjour"
    );

    let mut many = ServiceCollection::new();
    many.add_singleton_as::<dyn Greeting, English>()
        .add_singleton_as::<dyn Greeting, French>()
        .add_singleton::<NeedsOptionalGreeting>();
    assert!(build_error(many).contains("accepts at most one"));
}

#[test]
fn collections_and_hosted_services_preserve_registration_order() {
    let mut services = ServiceCollection::new();
    services
        .add_singleton_as::<dyn Greeting, French>()
        .add_singleton_as::<dyn Greeting, English>()
        .add_singleton::<NeedsAllGreetings>()
        .add_hosted_service::<SecondHosted>()
        .add_hosted_service::<FirstHosted>();
    let provider = services.build().unwrap();

    let greetings: Vec<_> = provider
        .get_required::<NeedsAllGreetings>()
        .unwrap()
        .greetings
        .iter()
        .map(|greeting| greeting.text())
        .collect();
    assert_eq!(greetings, ["bonjour", "hello"]);

    let hosted: Vec<_> = provider
        .hosted_services()
        .unwrap()
        .iter()
        .map(|service| service.name())
        .collect();
    assert_eq!(hosted, ["second", "first"]);
}

#[test]
fn invalid_scope_duplicate_interface_and_opaque_override_fail_on_build() {
    let mut transient = ServiceCollection::new();
    transient.add_singleton::<TransientService>();
    assert!(build_error(transient).contains("Singleton scope"));

    let mut duplicate = ServiceCollection::new();
    duplicate
        .add_singleton::<English>()
        .add_singleton::<English>();
    assert!(build_error(duplicate).contains("registered more than once"));

    let mut missing_iface = ServiceCollection::new();
    missing_iface.add_singleton_as::<dyn Greeting, UnboundService>();
    assert!(build_error(missing_iface).contains("does not expose interface"));

    let mut opaque = ServiceCollection::new();
    opaque.add_singleton_with(
        NeedsGreeting::builder().with_greeting_fn(|_| panic!("opaque override must not run")),
    );
    assert!(build_error(opaque).contains("opaque dependency override"));
}

#[test]
fn service_and_health_check_cycles_fail_on_build() {
    let mut cycle = ServiceCollection::new();
    cycle.add_singleton::<Left>().add_singleton::<Right>();
    assert!(build_error(cycle).contains("dependency cycle"));

    let mut health_cycle = ServiceCollection::new();
    health_cycle
        .add_singleton::<CyclicCheck>()
        .add_health_check_service::<CyclicCheck>("cyclic");
    assert!(build_error(health_cycle).contains("dependency cycle"));
}

#[test]
fn instances_and_generic_components_resolve_cleanly() {
    let mut services = ServiceCollection::new();
    services
        .add_instance(42_u32)
        .add_singleton::<GenericHolder<u32>>();
    assert_eq!(*services.get_instance::<u32>().unwrap(), 42);
    assert!(services.contains::<u32>());

    let provider = services.build().unwrap();
    let first = provider.get_required::<GenericHolder<u32>>().unwrap();
    let second = provider.get_required::<GenericHolder<u32>>().unwrap();
    assert!(Arc::ptr_eq(&first, &second));
    assert_eq!(*first.value, 42);
}

#[tokio::test]
async fn health_registry_collects_static_and_injected_checks() {
    let counter = Arc::new(Counter::default());
    let mut services = ServiceCollection::new();
    services
        .add_shared(counter.clone())
        .add_singleton::<CountedCheck>()
        .add_health_check(
            HealthRegistration::new(
                "static-ready",
                tacacsrs_lifecycle::FnCheck(HealthCheckResult::healthy),
            )
            .with_group("readiness"),
        )
        .add_health_check_service::<CountedCheck>("counted");

    let provider = services.build().unwrap();
    assert_eq!(counter.constructed.load(Ordering::Acquire), 0);

    let registry = provider.get_required::<HealthRegistry>().unwrap();
    assert_eq!(counter.constructed.load(Ordering::Acquire), 1);

    let entries: Vec<_> = registry
        .check_all()
        .await
        .into_iter()
        .map(|entry| (entry.group, entry.name, entry.status, entry.description))
        .collect();
    assert_eq!(
        entries,
        [
            ("readiness", "static-ready", HealthStatus::Healthy, None),
            ("component", "counted", HealthStatus::Degraded, Some("warming".to_owned())),
        ]
    );
}

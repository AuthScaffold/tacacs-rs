# tacacsrs-composition

`tacacsrs-composition` provides `ServiceCollection` and `ServiceProvider` on top of the [Dill](https://crates.io/crates/dill) dependency injection container, following the registration and build-time validation model of `Microsoft.Extensions.DependencyInjection`.

## Service registration and build flow

An application resolves its bootstrap configuration first, registers the runtime services and options it needs on a `ServiceCollection`, and calls `ServiceCollection::build` to obtain a validated `ServiceProvider`:

1. Call `add_instance` or `add_shared` to register resolved configuration structs and shared runtime handles as singletons.
2. Call `add_singleton`, `add_singleton_as`, or `add_singleton_with` to register constructor-injected singleton services built with `#[dill::component]`.
3. Call `add_hosted_service` or `add_hosted_service_with` to register background `HostedService` implementations.
4. Call `add_health_check`, `add_health_check_service`, or `add_health_check_service_in_group` to register checks in the application `HealthRegistry`.
5. Call `ServiceCollection::build` to validate the complete dependency graph before any service constructor runs.

## Build-time validation

`ServiceCollection::build` enforces `ValidateOnBuild` checks across every registered builder:

- Every service uses `Singleton` scope, and each concrete type can be registered at most once.
- Missing required dependencies fail during `build`.
- Single-value dependencies (`Arc<T>`, `&T`, or `Clone` values) require one provider, optional dependencies (`Option<Arc<T>>`) accept zero or one provider, and collection dependencies (`Vec<Arc<dyn Trait>>`) resolve all providers in registration order.
- Opaque `.with_*_fn` overrides and direct `Catalog` service-locator injection are rejected so the static dependency graph stays complete.
- Dependency cycles across services and DI-backed health checks fail during `build`.

## Health registry

Every `ServiceProvider` provides one `HealthRegistry` from `tacacsrs-lifecycle`, matching `HealthCheckService` in `Microsoft.Extensions.Diagnostics.HealthChecks`. Services such as diagnostics endpoints or readiness coordinators inject `Arc<HealthRegistry>` and run either all checks (`check_all`) or the checks in a specific group (`assess_group`) without needing a static list of registered components.

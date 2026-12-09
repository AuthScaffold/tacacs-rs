# tacacsrs-lifecycle

This crate defines the hosting lifecycle and health check contracts that agent services share. It has no dependency on a dependency injection container, the agent, IPC, or a configuration provider.

`ShutdownRequester` belongs to the host and initiates application shutdown. `ShutdownSignal` observes that request without exposing cancellation authority, so the host can pass a signal to each background service safely.

`ApplicationLifetime` lets an injected service request graceful host termination. `stop` requests a normal stop with a successful exit result, whereas `stop_with_error` requests the same graceful stop and records the first fatal error for the host to return after teardown. A stop request initiates host cancellation, and each running service still exits cleanly after its `ShutdownSignal` completes.

`HostedService` defines a named background service that the host starts once and joins, matching `BackgroundService` in `Microsoft.Extensions.Hosting`. Returning `Ok(())` before shutdown ends only that service while the host continues running. Returning an error or panicking stops the host. Services that remain operational in a degraded state report that state through `HealthRegistry`.

`HealthRegistry` runs registered `HealthCheck` instances with a two-second per-check timeout, matching `HealthCheckService` in `Microsoft.Extensions.Diagnostics.HealthChecks`. Each `HealthRegistration` associates a check with a group tag (defaulting to `COMPONENT_HEALTH_GROUP`). `HealthRegistry::check_all` executes every registered check concurrently and replaces any error or panic text with `FAILED_CHECK_DESCRIPTION` so diagnostic output stays secret-free. `HealthRegistry::assess_group` and `HealthRegistry::wait_until_group_healthy` evaluate only the checks tagged with a given group name, returning aggregate status and failed check names without raw error chains.

`ApplicationReadiness` wraps an application readiness `HealthCheck` so packages outside the agent crate can register host readiness in a health check group without depending on the agent crate.

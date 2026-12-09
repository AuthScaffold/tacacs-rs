# tacacsrs-provider

This crate defines the source contracts that the agent runtime consumes. A configuration source supplies one `SourceBundle` containing a canonical `ConfigDatastore`, a `CredentialProvider`, and bootstrap `LocalServices`, and registers that bundle in `ServiceCollection` for [`HostApplicationBuilder`](../tacacsrs_agent/README.md#host-application-builder). This crate has no dependency on a dependency injection container.

When a datastore snapshot includes local services, the runtime replaces the active local services and starts, stops, or moves the client API and proxy listeners. A source that discovers the proxy endpoint after startup enables the proxy without an endpoint so the listener waits in `Pending` until a snapshot supplies the endpoint.

`CredentialProvider` pairs a credential resolver with its optional change notification source. Neither `CredentialProvider` nor `SourceBundle` formats credential material through `Debug`.

Provider bootstrap owns only local resources so callers can cancel bootstrap by dropping the future without mutating external state. Providers that manage external state during the application run register a `HostedService` from `tacacsrs-lifecycle` alongside `SourceBundle`.

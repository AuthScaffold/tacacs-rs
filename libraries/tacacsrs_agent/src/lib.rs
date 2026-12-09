#![doc = include_str!("../README.md")]

#[cfg(not(all(target_os = "linux", any(target_env = "gnu", target_env = "musl"))))]
compile_error!("tacacsrs-agent supports Linux GNU or musl only");

/// Public configuration for the agent runtime.
pub mod config;

pub mod components;

pub mod host;

/// Long-lived service lifecycle and configuration reloads.
pub mod runtime;

/// Internal services with explicit runtime owners.
mod services;

/// Persistent upstream TACACS+ connection management.
///
/// This module adapts lower-level connection and session APIs to the agent
/// operation model. The upstream manager controls failover and the connection
/// lifecycle. It can reuse each server connection for many IPC requests.
pub mod upstream;

#[cfg(test)]
mod test_support;

pub use config::{
    EnabledServices, FailoverStrategy, OperationPolicies, PolicyService, PreparedProxyPolicy,
    RequestLimits, RuntimePolicy, RuntimeCandidateLimits, ServiceConfig,
};
pub use host::{AgentHost, HostApplicationBuilder};
pub use upstream::{OperationKind, UpstreamRevocation};
pub use runtime::{
    ActiveLocalServices, AgentReadinessCheck, AgentRuntime, ConfigView, LocalServicesView,
    RuntimePolicyView, RuntimeInputs, PolicyInput, DiagnosticsHandle, PolicyRevision, PolicyUpdate,
    CredentialRevision, MaterializationRevision, SourceRevision, DatastoreState, DegradationReason,
    ListenerRegistration, ListenerSettings, ListenerState, RuntimeHealth, RuntimeHealthPublisher,
    RuntimeGeneration, RuntimeHealthSnapshot, RuntimeLifecycle, RuntimeListenerService,
    RuntimeService, ShutdownReceiver, TacacsClientService, UpstreamAvailability,
};
pub use services::client_api::{ClientApiHandle, UpstreamProbe, UpstreamProbeOutcome};

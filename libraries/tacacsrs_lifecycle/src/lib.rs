#![doc = include_str!("../README.md")]

mod health;
mod lifetime;
mod readiness;
mod service;
mod shutdown;

pub use health::{
    GroupAssessment, HealthEntry, HealthRegistration, HealthRegistry, CHECK_TIMEOUT,
    COMPONENT_HEALTH_GROUP, FAILED_CHECK_DESCRIPTION, POLL_INTERVAL,
};
pub use health_checks::{
    async_trait, AsyncFnCheck, BoxError, FnCheck, HealthCheck, HealthCheckContext,
    HealthCheckResult, HealthStatus,
};
pub use lifetime::ApplicationLifetime;
pub use readiness::ApplicationReadiness;
pub use service::HostedService;
pub use shutdown::{ShutdownRequester, ShutdownSignal};

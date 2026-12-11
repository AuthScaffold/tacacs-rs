//! Standard service registrations and configuration types for
//! [`HostApplicationBuilder`](crate::host::HostApplicationBuilder).
//!
//! Each helper registers its runtime services and options on a
//! [`ServiceCollection`](tacacsrs_composition::ServiceCollection):
//!
//! - [`DatastoreSourceConfig`] and [`add_source_bundle`]: configuration
//!   datastore and bootstrap local services.
//! - [`add_client_api`]: local client API listener over IPC.
//! - [`add_tacacs_proxy`]: raw TACACS+ proxy listener.
//! - [`add_statistics`] and [`StatisticsFile`]: periodic operational statistics
//!   JSON file publication.
//! - [`add_systemd`], [`SystemdIntegration`], and [`SystemdMode`]: readiness,
//!   status, and stopping notifications for systemd.
//! - [`add_upstream_watchdog`] and [`UpstreamWatchdogOptions`]: periodic
//!   upstream accounting probes.
//! - [`add_invalid_source_shutdown`]: graceful error exit when an immutable
//!   source configuration is invalid.

mod client_api;
mod health_details;
mod source;
mod source_guard;
mod statistics;
mod systemd;
mod tacacs_proxy;
mod telemetry;
mod watchdog;

pub use client_api::add_client_api;
pub use source::{add_source_bundle, DatastoreSourceConfig, LocalServicesInput};
pub use source_guard::add_invalid_source_shutdown;
pub use statistics::{add_statistics, StatisticsFile};
pub use systemd::{add_systemd, SystemdIntegration, SystemdMode};
pub use tacacs_proxy::add_tacacs_proxy;
pub(crate) use telemetry::add_operational_telemetry;
pub use watchdog::{add_upstream_watchdog, UpstreamWatchdogOptions};

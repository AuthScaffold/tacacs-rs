//! Application readiness check for hosted services in other packages.

use std::fmt;
use std::sync::Arc;

use async_trait::async_trait;
use health_checks::{BoxError, HealthCheck, HealthCheckContext, HealthCheckResult};

/// Reports whether the application is ready to serve requests.
///
/// The host registers this check in the service collection. Another package can
/// register it in a health group without depending on the agent crate.
#[derive(Clone)]
pub struct ApplicationReadiness {
    check: Arc<dyn HealthCheck>,
}

impl ApplicationReadiness {
    /// Stable diagnostic name of this check.
    pub const NAME: &'static str = "application-readiness";

    /// Creates a readiness view over `check`.
    #[must_use]
    pub fn new(check: impl HealthCheck) -> Self {
        Self {
            check: Arc::new(check),
        }
    }
}

impl fmt::Debug for ApplicationReadiness {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("ApplicationReadiness")
    }
}

#[async_trait]
impl HealthCheck for ApplicationReadiness {
    async fn check(&self, context: &HealthCheckContext) -> Result<HealthCheckResult, BoxError> {
        self.check.check(context).await
    }
}

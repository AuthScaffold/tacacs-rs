//! Tagged health check registry backed by the `health-checks` package.

use std::sync::Arc;
use std::time::Duration;

use health_checks::{
    HealthCheck, HealthCheckRegistration, HealthCheckService, HealthChecks, HealthStatus,
};

use crate::ShutdownSignal;

/// Delay between two assessments while a consumer waits for a healthy group.
pub const POLL_INTERVAL: Duration = Duration::from_secs(1);

/// Time limit for one check in one assessment.
///
/// The limit applies to checks that yield. Blocking code must run on a blocking
/// thread pool so timeouts can cancel the await point.
pub const CHECK_TIMEOUT: Duration = Duration::from_secs(2);

/// Default group tag for standalone component health checks.
pub const COMPONENT_HEALTH_GROUP: &str = "component";

/// Fixed description returned when a check returns an error or panics.
pub const FAILED_CHECK_DESCRIPTION: &str = "The check failed with an error.";

/// Secret-free result of assessing the checks in one group.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GroupAssessment {
    /// Aggregate status across the matching checks. An empty group is healthy.
    pub status: HealthStatus,
    /// Names of checks in registration order that did not report a healthy status.
    pub failed: Vec<&'static str>,
}

impl GroupAssessment {
    /// Returns `true` when every matching check reported a healthy status.
    #[must_use]
    pub fn is_healthy(&self) -> bool {
        self.status == HealthStatus::Healthy
    }
}

/// One named health check registration in a named group.
#[derive(Clone)]
pub struct HealthRegistration {
    group: &'static str,
    name: &'static str,
    check: Arc<dyn HealthCheck>,
}

impl HealthRegistration {
    /// Creates a registration in [`COMPONENT_HEALTH_GROUP`].
    #[must_use]
    pub fn new(name: &'static str, check: impl HealthCheck) -> Self {
        Self::from_arc(name, Arc::new(check))
    }

    /// Creates a registration from a shared check in [`COMPONENT_HEALTH_GROUP`].
    #[must_use]
    pub fn from_arc(name: &'static str, check: Arc<dyn HealthCheck>) -> Self {
        Self {
            group: COMPONENT_HEALTH_GROUP,
            name,
            check,
        }
    }

    /// Assigns the group tag of this check.
    #[must_use]
    pub const fn with_group(mut self, group: &'static str) -> Self {
        self.group = group;
        self
    }

    /// Returns the group tag of this check.
    #[must_use]
    pub const fn group(&self) -> &'static str {
        self.group
    }

    /// Returns the check name.
    #[must_use]
    pub const fn name(&self) -> &'static str {
        self.name
    }
}

/// Secret-free result of one check in the [`HealthRegistry`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HealthEntry {
    /// Name of the group that contains the check.
    pub group: &'static str,
    /// Name of the check. The name is unique within its group.
    pub name: &'static str,
    /// Status that the check reported.
    pub status: HealthStatus,
    /// Description that the check reported.
    ///
    /// When the check returns an error or panics, [`HealthRegistry`] replaces
    /// the error text with [`FAILED_CHECK_DESCRIPTION`].
    pub description: Option<String>,
    /// Elapsed time of the check execution.
    pub duration: Duration,
}

/// Runs registered application health checks, matching `HealthCheckService` in
/// `Microsoft.Extensions.Diagnostics.HealthChecks`.
///
/// Each registration carries its group name as a tag so consumers can run all
/// checks for diagnostics or filter by group name for readiness coordination.
#[derive(Default)]
pub struct HealthRegistry {
    checks: Option<HealthCheckService>,
    entries: Vec<(&'static str, &'static str, String)>,
}

impl HealthRegistry {
    /// Creates an empty registry with no checks.
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            checks: None,
            entries: Vec::new(),
        }
    }

    /// Builds a registry without executing checks.
    ///
    /// # Errors
    /// Returns an error for an empty group or check name, or when two checks
    /// share the same group and name.
    pub fn new(registrations: Vec<HealthRegistration>) -> anyhow::Result<Self> {
        let mut entries = Vec::with_capacity(registrations.len());
        let mut builder = HealthChecks::builder().default_timeout(CHECK_TIMEOUT);
        for registration in registrations {
            let HealthRegistration { group, name, check } = registration;
            anyhow::ensure!(
                !group.trim().is_empty() && !name.trim().is_empty(),
                "A health check registration has an empty group or name"
            );
            let key = format!("{group}/{name}");
            anyhow::ensure!(
                entries.iter().all(|(_, _, existing)| *existing != key),
                "Health group {group} has more than one check named {name}"
            );
            builder =
                builder.add(HealthCheckRegistration::from_arc(key.clone(), check).tags([group]));
            entries.push((group, name, key));
        }
        Ok(Self {
            checks: (!entries.is_empty()).then(|| builder.build()),
            entries,
        })
    }

    /// Returns the `(group, name)` pair of each check in registration order.
    pub fn checks(&self) -> impl Iterator<Item = (&'static str, &'static str)> + '_ {
        self.entries.iter().map(|(group, name, _)| (*group, *name))
    }

    /// Returns `true` when at least one check belongs to `group`.
    #[must_use]
    pub fn has_group(&self, group: &str) -> bool {
        self.entries
            .iter()
            .any(|(existing, _, _)| *existing == group)
    }

    /// Runs every registered check concurrently and returns one entry per check
    /// in registration order.
    ///
    /// Each check uses [`CHECK_TIMEOUT`]. Dropping the future cancels checks in
    /// progress.
    pub async fn check_all(&self) -> Vec<HealthEntry> {
        let Some(checks) = &self.checks else {
            return Vec::new();
        };
        let mut report = checks.check_health().await;
        self.entries
            .iter()
            .map(|(group, name, key)| match report.entries.swap_remove(key) {
                Some(entry) => HealthEntry {
                    group,
                    name,
                    status: entry.status,
                    description: if entry.exception.is_some() {
                        Some(FAILED_CHECK_DESCRIPTION.to_owned())
                    } else {
                        entry.description
                    },
                    duration: entry.duration,
                },
                None => HealthEntry {
                    group,
                    name,
                    status: HealthStatus::Unhealthy,
                    description: Some(FAILED_CHECK_DESCRIPTION.to_owned()),
                    duration: Duration::ZERO,
                },
            })
            .collect()
    }

    /// Runs every check in `group` concurrently and returns a secret-free
    /// summary.
    ///
    /// A group with no matching checks reports [`HealthStatus::Healthy`].
    /// Dropping the future cancels checks in progress.
    pub async fn assess_group(&self, group: &str) -> GroupAssessment {
        let Some(checks) = &self.checks else {
            return GroupAssessment {
                status: HealthStatus::Healthy,
                failed: Vec::new(),
            };
        };
        let report = checks
            .check_health_filtered(|registration| registration.tags.contains(group))
            .await;
        let failed = self
            .entries
            .iter()
            .filter(|(entry_group, _, _)| *entry_group == group)
            .filter_map(|(_, name, key)| {
                report
                    .entries
                    .get(key)
                    .is_none_or(|entry| entry.status != HealthStatus::Healthy)
                    .then_some(*name)
            })
            .collect();
        GroupAssessment {
            status: report.status,
            failed,
        }
    }

    /// Polls `group` until every check in `group` reports healthy.
    ///
    /// Returns `false` when `shutdown` is requested first. A shutdown request
    /// cancels any in-flight assessment.
    pub async fn wait_until_group_healthy(&self, group: &str, shutdown: &ShutdownSignal) -> bool {
        loop {
            let assessment = tokio::select! {
                biased;
                () = shutdown.requested() => return false,
                assessment = self.assess_group(group) => assessment,
            };
            if assessment.is_healthy() {
                return true;
            }
            tokio::select! {
                biased;
                () = shutdown.requested() => return false,
                () = tokio::time::sleep(POLL_INTERVAL) => {}
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    use async_trait::async_trait;
    use health_checks::{BoxError, HealthCheckContext, HealthCheckResult};

    use super::*;
    use crate::ShutdownRequester;

    enum Behavior {
        Flag(Arc<AtomicBool>),
        Secret,
        Pending(Arc<AtomicUsize>),
    }

    struct Probe(Behavior);

    #[async_trait]
    impl HealthCheck for Probe {
        async fn check(&self, _: &HealthCheckContext) -> Result<HealthCheckResult, BoxError> {
            match &self.0 {
                Behavior::Flag(flag) if flag.load(Ordering::Acquire) => {
                    Ok(HealthCheckResult::healthy())
                }
                Behavior::Flag(_) => Ok(HealthCheckResult::unhealthy()),
                Behavior::Secret => Err("password=sentinel-secret".into()),
                Behavior::Pending(started) => {
                    started.fetch_add(1, Ordering::AcqRel);
                    std::future::pending().await
                }
            }
        }
    }

    #[tokio::test]
    async fn duplicate_and_empty_names_are_rejected() {
        let flag = Arc::new(AtomicBool::new(true));
        let duplicate = HealthRegistry::new(vec![
            HealthRegistration::new("same", Probe(Behavior::Flag(flag.clone()))),
            HealthRegistration::new("same", Probe(Behavior::Flag(flag))),
        ]);
        assert!(duplicate.is_err());
        assert!(HealthRegistry::new(vec![HealthRegistration::new(
            " ",
            Probe(Behavior::Flag(Arc::new(AtomicBool::new(true)))),
        )])
        .is_err());
        assert!(HealthRegistry::new(vec![HealthRegistration::new(
            "valid",
            Probe(Behavior::Flag(Arc::new(AtomicBool::new(true)))),
        )
        .with_group(" ")])
        .is_err());
    }

    #[tokio::test]
    async fn group_assessment_filters_by_tag_and_omits_error_text() {
        let flag = Arc::new(AtomicBool::new(true));
        let registry = HealthRegistry::new(vec![
            HealthRegistration::new("ready", Probe(Behavior::Flag(flag))).with_group("readiness"),
            HealthRegistration::new("secret", Probe(Behavior::Secret)).with_group("readiness"),
            HealthRegistration::new("other", Probe(Behavior::Secret)),
        ])
        .unwrap();
        assert!(registry.has_group("readiness"));
        assert!(registry.has_group(COMPONENT_HEALTH_GROUP));
        assert!(!registry.has_group("absent"));

        let assessment = registry.assess_group("readiness").await;
        assert_eq!(assessment.status, HealthStatus::Unhealthy);
        assert_eq!(assessment.failed, vec!["secret"]);
        assert!(!format!("{assessment:?}").contains("sentinel"));
        assert!(registry.assess_group("absent").await.is_healthy());
    }

    #[tokio::test(start_paused = true)]
    async fn timeout_fails_a_pending_check_and_shutdown_cancels_wait() {
        let started = Arc::new(AtomicUsize::new(0));
        let registry = HealthRegistry::new(vec![HealthRegistration::new(
            "pending",
            Probe(Behavior::Pending(started.clone())),
        )
        .with_group("readiness")])
        .unwrap();
        let assessment = registry.assess_group("readiness").await;
        assert_eq!(assessment.failed, vec!["pending"]);

        let requester = ShutdownRequester::new();
        let signal = requester.signal();
        let wait = registry.wait_until_group_healthy("readiness", &signal);
        tokio::pin!(wait);
        tokio::select! {
            biased;
            _ = &mut wait => panic!("An unhealthy group must keep waiting"),
            () = tokio::time::sleep(CHECK_TIMEOUT + POLL_INTERVAL + CHECK_TIMEOUT / 2) => {}
        }
        assert_eq!(started.load(Ordering::Acquire), 3);
        requester.request();
        assert!(!wait.await);
    }

    #[tokio::test(start_paused = true)]
    async fn registry_reports_every_group_without_error_text() {
        let flag = Arc::new(AtomicBool::new(true));
        let started = Arc::new(AtomicUsize::new(0));
        let registry = HealthRegistry::new(vec![
            HealthRegistration::new("ready", Probe(Behavior::Flag(flag.clone())))
                .with_group("required"),
            HealthRegistration::new("ready", Probe(Behavior::Flag(flag))).with_group("optional"),
            HealthRegistration::new("secret", Probe(Behavior::Secret)).with_group("optional"),
            HealthRegistration::new("pending", Probe(Behavior::Pending(started)))
                .with_group("optional"),
        ])
        .unwrap();
        assert_eq!(
            registry.checks().collect::<Vec<_>>(),
            [
                ("required", "ready"),
                ("optional", "ready"),
                ("optional", "secret"),
                ("optional", "pending")
            ]
        );

        let entries = registry.check_all().await;
        let statuses: Vec<_> = entries
            .iter()
            .map(|entry| (entry.group, entry.name, entry.status))
            .collect();
        assert_eq!(
            statuses,
            [
                ("required", "ready", HealthStatus::Healthy),
                ("optional", "ready", HealthStatus::Healthy),
                ("optional", "secret", HealthStatus::Unhealthy),
                ("optional", "pending", HealthStatus::Unhealthy),
            ]
        );
        assert_eq!(entries[2].description.as_deref(), Some(FAILED_CHECK_DESCRIPTION));
        assert!(!format!("{entries:?}").contains("sentinel"));
    }

    #[tokio::test(start_paused = true)]
    async fn wait_returns_after_group_becomes_healthy() {
        let flag = Arc::new(AtomicBool::new(false));
        let registry = HealthRegistry::new(vec![HealthRegistration::new(
            "flag",
            Probe(Behavior::Flag(flag.clone())),
        )
        .with_group("readiness")])
        .unwrap();
        let signal = ShutdownRequester::new().signal();
        let wait = registry.wait_until_group_healthy("readiness", &signal);
        tokio::pin!(wait);
        tokio::select! {
            biased;
            _ = &mut wait => panic!("An unhealthy group must keep waiting"),
            () = tokio::time::sleep(POLL_INTERVAL / 2) => {}
        }
        flag.store(true, Ordering::Release);
        assert!(wait.await);
    }
}

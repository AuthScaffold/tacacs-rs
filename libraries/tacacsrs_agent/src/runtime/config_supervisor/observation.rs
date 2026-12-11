//! Source and credential observation, candidate application, and publication.
//!
//! These [`ConfigSupervisor`] methods own the continuous observation loops.
//! They read the datastore observation, apply filtered candidates, resolve and
//! publish credential materializations, and maintain credential-change
//! subscriptions. The parent module owns the run loop that joins them.

use futures_util::future::BoxFuture;
use std::sync::Arc;
use crate::runtime::candidate_preparation::{CandidateAdmission, Preparation};
use crate::runtime::CandidateSections;

use super::{
    CancellationToken, ChangeNotificationMode, ConfigChangeEvent, ConfigSupervisor,
    CredentialChangeEvent, CredentialChangeScope, DegradationReason, MaterializationCoordinator,
    PublicationOutcome, StreamExt, TacacsPlus,
};

impl ConfigSupervisor {
    /// Maintains a continuous notification source after initial load.
    pub(super) async fn run_notifications(&self, cancellation: &CancellationToken) {
        if self.datastore.behavior().change_notifications == ChangeNotificationMode::None {
            cancellation.cancelled().await;
            return;
        }

        let mut attempt = 0u32;
        let mut candidate: Option<BoxFuture<'_, Result<PublicationOutcome, ()>>> = None;
        loop {
            tokio::select! {
                biased;
                () = cancellation.cancelled() => return,
                event = self.next_observation_event() => match event {
                    Ok(ConfigChangeEvent::Changed(change)) => {
                        let admission = CandidateAdmission::new(self.service.candidate_limits());
                        drop(candidate.take());
                        let local = self.candidate_sections(&change);
                        if let (Ok(admission), Some(local)) = (admission, local) {
                            if let Some((source, revision)) = self.admit_observation(change.config, admission, &local).await {
                                candidate = Some(Box::pin(self.prepare_observation(source, revision, admission, local)));
                            }
                        } else {
                            self.materialization_coordinator.reject_observation(&self.health).await;
                            self.record_observation_rejection().await;
                        }
                        attempt = 0;
                    }
                    Ok(ConfigChangeEvent::CandidateRejected) => {
                        drop(candidate.take());
                        self.materialization_coordinator
                            .reject_observation(&self.health)
                            .await;
                    }
                    Err(()) => {
                        drop(candidate.take());
                        self.observation.lock().await.take();
                        attempt = attempt.saturating_add(1);
                        if !self.wait_for_retry(attempt, cancellation).await {
                            return;
                        }
                    }
                },
                result = async {
                    candidate
                        .as_mut()
                        .expect("the candidate branch requires pending work")
                        .await
                }, if candidate.is_some() => {
                    drop(candidate.take());
                    if result.is_err() {
                        self.record_observation_rejection().await;
                    }
                }
            };
        }
    }

    async fn record_observation_rejection(&self) {
        if let Some(observation) = self.observation.lock().await.as_mut() {
            observation.record_rejection();
        }
    }

    pub(super) async fn load_and_apply(&self) -> Result<PublicationOutcome, ()> {
        let ConfigChangeEvent::Changed(change) = self.next_observation_event().await? else {
            self.materialization_coordinator
                .reject_observation(&self.health)
                .await;
            return Err(());
        };
        let Some(local) = self.candidate_sections(&change) else {
            self.materialization_coordinator
                .reject_observation(&self.health)
                .await;
            return Err(());
        };
        self.apply_observation(change.config, local).await
    }

    async fn next_observation_event(&self) -> Result<ConfigChangeEvent, ()> {
        let mut current = self.observation.lock().await;
        if current.is_none() {
            let opened = self.datastore.observe().await;
            let Ok(opened) = opened else {
                self.materialization_coordinator
                    .source_unavailable(
                        &self.health,
                        self.datastore.behavior().change_notifications
                            == ChangeNotificationMode::Continuous,
                    )
                    .await;
                tracing::warn!(
                    event = "config.datastore.unavailable",
                    code = tacacsrs_logging::FaultCode::DatastoreUnavailable.as_str(),
                    datastore.name = self.datastore.label(),
                    "Datastore observation could not start"
                );
                return Err(());
            };
            *current = Some(opened);
            if self.datastore.behavior().change_notifications == ChangeNotificationMode::Continuous
            {
                self.health.set_continuous_notifications_connected(true);
                self.health
                    .set_degraded(DegradationReason::ChangeNotificationsUnavailable, false);
            }
        }
        let Some(observation) = current.as_mut() else {
            return Err(());
        };
        if let Ok(Some(event)) = observation.next().await {
            Ok(event)
        } else {
            current.take();
            self.materialization_coordinator
                .source_unavailable(
                    &self.health,
                    self.datastore.behavior().change_notifications
                        == ChangeNotificationMode::Continuous,
                )
                .await;
            tracing::warn!(
                event = "config.datastore.disconnected",
                code = tacacsrs_logging::FaultCode::DatastoreUnavailable.as_str(),
                datastore.name = self.datastore.label(),
                "Datastore observation stream ended"
            );
            Err(())
        }
    }

    #[cfg(test)]
    pub(super) async fn apply_candidate(
        &self,
        candidate: TacacsPlus,
    ) -> Result<PublicationOutcome, ()> {
        let sections = CandidateSections::local_services(self.service.active_local_services());
        self.apply_observation(Arc::new(candidate), Arc::new(sections))
            .await
    }

    /// Prepares the local services, the runtime policy, and the certificate
    /// revocation settings of a datastore change.
    ///
    /// A change without a section keeps the active value of that section.
    /// Returns `None` when a section is not valid.
    fn candidate_sections(
        &self,
        change: &tacacsrs_config::source::ConfigChange,
    ) -> Option<Arc<CandidateSections>> {
        let local_services = match change.local_services.as_deref() {
            None => self.service.active_local_services(),
            Some(source) => match self.service.prepare_local_services_candidate(source) {
                Ok(local) => local,
                Err(error) => {
                    tracing::warn!(
                        event = "config.candidate.rejected",
                        code = tacacsrs_logging::FaultCode::ConfigCandidateInvalid.as_str(),
                        datastore.name = self.datastore.label(),
                        config.section = "local_services",
                        error = %format_args!("{error:#}"),
                        "Rejected datastore local services section"
                    );
                    return None;
                }
            },
        };
        let runtime_policy = match change.runtime_policy.as_deref() {
            None => None,
            Some(source) => match crate::RuntimePolicy::try_from(source) {
                Ok(policy) => Some(crate::runtime::SourcePolicy {
                    revision: self.service.admit_policy().ok()?,
                    policy: Arc::new(policy),
                }),
                Err(error) => {
                    tracing::warn!(
                        event = "config.candidate.rejected",
                        code = tacacsrs_logging::FaultCode::ConfigCandidateInvalid.as_str(),
                        datastore.name = self.datastore.label(),
                        config.section = "runtime_policy",
                        error = %format_args!("{error:#}"),
                        "Rejected datastore runtime policy section"
                    );
                    return None;
                }
            },
        };
        let revocation = match tacacsrs_config::revocation_settings(&change.config) {
            Ok(settings) => settings,
            Err(error) => {
                tracing::warn!(
                    event = "config.candidate.rejected",
                    code = tacacsrs_logging::FaultCode::ConfigCandidateInvalid.as_str(),
                    datastore.name = self.datastore.label(),
                    config.section = "certificate_revocation",
                    error = %format_args!("{error:#}"),
                    "Rejected datastore certificate revocation settings"
                );
                return None;
            }
        };
        Some(Arc::new(CandidateSections {
            local_services,
            runtime_policy,
            revocation: Some(revocation),
        }))
    }

    async fn apply_observation(
        &self,
        candidate: Arc<TacacsPlus>,
        local: Arc<CandidateSections>,
    ) -> Result<PublicationOutcome, ()> {
        let admission = CandidateAdmission::new(self.service.candidate_limits()).map_err(|_| ())?;
        let (candidate, revision) = self
            .admit_observation(candidate, admission, &local)
            .await
            .ok_or(())?;
        self.prepare_observation(candidate, revision, admission, local)
            .await
    }

    /// Admits a candidate source.
    ///
    /// When no source is available for publication, the local services
    /// publish without servers.
    async fn admit_observation(
        &self,
        source: Arc<TacacsPlus>,
        admission: CandidateAdmission,
        local: &Arc<CandidateSections>,
    ) -> Option<(Arc<TacacsPlus>, crate::SourceRevision)> {
        let policy = self.datastore.behavior().empty_servers;
        let retained = source.server.is_empty()
            && policy == tacacsrs_config::source::EmptyServerPolicy::Retain;
        let selected = self
            .materialization_coordinator
            .admit_observation_at(source, admission, policy)
            .await;
        if selected.is_none() {
            tracing::warn!(
                event = "config.servers.empty",
                code = tacacsrs_logging::FaultCode::NoEligibleServer.as_str(),
                datastore.name = self.datastore.label(),
                "Datastore has no upstreams or previously published source; waiting for configuration"
            );
            self.service.publish_sections(local).await;
        }
        self.health
            .set_degraded(DegradationReason::RetainedAfterClear, retained && selected.is_some());
        selected
    }

    async fn prepare_observation(
        &self,
        candidate: Arc<TacacsPlus>,
        revision: crate::SourceRevision,
        admission: CandidateAdmission,
        local: Arc<CandidateSections>,
    ) -> Result<PublicationOutcome, ()> {
        let coordinator = &self.materialization_coordinator;
        let accepted = async {
            let preparation = coordinator.acquire_preparation(admission).await?;
            self.service.ensure_open()?;
            anyhow::ensure!(
                coordinator.current_source(revision, admission).await?,
                "candidate preparation was superseded"
            );
            let known_copies = tacacsrs_config::prepare::source_payload_bytes(&candidate)?
                .checked_add(
                    self.config_filter
                        .known_payload_copies(&candidate, local.local_services.settings())?,
                )
                .ok_or_else(|| anyhow::anyhow!("candidate payload size overflow"))?;
            preparation.with_ledger(|ledger| ledger.retain_extra(known_copies))?;
            let filtered = coordinator
                .run_source(
                    revision,
                    admission,
                    self.config_filter
                        .filter((*candidate).clone(), local.local_services.settings()),
                )
                .await??;
            let proxy_bytes = u64::try_from(filtered.proxy_downstream_obfuscation.secret_len())?;
            let bytes = tacacsrs_config::prepare::source_payload_bytes(&filtered.tacacs_plus)?
                .checked_add(proxy_bytes)
                .ok_or_else(|| anyhow::anyhow!("candidate payload size overflow"))?;
            preparation.with_ledger(|ledger| ledger.retain_extra(bytes))?;
            let attempt = admission
                .run(coordinator.accept_filtered_source(
                    revision,
                    filtered.tacacs_plus,
                    filtered.proxy_downstream_obfuscation,
                    Some(Arc::clone(&local)),
                ))
                .await?;
            Ok::<_, anyhow::Error>((attempt, preparation))
        }
        .await;
        let (attempt, preparation) = match accepted {
            Ok(accepted) => accepted,
            Err(error) => {
                tracing::warn!(
                    event = "config.candidate.rejected",
                    code = tacacsrs_logging::FaultCode::ConfigCandidateInvalid.as_str(),
                    datastore.name = self.datastore.label(),
                    config.section = "tacacs_plus",
                    error = %format_args!("{error:#}"),
                    "Configuration candidate rejected during filtering or projection acceptance"
                );
                return if coordinator.reject_source(revision, &self.health).await {
                    Err(())
                } else {
                    Ok(PublicationOutcome::Superseded)
                };
            }
        };
        let Some(attempt) = attempt else {
            return Ok(PublicationOutcome::Superseded);
        };
        let apply = self
            .materialize_and_publish_in(coordinator, attempt, Some(preparation))
            .await;
        apply.map_err(|_| {
            tracing::warn!(
                event = "config.publication.failed",
                code = tacacsrs_logging::FaultCode::CredentialResolutionFailed.as_str(),
                datastore.name = self.datastore.label(),
                "Failed to materialize or publish configuration candidate"
            );
        })
    }

    pub(super) async fn run_credential_notifications(&self, cancellation: &CancellationToken) {
        let Some(source) = self.credential_change_source.as_deref() else {
            cancellation.cancelled().await;
            return;
        };
        let mut attempt = 0u32;
        loop {
            let subscription = tokio::select! {
                () = cancellation.cancelled() => return,
                result = source.subscribe() => result,
            };
            let Ok(mut stream) = subscription else {
                self.materialization_coordinator
                    .credentials_unavailable(&self.health)
                    .await;
                attempt = attempt.saturating_add(1);
                if !self.wait_for_retry(attempt, cancellation).await {
                    return;
                }
                continue;
            };

            attempt = 0;
            let mut candidate: Option<BoxFuture<'_, anyhow::Result<PublicationOutcome>>> = None;
            loop {
                let event = tokio::select! {
                    biased;
                    () = cancellation.cancelled() => return,
                    event = stream.next() => event,
                    _ = async { candidate.as_mut().expect("pending credential candidate").await }, if candidate.is_some() => {
                        candidate.take();
                        continue;
                    },
                };
                match event {
                    Some(CredentialChangeEvent::Changed(scope)) => {
                        self.health.set_degraded(
                            DegradationReason::CredentialNotificationsUnavailable,
                            false,
                        );
                        let admission = CandidateAdmission::new(self.service.candidate_limits());
                        let scope = if candidate.is_some() {
                            CredentialChangeScope::Unknown
                        } else {
                            scope
                        };
                        candidate.take();
                        if let (Ok(admission), Some(next)) = (
                            admission,
                            self.materialization_coordinator
                                .observe_credentials(&scope, Some(&self.health))
                                .await,
                        ) {
                            candidate = Some(Box::pin(self.materialize_and_publish(
                                &self.materialization_coordinator,
                                next.with_admission(admission),
                            )));
                        }
                    }
                    Some(CredentialChangeEvent::Recovered) => {
                        self.health.set_degraded(
                            DegradationReason::CredentialNotificationsUnavailable,
                            false,
                        );
                        let admission = CandidateAdmission::new(self.service.candidate_limits());
                        candidate.take();
                        if let (Ok(admission), Some(next)) = (
                            admission,
                            self.materialization_coordinator
                                .observe_credentials(
                                    &CredentialChangeScope::Unknown,
                                    Some(&self.health),
                                )
                                .await,
                        ) {
                            candidate = Some(Box::pin(self.materialize_and_publish(
                                &self.materialization_coordinator,
                                next.with_admission(admission),
                            )));
                        }
                    }
                    Some(CredentialChangeEvent::Unavailable) | None => {
                        drop(candidate.take());
                        self.materialization_coordinator
                            .credentials_unavailable(&self.health)
                            .await;
                        attempt = attempt.saturating_add(1);
                        if !self.wait_for_retry(attempt, cancellation).await {
                            return;
                        }
                        break;
                    }
                }
            }
        }
    }

    #[cfg(test)]
    pub(super) async fn apply_credential_change(&self, scope: &CredentialChangeScope) -> bool {
        let Ok(admission) = CandidateAdmission::new(self.service.candidate_limits()) else {
            return false;
        };
        let coordinator = &self.materialization_coordinator;
        let Some(attempt) = coordinator
            .observe_credentials(scope, Some(&self.health))
            .await
        else {
            return true;
        };
        let result = self
            .materialize_and_publish(coordinator, attempt.with_admission(admission))
            .await;
        result.is_ok()
    }

    pub(super) async fn materialize_and_publish(
        &self,
        coordinator: &MaterializationCoordinator,
        attempt: crate::runtime::materialization_coordinator::MaterializationAttempt,
    ) -> anyhow::Result<PublicationOutcome> {
        self.materialize_and_publish_in(coordinator, attempt, None)
            .await
    }

    async fn materialize_and_publish_in(
        &self,
        coordinator: &MaterializationCoordinator,
        attempt: crate::runtime::materialization_coordinator::MaterializationAttempt,
        preparation: Option<Arc<Preparation>>,
    ) -> anyhow::Result<PublicationOutcome> {
        let materialized = async {
            let preparation = match preparation {
                Some(preparation) => preparation,
                None => coordinator.acquire_preparation(attempt.admission()).await?,
            };
            self.service.ensure_open()?;
            coordinator
                .materialize_in(attempt.clone(), preparation)
                .await
        }
        .await;
        let result = match materialized {
            Ok(prepared) => coordinator.publish(prepared, &self.service).await,
            Err(_) => Err(anyhow::anyhow!("credential materialization failed")),
        };
        if matches!(result, Ok(PublicationOutcome::Published)) {
            return result;
        }
        if matches!(result, Ok(PublicationOutcome::Superseded))
            || !coordinator
                .report_credential_result(&attempt, &self.health, result.is_err())
                .await
        {
            return Ok(PublicationOutcome::Superseded);
        }
        result
    }
}

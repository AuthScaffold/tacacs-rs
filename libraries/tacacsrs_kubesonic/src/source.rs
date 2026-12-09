//! KubeSONiC service registration for [`ServiceCollection`].

use std::sync::Arc;

use tacacsrs_composition::ServiceCollection;
use tacacsrs_lifecycle::ApplicationReadiness;
use tacacsrs_provider::{CredentialProvider, SourceBundle};

use crate::credentials::MountedCredentials;
use crate::datastore::KubeSonicConfigDb;
use crate::environment::Environment;
use crate::registration::{
    registration_settings, LoopbackRegistrar, RegistrationStatus, REGISTRATION_READINESS_GROUP,
};

/// Diagnostic health check name for loopback registration status.
pub const LOOPBACK_REGISTRATION_HEALTH_CHECK: &str = "kubesonic-loopback-registration";

/// Registers the KubeSONiC [`SourceBundle`] and optional loopback registrar in
/// `services`.
///
/// Registration performs no Redis or filesystem I/O. When loopback registration
/// is enabled in `input`, this function also registers [`RegistrationStatus`],
/// [`ApplicationReadiness`] in [`REGISTRATION_READINESS_GROUP`], the
/// `kubesonic-loopback-registration` health check, and [`LoopbackRegistrar`].
///
/// # Errors
/// Returns an error when the datastore or loopback registration settings are
/// invalid.
pub fn add_kubesonic(services: &mut ServiceCollection, input: Environment) -> anyhow::Result<()> {
    let registration = registration_settings(&input)?;
    let datastore = KubeSonicConfigDb::new(input.source)?;
    let credentials = Arc::new(MountedCredentials::new(input.credentials));
    services.add_instance(SourceBundle {
        datastore: Arc::new(datastore),
        credentials: CredentialProvider::observed(credentials.clone(), credentials),
        local_services: input.local_services,
    });
    if let Some(settings) = registration {
        services
            .add_instance(settings)
            .add_instance(RegistrationStatus::default())
            .add_health_check_service_in_group::<ApplicationReadiness>(
                REGISTRATION_READINESS_GROUP,
                ApplicationReadiness::NAME,
            )
            .add_health_check_service::<RegistrationStatus>(LOOPBACK_REGISTRATION_HEALTH_CHECK)
            .add_hosted_service::<LoopbackRegistrar>();
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use tacacsrs_lifecycle::{
        async_trait, BoxError, HealthCheck, HealthCheckContext, HealthCheckResult, HealthRegistry,
        HealthStatus,
    };

    use super::*;

    #[test]
    fn disabled_registration_adds_source_bundle_without_hosted_services() {
        let input = Environment::parse(BTreeMap::new()).unwrap();
        let mut services = ServiceCollection::new();
        add_kubesonic(&mut services, input).unwrap();
        let provider = services.build().unwrap();
        assert!(provider.hosted_services().unwrap().is_empty());

        let bundle = provider.get_required::<SourceBundle>().unwrap();
        let (resolver, changes) = bundle.credentials.clone().into_parts();
        assert!(resolver.is_some() && changes.is_some());
    }

    struct Ready;

    #[async_trait]
    impl HealthCheck for Ready {
        async fn check(&self, _: &HealthCheckContext) -> Result<HealthCheckResult, BoxError> {
            Ok(HealthCheckResult::healthy())
        }
    }

    #[tokio::test]
    async fn enabled_registration_wires_registrar_and_health_checks() {
        let mut input = Environment::parse(BTreeMap::new()).unwrap();
        input.loopback.enabled = true;
        let mut services = ServiceCollection::new();
        services.add_instance(ApplicationReadiness::new(Ready));
        add_kubesonic(&mut services, input).unwrap();

        let provider = services.build().unwrap();
        let hosted: Vec<_> = provider
            .hosted_services()
            .unwrap()
            .iter()
            .map(|service| service.name())
            .collect();
        assert_eq!(hosted, [LoopbackRegistrar::NAME]);

        let registry = provider.get_required::<HealthRegistry>().unwrap();
        let entries: Vec<_> = registry
            .check_all()
            .await
            .into_iter()
            .map(|entry| (entry.group, entry.name, entry.status))
            .collect();
        assert_eq!(
            entries,
            [
                (
                    "kubesonic-registration-readiness",
                    "application-readiness",
                    HealthStatus::Healthy,
                ),
                ("component", "kubesonic-loopback-registration", HealthStatus::Degraded),
            ]
        );
    }

    #[test]
    fn registration_settings_apply_environment_validation() {
        let mut input = Environment::parse(BTreeMap::new()).unwrap();
        input.loopback.enabled = true;
        let settings = registration_settings(&input).unwrap().unwrap();
        assert_eq!(settings.port, 49);
        let invalid: [fn(&mut Environment); 5] = [
            |input| input.local_services.tacacs_proxy_endpoint = None,
            |input| input.local_services.tacacs_proxy_endpoint = Some("192.0.2.1:49".into()),
            |input| input.local_services.tacacs_proxy_endpoint = Some("127.0.0.1:0".into()),
            |input| input.local_services.tacacs_proxy_enabled = false,
            |input| input.loopback.priority = 0,
        ];
        for change in invalid {
            let mut changed = input.clone();
            change(&mut changed);
            assert!(registration_settings(&changed).is_err());
            let mut services = ServiceCollection::new();
            assert!(add_kubesonic(&mut services, changed).is_err());
        }
    }
}

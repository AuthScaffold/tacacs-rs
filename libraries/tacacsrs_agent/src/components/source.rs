//! Datastore source configuration and registration helpers.

use std::path::PathBuf;
use std::sync::Arc;

use anyhow::Context;

use tacacsrs_composition::ServiceCollection;
use tacacsrs_config::input::{immutable_cli_tacacs_plus, CliDatastoreInput};
use tacacsrs_config::local_services::{parse_local_services, LocalServicesPatch};
use tacacsrs_config::source::{CliFileDatastore, ConfigDatastore};
use tacacsrs_config::tacacsrs::LocalServices;
use tacacsrs_provider::{CredentialProvider, SourceBundle};

/// Origin of the bootstrap local services for a [`DatastoreSourceConfig`].
#[derive(Debug, Clone)]
pub enum LocalServicesInput {
    /// Uses the given value directly.
    Fixed(LocalServices),
    /// Reads a `tacacsrs:local-services` YANG JSON resource from disk.
    File(PathBuf),
    /// Applies the patch to the default local services.
    Patch(LocalServicesPatch),
}

impl LocalServicesInput {
    /// Resolves the bootstrap local services.
    ///
    /// # Errors
    /// Returns an error for an unreadable file or an invalid configuration.
    pub async fn resolve(&self) -> anyhow::Result<LocalServices> {
        match self {
            Self::Fixed(services) => Ok(services.clone()),
            Self::File(path) => {
                let bytes = tokio::fs::read(path)
                    .await
                    .with_context(|| format!("read local-services resource {}", path.display()))?;
                parse_local_services(&bytes)
            }
            Self::Patch(patch) => patch.apply(LocalServices::default()),
        }
    }
}

/// Registers a resolved [`SourceBundle`] in `services`.
pub fn add_source_bundle(
    services: &mut ServiceCollection,
    source: SourceBundle,
) -> &mut ServiceCollection {
    services.add_instance(source)
}

/// Bootstrap configuration for a [`ConfigDatastore`] without external
/// credential resolution.
///
/// Resolving [`DatastoreSourceConfig`] validates inline CLI server settings and
/// loads file-backed [`LocalServicesInput`] without reading the datastore
/// itself. Runtime health reports datastore rejections after startup.
pub struct DatastoreSourceConfig {
    datastore: Arc<dyn ConfigDatastore>,
    cli_input: Option<CliDatastoreInput>,
    local_services: LocalServicesInput,
}

impl DatastoreSourceConfig {
    /// Creates a source configuration for any datastore.
    #[must_use]
    pub fn new(datastore: Arc<dyn ConfigDatastore>, local_services: LocalServicesInput) -> Self {
        Self {
            datastore,
            cli_input: None,
            local_services,
        }
    }

    /// Creates a source configuration for a CLI or YANG file datastore.
    #[must_use]
    pub fn from_file_datastore(
        datastore: Arc<CliFileDatastore>,
        local_services: LocalServicesInput,
    ) -> Self {
        Self {
            cli_input: Some(datastore.input().clone()),
            datastore,
            local_services,
        }
    }

    /// Resolves the bootstrap [`SourceBundle`] without reading the datastore.
    ///
    /// # Errors
    /// Returns an error when inline CLI server flags or local-service inputs
    /// are invalid.
    pub async fn resolve(self) -> anyhow::Result<SourceBundle> {
        if let Some(input) = &self.cli_input {
            immutable_cli_tacacs_plus(input)
                .context("The command-line server configuration is invalid")?;
        }
        let local_services = self.local_services.resolve().await?;
        Ok(SourceBundle {
            datastore: self.datastore,
            credentials: CredentialProvider::none(),
            local_services,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn file_input_loads_the_canonical_resource_and_rejects_invalid_values() {
        let unique = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir()
            .join(format!("local-services-{}-{unique}.json", std::process::id()));
        let input = LocalServicesInput::File(path.clone());
        let document = br#"{"tacacsrs:local-services":{"client-api-endpoint":"/tmp/file-api.sock","unix-socket-mode":384}}"#;
        tokio::fs::write(&path, document).await.unwrap();
        let source = input.resolve().await.unwrap();
        assert_eq!(source, parse_local_services(document).unwrap());
        tokio::fs::write(&path, br#"{"tacacsrs:local-services":{"unix-socket-mode":512}}"#)
            .await
            .unwrap();
        let invalid = input.resolve().await;
        tokio::fs::remove_file(&path).await.unwrap();
        assert!(invalid.is_err());
        assert_eq!(source.unix_socket_mode, 0o600);
    }

    #[tokio::test]
    async fn resolve_does_not_read_the_datastore() {
        use tacacsrs_config::input::{
            CertKeyIdentity, CliConfigSource, CliSecurity, CliSecurityMode, CliServerInput,
        };
        use tacacsrs_config::tacacsrs::ProxyCredentialSource;

        let config = |address: &str| {
            let input = CliDatastoreInput::new(
                CliConfigSource::Inline {
                    servers: vec![CliServerInput::new("upstream", address)],
                    security: CliSecurity {
                        mode: CliSecurityMode::TlsClientCertificate {
                            identity: CertKeyIdentity::new(
                                "/missing/client.crt",
                                "/missing/client.key",
                            ),
                        },
                        shared_secret: None,
                    },
                },
                "inline",
            );
            DatastoreSourceConfig::from_file_datastore(
                Arc::new(CliFileDatastore::new(input)),
                LocalServicesInput::Fixed(LocalServices {
                    tacacs_proxy_enabled: true,
                    tacacs_proxy_endpoint: Some("127.0.0.1:9049".to_owned()),
                    proxy_credential_source: ProxyCredentialSource::Unobfuscated,
                    ..LocalServices::default()
                }),
            )
        };

        config("127.0.0.1:9049").resolve().await.unwrap();
        config("192.0.2.20:9049").resolve().await.unwrap();
    }
}

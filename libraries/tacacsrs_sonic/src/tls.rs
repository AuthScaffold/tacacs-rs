//! Mutually exclusive TLS credential selectors from a CONFIG_DB server row.

use std::path::Path;

use anyhow::{Context, bail, ensure};

use tacacsrs_config::{
    ClientIdentityCertificate, EpskSupportedHash, ServerAuthenticationCaCerts, TacacsPlusServer,
    Tls13Epsk, TlsClientClientIdentity, TlsClientServerAuthentication,
};
use tacacsrs_config::keystore::EndEntityCertWithKeyCentralKeystoreReference;

use crate::SonicHash;

#[derive(Clone)]
pub(crate) enum SonicTlsCredentials {
    Epsk(Tls13Epsk),
    Mtls {
        ca: String,
        certificate: String,
        key: String,
    },
}

impl std::fmt::Debug for SonicTlsCredentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SonicTlsCredentials(<redacted>)")
    }
}

pub(crate) fn valid_profile(id: &str) -> bool {
    !matches!(id, "" | "." | ".." | "gnxi")
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

pub(crate) fn valid_epsk(id: &str) -> bool {
    valid_profile(id)
        && id.len() <= 64
        && id.as_bytes()[0].is_ascii_alphanumeric()
        && !id.contains('.')
}

pub(crate) fn valid_path(path: &Path) -> bool {
    path.is_absolute()
        && path.file_name().is_some()
        && !path.as_os_str().as_encoded_bytes().contains(&0)
        && !path
            .components()
            .any(|part| part == std::path::Component::ParentDir)
}

impl SonicTlsCredentials {
    pub(crate) fn parse(row: &str, fields: &SonicHash) -> anyhow::Result<Self> {
        let field = |name: &str| fields.get(name).map(String::as_str);
        if fields.keys().any(|name| name.starts_with("psk_")) {
            ensure!(
                !fields.keys().any(|name| name.starts_with("tls_")),
                "{row} mixes EPSK and mTLS"
            );
            let id = field("psk_secret_ref").context("missing psk_secret_ref")?;
            ensure!(valid_epsk(id), "{row}.psk_secret_ref is invalid");
            let identity = field("psk_identity").context("missing psk_identity")?;
            ensure!((1..=255).contains(&identity.len()), "{row}.psk_identity is invalid");
            let hash = match field("psk_hash").unwrap_or("sha-256") {
                "sha-256" => EpskSupportedHash::Sha256,
                "sha-384" => EpskSupportedHash::Sha384,
                _ => bail!("{row}.psk_hash is unsupported"),
            };
            let groups = field("psk_key_exchange_groups")
                .map(|value| crate::mapping::parse_psk_groups(row, value))
                .transpose()?;
            let psk_dhe_ke_groups = match field("psk_key_exchange").unwrap_or("psk-dhe") {
                "psk-only" if groups.is_none() => Vec::new(),
                "psk-only" => bail!("{row}.psk-only cannot configure DHE groups"),
                "psk-dhe" => groups.unwrap_or_else(|| {
                    tacacsrs_config::builders::DEFAULT_PSK_DHE_KE_GROUPS.to_vec()
                }),
                _ => bail!("{row}.psk_key_exchange is unsupported"),
            };
            return Ok(Self::Epsk(Tls13Epsk {
                central_keystore_reference: Some(id.to_owned()),
                external_identity: identity.to_owned(),
                hash,
                psk_dhe_ke_groups,
                inline_definition: None,
                context: None,
                target_protocol: None,
                target_kdf: None,
            }));
        }
        let (ca, certificate, key) = match (
            field("tls_profile_id"),
            field("tls_ca_certificate"),
            field("tls_client_certificate"),
            field("tls_client_private_key"),
            field("tls_client_pem"),
        ) {
            (Some(id), None, None, None, None) if valid_profile(id) => {
                return Ok(Self::Mtls {
                    ca: id.into(),
                    certificate: id.into(),
                    key: id.into(),
                });
            }
            (None, Some(ca), Some(cert), Some(key), None) if Path::new(cert) != Path::new(key) => {
                (ca, cert, key)
            }
            (None, Some(ca), None, None, Some(pem)) => (ca, pem, pem),
            _ => bail!("{row} requires exactly one complete TLS credential choice"),
        };
        ensure!(
            Path::new(ca) != Path::new(certificate)
                && Path::new(ca) != Path::new(key)
                && [ca, certificate, key]
                    .iter()
                    .all(|p| valid_path(Path::new(p))),
            "{row} requires absolute credential paths and a separate CA bundle"
        );
        Ok(Self::Mtls {
            ca: ca.into(),
            certificate: certificate.into(),
            key: key.into(),
        })
    }

    pub(crate) fn apply(&self, server: &mut TacacsPlusServer) {
        let mut identity = TlsClientClientIdentity::default();
        match self {
            Self::Epsk(epsk) => identity.tls13_epsk = Some(epsk.clone()),
            Self::Mtls {
                ca,
                certificate,
                key,
            } => {
                identity.certificate = Some(ClientIdentityCertificate {
                    central_keystore_reference: Some(
                        EndEntityCertWithKeyCentralKeystoreReference {
                            asymmetric_key: Some(key.clone()),
                            certificate: Some(certificate.clone()),
                        },
                    ),
                    ..Default::default()
                });
                server.server_authentication = Some(TlsClientServerAuthentication {
                    ca_certs: Some(ServerAuthenticationCaCerts {
                        central_truststore_reference: Some(ca.clone()),
                        ..Default::default()
                    }),
                    ..Default::default()
                });
            }
        }
        server.client_identity = Some(identity);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn invalid_profile_ids_and_mixed_layouts_fail_without_echoing_values() {
        for id in [
            "",
            ".",
            "..",
            "gnxi",
            "profile:aaa",
            "../aaa",
            "a/b",
            "a\\b",
            "a b",
        ] {
            let fields = SonicHash::from([("tls_profile_id".into(), id.into())]);
            let error = SonicTlsCredentials::parse("server", &fields).unwrap_err();
            assert!(!error.to_string().contains("aaa"));
        }
        for extra in ["psk_hash", "tls_client_pem", "tls_ca_certificate"] {
            let fields = SonicHash::from([
                ("tls_profile_id".into(), "private-id".into()),
                (extra.into(), String::new()),
            ]);
            let error = SonicTlsCredentials::parse("server", &fields).unwrap_err();
            assert!(!error.to_string().contains("private-id"));
        }
    }

    #[test]
    fn explicit_identity_requires_distinct_absolute_trust_and_client_files() {
        for invalid in ["relative", "/allowed/../elsewhere", "/allowed//ca.pem", ""] {
            let fields = SonicHash::from([
                ("tls_client_pem".into(), invalid.into()),
                ("tls_ca_certificate".into(), "/allowed/ca.pem".into()),
            ]);
            assert!(SonicTlsCredentials::parse("server", &fields).is_err());
        }
    }
}

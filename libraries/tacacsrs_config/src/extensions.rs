use std::str::FromStr;
use std::time::Duration;

use crate::{PskDheKeSupportedGroup, TacacsPlusServer, TacacsPlusServerType};

impl FromStr for PskDheKeSupportedGroup {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Self::from_rfc7951_str(value).ok_or_else(|| {
            format!(
                "unsupported TLS 1.3 PSK-DHE group `{value}`; expected one of: {}",
                Self::ALLOWED_VALUES.join(", ")
            )
        })
    }
}

/// Provides runtime access to a TACACS+ server entry.
///
/// These methods derive values from the generated YANG model without changing
/// its round-trip behavior.
pub trait TacacsPlusServerExt {
    /// Returns the configured timeout as a `Duration`.
    fn timeout_duration(&self) -> Duration;

    /// Returns the obfuscation key bytes when the server has a shared secret.
    fn obfuscation_key(&self) -> Option<Vec<u8>>;

    /// Returns true when the server uses any TLS-based configuration.
    fn is_tls(&self) -> bool;

    /// Returns true when the server uses TACACS+ shared-secret obfuscation.
    fn is_obfuscation(&self) -> bool;

    /// Returns true when SNI is explicitly enabled.
    fn sni_enabled(&self) -> bool;

    /// Returns true when this server is configured for all requested service types.
    fn supports_server_type(&self, server_type: TacacsPlusServerType) -> bool;

    /// Projects the server's connection-pool and congestion-control settings.
    ///
    /// # Errors
    /// Returns an error if `max_connections` or `max_in_flight_per_connection` falls outside its valid range.
    fn pool_options(&self) -> anyhow::Result<tacacsrs_networking::PoolOptions>;
}

impl TacacsPlusServerExt for TacacsPlusServer {
    fn timeout_duration(&self) -> Duration {
        Duration::from_secs(u64::from(self.timeout))
    }

    fn obfuscation_key(&self) -> Option<Vec<u8>> {
        self.shared_secret
            .as_ref()
            .map(|value| value.expose_secret().as_bytes().to_vec())
    }

    fn is_tls(&self) -> bool {
        self.client_identity.is_some() || self.server_authentication.is_some()
    }

    fn is_obfuscation(&self) -> bool {
        self.shared_secret.is_some()
    }

    fn sni_enabled(&self) -> bool {
        self.sni_enabled.unwrap_or(false)
    }

    fn supports_server_type(&self, server_type: TacacsPlusServerType) -> bool {
        self.server_type.contains(server_type)
    }

    fn pool_options(&self) -> anyhow::Result<tacacsrs_networking::PoolOptions> {
        let mode = match self.congestion_control {
            crate::tacacsrs::CongestionControlMode::Adaptive => {
                tacacsrs_networking::CongestionControl::Adaptive
            }
            crate::tacacsrs::CongestionControlMode::Fixed => {
                tacacsrs_networking::CongestionControl::Fixed
            }
            crate::tacacsrs::CongestionControlMode::LeastOutstanding => {
                tacacsrs_networking::CongestionControl::LeastOutstanding
            }
        };
        tacacsrs_networking::PoolOptions::new(
            self.max_connections,
            self.max_in_flight_per_connection,
            mode,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::TacacsPlusServerExt;
    use crate::{TacacsPlusServer, TacacsPlusServerType, TlsClientServerAuthentication};

    fn base_server() -> TacacsPlusServer {
        TacacsPlusServer {
            name: "server-1".to_owned(),
            server_type: TacacsPlusServerType::ACCOUNTING,
            domain_name: None,
            sni_enabled: None,
            address: "192.0.2.10".to_owned(),
            port: 49,
            client_identity: None,
            server_authentication: None,
            shared_secret: None,
            source_ip: None,
            source_interface: None,
            vrf_instance: None,
            egress_interface: None,
            binding_policy: crate::tacacsrs::BindingPolicy::BestEffort,
            single_connection: false,
            max_connections: 4,
            max_in_flight_per_connection: 56,
            congestion_control: crate::tacacsrs::CongestionControlMode::Adaptive,
            timeout: 5,
        }
    }

    #[test]
    fn least_outstanding_survives_server_configuration_round_trip() {
        let mut value = serde_json::to_value(base_server()).unwrap();
        value["tacacsrs:congestion-control"] = "least-outstanding".into();
        let server: TacacsPlusServer = serde_json::from_value(value).unwrap();
        let mode = server.pool_options().unwrap().congestion_control();
        assert_eq!(mode, tacacsrs_networking::CongestionControl::LeastOutstanding);
        assert_eq!(
            serde_json::to_value(server).unwrap()["tacacsrs:congestion-control"],
            mode.as_str()
        );
    }

    #[test]
    fn tls_and_obfuscation_helpers_reflect_security_shape() {
        let mut server = base_server();
        assert!(!server.is_tls());
        assert!(!server.is_obfuscation());
        assert_eq!(server.obfuscation_key(), None);

        server.shared_secret = Some(tacacsrs_secrets::SecretString::new("secret".to_owned()));
        assert!(!server.is_tls());
        assert!(server.is_obfuscation());
        assert_eq!(server.obfuscation_key(), Some(b"secret".to_vec()));

        server.shared_secret = None;
        server.server_authentication = Some(TlsClientServerAuthentication {
            credentials_reference: None,
            ca_certs: None,
            ee_certs: None,
            tls13_epsks: None,
        });
        assert!(server.is_tls());
        assert!(!server.is_obfuscation());
    }

    #[test]
    fn supports_server_type_requires_all_requested_services() {
        let mut server = base_server();
        server.server_type =
            TacacsPlusServerType::AUTHENTICATION | TacacsPlusServerType::ACCOUNTING;

        assert!(server.supports_server_type(TacacsPlusServerType::ACCOUNTING));
        assert!(server.supports_server_type(
            TacacsPlusServerType::AUTHENTICATION | TacacsPlusServerType::ACCOUNTING
        ));
        assert!(!server.supports_server_type(TacacsPlusServerType::AUTHORIZATION));
    }
}

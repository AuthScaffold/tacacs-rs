// @generated
// Auto-generated from YANG modules by yang2rust.py — DO NOT EDIT

#![allow(dead_code)]
#![allow(non_camel_case_types)]
#![allow(clippy::doc_markdown)]

#![allow(clippy::too_long_first_doc_paragraph)]

#![allow(rustdoc::broken_intra_doc_links)]

use serde::{Deserialize, Serialize};

/// Types from `ietf-system-tacacs-plus`.
pub mod tacacs_plus {
    use serde::{Deserialize, Serialize};
    use super::keystore;
    use super::tacacsrs;
    use super::truststore;

    pub type ClientCredentialsRef = String;
    pub type ServerCredentialsRef = String;

    /// For externally established PSKs, the hash algorithm must be
    /// set when the PSK is established or default to SHA-256 if no
    /// such algorithm is defined.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum EpskSupportedHash {
        /// The SHA-256 hash.
        Sha256,
        /// The SHA-384 hash.
        Sha384,
    }

    impl EpskSupportedHash {
        /// All valid values for this YANG enumeration.
        pub const ALL: &[Self] = &[
            Self::Sha256,
            Self::Sha384,
        ];

        /// RFC 7951 JSON string values accepted for this YANG enumeration.
        pub const ALLOWED_VALUES: &[&str] = &[
            "sha-256",
            "sha-384",
        ];

        /// Returns the RFC 7951 JSON string.
        #[must_use]
        pub fn as_rfc7951_str(&self) -> &'static str {
            match self {
                Self::Sha256 => "sha-256",
                Self::Sha384 => "sha-384",
            }
        }

        /// Parses an RFC 7951 string into this YANG enumeration.
        #[must_use]
        pub fn from_rfc7951_str(s: &str) -> Option<Self> {
            match s {
                "sha-256" => Some(Self::Sha256),
                "sha-384" => Some(Self::Sha384),
                _ => None,
            }
        }

        /// Checks whether the given string is a valid RFC 7951 value.
        #[must_use]
        pub fn is_valid(s: &str) -> bool {
            Self::from_rfc7951_str(s).is_some()
        }
    }

    impl<'de> serde::Deserialize<'de> for EpskSupportedHash {
        fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
        where
            D: serde::Deserializer<'de>,
        {
            let s = <String as serde::Deserialize>::deserialize(deserializer)?;
            Self::from_rfc7951_str(&s)
                .ok_or_else(|| serde::de::Error::unknown_variant(&s, Self::ALLOWED_VALUES))
        }
    }

    impl serde::Serialize for EpskSupportedHash {
        fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
        where
            S: serde::Serializer,
        {
            serializer.serialize_str(self.as_rfc7951_str())
        }
    }

    bitflags::bitflags! {
        /// The type can be set to authentication, authorization,
        /// accounting, or any combination of the three types.
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub struct TacacsPlusServerType: u32 {
            /// Indicates that the TACACS+ server is providing
            /// authentication services.
            const AUTHENTICATION = 1 << 0;
            /// Indicates that the TACACS+ server is providing
            /// authorization services.
            const AUTHORIZATION = 1 << 1;
            /// Indicates that the TACACS+ server is providing accounting
            /// services.
            const ACCOUNTING = 1 << 2;
        }
    }

    impl<'de> serde::Deserialize<'de> for TacacsPlusServerType {
        fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
        where
            D: serde::Deserializer<'de>,
        {
            let s = <String as serde::Deserialize>::deserialize(deserializer)?;
            let mut bits = Self::empty();
            for token in s.split_whitespace() {
                match token {
                    "authentication" => bits |= Self::AUTHENTICATION,
                    "authorization" => bits |= Self::AUTHORIZATION,
                    "accounting" => bits |= Self::ACCOUNTING,
                    other => return Err(serde::de::Error::unknown_variant(
                        other,
                        &["authentication", "authorization", "accounting"],
                    )),
                }
            }
            if bits.is_empty() {
                return Err(serde::de::Error::custom("at least one bit must be set"));
            }
            Ok(bits)
        }
    }

    impl serde::Serialize for TacacsPlusServerType {
        fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
        where
            S: serde::Serializer,
        {
            let tokens = [
                (Self::AUTHENTICATION, "authentication"),
                (Self::AUTHORIZATION, "authorization"),
                (Self::ACCOUNTING, "accounting"),
            ]
            .into_iter()
            .filter_map(|(flag, name)| self.contains(flag).then_some(name))
            .collect::<Vec<_>>()
            .join(" ");
            serializer.serialize_str(&tokens)
        }
    }

    /// Specifies the client identity using a certificate.
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
    #[serde(rename_all = "kebab-case")]
    pub struct ClientIdentityCertificate {
        /// A container to hold the local key definition.
        #[serde(rename = "inline-definition")]
        #[serde(default)]
        #[serde(skip_serializing_if = "Option::is_none")]
        pub inline_definition: Option<keystore::EndEntityCertWithKeyInlineDefinition>,
        /// A reference to a specific certificate associated with
        /// an asymmetric key stored in the central keystore.
        #[serde(rename = "central-keystore-reference")]
        #[serde(default)]
        #[serde(skip_serializing_if = "Option::is_none")]
        pub central_keystore_reference: Option<keystore::EndEntityCertWithKeyCentralKeystoreReference>,
    }

    /// Choice constraints for [`ClientIdentityCertificate`].
    impl ClientIdentityCertificate {
        /// YANG choice `inline-or-keystore` (mandatory).
        ///
        /// Each inner slice is one case; at most one case may have fields set.
        pub const CHOICE_INLINE_OR_KEYSTORE: &[(&str, &[&str])] = &[
            ("inline", &["inline-definition"]),
            ("central-keystore", &["central-keystore-reference"]),
        ];
        pub const CHOICE_INLINE_OR_KEYSTORE_MANDATORY: bool = true;
        pub const CHOICE_INLINE_OR_KEYSTORE_PATH: &str = "inline-or-keystore";
        pub const CHOICE_INLINE_OR_KEYSTORE_ACTIVATION: &[(&str, &str)] = &[];
    }

    fn default_tls13_epsk_hash() -> EpskSupportedHash { EpskSupportedHash::Sha256 }

    /// An EPSK is established or provisioned out of band.
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(rename_all = "kebab-case")]
    pub struct Tls13Epsk {
        /// A container to hold the local key definition.
        #[serde(rename = "inline-definition")]
        #[serde(default)]
        #[serde(skip_serializing_if = "Option::is_none")]
        pub inline_definition: Option<keystore::SymmetricKeyInlineDefinition>,
        /// A reference to a symmetric key that exists in
        /// the central keystore.
        #[serde(rename = "central-keystore-reference")]
        #[serde(default)]
        #[serde(skip_serializing_if = "Option::is_none")]
        pub central_keystore_reference: Option<String>,
        /// A sequence of bytes used to identify an EPSK. A label for
        /// a PSK established externally.
        #[serde(rename = "external-identity")]
        pub external_identity: String,
        /// For externally established PSKs, the hash algorithm must be
        /// set when the PSK is established or default to SHA-256 if no
        /// such algorithm is defined.
        #[serde(default = "default_tls13_epsk_hash")]
        pub hash: EpskSupportedHash,
        /// The context used to determine the EPSK, if any exists. For
        /// example, context may include information about peer roles or
        /// identities to mitigate Selfie-style reflection attacks.
        #[serde(default)]
        #[serde(skip_serializing_if = "Option::is_none")]
        pub context: Option<String>,
        /// Specifies the protocol for which a PSK is imported for
        /// use.
        #[serde(rename = "target-protocol")]
        #[serde(default)]
        #[serde(skip_serializing_if = "Option::is_none")]
        pub target_protocol: Option<u16>,
        /// The KDF for which a PSK is imported for use.
        #[serde(rename = "target-kdf")]
        #[serde(default)]
        #[serde(skip_serializing_if = "Option::is_none")]
        pub target_kdf: Option<u16>,
        /// Supported groups to offer, in preference order, in
        /// ClientHello key_share when using TLS 1.3 PSK psk_dhe_ke.
        #[serde(rename = "tacacsrs:psk-dhe-ke-groups")]
        #[serde(default)]
        #[serde(skip_serializing_if = "Vec::is_empty")]
        pub psk_dhe_ke_groups: Vec<tacacsrs::PskDheKeSupportedGroup>,
    }

    /// Choice constraints for [`Tls13Epsk`].
    impl Tls13Epsk {
        /// YANG choice `inline-or-keystore` (mandatory).
        ///
        /// Each inner slice is one case; at most one case may have fields set.
        pub const CHOICE_INLINE_OR_KEYSTORE: &[(&str, &[&str])] = &[
            ("inline", &["inline-definition"]),
            ("central-keystore", &["central-keystore-reference"]),
        ];
        pub const CHOICE_INLINE_OR_KEYSTORE_MANDATORY: bool = true;
        pub const CHOICE_INLINE_OR_KEYSTORE_PATH: &str = "inline-or-keystore";
        pub const CHOICE_INLINE_OR_KEYSTORE_ACTIVATION: &[(&str, &str)] = &[];
    }

    /// Identity credentials that a TLS client may present
    /// when establishing a connection to a TLS server.
    /// A list of client credentials that can be referenced
    /// when configuring server instances.
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(rename_all = "kebab-case")]
    pub struct ClientCredentials {
        /// An identifier that uniquely identifies a client
        /// identity within the device configuration.
        pub id: String,
        /// Specifies the client identity using a certificate.
        #[serde(default)]
        #[serde(skip_serializing_if = "Option::is_none")]
        pub certificate: Option<ClientIdentityCertificate>,
        /// An EPSK is established or provisioned out of band.
        #[serde(rename = "tls13-epsk")]
        #[serde(default)]
        #[serde(skip_serializing_if = "Option::is_none")]
        pub tls13_epsk: Option<Tls13Epsk>,
    }

    /// Choice constraints for [`ClientCredentials`].
    impl ClientCredentials {
        /// YANG choice `auth-type` (optional).
        ///
        /// Each inner slice is one case; at most one case may have fields set.
        pub const CHOICE_AUTH_TYPE: &[(&str, &[&str])] = &[
            ("certificate", &["certificate"]),
            ("tls13-epsk", &["tls13-epsk"]),
        ];
        pub const CHOICE_AUTH_TYPE_MANDATORY: bool = false;
        pub const CHOICE_AUTH_TYPE_PATH: &str = "auth-type";
        pub const CHOICE_AUTH_TYPE_ACTIVATION: &[(&str, &str)] = &[];
    }

    /// A set of CA certificates used by the TLS client to
    /// authenticate TLS server certificates.
    /// A server certificate is authenticated if it has a valid
    /// chain of trust to a configured CA certificate.
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
    #[serde(rename_all = "kebab-case")]
    pub struct ServerAuthenticationCaCerts {
        /// A container for locally configured trust anchor
        /// certificates.
        #[serde(rename = "inline-definition")]
        #[serde(default)]
        #[serde(skip_serializing_if = "Option::is_none")]
        pub inline_definition: Option<truststore::CertsInlineDefinition>,
        /// A reference to a certificate bag that exists in the
        /// central truststore.
        #[serde(rename = "central-truststore-reference")]
        #[serde(default)]
        #[serde(skip_serializing_if = "Option::is_none")]
        pub central_truststore_reference: Option<String>,
    }

    /// Choice constraints for [`ServerAuthenticationCaCerts`].
    impl ServerAuthenticationCaCerts {
        /// YANG choice `inline-or-truststore` (mandatory).
        ///
        /// Each inner slice is one case; at most one case may have fields set.
        pub const CHOICE_INLINE_OR_TRUSTSTORE: &[(&str, &[&str])] = &[
            ("inline", &["inline-definition"]),
            ("central-truststore", &["central-truststore-reference"]),
        ];
        pub const CHOICE_INLINE_OR_TRUSTSTORE_MANDATORY: bool = true;
        pub const CHOICE_INLINE_OR_TRUSTSTORE_PATH: &str = "inline-or-truststore";
        pub const CHOICE_INLINE_OR_TRUSTSTORE_ACTIVATION: &[(&str, &str)] = &[];
    }

    /// Identity credentials that a TLS client may use
    /// to authenticate a TLS server.
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(rename_all = "kebab-case")]
    pub struct ServerCredentials {
        /// An identifier that uniquely identifies server
        /// credentials within the device configuration.
        pub id: String,
        /// A set of CA certificates used by the TLS client to
        /// authenticate TLS server certificates.
        /// A server certificate is authenticated if it has a valid
        /// chain of trust to a configured CA certificate.
        #[serde(rename = "ca-certs")]
        #[serde(default)]
        #[serde(skip_serializing_if = "Option::is_none")]
        pub ca_certs: Option<ServerAuthenticationCaCerts>,
        /// A set of server certificates (i.e., end entity certificates)
        /// used by a TLS client to authenticate certificates
        /// presented by TLS servers. A server certificate is
        /// authenticated if it is an exact match to a configured server
        /// certificate.
        #[serde(rename = "ee-certs")]
        #[serde(default)]
        #[serde(skip_serializing_if = "Option::is_none")]
        pub ee_certs: Option<ServerAuthenticationCaCerts>,
        /// Indicates that a TLS client can authenticate TLS servers
        /// using configured EPSKs.
        #[serde(rename = "tls13-epsks")]
        #[serde(deserialize_with = "crate::serde_helpers::deserialize_present_empty")]
        #[serde(default)]
        #[serde(skip_serializing_if = "Option::is_none")]
        pub tls13_epsks: Option<crate::YangEmpty>,
    }

    /// Identity credentials that a TLS client may present when
    /// establishing a connection to a TLS server.
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
    #[serde(rename_all = "kebab-case")]
    pub struct TlsClientClientIdentity {
        /// Specifies the client credentials reference.
        #[serde(rename = "credentials-reference")]
        #[serde(default)]
        #[serde(skip_serializing_if = "Option::is_none")]
        pub credentials_reference: Option<String>,
        /// Specifies the client identity using a certificate.
        #[serde(default)]
        #[serde(skip_serializing_if = "Option::is_none")]
        pub certificate: Option<ClientIdentityCertificate>,
        /// An EPSK is established or provisioned out of band.
        #[serde(rename = "tls13-epsk")]
        #[serde(default)]
        #[serde(skip_serializing_if = "Option::is_none")]
        pub tls13_epsk: Option<Tls13Epsk>,
    }

    /// Choice constraints for [`TlsClientClientIdentity`].
    impl TlsClientClientIdentity {
        /// YANG choice `ref-or-explicit` (optional).
        ///
        /// Each inner slice is one case; at most one case may have fields set.
        pub const CHOICE_REF_OR_EXPLICIT: &[(&str, &[&str])] = &[
            ("ref", &["credentials-reference"]),
            ("explicit", &["certificate", "tls13-epsk"]),
        ];
        pub const CHOICE_REF_OR_EXPLICIT_MANDATORY: bool = false;
        pub const CHOICE_REF_OR_EXPLICIT_PATH: &str = "ref-or-explicit";
        pub const CHOICE_REF_OR_EXPLICIT_ACTIVATION: &[(&str, &str)] = &[];
        /// YANG choice `auth-type` (optional).
        ///
        /// Each inner slice is one case; at most one case may have fields set.
        pub const CHOICE_REF_OR_EXPLICIT_EXPLICIT_AUTH_TYPE: &[(&str, &[&str])] = &[
            ("certificate", &["certificate"]),
            ("tls13-epsk", &["tls13-epsk"]),
        ];
        pub const CHOICE_REF_OR_EXPLICIT_EXPLICIT_AUTH_TYPE_MANDATORY: bool = false;
        pub const CHOICE_REF_OR_EXPLICIT_EXPLICIT_AUTH_TYPE_PATH: &str = "ref-or-explicit/explicit/auth-type";
        pub const CHOICE_REF_OR_EXPLICIT_EXPLICIT_AUTH_TYPE_ACTIVATION: &[(&str, &str)] = &[("ref-or-explicit", "explicit")];
    }

    /// Specifies how a TLS client can authenticate TLS servers.
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
    #[serde(rename_all = "kebab-case")]
    pub struct TlsClientServerAuthentication {
        /// Specifies the server credentials reference.
        #[serde(rename = "credentials-reference")]
        #[serde(default)]
        #[serde(skip_serializing_if = "Option::is_none")]
        pub credentials_reference: Option<String>,
        /// A set of CA certificates used by the TLS client to
        /// authenticate TLS server certificates.
        /// A server certificate is authenticated if it has a valid
        /// chain of trust to a configured CA certificate.
        #[serde(rename = "ca-certs")]
        #[serde(default)]
        #[serde(skip_serializing_if = "Option::is_none")]
        pub ca_certs: Option<ServerAuthenticationCaCerts>,
        /// A set of server certificates (i.e., end entity certificates)
        /// used by a TLS client to authenticate certificates
        /// presented by TLS servers. A server certificate is
        /// authenticated if it is an exact match to a configured server
        /// certificate.
        #[serde(rename = "ee-certs")]
        #[serde(default)]
        #[serde(skip_serializing_if = "Option::is_none")]
        pub ee_certs: Option<ServerAuthenticationCaCerts>,
        /// Indicates that a TLS client can authenticate TLS servers
        /// using configured EPSKs.
        #[serde(rename = "tls13-epsks")]
        #[serde(deserialize_with = "crate::serde_helpers::deserialize_present_empty")]
        #[serde(default)]
        #[serde(skip_serializing_if = "Option::is_none")]
        pub tls13_epsks: Option<crate::YangEmpty>,
    }

    /// Choice constraints for [`TlsClientServerAuthentication`].
    impl TlsClientServerAuthentication {
        /// YANG choice `ref-or-explicit` (optional).
        ///
        /// Each inner slice is one case; at most one case may have fields set.
        pub const CHOICE_REF_OR_EXPLICIT: &[(&str, &[&str])] = &[
            ("ref", &["credentials-reference"]),
            ("explicit", &["ca-certs", "ee-certs", "tls13-epsks"]),
        ];
        pub const CHOICE_REF_OR_EXPLICIT_MANDATORY: bool = false;
        pub const CHOICE_REF_OR_EXPLICIT_PATH: &str = "ref-or-explicit";
        pub const CHOICE_REF_OR_EXPLICIT_ACTIVATION: &[(&str, &str)] = &[];
    }

    fn default_tacacs_plus_server_timeout() -> u16 { 5 }
    fn default_tacacs_plus_server_binding_policy() -> tacacsrs::BindingPolicy { tacacsrs::BindingPolicy::BestEffort }
    fn default_tacacs_plus_server_max_connections() -> u16 { 4 }
    fn default_tacacs_plus_server_max_in_flight_per_connection() -> u16 { 56 }
    fn default_tacacs_plus_server_connection_selection() -> tacacsrs::ConnectionSelectionMode { tacacsrs::ConnectionSelectionMode::LatencyPreferred }
    fn default_tacacs_plus_server_congestion_control() -> tacacsrs::CongestionControlMode { tacacsrs::CongestionControlMode::ActiveProbing }

    /// List of TACACS+ servers used by the device.
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(rename_all = "kebab-case")]
    pub struct TacacsPlusServer {
        /// A name that is used to uniquely identify a TACACS+
        /// server within the device configuration.
        /// This name is not to be confused with the
        /// 'domain-name'.
        pub name: String,
        /// The server type can be authentication, authorization,
        /// accounting, or any combination of the three types.
        #[serde(rename = "server-type")]
        pub server_type: TacacsPlusServerType,
        /// Provides a domain name of the TACACS+ server.
        #[serde(rename = "domain-name")]
        #[serde(default)]
        #[serde(skip_serializing_if = "Option::is_none")]
        pub domain_name: Option<String>,
        /// Enables the use of SNI when set to true. Disables the
        /// use of SNI when set to false.
        #[serde(rename = "sni-enabled")]
        #[serde(default)]
        #[serde(skip_serializing_if = "Option::is_none")]
        pub sni_enabled: Option<bool>,
        /// The IP address or name of the TACACS+ server.
        pub address: String,
        /// The port number of the TACACS+ server.
        /// The default port number for legacy TACACS+ is 49,
        /// while it is 300 for TACACS+ over TLS.
        pub port: u16,
        /// Identity credentials that a TLS client may present when
        /// establishing a connection to a TLS server.
        #[serde(rename = "client-identity")]
        #[serde(default)]
        #[serde(skip_serializing_if = "Option::is_none")]
        pub client_identity: Option<TlsClientClientIdentity>,
        /// Specifies how a TLS client can authenticate TLS servers.
        #[serde(rename = "server-authentication")]
        #[serde(default)]
        #[serde(skip_serializing_if = "Option::is_none")]
        pub server_authentication: Option<TlsClientServerAuthentication>,
        /// The shared secret, which is known to both the
        /// TACACS+ client and server. TACACS+ server
        /// administrators SHOULD configure a shared secret with
        /// a minimum length of 16 characters.
        /// It is highly recommended that this shared secret is
        /// at least 32 characters long and sufficiently complex
        /// with a mix of different character types,
        /// i.e., upper case, lower case, numeric, and
        /// punctuation.  Note that this security mechanism is
        /// best described as 'obfuscation' and not 'encryption'
        /// as it does not provide any meaningful integrity,
        /// privacy, or replay protection.
        ///
        /// The use of obfuscation is deprecated in favor
        /// of TLS.
        ///
        /// This choice is provided in the model to accommodate
        /// installed base.
        #[serde(rename = "shared-secret")]
        #[serde(default)]
        #[serde(skip_serializing_if = "Option::is_none")]
        pub shared_secret: Option<tacacsrs_secrets::SecretString>,
        /// Specifies the source IP address for TACACS+ outbound
        /// packets.
        #[serde(rename = "source-ip")]
        #[serde(default)]
        #[serde(skip_serializing_if = "Option::is_none")]
        pub source_ip: Option<String>,
        /// Specifies the interface from which the IP address
        /// is derived for use as the source for outbound
        /// TACACS+ packets.
        #[serde(rename = "source-interface")]
        #[serde(default)]
        #[serde(skip_serializing_if = "Option::is_none")]
        pub source_interface: Option<String>,
        /// Specifies the VPN Routing and Forwarding (VRF) instance
        /// to use to communicate with the TACACS+ server.
        /// If 'source-interface' is configured, this value MUST
        /// match the network instance bound to the source interface
        /// (via bind-ni-name).
        #[serde(rename = "vrf-instance")]
        #[serde(default)]
        #[serde(skip_serializing_if = "Option::is_none")]
        pub vrf_instance: Option<String>,
        /// Indicates whether the Single Connection Mode is enabled
        /// for the server.
        #[serde(rename = "single-connection")]
        #[serde(default)]
        pub single_connection: bool,
        /// The number of seconds that the device will wait for a
        /// response from each TACACS+ server before trying with a
        /// different server.
        #[serde(default = "default_tacacs_plus_server_timeout")]
        pub timeout: u16,
        /// Linux interface name that forces packet egress through SO_BINDTODEVICE.
        /// The kernel selects the source address unless source-ip or source-interface
        /// supplies one. Unlike RFC 9950 source-interface, this leaf restricts egress.
        /// When vrf-instance is also present, this interface must belong to that VRF.
        #[serde(rename = "tacacsrs:egress-interface")]
        #[serde(default)]
        #[serde(skip_serializing_if = "Option::is_none")]
        pub egress_interface: Option<String>,
        /// Failure policy for source, egress, and VRF constraints.
        #[serde(rename = "tacacsrs:binding-policy")]
        #[serde(default = "default_tacacs_plus_server_binding_policy")]
        pub binding_policy: tacacsrs::BindingPolicy,
        /// Maximum concurrent active, establishing, and draining pooled
        /// connections in the current destination budget. Allow extra server
        /// capacity for retiring configurations and dedicated conversations.
        /// Entries with the same configured destination and local binding
        /// constraints share the lowest configured limit. Each connection
        /// retains its own in-flight window.
        /// Under normal load, multiplexed single-connect sessions pack onto one
        /// warm connection and open extra connections only during load spikes.
        #[serde(rename = "tacacsrs:max-connections")]
        #[serde(default = "default_tacacs_plus_server_max_connections")]
        pub max_connections: u16,
        /// Hard upper limit on concurrent unanswered TACACS+ packets on any
        /// single connection to this server, including orphaned requests whose
        /// local caller timed out after wire transmission. When this limit
        /// exceeds one, a bounded share (up to 8 slots) is reserved as express
        /// headroom for pinned authentication CONTINUE packets. ABORT packets
        /// expect no reply and consume no reply credit.
        #[serde(rename = "tacacsrs:max-in-flight-per-connection")]
        #[serde(default = "default_tacacs_plus_server_max_in_flight_per_connection")]
        pub max_in_flight_per_connection: u16,
        /// Selects how the pool ranks eligible connections.
        #[serde(rename = "tacacsrs:connection-selection")]
        #[serde(default = "default_tacacs_plus_server_connection_selection")]
        pub connection_selection: tacacsrs::ConnectionSelectionMode,
        /// Selects the window policy for each connection.
        #[serde(rename = "tacacsrs:congestion-control")]
        #[serde(default = "default_tacacs_plus_server_congestion_control")]
        pub congestion_control: tacacsrs::CongestionControlMode,
    }

    /// Choice constraints for [`TacacsPlusServer`].
    impl TacacsPlusServer {
        /// YANG choice `security` (mandatory).
        ///
        /// Each inner slice is one case; at most one case may have fields set.
        pub const CHOICE_SECURITY: &[(&str, &[&str])] = &[
            ("tls", &["client-identity", "server-authentication"]),
            ("obfuscation", &["shared-secret"]),
        ];
        pub const CHOICE_SECURITY_MANDATORY: bool = true;
        pub const CHOICE_SECURITY_PATH: &str = "security";
        pub const CHOICE_SECURITY_ACTIVATION: &[(&str, &str)] = &[];
        /// YANG choice `source-type` (optional).
        ///
        /// Each inner slice is one case; at most one case may have fields set.
        pub const CHOICE_SOURCE_TYPE: &[(&str, &[&str])] = &[
            ("source-ip", &["source-ip"]),
            ("source-interface", &["source-interface"]),
        ];
        pub const CHOICE_SOURCE_TYPE_MANDATORY: bool = false;
        pub const CHOICE_SOURCE_TYPE_PATH: &str = "source-type";
        pub const CHOICE_SOURCE_TYPE_ACTIVATION: &[(&str, &str)] = &[];
    }

    /// Container for TACACS+ configurations and operations.
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
    #[serde(rename_all = "kebab-case")]
    pub struct TacacsPlus {
        /// Identity credentials that a TLS client may present
        /// when establishing a connection to a TLS server.
        /// A list of client credentials that can be referenced
        /// when configuring server instances.
        #[serde(rename = "client-credentials")]
        #[serde(default)]
        #[serde(skip_serializing_if = "Vec::is_empty")]
        pub client_credentials: Vec<ClientCredentials>,
        /// Identity credentials that a TLS client may use
        /// to authenticate a TLS server.
        #[serde(rename = "server-credentials")]
        #[serde(default)]
        #[serde(skip_serializing_if = "Vec::is_empty")]
        pub server_credentials: Vec<ServerCredentials>,
        /// List of TACACS+ servers used by the device.
        #[serde(default)]
        #[serde(skip_serializing_if = "Vec::is_empty")]
        pub server: Vec<TacacsPlusServer>,
        /// An issuing authority can revoke a certificate before its validity
        /// period ends. When revocation checking is enabled, the agent checks
        /// the server's certificate path against certificate revocation lists
        /// (CRLs) during the TLS handshake. The same policy applies to all
        /// certificate-based upstreams. An external pre-shared key connection
        /// has no server certificate to check.
        ///
        /// The allowed distribution points limit where the agent can fetch
        /// CRLs. Prefetching a specific allowed URL can populate the cache
        /// before the first handshake. An allowed URL alone provides no
        /// evidence about a certificate: the agent still needs a validated
        /// CRL from the appropriate issuer.
        ///
        /// Enforcement determines how the agent handles missing or stale
        /// evidence. For example, soft-fail can use a previously validated
        /// CRL during its grace period, but cannot help a new installation
        /// that has never obtained that CRL. The host must provide a verifier
        /// when enforcement is enabled. A CRL refresh or expiry does not
        /// terminate an established connection.
        #[serde(rename = "tacacsrs:certificate-revocation")]
        #[serde(default)]
        #[serde(skip_serializing_if = "Option::is_none")]
        pub certificate_revocation: Option<tacacsrs::CertificateRevocation>,
    }

}

/// Types from `ietf-keystore`.
pub mod keystore {
    use serde::{Deserialize, Serialize};
    use super::crypto_types;

    /// A container to hold the local key definition.
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
    #[serde(rename_all = "kebab-case")]
    pub struct EndEntityCertWithKeyInlineDefinition {
        /// Identifies the public key's format.  Implementations SHOULD
        /// ensure that the incoming public key value is encoded in the
        /// specified format.
        #[serde(rename = "public-key-format")]
        #[serde(default)]
        #[serde(skip_serializing_if = "Option::is_none")]
        pub public_key_format: Option<crypto_types::PublicKeyFormat>,
        /// The binary value of the public key.  The interpretation
        /// of the value is defined by the 'public-key-format' field.
        #[serde(rename = "public-key")]
        #[serde(with = "crate::serde_helpers::base64_binary::option_bytes")]
        #[serde(default)]
        #[serde(skip_serializing_if = "Option::is_none")]
        pub public_key: Option<Vec<u8>>,
        /// Identifies the private key's format.  Implementations SHOULD
        /// ensure that the incoming private key value is encoded in the
        /// specified format.
        ///
        /// For encrypted keys, the value is the decrypted key's
        /// format (i.e., the 'encrypted-value-format' conveys the
        /// encrypted key's format).
        #[serde(rename = "private-key-format")]
        #[serde(default)]
        #[serde(skip_serializing_if = "Option::is_none")]
        pub private_key_format: Option<crypto_types::PrivateKeyFormat>,
        /// The value of the binary key.  The key's value is
        /// interpreted by the 'private-key-format' field.
        #[serde(rename = "cleartext-private-key")]
        #[serde(default)]
        #[serde(skip_serializing_if = "Option::is_none")]
        pub cleartext_private_key: Option<tacacsrs_secrets::SecretBytes>,
        /// The binary certificate data for this certificate.
        #[serde(rename = "cert-data")]
        #[serde(with = "crate::serde_helpers::base64_binary::option_bytes")]
        #[serde(default)]
        #[serde(skip_serializing_if = "Option::is_none")]
        pub cert_data: Option<Vec<u8>>,
        /// DER-encoded intermediate certificates in issuer order, starting
        /// with the issuer of cert-data. Each entry contains one X.509
        /// certificate. Do not include the leaf or a self-signed root.
        #[serde(rename = "tacacsrs:intermediate-certificate")]
        #[serde(with = "crate::serde_helpers::base64_binary::vec_bytes")]
        #[serde(default)]
        #[serde(skip_serializing_if = "Vec::is_empty")]
        pub intermediate_certificate: Vec<Vec<u8>>,
    }

    /// Choice constraints for [`EndEntityCertWithKeyInlineDefinition`].
    impl EndEntityCertWithKeyInlineDefinition {
        /// YANG choice `private-key-type` (mandatory).
        ///
        /// Each inner slice is one case; at most one case may have fields set.
        pub const CHOICE_PRIVATE_KEY_TYPE: &[(&str, &[&str])] = &[
            ("cleartext-private-key", &["cleartext-private-key"]),
        ];
        pub const CHOICE_PRIVATE_KEY_TYPE_MANDATORY: bool = true;
        pub const CHOICE_PRIVATE_KEY_TYPE_PATH: &str = "private-key-type";
        pub const CHOICE_PRIVATE_KEY_TYPE_ACTIVATION: &[(&str, &str)] = &[];
    }

    /// A reference to a specific certificate associated with
    /// an asymmetric key stored in the central keystore.
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
    #[serde(rename_all = "kebab-case")]
    pub struct EndEntityCertWithKeyCentralKeystoreReference {
        /// A reference to an asymmetric key in the keystore.
        #[serde(rename = "asymmetric-key")]
        #[serde(default)]
        #[serde(skip_serializing_if = "Option::is_none")]
        pub asymmetric_key: Option<String>,
        /// A reference to a specific certificate of the
        /// asymmetric key in the keystore.
        #[serde(default)]
        #[serde(skip_serializing_if = "Option::is_none")]
        pub certificate: Option<String>,
    }

    /// A container to hold the local key definition.
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
    #[serde(rename_all = "kebab-case")]
    pub struct SymmetricKeyInlineDefinition {
        /// Identifies the symmetric key's format.  Implementations
        /// SHOULD ensure that the incoming symmetric key value is
        /// encoded in the specified format.
        ///
        /// For encrypted keys, the value is the decrypted key's
        /// format (i.e., the 'encrypted-value-format' conveys the
        /// encrypted key's format).
        #[serde(rename = "key-format")]
        #[serde(default)]
        #[serde(skip_serializing_if = "Option::is_none")]
        pub key_format: Option<crypto_types::SymmetricKeyFormat>,
        /// The binary value of the key.  The interpretation of
        /// the value is defined by the 'key-format' field.
        #[serde(rename = "cleartext-symmetric-key")]
        #[serde(default)]
        #[serde(skip_serializing_if = "Option::is_none")]
        pub cleartext_symmetric_key: Option<tacacsrs_secrets::SecretBytes>,
    }

    /// Choice constraints for [`SymmetricKeyInlineDefinition`].
    impl SymmetricKeyInlineDefinition {
        /// YANG choice `key-type` (mandatory).
        ///
        /// Each inner slice is one case; at most one case may have fields set.
        pub const CHOICE_KEY_TYPE: &[(&str, &[&str])] = &[
            ("cleartext-symmetric-key", &["cleartext-symmetric-key"]),
        ];
        pub const CHOICE_KEY_TYPE_MANDATORY: bool = true;
        pub const CHOICE_KEY_TYPE_PATH: &str = "key-type";
        pub const CHOICE_KEY_TYPE_ACTIVATION: &[(&str, &str)] = &[];
    }

}

/// Types from `ietf-crypto-types`.
pub mod crypto_types {
    /// Valid identities derived from `ietf-crypto-types:public-key-format`.
    /// Base key-format identity for public keys.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    #[allow(clippy::doc_markdown)]
    pub enum PublicKeyFormat {
        /// Indicates that the public key value is a Secure Shell (SSH)
        /// public key, as specified in RFC 4253, Section 6.6, i.e.:
        ///
        /// string    certificate or public key format
        /// identifier
        /// byte[n]   key/certificate data.
        SshPublicKeyFormat,
        /// Indicates that the public key value is a SubjectPublicKeyInfo
        /// structure, as described in RFC 5280, encoded using ASN.1
        /// distinguished encoding rules (DER), as specified in
        /// ITU-T X.690.
        SubjectPublicKeyInfoFormat,
    }

    impl PublicKeyFormat {
        /// All valid identities for this base.
        pub const ALL: &[Self] = &[
            Self::SshPublicKeyFormat,
            Self::SubjectPublicKeyInfoFormat,
        ];

        /// RFC 7951 JSON string values accepted for this identity.
        pub const ALLOWED_VALUES: &[&str] = &[
            "ietf-crypto-types:ssh-public-key-format",
            "ietf-crypto-types:subject-public-key-info-format",
        ];

        /// Returns the RFC 7951 module-qualified JSON string.
        #[must_use]
        pub fn as_rfc7951_str(&self) -> &'static str {
            match self {
                Self::SshPublicKeyFormat => "ietf-crypto-types:ssh-public-key-format",
                Self::SubjectPublicKeyInfoFormat => "ietf-crypto-types:subject-public-key-info-format",
            }
        }

        /// Parses an RFC 7951 module-qualified string into this identity.
        #[must_use]
        pub fn from_rfc7951_str(s: &str) -> Option<Self> {
            match s {
                "ietf-crypto-types:ssh-public-key-format" => Some(Self::SshPublicKeyFormat),
                "ietf-crypto-types:subject-public-key-info-format" => Some(Self::SubjectPublicKeyInfoFormat),
                _ => None,
            }
        }

        /// Checks whether the given string is a valid RFC 7951 value for this identity.
        #[must_use]
        pub fn is_valid(s: &str) -> bool {
            Self::from_rfc7951_str(s).is_some()
        }
    }

    impl<'de> serde::Deserialize<'de> for PublicKeyFormat {
        fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
        where
            D: serde::Deserializer<'de>,
        {
            let s = <String as serde::Deserialize>::deserialize(deserializer)?;
            Self::from_rfc7951_str(&s).ok_or_else(|| {
                serde::de::Error::unknown_variant(&s, Self::ALLOWED_VALUES)
            })
        }
    }

    impl serde::Serialize for PublicKeyFormat {
        fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
        where
            S: serde::Serializer,
        {
            serializer.serialize_str(self.as_rfc7951_str())
        }
    }

    /// Valid identities derived from `ietf-crypto-types:private-key-format`.
    /// Base key-format identity for private keys.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    #[allow(clippy::doc_markdown)]
    pub enum PrivateKeyFormat {
        /// Indicates that the private key value is encoded as
        /// an RSAPrivateKey (from RFC 8017), encoded using ASN.1
        /// distinguished encoding rules (DER), as specified in
        /// ITU-T X.690.
        RsaPrivateKeyFormat,
        /// Indicates that the private key value is encoded as
        /// an ECPrivateKey (from RFC 5915), encoded using ASN.1
        /// distinguished encoding rules (DER), as specified in
        /// ITU-T X.690.
        EcPrivateKeyFormat,
        /// Indicates that the private key value is a
        /// Cryptographic Message Syntax (CMS) OneAsymmetricKey
        /// structure, as defined in RFC 5958, encoded using
        /// ASN.1 distinguished encoding rules (DER), as
        /// specified in ITU-T X.690.
        /// Requires YANG features: one-asymmetric-key-format
        OneAsymmetricKeyFormat,
    }

    impl PrivateKeyFormat {
        /// All valid identities for this base.
        pub const ALL: &[Self] = &[
            Self::RsaPrivateKeyFormat,
            Self::EcPrivateKeyFormat,
            Self::OneAsymmetricKeyFormat,
        ];

        /// RFC 7951 JSON string values accepted for this identity.
        pub const ALLOWED_VALUES: &[&str] = &[
            "ietf-crypto-types:rsa-private-key-format",
            "ietf-crypto-types:ec-private-key-format",
            "ietf-crypto-types:one-asymmetric-key-format",
        ];

        /// Returns the RFC 7951 module-qualified JSON string.
        #[must_use]
        pub fn as_rfc7951_str(&self) -> &'static str {
            match self {
                Self::RsaPrivateKeyFormat => "ietf-crypto-types:rsa-private-key-format",
                Self::EcPrivateKeyFormat => "ietf-crypto-types:ec-private-key-format",
                Self::OneAsymmetricKeyFormat => "ietf-crypto-types:one-asymmetric-key-format",
            }
        }

        /// Parses an RFC 7951 module-qualified string into this identity.
        #[must_use]
        pub fn from_rfc7951_str(s: &str) -> Option<Self> {
            match s {
                "ietf-crypto-types:rsa-private-key-format" => Some(Self::RsaPrivateKeyFormat),
                "ietf-crypto-types:ec-private-key-format" => Some(Self::EcPrivateKeyFormat),
                "ietf-crypto-types:one-asymmetric-key-format" => Some(Self::OneAsymmetricKeyFormat),
                _ => None,
            }
        }

        /// Checks whether the given string is a valid RFC 7951 value for this identity.
        #[must_use]
        pub fn is_valid(s: &str) -> bool {
            Self::from_rfc7951_str(s).is_some()
        }
    }

    impl<'de> serde::Deserialize<'de> for PrivateKeyFormat {
        fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
        where
            D: serde::Deserializer<'de>,
        {
            let s = <String as serde::Deserialize>::deserialize(deserializer)?;
            Self::from_rfc7951_str(&s).ok_or_else(|| {
                serde::de::Error::unknown_variant(&s, Self::ALLOWED_VALUES)
            })
        }
    }

    impl serde::Serialize for PrivateKeyFormat {
        fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
        where
            S: serde::Serializer,
        {
            serializer.serialize_str(self.as_rfc7951_str())
        }
    }

    /// Valid identities derived from `ietf-crypto-types:symmetric-key-format`.
    /// Base key-format identity for symmetric keys.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    #[allow(clippy::doc_markdown)]
    pub enum SymmetricKeyFormat {
        /// Indicates that the key is encoded as a raw octet string.
        /// The length of the octet string MUST be appropriate for
        /// the associated algorithm's block size.
        ///
        /// The identity of the associated algorithm is outside the
        /// scope of this specification.  This is also true when
        /// the octet string has been encrypted.
        OctetStringKeyFormat,
        /// Indicates that the private key value is a CMS
        /// OneSymmetricKey structure, as defined in RFC 6031,
        /// encoded using ASN.1 distinguished encoding rules
        /// (DER), as specified in ITU-T X.690.
        /// Requires YANG features: one-symmetric-key-format
        OneSymmetricKeyFormat,
    }

    impl SymmetricKeyFormat {
        /// All valid identities for this base.
        pub const ALL: &[Self] = &[
            Self::OctetStringKeyFormat,
            Self::OneSymmetricKeyFormat,
        ];

        /// RFC 7951 JSON string values accepted for this identity.
        pub const ALLOWED_VALUES: &[&str] = &[
            "ietf-crypto-types:octet-string-key-format",
            "ietf-crypto-types:one-symmetric-key-format",
        ];

        /// Returns the RFC 7951 module-qualified JSON string.
        #[must_use]
        pub fn as_rfc7951_str(&self) -> &'static str {
            match self {
                Self::OctetStringKeyFormat => "ietf-crypto-types:octet-string-key-format",
                Self::OneSymmetricKeyFormat => "ietf-crypto-types:one-symmetric-key-format",
            }
        }

        /// Parses an RFC 7951 module-qualified string into this identity.
        #[must_use]
        pub fn from_rfc7951_str(s: &str) -> Option<Self> {
            match s {
                "ietf-crypto-types:octet-string-key-format" => Some(Self::OctetStringKeyFormat),
                "ietf-crypto-types:one-symmetric-key-format" => Some(Self::OneSymmetricKeyFormat),
                _ => None,
            }
        }

        /// Checks whether the given string is a valid RFC 7951 value for this identity.
        #[must_use]
        pub fn is_valid(s: &str) -> bool {
            Self::from_rfc7951_str(s).is_some()
        }
    }

    impl<'de> serde::Deserialize<'de> for SymmetricKeyFormat {
        fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
        where
            D: serde::Deserializer<'de>,
        {
            let s = <String as serde::Deserialize>::deserialize(deserializer)?;
            Self::from_rfc7951_str(&s).ok_or_else(|| {
                serde::de::Error::unknown_variant(&s, Self::ALLOWED_VALUES)
            })
        }
    }

    impl serde::Serialize for SymmetricKeyFormat {
        fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
        where
            S: serde::Serializer,
        {
            serializer.serialize_str(self.as_rfc7951_str())
        }
    }

}

/// Types from `tacacsrs`.
pub mod tacacsrs {
    use serde::{Deserialize, Serialize};

    pub type DistributionPointPattern = String;

    /// TLS 1.3 supported groups that tacacs-rs may use for
    /// psk_dhe_ke ClientHello key share generation.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum PskDheKeSupportedGroup {
        /// X25519 elliptic curve group.
        X25519,
        /// NIST P-256 elliptic curve group.
        Secp256r1,
        /// NIST P-384 elliptic curve group.
        Secp384r1,
        /// NIST P-521 elliptic curve group.
        Secp521r1,
        /// Finite field Diffie-Hellman group ffdhe2048.
        Ffdhe2048,
        /// Finite field Diffie-Hellman group ffdhe3072.
        Ffdhe3072,
        /// Finite field Diffie-Hellman group ffdhe4096.
        Ffdhe4096,
        /// Finite field Diffie-Hellman group ffdhe6144.
        Ffdhe6144,
        /// Finite field Diffie-Hellman group ffdhe8192.
        Ffdhe8192,
    }

    impl PskDheKeSupportedGroup {
        /// All valid values for this YANG enumeration.
        pub const ALL: &[Self] = &[
            Self::X25519,
            Self::Secp256r1,
            Self::Secp384r1,
            Self::Secp521r1,
            Self::Ffdhe2048,
            Self::Ffdhe3072,
            Self::Ffdhe4096,
            Self::Ffdhe6144,
            Self::Ffdhe8192,
        ];

        /// RFC 7951 JSON string values accepted for this YANG enumeration.
        pub const ALLOWED_VALUES: &[&str] = &[
            "x25519",
            "secp256r1",
            "secp384r1",
            "secp521r1",
            "ffdhe2048",
            "ffdhe3072",
            "ffdhe4096",
            "ffdhe6144",
            "ffdhe8192",
        ];

        /// Returns the RFC 7951 JSON string.
        #[must_use]
        pub fn as_rfc7951_str(&self) -> &'static str {
            match self {
                Self::X25519 => "x25519",
                Self::Secp256r1 => "secp256r1",
                Self::Secp384r1 => "secp384r1",
                Self::Secp521r1 => "secp521r1",
                Self::Ffdhe2048 => "ffdhe2048",
                Self::Ffdhe3072 => "ffdhe3072",
                Self::Ffdhe4096 => "ffdhe4096",
                Self::Ffdhe6144 => "ffdhe6144",
                Self::Ffdhe8192 => "ffdhe8192",
            }
        }

        /// Parses an RFC 7951 string into this YANG enumeration.
        #[must_use]
        pub fn from_rfc7951_str(s: &str) -> Option<Self> {
            match s {
                "x25519" => Some(Self::X25519),
                "secp256r1" => Some(Self::Secp256r1),
                "secp384r1" => Some(Self::Secp384r1),
                "secp521r1" => Some(Self::Secp521r1),
                "ffdhe2048" => Some(Self::Ffdhe2048),
                "ffdhe3072" => Some(Self::Ffdhe3072),
                "ffdhe4096" => Some(Self::Ffdhe4096),
                "ffdhe6144" => Some(Self::Ffdhe6144),
                "ffdhe8192" => Some(Self::Ffdhe8192),
                _ => None,
            }
        }

        /// Checks whether the given string is a valid RFC 7951 value.
        #[must_use]
        pub fn is_valid(s: &str) -> bool {
            Self::from_rfc7951_str(s).is_some()
        }
    }

    impl<'de> serde::Deserialize<'de> for PskDheKeSupportedGroup {
        fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
        where
            D: serde::Deserializer<'de>,
        {
            let s = <String as serde::Deserialize>::deserialize(deserializer)?;
            Self::from_rfc7951_str(&s)
                .ok_or_else(|| serde::de::Error::unknown_variant(&s, Self::ALLOWED_VALUES))
        }
    }

    impl serde::Serialize for PskDheKeSupportedGroup {
        fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
        where
            S: serde::Serializer,
        {
            serializer.serialize_str(self.as_rfc7951_str())
        }
    }

    /// Failure policy for source, egress, and VRF constraints.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum BindingPolicy {
        /// Warn and retry without unavailable local constraints.
        /// Only local resource, capability, and route errors permit fallback.
        /// TLS verification and remote connection errors never permit fallback.
        BestEffort,
        /// Fail the connection when a requested local constraint is unavailable.
        Strict,
    }

    impl BindingPolicy {
        /// All valid values for this YANG enumeration.
        pub const ALL: &[Self] = &[
            Self::BestEffort,
            Self::Strict,
        ];

        /// RFC 7951 JSON string values accepted for this YANG enumeration.
        pub const ALLOWED_VALUES: &[&str] = &[
            "best-effort",
            "strict",
        ];

        /// Returns the RFC 7951 JSON string.
        #[must_use]
        pub fn as_rfc7951_str(&self) -> &'static str {
            match self {
                Self::BestEffort => "best-effort",
                Self::Strict => "strict",
            }
        }

        /// Parses an RFC 7951 string into this YANG enumeration.
        #[must_use]
        pub fn from_rfc7951_str(s: &str) -> Option<Self> {
            match s {
                "best-effort" => Some(Self::BestEffort),
                "strict" => Some(Self::Strict),
                _ => None,
            }
        }

        /// Checks whether the given string is a valid RFC 7951 value.
        #[must_use]
        pub fn is_valid(s: &str) -> bool {
            Self::from_rfc7951_str(s).is_some()
        }
    }

    impl<'de> serde::Deserialize<'de> for BindingPolicy {
        fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
        where
            D: serde::Deserializer<'de>,
        {
            let s = <String as serde::Deserialize>::deserialize(deserializer)?;
            Self::from_rfc7951_str(&s)
                .ok_or_else(|| serde::de::Error::unknown_variant(&s, Self::ALLOWED_VALUES))
        }
    }

    impl serde::Serialize for BindingPolicy {
        fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
        where
            S: serde::Serializer,
        {
            serializer.serialize_str(self.as_rfc7951_str())
        }
    }

    /// How the pool selects a socket for a new session.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum ConnectionSelectionMode {
        /// Prefer faster sockets with available packing headroom.
        LatencyPreferred,
        /// Select the socket with the least committed work and rotate ties.
        LeastOutstanding,
    }

    impl ConnectionSelectionMode {
        /// All valid values for this YANG enumeration.
        pub const ALL: &[Self] = &[
            Self::LatencyPreferred,
            Self::LeastOutstanding,
        ];

        /// RFC 7951 JSON string values accepted for this YANG enumeration.
        pub const ALLOWED_VALUES: &[&str] = &[
            "latency-preferred",
            "least-outstanding",
        ];

        /// Returns the RFC 7951 JSON string.
        #[must_use]
        pub fn as_rfc7951_str(&self) -> &'static str {
            match self {
                Self::LatencyPreferred => "latency-preferred",
                Self::LeastOutstanding => "least-outstanding",
            }
        }

        /// Parses an RFC 7951 string into this YANG enumeration.
        #[must_use]
        pub fn from_rfc7951_str(s: &str) -> Option<Self> {
            match s {
                "latency-preferred" => Some(Self::LatencyPreferred),
                "least-outstanding" => Some(Self::LeastOutstanding),
                _ => None,
            }
        }

        /// Checks whether the given string is a valid RFC 7951 value.
        #[must_use]
        pub fn is_valid(s: &str) -> bool {
            Self::from_rfc7951_str(s).is_some()
        }
    }

    impl<'de> serde::Deserialize<'de> for ConnectionSelectionMode {
        fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
        where
            D: serde::Deserializer<'de>,
        {
            let s = <String as serde::Deserialize>::deserialize(deserializer)?;
            Self::from_rfc7951_str(&s)
                .ok_or_else(|| serde::de::Error::unknown_variant(&s, Self::ALLOWED_VALUES))
        }
    }

    impl serde::Serialize for ConnectionSelectionMode {
        fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
        where
            S: serde::Serializer,
        {
            serializer.serialize_str(self.as_rfc7951_str())
        }
    }

    /// Per-connection upstream in-flight window control mode.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum CongestionControlMode {
        /// Adjust the window using reply delay and delivery, briefly reducing
        /// occupancy when a low-load timing sample is needed.
        ActiveProbing,
        /// Use the full configured per-connection new-session window without
        /// dynamic queueing-delay clamping.
        Fixed,
        /// Adjust the window from normal replies without low-load probes.
        Passive,
    }

    impl CongestionControlMode {
        /// All valid values for this YANG enumeration.
        pub const ALL: &[Self] = &[
            Self::ActiveProbing,
            Self::Fixed,
            Self::Passive,
        ];

        /// RFC 7951 JSON string values accepted for this YANG enumeration.
        pub const ALLOWED_VALUES: &[&str] = &[
            "active-probing",
            "fixed",
            "passive",
        ];

        /// Returns the RFC 7951 JSON string.
        #[must_use]
        pub fn as_rfc7951_str(&self) -> &'static str {
            match self {
                Self::ActiveProbing => "active-probing",
                Self::Fixed => "fixed",
                Self::Passive => "passive",
            }
        }

        /// Parses an RFC 7951 string into this YANG enumeration.
        #[must_use]
        pub fn from_rfc7951_str(s: &str) -> Option<Self> {
            match s {
                "active-probing" => Some(Self::ActiveProbing),
                "fixed" => Some(Self::Fixed),
                "passive" => Some(Self::Passive),
                _ => None,
            }
        }

        /// Checks whether the given string is a valid RFC 7951 value.
        #[must_use]
        pub fn is_valid(s: &str) -> bool {
            Self::from_rfc7951_str(s).is_some()
        }
    }

    impl<'de> serde::Deserialize<'de> for CongestionControlMode {
        fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
        where
            D: serde::Deserializer<'de>,
        {
            let s = <String as serde::Deserialize>::deserialize(deserializer)?;
            Self::from_rfc7951_str(&s)
                .ok_or_else(|| serde::de::Error::unknown_variant(&s, Self::ALLOWED_VALUES))
        }
    }

    impl serde::Serialize for CongestionControlMode {
        fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
        where
            S: serde::Serializer,
        {
            serializer.serialize_str(self.as_rfc7951_str())
        }
    }

    /// Revocation enforcement policy.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Enforcement {
        /// Do not check revocation.
        Disabled,
        /// Reject the server unless fresh CRL evidence shows that
        /// no certificate in the path is revoked.
        HardFail,
        /// As hard-fail, but accept a previously validated CRL for
        /// soft-fail-grace-seconds after its nextUpdate when a fresh
        /// CRL cannot be obtained.
        SoftFail,
        /// Reject a certificate that a CRL lists. Accept the server
        /// and log a warning when CRL evidence is unavailable.
        WarnOnly,
    }

    impl Enforcement {
        /// All valid values for this YANG enumeration.
        pub const ALL: &[Self] = &[
            Self::Disabled,
            Self::HardFail,
            Self::SoftFail,
            Self::WarnOnly,
        ];

        /// RFC 7951 JSON string values accepted for this YANG enumeration.
        pub const ALLOWED_VALUES: &[&str] = &[
            "disabled",
            "hard-fail",
            "soft-fail",
            "warn-only",
        ];

        /// Returns the RFC 7951 JSON string.
        #[must_use]
        pub fn as_rfc7951_str(&self) -> &'static str {
            match self {
                Self::Disabled => "disabled",
                Self::HardFail => "hard-fail",
                Self::SoftFail => "soft-fail",
                Self::WarnOnly => "warn-only",
            }
        }

        /// Parses an RFC 7951 string into this YANG enumeration.
        #[must_use]
        pub fn from_rfc7951_str(s: &str) -> Option<Self> {
            match s {
                "disabled" => Some(Self::Disabled),
                "hard-fail" => Some(Self::HardFail),
                "soft-fail" => Some(Self::SoftFail),
                "warn-only" => Some(Self::WarnOnly),
                _ => None,
            }
        }

        /// Checks whether the given string is a valid RFC 7951 value.
        #[must_use]
        pub fn is_valid(s: &str) -> bool {
            Self::from_rfc7951_str(s).is_some()
        }
    }

    impl<'de> serde::Deserialize<'de> for Enforcement {
        fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
        where
            D: serde::Deserializer<'de>,
        {
            let s = <String as serde::Deserialize>::deserialize(deserializer)?;
            Self::from_rfc7951_str(&s)
                .ok_or_else(|| serde::de::Error::unknown_variant(&s, Self::ALLOWED_VALUES))
        }
    }

    impl serde::Serialize for Enforcement {
        fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
        where
            S: serde::Serializer,
        {
            serializer.serialize_str(self.as_rfc7951_str())
        }
    }

    /// Policy for a validated ERROR reply. Both strategies permit rescheduling
    /// a proven-unsent initial request and stop when delivery is uncertain.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum FailoverStrategy {
        /// Return a valid ERROR without retrying or changing preference solely
        /// because of that reply. Proven-unsent initial requests can be rescheduled.
        DeferredFailover,
        /// Try the next eligible server during the current request when replay is safe.
        OrderedSafeRetry,
    }

    impl FailoverStrategy {
        /// All valid values for this YANG enumeration.
        pub const ALL: &[Self] = &[
            Self::DeferredFailover,
            Self::OrderedSafeRetry,
        ];

        /// RFC 7951 JSON string values accepted for this YANG enumeration.
        pub const ALLOWED_VALUES: &[&str] = &[
            "deferred-failover",
            "ordered-safe-retry",
        ];

        /// Returns the RFC 7951 JSON string.
        #[must_use]
        pub fn as_rfc7951_str(&self) -> &'static str {
            match self {
                Self::DeferredFailover => "deferred-failover",
                Self::OrderedSafeRetry => "ordered-safe-retry",
            }
        }

        /// Parses an RFC 7951 string into this YANG enumeration.
        #[must_use]
        pub fn from_rfc7951_str(s: &str) -> Option<Self> {
            match s {
                "deferred-failover" => Some(Self::DeferredFailover),
                "ordered-safe-retry" => Some(Self::OrderedSafeRetry),
                _ => None,
            }
        }

        /// Checks whether the given string is a valid RFC 7951 value.
        #[must_use]
        pub fn is_valid(s: &str) -> bool {
            Self::from_rfc7951_str(s).is_some()
        }
    }

    impl<'de> serde::Deserialize<'de> for FailoverStrategy {
        fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
        where
            D: serde::Deserializer<'de>,
        {
            let s = <String as serde::Deserialize>::deserialize(deserializer)?;
            Self::from_rfc7951_str(&s)
                .ok_or_else(|| serde::de::Error::unknown_variant(&s, Self::ALLOWED_VALUES))
        }
    }

    impl serde::Serialize for FailoverStrategy {
        fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
        where
            S: serde::Serializer,
        {
            serializer.serialize_str(self.as_rfc7951_str())
        }
    }

    /// Optional readiness and capability-discovery probe run when opening an
    /// upstream client.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum ConnectPreflight {
        /// Open upstream transports on first use and negotiate single-connection
        /// capability on the first real reply.
        Disabled,
        /// Send an RFC 8907 accounting WATCHDOG probe when creating an
        /// accounting-capable upstream client. Any valid accounting reply packet
        /// proves transport reachability and latches single-connection capability
        /// before user traffic runs.
        AccountingWatchdog,
    }

    impl ConnectPreflight {
        /// All valid values for this YANG enumeration.
        pub const ALL: &[Self] = &[
            Self::Disabled,
            Self::AccountingWatchdog,
        ];

        /// RFC 7951 JSON string values accepted for this YANG enumeration.
        pub const ALLOWED_VALUES: &[&str] = &[
            "disabled",
            "accounting-watchdog",
        ];

        /// Returns the RFC 7951 JSON string.
        #[must_use]
        pub fn as_rfc7951_str(&self) -> &'static str {
            match self {
                Self::Disabled => "disabled",
                Self::AccountingWatchdog => "accounting-watchdog",
            }
        }

        /// Parses an RFC 7951 string into this YANG enumeration.
        #[must_use]
        pub fn from_rfc7951_str(s: &str) -> Option<Self> {
            match s {
                "disabled" => Some(Self::Disabled),
                "accounting-watchdog" => Some(Self::AccountingWatchdog),
                _ => None,
            }
        }

        /// Checks whether the given string is a valid RFC 7951 value.
        #[must_use]
        pub fn is_valid(s: &str) -> bool {
            Self::from_rfc7951_str(s).is_some()
        }
    }

    impl<'de> serde::Deserialize<'de> for ConnectPreflight {
        fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
        where
            D: serde::Deserializer<'de>,
        {
            let s = <String as serde::Deserialize>::deserialize(deserializer)?;
            Self::from_rfc7951_str(&s)
                .ok_or_else(|| serde::de::Error::unknown_variant(&s, Self::ALLOWED_VALUES))
        }
    }

    impl serde::Serialize for ConnectPreflight {
        fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
        where
            S: serde::Serializer,
        {
            serializer.serialize_str(self.as_rfc7951_str())
        }
    }

    /// Authoritative source of downstream proxy obfuscation credentials.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum ProxyCredentialSource {
        /// Require unobfuscated downstream packets.
        Unobfuscated,
        /// Use the configured proxy shared secret.
        Inline,
        /// Use the highest-priority upstream row matching the local proxy endpoint.
        /// A missing row or missing secret rejects the candidate configuration.
        LocalProxyRow,
    }

    impl ProxyCredentialSource {
        /// All valid values for this YANG enumeration.
        pub const ALL: &[Self] = &[
            Self::Unobfuscated,
            Self::Inline,
            Self::LocalProxyRow,
        ];

        /// RFC 7951 JSON string values accepted for this YANG enumeration.
        pub const ALLOWED_VALUES: &[&str] = &[
            "unobfuscated",
            "inline",
            "local-proxy-row",
        ];

        /// Returns the RFC 7951 JSON string.
        #[must_use]
        pub fn as_rfc7951_str(&self) -> &'static str {
            match self {
                Self::Unobfuscated => "unobfuscated",
                Self::Inline => "inline",
                Self::LocalProxyRow => "local-proxy-row",
            }
        }

        /// Parses an RFC 7951 string into this YANG enumeration.
        #[must_use]
        pub fn from_rfc7951_str(s: &str) -> Option<Self> {
            match s {
                "unobfuscated" => Some(Self::Unobfuscated),
                "inline" => Some(Self::Inline),
                "local-proxy-row" => Some(Self::LocalProxyRow),
                _ => None,
            }
        }

        /// Checks whether the given string is a valid RFC 7951 value.
        #[must_use]
        pub fn is_valid(s: &str) -> bool {
            Self::from_rfc7951_str(s).is_some()
        }
    }

    impl<'de> serde::Deserialize<'de> for ProxyCredentialSource {
        fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
        where
            D: serde::Deserializer<'de>,
        {
            let s = <String as serde::Deserialize>::deserialize(deserializer)?;
            Self::from_rfc7951_str(&s)
                .ok_or_else(|| serde::de::Error::unknown_variant(&s, Self::ALLOWED_VALUES))
        }
    }

    impl serde::Serialize for ProxyCredentialSource {
        fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
        where
            S: serde::Serializer,
        {
            serializer.serialize_str(self.as_rfc7951_str())
        }
    }

    /// Failure policy for source, egress, and VRF constraints.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum BindingPolicy2 {
        /// Warn and retry without unavailable local constraints.
        /// Only local resource, capability, and route errors permit fallback.
        /// TLS verification and remote connection errors never permit fallback.
        BestEffort,
        /// Fail the connection when a requested local constraint is unavailable.
        Strict,
    }

    impl BindingPolicy2 {
        /// All valid values for this YANG enumeration.
        pub const ALL: &[Self] = &[
            Self::BestEffort,
            Self::Strict,
        ];

        /// RFC 7951 JSON string values accepted for this YANG enumeration.
        pub const ALLOWED_VALUES: &[&str] = &[
            "best-effort",
            "strict",
        ];

        /// Returns the RFC 7951 JSON string.
        #[must_use]
        pub fn as_rfc7951_str(&self) -> &'static str {
            match self {
                Self::BestEffort => "best-effort",
                Self::Strict => "strict",
            }
        }

        /// Parses an RFC 7951 string into this YANG enumeration.
        #[must_use]
        pub fn from_rfc7951_str(s: &str) -> Option<Self> {
            match s {
                "best-effort" => Some(Self::BestEffort),
                "strict" => Some(Self::Strict),
                _ => None,
            }
        }

        /// Checks whether the given string is a valid RFC 7951 value.
        #[must_use]
        pub fn is_valid(s: &str) -> bool {
            Self::from_rfc7951_str(s).is_some()
        }
    }

    impl<'de> serde::Deserialize<'de> for BindingPolicy2 {
        fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
        where
            D: serde::Deserializer<'de>,
        {
            let s = <String as serde::Deserialize>::deserialize(deserializer)?;
            Self::from_rfc7951_str(&s)
                .ok_or_else(|| serde::de::Error::unknown_variant(&s, Self::ALLOWED_VALUES))
        }
    }

    impl serde::Serialize for BindingPolicy2 {
        fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
        where
            S: serde::Serializer,
        {
            serializer.serialize_str(self.as_rfc7951_str())
        }
    }

    fn default_certificate_revocation_enforcement() -> Enforcement { Enforcement::Disabled }
    fn default_certificate_revocation_soft_fail_grace_seconds() -> u32 { 86400 }
    fn default_certificate_revocation_allow_private_addresses() -> bool { true }
    fn default_certificate_revocation_fetch_timeout_seconds() -> u16 { 5 }
    fn default_certificate_revocation_max_crl_bytes() -> u32 { 16777216 }

    /// An issuing authority can revoke a certificate before its validity
    /// period ends. When revocation checking is enabled, the agent checks
    /// the server's certificate path against certificate revocation lists
    /// (CRLs) during the TLS handshake. The same policy applies to all
    /// certificate-based upstreams. An external pre-shared key connection
    /// has no server certificate to check.
    ///
    /// The allowed distribution points limit where the agent can fetch
    /// CRLs. Prefetching a specific allowed URL can populate the cache
    /// before the first handshake. An allowed URL alone provides no
    /// evidence about a certificate: the agent still needs a validated
    /// CRL from the appropriate issuer.
    ///
    /// Enforcement determines how the agent handles missing or stale
    /// evidence. For example, soft-fail can use a previously validated
    /// CRL during its grace period, but cannot help a new installation
    /// that has never obtained that CRL. The host must provide a verifier
    /// when enforcement is enabled. A CRL refresh or expiry does not
    /// terminate an established connection.
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(rename_all = "kebab-case")]
    pub struct CertificateRevocation {
        /// Revocation enforcement policy.
        #[serde(default = "default_certificate_revocation_enforcement")]
        pub enforcement: Enforcement,
        /// Time after a CRL's original nextUpdate during which soft-fail
        /// still accepts that CRL. The grace never excuses a listed
        /// certificate or an invalid CRL.
        #[serde(rename = "soft-fail-grace-seconds")]
        #[serde(default = "default_certificate_revocation_soft_fail_grace_seconds")]
        pub soft_fail_grace_seconds: u32,
        /// URL patterns that the agent may fetch CRLs from. A distribution
        /// point that matches no pattern is not fetched. LDAP distribution
        /// points are always ignored.
        #[serde(rename = "allowed-distribution-point")]
        #[serde(default)]
        #[serde(skip_serializing_if = "Vec::is_empty")]
        pub allowed_distribution_point: Vec<String>,
        /// Exact CRL URLs that the agent fetches at startup and keeps
        /// fresh. Each URL must match an allowed distribution point.
        /// A prefetched CRL is used only for a certificate whose
        /// distribution points reference it.
        #[serde(rename = "prefetch-distribution-point")]
        #[serde(default)]
        #[serde(skip_serializing_if = "Vec::is_empty")]
        pub prefetch_distribution_point: Vec<String>,
        /// Allow CRL fetches to private (RFC 1918 and unique local)
        /// addresses. Loopback, link-local, unspecified, and multicast
        /// addresses are always rejected.
        #[serde(rename = "allow-private-addresses")]
        #[serde(default = "default_certificate_revocation_allow_private_addresses")]
        pub allow_private_addresses: bool,
        /// Maximum time for one CRL fetch, including DNS, connect, and
        /// the complete body. A request deadline can shorten it.
        #[serde(rename = "fetch-timeout-seconds")]
        #[serde(default = "default_certificate_revocation_fetch_timeout_seconds")]
        pub fetch_timeout_seconds: u16,
        /// Maximum size of one fetched CRL.
        #[serde(rename = "max-crl-bytes")]
        #[serde(default = "default_certificate_revocation_max_crl_bytes")]
        pub max_crl_bytes: u32,
        /// Absolute directory for a persistent CRL cache. When present,
        /// the agent stores validated CRLs and loads them at startup, so
        /// soft-fail works after a restart while the CRL server is
        /// unreachable. Loaded CRLs are validated again before use.
        #[serde(rename = "cache-directory")]
        #[serde(default)]
        #[serde(skip_serializing_if = "Option::is_none")]
        pub cache_directory: Option<String>,
    }

    impl Default for CertificateRevocation {
        fn default() -> Self {
            Self {
                enforcement: default_certificate_revocation_enforcement(),
                soft_fail_grace_seconds: default_certificate_revocation_soft_fail_grace_seconds(),
                allowed_distribution_point: Vec::new(),
                prefetch_distribution_point: Vec::new(),
                allow_private_addresses: default_certificate_revocation_allow_private_addresses(),
                fetch_timeout_seconds: default_certificate_revocation_fetch_timeout_seconds(),
                max_crl_bytes: default_certificate_revocation_max_crl_bytes(),
                cache_directory: None,
            }
        }
    }

    fn default_local_services_max_connections() -> u16 { 512 }
    fn default_local_services_max_client_api_streams() -> u16 { 64 }
    fn default_local_services_connection_idle_timeout_seconds() -> u32 { 300 }
    fn default_local_services_client_api_enabled() -> bool { true }
    fn default_local_services_client_api_endpoint() -> String { "/run/tacacs/tacacs.sock".to_owned() }
    fn default_local_services_unix_socket_mode() -> u16 { 432 }
    fn default_local_services_proxy_credential_source() -> ProxyCredentialSource { ProxyCredentialSource::Unobfuscated }

    /// Local applications can submit requests through the Client API
    /// over a Unix domain socket. Applications that already speak
    /// TACACS+ can instead connect to the proxy over TCP or a Unix
    /// domain socket. Enable at least one interface. If both use Unix
    /// sockets, each needs its own path.
    ///
    /// A single connection can carry several requests, so a connection
    /// limit alone does not bound the number of active operations.
    /// The Client API limits concurrent streams, and the proxy limits
    /// concurrent sessions through the runtime policy. Requests from
    /// both interfaces share the admission limits for their operation.
    ///
    /// Configure the proxy's downstream credentials to match its local
    /// clients. The agent establishes a separate connection to the
    /// selected upstream using that server's transport and credentials.
    /// Enabling TLS upstream does not change the local protocol.
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(rename_all = "kebab-case")]
    pub struct LocalServices {
        /// Maximum served connections per enabled listener.
        #[serde(rename = "max-connections")]
        #[serde(default = "default_local_services_max_connections")]
        pub max_connections: u16,
        /// Maximum concurrent HTTP/2 streams on one client API connection.
        #[serde(rename = "max-client-api-streams")]
        #[serde(default = "default_local_services_max_client_api_streams")]
        pub max_client_api_streams: u16,
        /// Maximum time a local connection can wait for work with no active
        /// proxy session, pending local reply or Client API stream. The
        /// idle timer starts on acceptance and restarts when all sessions,
        /// local writes and streams have finished.
        /// The Client API also uses this interval to bound the wait for
        /// an incomplete request body, independently of handler execution
        /// and response streaming.
        /// An authentication session waiting for client input remains active.
        /// Once a proxy frame starts, proxy-frame-read-timeout-seconds
        /// bounds its completion.
        #[serde(rename = "connection-idle-timeout-seconds")]
        #[serde(default = "default_local_services_connection_idle_timeout_seconds")]
        pub connection_idle_timeout_seconds: u32,
        /// Enables the local client API.
        #[serde(rename = "client-api-enabled")]
        #[serde(default = "default_local_services_client_api_enabled")]
        pub client_api_enabled: bool,
        /// Absolute Unix socket path for the client API.
        #[serde(rename = "client-api-endpoint")]
        #[serde(default = "default_local_services_client_api_endpoint")]
        pub client_api_endpoint: String,
        /// Enables the raw TACACS+ proxy. Without an endpoint, the proxy waits for one.
        #[serde(rename = "tacacs-proxy-enabled")]
        #[serde(default)]
        pub tacacs_proxy_enabled: bool,
        /// Absolute Unix socket path or numeric IP socket address for the proxy.
        /// IPv6 addresses use brackets. TCP port zero requests an ephemeral port.
        #[serde(rename = "tacacs-proxy-endpoint")]
        #[serde(default)]
        #[serde(skip_serializing_if = "Option::is_none")]
        pub tacacs_proxy_endpoint: Option<String>,
        /// Unix socket permission bits as a decimal integer. The default is octal 660.
        #[serde(rename = "unix-socket-mode")]
        #[serde(default = "default_local_services_unix_socket_mode")]
        pub unix_socket_mode: u16,
        /// Selects downstream credentials independently of loop prevention.
        #[serde(rename = "proxy-credential-source")]
        #[serde(default = "default_local_services_proxy_credential_source")]
        pub proxy_credential_source: ProxyCredentialSource,
        /// Downstream shared secret for the inline credential source.
        #[serde(rename = "proxy-shared-secret")]
        #[serde(default)]
        #[serde(skip_serializing_if = "Option::is_none")]
        pub proxy_shared_secret: Option<tacacsrs_secrets::SecretString>,
    }

    impl Default for LocalServices {
        fn default() -> Self {
            Self {
                max_connections: default_local_services_max_connections(),
                max_client_api_streams: default_local_services_max_client_api_streams(),
                connection_idle_timeout_seconds: default_local_services_connection_idle_timeout_seconds(),
                client_api_enabled: default_local_services_client_api_enabled(),
                client_api_endpoint: default_local_services_client_api_endpoint(),
                tacacs_proxy_enabled: Default::default(),
                tacacs_proxy_endpoint: None,
                unix_socket_mode: default_local_services_unix_socket_mode(),
                proxy_credential_source: default_local_services_proxy_credential_source(),
                proxy_shared_secret: None,
            }
        }
    }

    fn default_candidate_preparation_timeout_seconds() -> u32 { 30 }
    fn default_candidate_preparation_max_resolution_requests() -> u32 { 256 }
    fn default_candidate_preparation_max_retained_material_bytes() -> u32 { 67108864 }

    /// Before replacing the active configuration, the agent prepares
    /// a candidate. It resolves credential references and assembles
    /// the material needed to connect to the proposed servers. The
    /// preparation deadline includes time spent waiting for a
    /// preparation slot and runs through publication of the candidate.
    ///
    /// The request and byte limits bound different kinds of work.
    /// Many references to small keys can exhaust the resolution
    /// budget, while a few large certificate chains can exhaust the
    /// retained material budget. The byte limit accounts for decoded
    /// payloads and additional retained copies. It does not cap total
    /// process memory. If preparation exceeds a limit, the agent
    /// rejects the candidate as a whole.
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(rename_all = "kebab-case")]
    pub struct CandidatePreparation {
        /// Absolute preparation budget from admission to commit.
        #[serde(rename = "timeout-seconds")]
        #[serde(default = "default_candidate_preparation_timeout_seconds")]
        pub timeout_seconds: u32,
        /// Maximum resolver slot attempts without reference deduplication.
        #[serde(rename = "max-resolution-requests")]
        #[serde(default = "default_candidate_preparation_max_resolution_requests")]
        pub max_resolution_requests: u32,
        /// Maximum decoded candidate payload and additional retained payload copies.
        #[serde(rename = "max-retained-material-bytes")]
        #[serde(default = "default_candidate_preparation_max_retained_material_bytes")]
        pub max_retained_material_bytes: u32,
    }

    impl Default for CandidatePreparation {
        fn default() -> Self {
            Self {
                timeout_seconds: default_candidate_preparation_timeout_seconds(),
                max_resolution_requests: default_candidate_preparation_max_resolution_requests(),
                max_retained_material_bytes: default_candidate_preparation_max_retained_material_bytes(),
            }
        }
    }

    fn default_authentication_request_timeout_seconds() -> u32 { 30 }
    fn default_authentication_max_body_length() -> u32 { 4096 }
    fn default_authentication_weight() -> u16 { 4 }
    fn default_authentication_max_queued_requests() -> u32 { 256 }
    fn default_authentication_max_packets_per_second() -> u32 { 128 }
    fn default_authentication_prompt_idle_timeout_seconds() -> u32 { 120 }

    /// Authentication establishes whether a user can prove the
    /// claimed identity. A TACACS+ server can return a final result
    /// immediately or ask the client for more information. A login
    /// can therefore span several request and reply exchanges.
    ///
    /// The proxy releases upstream capacity before delivering a
    /// challenge to the client and waiting for user input.
    /// The prompt idle timeout bounds this wait. When the client
    /// responds, the continuation starts a new turn with a fresh
    /// timeout. It must obtain admission again and returns to the
    /// server handling the conversation.
    ///
    /// For example, if the server asks for a password after four
    /// seconds, the client has up to 120 seconds to respond under
    /// the default policy. The proxy then has another 30 seconds
    /// to process the response and deliver the next reply, subject
    /// to any shorter server timeout or credential expiry.
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(rename_all = "kebab-case")]
    pub struct Authentication {
        /// Maximum time for one authentication turn. The proxy starts a
        /// fresh timeout for START and each CONTINUE, from receipt of
        /// the request through delivery of the reply to the client.
        /// Admission, connection setup, retries and upstream communication
        /// share that turn's timeout. Waiting for client input between
        /// turns uses prompt-idle-timeout-seconds.
        /// Each turn uses the timeout captured at session start, even
        /// after a reload. Server timeouts and the original credential
        /// expiry can shorten the available time.
        #[serde(rename = "request-timeout-seconds")]
        #[serde(default = "default_authentication_request_timeout_seconds")]
        pub request_timeout_seconds: u32,
        /// Maximum encoded TACACS+ request body length for one operation.
        /// This limit cannot exceed the global max-packet-body-length.
        #[serde(rename = "max-body-length")]
        #[serde(default = "default_authentication_max_body_length")]
        pub max_body_length: u32,
        /// Relative share of dispatch turns when several operations have
        /// eligible requests. An operation can use spare turns when the
        /// others are idle. This weight does not reserve socket capacity.
        #[serde(default = "default_authentication_weight")]
        pub weight: u16,
        /// Maximum pending requests waiting for upstream wire dispatch for
        /// one operation, shared by client API and proxy callers.
        /// Zero permits no waiting. Ingress and rate admission overload are local.
        /// If an admitted request cannot wait for upstream capacity, it can
        /// try an untried eligible server before transmission. New requests
        /// and retries share this waiting limit.
        /// Authentication CONTINUE packets share the normal authentication
        /// queue and retain their original session. Valid ABORT packets bypass admission.
        /// Reducing this limit retains existing waiters and rejects new waiters
        /// until the pending count drops below the new limit.
        #[serde(rename = "max-queued-requests")]
        #[serde(default = "default_authentication_max_queued_requests")]
        pub max_queued_requests: u32,
        /// Maximum steady upstream request packet rate for one operation,
        /// with a one-second burst capacity.
        #[serde(rename = "max-packets-per-second")]
        #[serde(default = "default_authentication_max_packets_per_second")]
        pub max_packets_per_second: u32,
        /// Maximum idle wait for one downstream authentication CONTINUE
        /// packet after a server challenge reply.
        /// When the proxy receives the continuation, it starts a fresh
        /// turn using request-timeout-seconds.
        /// Reload does not change the prompt timeout of an existing session.
        #[serde(rename = "prompt-idle-timeout-seconds")]
        #[serde(default = "default_authentication_prompt_idle_timeout_seconds")]
        pub prompt_idle_timeout_seconds: u32,
    }

    impl Default for Authentication {
        fn default() -> Self {
            Self {
                request_timeout_seconds: default_authentication_request_timeout_seconds(),
                max_body_length: default_authentication_max_body_length(),
                weight: default_authentication_weight(),
                max_queued_requests: default_authentication_max_queued_requests(),
                max_packets_per_second: default_authentication_max_packets_per_second(),
                prompt_idle_timeout_seconds: default_authentication_prompt_idle_timeout_seconds(),
            }
        }
    }

    fn default_authorization_request_timeout_seconds() -> u32 { 30 }
    fn default_authorization_max_body_length() -> u32 { 16384 }
    fn default_authorization_weight() -> u16 { 2 }
    fn default_authorization_max_queued_requests() -> u32 { 256 }
    fn default_authorization_max_packets_per_second() -> u32 { 256 }

    /// Authorization determines whether a user may perform a requested
    /// action and which attributes apply. For example, a shell can
    /// request authorization before executing a command. The request
    /// includes the command and its arguments, so its encoded size
    /// can vary considerably between commands from the same user.
    ///
    /// The body limit applies to the complete encoded request,
    /// including the fixed fields and the argument length list.
    /// Raising this limit allows a larger total request within the
    /// packet limit, but does not increase the TACACS+ limit of
    /// 255 bytes for an individual argument. A server denial is an
    /// authorization decision and does not trigger a retry on
    /// another server.
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(rename_all = "kebab-case")]
    pub struct Authorization {
        /// Maximum time to process one request, starting before admission.
        /// Connection setup, retries and upstream communication share this timeout.
        /// Server timeouts and credential expiry can shorten the available time.
        /// Reload does not change the timeout of an existing request.
        #[serde(rename = "request-timeout-seconds")]
        #[serde(default = "default_authorization_request_timeout_seconds")]
        pub request_timeout_seconds: u32,
        /// Maximum encoded TACACS+ request body length for one operation.
        /// This limit cannot exceed the global max-packet-body-length.
        #[serde(rename = "max-body-length")]
        #[serde(default = "default_authorization_max_body_length")]
        pub max_body_length: u32,
        /// Relative share of dispatch turns when several operations have
        /// eligible requests. An operation can use spare turns when the
        /// others are idle. This weight does not reserve socket capacity.
        #[serde(default = "default_authorization_weight")]
        pub weight: u16,
        /// Maximum pending requests waiting for upstream wire dispatch for
        /// one operation, shared by client API and proxy callers.
        /// Zero permits no waiting. Ingress and rate admission overload are local.
        /// If an admitted request cannot wait for upstream capacity, it can
        /// try an untried eligible server before transmission. New requests
        /// and retries share this waiting limit.
        /// Authentication CONTINUE packets share the normal authentication
        /// queue and retain their original session. Valid ABORT packets bypass admission.
        /// Reducing this limit retains existing waiters and rejects new waiters
        /// until the pending count drops below the new limit.
        #[serde(rename = "max-queued-requests")]
        #[serde(default = "default_authorization_max_queued_requests")]
        pub max_queued_requests: u32,
        /// Maximum steady upstream request packet rate for one operation,
        /// with a one-second burst capacity.
        #[serde(rename = "max-packets-per-second")]
        #[serde(default = "default_authorization_max_packets_per_second")]
        pub max_packets_per_second: u32,
    }

    impl Default for Authorization {
        fn default() -> Self {
            Self {
                request_timeout_seconds: default_authorization_request_timeout_seconds(),
                max_body_length: default_authorization_max_body_length(),
                weight: default_authorization_weight(),
                max_queued_requests: default_authorization_max_queued_requests(),
                max_packets_per_second: default_authorization_max_packets_per_second(),
            }
        }
    }

    fn default_accounting_request_timeout_seconds() -> u32 { 30 }
    fn default_accounting_max_body_length() -> u32 { 16384 }
    fn default_accounting_weight() -> u16 { 1 }
    fn default_accounting_max_queued_requests() -> u32 { 256 }
    fn default_accounting_max_packets_per_second() -> u32 { 512 }

    /// Accounting records describe activity on a device, such as the
    /// start or end of a session or the execution of a command.
    /// The agent forwards each record to an upstream server that
    /// supports accounting. An accounting acknowledgement reports
    /// the result of submitting the record. Permission to perform
    /// the action is a separate authorization decision.
    ///
    /// Several sessions can produce records at the same time.
    /// If the eligible servers are busy, records can wait in the
    /// accounting queue until capacity becomes available or their
    /// request deadlines expire. When the queue
    /// is full, the agent rejects further records locally. Increasing
    /// the queue limit does not provide durable storage or guarantee
    /// delivery.
    ///
    /// Accounting has its own waiting limit. It shares socket
    /// capacity and the aggregate upstream packet rate with other
    /// operations, so a burst of accounting records can still delay
    /// a login or a command check.
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(rename_all = "kebab-case")]
    pub struct Accounting {
        /// Maximum time to process one request, starting before admission.
        /// Connection setup, retries and upstream communication share this timeout.
        /// Server timeouts and credential expiry can shorten the available time.
        /// Reload does not change the timeout of an existing request.
        #[serde(rename = "request-timeout-seconds")]
        #[serde(default = "default_accounting_request_timeout_seconds")]
        pub request_timeout_seconds: u32,
        /// Maximum encoded TACACS+ request body length for one operation.
        /// This limit cannot exceed the global max-packet-body-length.
        #[serde(rename = "max-body-length")]
        #[serde(default = "default_accounting_max_body_length")]
        pub max_body_length: u32,
        /// Relative share of dispatch turns when several operations have
        /// eligible requests. An operation can use spare turns when the
        /// others are idle. This weight does not reserve socket capacity.
        #[serde(default = "default_accounting_weight")]
        pub weight: u16,
        /// Maximum pending requests waiting for upstream wire dispatch for
        /// one operation, shared by client API and proxy callers.
        /// Zero permits no waiting. Ingress and rate admission overload are local.
        /// If an admitted request cannot wait for upstream capacity, it can
        /// try an untried eligible server before transmission. New requests
        /// and retries share this waiting limit.
        /// Authentication CONTINUE packets share the normal authentication
        /// queue and retain their original session. Valid ABORT packets bypass admission.
        /// Reducing this limit retains existing waiters and rejects new waiters
        /// until the pending count drops below the new limit.
        #[serde(rename = "max-queued-requests")]
        #[serde(default = "default_accounting_max_queued_requests")]
        pub max_queued_requests: u32,
        /// Maximum steady upstream request packet rate for one operation,
        /// with a one-second burst capacity.
        #[serde(rename = "max-packets-per-second")]
        #[serde(default = "default_accounting_max_packets_per_second")]
        pub max_packets_per_second: u32,
    }

    impl Default for Accounting {
        fn default() -> Self {
            Self {
                request_timeout_seconds: default_accounting_request_timeout_seconds(),
                max_body_length: default_accounting_max_body_length(),
                weight: default_accounting_weight(),
                max_queued_requests: default_accounting_max_queued_requests(),
                max_packets_per_second: default_accounting_max_packets_per_second(),
            }
        }
    }

    fn default_runtime_policy_shutdown_timeout_seconds() -> u32 { 30 }
    fn default_runtime_policy_credential_stale_timeout_seconds() -> u32 { 300 }
    fn default_runtime_policy_credential_refresh_interval_seconds() -> u32 { 60 }
    fn default_runtime_policy_source_stale_timeout_seconds() -> u32 { 300 }
    fn default_runtime_policy_failover_recovery_interval_seconds() -> u32 { 30 }
    fn default_runtime_policy_upstream_connection_idle_timeout_seconds() -> u32 { 60 }
    fn default_runtime_policy_max_upstream_packets_per_second() -> u32 { 512 }
    fn default_runtime_policy_max_packet_body_length() -> u32 { 65536 }
    fn default_runtime_policy_max_proxy_sessions_per_connection() -> u16 { 64 }
    fn default_runtime_policy_proxy_frame_read_timeout_seconds() -> u32 { 15 }
    fn default_runtime_policy_client_api_failover_strategy() -> FailoverStrategy { FailoverStrategy::OrderedSafeRetry }
    fn default_runtime_policy_tacacs_proxy_failover_strategy() -> FailoverStrategy { FailoverStrategy::OrderedSafeRetry }
    fn default_runtime_policy_connect_preflight() -> ConnectPreflight { ConnectPreflight::Disabled }

    /// Runtime policy governs how the agent handles requests from
    /// local clients and applies changes to its upstream configuration.
    /// Authentication, authorization and accounting each have their own
    /// waiting limit, dispatch weight and packet rate. The Client
    /// API and the TACACS+ proxy share those resources.
    ///
    /// The scheduler checks the operation and aggregate rate limits
    /// together. The first successful grant charges both allowances.
    /// A safe retry needs a new turn but retains its original charge
    /// and deadline. Increasing queue capacity can absorb a short burst,
    /// but it cannot increase the sustained rate or extend the deadline.
    ///
    /// The packet body limit also constrains the three operation limits.
    /// For example, lowering the packet limit to 8192 bytes requires
    /// reducing the authorization and accounting body limits in the
    /// same configuration if they still use their 16384-byte defaults.
    /// The agent validates the resulting policy before applying it.
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(rename_all = "kebab-case")]
    pub struct RuntimePolicy {
        /// Before replacing the active configuration, the agent prepares
        /// a candidate. It resolves credential references and assembles
        /// the material needed to connect to the proposed servers. The
        /// preparation deadline includes time spent waiting for a
        /// preparation slot and runs through publication of the candidate.
        ///
        /// The request and byte limits bound different kinds of work.
        /// Many references to small keys can exhaust the resolution
        /// budget, while a few large certificate chains can exhaust the
        /// retained material budget. The byte limit accounts for decoded
        /// payloads and additional retained copies. It does not cap total
        /// process memory. If preparation exceeds a limit, the agent
        /// rejects the candidate as a whole.
        #[serde(rename = "candidate-preparation")]
        #[serde(default)]
        #[serde(skip_serializing_if = "Option::is_none")]
        pub candidate_preparation: Option<CandidatePreparation>,
        /// Graceful shutdown budget for runtime and host cleanup.
        /// The host captures one deadline when shutdown starts.
        /// At expiry, pending asynchronous work is cancelled.
        /// Policy updates do not extend a shutdown already in progress.
        #[serde(rename = "shutdown-timeout-seconds")]
        #[serde(default = "default_runtime_policy_shutdown_timeout_seconds")]
        pub shutdown_timeout_seconds: u32,
        /// Grace interval for referenced credentials after invalidation or provider loss.
        /// Retries and policy changes do not renew the interval.
        /// At expiry, withdraw upstreams until complete credential revalidation succeeds.
        #[serde(rename = "credential-stale-timeout-seconds")]
        #[serde(default = "default_runtime_policy_credential_stale_timeout_seconds")]
        pub credential_stale_timeout_seconds: u32,
        /// Maximum scheduled delay between provider credential refresh attempts.
        /// Start earlier when prepared material approaches expiry.
        /// Refresh does not extend signed or provider validity and does not
        /// mark valid material stale unless revalidation fails.
        #[serde(rename = "credential-refresh-interval-seconds")]
        #[serde(default = "default_runtime_policy_credential_refresh_interval_seconds")]
        pub credential_refresh_interval_seconds: u32,
        /// Maximum grace interval after applied source configuration becomes stale.
        /// Capture the deadline at the first observed source failure or rejection.
        /// Retries, credential refresh, and policy changes do not renew the interval.
        /// At expiry, withdraw upstreams until a valid source is applied again.
        #[serde(rename = "source-stale-timeout-seconds")]
        #[serde(default = "default_runtime_policy_source_stale_timeout_seconds")]
        pub source_stale_timeout_seconds: u32,
        /// Interval before a failed route receives one recovery trial.
        /// When no other eligible server is available for the
        /// operation, the agent uses the failed server without
        /// waiting.
        #[serde(rename = "failover-recovery-interval-seconds")]
        #[serde(default = "default_runtime_policy_failover_recovery_interval_seconds")]
        pub failover_recovery_interval_seconds: u32,
        /// Retention period for an upstream connection with no active binding
        /// and no operation preferring its server. Reuse starts a new idle
        /// period after the connection becomes unused again.
        /// Zero evicts an unused connection immediately.
        #[serde(rename = "upstream-connection-idle-timeout-seconds")]
        #[serde(default = "default_runtime_policy_upstream_connection_idle_timeout_seconds")]
        pub upstream_connection_idle_timeout_seconds: u32,
        /// Maximum steady upstream request packet rate across all operations,
        /// with a one-second burst capacity.
        #[serde(rename = "max-upstream-packets-per-second")]
        #[serde(default = "default_runtime_policy_max_upstream_packets_per_second")]
        pub max_upstream_packets_per_second: u32,
        /// Maximum encoded TACACS+ packet body length accepted when reading
        /// downstream proxy requests or upstream server replies.
        #[serde(rename = "max-packet-body-length")]
        #[serde(default = "default_runtime_policy_max_packet_body_length")]
        pub max_packet_body_length: u32,
        /// Maximum concurrent active TACACS+ sessions on one single-connect
        /// proxy connection.
        #[serde(rename = "max-proxy-sessions-per-connection")]
        #[serde(default = "default_runtime_policy_max_proxy_sessions_per_connection")]
        pub max_proxy_sessions_per_connection: u16,
        /// Maximum time to complete a downstream TACACS+ proxy frame after
        /// its first byte arrives. Further bytes do not restart this timer.
        #[serde(rename = "proxy-frame-read-timeout-seconds")]
        #[serde(default = "default_runtime_policy_proxy_frame_read_timeout_seconds")]
        pub proxy_frame_read_timeout_seconds: u32,
        /// Failover policy for requests received through the local client API.
        #[serde(rename = "client-api-failover-strategy")]
        #[serde(default = "default_runtime_policy_client_api_failover_strategy")]
        pub client_api_failover_strategy: FailoverStrategy,
        /// Failover policy for initial requests received through the TACACS+ proxy.
        #[serde(rename = "tacacs-proxy-failover-strategy")]
        #[serde(default = "default_runtime_policy_tacacs_proxy_failover_strategy")]
        pub tacacs_proxy_failover_strategy: FailoverStrategy,
        /// Optional probe sent when creating an accounting-capable upstream client.
        /// Servers that do not support accounting skip this probe.
        #[serde(rename = "connect-preflight")]
        #[serde(default = "default_runtime_policy_connect_preflight")]
        pub connect_preflight: ConnectPreflight,
        /// Authentication establishes whether a user can prove the
        /// claimed identity. A TACACS+ server can return a final result
        /// immediately or ask the client for more information. A login
        /// can therefore span several request and reply exchanges.
        ///
        /// The proxy releases upstream capacity before delivering a
        /// challenge to the client and waiting for user input.
        /// The prompt idle timeout bounds this wait. When the client
        /// responds, the continuation starts a new turn with a fresh
        /// timeout. It must obtain admission again and returns to the
        /// server handling the conversation.
        ///
        /// For example, if the server asks for a password after four
        /// seconds, the client has up to 120 seconds to respond under
        /// the default policy. The proxy then has another 30 seconds
        /// to process the response and deliver the next reply, subject
        /// to any shorter server timeout or credential expiry.
        #[serde(default)]
        #[serde(skip_serializing_if = "Option::is_none")]
        pub authentication: Option<Authentication>,
        /// Authorization determines whether a user may perform a requested
        /// action and which attributes apply. For example, a shell can
        /// request authorization before executing a command. The request
        /// includes the command and its arguments, so its encoded size
        /// can vary considerably between commands from the same user.
        ///
        /// The body limit applies to the complete encoded request,
        /// including the fixed fields and the argument length list.
        /// Raising this limit allows a larger total request within the
        /// packet limit, but does not increase the TACACS+ limit of
        /// 255 bytes for an individual argument. A server denial is an
        /// authorization decision and does not trigger a retry on
        /// another server.
        #[serde(default)]
        #[serde(skip_serializing_if = "Option::is_none")]
        pub authorization: Option<Authorization>,
        /// Accounting records describe activity on a device, such as the
        /// start or end of a session or the execution of a command.
        /// The agent forwards each record to an upstream server that
        /// supports accounting. An accounting acknowledgement reports
        /// the result of submitting the record. Permission to perform
        /// the action is a separate authorization decision.
        ///
        /// Several sessions can produce records at the same time.
        /// If the eligible servers are busy, records can wait in the
        /// accounting queue until capacity becomes available or their
        /// request deadlines expire. When the queue
        /// is full, the agent rejects further records locally. Increasing
        /// the queue limit does not provide durable storage or guarantee
        /// delivery.
        ///
        /// Accounting has its own waiting limit. It shares socket
        /// capacity and the aggregate upstream packet rate with other
        /// operations, so a burst of accounting records can still delay
        /// a login or a command check.
        #[serde(default)]
        #[serde(skip_serializing_if = "Option::is_none")]
        pub accounting: Option<Accounting>,
    }

    impl Default for RuntimePolicy {
        fn default() -> Self {
            Self {
                candidate_preparation: None,
                shutdown_timeout_seconds: default_runtime_policy_shutdown_timeout_seconds(),
                credential_stale_timeout_seconds: default_runtime_policy_credential_stale_timeout_seconds(),
                credential_refresh_interval_seconds: default_runtime_policy_credential_refresh_interval_seconds(),
                source_stale_timeout_seconds: default_runtime_policy_source_stale_timeout_seconds(),
                failover_recovery_interval_seconds: default_runtime_policy_failover_recovery_interval_seconds(),
                upstream_connection_idle_timeout_seconds: default_runtime_policy_upstream_connection_idle_timeout_seconds(),
                max_upstream_packets_per_second: default_runtime_policy_max_upstream_packets_per_second(),
                max_packet_body_length: default_runtime_policy_max_packet_body_length(),
                max_proxy_sessions_per_connection: default_runtime_policy_max_proxy_sessions_per_connection(),
                proxy_frame_read_timeout_seconds: default_runtime_policy_proxy_frame_read_timeout_seconds(),
                client_api_failover_strategy: default_runtime_policy_client_api_failover_strategy(),
                tacacs_proxy_failover_strategy: default_runtime_policy_tacacs_proxy_failover_strategy(),
                connect_preflight: default_runtime_policy_connect_preflight(),
                authentication: None,
                authorization: None,
                accounting: None,
            }
        }
    }

}

/// Types from `ietf-truststore`.
pub mod truststore {
    use serde::{Deserialize, Serialize};

    /// A trust anchor certificate or chain of certificates.
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(rename_all = "kebab-case")]
    pub struct CertsCertificate {
        /// An arbitrary name for this certificate.
        pub name: String,
        /// The binary certificate data for this certificate.
        #[serde(rename = "cert-data")]
        #[serde(with = "crate::serde_helpers::base64_binary::bytes")]
        pub cert_data: Vec<u8>,
    }

    /// A container for locally configured trust anchor
    /// certificates.
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
    #[serde(rename_all = "kebab-case")]
    pub struct CertsInlineDefinition {
        /// A trust anchor certificate or chain of certificates.
        #[serde(default)]
        #[serde(skip_serializing_if = "Vec::is_empty")]
        pub certificate: Vec<CertsCertificate>,
    }

}

/// Root wrapper for RFC 7951 JSON encoding.
///
/// The JSON document root key is `ietf-system-tacacs-plus:tacacs-plus`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct YangConfigRoot {
    #[serde(rename = "ietf-system-tacacs-plus:tacacs-plus")]
    pub tacacs_plus: tacacs_plus::TacacsPlus,
}

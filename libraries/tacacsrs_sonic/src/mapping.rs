//! Functions that translate SONiC ConfigDB rows into the
//! `ietf-system-tacacs-plus` YANG model.
//!
//! [`crate::store`] contains all Redis I/O. This module does not depend on a
//! Redis client, so tests can run offline.
//!
//! # SONiC table shape
//!
//! SONiC stores each ConfigDB row as a Redis hash keyed by `<TABLE>|<key>`:
//!
//! ```text
//! TACPLUS|global                                    auth_type "pap"
//!                                                   timeout   "5"
//!                                                   passkey   "optional-shared-secret"
//!                                                   src_intf  "Management0"
//!
//! TACPLUS_SERVER|192.0.2.10                         priority  "64"
//!                                                   tcp_port  "49"
//!                                                   timeout   "10"
//!                                                   passkey   "optional-per-server-secret"
//!
//! TACPLUS_SERVER_TLS|tacacs.example.test            priority  "48"
//!                                                   tcp_port  "449"
//!                                                   psk_identity "client"
//!                                                   psk_secret_ref "epsk-object"
//! ```
//!
//! See [`crate`] documentation for the schema extensions that the bridge
//! recognizes in addition to the upstream SONiC schema.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use anyhow::{bail, Context};
use tacacsrs_config::{
    EpskSupportedHash, PskDheKeSupportedGroup, TacacsPlus, TacacsPlusBuilder,
    TacacsPlusServerBuilder, TacacsPlusServerType, Tls13Epsk, TlsClientClientIdentity,
    ValidationOptions, ValidationRelaxation,
};

pub use tacacsrs_config::builders::{DEFAULT_TACACS_TCP_PORT, DEFAULT_TACACS_TLS_PORT};

/// Default per-server timeout (seconds) when neither the global nor per-server
/// `timeout` field is set.
pub const DEFAULT_TIMEOUT_SECONDS: u16 = 5;

/// Hash table keyed by ConfigDB column name.
///
/// SONiC's `TACPLUS_SERVER|<addr>` and `TACPLUS|global` entries are exposed as
/// Redis hashes. The bridge reads them as `BTreeMap<String, String>` so that
/// ordering is deterministic in tests and logs.
pub type SonicHash = BTreeMap<String, String>;

/// Snapshot of SONiC TACACS+ tables from ConfigDB.
///
/// Use [`SonicTacacsTables::new`] with global and per-server Redis hashes. Then
/// use [`map_sonic_tables_to_tacacs_plus`] to create validated YANG
/// configuration.
#[derive(Clone, Default)]
pub struct SonicTacacsTables {
    /// Contents of the `TACPLUS|global` hash.
    pub global: SonicHash,
    /// One entry per `TACPLUS_SERVER|<addr>` row, keyed by `<addr>` as
    /// stored by SONiC (typically a literal IPv4/IPv6 address or hostname).
    pub servers: BTreeMap<String, SonicHash>,
    /// One entry per `TACPLUS_SERVER_TLS|<addr>` row.
    pub tls_servers: BTreeMap<String, SonicHash>,
    /// Contents of `TACPLUS_FORWARDER|global`.
    pub forwarder: SonicHash,
}

impl std::fmt::Debug for SonicTacacsTables {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("SonicTacacsTables")
            .field("global_column_count", &self.global.len())
            .field("servers_row_count", &self.servers.len())
            .field("tls_servers_row_count", &self.tls_servers.len())
            .field("forwarder_column_count", &self.forwarder.len())
            .finish()
    }
}

impl SonicTacacsTables {
    /// Constructs a snapshot from the global and per-server hashes.
    #[must_use]
    pub fn new(global: SonicHash, servers: BTreeMap<String, SonicHash>) -> Self {
        Self {
            global,
            servers,
            tls_servers: BTreeMap::new(),
            forwarder: SonicHash::new(),
        }
    }

    /// Constructs a complete snapshot with version 1 central-agent tables.
    #[must_use]
    pub fn with_extended_tables(
        global: SonicHash,
        servers: BTreeMap<String, SonicHash>,
        tls_servers: BTreeMap<String, SonicHash>,
        forwarder: SonicHash,
    ) -> Self {
        Self {
            global,
            servers,
            tls_servers,
            forwarder,
        }
    }

    /// Returns `true` if the snapshot contains no rows.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.global.is_empty()
            && self.servers.is_empty()
            && self.tls_servers.is_empty()
            && self.forwarder.is_empty()
    }
}

#[derive(Debug, Clone, Eq, Ord, PartialEq, PartialOrd)]
enum NormalizedHost {
    Ip(IpAddr),
    Name(String),
}

#[derive(Debug, Clone, Eq, Ord, PartialEq, PartialOrd)]
struct EndpointIdentity {
    host: NormalizedHost,
    port: u16,
}

/// Validated bind-time local forwarder settings.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub struct SonicForwarderSettings {
    listen_address: IpAddr,
    listen_port: u16,
}

impl SonicForwarderSettings {
    /// Parses `TACPLUS_FORWARDER|global`.
    ///
    /// # Errors
    ///
    /// Returns an error for an unknown field, a missing or non-loopback
    /// address, or an invalid port.
    pub fn from_hash(hash: &SonicHash) -> anyhow::Result<Option<Self>> {
        if hash.is_empty() {
            return Ok(None);
        }

        reject_unknown_fields(
            "TACPLUS_FORWARDER|global",
            hash,
            &["local_listen_address", "local_listen_port"],
        )?;
        let listen_address =
            required_non_empty_field("TACPLUS_FORWARDER|global", hash, "local_listen_address")?;
        let listen_address = listen_address
            .parse::<IpAddr>()
            .context("TACPLUS_FORWARDER|global.local_listen_address must be an IP address")?;
        let listen_address = listen_address.to_canonical();
        if !listen_address.is_loopback() {
            bail!("TACPLUS_FORWARDER|global.local_listen_address must be loopback");
        }
        let listen_port = parse_optional_port(
            "TACPLUS_FORWARDER|global",
            hash.get("local_listen_port"),
            DEFAULT_TACACS_TCP_PORT,
        )?;
        Ok(Some(Self {
            listen_address,
            listen_port,
        }))
    }

    /// Returns the configured loopback address.
    #[must_use]
    pub const fn listen_address(self) -> IpAddr {
        self.listen_address
    }

    /// Returns the configured listener TCP port.
    #[must_use]
    pub const fn listen_port(self) -> u16 {
        self.listen_port
    }

    /// Returns the complete local proxy endpoint.
    #[must_use]
    pub const fn socket_address(self) -> std::net::SocketAddr {
        std::net::SocketAddr::new(self.listen_address, self.listen_port)
    }

    /// Normalizes the SONiC forwarder profile into canonical local-service controls.
    ///
    /// SONiC enables both services and selects credentials from its local proxy row.
    /// The generated model supplies IPC path and Unix permission defaults.
    #[must_use]
    pub fn local_services(self) -> tacacsrs_config::tacacsrs::LocalServices {
        tacacsrs_config::tacacsrs::LocalServices {
            client_api_enabled: true,
            tacacs_proxy_enabled: true,
            tacacs_proxy_endpoint: Some(self.socket_address().to_string()),
            proxy_credential_source:
                tacacsrs_config::tacacsrs::ProxyCredentialSource::LocalProxyRow,
            ..Default::default()
        }
    }

    /// Applies host listener settings to the local services of this row.
    ///
    /// SONiC enables both local services and rejects inline proxy secrets. The
    /// patch can override the client API path, the Unix socket mode, listener
    /// limits, or switch `proxy_credential_source` to `unobfuscated`. If the
    /// patch specifies a proxy endpoint, it must match the endpoint of this
    /// row.
    ///
    /// # Errors
    /// Returns an error when the patch disables a service, supplies an inline
    /// proxy secret, specifies a conflicting proxy endpoint, or produces an
    /// invalid configuration.
    pub fn local_services_with(
        self,
        patch: &tacacsrs_config::local_services::LocalServicesPatch,
    ) -> anyhow::Result<tacacsrs_config::tacacsrs::LocalServices> {
        check_listener_patch(patch)?;
        if let Some(endpoint) = &patch.tacacs_proxy_endpoint {
            anyhow::ensure!(
                endpoint.parse::<std::net::SocketAddr>().ok() == Some(self.socket_address()),
                "The proxy endpoint conflicts with TACPLUS_FORWARDER|global"
            );
        }
        patch.apply(self.local_services())
    }
}

/// Checks the parts of a listener patch that do not depend on the forwarder
/// row.
///
/// The check applies the patch to a representative forwarder row. A proxy
/// endpoint in the patch must be a loopback socket address with a nonzero
/// port, because every valid forwarder row has this form.
pub(crate) fn check_listener_patch(
    patch: &tacacsrs_config::local_services::LocalServicesPatch,
) -> anyhow::Result<()> {
    deferred_local_services(patch).map(|_| ())
}

/// Applies host listener settings to the SONiC local services before the
/// forwarder row is known.
///
/// The result has no proxy endpoint, because the forwarder row supplies it
/// later. The function also returns the proxy endpoint of the patch, if any.
/// The forwarder row must agree with this endpoint.
pub(crate) fn deferred_local_services(
    patch: &tacacsrs_config::local_services::LocalServicesPatch,
) -> anyhow::Result<(tacacsrs_config::tacacsrs::LocalServices, Option<std::net::SocketAddr>)> {
    use tacacsrs_config::local_services::ServiceSelection;

    anyhow::ensure!(
        patch
            .services
            .is_none_or(|services| services == ServiceSelection::Both),
        "SONiC central-agent mode requires both local services"
    );
    anyhow::ensure!(
        patch.proxy_shared_secret.is_none(),
        "SONiC central-agent mode does not accept an inline proxy shared secret"
    );
    let expected = patch
        .tacacs_proxy_endpoint
        .as_deref()
        .map(|endpoint| {
            let endpoint = endpoint
                .parse::<std::net::SocketAddr>()
                .context("The SONiC proxy endpoint must be a socket address")?;
            let address = endpoint.ip().to_canonical();
            anyhow::ensure!(
                address.is_loopback() && endpoint.port() != 0,
                "The SONiC proxy endpoint must be a loopback address with a nonzero port"
            );
            Ok(std::net::SocketAddr::new(address, endpoint.port()))
        })
        .transpose()?;
    let representative = SonicForwarderSettings {
        listen_address: expected.map_or(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST), |e| e.ip()),
        listen_port: expected.map_or(DEFAULT_TACACS_TCP_PORT, |e| e.port()),
    };
    let mut services = patch.apply(representative.local_services())?;
    services.tacacs_proxy_endpoint = None;
    Ok((services, expected))
}

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
enum SonicPskKeyExchange {
    PskDhe,
    PskOnly,
}

#[derive(Debug, Clone)]
struct SonicTlsServerRow {
    address: String,
    normalized_host: NormalizedHost,
    priority: u8,
    tcp_port: u16,
    timeout: u16,
    domain_name: Option<String>,
    sni_enabled: bool,
    single_connection: bool,
    psk_identity: String,
    psk_secret_ref: String,
    psk_hash: EpskSupportedHash,
    psk_dhe_groups: Vec<PskDheKeSupportedGroup>,
    binding: SonicBinding,
}

#[derive(Debug, Clone, Default)]
struct SonicBinding {
    source_ip: Option<String>,
    source_interface: Option<String>,
    vrf: Option<String>,
    egress_interface: Option<String>,
    policy: Option<tacacsrs_config::tacacsrs::BindingPolicy>,
}

impl SonicBinding {
    fn from_hash(hash: &SonicHash) -> anyhow::Result<Self> {
        let field = |name| hash.get(name).filter(|value| !value.is_empty()).cloned();
        Ok(Self {
            source_ip: field("src_ip"),
            source_interface: field("src_intf"),
            vrf: parse_sonic_vrf(hash)?,
            egress_interface: field("egress_intf"),
            policy: parse_binding_policy(hash.get("binding_policy"))?,
        })
    }

    fn apply(&self, server: &mut tacacsrs_config::TacacsPlusServer, global: &SonicGlobal) {
        server.source_ip.clone_from(&self.source_ip);
        server.source_interface = if self.source_ip.is_some() {
            None
        } else {
            self.source_interface
                .clone()
                .or_else(|| global.src_intf.clone())
        };
        server.vrf_instance.clone_from(&self.vrf);
        server.egress_interface = self
            .egress_interface
            .clone()
            .or_else(|| global.egress_intf.clone());
        server.binding_policy = self
            .policy
            .or(global.binding_policy)
            .unwrap_or(tacacsrs_config::tacacsrs::BindingPolicy::BestEffort);
    }
}

fn parse_sonic_vrf(hash: &SonicHash) -> anyhow::Result<Option<String>> {
    let normalize = |value: &str| match value {
        "" | "default" => None,
        value => Some(value.to_owned()),
    };
    let canonical = hash
        .get("vrf")
        .map(|value| {
            if !matches!(value.as_str(), "" | "default" | "mgmt") {
                bail!("vrf must be mgmt or default");
            }
            Ok(normalize(value))
        })
        .transpose()?;
    let alias = hash.get("vrf_name").map(|value| normalize(value));
    if let (Some(canonical), Some(alias)) = (&canonical, &alias) {
        anyhow::ensure!(canonical == alias, "vrf and vrf_name select different routing instances");
    }
    Ok(canonical.or(alias).flatten())
}

fn parse_binding_policy(
    value: Option<&String>,
) -> anyhow::Result<Option<tacacsrs_config::tacacsrs::BindingPolicy>> {
    value
        .map(|value| {
            tacacsrs_config::tacacsrs::BindingPolicy::from_rfc7951_str(value)
                .context("binding_policy must be best-effort or strict")
        })
        .transpose()
}

impl SonicTlsServerRow {
    fn from_hash(address: &str, hash: &SonicHash) -> anyhow::Result<Self> {
        const FIELDS: &[&str] = &[
            "priority",
            "tcp_port",
            "timeout",
            "domain_name",
            "sni_enabled",
            "single_connection",
            "psk_identity",
            "psk_secret_ref",
            "psk_hash",
            "psk_key_exchange",
            "psk_key_exchange_groups",
            "src_ip",
            "src_intf",
            "vrf",
            "vrf_name",
            "egress_intf",
            "binding_policy",
        ];
        let row_name = format!("TACPLUS_SERVER_TLS|{address}");
        reject_unknown_fields(&row_name, hash, FIELDS)?;

        let priority = hash
            .get("priority")
            .map_or(Ok(1), |value| parse_priority(value).context("priority"))
            .with_context(|| format!("{row_name}.priority"))?;
        let tcp_port =
            parse_optional_port(&row_name, hash.get("tcp_port"), DEFAULT_TACACS_TLS_PORT)?;
        let timeout = hash
            .get("timeout")
            .map_or(Ok(DEFAULT_TIMEOUT_SECONDS), |value| parse_timeout(value))
            .with_context(|| format!("{row_name}.timeout"))?;
        let domain_name =
            optional_non_empty_field(&row_name, hash, "domain_name")?.map(str::to_owned);
        let sni_enabled =
            parse_optional_bool(&row_name, "sni_enabled", hash.get("sni_enabled"), false)?;
        if sni_enabled && domain_name.is_none() {
            bail!("{row_name}.sni_enabled requires domain_name");
        }
        let single_connection = parse_optional_bool(
            &row_name,
            "single_connection",
            hash.get("single_connection"),
            false,
        )?;
        let psk_identity = required_non_empty_field(&row_name, hash, "psk_identity")?.to_owned();
        let psk_secret_ref =
            required_non_empty_field(&row_name, hash, "psk_secret_ref")?.to_owned();
        validate_opaque_id(&psk_secret_ref)
            .with_context(|| format!("{row_name}.psk_secret_ref is invalid"))?;
        let psk_hash = match hash.get("psk_hash").map_or("sha-256", String::as_str) {
            "sha-256" => EpskSupportedHash::Sha256,
            "sha-384" => EpskSupportedHash::Sha384,
            _ => bail!("{row_name}.psk_hash is unsupported"),
        };
        let psk_key_exchange = match hash
            .get("psk_key_exchange")
            .map_or("psk-dhe", String::as_str)
        {
            "psk-dhe" => SonicPskKeyExchange::PskDhe,
            "psk-only" => SonicPskKeyExchange::PskOnly,
            _ => bail!("{row_name}.psk_key_exchange is unsupported"),
        };
        let configured_groups = hash
            .get("psk_key_exchange_groups")
            .map_or_else(|| Ok(Vec::new()), |value| parse_psk_groups(&row_name, value))?;
        if psk_key_exchange == SonicPskKeyExchange::PskOnly && !configured_groups.is_empty() {
            bail!("{row_name}.psk-only cannot configure DHE groups");
        }
        let psk_dhe_groups = match psk_key_exchange {
            SonicPskKeyExchange::PskOnly => Vec::new(),
            SonicPskKeyExchange::PskDhe if configured_groups.is_empty() => {
                tacacsrs_config::builders::DEFAULT_PSK_DHE_KE_GROUPS.to_vec()
            }
            SonicPskKeyExchange::PskDhe => configured_groups,
        };

        Ok(Self {
            address: address.to_owned(),
            normalized_host: normalize_host(address),
            priority,
            tcp_port,
            timeout,
            domain_name,
            sni_enabled,
            single_connection,
            psk_identity,
            psk_secret_ref,
            psk_hash,
            psk_dhe_groups,
            binding: SonicBinding::from_hash(hash)?,
        })
    }

    fn endpoint(&self) -> EndpointIdentity {
        EndpointIdentity {
            host: self.normalized_host.clone(),
            port: self.tcp_port,
        }
    }

    fn to_server(&self, global: &SonicGlobal) -> tacacsrs_config::TacacsPlusServer {
        let mut server = TacacsPlusServerBuilder::new(
            sonic_server_name(&self.address),
            TacacsPlusServerType::all(),
            self.address.clone(),
            self.tcp_port,
        )
        .with_timeout(self.timeout)
        .build();
        server.domain_name.clone_from(&self.domain_name);
        server.sni_enabled = Some(self.sni_enabled);
        server.single_connection = self.single_connection;
        self.binding.apply(&mut server, global);
        server.client_identity = Some(TlsClientClientIdentity {
            credentials_reference: None,
            certificate: None,
            tls13_epsk: Some(Tls13Epsk {
                inline_definition: None,
                central_keystore_reference: Some(self.psk_secret_ref.clone()),
                external_identity: self.psk_identity.clone(),
                hash: self.psk_hash,
                context: None,
                target_protocol: None,
                target_kdf: None,
                psk_dhe_ke_groups: self.psk_dhe_groups.clone(),
            }),
        });
        server
    }
}

/// Translates a SONiC ConfigDB snapshot into the YANG `TacacsPlus` root.
///
/// Each `TACPLUS_SERVER|<addr>` row becomes one
/// [`tacacsrs_config::TacacsPlusServer`]. The function sorts servers by
/// descending `priority` in SONiC's `1..64` range. It uses the address as a
/// stable tiebreaker. Thus, index 0 is the preferred server.
///
/// A missing per-server field uses the related `TACPLUS|global` value. This
/// behavior matches SONiC `pam_tacplus`.
/// TLS rows map to RFC 9950 central-keystore EPSK references. The mapper never
/// reads provider files or places resolved key bytes into generated values.
///
/// # Errors
///
/// Returns an error if a row has an invalid priority, port, or timeout. It also
/// returns an error if the non-empty configuration fails validation.
pub fn map_sonic_tables_to_tacacs_plus(tables: &SonicTacacsTables) -> anyhow::Result<TacacsPlus> {
    let parsed = ParsedSonicTables::from_tables(tables)?;
    if parsed.candidates.is_empty() {
        return Ok(TacacsPlus::empty());
    }

    let mut builder = TacacsPlusBuilder::new();
    for candidate in &parsed.candidates {
        match candidate {
            SonicCandidateRow::Compatibility(row) => {
                builder = builder.with_server(row.to_server(&parsed.global));
            }
            SonicCandidateRow::Tls(row) => {
                builder = builder.with_server(row.to_server(&parsed.global));
            }
        }
    }

    let validation_options = ValidationOptions::new()
        .with_relaxation(ValidationRelaxation::AllowPlainTcpWithoutSharedSecret);

    builder
        .build_with_options(&validation_options)
        .context("SONiC ConfigDB rows produced an invalid TACACS+ configuration")
}

#[derive(Debug, Clone)]
enum SonicCandidateRow {
    Compatibility(SonicServerRow),
    Tls(SonicTlsServerRow),
}

impl SonicCandidateRow {
    fn priority(&self) -> u8 {
        match self {
            Self::Compatibility(row) => row.priority,
            Self::Tls(row) => row.priority,
        }
    }

    fn normalized_host(&self) -> &NormalizedHost {
        match self {
            Self::Compatibility(row) => &row.normalized_host,
            Self::Tls(row) => &row.normalized_host,
        }
    }

    fn endpoint(&self) -> EndpointIdentity {
        match self {
            Self::Compatibility(row) => row.endpoint(),
            Self::Tls(row) => row.endpoint(),
        }
    }
}

#[derive(Debug, Clone)]
struct ParsedSonicTables {
    global: SonicGlobal,
    candidates: Vec<SonicCandidateRow>,
}

impl ParsedSonicTables {
    fn from_tables(tables: &SonicTacacsTables) -> anyhow::Result<Self> {
        let global = SonicGlobal::from_hash(&tables.global)?;
        SonicForwarderSettings::from_hash(&tables.forwarder)?;
        let mut candidates = Vec::with_capacity(tables.servers.len() + tables.tls_servers.len());

        for (address, fields) in &tables.servers {
            let row = SonicServerRow::from_hash(address, fields)?;
            candidates.push(SonicCandidateRow::Compatibility(row));
        }

        for (address, fields) in &tables.tls_servers {
            let row = SonicTlsServerRow::from_hash(address, fields)?;
            candidates.push(SonicCandidateRow::Tls(row));
        }

        let mut logical_names = BTreeSet::new();
        let mut endpoints = BTreeSet::new();
        for candidate in &candidates {
            if !endpoints.insert(candidate.endpoint()) {
                bail!("TACACS+ candidate has a duplicate normalized endpoint");
            }
            if !logical_names.insert(candidate.normalized_host().clone()) {
                bail!("TACACS+ candidate has a duplicate normalized logical name");
            }
        }

        candidates.sort_by(|left, right| {
            right
                .priority()
                .cmp(&left.priority())
                .then_with(|| left.normalized_host().cmp(right.normalized_host()))
                .then_with(|| left.endpoint().port.cmp(&right.endpoint().port))
        });

        Ok(Self { global, candidates })
    }
}

/// Strongly-typed view of `TACPLUS|global` defaults.
#[derive(Debug, Default, Clone)]
struct SonicGlobal {
    timeout: Option<u16>,
    passkey: Option<String>,
    src_intf: Option<String>,
    egress_intf: Option<String>,
    binding_policy: Option<tacacsrs_config::tacacsrs::BindingPolicy>,
}

impl SonicGlobal {
    fn from_hash(hash: &SonicHash) -> anyhow::Result<Self> {
        let mut g = Self::default();
        for (key, value) in hash {
            match key.as_str() {
                "timeout" => {
                    g.timeout = Some(parse_timeout(value).context("TACPLUS|global.timeout")?);
                }
                "passkey" => {
                    if !value.is_empty() {
                        g.passkey = Some(value.clone());
                    }
                }
                "src_intf" => {
                    if !value.is_empty() {
                        g.src_intf = Some(value.clone());
                    }
                }
                "egress_intf" => {
                    if !value.is_empty() {
                        g.egress_intf = Some(value.clone());
                    }
                }
                "binding_policy" => g.binding_policy = parse_binding_policy(Some(value))?,
                "use_tls" | "domain_name" | "sni_enabled" => {
                    bail!("TACPLUS|global contains unsupported TLS field '{key}'");
                }
                // `auth_type` selects PAM defaults such as PAP or CHAP. The
                // agent does not support this selector, so only log the field.
                "auth_type" => {
                    tracing::debug!(
                        sonic.table = "TACPLUS",
                        sonic.key = "global",
                        sonic.field = "auth_type",
                        "Ignoring TACPLUS|global.auth_type; agent has no PAM authentication selector"
                    );
                }
                other => {
                    tracing::warn!(
                        event = "config.sonic.unknown_field",
                        sonic.table = "TACPLUS",
                        sonic.key = "global",
                        sonic.field = other,
                        "Ignoring unknown SONiC TACPLUS|global field"
                    );
                }
            }
        }
        Ok(g)
    }
}

/// Strongly-typed view of one `TACPLUS_SERVER|<addr>` row.
#[derive(Debug, Clone)]
struct SonicServerRow {
    address: String,
    normalized_host: NormalizedHost,
    priority: u8,
    tcp_port: u16,
    timeout: Option<u16>,
    passkey: Option<String>,
    single_connection: bool,
    binding: SonicBinding,
    server_type: TacacsPlusServerType,
}

impl SonicServerRow {
    fn from_hash(address: &str, hash: &SonicHash) -> anyhow::Result<Self> {
        let mut row = Self {
            address: address.to_string(),
            normalized_host: normalize_host(address),
            priority: 1,
            tcp_port: DEFAULT_TACACS_TCP_PORT,
            timeout: None,
            passkey: None,
            single_connection: false,
            binding: SonicBinding::from_hash(hash)?,
            server_type: TacacsPlusServerType::all(),
        };

        for (key, value) in hash {
            match key.as_str() {
                "priority" => {
                    row.priority = parse_priority(value)
                        .with_context(|| format!("TACPLUS_SERVER|{address}.priority='{value}'"))?;
                }
                "tcp_port" => {
                    row.tcp_port = value.parse::<u16>().with_context(|| {
                        format!(
                            "TACPLUS_SERVER|{address}.tcp_port='{value}' is not a valid TCP port"
                        )
                    })?;
                }
                "timeout" => {
                    row.timeout = Some(
                        parse_timeout(value)
                            .with_context(|| format!("TACPLUS_SERVER|{address}.timeout"))?,
                    );
                }
                "passkey" => {
                    if !value.is_empty() {
                        row.passkey = Some(value.clone());
                    }
                }
                "domain_name" | "sni_enabled" | "use_tls" => {
                    bail!("TACPLUS_SERVER|{address} contains unsupported TLS field '{key}'");
                }
                "single_connection" => {
                    row.single_connection = parse_bool(value).with_context(|| {
                        format!(
                            "TACPLUS_SERVER|{address}.single_connection='{value}' is not a boolean"
                        )
                    })?;
                }
                "vrf" | "vrf_name" | "src_ip" | "src_intf" | "egress_intf" | "binding_policy" => {}
                "server_type" => {
                    row.server_type = parse_server_type(value).with_context(|| {
                        format!("TACPLUS_SERVER|{address}.server_type='{value}'")
                    })?;
                }
                // Some SONiC deployments add keys for local use. Log and skip
                // these keys so operator annotations do not prevent startup.
                other => {
                    tracing::warn!(
                        event = "config.sonic.unknown_field",
                        sonic.table = "TACPLUS_SERVER",
                        sonic.key = address,
                        sonic.field = other,
                        "Ignoring unknown SONiC TACPLUS_SERVER field"
                    );
                }
            }
        }

        Ok(row)
    }

    fn to_server(&self, global: &SonicGlobal) -> tacacsrs_config::TacacsPlusServer {
        let timeout = self
            .timeout
            .or(global.timeout)
            .unwrap_or(DEFAULT_TIMEOUT_SECONDS);

        let mut builder = TacacsPlusServerBuilder::new(
            sonic_server_name(&self.address),
            self.server_type,
            self.address.clone(),
            self.tcp_port,
        )
        .with_timeout(timeout);

        if let Some(passkey) = self.passkey.clone().or_else(|| global.passkey.clone()) {
            builder = builder.with_shared_secret(passkey);
        }

        let mut server = builder.build();

        server.single_connection = self.single_connection;
        self.binding.apply(&mut server, global);

        server
    }

    fn endpoint(&self) -> EndpointIdentity {
        EndpointIdentity {
            host: self.normalized_host.clone(),
            port: self.tcp_port,
        }
    }
}

/// Builds the YANG server `name` for a SONiC row.
///
/// SONiC uses the address as the primary key for an upstream server. The YANG
/// model requires a unique `name`, so the bridge creates one from the stable
/// ConfigDB key. The name excludes priority and position. Therefore, it stays
/// stable when a higher-priority server is added.
#[must_use]
pub fn sonic_server_name(address: &str) -> String {
    format!("sonic-server-{address}")
}

fn normalize_host(value: &str) -> NormalizedHost {
    let normalized = value.trim().trim_end_matches('.').to_ascii_lowercase();
    if let Ok(address) = normalized.parse::<IpAddr>() {
        NormalizedHost::Ip(address.to_canonical())
    } else {
        NormalizedHost::Name(normalized)
    }
}

fn reject_unknown_fields(row: &str, hash: &SonicHash, allowed: &[&str]) -> anyhow::Result<()> {
    for field in hash.keys() {
        if !allowed.contains(&field.as_str()) {
            bail!("{row} contains unsupported field '{field}'");
        }
    }
    Ok(())
}

fn required_non_empty_field<'a>(
    row: &str,
    hash: &'a SonicHash,
    field: &str,
) -> anyhow::Result<&'a str> {
    optional_non_empty_field(row, hash, field)?
        .ok_or_else(|| anyhow::anyhow!("{row}.{field} is required"))
}

fn optional_non_empty_field<'a>(
    row: &str,
    hash: &'a SonicHash,
    field: &str,
) -> anyhow::Result<Option<&'a str>> {
    match hash.get(field) {
        Some(value) if value.trim().is_empty() => bail!("{row}.{field} must not be empty"),
        Some(value) => Ok(Some(value.as_str())),
        None => Ok(None),
    }
}

fn parse_optional_port(row: &str, value: Option<&String>, default: u16) -> anyhow::Result<u16> {
    let port = value
        .map_or(Ok(default), |value| value.parse::<u16>())
        .with_context(|| format!("{row}.tcp_port is not a valid TCP port"))?;
    if port == 0 {
        bail!("{row}.tcp_port must be in range 1..65535");
    }
    Ok(port)
}

fn parse_optional_bool(
    row: &str,
    field: &str,
    value: Option<&String>,
    default: bool,
) -> anyhow::Result<bool> {
    match value.map(String::as_str) {
        None => Ok(default),
        Some("true") => Ok(true),
        Some("false") => Ok(false),
        Some(_) => bail!("{row}.{field} must be true or false"),
    }
}

fn validate_opaque_id(value: &str) -> anyhow::Result<()> {
    let mut bytes = value.bytes();
    let Some(first) = bytes.next() else {
        bail!("opaque object ID must not be empty");
    };
    if value.len() > 64
        || !first.is_ascii_alphanumeric()
        || !bytes.all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
    {
        bail!("opaque object ID must match the reviewed grammar");
    }
    Ok(())
}

fn parse_psk_groups(row: &str, value: &str) -> anyhow::Result<Vec<PskDheKeSupportedGroup>> {
    if value.is_empty() {
        bail!("{row}.psk_key_exchange_groups must not be empty");
    }
    let mut seen = BTreeSet::new();
    let mut groups = Vec::new();
    for group in value.split(':') {
        if !seen.insert(group) {
            bail!("{row}.psk_key_exchange_groups contains a duplicate group");
        }
        let parsed = PskDheKeSupportedGroup::from_rfc7951_str(group).ok_or_else(|| {
            anyhow::anyhow!("{row}.psk_key_exchange_groups contains an unsupported group")
        })?;
        groups.push(parsed);
    }
    Ok(groups)
}

/// Parses SONiC Boolean strings.
///
/// SONiC stores booleans as `"true"` / `"false"` (the YANG-canonical form
/// accepted by `sonic-cfggen`). Legacy templates also use `"yes"`/`"no"`,
/// `"1"`/`"0"`, `"on"`/`"off"`, and `"enabled"`/`"disabled"`. The parser
/// accepts these values without case sensitivity.
fn parse_bool(value: &str) -> anyhow::Result<bool> {
    match value.trim().to_ascii_lowercase().as_str() {
        "true" | "yes" | "1" | "on" | "enabled" => Ok(true),
        "false" | "no" | "0" | "off" | "disabled" => Ok(false),
        other => bail!("expected boolean, got '{other}'"),
    }
}

fn parse_timeout(value: &str) -> anyhow::Result<u16> {
    let timeout = value
        .parse::<u16>()
        .context("expected timeout in seconds")?;
    if !(1..=60).contains(&timeout) {
        bail!("expected timeout in range 1..60");
    }
    Ok(timeout)
}

fn parse_priority(value: &str) -> anyhow::Result<u8> {
    let priority = value
        .parse::<u8>()
        .with_context(|| format!("expected priority in range 1..64, got '{value}'"))?;
    if !(1..=64).contains(&priority) {
        bail!("expected priority in range 1..64, got '{value}'");
    }
    Ok(priority)
}

fn parse_server_type(value: &str) -> anyhow::Result<TacacsPlusServerType> {
    let mut bits = TacacsPlusServerType::empty();
    for token in value.split(|c: char| c.is_whitespace() || c == ',' || c == '|') {
        let token = token.trim();
        if token.is_empty() {
            continue;
        }
        match token.to_ascii_lowercase().as_str() {
            "all" => return Ok(TacacsPlusServerType::all()),
            "authentication" | "auth" => bits |= TacacsPlusServerType::AUTHENTICATION,
            "authorization" | "author" => bits |= TacacsPlusServerType::AUTHORIZATION,
            "accounting" | "acct" => bits |= TacacsPlusServerType::ACCOUNTING,
            other => bail!("unknown server-type token '{other}'"),
        }
    }
    if bits.is_empty() {
        bail!("expected at least one of: authentication, authorization, accounting, all");
    }
    Ok(bits)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tacacsrs_config::source::ConfigDelta;

    fn h(pairs: &[(&str, &str)]) -> SonicHash {
        pairs
            .iter()
            .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
            .collect()
    }

    fn tables() -> SonicTacacsTables {
        let mut servers = BTreeMap::new();
        servers.insert("192.0.2.10".to_string(), h(&[("priority", "1"), ("tcp_port", "49")]));
        servers.insert(
            "192.0.2.20".to_string(),
            h(&[("priority", "5"), ("passkey", "per-server-secret")]),
        );
        SonicTacacsTables::new(h(&[("timeout", "7"), ("passkey", "default-secret")]), servers)
    }

    #[test]
    fn raw_table_debug_redacts_known_and_unknown_values() {
        let sentinel = "sonic-raw-value-debug-sentinel";
        let row = h(&[
            ("passkey", sentinel),
            ("unknown_secret_column", sentinel),
            ("timeout", sentinel),
        ]);
        let tables = SonicTacacsTables::with_extended_tables(
            row.clone(),
            BTreeMap::from([("192.0.2.1".to_owned(), row.clone())]),
            BTreeMap::from([("tls.example.test".to_owned(), row.clone())]),
            row,
        );
        assert!(format!("{tables:?}") == "SonicTacacsTables { global_column_count: 3, servers_row_count: 1, tls_servers_row_count: 1, forwarder_column_count: 3 }", "Debug metadata changed");
        for output in [
            format!("{tables:?}"),
            format!("{tables:#?}"),
            format!("{:?}", Some(&tables)),
            format!("{:#?}", Some(&tables)),
            format!("{:?}", vec![&tables]),
            format!("{:#?}", vec![&tables]),
        ] {
            assert!(!output.contains(sentinel), "Debug exposed a raw table value");
            assert!(output.contains("global"));
            assert!(output.contains("servers"));
            assert!(output.contains("tls_servers"));
            assert!(output.contains("forwarder"));
        }
    }

    #[test]
    fn maps_global_defaults_into_each_server() {
        let cfg = map_sonic_tables_to_tacacs_plus(&tables()).expect("mapping succeeds");
        assert_eq!(cfg.server.len(), 2);
        // A higher priority gives a higher preference. Index 0 is preferred.
        assert_eq!(cfg.server[0].address, "192.0.2.20");
        assert_eq!(cfg.server[0].port, 49);
        assert_eq!(cfg.server[0].timeout, 7);
        assert_eq!(
            cfg.server[0]
                .shared_secret
                .as_ref()
                .unwrap()
                .expose_secret(),
            "per-server-secret",
        );

        // A missing per-server passkey uses the global passkey.
        assert_eq!(cfg.server[1].address, "192.0.2.10");
        assert_eq!(
            cfg.server[1]
                .shared_secret
                .as_ref()
                .unwrap()
                .expose_secret(),
            "default-secret",
        );
        // A missing per-server tcp_port uses port 49.
        assert_eq!(cfg.server[1].port, DEFAULT_TACACS_TCP_PORT);
        // A missing per-server timeout uses the global timeout.
        assert_eq!(cfg.server[1].timeout, 7);
    }

    #[test]
    fn missing_passkey_and_no_global_default_maps_unobfuscated_plain_tcp() {
        let mut servers = BTreeMap::new();
        servers.insert("192.0.2.50".to_string(), h(&[("priority", "1")]));
        let tables = SonicTacacsTables::new(SonicHash::new(), servers);
        let cfg = map_sonic_tables_to_tacacs_plus(&tables).expect("mapping succeeds");
        assert_eq!(cfg.server.len(), 1);
        assert_eq!(cfg.server[0].address, "192.0.2.50");
        assert_eq!(cfg.server[0].shared_secret, None);
    }

    #[test]
    fn empty_servers_table_maps_to_empty_config() {
        let tables = SonicTacacsTables::default();
        let cfg = map_sonic_tables_to_tacacs_plus(&tables).expect("empty ConfigDB must map");
        assert!(cfg.server.is_empty());
    }

    #[test]
    fn invalid_priority_is_an_error() {
        let mut servers = BTreeMap::new();
        servers.insert("192.0.2.99".to_string(), h(&[("priority", "70"), ("passkey", "x")]));
        let tables = SonicTacacsTables::new(SonicHash::new(), servers);
        let err = map_sonic_tables_to_tacacs_plus(&tables).unwrap_err();
        assert!(format!("{err:#}").contains("1..64"));
    }

    #[test]
    fn unknown_fields_are_warnings_not_errors() {
        let mut servers = BTreeMap::new();
        servers.insert(
            "192.0.2.10".to_string(),
            h(&[
                ("priority", "1"),
                ("passkey", "x"),
                ("operator_tag", "north-dc"),
            ]),
        );
        let tables = SonicTacacsTables::new(
            h(&[("auth_type", "pap"), ("ad_hoc_field", "ignored")]),
            servers,
        );
        let cfg = map_sonic_tables_to_tacacs_plus(&tables).expect("unknown fields are warnings");
        assert_eq!(cfg.server.len(), 1);
    }

    #[test]
    fn compatibility_rows_reject_tls_extension_fields() {
        let mut servers = BTreeMap::new();
        servers.insert(
            "tacacs.example.com".to_string(),
            h(&[("priority", "1"), ("domain_name", "tacacs.example.com")]),
        );
        let error =
            map_sonic_tables_to_tacacs_plus(&SonicTacacsTables::new(SonicHash::new(), servers))
                .expect_err("compatibility TLS extensions must be rejected");
        assert!(error
            .to_string()
            .contains("unsupported TLS field 'domain_name'"));
    }

    #[test]
    fn global_tls_extension_is_rejected() {
        let mut servers = BTreeMap::new();
        servers.insert("192.0.2.10".to_string(), h(&[("priority", "1")]));

        let error = map_sonic_tables_to_tacacs_plus(&SonicTacacsTables::new(
            h(&[("use_tls", "true")]),
            servers,
        ))
        .expect_err("global TLS extension must be rejected");
        assert!(error
            .to_string()
            .contains("unsupported TLS field 'use_tls'"));
    }

    fn tls_fields(priority: &str) -> SonicHash {
        h(&[
            ("priority", priority),
            ("psk_identity", "client"),
            ("psk_secret_ref", "epsk-object"),
        ])
    }

    #[test]
    fn typed_snapshot_orders_mixed_candidates_independent_of_insertion_order() {
        let mut compatibility = BTreeMap::new();
        compatibility.insert("192.0.2.30".to_owned(), h(&[("priority", "16")]));
        compatibility.insert("192.0.2.10".to_owned(), h(&[("priority", "48")]));
        let mut tls = BTreeMap::new();
        tls.insert("tls-b.example".to_owned(), tls_fields("32"));
        tls.insert("tls-a.example".to_owned(), tls_fields("32"));

        let parsed = ParsedSonicTables::from_tables(&SonicTacacsTables::with_extended_tables(
            SonicHash::new(),
            compatibility,
            tls,
            h(&[("local_listen_address", "127.0.0.1")]),
        ))
        .expect("typed snapshot");
        let order = parsed
            .candidates
            .iter()
            .map(|candidate| (candidate.priority(), candidate.normalized_host().clone()))
            .collect::<Vec<_>>();
        assert_eq!(
            order,
            [
                (48, NormalizedHost::Ip("192.0.2.10".parse().expect("IPv4"))),
                (32, NormalizedHost::Name("tls-a.example".to_owned())),
                (32, NormalizedHost::Name("tls-b.example".to_owned())),
                (16, NormalizedHost::Ip("192.0.2.30".parse().expect("IPv4"))),
            ]
        );
    }

    #[test]
    fn normalized_loopback_compatibility_alias_remains_in_canonical_source() {
        let mut compatibility = BTreeMap::new();
        compatibility.insert("localhost".to_owned(), h(&[("priority", "64")]));
        compatibility.insert("192.0.2.10".to_owned(), h(&[("priority", "16")]));
        let parsed = ParsedSonicTables::from_tables(&SonicTacacsTables::with_extended_tables(
            SonicHash::new(),
            compatibility,
            BTreeMap::new(),
            h(&[("local_listen_address", "::1"), ("local_listen_port", "49")]),
        ))
        .expect("typed snapshot");
        assert_eq!(parsed.candidates.len(), 2);
        assert_eq!(
            parsed.candidates[0].normalized_host(),
            &NormalizedHost::Name("localhost".to_owned())
        );
        assert_eq!(
            parsed.candidates[1].normalized_host(),
            &NormalizedHost::Ip("192.0.2.10".parse().expect("IPv4"))
        );
    }

    #[test]
    fn compatibility_loopback_forms_preserve_ports_and_source_rows() {
        for address in ["127.0.0.1", "::1", "::ffff:127.0.0.1", "localhost"] {
            let mut compatibility = BTreeMap::new();
            compatibility.insert(address.to_owned(), h(&[("priority", "64"), ("tcp_port", "49")]));
            compatibility
                .insert("192.0.2.30".to_owned(), h(&[("priority", "32"), ("tcp_port", "50")]));
            let parsed = ParsedSonicTables::from_tables(&SonicTacacsTables::with_extended_tables(
                SonicHash::new(),
                compatibility,
                BTreeMap::new(),
                h(&[
                    ("local_listen_address", "127.0.0.1"),
                    ("local_listen_port", "49"),
                ]),
            ))
            .expect("loopback compatibility snapshot");

            assert_eq!(parsed.candidates.len(), 2, "address {address}");
            assert_eq!(parsed.candidates[0].endpoint().port, 49);
            assert_eq!(parsed.candidates[1].endpoint().port, 50);
        }
    }

    #[test]
    fn mapping_preserves_tls_self_target_and_rejects_cross_table_duplicates() {
        let mut tls = BTreeMap::new();
        tls.insert("::ffff:127.0.0.1".to_owned(), tls_fields("48"));
        let parsed = ParsedSonicTables::from_tables(&SonicTacacsTables::with_extended_tables(
            SonicHash::new(),
            BTreeMap::new(),
            tls,
            h(&[
                ("local_listen_address", "127.0.0.1"),
                ("local_listen_port", "300"),
            ]),
        ))
        .expect("runtime filtering owns TLS self-target rejection");
        assert_eq!(parsed.candidates.len(), 1);
        assert!(
            matches!(&parsed.candidates[0], SonicCandidateRow::Tls(row) if row.psk_secret_ref == "epsk-object")
        );

        let mut compatibility = BTreeMap::new();
        compatibility.insert("EXAMPLE.test.".to_owned(), h(&[("priority", "16")]));
        let mut tls = BTreeMap::new();
        tls.insert("example.test".to_owned(), tls_fields("48"));
        let error = ParsedSonicTables::from_tables(&SonicTacacsTables::with_extended_tables(
            SonicHash::new(),
            compatibility,
            tls,
            SonicHash::new(),
        ))
        .expect_err("normalized duplicate names must fail");
        assert!(error
            .to_string()
            .contains("duplicate normalized logical name"));

        let mut compatibility = BTreeMap::new();
        compatibility
            .insert("192.0.2.10".to_owned(), h(&[("priority", "16"), ("tcp_port", "449")]));
        let mut tls = BTreeMap::new();
        let mut matching_tls = tls_fields("48");
        matching_tls.insert("tcp_port".to_owned(), "449".to_owned());
        tls.insert("::ffff:192.0.2.10".to_owned(), matching_tls);
        let error = ParsedSonicTables::from_tables(&SonicTacacsTables::with_extended_tables(
            SonicHash::new(),
            compatibility,
            tls,
            SonicHash::new(),
        ))
        .expect_err("normalized duplicate endpoints must fail");
        assert!(error.to_string().contains("duplicate normalized endpoint"));
    }

    #[test]
    fn tls_and_forwarder_fields_are_strictly_validated_without_values_in_errors() {
        let mut tls = BTreeMap::new();
        tls.insert(
            "192.0.2.20".to_owned(),
            h(&[
                ("sni_enabled", "enabled"),
                ("psk_identity", "sensitive-identity"),
                ("psk_secret_ref", "sensitive-reference"),
            ]),
        );
        let error = ParsedSonicTables::from_tables(&SonicTacacsTables::with_extended_tables(
            SonicHash::new(),
            BTreeMap::new(),
            tls,
            SonicHash::new(),
        ))
        .expect_err("non-canonical TLS boolean must fail");
        let message = error.to_string();
        assert!(message.contains("sni_enabled must be true or false"));
        assert!(!message.contains("sensitive-identity"));
        assert!(!message.contains("sensitive-reference"));

        let error = ParsedSonicTables::from_tables(&SonicTacacsTables::with_extended_tables(
            SonicHash::new(),
            BTreeMap::new(),
            BTreeMap::new(),
            h(&[("local_listen_address", "192.0.2.30")]),
        ))
        .expect_err("non-loopback listener must fail");
        assert!(error.to_string().contains("must be loopback"));
    }

    #[test]
    fn forwarder_settings_apply_default_port_and_support_ipv6_loopback() {
        let settings = SonicForwarderSettings::from_hash(&h(&[("local_listen_address", "::1")]))
            .expect("valid forwarder")
            .expect("configured forwarder");

        assert_eq!(settings.listen_address(), "::1".parse::<IpAddr>().expect("IPv6"));
        assert_eq!(settings.listen_port(), 49);
        assert_eq!(settings.socket_address(), "[::1]:49".parse().expect("socket"));
        let local = settings.local_services();
        let prepared = tacacsrs_config::local_services::prepare_local_services(&local).unwrap();
        assert!(prepared.client_api().is_some());
        assert!(prepared.tacacs_proxy().is_some());
    }

    #[test]
    fn host_normalization_preserves_distinct_loopback_destinations() {
        assert_ne!(normalize_host("127.0.0.1"), normalize_host("127.0.0.2"));
        assert_ne!(normalize_host("127.0.0.1"), normalize_host("::1"));
        assert_ne!(normalize_host("localhost"), normalize_host("::1"));
        assert_eq!(normalize_host("127.0.0.1"), normalize_host("::ffff:127.0.0.1"));
    }

    #[test]
    fn deleted_and_malformed_forwarder_rows_are_distinct() {
        assert_eq!(
            SonicForwarderSettings::from_hash(&SonicHash::new()).expect("deleted row"),
            None
        );

        let error = SonicForwarderSettings::from_hash(&h(&[
            ("local_listen_address", "127.0.0.1"),
            ("local_listen_port", "0"),
        ]))
        .expect_err("zero port must be rejected");
        assert!(error.to_string().contains("1..65535"));
    }

    #[test]
    fn forwarder_listener_patch_keeps_both_services_and_the_row_endpoint() {
        use tacacsrs_config::local_services::{LocalServicesPatch, ServiceSelection};

        let settings = SonicForwarderSettings::from_hash(&h(&[
            ("local_listen_address", "127.0.0.1"),
            ("local_listen_port", "49"),
        ]))
        .unwrap()
        .unwrap();
        let patched = settings
            .local_services_with(&LocalServicesPatch {
                client_api_endpoint: Some("/run/tacacs/custom.sock".to_owned()),
                tacacs_proxy_endpoint: Some("127.0.0.1:49".to_owned()),
                services: Some(ServiceSelection::Both),
                ..LocalServicesPatch::default()
            })
            .unwrap();
        assert_eq!(patched.client_api_endpoint, "/run/tacacs/custom.sock");
        assert!(patched.client_api_enabled && patched.tacacs_proxy_enabled);
        for patch in [
            LocalServicesPatch {
                services: Some(ServiceSelection::ClientApi),
                ..LocalServicesPatch::default()
            },
            LocalServicesPatch {
                tacacs_proxy_endpoint: Some("127.0.0.1:50".to_owned()),
                ..LocalServicesPatch::default()
            },
        ] {
            assert!(settings.local_services_with(&patch).is_err(), "accepted {patch:?}");
        }
    }

    #[test]
    fn listener_patch_check_rejects_invalid_values_without_a_forwarder_row() {
        use tacacsrs_config::local_services::LocalServicesPatch;

        for patch in [
            LocalServicesPatch {
                tacacs_proxy_endpoint: Some("192.0.2.1:49".to_owned()),
                ..LocalServicesPatch::default()
            },
            LocalServicesPatch {
                tacacs_proxy_endpoint: Some("127.0.0.1:0".to_owned()),
                ..LocalServicesPatch::default()
            },
            LocalServicesPatch {
                tacacs_proxy_endpoint: Some("localhost:49".to_owned()),
                ..LocalServicesPatch::default()
            },
            LocalServicesPatch {
                unix_socket_mode: Some(0o1000),
                ..LocalServicesPatch::default()
            },
            LocalServicesPatch {
                proxy_shared_secret: tacacsrs_config::local_services::parse_local_services(
                    br#"{"tacacsrs:local-services":{"tacacs-proxy-enabled":true,"tacacs-proxy-endpoint":"127.0.0.1:49","proxy-credential-source":"inline","proxy-shared-secret":"secret"}}"#,
                )
                .unwrap()
                .proxy_shared_secret,
                ..LocalServicesPatch::default()
            },
        ] {
            assert!(check_listener_patch(&patch).is_err(), "accepted {patch:?}");
        }
        check_listener_patch(&LocalServicesPatch {
            tacacs_proxy_endpoint: Some("127.0.0.1:4949".to_owned()),
            unix_socket_mode: Some(0o660),
            ..LocalServicesPatch::default()
        })
        .unwrap();
    }

    #[test]
    fn tls_unknown_fields_invalid_ids_and_duplicate_groups_are_rejected() {
        for fields in [
            h(&[
                ("psk_identity", "client"),
                ("psk_secret_ref", "epsk-object"),
                ("cipher_suites", "unsupported"),
            ]),
            h(&[("psk_identity", "client"), ("psk_secret_ref", "../escape")]),
            h(&[
                ("psk_identity", "client"),
                ("psk_secret_ref", "epsk-object"),
                ("psk_key_exchange_groups", "x25519:x25519"),
            ]),
        ] {
            let mut tls = BTreeMap::new();
            tls.insert("192.0.2.20".to_owned(), fields);
            ParsedSonicTables::from_tables(&SonicTacacsTables::with_extended_tables(
                SonicHash::new(),
                BTreeMap::new(),
                tls,
                SonicHash::new(),
            ))
            .expect_err("invalid TLS row must fail");
        }
    }

    #[test]
    fn deferred_certificate_and_mutual_tls_fields_are_explicitly_rejected() {
        for field in [
            "client_certificate_ref",
            "client_private_key_ref",
            "server_ca_certificate_ref",
            "server_end_entity_certificate_ref",
            "mutual_tls_enabled",
        ] {
            let mut fields = tls_fields("48");
            fields.insert(field.to_owned(), "sensitive-deferred-value".to_owned());
            let mut tls = BTreeMap::new();
            tls.insert("192.0.2.20".to_owned(), fields);
            let error = ParsedSonicTables::from_tables(&SonicTacacsTables::with_extended_tables(
                SonicHash::new(),
                BTreeMap::new(),
                tls,
                SonicHash::new(),
            ))
            .expect_err("deferred certificate field must fail");
            let message = error.to_string();
            assert!(message.contains(field));
            assert!(!message.contains("sensitive-deferred-value"));
        }
    }

    #[test]
    fn tls_epsk_row_maps_to_central_rfc_identity_without_inline_material() {
        let mut tls = BTreeMap::new();
        tls.insert(
            "tacacs.example.test".to_owned(),
            h(&[
                ("priority", "48"),
                ("tcp_port", "449"),
                ("timeout", "10"),
                ("domain_name", "sni.example.test"),
                ("sni_enabled", "true"),
                ("single_connection", "true"),
                ("psk_identity", "client-identity"),
                ("psk_secret_ref", "epsk-object-01"),
                ("psk_hash", "sha-384"),
                ("psk_key_exchange", "psk-dhe"),
                ("psk_key_exchange_groups", "x25519:secp384r1"),
            ]),
        );
        let config = map_sonic_tables_to_tacacs_plus(&SonicTacacsTables::with_extended_tables(
            SonicHash::new(),
            BTreeMap::new(),
            tls,
            SonicHash::new(),
        ))
        .expect("central EPSK mapping");

        let server = &config.server[0];
        assert_eq!(server.address, "tacacs.example.test");
        assert_eq!(server.port, 449);
        assert_eq!(server.timeout, 10);
        assert_eq!(server.domain_name.as_deref(), Some("sni.example.test"));
        assert_eq!(server.sni_enabled, Some(true));
        assert!(server.single_connection);
        assert!(server.shared_secret.is_none());
        assert!(server.server_authentication.is_none());
        let epsk = server
            .client_identity
            .as_ref()
            .and_then(|identity| identity.tls13_epsk.as_ref())
            .expect("central EPSK identity");
        assert!(epsk.inline_definition.is_none());
        assert_eq!(epsk.central_keystore_reference.as_deref(), Some("epsk-object-01"));
        assert_eq!(epsk.external_identity, "client-identity");
        assert_eq!(epsk.hash, EpskSupportedHash::Sha384);
        assert_eq!(
            epsk.psk_dhe_ke_groups,
            [
                PskDheKeSupportedGroup::X25519,
                PskDheKeSupportedGroup::Secp384r1
            ]
        );
    }

    #[test]
    fn tls_port_defaults_to_rfc9887_and_preserves_explicit_ports() {
        for (configured, expected) in [(None, 300), (Some("449"), 449), (Some("9449"), 9449)] {
            let mut fields = tls_fields("48");
            if let Some(port) = configured {
                fields.insert("tcp_port".to_owned(), port.to_owned());
            }
            let tables = SonicTacacsTables::with_extended_tables(
                SonicHash::new(),
                BTreeMap::from([("192.0.2.10".to_owned(), h(&[("priority", "16")]))]),
                BTreeMap::from([("192.0.2.20".to_owned(), fields)]),
                SonicHash::new(),
            );
            let canonical = map_sonic_tables_to_tacacs_plus(&tables).unwrap();
            assert_eq!(canonical.server[0].port, expected);
            assert_eq!(canonical.server[1].port, 49);
        }
    }

    #[test]
    fn tls_epsk_exchange_defaults_and_psk_only_map_distinctly() {
        let mut tls = BTreeMap::new();
        tls.insert("dhe.example.test".to_owned(), tls_fields("48"));
        tls.insert(
            "only.example.test".to_owned(),
            h(&[
                ("priority", "32"),
                ("psk_identity", "client"),
                ("psk_secret_ref", "epsk-only"),
                ("psk_key_exchange", "psk-only"),
            ]),
        );
        let config = map_sonic_tables_to_tacacs_plus(&SonicTacacsTables::with_extended_tables(
            SonicHash::new(),
            BTreeMap::new(),
            tls,
            SonicHash::new(),
        ))
        .expect("EPSK exchange mapping");

        let dhe = config.server[0]
            .client_identity
            .as_ref()
            .and_then(|identity| identity.tls13_epsk.as_ref())
            .expect("default DHE EPSK");
        assert_eq!(dhe.psk_dhe_ke_groups, tacacsrs_config::builders::DEFAULT_PSK_DHE_KE_GROUPS);
        assert_eq!(dhe.hash, EpskSupportedHash::Sha256);

        let psk_only = config.server[1]
            .client_identity
            .as_ref()
            .and_then(|identity| identity.tls13_epsk.as_ref())
            .expect("PSK-only EPSK");
        assert!(psk_only.psk_dhe_ke_groups.is_empty());
    }

    #[test]
    fn mixed_tcp_and_tls_projection_preserves_typed_priority_order() {
        let mut compatibility = BTreeMap::new();
        compatibility.insert("192.0.2.10".to_owned(), h(&[("priority", "16")]));
        let mut tls = BTreeMap::new();
        tls.insert("tls.example.test".to_owned(), tls_fields("48"));
        let config = map_sonic_tables_to_tacacs_plus(&SonicTacacsTables::with_extended_tables(
            SonicHash::new(),
            compatibility,
            tls,
            SonicHash::new(),
        ))
        .expect("mixed projection");

        assert_eq!(
            config
                .server
                .iter()
                .map(|server| server.address.as_str())
                .collect::<Vec<_>>(),
            ["tls.example.test", "192.0.2.10"]
        );
        assert!(config.server[0].client_identity.is_some());
        assert!(config.server[1].client_identity.is_none());
    }

    #[test]
    fn per_server_src_ip_takes_precedence_over_global_src_intf() {
        let mut servers = BTreeMap::new();
        servers.insert(
            "192.0.2.10".to_string(),
            h(&[("priority", "1"), ("passkey", "x"), ("src_ip", "10.0.0.1")]),
        );
        let cfg = map_sonic_tables_to_tacacs_plus(&SonicTacacsTables::new(
            h(&[("src_intf", "Management0")]),
            servers,
        ))
        .expect("mapping succeeds");
        assert_eq!(cfg.server[0].source_ip.as_deref(), Some("10.0.0.1"));
        assert_eq!(cfg.server[0].source_interface, None);
    }

    #[test]
    fn binding_extensions_apply_to_both_tables_and_preserve_rfc_source_semantics() {
        let mut compatibility = BTreeMap::new();
        compatibility.insert(
            "192.0.2.10".to_owned(),
            h(&[
                ("src_ip", "192.0.2.1"),
                ("vrf_name", "mgmt-vrf"),
                ("egress_intf", "mgmt0"),
                ("binding_policy", "strict"),
            ]),
        );
        let mut tls = BTreeMap::new();
        let mut fields = tls_fields("48");
        fields.insert("src_intf".to_owned(), "source0".to_owned());
        tls.insert("tls.example.test".to_owned(), fields);
        let config = map_sonic_tables_to_tacacs_plus(&SonicTacacsTables::with_extended_tables(
            h(&[("egress_intf", "data0"), ("binding_policy", "best-effort")]),
            compatibility,
            tls,
            SonicHash::new(),
        ))
        .unwrap();
        let tls = &config.server[0];
        assert_eq!(tls.source_interface.as_deref(), Some("source0"));
        assert_eq!(tls.egress_interface.as_deref(), Some("data0"));
        assert_eq!(tls.binding_policy, tacacsrs_config::tacacsrs::BindingPolicy::BestEffort);
        let tcp = &config.server[1];
        assert_eq!(tcp.source_ip.as_deref(), Some("192.0.2.1"));
        assert_eq!(tcp.source_interface, None);
        assert_eq!(tcp.egress_interface.as_deref(), Some("mgmt0"));
        assert_eq!(tcp.vrf_instance.as_deref(), Some("mgmt-vrf"));
        assert_eq!(tcp.binding_policy, tacacsrs_config::tacacsrs::BindingPolicy::Strict);
    }

    #[test]
    fn sonic_vrf_and_alias_normalize_for_both_server_tables() {
        for (canonical, alias, expected) in [
            (None, None, None),
            (Some("mgmt"), None, Some("mgmt")),
            (Some("default"), None, None),
            (Some(""), None, None),
            (None, Some("mgmt-vrf"), Some("mgmt-vrf")),
            (None, Some("default"), None),
            (Some("mgmt"), Some("mgmt"), Some("mgmt")),
            (Some("default"), Some(""), None),
            (Some(""), Some("default"), None),
        ] {
            for tls in [false, true] {
                let mut fields = if tls {
                    tls_fields("1")
                } else {
                    SonicHash::new()
                };
                if let Some(value) = canonical {
                    fields.insert("vrf".to_owned(), value.to_owned());
                }
                if let Some(value) = alias {
                    fields.insert("vrf_name".to_owned(), value.to_owned());
                }
                let rows = BTreeMap::from([("192.0.2.49".to_owned(), fields)]);
                let tables = if tls {
                    SonicTacacsTables::with_extended_tables(
                        SonicHash::new(),
                        BTreeMap::new(),
                        rows,
                        SonicHash::new(),
                    )
                } else {
                    SonicTacacsTables::new(SonicHash::new(), rows)
                };
                let config = map_sonic_tables_to_tacacs_plus(&tables).unwrap();
                assert_eq!(config.server[0].vrf_instance.as_deref(), expected);
            }
        }
    }

    #[test]
    fn sonic_vrf_conflicts_and_invalid_canonical_values_fail_both_tables() {
        for (canonical, alias) in [
            ("mgmt", Some("other-vrf")),
            ("mgmt", Some("default")),
            ("default", Some("mgmt")),
            ("", Some("mgmt")),
            ("other-vrf", None),
        ] {
            for tls in [false, true] {
                let mut fields = if tls {
                    tls_fields("1")
                } else {
                    SonicHash::new()
                };
                fields.insert("vrf".to_owned(), canonical.to_owned());
                if let Some(value) = alias {
                    fields.insert("vrf_name".to_owned(), value.to_owned());
                }
                let rows = BTreeMap::from([("192.0.2.49".to_owned(), fields)]);
                let tables = if tls {
                    SonicTacacsTables::with_extended_tables(
                        SonicHash::new(),
                        BTreeMap::new(),
                        rows,
                        SonicHash::new(),
                    )
                } else {
                    SonicTacacsTables::new(SonicHash::new(), rows)
                };
                assert!(map_sonic_tables_to_tacacs_plus(&tables).is_err());
            }
        }
    }

    #[test]
    fn invalid_binding_extensions_fail_mapping() {
        for fields in [
            h(&[("egress_intf", "bad/name")]),
            h(&[("binding_policy", "ignore")]),
            h(&[("src_ip", "not-an-ip")]),
        ] {
            let tables = SonicTacacsTables::new(
                SonicHash::new(),
                BTreeMap::from([("192.0.2.49".to_owned(), fields)]),
            );
            assert!(map_sonic_tables_to_tacacs_plus(&tables).is_err());
        }
    }

    #[test]
    fn priority_orders_failover_with_stable_address_tiebreak() {
        let mut servers = BTreeMap::new();
        for (addr, prio) in [
            ("192.0.2.30", "1"),
            ("192.0.2.10", "1"),
            ("192.0.2.20", "2"),
        ] {
            servers.insert(addr.to_string(), h(&[("priority", prio), ("passkey", "x")]));
        }
        let cfg =
            map_sonic_tables_to_tacacs_plus(&SonicTacacsTables::new(SonicHash::new(), servers))
                .expect("mapping succeeds");
        let order = cfg
            .server
            .iter()
            .map(|s| s.address.clone())
            .collect::<Vec<_>>();
        assert_eq!(order, vec!["192.0.2.20", "192.0.2.10", "192.0.2.30"]);
    }

    #[test]
    fn inserting_higher_priority_server_keeps_existing_server_names_stable() {
        let mut previous_servers = BTreeMap::new();
        previous_servers
            .insert("192.0.2.20".to_string(), h(&[("priority", "5"), ("passkey", "x")]));
        let previous = map_sonic_tables_to_tacacs_plus(&SonicTacacsTables::new(
            SonicHash::new(),
            previous_servers,
        ))
        .expect("previous mapping succeeds");

        let mut new_servers = BTreeMap::new();
        new_servers.insert("192.0.2.10".to_string(), h(&[("priority", "10"), ("passkey", "x")]));
        new_servers.insert("192.0.2.20".to_string(), h(&[("priority", "5"), ("passkey", "x")]));
        let new =
            map_sonic_tables_to_tacacs_plus(&SonicTacacsTables::new(SonicHash::new(), new_servers))
                .expect("new mapping succeeds");

        let delta = ConfigDelta::diff(Some(&previous), &new);
        assert_eq!(delta.added_servers, vec!["sonic-server-192.0.2.10"]);
        assert!(delta.removed_servers.is_empty());
        assert!(delta.modified_servers.is_empty());
        assert_eq!(new.server[1].name, "sonic-server-192.0.2.20");
    }
}

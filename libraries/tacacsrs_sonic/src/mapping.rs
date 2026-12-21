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
//! TACPLUS_AGENT|global                              transport_mode "both"
//!                                                   local_listen_address "127.0.0.1"
//!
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
use std::net::{IpAddr, SocketAddr};
use std::path::Path;

use anyhow::{bail, ensure, Context};

use tacacsrs_config::local_services::{LocalServicesPatch, prepare_local_services};
use tacacsrs_config::tacacsrs::{
    CertificateRevocation, ConnectPreflight, Enforcement, FailoverStrategy, LocalServices,
    ProxyCredentialSource, RuntimePolicy,
};
use tacacsrs_config::{
    PskDheKeSupportedGroup, TacacsPlus, TacacsPlusServerBuilder, TacacsPlusServerType,
    ValidationOptions, ValidationRelaxation,
};

use crate::tls::SonicTlsCredentials;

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
/// Use [`SonicTacacsTables::with_extended_tables`] with the four Redis tables. Then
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
    /// Rows of `TACPLUS_AGENT`, keyed by row name.
    pub agent: BTreeMap<String, SonicHash>,
}

impl std::fmt::Debug for SonicTacacsTables {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("SonicTacacsTables")
            .field("global_column_count", &self.global.len())
            .field("servers_row_count", &self.servers.len())
            .field("tls_servers_row_count", &self.tls_servers.len())
            .field("agent_row_count", &self.agent.len())
            .finish()
    }
}

impl SonicTacacsTables {
    /// Constructs a partial snapshot. Add `agent["global"]` before mapping.
    #[must_use]
    pub fn new(global: SonicHash, servers: BTreeMap<String, SonicHash>) -> Self {
        Self {
            global,
            servers,
            tls_servers: BTreeMap::new(),
            agent: BTreeMap::new(),
        }
    }

    /// Constructs a complete snapshot including central-agent settings.
    #[must_use]
    pub fn with_extended_tables(
        global: SonicHash,
        servers: BTreeMap<String, SonicHash>,
        tls_servers: BTreeMap<String, SonicHash>,
        agent: BTreeMap<String, SonicHash>,
    ) -> Self {
        Self {
            global,
            servers,
            tls_servers,
            agent,
        }
    }

    /// Returns `true` if the snapshot contains no rows.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.global.is_empty()
            && self.servers.is_empty()
            && self.tls_servers.is_empty()
            && self.agent.is_empty()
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

const AGENT_GLOBAL: &str = "TACPLUS_AGENT|global";

// ConfigDB uses the generated Rust field names but stores all numbers as strings.
macro_rules! number_fields {
    ($hash:expr, $target:ident, $($name:ident),+ $(,)?) => {
        $(if let Some(value) = $hash.get(stringify!($name)) {
            $target.$name = value.parse().context(concat!("invalid TACPLUS_AGENT field ", stringify!($name)))?;
        })+
    };
}

macro_rules! policy_row {
    ($policy:ident, $row:ident, $container:ident, $($field:ident),+ $(,)?) => {{
        reject_unknown_fields(
            concat!("TACPLUS_AGENT|", stringify!($container)),
            $row,
            &[$(stringify!($field)),+],
        )?;
        let limits = $policy.$container.get_or_insert_default();
        number_fields!($row, limits, $($field),+);
    }};
}

macro_rules! operation_row {
    ($policy:ident, $row:ident, $operation:ident $(, $extra:ident)?) => {
        policy_row!(
            $policy, $row, $operation,
            request_timeout_seconds,
            max_body_length,
            max_in_flight_requests,
            max_queued_requests,
            max_packets_per_second,
            $($extra,)?
        )
    };
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TransportMode {
    Tcp,
    Tls,
    Both,
}

#[derive(Clone, Debug)]
struct AgentSettings {
    mode: TransportMode,
    services: LocalServices,
    policy: RuntimePolicy,
    revocation: Option<CertificateRevocation>,
}

impl AgentSettings {
    fn parse(rows: &BTreeMap<String, SonicHash>, global: &SonicGlobal) -> anyhow::Result<Self> {
        let hash = rows
            .get("global")
            .context("TACPLUS_AGENT|global is required")?;
        reject_unknown_fields(
            AGENT_GLOBAL,
            hash,
            &[
                "enabled",
                "use_agent",
                "transport_mode",
                "tacacs_proxy_enabled",
                "local_listen_address",
                "local_listen_port",
                "proxy_credential_source",
                "client_api_enabled",
                "client_api_endpoint",
                "unix_socket_mode",
                "max_connections",
                "max_client_api_streams",
                "connection_idle_timeout_seconds",
                "credential_refresh_interval_seconds",
                "credential_stale_timeout_seconds",
                "source_stale_timeout_seconds",
                "shutdown_timeout_seconds",
                "failover_recovery_interval_seconds",
                "upstream_connection_idle_timeout_seconds",
                "max_upstream_packets_per_second",
                "max_packet_body_length",
                "max_proxy_sessions_per_connection",
                "proxy_frame_read_timeout_seconds",
                "client_api_failover_strategy",
                "tacacs_proxy_failover_strategy",
                "connect_preflight",
            ],
        )?;
        let mode = match required_non_empty_field(AGENT_GLOBAL, hash, "transport_mode")? {
            "tcp" => TransportMode::Tcp,
            "tls" => TransportMode::Tls,
            "both" => TransportMode::Both,
            _ => bail!("TACPLUS_AGENT|global.transport_mode must be tcp, tls or both"),
        };
        let services = agent_services(hash, global)?;
        let mut policy = RuntimePolicy::default();
        number_fields!(
            hash,
            policy,
            credential_refresh_interval_seconds,
            credential_stale_timeout_seconds,
            source_stale_timeout_seconds,
            shutdown_timeout_seconds,
            failover_recovery_interval_seconds,
            upstream_connection_idle_timeout_seconds,
            max_upstream_packets_per_second,
            max_packet_body_length,
            max_proxy_sessions_per_connection,
            proxy_frame_read_timeout_seconds,
        );
        for (field, strategy) in [
            ("client_api_failover_strategy", &mut policy.client_api_failover_strategy),
            ("tacacs_proxy_failover_strategy", &mut policy.tacacs_proxy_failover_strategy),
        ] {
            if let Some(value) = hash.get(field) {
                *strategy = FailoverStrategy::from_rfc7951_str(value)
                    .with_context(|| format!("invalid {AGENT_GLOBAL}.{field}"))?;
            }
        }
        if let Some(value) = hash.get("connect_preflight") {
            policy.connect_preflight = ConnectPreflight::from_rfc7951_str(value)
                .context("invalid TACPLUS_AGENT|global.connect_preflight")?;
        }
        let mut revocation = None;
        for (name, row) in rows {
            match name.as_str() {
                "global" => {}
                "certificate_revocation" => revocation = Some(parse_revocation(row)?),
                "candidate_preparation" => policy_row!(
                    policy,
                    row,
                    candidate_preparation,
                    timeout_seconds,
                    max_resolution_requests,
                    max_retained_material_bytes,
                ),
                "authentication" => {
                    operation_row!(policy, row, authentication, prompt_idle_timeout_seconds)
                }
                "authorization" => operation_row!(policy, row, authorization),
                "accounting" => operation_row!(policy, row, accounting),
                _ => bail!("unsupported TACPLUS_AGENT row"),
            }
        }
        tacacsrs_config::policy::validate_runtime_policy(&policy)?;
        Ok(Self {
            mode,
            services,
            policy,
            revocation,
        })
    }
}

fn distribution_points(row: &SonicHash, field: &str) -> anyhow::Result<Vec<String>> {
    // SONiC encodes list-valued fields with a trailing '@' and comma separators.
    match (row.get(field), row.get(&format!("{field}@"))) {
        (Some(_), Some(_)) => bail!("duplicate {field} list"),
        (None, None) => Ok(Vec::new()),
        (Some(value), None) | (None, Some(value)) => value
            .split(',')
            .map(|item| {
                ensure!((1..=2048).contains(&item.len()), "invalid {field} length");
                Ok(item.to_owned())
            })
            .collect(),
    }
}

fn parse_revocation(row: &SonicHash) -> anyhow::Result<CertificateRevocation> {
    const NAME: &str = "TACPLUS_AGENT|certificate_revocation";
    reject_unknown_fields(
        NAME,
        row,
        &[
            "enforcement",
            "soft_fail_grace_seconds",
            "allowed_distribution_point",
            "allowed_distribution_point@",
            "prefetch_distribution_point",
            "prefetch_distribution_point@",
            "allow_private_addresses",
            "fetch_timeout_seconds",
            "max_crl_bytes",
            "cache_directory",
        ],
    )?;
    let enforcement = match row.get("enforcement").map(String::as_str) {
        None | Some("hard-fail") => Enforcement::HardFail,
        Some("soft-fail") => Enforcement::SoftFail,
        Some("warn-only") => Enforcement::WarnOnly,
        _ => bail!("invalid certificate_revocation enforcement"),
    };
    if let Some(directory) = row.get("cache_directory") {
        let path = Path::new(directory);
        ensure!(
            directory.len() <= 4096
                && !directory.contains('\0')
                && path.starts_with("/var/cache/tacacs")
                && !path
                    .components()
                    .any(|part| part == std::path::Component::ParentDir),
            "certificate_revocation.cache_directory must be under /var/cache/tacacs"
        );
    }
    let mut settings = CertificateRevocation {
        enforcement,
        allowed_distribution_point: distribution_points(row, "allowed_distribution_point")?,
        prefetch_distribution_point: distribution_points(row, "prefetch_distribution_point")?,
        allow_private_addresses: parse_optional_bool(
            NAME,
            "allow_private_addresses",
            row.get("allow_private_addresses"),
            true,
        )?,
        cache_directory: row.get("cache_directory").cloned(),
        ..Default::default()
    };
    number_fields!(row, settings, soft_fail_grace_seconds, fetch_timeout_seconds, max_crl_bytes);
    Ok(settings)
}

pub(crate) fn bootstrap_services(patch: &LocalServicesPatch) -> anyhow::Result<LocalServices> {
    ensure!(
        patch.services.is_none()
            && patch.tacacs_proxy_endpoint.is_none()
            && patch.proxy_credential_source.is_none()
            && patch.proxy_shared_secret.is_none(),
        "SONiC host overrides may select only the Client API socket and mode"
    );
    let services = patch.apply(LocalServices {
        tacacs_proxy_enabled: true,
        ..Default::default()
    })?;
    check_mode(services.unix_socket_mode)?;
    Ok(services)
}

fn check_mode(mode: u16) -> anyhow::Result<()> {
    ensure!(mode <= 0o777 && mode & 0o007 == 0, "unix_socket_mode must not grant access to others");
    Ok(())
}

fn agent_services(hash: &SonicHash, global: &SonicGlobal) -> anyhow::Result<LocalServices> {
    let mut services = LocalServices {
        tacacs_proxy_enabled: parse_optional_bool(
            AGENT_GLOBAL,
            "tacacs_proxy_enabled",
            hash.get("tacacs_proxy_enabled"),
            true,
        )?,
        client_api_enabled: parse_optional_bool(
            AGENT_GLOBAL,
            "client_api_enabled",
            hash.get("client_api_enabled"),
            true,
        )?,
        ..Default::default()
    };
    if services.tacacs_proxy_enabled {
        let address = required_non_empty_field(AGENT_GLOBAL, hash, "local_listen_address")?
            .parse::<IpAddr>()
            .context("local_listen_address must be an IP address")?
            .to_canonical();
        ensure!(address.is_loopback(), "local_listen_address must be loopback");
        let port = parse_optional_port(
            AGENT_GLOBAL,
            hash.get("local_listen_port"),
            DEFAULT_TACACS_TCP_PORT,
        )?;
        services.tacacs_proxy_endpoint = Some(SocketAddr::new(address, port).to_string());
        match hash.get("proxy_credential_source").map(String::as_str) {
            None | Some("none") => {}
            Some("global") => {
                let passkey = global
                    .selected_passkey()?
                    .context("proxy_credential_source global requires TACPLUS|global.passkey")?;
                services.proxy_credential_source = ProxyCredentialSource::Inline;
                services.proxy_shared_secret =
                    Some(tacacsrs_secrets::SecretString::new(passkey.to_owned()));
            }
            _ => bail!("proxy_credential_source must be none or global"),
        }
    } else {
        ensure!(
            ![
                "local_listen_address",
                "local_listen_port",
                "proxy_credential_source"
            ]
            .iter()
            .any(|key| hash.contains_key(*key)),
            "Disabled TACACS+ proxy cannot have listener or credential settings"
        );
    }
    if let Some(endpoint) = hash.get("client_api_endpoint") {
        ensure!(
            Path::new(endpoint).starts_with("/run/tacacs")
                && Path::new(endpoint) != Path::new("/run/tacacs"),
            "client_api_endpoint must be under /run/tacacs"
        );
        services.client_api_endpoint.clone_from(endpoint);
    }
    if let Some(mode) = hash.get("unix_socket_mode") {
        ensure!(mode.bytes().all(|c| matches!(c, b'0'..=b'7')), "unix_socket_mode must be octal");
        services.unix_socket_mode =
            u16::from_str_radix(mode, 8).context("invalid unix_socket_mode")?;
        check_mode(services.unix_socket_mode)?;
    }
    number_fields!(
        hash,
        services,
        max_connections,
        max_client_api_streams,
        connection_idle_timeout_seconds
    );
    prepare_local_services(&services)?;
    Ok(services)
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
    credentials: SonicTlsCredentials,
    server_type: TacacsPlusServerType,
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
            "tls_profile_id",
            "tls_ca_certificate",
            "tls_client_certificate",
            "tls_client_private_key",
            "tls_client_pem",
            "server_type",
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
        Ok(Self {
            address: address.to_owned(),
            normalized_host: normalize_host(address),
            priority,
            tcp_port,
            timeout,
            domain_name,
            sni_enabled,
            single_connection,
            credentials: SonicTlsCredentials::parse(&row_name, hash)?,
            server_type: hash.get("server_type").map_or_else(
                || Ok(TacacsPlusServerType::all()),
                |value| parse_server_type(value),
            )?,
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
            self.server_type,
            self.address.clone(),
            self.tcp_port,
        )
        .with_timeout(self.timeout)
        .build();
        server.domain_name.clone_from(&self.domain_name);
        server.sni_enabled = Some(self.sni_enabled);
        server.single_connection = self.single_connection;
        self.binding.apply(&mut server, global);
        self.credentials.apply(&mut server);
        server
    }
}

/// Translates a SONiC ConfigDB snapshot into the YANG `TacacsPlus` root.
///
/// `TACPLUS_AGENT|global.transport_mode` selects the eligible tables. When
/// both are eligible, TLS servers precede all TCP servers. Within each table
/// servers sort by descending priority, then normalized address and port.
///
/// A missing per-server field uses the related `TACPLUS|global` value. This
/// behavior matches SONiC `pam_tacplus`.
/// TLS rows map to certificate or EPSK references. The mapper never
/// reads provider files or places resolved key bytes into generated values.
///
/// # Errors
///
/// Returns an error for missing agent settings, invalid rows or invalid policy.
pub fn map_sonic_tables_to_tacacs_plus(tables: &SonicTacacsTables) -> anyhow::Result<TacacsPlus> {
    Ok(map_snapshot(tables)?.config)
}

pub(crate) struct MappedSnapshot {
    pub(crate) config: TacacsPlus,
    pub(crate) services: LocalServices,
    pub(crate) policy: RuntimePolicy,
}

pub(crate) fn map_snapshot(tables: &SonicTacacsTables) -> anyhow::Result<MappedSnapshot> {
    let parsed = ParsedSonicTables::from_tables(tables)?;
    let mut config = TacacsPlus::empty();
    config.certificate_revocation = parsed.agent.revocation;
    config.server = parsed
        .candidates
        .iter()
        .map(|row| match row {
            SonicCandidateRow::Compatibility(row) => row.to_server(&parsed.global),
            SonicCandidateRow::Tls(row) => row.to_server(&parsed.global),
        })
        .collect();
    ensure!(
        config.certificate_revocation.is_some()
            || !config
                .server
                .iter()
                .any(|server| server.server_authentication.is_some()),
        "mTLS requires TACPLUS_AGENT|certificate_revocation.allowed_distribution_point"
    );
    let validation_options = ValidationOptions::new()
        .with_relaxation(ValidationRelaxation::AllowPlainTcpWithoutSharedSecret);
    if config.server.is_empty() {
        tacacsrs_config::revocation_settings(&config)?;
    } else {
        tacacsrs_config::validation::validate_config_with_options(&config, &validation_options)
            .context("SONiC ConfigDB rows produced an invalid TACACS+ configuration")?;
    }
    Ok(MappedSnapshot {
        config,
        services: parsed.agent.services,
        policy: parsed.agent.policy,
    })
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
    agent: AgentSettings,
    candidates: Vec<SonicCandidateRow>,
}

impl ParsedSonicTables {
    fn from_tables(tables: &SonicTacacsTables) -> anyhow::Result<Self> {
        let global = SonicGlobal::from_hash(&tables.global)?;
        let agent = AgentSettings::parse(&tables.agent, &global)?;
        let mut candidates = Vec::with_capacity(tables.servers.len() + tables.tls_servers.len());

        if agent.mode != TransportMode::Tls {
            for (address, fields) in &tables.servers {
                let row = SonicServerRow::from_hash(address, fields, &global)?;
                candidates.push(SonicCandidateRow::Compatibility(row));
            }
        }

        if agent.mode != TransportMode::Tcp {
            for (address, fields) in &tables.tls_servers {
                let row = SonicTlsServerRow::from_hash(address, fields)?;
                candidates.push(SonicCandidateRow::Tls(row));
            }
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
            matches!(right, SonicCandidateRow::Tls(_))
                .cmp(&matches!(left, SonicCandidateRow::Tls(_)))
                .then_with(|| right.priority().cmp(&left.priority()))
                .then_with(|| left.normalized_host().cmp(right.normalized_host()))
                .then_with(|| left.endpoint().port.cmp(&right.endpoint().port))
        });

        Ok(Self {
            global,
            agent,
            candidates,
        })
    }
}

/// Strongly-typed view of `TACPLUS|global` defaults.
#[derive(Debug, Default, Clone)]
struct SonicGlobal {
    timeout: Option<u16>,
    passkey: Option<String>,
    key_encrypt: Option<String>,
    src_intf: Option<String>,
    egress_intf: Option<String>,
    binding_policy: Option<tacacsrs_config::tacacsrs::BindingPolicy>,
}

impl SonicGlobal {
    fn selected_passkey(&self) -> anyhow::Result<Option<&str>> {
        if self.passkey.is_some() {
            require_plain_passkey("TACPLUS|global", self.key_encrypt.as_ref())?;
        }
        Ok(self.passkey.as_deref())
    }

    fn from_hash(hash: &SonicHash) -> anyhow::Result<Self> {
        let mut g = Self::default();
        for (key, value) in hash {
            match key.as_str() {
                "timeout" => {
                    g.timeout = Some(parse_timeout(value).context("TACPLUS|global.timeout")?);
                }
                "key_encrypt" => g.key_encrypt = Some(value.clone()),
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

fn require_plain_passkey(row: &str, flag: Option<&String>) -> anyhow::Result<()> {
    ensure!(
        !parse_optional_bool(row, "key_encrypt", flag, false)?,
        "{row} requires encrypted passkey resolution, which is not supported"
    );
    Ok(())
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
    fn from_hash(address: &str, hash: &SonicHash, global: &SonicGlobal) -> anyhow::Result<Self> {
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
                "key_encrypt" => {}
                "passkey" => {
                    if !value.is_empty() {
                        require_plain_passkey("TACPLUS_SERVER", hash.get("key_encrypt"))?;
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

        if row.passkey.is_none() {
            row.passkey = global.selected_passkey()?.map(str::to_owned);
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

        if let Some(passkey) = self.passkey.clone() {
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

pub(crate) fn parse_psk_groups(
    row: &str,
    value: &str,
) -> anyhow::Result<Vec<PskDheKeSupportedGroup>> {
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
            "all" if value.trim().eq_ignore_ascii_case("all") => {
                return Ok(TacacsPlusServerType::all());
            }
            "all" => bail!("server_type cannot combine all with other operations"),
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
    use tacacsrs_config::EpskSupportedHash;
    use tacacsrs_config::source::ConfigDelta;

    fn h(pairs: &[(&str, &str)]) -> SonicHash {
        pairs
            .iter()
            .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
            .collect()
    }

    fn agent(address: &str) -> BTreeMap<String, SonicHash> {
        BTreeMap::from([(
            "global".to_owned(),
            h(&[
                ("transport_mode", "both"),
                ("local_listen_address", address),
            ]),
        )])
    }

    fn tcp_tables(global: SonicHash, servers: BTreeMap<String, SonicHash>) -> SonicTacacsTables {
        SonicTacacsTables::with_extended_tables(
            global,
            servers,
            BTreeMap::new(),
            agent("127.0.0.1"),
        )
    }

    fn tables() -> SonicTacacsTables {
        let mut servers = BTreeMap::new();
        servers.insert("192.0.2.10".to_string(), h(&[("priority", "1"), ("tcp_port", "49")]));
        servers.insert(
            "192.0.2.20".to_string(),
            h(&[("priority", "5"), ("passkey", "per-server-secret")]),
        );
        tcp_tables(h(&[("timeout", "7"), ("passkey", "default-secret")]), servers)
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
            BTreeMap::from([("global".to_owned(), row)]),
        );
        assert!(format!("{tables:?}") == "SonicTacacsTables { global_column_count: 3, servers_row_count: 1, tls_servers_row_count: 1, agent_row_count: 1 }", "Debug metadata changed");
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
            assert!(output.contains("agent"));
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
        let tables = tcp_tables(SonicHash::new(), servers);
        let cfg = map_sonic_tables_to_tacacs_plus(&tables).expect("mapping succeeds");
        assert_eq!(cfg.server.len(), 1);
        assert_eq!(cfg.server[0].address, "192.0.2.50");
        assert_eq!(cfg.server[0].shared_secret, None);
    }

    #[test]
    fn empty_servers_table_maps_to_empty_config() {
        let tables = tcp_tables(SonicHash::new(), BTreeMap::new());
        let cfg = map_sonic_tables_to_tacacs_plus(&tables).expect("empty ConfigDB must map");
        assert!(cfg.server.is_empty());
    }

    #[test]
    fn invalid_priority_is_an_error() {
        let mut servers = BTreeMap::new();
        servers.insert("192.0.2.99".to_string(), h(&[("priority", "70"), ("passkey", "x")]));
        let tables = tcp_tables(SonicHash::new(), servers);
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
        let tables = tcp_tables(h(&[("auth_type", "pap"), ("ad_hoc_field", "ignored")]), servers);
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
        let error = map_sonic_tables_to_tacacs_plus(&tcp_tables(SonicHash::new(), servers))
            .expect_err("compatibility TLS extensions must be rejected");
        assert!(error
            .to_string()
            .contains("unsupported TLS field 'domain_name'"));
    }

    #[test]
    fn global_tls_extension_is_rejected() {
        let mut servers = BTreeMap::new();
        servers.insert("192.0.2.10".to_string(), h(&[("priority", "1")]));

        let error =
            map_sonic_tables_to_tacacs_plus(&tcp_tables(h(&[("use_tls", "true")]), servers))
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
            agent("127.0.0.1"),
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
                (32, NormalizedHost::Name("tls-a.example".to_owned())),
                (32, NormalizedHost::Name("tls-b.example".to_owned())),
                (48, NormalizedHost::Ip("192.0.2.10".parse().expect("IPv4"))),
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
            agent("::1"),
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
                agent("127.0.0.1"),
            ))
            .expect("loopback compatibility snapshot");

            assert_eq!(parsed.candidates.len(), 2, "address {address}");
            assert_eq!(parsed.candidates[0].endpoint().port, 49);
            assert_eq!(parsed.candidates[1].endpoint().port, 50);
        }
    }

    #[test]
    fn single_transport_ignores_inactive_duplicates_and_malformed_rows() {
        for mode in ["tcp", "tls"] {
            let mut snapshot = tables();
            snapshot
                .agent
                .get_mut("global")
                .unwrap()
                .insert("transport_mode".into(), mode.into());
            snapshot
                .tls_servers
                .insert("192.0.2.10".into(), tls_fields("48"));
            let expected = if mode == "tcp" {
                2
            } else {
                1
            };
            assert_eq!(map_snapshot(&snapshot).unwrap().config.server.len(), expected);

            let inactive = if mode == "tcp" {
                &mut snapshot.tls_servers
            } else {
                &mut snapshot.servers
            };
            inactive.insert("192.0.2.30".into(), h(&[("priority", "invalid")]));
            assert_eq!(map_snapshot(&snapshot).unwrap().config.server.len(), expected);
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
            BTreeMap::from([(
                "global".to_owned(),
                h(&[
                    ("transport_mode", "both"),
                    ("local_listen_address", "127.0.0.1"),
                    ("local_listen_port", "300"),
                ]),
            )]),
        ))
        .expect("runtime filtering owns TLS self-target rejection");
        assert_eq!(parsed.candidates.len(), 1);
        assert!(matches!(&parsed.candidates[0], SonicCandidateRow::Tls(_)));

        let mut compatibility = BTreeMap::new();
        compatibility.insert("EXAMPLE.test.".to_owned(), h(&[("priority", "16")]));
        let mut tls = BTreeMap::new();
        tls.insert("example.test".to_owned(), tls_fields("48"));
        let error = ParsedSonicTables::from_tables(&SonicTacacsTables::with_extended_tables(
            SonicHash::new(),
            compatibility,
            tls,
            agent("127.0.0.1"),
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
            agent("127.0.0.1"),
        ))
        .expect_err("normalized duplicate endpoints must fail");
        assert!(error.to_string().contains("duplicate normalized endpoint"));
    }

    #[test]
    fn tls_and_agent_fields_are_strictly_validated_without_values_in_errors() {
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
            agent("127.0.0.1"),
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
            agent("192.0.2.30"),
        ))
        .expect_err("non-loopback listener must fail");
        assert!(error.to_string().contains("must be loopback"));
    }

    #[test]
    fn agent_settings_apply_default_port_and_support_ipv6_loopback() {
        let local = agent_services(&agent("::1")["global"], &SonicGlobal::default()).unwrap();
        assert_eq!(local.tacacs_proxy_endpoint.as_deref(), Some("[::1]:49"));
        assert_eq!(local.unix_socket_mode, 0o660);
        assert_eq!(local.client_api_endpoint, "/run/tacacs/tacacs.sock");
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
    fn invalid_agent_settings_are_rejected() {
        assert!(map_snapshot(&SonicTacacsTables::default()).is_err());
        let mut missing = tables();
        missing
            .agent
            .get_mut("global")
            .unwrap()
            .remove("transport_mode");
        assert!(map_snapshot(&missing).is_err());
        for (key, value) in [
            ("transport_mode", "automatic"),
            ("local_listen_port", "0"),
            ("local_listen_address", "0.0.0.0"),
            ("unix_socket_mode", "0664"),
            ("client_api_endpoint", "/run/tacacs/../not-allowed"),
            ("client_api_endpoint", "/run/tacacs-other/test.sock"),
            ("credential_refresh_interval_seconds", "0"),
            ("source_stale_timeout_seconds", "0"),
            ("credential_stale_timeout_seconds", "0"),
            ("tacacs_proxy_enabled", "false"),
            ("proxy_credential_source", "inline"),
            ("max_client_api_streams", "0"),
        ] {
            let mut snapshot = tables();
            snapshot
                .agent
                .get_mut("global")
                .unwrap()
                .insert(key.into(), value.into());
            assert!(map_snapshot(&snapshot).is_err(), "accepted {key}");
        }
    }

    #[test]
    fn agent_policy_matches_canonical_yang_with_partial_rows_and_defaults() {
        let mut snapshot = tables();
        assert_eq!(map_snapshot(&snapshot).unwrap().policy, RuntimePolicy::default());
        snapshot.agent.get_mut("global").unwrap().extend(h(&[
            ("client_api_failover_strategy", "deferred-failover"),
            ("tacacs_proxy_failover_strategy", "ordered-safe-retry"),
            ("connect_preflight", "accounting-watchdog"),
            ("upstream_connection_idle_timeout_seconds", "0"),
            ("max_upstream_packets_per_second", "200"),
            ("max_packet_body_length", "131072"),
            ("max_proxy_sessions_per_connection", "80"),
            ("proxy_frame_read_timeout_seconds", "10"),
        ]));
        snapshot.agent.insert(
            "candidate_preparation".into(),
            h(&[
                ("timeout_seconds", "8"),
                ("max_resolution_requests", "32"),
                ("max_retained_material_bytes", "1048576"),
            ]),
        );
        snapshot.agent.insert(
            "authentication".into(),
            h(&[
                ("prompt_idle_timeout_seconds", "90"),
                ("request_timeout_seconds", "12"),
                ("max_queued_requests", "0"),
            ]),
        );
        snapshot
            .agent
            .insert("authorization".into(), h(&[("max_body_length", "131072")]));
        snapshot.agent.insert(
            "accounting".into(),
            h(&[
                ("max_in_flight_requests", "34"),
                ("max_packets_per_second", "100"),
            ]),
        );
        let expected = tacacsrs_config::policy::parse_runtime_policy(
            br#"{
            "tacacsrs:runtime-policy": {
                "client-api-failover-strategy": "deferred-failover",
                "tacacs-proxy-failover-strategy": "ordered-safe-retry",
                "connect-preflight": "accounting-watchdog",
                "upstream-connection-idle-timeout-seconds": 0,
                "max-upstream-packets-per-second": 200,
                "max-packet-body-length": 131072,
                "max-proxy-sessions-per-connection": 80,
                "proxy-frame-read-timeout-seconds": 10,
                "candidate-preparation": {
                    "timeout-seconds": 8, "max-resolution-requests": 32,
                    "max-retained-material-bytes": 1048576
                },
                "authentication": {
                    "prompt-idle-timeout-seconds": 90, "request-timeout-seconds": 12,
                    "max-queued-requests": 0
                },
                "authorization": {"max-body-length": 131072},
                "accounting": {"max-in-flight-requests": 34, "max-packets-per-second": 100}
            }
        }"#,
        )
        .unwrap();
        assert_eq!(map_snapshot(&snapshot).unwrap().policy, expected);
    }

    #[test]
    fn policy_rejects_invalid_limits_and_fields_outside_their_container() {
        for (row, field, value) in [
            ("global", "max_proxy_sessions_per_connection", "65536"),
            ("global", "max_packet_body_length", "4096"),
            ("global", "connect_preflight", "true"),
            ("global", "tacacs_proxy_failover_strategy", "retry"),
            ("authentication", "prompt_idle_timeout_seconds", "0"),
            ("authorization", "prompt_idle_timeout_seconds", "30"),
            ("accounting", "max_body_length", "65537"),
            ("candidate_preparation", "max_resolution_requests", "0"),
            ("process", "worker_threads", "1"),
        ] {
            let mut snapshot = tables();
            snapshot
                .agent
                .entry(row.into())
                .or_default()
                .insert(field.into(), value.into());
            assert!(map_snapshot(&snapshot).is_err(), "accepted {row}.{field}");
        }
    }

    #[test]
    fn local_services_and_runtime_policy_are_independent_of_host_selection() {
        let mut snapshot = tables();
        snapshot.agent.insert(
            "global".into(),
            h(&[
                ("enabled", "false"),
                ("use_agent", "false"),
                ("transport_mode", "tls"),
                ("tacacs_proxy_enabled", "false"),
                ("client_api_endpoint", "/run/tacacs/local.sock"),
                ("unix_socket_mode", "0600"),
                ("connection_idle_timeout_seconds", "90"),
                ("credential_refresh_interval_seconds", "12"),
                ("credential_stale_timeout_seconds", "42"),
                ("source_stale_timeout_seconds", "52"),
            ]),
        );
        let mapped = map_snapshot(&snapshot).unwrap();
        assert!(mapped.config.server.is_empty());
        assert!(!mapped.services.tacacs_proxy_enabled);
        assert_eq!(mapped.services.client_api_endpoint, "/run/tacacs/local.sock");
        assert_eq!(mapped.services.unix_socket_mode, 0o600);
        assert_eq!(mapped.services.connection_idle_timeout_seconds, 90);
        assert_eq!(mapped.policy.credential_refresh_interval_seconds, 12);
        assert_eq!(mapped.policy.credential_stale_timeout_seconds, 42);
        assert_eq!(mapped.policy.source_stale_timeout_seconds, 52);
        snapshot
            .agent
            .get_mut("global")
            .unwrap()
            .insert("client_api_enabled".into(), "false".into());
        assert!(map_snapshot(&snapshot).is_err());
    }

    #[test]
    fn passkey_encryption_follows_the_selected_row() {
        let mut snapshot = tables();
        snapshot.global.insert("key_encrypt".into(), "true".into());
        let error = map_sonic_tables_to_tacacs_plus(&snapshot).unwrap_err();
        assert!(error.to_string().contains("encrypted passkey"));
        assert!(!format!("{error:#}").contains("default-secret"));

        snapshot.servers.remove("192.0.2.10");
        assert!(map_snapshot(&snapshot).is_ok());
        snapshot
            .servers
            .get_mut("192.0.2.20")
            .unwrap()
            .insert("key_encrypt".into(), "true".into());
        snapshot.global.insert("key_encrypt".into(), "false".into());
        assert!(map_snapshot(&snapshot).is_err());
        snapshot
            .servers
            .get_mut("192.0.2.20")
            .unwrap()
            .remove("passkey");
        assert!(map_snapshot(&snapshot).is_ok());
    }

    #[test]
    fn encrypted_global_passkey_only_affects_tls_mode_when_selected_by_proxy() {
        let mut snapshot = tables();
        snapshot.global.insert("key_encrypt".into(), "true".into());
        snapshot
            .agent
            .get_mut("global")
            .unwrap()
            .insert("transport_mode".into(), "tls".into());
        assert!(map_snapshot(&snapshot).is_ok());
        snapshot
            .agent
            .get_mut("global")
            .unwrap()
            .insert("proxy_credential_source".into(), "global".into());
        assert!(map_snapshot(&snapshot).is_err());
    }

    #[test]
    fn global_proxy_credentials_do_not_require_a_tcp_upstream() {
        let mut snapshot = tables();
        snapshot.agent.insert(
            "global".into(),
            h(&[
                ("transport_mode", "tls"),
                ("client_api_enabled", "false"),
                ("local_listen_address", "::ffff:127.0.0.1"),
                ("proxy_credential_source", "global"),
            ]),
        );
        let mapped = map_snapshot(&snapshot).unwrap();
        assert!(mapped.config.server.is_empty());
        assert_eq!(mapped.services.tacacs_proxy_endpoint.as_deref(), Some("127.0.0.1:49"));
        assert!(!mapped.services.client_api_enabled);
        assert!(!format!("{:?}", mapped.services).contains("default-secret"));
        assert_eq!(mapped.services.proxy_shared_secret.unwrap().expose_secret(), "default-secret");
        snapshot.global.remove("passkey");
        assert!(map_snapshot(&snapshot).is_err());
    }

    #[test]
    fn tls_profile_requires_allowed_crls_and_excludes_tcp_rollback_rows() {
        let mut snapshot = tables();
        snapshot.agent.insert(
            "global".into(),
            h(&[
                ("enabled", "true"),
                ("use_agent", "true"),
                ("transport_mode", "tls"),
                ("local_listen_address", "127.0.0.1"),
                ("failover_recovery_interval_seconds", "30"),
            ]),
        );
        snapshot.agent.insert(
            "authentication".into(),
            h(&[
                ("max_in_flight_requests", "16"),
                ("max_queued_requests", "32"),
            ]),
        );
        snapshot.tls_servers.insert(
            "192.0.2.30".into(),
            h(&[
                ("priority", "60"),
                ("domain_name", "aaa.example.net"),
                ("sni_enabled", "true"),
                ("single_connection", "true"),
                ("vrf", "mgmt"),
                ("tls_profile_id", "aaa-east"),
            ]),
        );
        assert!(map_snapshot(&snapshot).is_err());
        snapshot.agent.insert(
            "certificate_revocation".into(),
            h(&[
                (
                    "allowed_distribution_point@",
                    "http://pki.example.net/crl/*,http://other.example.net/crl/*",
                ),
                ("prefetch_distribution_point@", "http://pki.example.net/crl/test.crl"),
            ]),
        );
        let mapped = map_snapshot(&snapshot).unwrap();
        assert_eq!(mapped.config.server.len(), 1);
        let server = &mapped.config.server[0];
        assert_eq!(server.address, "192.0.2.30");
        assert_eq!(server.port, 300);
        assert_eq!(server.domain_name.as_deref(), Some("aaa.example.net"));
        assert_eq!(server.sni_enabled, Some(true));
        assert_eq!(server.vrf_instance.as_deref(), Some("mgmt"));
        assert!(server.single_connection);
        assert!(server
            .client_identity
            .as_ref()
            .unwrap()
            .certificate
            .is_some());
        assert!(server
            .server_authentication
            .as_ref()
            .unwrap()
            .ca_certs
            .is_some());
        let policy = mapped.config.certificate_revocation.as_ref().unwrap();
        assert_eq!(policy.enforcement, Enforcement::HardFail);
        assert_eq!(policy.allowed_distribution_point.len(), 2);
        assert_eq!(mapped.policy.authentication.unwrap().max_queued_requests, 32);
        for (field, value) in [
            ("enforcement", "disabled"),
            ("allowed_distribution_point@", ""),
            ("prefetch_distribution_point@", "http://unlisted.example.net/test.crl"),
            ("cache_directory", "/var/cache/tacacs/../elsewhere"),
            ("max_crl_bytes", "512"),
        ] {
            let mut invalid = snapshot.clone();
            invalid
                .agent
                .get_mut("certificate_revocation")
                .unwrap()
                .insert(field.into(), value.into());
            assert!(map_snapshot(&invalid).is_err(), "accepted {field}");
        }
    }

    #[test]
    fn explicit_mtls_and_epsk_are_exclusive_even_in_mixed_transport_mode() {
        let mut snapshot = tables();
        snapshot.agent.insert(
            "certificate_revocation".into(),
            h(&[("allowed_distribution_point", "http://pki.example.net/crl/*")]),
        );
        for fields in [
            h(&[
                ("tls_ca_certificate", "/etc/sonic/ssl-certs/ca.pem"),
                ("tls_client_pem", "/etc/sonic/ssl-certs/combined.pem"),
            ]),
            h(&[
                ("tls_ca_certificate", "/etc/sonic/ssl-certs/ca.pem"),
                ("tls_client_certificate", "/etc/sonic/ssl-certs/cert.pem"),
                ("tls_client_private_key", "/etc/sonic/ssl-certs/key.pem"),
            ]),
        ] {
            snapshot.tls_servers.insert("192.0.2.30".into(), fields);
            let mapped = map_snapshot(&snapshot).unwrap();
            assert!(mapped.config.server[0]
                .client_identity
                .as_ref()
                .unwrap()
                .certificate
                .is_some());
            snapshot
                .tls_servers
                .get_mut("192.0.2.30")
                .unwrap()
                .extend(tls_fields("64"));
            let error = map_sonic_tables_to_tacacs_plus(&snapshot).unwrap_err();
            assert!(!format!("{error:#}").contains("/etc/sonic/ssl-certs"));
        }
    }

    #[test]
    fn listener_patch_check_rejects_invalid_values_before_connecting() {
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
            assert!(bootstrap_services(&patch).is_err(), "accepted {patch:?}");
        }
        bootstrap_services(&LocalServicesPatch {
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
                agent("127.0.0.1"),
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
                agent("127.0.0.1"),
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
            agent("127.0.0.1"),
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
                agent("127.0.0.1"),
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
            agent("127.0.0.1"),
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
            agent("127.0.0.1"),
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
        let cfg = map_sonic_tables_to_tacacs_plus(&tcp_tables(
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
            agent("127.0.0.1"),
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
                        agent("127.0.0.1"),
                    )
                } else {
                    tcp_tables(SonicHash::new(), rows)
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
                        agent("127.0.0.1"),
                    )
                } else {
                    tcp_tables(SonicHash::new(), rows)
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
            let tables =
                tcp_tables(SonicHash::new(), BTreeMap::from([("192.0.2.49".to_owned(), fields)]));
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
        let cfg = map_sonic_tables_to_tacacs_plus(&tcp_tables(SonicHash::new(), servers))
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
        let previous =
            map_sonic_tables_to_tacacs_plus(&tcp_tables(SonicHash::new(), previous_servers))
                .expect("previous mapping succeeds");

        let mut new_servers = BTreeMap::new();
        new_servers.insert("192.0.2.10".to_string(), h(&[("priority", "10"), ("passkey", "x")]));
        new_servers.insert("192.0.2.20".to_string(), h(&[("priority", "5"), ("passkey", "x")]));
        let new = map_sonic_tables_to_tacacs_plus(&tcp_tables(SonicHash::new(), new_servers))
            .expect("new mapping succeeds");

        let delta = ConfigDelta::diff(Some(&previous), &new);
        assert_eq!(delta.added_servers, vec!["sonic-server-192.0.2.10"]);
        assert!(delta.removed_servers.is_empty());
        assert!(delta.modified_servers.is_empty());
        assert_eq!(new.server[1].name, "sonic-server-192.0.2.20");
    }
}

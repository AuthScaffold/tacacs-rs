use std::num::NonZeroUsize;

use clap::{ArgGroup, Parser, Subcommand, ValueEnum};
use clap::builder::TypedValueParser as _;
use tacacsrs_config::PskDheKeSupportedGroup;

/// Validation relaxation that loosens a specific YANG constraint.
///
/// Relaxations are opt-in. Default (strict) validation never applies them.
#[derive(Debug, Clone, Copy, Eq, PartialEq, ValueEnum)]
pub enum ValidationRelaxation {
    /// Allow TLS and `shared-secret` to coexist on the same server.
    ///
    /// Intended as a migration aid for server implementations that have not
    /// yet cleanly removed shared-secret handling after enabling TLS.
    #[value(name = "allow-tls-with-shared-secret")]
    AllowTlsWithSharedSecret,

    /// Allow plain TCP without TLS or TACACS+ shared-secret obfuscation.
    #[value(name = "allow-plain-tcp-without-shared-secret")]
    AllowPlainTcpWithoutSharedSecret,
}

/// TLS 1.3 PSK key-exchange behavior.
#[derive(Debug, Clone, Copy, Eq, PartialEq, ValueEnum)]
pub enum PskKeyExchange {
    /// Use TLS 1.3 PSK with ephemeral (EC)DHE key exchange.
    #[value(name = "psk-dhe")]
    PskDhe,

    /// Use TLS 1.3 PSK-only key exchange for interoperability.
    #[value(name = "psk-only")]
    PskOnly,
}

fn psk_dhe_ke_supported_group_parser(
) -> impl clap::builder::TypedValueParser<Value = PskDheKeSupportedGroup> {
    clap::builder::PossibleValuesParser::new(PskDheKeSupportedGroup::ALLOWED_VALUES.iter().copied())
        .map(|value| {
            PskDheKeSupportedGroup::from_rfc7951_str(&value)
                .expect("clap accepted only generated PSK-DHE group values")
        })
}

#[cfg(not(target_os = "linux"))]
fn unsupported_service_endpoint(_value: &str) -> Result<String, String> {
    Err("--service-endpoint is supported only on Linux".to_owned())
}

/// TACACS+ Client CLI
///
/// This command-line tool interacts with TACACS+ servers. It supports
/// authentication, authorization, and accounting operations.
#[derive(Parser, Clone)]
#[command(name = "tacon", version, author)]
#[command(about = "TACACS+ client CLI", long_about = None)]
#[cfg_attr(target_os = "linux", command(group(
    ArgGroup::new("transport_target")
        .required(true)
        .args(["server_addr", "service_endpoint", "config"])
)))]
#[cfg_attr(not(target_os = "linux"), command(group(
    ArgGroup::new("transport_target")
        .required(true)
        .args(["server_addr", "config"])
)))]
#[command(group(
    ArgGroup::new("certificate_verification_target")
        .args(["use_tls", "config"])
))]
pub struct Cli {
    /// IP address and port of the TACACS+ server (for example, "192.168.1.1:49")
    #[arg(short, long)]
    pub server_addr: Option<String>,

    /// Path to a YANG JSON configuration file (ietf-system-tacacs-plus)
    #[arg(long, value_name = "FILE", conflicts_with_all = [
        "service_endpoint", "shared_secret", "use_tls",
        "client_certificate", "client_key",
    ])]
    pub config: Option<std::path::PathBuf>,

    /// IPC endpoint for the central TACACS+ client service
    #[arg(long, value_name = "PATH_OR_ADDR")]
    #[cfg_attr(
        not(target_os = "linux"),
        arg(hide = true, value_parser = unsupported_service_endpoint)
    )]
    pub service_endpoint: Option<String>,

    /// Shared secret for TACACS+ message obfuscation
    #[arg(short = 'k', long, requires = "server_addr", conflicts_with = "service_endpoint")]
    pub shared_secret: Option<String>,

    /// Use TLS for the connection
    #[arg(long, requires = "server_addr", conflicts_with = "service_endpoint")]
    pub use_tls: bool,

    /// TLS server name used for SNI and certificate verification in direct mode
    #[arg(long, value_name = "NAME", requires_all = ["server_addr", "use_tls"], conflicts_with = "service_endpoint")]
    pub tls_server_name: Option<String>,

    /// Path to a PEM client certificate chain or one DER certificate.
    /// Put the leaf first, followed by intermediates in issuer order. Omit the root.
    #[arg(long, value_name = "FILE", requires_all = ["server_addr", "use_tls", "client_key"], conflicts_with = "service_endpoint")]
    pub client_certificate: Option<String>,

    /// Path to a PEM- or DER-encoded client private key file for TLS authentication
    #[arg(
        long,
        value_name = "FILE",
        requires_all = ["server_addr", "use_tls", "client_certificate"],
        conflicts_with = "service_endpoint"
    )]
    pub client_key: Option<String>,

    /// CAUTION: Disable TLS certificate verification for direct server connections.
    /// This option permits man-in-the-middle attacks.
    #[arg(
        long,
        requires = "certificate_verification_target",
        conflicts_with_all = [
            "service_endpoint",
            "psk_identity",
            "psk_key",
            "psk_key_exchange",
            "psk_key_exchange_groups",
        ]
    )]
    pub insecure_disable_certificate_verification: bool,

    /// PSK identity string sent to the server during the TLS 1.3 handshake
    #[arg(long, value_name = "IDENTITY", requires_all = ["use_tls", "psk_key"], conflicts_with_all = ["client_certificate", "client_key", "service_endpoint"])]
    pub psk_identity: Option<String>,

    /// Base64-encoded pre-shared key for TLS 1.3 PSK authentication
    #[arg(long, value_name = "KEY", requires_all = ["use_tls", "psk_identity"], conflicts_with_all = ["client_certificate", "client_key", "service_endpoint"])]
    pub psk_key: Option<String>,

    /// TLS 1.3 PSK key-exchange mode.
    #[arg(long, value_enum, requires_all = ["use_tls", "psk_identity", "psk_key"], conflicts_with_all = ["client_certificate", "client_key", "service_endpoint"])]
    pub psk_key_exchange: Option<PskKeyExchange>,

    /// Comma-separated TLS 1.3 PSK-DHE groups in preferred order.
    #[arg(
        long,
        value_delimiter = ',',
        value_name = "GROUP[,GROUP...]",
        value_parser = psk_dhe_ke_supported_group_parser(),
        help = "Comma-separated TLS 1.3 PSK-DHE groups in preferred order",
        requires_all = ["use_tls", "psk_identity", "psk_key"],
        conflicts_with_all = ["client_certificate", "client_key", "service_endpoint"]
    )]
    pub psk_key_exchange_groups: Vec<PskDheKeSupportedGroup>,

    /// Increase the log level. Repeat up to four times: -v, -vv, -vvv, or -vvvv.
    #[arg(short, long, action = clap::ArgAction::Count)]
    pub verbose: u8,

    /// Apply a validation relaxation when loading or constructing configuration.
    ///
    /// You can repeat this option to enable multiple relaxations.
    /// Valid values: allow-tls-with-shared-secret, allow-plain-tcp-without-shared-secret
    #[arg(
        long,
        value_name = "RELAXATION",
        action = clap::ArgAction::Append,
        conflicts_with = "service_endpoint"
    )]
    pub validation_relaxation: Vec<ValidationRelaxation>,

    /// Use a minimal dedicated connection for each request. Each request
    /// opens and closes its own direct TCP or TLS connection to the server,
    /// instead of using a reused or multiplexed connection. This flag is
    /// useful for tests or for a single request.
    #[arg(long, conflicts_with = "service_endpoint")]
    pub dedicated: bool,

    #[command(subcommand)]
    pub command: Command,
}

/// Common arguments for TACACS+ requests
#[derive(Parser, Debug, Clone)]
pub struct RequestArgs {
    /// Username for the TACACS+ request
    #[arg(short, long)]
    pub user: String,

    /// Port identifier for the TACACS+ request (for example, "tty0")
    #[arg(short, long)]
    pub port: String,

    /// Remote address of the client (for example, "192.168.1.100")
    #[arg(short, long)]
    pub rem_addr: String,
}

/// Authentication metadata attached to authorization requests.
#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum AuthorizationAuthContext {
    Ascii,
    Pap,
    Unauthenticated,
}

/// Shell authorization operation kind.
#[derive(Subcommand, Debug, Clone)]
pub enum AuthorizationMode {
    /// Request session-level shell attributes using `cmd=`.
    Session,
    /// Authorize one shell command and its ordered arguments.
    Command {
        command: String,
        #[arg(value_name = "ARG")]
        arguments: Vec<String>,
    },
}

/// Available TACACS+ operations
#[derive(Subcommand, Debug, Clone)]
pub enum Command {
    /// Run in batch mode using commands from a file
    Batch {
        /// Path to the batch file containing TACACS+ requests
        file: String,

        /// Profile at comma-separated positive concurrency levels (repeats the batch at each level).
        #[arg(long, value_delimiter = ',', value_name = "LEVELS")]
        profile: Vec<NonZeroUsize>,

        /// Number of alternating profile sweeps (default: 3; 0 repeats until interrupted).
        #[arg(long, requires = "profile", value_name = "COUNT")]
        profile_sweeps: Option<usize>,

        /// Display the profiling dashboard and keep it open after a finite run until you quit.
        #[arg(long, requires = "profile")]
        tui: bool,

        /// Read agent-wide upstream statistics from this IPC endpoint without changing the traffic path or client RTT.
        #[arg(long, requires = "profile", value_name = "PATH_OR_ADDR")]
        #[cfg_attr(
            not(target_os = "linux"),
            arg(hide = true, value_parser = unsupported_service_endpoint)
        )]
        diagnostics_endpoint: Option<String>,
    },

    /// Dump the effective YANG JSON configuration to stdout and exit
    #[command(name = "dump-yang-config")]
    DumpYangConfig,

    /// Send a command accounting START record
    Accounting {
        #[command(flatten)]
        args: RequestArgs,

        /// Command that the user runs (for example, "show running-config")
        cmd: String,

        /// Additional arguments for the command
        #[arg(value_name = "ARG")]
        cmd_args: Option<Vec<String>>,
    },

    /// Perform authentication
    Authentication {
        #[command(flatten)]
        args: RequestArgs,

        /// Read the PAP password from standard input instead of a hidden prompt.
        #[arg(long)]
        password_stdin: bool,

        #[arg(long, default_value_t = 15, value_parser = clap::value_parser!(u8).range(0..=15))]
        privilege_level: u8,
    },

    /// Authorize a shell session or command.
    Authorization {
        #[command(flatten)]
        args: RequestArgs,

        #[arg(long, value_enum)]
        authentication_context: AuthorizationAuthContext,

        #[arg(long, default_value_t = 15, value_parser = clap::value_parser!(u8).range(0..=15))]
        privilege_level: u8,

        #[command(subcommand)]
        mode: AuthorizationMode,
    },
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verify_cli() {
        use clap::CommandFactory;
        Cli::command().debug_assert();
    }

    #[test]
    fn test_batch_subcommand_parses() {
        let result = Cli::try_parse_from([
            "tacon",
            "--server-addr",
            "localhost:49",
            "batch",
            "batch_file.txt",
        ]);

        assert!(result.is_ok());
    }

    #[test]
    fn diagnostics_endpoint_requires_profiling() {
        assert!(Cli::try_parse_from([
            "tacon",
            "--server-addr",
            "127.0.0.1:9049",
            "batch",
            "batch.json",
            "--diagnostics-endpoint",
            "/tmp/agent.sock",
        ])
        .is_err());
    }

    #[test]
    fn test_user_port_remaddr_required_without_command() {
        // Without a subcommand, parsing fails (subcommand is required)
        let result = Cli::try_parse_from(["tacon", "--server-addr", "localhost:49"]);

        assert!(result.is_err());
    }

    #[test]
    fn test_accounting_requires_user_port_remaddr() {
        // Accounting without user/port/rem_addr fails at parse time
        let result = Cli::try_parse_from([
            "tacon",
            "--server-addr",
            "localhost:49",
            "accounting",
            "test_cmd",
        ]);

        assert!(result.is_err());
    }

    #[test]
    fn test_accounting_parses_with_required_args() {
        let result = Cli::try_parse_from([
            "tacon",
            "--server-addr",
            "localhost:49",
            "accounting",
            "--user",
            "testuser",
            "--port",
            "tty0",
            "--rem-addr",
            "192.168.1.100",
            "test_cmd",
        ]);

        assert!(result.is_ok());
    }

    #[test]
    fn authentication_accepts_password_stdin_without_password_argument() {
        let result = Cli::try_parse_from([
            "tacon",
            "--server-addr",
            "localhost:49",
            "authentication",
            "--user",
            "admin",
            "--port",
            "tty0",
            "--rem-addr",
            "192.0.2.1",
            "--password-stdin",
        ]);
        assert!(result.is_ok());

        let password_argument = Cli::try_parse_from([
            "tacon",
            "--server-addr",
            "localhost:49",
            "authentication",
            "--user",
            "admin",
            "--port",
            "tty0",
            "--rem-addr",
            "192.0.2.1",
            "--password",
            "secret",
        ]);
        assert!(password_argument.is_err());
    }

    #[test]
    fn authorization_requires_context_and_explicit_mode() {
        let session = Cli::try_parse_from([
            "tacon",
            "--server-addr",
            "localhost:49",
            "authorization",
            "--user",
            "admin",
            "--port",
            "tty0",
            "--rem-addr",
            "192.0.2.1",
            "--authentication-context",
            "pap",
            "session",
        ]);
        assert!(session.is_ok());

        let missing_mode = Cli::try_parse_from([
            "tacon",
            "--server-addr",
            "localhost:49",
            "authorization",
            "--user",
            "admin",
            "--port",
            "tty0",
            "--rem-addr",
            "192.0.2.1",
            "--authentication-context",
            "pap",
        ]);
        assert!(missing_mode.is_err());
    }

    #[test]
    fn test_tls_requires_both_cert_and_key() {
        let result = Cli::try_parse_from([
            "tacon",
            "--server-addr",
            "localhost:49",
            "--use-tls",
            "--client-certificate",
            "cert.der",
            "batch",
            "batch.txt",
        ]);

        assert!(result.is_err());
    }

    #[test]
    fn test_tls_server_name_parses_with_tls() {
        let result = Cli::try_parse_from([
            "tacon",
            "--server-addr",
            "localhost:49",
            "--use-tls",
            "--tls-server-name",
            "tacacs.example.com",
            "batch",
            "batch.txt",
        ]);

        assert!(result.is_ok());
        assert_eq!(result.unwrap().tls_server_name.as_deref(), Some("tacacs.example.com"));
    }

    #[test]
    fn test_tls_server_name_requires_tls() {
        let result = Cli::try_parse_from([
            "tacon",
            "--server-addr",
            "localhost:49",
            "--tls-server-name",
            "tacacs.example.com",
            "batch",
            "batch.txt",
        ]);

        assert!(result.is_err());
    }

    #[test]
    fn test_psk_key_exchange_mode_parses() {
        let result = Cli::try_parse_from([
            "tacon",
            "--server-addr",
            "localhost:49",
            "--use-tls",
            "--psk-identity",
            "client",
            "--psk-key",
            "secret",
            "--psk-key-exchange",
            "psk-only",
            "batch",
            "batch.txt",
        ]);

        assert!(result.is_ok());
        assert_eq!(result.unwrap().psk_key_exchange, Some(PskKeyExchange::PskOnly));
    }

    #[test]
    fn test_psk_key_exchange_groups_parse_comma_separated_values() {
        let result = Cli::try_parse_from([
            "tacon",
            "--server-addr",
            "localhost:49",
            "--use-tls",
            "--psk-identity",
            "client",
            "--psk-key",
            "secret",
            "--psk-key-exchange-groups",
            "secp384r1,secp256r1",
            "batch",
            "batch.txt",
        ]);

        assert!(result.is_ok());
        let cli = result.unwrap();
        assert!(matches!(
            cli.psk_key_exchange_groups.first(),
            Some(PskDheKeSupportedGroup::Secp384r1)
        ));
        assert!(matches!(
            cli.psk_key_exchange_groups.get(1),
            Some(PskDheKeSupportedGroup::Secp256r1)
        ));
    }

    #[test]
    fn test_psk_key_exchange_groups_reject_unknown_group() {
        let result = Cli::try_parse_from([
            "tacon",
            "--server-addr",
            "localhost:49",
            "--use-tls",
            "--psk-identity",
            "client",
            "--psk-key",
            "secret",
            "--psk-key-exchange-groups",
            "secp224r1",
            "batch",
            "batch.txt",
        ]);

        assert!(result.is_err());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn test_service_endpoint_parses_without_server_addr() {
        let result = Cli::try_parse_from([
            "tacon",
            "--service-endpoint",
            "/run/tacacs/tacacs.sock",
            "accounting",
            "--user",
            "testuser",
            "--port",
            "tty0",
            "--rem-addr",
            "192.168.1.100",
            "test_cmd",
        ]);

        assert!(result.is_ok());
    }

    #[test]
    fn test_dump_yang_config_subcommand_parses_in_direct_mode() {
        let result =
            Cli::try_parse_from(["tacon", "--server-addr", "localhost:49", "dump-yang-config"]);

        assert!(result.is_ok());
        assert!(matches!(result.unwrap().command, Command::DumpYangConfig));
    }

    #[test]
    fn test_dump_yang_config_subcommand_parses_with_config_file() {
        let result = Cli::try_parse_from(["tacon", "--config", "config.json", "dump-yang-config"]);

        assert!(result.is_ok());
    }

    #[test]
    fn test_config_allows_insecure_certificate_verification_flag() {
        let result = Cli::try_parse_from([
            "tacon",
            "--config",
            "config.json",
            "--insecure-disable-certificate-verification",
            "accounting",
            "--user",
            "testuser",
            "--port",
            "tty0",
            "--rem-addr",
            "192.168.1.100",
            "test_cmd",
        ]);

        assert!(result.is_ok());
    }

    #[test]
    fn test_insecure_certificate_verification_requires_tls_or_config() {
        let result = Cli::try_parse_from([
            "tacon",
            "--server-addr",
            "localhost:49",
            "--insecure-disable-certificate-verification",
            "accounting",
            "--user",
            "testuser",
            "--port",
            "tty0",
            "--rem-addr",
            "192.168.1.100",
            "test_cmd",
        ]);

        assert!(result.is_err());
    }

    #[test]
    fn test_insecure_certificate_verification_conflicts_with_psk() {
        let result = Cli::try_parse_from([
            "tacon",
            "--server-addr",
            "localhost:49",
            "--use-tls",
            "--psk-identity",
            "client",
            "--psk-key",
            "c2VjcmV0",
            "--insecure-disable-certificate-verification",
            "batch",
            "batch.txt",
        ]);

        assert!(result.is_err());
    }

    #[test]
    fn test_dedicated_mode_parses_with_config() {
        let result = Cli::try_parse_from([
            "tacon",
            "--config",
            "config.json",
            "--dedicated",
            "batch",
            "batch_file.txt",
        ]);

        assert!(result.is_ok());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn test_server_addr_conflicts_with_service_endpoint() {
        let result = Cli::try_parse_from([
            "tacon",
            "--server-addr",
            "localhost:49",
            "--service-endpoint",
            "/run/tacacs/tacacs.sock",
            "batch",
            "batch.txt",
        ]);

        assert!(result.is_err());
    }

    #[test]
    fn test_validation_relaxation_single_value_parses() {
        let result = Cli::try_parse_from([
            "tacon",
            "--server-addr",
            "localhost:49",
            "--validation-relaxation",
            "allow-tls-with-shared-secret",
            "batch",
            "batch.txt",
        ]);

        assert!(result.is_ok());
        let cli = result.unwrap();
        assert_eq!(cli.validation_relaxation.len(), 1);
        assert!(matches!(
            cli.validation_relaxation[0],
            ValidationRelaxation::AllowTlsWithSharedSecret
        ));
    }

    #[test]
    fn test_validation_relaxation_multiple_values_parse() {
        let result = Cli::try_parse_from([
            "tacon",
            "--server-addr",
            "localhost:49",
            "--validation-relaxation",
            "allow-tls-with-shared-secret",
            "--validation-relaxation",
            "allow-plain-tcp-without-shared-secret",
            "batch",
            "batch.txt",
        ]);

        assert!(result.is_ok());
        let cli = result.unwrap();
        assert_eq!(cli.validation_relaxation.len(), 2);
        assert!(matches!(
            cli.validation_relaxation[0],
            ValidationRelaxation::AllowTlsWithSharedSecret
        ));
        assert!(matches!(
            cli.validation_relaxation[1],
            ValidationRelaxation::AllowPlainTcpWithoutSharedSecret
        ));
    }

    #[test]
    fn test_validation_relaxation_unknown_value_is_rejected() {
        let result = Cli::try_parse_from([
            "tacon",
            "--server-addr",
            "localhost:49",
            "--validation-relaxation",
            "allow-everything",
            "batch",
            "batch.txt",
        ]);

        assert!(result.is_err());
    }

    #[test]
    fn test_validation_relaxation_absent_yields_empty_vec() {
        let result = Cli::try_parse_from([
            "tacon",
            "--server-addr",
            "localhost:49",
            "batch",
            "batch.txt",
        ]);

        assert!(result.is_ok());
        assert!(result.unwrap().validation_relaxation.is_empty());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn test_validation_relaxation_conflicts_with_service_endpoint() {
        let result = Cli::try_parse_from([
            "tacon",
            "--service-endpoint",
            "/run/tacacs/tacacs.sock",
            "--validation-relaxation",
            "allow-tls-with-shared-secret",
            "batch",
            "batch.txt",
        ]);

        assert!(result.is_err());
    }

    #[cfg(not(target_os = "linux"))]
    #[test]
    fn service_endpoint_is_not_available() {
        use clap::CommandFactory;

        let help = Cli::command().render_long_help().to_string();
        assert!(!help.contains("--service-endpoint"));

        let result = Cli::try_parse_from([
            "tacon",
            "--service-endpoint",
            "127.0.0.1:9049",
            "accounting",
            "--user",
            "testuser",
            "--port",
            "tty0",
            "--rem-addr",
            "192.168.1.100",
            "test_cmd",
        ]);
        assert!(result.is_err());
    }
}

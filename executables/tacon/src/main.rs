#[cfg(not(any(
    all(target_os = "linux", any(target_env = "gnu", target_env = "musl")),
    all(target_os = "windows", target_env = "msvc")
)))]
compile_error!("tacon supports Linux GNU/musl and Windows MSVC only");

mod backend;
mod batch;
mod cli;
mod commands;
mod config;
mod connection;

use std::io::IsTerminal;
use std::path::Path;
use std::time::Duration;

use anyhow::bail;
use clap::Parser;

use tacacsrs_config::TacacsPlusServerType;
use tacacsrs_logging::{LogWriterGuard, ProcessLogConfig, install_stderr, resolve_cli_filter};

use backend::Backend;
use cli::{Cli, Command};
use connection::{DirectOptions, establish_connection, establish_dedicated_connection};

/// Initializes the compact JSON logger based on verbosity level.
fn init_logger(verbose: u8) -> Option<LogWriterGuard> {
    let filter = resolve_cli_filter(verbose)?;
    install_stderr(&ProcessLogConfig::new("tacon", filter)).ok()
}

const fn command_kind(command: &Command) -> &'static str {
    match command {
        Command::Accounting { .. } => "accounting",
        Command::Authentication { .. } => "authentication",
        Command::Authorization { .. } => "authorization",
        Command::Batch { .. } => "batch",
        Command::DumpYangConfig => "dump_yang_config",
    }
}

/// Runs the requested TACACS+ command against the resolved backend.
async fn execute_command(backend: &Backend, command: &Command) -> anyhow::Result<()> {
    tracing::info!(
        event = "cli.command.started",
        operation = command_kind(command),
        "Running TACACS+ CLI command"
    );

    match command {
        Command::Accounting {
            args,
            cmd,
            cmd_args,
        } => {
            let operation = commands::accounting::accounting_operation(
                &args.user,
                &args.port,
                &args.rem_addr,
                cmd,
                cmd_args.as_ref(),
            );
            let response = backend.accounting(&operation).await?;
            println!("Received accounting response: {response:#?}");
        }

        Command::Authentication {
            args,
            password_stdin,
            privilege_level,
        } => {
            let password = commands::authentication::read_password(*password_stdin)?;
            let operation =
                commands::authentication::pap_operation(args, *privilege_level, password)?;
            let response = backend.pap_authentication(&operation).await?;
            println!("Received PAP authentication response: {response:#?}");
        }

        Command::Authorization {
            args,
            authentication_context,
            privilege_level,
            mode,
        } => {
            let operation = commands::authorization::authorization_operation(
                args,
                *privilege_level,
                *authentication_context,
                mode,
            )?;
            let response = backend.authorization(&operation).await?;
            println!("Received authorization response: {response:#?}");
        }

        Command::Batch { .. } => {
            // Batch mode is handled separately in run() before this function is called.
            unreachable!("Batch commands are handled by run_batch_mode before execute_command");
        }
        Command::DumpYangConfig => {
            unreachable!("dump-yang-config is handled in run() before execute_command");
        }
    }

    Ok(())
}

/// Builds the direct-mode connection options from the CLI flags and the
/// configured revocation policy.
fn direct_options(cli: &Cli, revocation: tacacsrs_networking::RevocationSettings) -> DirectOptions {
    let verification = if cli.insecure_disable_certificate_verification {
        tacacsrs_networking::CertificateVerification::DisabledForDevelopment
    } else {
        tacacsrs_networking::CertificateVerification::Required
    };
    DirectOptions::new(verification, revocation)
}

/// Builds the execution backend for a single AAA command.
///
/// On Linux, `--service-endpoint` selects the agent IPC channel. Otherwise the
/// command uses a direct connection: dedicated or adaptive single-connection,
/// depending on `--dedicated` and the resolved server configuration.
async fn build_backend(cli: &Cli, command: &Command) -> anyhow::Result<Backend> {
    #[cfg(target_os = "linux")]
    if let Some(endpoint) = cli.service_endpoint.as_deref() {
        return Ok(Backend::Service(backend::connect_service(endpoint).await?));
    }

    let target = config::resolve_server_for_command(cli, command)?;
    let options = direct_options(cli, target.revocation);
    let server = target.server;

    let connection = if cli.dedicated {
        // Dedicated mode uses a minimal TCP or TLS connection with no background
        // tasks or session multiplexing.
        tracing::info!(event = "cli.connection.dedicated", "Running in dedicated connection mode");
        establish_dedicated_connection(&server, &options).await?
    } else {
        establish_connection(&server, &options).await?
    };

    Ok(Backend::Direct(connection))
}

/// Runs the CLI in batch mode with requests from a JSON file.
///
/// # Errors
///
/// Returns an error if the batch file cannot be loaded or if connection fails.
async fn run_batch_mode(
    cli: &Cli,
    batch_path: &Path,
    profile: Option<batch::ProfileConfig<'_>>,
) -> anyhow::Result<()> {
    let batch_file = batch::load_batch_file(batch_path)?;

    #[cfg(target_os = "linux")]
    if let Some(ref endpoint) = cli.service_endpoint {
        let results = batch::execute_batch_via_service(endpoint, &batch_file, profile).await?;
        return finish_batch(results);
    }

    let required_type = batch_file
        .required_server_type()
        .unwrap_or(TacacsPlusServerType::ACCOUNTING);
    let target = config::resolve_server_for_type(cli, required_type)?;
    let options = direct_options(cli, target.revocation);
    let results =
        batch::execute_batch(&target.server, cli.dedicated, &batch_file, &options, profile).await?;

    finish_batch(results)
}

fn finish_batch(result: batch::BatchResult) -> anyhow::Result<()> {
    let batch::BatchResult::Requests {
        results,
        peak,
        duration,
    } = result
    else {
        return Ok(());
    };
    batch::print_results_summary(&results, peak, duration);

    // Return error if any requests failed
    let failed_count = results.iter().filter(|r| r.result.is_err()).count();
    if failed_count > 0 {
        bail!("{failed_count} request(s) failed");
    }

    Ok(())
}

/// Main application entry point
///
/// # Errors
///
/// Returns an error if:
/// - Connection to the TACACS+ server fails
/// - TLS configuration is invalid
/// - A command run fails
pub async fn run(cli: Cli) -> anyhow::Result<()> {
    let dashboard = matches!(&cli.command, Command::Batch { tui: true, .. });
    if dashboard && !(std::io::stdin().is_terminal() && std::io::stdout().is_terminal()) {
        bail!("--tui requires interactive stdin and stdout; omit it for plain text");
    }
    let log_guard = if dashboard {
        None
    } else {
        init_logger(cli.verbose)
    };

    let result = async {
        match &cli.command {
            Command::DumpYangConfig => {
                println!("{}", config::render_yang_config(&cli)?);
                return Ok(());
            }
            Command::Batch {
                file,
                profile,
                profile_sweeps,
                tui,
                diagnostics_endpoint,
            } => {
                tracing::info!(
                    event = "cli.batch.started",
                    batch_file = %file,
                    "Running in batch mode"
                );
                let profile = (!profile.is_empty()).then_some(batch::ProfileConfig {
                    levels: profile,
                    sweeps: profile_sweeps.unwrap_or(3),
                    tui: *tui,
                    diagnostics_endpoint: diagnostics_endpoint.as_deref(),
                });
                return run_batch_mode(&cli, Path::new(file), profile).await;
            }
            Command::Accounting { .. }
            | Command::Authentication { .. }
            | Command::Authorization { .. } => {}
        }

        let backend = build_backend(&cli, &cli.command).await?;
        execute_command(&backend, &cli.command).await
    }
    .await;

    if let Some(guard) = log_guard {
        guard.shutdown_timeout(Duration::from_secs(1));
    }
    result
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    run(cli).await
}

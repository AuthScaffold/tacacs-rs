#[cfg(not(all(target_os = "linux", target_env = "gnu")))]
compile_error!("tacacsrs-agent-ipc-emulatord supports Linux GNU only");

use std::path::PathBuf;
use std::str::FromStr;
use std::time::Duration;

use anyhow::Context;
use clap::Parser;
use tacacsrs_ipc::IpcEndpoint;
use tacacsrs_logging::{LogWriterGuard, ProcessLogConfig, install_stderr};
use tacacsrs_agent_ipc_emulator::{EmulatorPolicy, IpcEmulator};

#[derive(Debug, Parser)]
#[command(name = "tacacsrs-agent-ipc-emulatord", version, author)]
#[command(about = "TACACS+ agent IPC emulator that uses OPA/Rego for integration tests")]
struct Cli {
    /// Path to the Rego policy file evaluated for every IPC request.
    #[arg(long, value_name = "FILE")]
    policy: PathBuf,

    /// Optional JSON data file for the policy. The emulator loads it at startup.
    #[arg(long, value_name = "FILE")]
    data: Option<PathBuf>,

    /// IPC endpoint for the listener. TCP port 0 selects an available loopback port.
    #[arg(long, default_value = "127.0.0.1:0")]
    listen_endpoint: String,

    /// Increase the log level. Repeat up to four times: -v, -vv, -vvv, or -vvvv.
    #[arg(short, long, action = clap::ArgAction::Count)]
    verbose: u8,

    /// Disable emulator logs. The emulator still prints the listener endpoint.
    #[arg(long)]
    quiet: bool,
}

fn init_logger(verbose: u8, quiet: bool) -> Option<LogWriterGuard> {
    if quiet {
        return None;
    }
    let default_filter = match verbose {
        0 | 1 => "warn,tacacsrs_agent_ipc_emulatord=info,tacacsrs_agent_ipc_emulator=info",
        2 => "warn,tacacsrs_agent_ipc_emulatord=debug,tacacsrs_agent_ipc_emulator=debug",
        3 => "warn,tacacsrs_agent_ipc_emulatord=trace,tacacsrs_agent_ipc_emulator=trace",
        _ => "trace",
    };
    let filter = match std::env::var("RUST_LOG") {
        Ok(env) if !env.trim().is_empty() => env,
        _ => default_filter.to_owned(),
    };
    install_stderr(&ProcessLogConfig::new("tacacsrs-agent-ipc-emulatord", filter)).ok()
}

fn endpoint_string(endpoint: &IpcEndpoint) -> String {
    match endpoint {
        IpcEndpoint::Tcp(address) => address.to_string(),
        IpcEndpoint::Unix(path) => path.display().to_string(),
    }
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    let log_guard = init_logger(cli.verbose, cli.quiet);

    let result = async {
        let endpoint = IpcEndpoint::from_str(&cli.listen_endpoint)
            .with_context(|| format!("Listen endpoint is invalid: {}", cli.listen_endpoint))?;
        tracing::info!(
            event = "emulator.starting",
            policy = %cli.policy.display(),
            data = cli.data.as_ref().map(|p| p.display().to_string()),
            listen_endpoint = %cli.listen_endpoint,
            "Starting IPC emulator"
        );
        let policy = match &cli.data {
            Some(data) => EmulatorPolicy::from_files_async(&cli.policy, data)
                .await
                .with_context(|| {
                    format!(
                        "Failed to load IPC emulator policy from {} with data from {}",
                        cli.policy.display(),
                        data.display()
                    )
                }),
            None => EmulatorPolicy::from_file_async(&cli.policy)
                .await
                .with_context(|| {
                    format!("Failed to load IPC emulator policy from {}", cli.policy.display())
                }),
        }?;
        let (emulator, bound_endpoint) = IpcEmulator::from_policy_at_endpoint(policy, endpoint)
            .await
            .with_context(|| {
                format!("Failed to start IPC emulator from {}", cli.policy.display())
            })?;

        let bound_text = endpoint_string(&bound_endpoint);
        println!("{bound_text}");
        tracing::info!(
            event = "emulator.ready",
            endpoint = %bound_text,
            policy = %cli.policy.display(),
            "IPC emulator is ready"
        );
        emulator.wait().await
    }
    .await;

    if let Some(guard) = log_guard {
        guard.shutdown_timeout(Duration::from_secs(1));
    }
    result
}

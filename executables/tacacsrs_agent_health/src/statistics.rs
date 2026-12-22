//! Human-readable and RFC 7951 diagnostic output from one read-only snapshot.

use std::fmt::Write;

use anyhow::{Context, ensure};
use clap::{Args, ValueEnum};
use serde_json::Value;
use tacacsrs_ipc::{DiagnosticsClient, IpcEndpoint};

#[derive(Debug, Clone, Copy, ValueEnum)]
pub(crate) enum OutputFormat {
    Text,
    Json,
}

#[derive(Debug, Args)]
pub(crate) struct StatisticsArgs {
    /// Exact configured server name. Omit to include the bounded server set.
    #[arg(long)]
    pub server: Option<String>,
    /// Output representation.
    #[arg(long, value_enum, default_value = "text")]
    pub format: OutputFormat,
}

pub(crate) async fn query(endpoint: IpcEndpoint, args: &StatisticsArgs) -> anyhow::Result<String> {
    let client = DiagnosticsClient::connect(endpoint).await?;
    let json = client.statistics_json(args.server.as_deref()).await?;
    render(&json, args.format)
}

fn scalar(value: &Value) -> String {
    match value {
        Value::String(value) => value.escape_default().to_string(),
        Value::Bool(value) => value.to_string(),
        Value::Number(value) => value.to_string(),
        _ => "unknown".to_owned(),
    }
}

fn row(output: &mut String, title: &str, value: &Value) -> std::fmt::Result {
    writeln!(output, "  {title}: {}", scalar(value))
}

pub(crate) fn render(json: &str, format: OutputFormat) -> anyhow::Result<String> {
    let value: Value =
        serde_json::from_str(json).context("Agent returned invalid operational JSON")?;
    let root = value
        .get("ietf-system-tacacs-plus:tacacs-plus")
        .context("Operational subtree is missing")?;
    let servers = root
        .get("server")
        .and_then(Value::as_array)
        .context("Operational server list is missing")?;
    ensure!(
        root["tacacsrs:runtime-generation"].as_str().is_some(),
        "Runtime generation is missing"
    );
    if matches!(format, OutputFormat::Json) {
        return Ok(serde_json::to_string_pretty(&value)?);
    }
    let mut output = String::new();
    writeln!(output, "Runtime generation: {}", scalar(&root["tacacsrs:runtime-generation"]))?;
    ingress_text(&mut output, &root["tacacsrs:local-ingress"])?;
    for server in servers {
        let diagnostics = &server["tacacsrs:diagnostics"];
        writeln!(output, "\nServer: {}", scalar(&server["name"]))?;
        row(&mut output, "Address", &diagnostics["address"])?;
        row(&mut output, "Port", &diagnostics["port"])?;
        row(&mut output, "Connection state", &diagnostics["state"])?;
        row(&mut output, "Configured single-connect", &diagnostics["configured-single-connect"])?;
        for (key, title) in [
            ("configured-max-connections", "Configured max connections"),
            ("shared-max-connections", "Shared pooled connection cap"),
            ("scale-out-max-connections", "Scale-out connection cap"),
            ("pooled-connections-in-use", "Pooled connections in use across owners"),
            ("configured-max-in-flight-per-connection", "Configured max in-flight per connection"),
            ("configured-connection-selection", "Configured connection selection"),
            ("configured-congestion-control", "Configured congestion control"),
        ] {
            if !diagnostics[key].is_null() {
                row(&mut output, title, &diagnostics[key])?;
            }
        }
        row(
            &mut output,
            "Connection timeout (seconds)",
            &diagnostics["connection-timeout-seconds"],
        )?;
        row(&mut output, "Client certificate SHA-256", &diagnostics["client-certificate-sha256"])?;
        row(&mut output, "Source address", &diagnostics["source-address"])?;
        row(&mut output, "Routing instance", &diagnostics["routing-instance"])?;
        policy_text(&mut output, &diagnostics["connection-policy"])?;
        row(&mut output, "Counter epoch", &server["tacacsrs:counter-epoch"])?;
        row(&mut output, "Counters started", &server["statistics"]["discontinuity-time"])?;
        for (key, title) in [
            ("connection-opens", "Connection attempts"),
            ("tacacsrs:connection-successes", "Successful connections"),
            ("connection-closes", "Graceful closes"),
            ("connection-aborts", "Aborts"),
            ("connection-failures", "Failed connections"),
            ("connection-timeouts", "Connection timeouts"),
            ("messages-sent", "Packets sent"),
            ("messages-received", "Packets received"),
            ("errors-received", "Protocol error replies"),
            ("sessions", "Completed sessions"),
            ("cert-errors", "Certificate errors"),
        ] {
            row(&mut output, title, &server["statistics"][key])?;
        }
        for key in [
            "connecting",
            "connected",
            "expected-replies",
            "orphaned-in-flight",
            "last-attempt",
            "last-success",
            "last-disconnect",
            "last-disconnect-reason",
            "handshake-attempts",
            "handshake-successes",
            "handshake-failures",
            "read-errors",
            "write-errors",
            "receive-timeouts",
            "send-timeouts",
            "resets",
            "peer-disconnects",
            "malformed-disconnects",
            "no-response-disconnects",
            "other-disconnects",
            "packets-since-reset-sent",
            "packets-since-reset-received",
            "watchdog-preflights",
            "watchdog-successes",
            "watchdog-failures",
            "watchdog-preflights-since-reset",
            "connections-omitted",
        ] {
            row(&mut output, key, &diagnostics[key])?;
        }
        for operation in ["authentication", "authorization", "accounting"] {
            writeln!(output, "  {operation}:")?;
            for field in [
                "requests",
                "passed",
                "denied",
                "errors",
                "invalid-replies",
                "consecutive-failures",
            ] {
                row(&mut output, &format!("  {field}"), &diagnostics[operation][field])?;
            }
        }
        writeln!(output, "  TLS errors:")?;
        for key in [
            "tls-read-errors",
            "tls-write-errors",
            "tls-certificate-errors",
            "tls-revoked-certificates",
            "revocation-evidence-waits",
            "revocation-unverified-accepts",
            "revocation-pinned-skips",
            "tls-untrusted-ca",
            "tls-expired-certificates",
            "tls-protocol-mismatches",
            "tls-cipher-mismatches",
            "tls-other-errors",
        ] {
            row(&mut output, &format!("  {key}"), &diagnostics[key])?;
        }
        if let Some(routes) = diagnostics["routing"].as_array() {
            for route in routes {
                writeln!(
                    output,
                    "  Routing {}: eligible={} on-hold={} preferred={} trial-in-progress={}",
                    scalar(&route["operation"]),
                    scalar(&route["eligible"]),
                    scalar(&route["on-hold"]),
                    scalar(&route["preferred"]),
                    scalar(&route["recovery-trial-in-progress"])
                )?;
                for (field, title) in [
                    ("circuit-revision", "Circuit revision"),
                    ("recovery-eligible-in-milliseconds", "Recovery eligible in (ms)"),
                    ("recent-failure", "Recent failure"),
                    ("recent-failure-age-milliseconds", "Recent failure age (ms)"),
                    (
                        "failure-evidence-expires-in-milliseconds",
                        "Failure evidence expires in (ms)",
                    ),
                ] {
                    if !route[field].is_null() {
                        row(&mut output, &format!("  {title}"), &route[field])?;
                    }
                }
            }
        }
        if let Some(connections) = diagnostics["connection"].as_array() {
            for connection in connections {
                connection_text(&mut output, "Active connection", connection)?;
            }
        }
        if !diagnostics["last-connection"].is_null() {
            connection_text(
                &mut output,
                "Last established connection",
                &diagnostics["last-connection"],
            )?;
        }
        if let Some(unsupported) = diagnostics["unsupported"].as_array() {
            writeln!(
                output,
                "  Unsupported: {}",
                unsupported
                    .iter()
                    .map(scalar)
                    .collect::<Vec<_>>()
                    .join(", ")
            )?;
        }
    }
    if servers.is_empty() {
        writeln!(output, "No configured servers.")?;
    }
    Ok(output)
}

fn ingress_text(output: &mut String, ingress: &Value) -> std::fmt::Result {
    if !ingress.is_object() {
        return writeln!(output, "Local ingress: unavailable");
    }
    writeln!(output, "\nLocal ingress (manager lifetime, all servers):")?;
    row(output, "Counters started", &ingress["discontinuity-time"])?;
    if let Some(operations) = ingress["service-operation"].as_array() {
        for operation in operations {
            writeln!(
                output,
                "  Service operation {} / {}:",
                scalar(&operation["service"]),
                scalar(&operation["operation"])
            )?;
            for field in [
                "requests",
                "in-flight",
                "successes",
                "policy-denials",
                "protocol-errors",
                "unsupported-responses",
                "execution-failures",
                "cancelled",
            ] {
                row(output, &format!("  {field}"), &operation[field])?;
            }
            for field in ["local-error-replies", "downstream-write-failures"] {
                if !operation[field].is_null() {
                    row(output, &format!("  {field}"), &operation[field])?;
                }
            }
        }
    }
    if let Some(pools) = ingress["admission"].as_array() {
        for pool in pools {
            writeln!(output, "  Admission {}:", scalar(&pool["operation"]))?;
            for field in [
                "active",
                "queued",
                "queue-full-rejections",
                "capacity-spillovers",
                "wire-wait-refusals",
                "rate-limit-rejections",
                "wait-expiries",
            ] {
                row(output, &format!("  {field}"), &pool[field])?;
            }
        }
    }
    Ok(())
}

fn policy_text(output: &mut String, policy: &Value) -> std::fmt::Result {
    if !policy.is_object() {
        return writeln!(output, "  Connection policy: unavailable");
    }
    writeln!(output, "  Connection policy (eligibility, not a scheduled reconnect):")?;
    for (field, title) in [
        ("observed-at", "Observed at"),
        ("generation", "Client generation"),
        ("shared-transport-epoch", "Shared transport epoch"),
        ("cache-state", "Cache state"),
        ("bindings", "Captured bindings"),
        ("cold-reconnect-allowed", "Cold reconnect allowed"),
        ("cold-reconnect-blocked-by", "Cold reconnect blocked by"),
        ("reconnect-eligible-in-milliseconds", "Reconnect eligible in (ms)"),
        ("consecutive-connect-failures", "Consecutive connect failures"),
        ("refresh-required", "Aggregate refresh required"),
        ("replacement-eligible-in-milliseconds", "Replacement eligible in (ms)"),
        ("idle-evict-in-milliseconds", "Idle eviction in (ms)"),
        ("retirement-cutoff-in-milliseconds", "Retirement cutoff in (ms)"),
        ("last-retired-generation", "Last retired generation"),
        ("last-retirement-reason", "Last retirement reason"),
        ("last-retirement-age-milliseconds", "Last retirement age (ms)"),
        ("last-completed-operation", "Last completed operation"),
        ("last-completed-result-age-milliseconds", "Last completed result age (ms)"),
    ] {
        if !policy[field].is_null() {
            row(output, &format!("  {title}"), &policy[field])?;
        }
    }
    Ok(())
}

fn connection_text(output: &mut String, label: &str, connection: &Value) -> std::fmt::Result {
    writeln!(output, "  {label} {}:", scalar(&connection["connection-id"]))?;
    for key in [
        "peer-address",
        "address-family",
        "established-at",
        "single-connect",
        "wire-in-flight",
        "orphaned-in-flight",
        "effective-window",
        "tls-enabled",
        "tls-version",
        "tls-cipher",
        "fips-enabled",
    ] {
        if matches!(key, "wire-in-flight" | "orphaned-in-flight" | "effective-window")
            && connection[key].is_null()
        {
            continue;
        }
        if key.starts_with("tls-") && key != "tls-enabled" && connection["tls-enabled"] == false {
            row(output, &format!("  {key}"), &Value::String("not-applicable".to_owned()))?;
        } else {
            row(output, &format!("  {key}"), &connection[key])?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ingress_totals_are_visible_without_servers_and_preserved_in_json() {
        let value = serde_json::json!({"ietf-system-tacacs-plus:tacacs-plus":{
            "tacacsrs:runtime-generation":"0", "server":[],
            "tacacsrs:local-ingress":{
                "discontinuity-time":"2026-12-10T00:00:00Z",
                "service-operation":[
                    {
                        "service":"client-api", "operation":"authentication",
                        "requests":"1", "in-flight":"0",
                        "successes":"1", "policy-denials":"0", "protocol-errors":"0",
                        "unsupported-responses":"0", "execution-failures":"0", "cancelled":"0"
                    },
                    {
                        "service":"tacacs-proxy", "operation":"authentication",
                        "requests":"18446744073709551615", "in-flight":"2",
                        "successes":"3", "policy-denials":"4", "protocol-errors":"5",
                        "unsupported-responses":"6", "execution-failures":"7", "cancelled":"8",
                        "local-error-replies":"9", "downstream-write-failures":"10"
                    }
                ],
                "admission":[{
                    "operation":"authentication", "active":"1", "queued":"2",
                    "queue-full-rejections":"4", "capacity-spillovers":"6", "wait-expiries":"5",
                    "wire-wait-refusals":"8", "rate-limit-rejections":"3"
                }]
            }
        }});
        let json = value.to_string();
        let text = render(&json, OutputFormat::Text).unwrap();
        assert!(text.contains("Local ingress (manager lifetime, all servers):"));
        assert!(text.contains("Counters started: 2026-12-10T00:00:00Z"));
        assert!(text.contains("Service operation client-api / authentication:"));
        assert!(text.contains("Service operation tacacs-proxy / authentication:"));
        assert!(text.contains("requests: 18446744073709551615"));
        assert_eq!(text.matches("local-error-replies:").count(), 1);
        assert!(text.contains("local-error-replies: 9"));
        assert!(text.contains("downstream-write-failures: 10"));
        assert!(text.contains("Admission authentication:"));
        assert!(text.contains("queue-full-rejections: 4"));
        assert!(text.contains("capacity-spillovers: 6"));
        assert!(text.contains("wire-wait-refusals: 8"));
        assert!(text.contains("rate-limit-rejections: 3"));
        assert!(text.contains("wait-expiries: 5"));
        assert!(text.contains("No configured servers."));
        assert_eq!(
            serde_json::from_str::<Value>(&render(&json, OutputFormat::Json).unwrap()).unwrap(),
            value
        );
    }

    #[test]
    fn operational_situation_is_visible_in_text_and_preserved_in_json() {
        let value = serde_json::json!({"ietf-system-tacacs-plus:tacacs-plus":{
            "tacacsrs:runtime-generation":"12",
            "server":[{"name":"primary","statistics":{},"tacacsrs:diagnostics":{
                "connection-policy":{
                    "generation":"9","cache-state":"absent","bindings":"0",
                    "cold-reconnect-allowed":false,"cold-reconnect-blocked-by":"connection-backoff",
                    "reconnect-eligible-in-milliseconds":"2500","refresh-required":true,
                    "last-retirement-reason":"aggregate-failure","last-completed-operation":"accounting"
                },
                "routing":[{"operation":"authorization","eligible":true,"on-hold":true,
                    "preferred":false,"recovery-trial-in-progress":true,
                    "recovery-eligible-in-milliseconds":"0","recent-failure":"server-error"}]
            }}]
        }});
        let json = value.to_string();
        let text = render(&json, OutputFormat::Text).unwrap();
        assert!(text.contains("eligibility, not a scheduled reconnect"));
        assert!(text.contains("Cold reconnect blocked by: connection-backoff"));
        assert!(text.contains("Reconnect eligible in (ms): 2500"));
        assert!(text.contains("Last retirement reason: aggregate-failure"));
        assert!(text.contains("Last completed operation: accounting"));
        assert!(text.contains("preferred=false trial-in-progress=true"));
        assert!(text.contains("Recovery eligible in (ms): 0"));
        assert!(!text.contains("Idle eviction in"));
        assert_eq!(
            serde_json::from_str::<Value>(&render(&json, OutputFormat::Json).unwrap()).unwrap(),
            value
        );
    }

    #[test]
    fn unknown_values_are_not_zero_and_terminal_controls_are_escaped() {
        let json = r#"{"ietf-system-tacacs-plus:tacacs-plus":{"tacacsrs:runtime-generation":"7","server":[{"name":"server\u001b[31m","statistics":{"messages-sent":"18446744073709551615"}}]}}"#;
        let text = render(json, OutputFormat::Text).unwrap();
        assert!(text.contains("18446744073709551615"));
        assert!(text.contains("Connection state: unknown"));
        assert!(text.contains("Connection policy: unavailable"));
        assert!(text.contains("Local ingress: unavailable"));
        assert!(!text.contains('\u{1b}'));
        assert_eq!(
            serde_json::from_str::<Value>(&render(json, OutputFormat::Json).unwrap()).unwrap(),
            serde_json::from_str::<Value>(json).unwrap()
        );
        assert!(render("{}", OutputFormat::Text).is_err());
    }
}

use crate::backend::Backend;

struct Counters {
    epoch: u64,
    sessions: u64,
    established: u64,
    closed: Option<u64>,
    wire_errors: u64,
    connected: Option<u64>,
    pooled: Option<u64>,
    expected_replies: Option<u64>,
}

pub(super) struct Snapshot {
    generation: Option<u64>,
    servers: Vec<(String, Counters)>,
}

pub(super) enum LiveUpstreams {
    Message(String),
    Sample { agent: bool, rows: Vec<LiveRow> },
}

pub(super) struct LiveRow {
    pub(super) name: String,
    pub(super) connected: Option<u64>,
    pub(super) pooled: Option<u64>,
    pub(super) expected_replies: Option<u64>,
    pub(super) sessions: Option<u64>,
    pub(super) opened: Option<u64>,
    pub(super) closed: Option<u64>,
    pub(super) errors: Option<u64>,
}

struct Delta {
    sessions: u64,
    opened: u64,
    closed: Option<u64>,
    errors: u64,
}

impl Snapshot {
    fn delta(&self, before: &Self, name: &str, end: &Counters) -> Option<Delta> {
        if self.generation != before.generation {
            return None;
        }
        let (_, start) = before
            .servers
            .iter()
            .find(|(previous, value)| name == previous && value.epoch == end.epoch)?;
        Some(Delta {
            sessions: end.sessions.checked_sub(start.sessions)?,
            opened: end.established.checked_sub(start.established)?,
            closed: end
                .closed
                .zip(start.closed)
                .and_then(|(end, start)| end.checked_sub(start)),
            errors: end.wire_errors.checked_sub(start.wire_errors)?,
        })
    }
}

pub(super) enum Upstreams {
    Direct,
    #[cfg(target_os = "linux")]
    Agent(tacacsrs_ipc::DiagnosticsClient),
}

impl Upstreams {
    #[cfg(target_os = "linux")]
    pub(super) async fn connect_agent(endpoint: &str) -> anyhow::Result<Self> {
        use std::str::FromStr;

        use anyhow::Context;
        use tacacsrs_ipc::{DiagnosticsClient, IpcEndpoint};

        let endpoint = IpcEndpoint::from_str(endpoint).context("Invalid diagnostics endpoint")?;
        let client = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            DiagnosticsClient::connect(endpoint),
        )
        .await
        .context("Timed out connecting to agent diagnostics")?
        .context("Failed to connect to agent diagnostics")?;
        Ok(Self::Agent(client))
    }

    pub(super) async fn snapshot(&self, backend: &Backend) -> anyhow::Result<Snapshot> {
        match self {
            Self::Direct => {
                #[cfg(target_os = "linux")]
                let Backend::Direct(connection) = backend
                else {
                    anyhow::bail!("Direct diagnostics require a direct backend");
                };
                #[cfg(not(target_os = "linux"))]
                let Backend::Direct(connection) = backend;
                let value = connection.counters().snapshot();
                Ok(Snapshot {
                    generation: None,
                    servers: vec![(
                        connection.server_name().to_owned(),
                        Counters {
                            epoch: value.epoch,
                            sessions: value.sessions,
                            established: value.connection_successes,
                            closed: value.connection_closes.checked_add(value.connection_aborts),
                            wire_errors: value.errors_received,
                            connected: Some(value.diagnostics.connected),
                            pooled: value.diagnostics.pooled_connections_in_use,
                            expected_replies: Some(value.diagnostics.expected_replies),
                        },
                    )],
                })
            }
            #[cfg(target_os = "linux")]
            Self::Agent(client) => {
                let json = tokio::time::timeout(
                    std::time::Duration::from_secs(2),
                    client.statistics_json(None),
                )
                .await??;
                agent_snapshot(&json)
            }
        }
    }

    fn is_agent(&self) -> bool {
        #[cfg(target_os = "linux")]
        return matches!(self, Self::Agent(_));
        #[cfg(not(target_os = "linux"))]
        false
    }

    pub(super) fn live(&self, before: &Snapshot, after: &Snapshot) -> LiveUpstreams {
        LiveUpstreams::Sample {
            agent: self.is_agent(),
            rows: after
                .servers
                .iter()
                .map(|(name, end)| {
                    let delta = after.delta(before, name, end);
                    LiveRow {
                        name: name.clone(),
                        connected: end.connected,
                        pooled: end.pooled,
                        expected_replies: end.expected_replies,
                        sessions: delta.as_ref().map(|delta| delta.sessions),
                        opened: delta.as_ref().map(|delta| delta.opened),
                        closed: delta.as_ref().and_then(|delta| delta.closed),
                        errors: delta.as_ref().map(|delta| delta.errors),
                    }
                })
                .collect(),
        }
    }

    pub(super) fn report(&self, before: &Snapshot, after: &Snapshot) -> Vec<String> {
        let mut lines = vec![if self.is_agent() {
            "Upstreams (agent-wide; includes other clients):"
        } else {
            "Upstreams (direct client):"
        }
        .to_owned()];

        if before.generation != after.generation {
            lines.push("  Runtime generation changed; counter deltas unavailable".to_owned());
        }
        if after.servers.is_empty() {
            lines.push("  No upstreams reported".to_owned());
        }
        for (name, end) in &after.servers {
            let active = gauge(end.connected);
            let pooled = gauge(end.pooled);
            lines.push(if let Some(Delta { sessions, opened, errors, .. }) = after.delta(before, name, end) {
                format!(
                    "  {name:?}: +{sessions} sessions | +{opened} connections established | +{errors} wire ERRORs | {active} connected, {pooled} pooled at end"
                )
            } else {
                format!("  {name:?}: counter deltas unavailable | {active} connected, {pooled} pooled at end")
            });
        }
        lines
    }
}

fn gauge(value: Option<u64>) -> String {
    value.map_or_else(|| "n/a".to_owned(), |value| value.to_string())
}

#[cfg(target_os = "linux")]
fn agent_snapshot(json: &str) -> anyhow::Result<Snapshot> {
    use serde::Deserialize;

    #[derive(Deserialize)]
    struct Root {
        #[serde(rename = "ietf-system-tacacs-plus:tacacs-plus")]
        data: Data,
    }
    #[derive(Deserialize)]
    struct Data {
        #[serde(rename = "tacacsrs:runtime-generation")]
        generation: String,
        server: Vec<Server>,
    }
    #[derive(Deserialize)]
    struct Server {
        name: String,
        #[serde(rename = "tacacsrs:counter-epoch")]
        epoch: String,
        statistics: Statistics,
        #[serde(rename = "tacacsrs:diagnostics")]
        gauges: Option<Gauges>,
    }
    #[derive(Deserialize)]
    #[serde(rename_all = "kebab-case")]
    struct Statistics {
        sessions: String,
        #[serde(rename = "tacacsrs:connection-successes")]
        connection_successes: String,
        connection_closes: Option<String>,
        connection_aborts: Option<String>,
        errors_received: String,
    }
    #[derive(Default, Deserialize)]
    #[serde(rename_all = "kebab-case")]
    struct Gauges {
        connected: Option<String>,
        pooled_connections_in_use: Option<String>,
        expected_replies: Option<String>,
    }

    let Root { data } = serde_json::from_str(json)?;
    let mut servers = Vec::with_capacity(data.server.len());
    for server in data.server {
        let gauges = server.gauges.unwrap_or_default();
        let closes = server
            .statistics
            .connection_closes
            .map(|value| value.parse::<u64>())
            .transpose()?;
        let aborts = server
            .statistics
            .connection_aborts
            .map(|value| value.parse::<u64>())
            .transpose()?;
        servers.push((
            server.name,
            Counters {
                epoch: server.epoch.parse()?,
                sessions: server.statistics.sessions.parse()?,
                established: server.statistics.connection_successes.parse()?,
                closed: closes
                    .zip(aborts)
                    .and_then(|(closes, aborts)| closes.checked_add(aborts)),
                wire_errors: server.statistics.errors_received.parse()?,
                connected: gauges.connected.map(|value| value.parse()).transpose()?,
                pooled: gauges
                    .pooled_connections_in_use
                    .map(|value| value.parse())
                    .transpose()?,
                expected_replies: gauges
                    .expected_replies
                    .map(|value| value.parse())
                    .transpose()?,
            },
        ));
    }
    Ok(Snapshot {
        generation: Some(data.generation.parse()?),
        servers,
    })
}

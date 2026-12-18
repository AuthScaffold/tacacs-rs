//! Operational YANG snapshots and their RFC 7951 serialization.

mod diagnostics;
mod ingress;
mod routing;
pub use diagnostics::{ConnectionStatistics, OperationCounters, ServerDiagnostics};
pub use ingress::{AdmissionStatistics, IngressOperationStatistics, LocalIngressStatistics};
pub use routing::{ConnectionPolicyDiagnostics, RoutingStatus};

/// Runtime statistics counters for a TACACS+ server.
///
/// This type maps to the YANG `grouping statistics` container. All counters are
/// `config false` (read-only) in the YANG model. This type is used for
/// operational-data publication and is never embedded in desired configuration.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "kebab-case")]
pub struct ServerStatistics {
    /// Start of the current counter lifetime.
    #[serde(skip_serializing_if = "Option::is_none", serialize_with = "timestamp")]
    pub discontinuity_time: Option<std::time::SystemTime>,
    /// Number of requests to open a connection.
    #[serde(serialize_with = "counter64")]
    pub connection_opens: u64,
    /// Successful transport establishments, not attempts still in progress.
    #[serde(rename = "tacacsrs:connection-successes", serialize_with = "counter64")]
    pub connection_successes: u64,
    /// Number of graceful connection closes.
    #[serde(serialize_with = "counter64")]
    pub connection_closes: u64,
    /// Number of connections that closed without a graceful shutdown.
    #[serde(serialize_with = "counter64")]
    pub connection_aborts: u64,
    /// Number of connection failures.
    #[serde(serialize_with = "counter64")]
    pub connection_failures: u64,
    /// Number of connection timeouts.
    #[serde(serialize_with = "counter64")]
    pub connection_timeouts: u64,
    /// Number of messages sent to the server.
    #[serde(serialize_with = "counter64")]
    pub messages_sent: u64,
    /// Number of messages received from the server.
    #[serde(serialize_with = "counter64")]
    pub messages_received: u64,
    /// Number of error messages received.
    #[serde(serialize_with = "counter64")]
    pub errors_received: u64,
    /// Number of TACACS+ sessions completed.
    #[serde(serialize_with = "counter64")]
    pub sessions: u64,
    /// Number of connection failures due to certificate issues.
    #[serde(serialize_with = "counter64")]
    pub cert_errors: u64,
    /// Reserved RPK counter. Omitted from export because the workspace disables that feature.
    #[serde(skip_serializing)]
    pub rpk_errors: u64,
}

impl From<tacacsrs_networking::StatisticsSnapshot> for ServerStatistics {
    fn from(value: tacacsrs_networking::StatisticsSnapshot) -> Self {
        Self {
            discontinuity_time: Some(value.discontinuity_time),
            connection_opens: value.connection_opens,
            connection_successes: value.connection_successes,
            connection_closes: value.connection_closes,
            connection_aborts: value.connection_aborts,
            connection_failures: value.connection_failures,
            connection_timeouts: value.connection_timeouts,
            messages_sent: value.messages_sent,
            messages_received: value.messages_received,
            errors_received: value.errors_received,
            sessions: value.sessions,
            cert_errors: value.cert_errors,
            rpk_errors: 0,
        }
    }
}

/// Read-only server entry from a captured runtime generation. No credentials are included.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct ServerOperationalStatistics {
    /// Configured server identity, without endpoint or credential data.
    pub name: String,
    /// Process-local identity of the counter lifetime.
    #[serde(rename = "tacacsrs:counter-epoch", serialize_with = "counter64")]
    pub counter_epoch: u64,
    /// Read-only counters for this server and epoch.
    pub statistics: ServerStatistics,
    /// Read-only endpoint diagnostics from the same counter snapshot.
    #[serde(rename = "tacacsrs:diagnostics", skip_serializing_if = "Option::is_none")]
    pub diagnostics: Option<ServerDiagnostics>,
}

/// Generation-scoped server counters and independent local ingress totals.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct OperationalStatistics {
    /// Routing generation captured before reading its counter owners.
    #[serde(rename = "tacacsrs:runtime-generation", serialize_with = "counter64")]
    pub runtime_generation: u64,
    /// Servers present in that generation, in configured order.
    #[serde(rename = "server")]
    pub servers: Vec<ServerOperationalStatistics>,
    /// Process-lifetime local outcomes and admission, independent of runtime reloads.
    #[serde(rename = "tacacsrs:local-ingress", skip_serializing_if = "Option::is_none")]
    pub local_ingress: Option<LocalIngressStatistics>,
}

impl OperationalStatistics {
    /// Serializes the operational subtree within a caller-supplied byte limit.
    /// # Errors
    /// Returns an error if the output exceeds the limit or contains an invalid timestamp.
    pub fn to_yang_json_bounded(&self, limit: usize) -> anyhow::Result<String> {
        #[derive(serde::Serialize)]
        struct Root<'a> {
            #[serde(rename = "ietf-system-tacacs-plus:tacacs-plus")]
            statistics: &'a OperationalStatistics,
        }
        struct Output {
            bytes: Vec<u8>,
            limit: usize,
        }
        impl std::io::Write for Output {
            fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
                if data.len() > self.limit.saturating_sub(self.bytes.len()) {
                    return Err(std::io::Error::other(
                        "Operational statistics exceed the response limit",
                    ));
                }
                self.bytes.extend_from_slice(data);
                Ok(data.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let mut output = Output {
            bytes: Vec::new(),
            limit,
        };
        serde_json::to_writer_pretty(&mut output, &Root { statistics: self })?;
        Ok(String::from_utf8(output.bytes)?)
    }

    /// Serializes an RFC 7951 operational subtree, not a loadable configuration document.
    /// # Errors
    /// Returns an error for an unrepresentable timestamp or serialization failure.
    pub fn to_yang_json(&self) -> anyhow::Result<String> {
        #[derive(serde::Serialize)]
        struct Root<'a> {
            #[serde(rename = "ietf-system-tacacs-plus:tacacs-plus")]
            statistics: &'a OperationalStatistics,
        }
        Ok(serde_json::to_string_pretty(&Root { statistics: self })?)
    }
}

#[allow(
    clippy::trivially_copy_pass_by_ref,
    reason = "Serde serialize_with requires a borrowed field"
)]
fn counter64<S: serde::Serializer>(value: &u64, serializer: S) -> Result<S::Ok, S::Error> {
    serializer.collect_str(value)
}

#[allow(clippy::ref_option, reason = "Serde serialize_with requires a borrowed field")]
fn optional_counter64<S: serde::Serializer>(
    value: &Option<u64>,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    match value {
        Some(value) => counter64(value, serializer),
        None => serializer.serialize_none(),
    }
}

#[allow(clippy::ref_option, reason = "Serde serialize_with requires a borrowed field")]
fn timestamp<S: serde::Serializer>(
    value: &Option<std::time::SystemTime>,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    match value {
        Some(value) => serializer
            .collect_str(&jiff::Timestamp::try_from(*value).map_err(serde::ser::Error::custom)?),
        None => serializer.serialize_none(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn review_round4_diagnostics_expose_shared_usage_across_counter_epochs() {
        use tacacsrs_networking::{ConnectOptions, PreparedEndpoint, PreparedTransport, TacacsClient};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let options = ConnectOptions::default().with_pool_options(
            tacacsrs_networking::PoolOptions::new(
                2,
                56,
                tacacsrs_networking::CongestionControl::Fixed,
            )
            .unwrap(),
        );
        let before = PreparedEndpoint::new(
            address.try_into().unwrap(),
            PreparedTransport::Tcp,
            true,
            None,
            options.clone(),
        );
        let first = TacacsClient::connect_prepared(before.clone())
            .await
            .unwrap();
        let second = TacacsClient::connect_prepared(before.clone())
            .await
            .unwrap();
        let first_session = first.open_conversation().await.unwrap();
        let second_session = second.open_conversation().await.unwrap();
        let after = PreparedEndpoint::new(
            address.try_into().unwrap(),
            PreparedTransport::Tcp,
            true,
            None,
            options,
        )
        .with_shared_socket_budget(before.socket_budget());
        let mut model = crate::TacacsPlusServerBuilder::new(
            "after",
            crate::TacacsPlusServerType::ACCOUNTING,
            address.ip().to_string(),
            address.port(),
        )
        .build();
        model.max_connections = 2;
        let value = serde_json::to_value(ServerDiagnostics::new(
            &model,
            after.counters().snapshot().diagnostics,
            vec![],
        ))
        .unwrap();
        assert_eq!(value["connected"], "0");
        assert_eq!(
            value["pooled-connections-in-use"], "2",
            "new counter epoch hid the sockets still consuming the shared budget"
        );
        assert_eq!(value["shared-max-connections"], 2);
        assert_eq!(value["scale-out-max-connections"], 2);
        drop((first_session, second_session));
        let deadline =
            tacacsrs_networking::RequestDeadline::after(std::time::Duration::from_secs(1)).unwrap();
        first.close_and_join(deadline).await.unwrap();
        second.close_and_join(deadline).await.unwrap();
    }

    #[test]
    fn local_ingress_uses_root_augmentation_and_decimal_strings() {
        let mut snapshot = OperationalStatistics {
            runtime_generation: 0,
            servers: vec![],
            local_ingress: Some(LocalIngressStatistics {
                discontinuity_time: Some(std::time::SystemTime::UNIX_EPOCH),
                service_operations: vec![
                    IngressOperationStatistics {
                        service: "client-api",
                        operation: "accounting",
                        requests: u64::MAX,
                        in_flight: 2,
                        ..Default::default()
                    },
                    IngressOperationStatistics {
                        service: "tacacs-proxy",
                        operation: "accounting",
                        local_error_replies: Some(1),
                        downstream_write_failures: Some(2),
                        ..Default::default()
                    },
                ],
                admission: vec![AdmissionStatistics {
                    operation: "accounting",
                    active: u64::MAX,
                    queue_full_rejections: u64::MAX,
                    ..Default::default()
                }],
            }),
        };
        let json = snapshot.to_yang_json().unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&json).unwrap();
        let root = &parsed["ietf-system-tacacs-plus:tacacs-plus"];
        let ingress = &root["tacacsrs:local-ingress"];
        assert_eq!(ingress["discontinuity-time"], "1970-01-01T00:00:00Z");
        let client_api = &ingress["service-operation"][0];
        assert_eq!(client_api["service"], "client-api");
        assert_eq!(client_api["requests"], u64::MAX.to_string());
        assert_eq!(client_api["in-flight"], "2");
        assert!(client_api.get("local-error-replies").is_none());
        assert!(client_api.get("downstream-write-failures").is_none());
        for (field, value) in client_api.as_object().unwrap() {
            if field != "service" && field != "operation" {
                assert!(value.as_str().unwrap().parse::<u64>().is_ok(), "{field}");
            }
        }
        let proxy = &ingress["service-operation"][1];
        assert_eq!(proxy["local-error-replies"], "1");
        assert_eq!(proxy["downstream-write-failures"], "2");
        let admission = &ingress["admission"][0];
        assert_eq!(admission["active"], u64::MAX.to_string());
        assert_eq!(admission["queue-full-rejections"], u64::MAX.to_string());
        for (field, value) in admission.as_object().unwrap() {
            if field != "operation" {
                assert!(value.as_str().unwrap().parse::<u64>().is_ok(), "{field}");
            }
        }
        assert!(crate::parse_yang_json(&json).is_err());
        assert_eq!(snapshot.to_yang_json_bounded(json.len()).unwrap(), json);
        assert!(snapshot.to_yang_json_bounded(json.len() - 1).is_err());
        snapshot.local_ingress = None;
        let omitted: serde_json::Value =
            serde_json::from_str(&snapshot.to_yang_json().unwrap()).unwrap();
        assert!(omitted["ietf-system-tacacs-plus:tacacs-plus"]
            .get("tacacsrs:local-ingress")
            .is_none());
    }

    #[test]
    fn operational_json_uses_counter64_strings_and_excludes_disabled_features() {
        let statistics = ServerStatistics {
            discontinuity_time: Some(std::time::SystemTime::UNIX_EPOCH),
            messages_sent: u64::MAX,
            ..ServerStatistics::default()
        };
        let snapshot = OperationalStatistics {
            runtime_generation: 4,
            local_ingress: None,
            servers: vec![ServerOperationalStatistics {
                name: "primary".to_owned(),
                counter_epoch: 9,
                statistics,
                diagnostics: None,
            }],
        };
        let json = snapshot.to_yang_json().unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&json).unwrap();
        let server = &parsed["ietf-system-tacacs-plus:tacacs-plus"]["server"][0];
        assert_eq!(server["statistics"]["messages-sent"], u64::MAX.to_string());
        assert_eq!(server["statistics"]["discontinuity-time"], "1970-01-01T00:00:00Z");
        assert!(server["statistics"].get("rpk-errors").is_none());
        assert!(
            crate::parse_yang_json(&json).is_err(),
            "operational state must not be accepted as desired configuration"
        );
        let mut invalid = snapshot;
        invalid.servers[0].statistics.discontinuity_time = std::time::SystemTime::UNIX_EPOCH
            .checked_add(std::time::Duration::from_secs(1_000_000_000_000));
        if invalid.servers[0].statistics.discontinuity_time.is_some() {
            assert!(invalid.to_yang_json().is_err());
        }
    }
}

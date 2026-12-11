//! Fleet-scale compact JSON structured logging, device enrichment, fault codes,
//! and lock-free failure rollups for TACACS+ services and tools.
//!
//! # Design
//!
//! - **Schema `v: 1` compact NDJSON**: Every emitted line is a single valid JSON
//!   object containing `v`, `ts`, `level`, optional `event` and `code`, `msg`,
//!   `service`, optional `profile`, `device`, and typed operational context
//!   objects (`server`, `conn`, `tls`, `cert`, `crl`, `fault`).
//! - **Zero hot-path overhead**: Request and packet multiplexing paths allocate
//!   no `tracing::Span`s and perform no user/port/command payload inspection.
//!   Endpoint and connection identities are built once at configuration prepare
//!   or socket connect time, and failure storms aggregate into lock-free atomic
//!   arrays ([`FailureRollupTable`]).
//! - **Non-blocking output**: [`NonBlockingWriter`] offloads `stderr` writes to
//!   a dedicated OS thread with bounded buffering and valid JSON overflow
//!   reporting so stalled consumers never block async workers.

mod bridge;
mod device;
mod fault;
mod fields;
mod init;
mod layer;
mod rollup;
mod timestamp;
mod writer;

#[doc(inline)]
pub use bridge::install_log_bridge;
#[doc(inline)]
pub use device::{
    DeviceIdentity, DeviceIdentityPatch, DeviceMetadataSlot, global_device_slot,
    update_device_metadata,
};
#[doc(inline)]
pub use fault::{FaultClassified, FaultCode, FaultContext, FaultError, ResultFaultExt};
#[doc(inline)]
pub use fields::{
    AggregateEvidenceLogFields, CertLogFields, ConnectionLogFields, ConnectionLogIdentity,
    CrlLogFields, EndpointLogIdentity, JsonField, OperationEvidenceLogFields, ServerLogFields,
    TlsLogFields, next_connection_id,
};
#[doc(inline)]
pub use init::{
    MemoryJsonCapture, ProcessLogConfig, build_subscriber, install_output, install_stderr,
    resolve_cli_filter, validate_filter, verbosity_default_filter,
};
#[doc(inline)]
pub use layer::CompactJsonLayer;
#[doc(inline)]
pub use rollup::{DrainedFailureBucket, FailureOutcome, FailureRollupTable, FirstEdge};
#[doc(inline)]
pub use timestamp::{RFC3339_MILLIS_LEN, format_rfc3339_millis};
#[doc(inline)]
pub use writer::{
    DEFAULT_LOG_QUEUE_CAPACITY, LogSink, LogWriterGuard, NonBlockingWriter, OverflowEnvelope,
    spawn_writer,
};

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;

    use super::*;

    #[test]
    fn compact_json_layer_formats_objects_dotted_fields_and_escapes_strings() {
        let capture = MemoryJsonCapture::new();
        let slot = DeviceMetadataSlot::new(DeviceIdentity {
            host: "sonic-leaf-07".to_owned(),
            hwsku: Some("Arista-7050CX3".to_owned()),
            role: Some("LeafRouter".to_owned()),
            deployment_id: None,
            subtype: None,
        });
        let subscriber =
            build_subscriber("tacacsrs-agentd", Some("sonic"), "info", slot, capture.clone())
                .unwrap();

        let mut endpoint = EndpointLogIdentity::new("10.0.2.2:5449", "tls");
        endpoint.name = Some("tacacs-west-02".into());
        endpoint.vrf = Some("mgmt".into());
        let peer: SocketAddr = "10.0.2.2:5449".parse().unwrap();

        tracing::subscriber::with_default(subscriber, || {
            tracing::info!(
                event = "upstream.single_connect.negotiated",
                code = "SINGLE_CONNECT_SUPPORTED",
                server = %JsonField(&endpoint.server_fields(Some(peer))),
                conn.id = 15_u64,
                conn.single_connect = "supported",
                note = "line1\n\"quoted\"",
                "Negotiated TACACS+ single-connection mode"
            );
        });

        let records = capture.records();
        assert_eq!(records.len(), 1);
        let rec = &records[0];
        assert_eq!(rec["v"], 1);
        assert_eq!(rec["level"], "INFO");
        assert_eq!(rec["event"], "upstream.single_connect.negotiated");
        assert_eq!(rec["code"], "SINGLE_CONNECT_SUPPORTED");
        assert_eq!(rec["msg"], "Negotiated TACACS+ single-connection mode");
        assert_eq!(rec["service"], "tacacsrs-agentd");
        assert_eq!(rec["profile"], "sonic");
        assert_eq!(rec["device"]["host"], "sonic-leaf-07");
        assert_eq!(rec["device"]["hwsku"], "Arista-7050CX3");
        assert_eq!(rec["device"]["role"], "LeafRouter");
        assert_eq!(rec["server"]["name"], "tacacs-west-02");
        assert_eq!(rec["server"]["addr"], "10.0.2.2:5449");
        assert_eq!(rec["server"]["peer_addr"], "10.0.2.2:5449");
        assert_eq!(rec["server"]["transport"], "tls");
        assert_eq!(rec["server"]["vrf"], "mgmt");
        assert_eq!(rec["conn"]["id"], 15);
        assert_eq!(rec["conn"]["single_connect"], "supported");
        assert_eq!(rec["note"], "line1\n\"quoted\"");
        assert!(rec.get("target").is_none(), "semantic events omit redundant target");
    }

    #[test]
    fn malicious_string_cannot_inject_raw_json_fields() {
        let capture = MemoryJsonCapture::new();
        let slot = DeviceMetadataSlot::new(DeviceIdentity {
            host: "host-a".to_owned(),
            ..DeviceIdentity::default()
        });
        let subscriber =
            build_subscriber("tacacsrs-agentd", None, "info", slot, capture.clone()).unwrap();

        let untrusted = "hello\",\"injected\":true,\"x\":\"";
        tracing::subscriber::with_default(subscriber, || {
            tracing::warn!(
                event = "config.candidate.rejected",
                code = FaultCode::ConfigCandidateInvalid.as_str(),
                detail = untrusted,
                "Rejected candidate"
            );
        });

        let records = capture.records();
        assert_eq!(records.len(), 1);
        assert_eq!(records[0]["detail"], untrusted);
        assert!(records[0].get("injected").is_none());
    }
}

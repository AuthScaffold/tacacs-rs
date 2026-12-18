//! Parses the module-qualified YANG runtime-policy resource and validates its ranges.
//!
//! Absent operation containers remain absent in the source value. Consumers
//! apply their generated defaults when deriving runtime policy.

use std::collections::BTreeSet;

use anyhow::{Context, ensure};
use serde::Deserialize;

use crate::tacacsrs::RuntimePolicy;

#[derive(Deserialize)]
struct PolicyResource {
    #[serde(rename = "tacacsrs:runtime-policy")]
    policy: RuntimePolicy,
}

/// Parses a canonical RFC 7951 runtime-policy resource.
///
/// # Errors
///
/// Returns an error for unknown fields, malformed JSON, or invalid policy ranges.
pub fn parse_runtime_policy(bytes: &[u8]) -> anyhow::Result<RuntimePolicy> {
    let mut deserializer = serde_json::Deserializer::from_slice(bytes);
    let mut unknown = BTreeSet::new();
    let resource: PolicyResource = serde_ignored::deserialize(&mut deserializer, |path| {
        unknown.insert(path.to_string());
    })
    .context("decode YANG runtime-policy resource")?;
    deserializer
        .end()
        .context("unexpected data after runtime-policy resource")?;
    ensure!(
        unknown.is_empty(),
        "unknown runtime-policy fields: {}",
        unknown.into_iter().collect::<Vec<_>>().join(", ")
    );
    validate_runtime_policy(&resource.policy)?;
    Ok(resource.policy)
}

/// Validates generated policy values before runtime projection.
///
/// # Errors
///
/// Returns an error for zero intervals or concurrency limits, or body limits
/// outside the supported TACACS+ range.
pub fn validate_runtime_policy(policy: &RuntimePolicy) -> anyhow::Result<()> {
    tacacsrs_networking::RequestDeadline::after(std::time::Duration::from_secs(u64::from(
        policy.upstream_connection_idle_timeout_seconds,
    )))?;
    let candidate = policy.candidate_preparation.clone().unwrap_or_default();
    for (name, value) in [
        ("timeout-seconds", candidate.timeout_seconds),
        ("max-resolution-requests", candidate.max_resolution_requests),
        ("max-retained-material-bytes", candidate.max_retained_material_bytes),
    ] {
        ensure!(value > 0, "runtime-policy/candidate-preparation/{name} must be greater than zero");
    }
    ensure!(
        policy.credential_refresh_interval_seconds > 0,
        "runtime-policy/credential-refresh-interval-seconds must be greater than zero"
    );
    ensure!(
        policy.credential_stale_timeout_seconds > 0,
        "runtime-policy/credential-stale-timeout-seconds must be greater than zero"
    );
    ensure!(
        policy.source_stale_timeout_seconds > 0,
        "runtime-policy/source-stale-timeout-seconds must be greater than zero"
    );
    ensure!(
        policy.shutdown_timeout_seconds > 0,
        "runtime-policy/shutdown-timeout-seconds must be greater than zero"
    );
    ensure!(
        policy.failover_recovery_interval_seconds > 0,
        "runtime-policy/failover-recovery-interval-seconds must be greater than zero"
    );
    ensure!(
        policy.max_upstream_packets_per_second > 0,
        "runtime-policy/max-upstream-packets-per-second must be greater than zero"
    );
    ensure!(
        policy.max_packet_body_length > 0,
        "runtime-policy/max-packet-body-length must be greater than zero"
    );
    ensure!(
        isize::try_from(policy.max_packet_body_length).is_ok(),
        "runtime-policy/max-packet-body-length exceeds the platform allocation limit"
    );
    ensure!(
        policy.max_proxy_sessions_per_connection > 0,
        "runtime-policy/max-proxy-sessions-per-connection must be greater than zero"
    );
    ensure!(
        policy.proxy_frame_read_timeout_seconds > 0,
        "runtime-policy/proxy-frame-read-timeout-seconds must be greater than zero"
    );
    let authentication = policy.authentication.clone().unwrap_or_default();
    ensure!(
        authentication.prompt_idle_timeout_seconds > 0,
        "runtime-policy/authentication/prompt-idle-timeout-seconds must be greater than zero"
    );
    let authorization = policy.authorization.clone().unwrap_or_default();
    let accounting = policy.accounting.clone().unwrap_or_default();
    for (operation, body, weight, rate, timeout) in [
        (
            "authentication",
            authentication.max_body_length,
            authentication.weight,
            authentication.max_packets_per_second,
            authentication.request_timeout_seconds,
        ),
        (
            "authorization",
            authorization.max_body_length,
            authorization.weight,
            authorization.max_packets_per_second,
            authorization.request_timeout_seconds,
        ),
        (
            "accounting",
            accounting.max_body_length,
            accounting.weight,
            accounting.max_packets_per_second,
            accounting.request_timeout_seconds,
        ),
    ] {
        ensure!(body > 0, "runtime-policy/{operation}/max-body-length must be greater than zero");
        ensure!(
            body <= policy.max_packet_body_length,
            "runtime-policy/{operation}/max-body-length ({body}) must not exceed runtime-policy/max-packet-body-length ({})",
            policy.max_packet_body_length
        );
        ensure!(
            (1..=1024).contains(&weight),
            "runtime-policy/{operation}/weight must be in 1..=1024 (got {weight})"
        );
        ensure!(
            rate > 0,
            "runtime-policy/{operation}/max-packets-per-second must be greater than zero"
        );
        ensure!(
            timeout > 0,
            "runtime-policy/{operation}/request-timeout-seconds must be greater than zero"
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #[test]
    fn queue_limits_and_weights_have_independent_defaults_and_ranges() {
        for (operation, default_weight) in [
            ("authentication", 4_u64),
            ("authorization", 2_u64),
            ("accounting", 1_u64),
        ] {
            let input = serde_json::json!({"tacacsrs:runtime-policy":{operation:{"weight":7}}});
            let parsed = super::parse_runtime_policy(&serde_json::to_vec(&input).unwrap()).unwrap();
            let serialized = serde_json::to_value(parsed).unwrap();
            assert_eq!(serialized[operation]["max-queued-requests"], 256);
            assert_eq!(serialized[operation]["weight"], 7);
            for value in [0_u64, 1, 3, u64::from(u32::MAX)] {
                let input = serde_json::json!({"tacacsrs:runtime-policy":{operation:{"max-queued-requests":value}}});
                let parsed =
                    super::parse_runtime_policy(&serde_json::to_vec(&input).unwrap()).unwrap();
                let serialized = serde_json::to_value(parsed).unwrap();
                assert_eq!(serialized[operation]["max-queued-requests"], value);
                assert_eq!(serialized[operation]["weight"], default_weight);
            }
            for invalid_weight in [serde_json::json!(0), serde_json::json!(1025)] {
                let input = serde_json::json!({"tacacsrs:runtime-policy":{operation:{"weight":invalid_weight}}});
                assert!(super::parse_runtime_policy(&serde_json::to_vec(&input).unwrap()).is_err());
            }
            for value in [
                serde_json::json!(-1),
                serde_json::json!(4294967296_u64),
                serde_json::json!(1.5),
            ] {
                let input = serde_json::json!({"tacacsrs:runtime-policy":{operation:{"max-queued-requests":value}}});
                assert!(super::parse_runtime_policy(&serde_json::to_vec(&input).unwrap()).is_err());
            }
        }
    }

    #[test]
    fn idle_retention_accepts_zero_and_uint32_values_but_rejects_overflow() {
        for value in [0_u64, 1, 60, u64::from(u32::MAX)] {
            let input = serde_json::json!({"tacacsrs:runtime-policy":{"upstream-connection-idle-timeout-seconds":value}});
            let policy = super::parse_runtime_policy(&serde_json::to_vec(&input).unwrap()).unwrap();
            assert_eq!(u64::from(policy.upstream_connection_idle_timeout_seconds), value);
        }
        assert!(super::parse_runtime_policy(br#"{"tacacsrs:runtime-policy":{"upstream-connection-idle-timeout-seconds":4294967296}}"#).is_err());
    }

    #[test]
    fn candidate_policy_defaults_ranges_and_source_absence() {
        let absent = super::parse_runtime_policy(br#"{"tacacsrs:runtime-policy":{}}"#).unwrap();
        assert!(absent.candidate_preparation.is_none());
        let serialized = serde_json::to_value(&absent).unwrap();
        assert!(serialized.get("candidate-preparation").is_none());
        let empty = super::parse_runtime_policy(
            br#"{"tacacsrs:runtime-policy":{"candidate-preparation":{}}}"#,
        )
        .unwrap();
        let defaults = crate::tacacsrs::CandidatePreparation::default();
        assert_eq!(empty.candidate_preparation, Some(defaults.clone()));
        assert_eq!(
            (
                defaults.timeout_seconds,
                defaults.max_resolution_requests,
                defaults.max_retained_material_bytes
            ),
            (30, 256, 67108864)
        );
        for field in [
            "timeout-seconds",
            "max-resolution-requests",
            "max-retained-material-bytes",
        ] {
            for value in [1_u64, u64::from(u32::MAX)] {
                let input = serde_json::json!({"tacacsrs:runtime-policy":{"candidate-preparation":{field:value}}});
                let parsed =
                    super::parse_runtime_policy(&serde_json::to_vec(&input).unwrap()).unwrap();
                assert!(super::validate_runtime_policy(&parsed).is_ok());
            }
            for value in [0, u64::from(u32::MAX) + 1, u64::MAX] {
                let input = serde_json::json!({"tacacsrs:runtime-policy":{"candidate-preparation":{field:value}}});
                assert!(super::parse_runtime_policy(&serde_json::to_vec(&input).unwrap()).is_err());
            }
        }
        for index in 0..3 {
            let mut candidate = defaults.clone();
            match index {
                0 => candidate.timeout_seconds = 0,
                1 => candidate.max_resolution_requests = 0,
                _ => candidate.max_retained_material_bytes = 0,
            }
            let mut invalid = absent.clone();
            invalid.candidate_preparation = Some(candidate);
            assert!(super::validate_runtime_policy(&invalid).is_err());
        }
    }

    #[test]
    fn zero_credential_refresh_interval_is_rejected() {
        assert!(super::parse_runtime_policy(
            br#"{"tacacsrs:runtime-policy":{"credential-refresh-interval-seconds":0}}"#
        )
        .is_err());
    }

    use super::*;

    #[test]
    fn generated_defaults_preserve_absent_containers() {
        let policy = parse_runtime_policy(br#"{"tacacsrs:runtime-policy":{}}"#).unwrap();
        assert_eq!(policy, RuntimePolicy::default());
        assert_eq!(policy.shutdown_timeout_seconds, 30);
        assert_eq!(policy.source_stale_timeout_seconds, 300);
        assert_eq!(policy.credential_stale_timeout_seconds, 300);
        assert_eq!(policy.credential_refresh_interval_seconds, 60);
        assert_eq!(policy.connect_preflight, crate::tacacsrs::ConnectPreflight::Disabled);
        assert_eq!(policy.max_upstream_packets_per_second, 512);
        assert_eq!(policy.max_packet_body_length, 65536);
        assert_eq!(policy.max_proxy_sessions_per_connection, 64);
        assert_eq!(policy.proxy_frame_read_timeout_seconds, 15);
        assert!(policy.authentication.is_none());
        assert_eq!(crate::tacacsrs::Authentication::default().max_body_length, 4096);
        assert_eq!(crate::tacacsrs::Authentication::default().max_packets_per_second, 128);
        assert_eq!(crate::tacacsrs::Authorization::default().max_body_length, 16384);
        assert_eq!(crate::tacacsrs::Authorization::default().max_packets_per_second, 256);
        assert_eq!(crate::tacacsrs::Accounting::default().max_packets_per_second, 512);
        assert_eq!(crate::tacacsrs::Authentication::default().request_timeout_seconds, 30);
        assert_eq!(crate::tacacsrs::Authentication::default().prompt_idle_timeout_seconds, 120);

        let watchdog_policy = parse_runtime_policy(
            br#"{"tacacsrs:runtime-policy":{"connect-preflight":"accounting-watchdog"}}"#,
        )
        .unwrap();
        assert_eq!(
            watchdog_policy.connect_preflight,
            crate::tacacsrs::ConnectPreflight::AccountingWatchdog
        );
    }

    #[test]
    fn partial_containers_use_their_own_yang_defaults() {
        let policy = parse_runtime_policy(
            br#"{"tacacsrs:runtime-policy":{
            "max-packet-body-length":131072,
            "max-proxy-sessions-per-connection":96,
            "authentication":{"weight":8}, "accounting":{"max-body-length":131072}
        }}"#,
        )
        .unwrap();
        assert_eq!(policy.max_packet_body_length, 131072);
        assert_eq!(policy.max_proxy_sessions_per_connection, 96);
        assert_eq!(policy.authentication.unwrap().max_body_length, 4096);
        assert_eq!(policy.accounting.unwrap().max_body_length, 131072);
    }

    #[test]
    fn rejects_legacy_unknown_trailing_and_invalid_policy_data() {
        for input in [
            "{}",
            r#"{"authentication":{"max-body-length":4096}}"#,
            r#"{"tacacsrs:runtime-policy":{"unknown":1}}"#,
            r#"{"tacacsrs:runtime-policy":{"authentication":{"unknown":1}}}"#,
            r#"{"tacacsrs:runtime-policy":{"authentication":{"max-in-flight-requests":8}}}"#,
            r#"{"tacacsrs:runtime-policy":{}} {}"#,
            r#"{"tacacsrs:runtime-policy":{"failover-recovery-interval-seconds":0}}"#,
            r#"{"tacacsrs:runtime-policy":{"shutdown-timeout-seconds":0}}"#,
            r#"{"tacacsrs:runtime-policy":{"source-stale-timeout-seconds":0}}"#,
            r#"{"tacacsrs:runtime-policy":{"credential-stale-timeout-seconds":0}}"#,
            r#"{"tacacsrs:runtime-policy":{"max-packet-body-length":0}}"#,
            r#"{"tacacsrs:runtime-policy":{"max-packet-body-length":8192}}"#,
            r#"{"tacacsrs:runtime-policy":{"max-proxy-sessions-per-connection":0}}"#,
            r#"{"tacacsrs:runtime-policy":{"proxy-frame-read-timeout-seconds":0}}"#,
            r#"{"tacacsrs:runtime-policy":{"accounting":{"max-body-length":0}}}"#,
            r#"{"tacacsrs:runtime-policy":{"accounting":{"max-body-length":65537}}}"#,
            r#"{"tacacsrs:runtime-policy":{"authorization":{"weight":0}}}"#,
            r#"{"tacacsrs:runtime-policy":{"authorization":{"weight":1025}}}"#,
            r#"{"tacacsrs:runtime-policy":{"authentication":{"max-packets-per-second":0}}}"#,
            r#"{"tacacsrs:runtime-policy":{"max-upstream-packets-per-second":0}}"#,
            r#"{"tacacsrs:runtime-policy":{"authentication":{"request-timeout-seconds":0}}}"#,
            r#"{"tacacsrs:runtime-policy":{"authentication":{"prompt-idle-timeout-seconds":0}}}"#,
            r#"{"tacacsrs:runtime-policy":{"authorization":{"prompt-idle-timeout-seconds":120}}}"#,
            r#"{"tacacsrs:runtime-policy":{"connect-preflight":"invalid"}}"#,
        ] {
            assert!(parse_runtime_policy(input.as_bytes()).is_err(), "accepted {input}");
        }
    }
}

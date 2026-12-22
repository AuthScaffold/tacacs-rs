# As-built review contracts

These contracts describe selected behavior and show how to check it. The first six cover shared primitives. The [KubeSONiC contracts](#ctr-007-kubesonic-publishes-complete-current-upstream-candidates) identify guarantees for the production deployment path. The [raw proxy contracts](proxy-contracts.md) connect those guarantees across the request lifecycle. Use the [review procedure](index.md) to record the revisions and the evidence you verified.

Evidence uses repository-relative links and literal symbol names so reviewers can find the implementation after line numbers move. Recheck the code and tests when changing a contract. The identifiers are local documentation conventions; Mantis does not require this schema.

## CTR-001: Privilege levels are bounded

- **Observed behavior:** `PrivilegeLevel::try_from` accepts values from 0 through 15 and rejects larger `u32` or `u8` inputs.
- **Evidence:** [privilege.rs](../../libraries/tacacsrs_protocol/src/privilege.rs) :: `fn try_from`.
- **Tests:** [privilege.rs](../../libraries/tacacsrs_protocol/src/privilege.rs) :: `accepts_exactly_the_protocol_range`.
- **Counterexample:** Conversion of 16 returns a valid privilege value.
- **Limit:** This is a type-conversion claim. Trace external input paths to establish that they use the checked type; this contract does not authenticate the caller's authority to request a particular privilege.

## CTR-002: Prepared bodies retain a request snapshot

- **Observed behavior:** `PreparedBody::encode` serializes a body once, retains the resulting bytes without exposing mutable access, and records their checked `u32` wire length. Mutating an operation after preparing its exchange does not alter that exchange's body.
- **Evidence:** [exchange.rs](../../libraries/tacacsrs_protocol/src/exchange.rs) :: `pub fn encode`; [exchange.rs](../../libraries/tacacsrs_protocol/src/exchange.rs) :: `pub fn as_bytes`.
- **Tests:** [exchange.rs](../../libraries/tacacsrs_protocol/src/exchange.rs) :: `prepared_body_encodes_once_and_checks_exact_length`; [exchange.rs](../../libraries/tacacsrs_protocol/src/exchange.rs) :: `prepared_snapshots_are_independent_and_redacted`.
- **Counterexample:** Reusing a prepared body reruns the codec, or a later mutation of the original request changes the retained bytes.
- **Limit:** The codec and concrete exchange constructors own field and operation validation. This contract does not prove memory bounds for every parser or that every retry uses the same prepared exchange.

## CTR-003: Unchanged-command authorization rejects unenforceable replies

- **Observed behavior:** `unchanged_execution` allows only `PassAdd` or `PassRepl` replies with valid arguments and no mandatory arguments. Non-pass statuses return `Deny`; malformed or mandatory arguments produce their respective non-allow decisions.
- **Evidence:** [enforcement.rs](../../libraries/tacacsrs_protocol/src/operations/enforcement.rs) :: `pub fn unchanged_execution`.
- **Tests:** [enforcement.rs](../../libraries/tacacsrs_protocol/src/operations/enforcement.rs) :: `unchanged_hosts_share_the_complete_status_and_argument_matrix`.
- **Counterexample:** A mandatory response argument or an explicit `Fail` status produces `Allow`.
- **Limit:** This helper is for hosts that cannot apply response attributes. Verify the host adapter and its fallback policy separately. It is not a general implementation of attribute merging or replacement.

## CTR-004: Conversations preserve order and identity

- **Observed behavior:** `ConversationState` starts at request sequence 1, permits only one pending reply, and validates the expected sequence, session ID, major version, cleartext request flag (`TAC_PLUS_UNENCRYPTED_FLAG` without transport or custom flags), packet type, and minor version. A rejected header does not advance the state. Completion and exhaustion prevent further requests instead of wrapping sequence numbers.
- **Evidence:** [conversation.rs](../../libraries/tacacsrs_protocol/src/conversation.rs) :: `pub fn validate_request`; [conversation.rs](../../libraries/tacacsrs_protocol/src/conversation.rs) :: `pub fn validate_response`; [conversation.rs](../../libraries/tacacsrs_protocol/src/conversation.rs) :: `pub const fn complete`.
- **Tests:** [conversation.rs](../../libraries/tacacsrs_protocol/src/conversation.rs) :: `request_and_reply_order_is_enforced`; [conversation.rs](../../libraries/tacacsrs_protocol/src/conversation.rs) :: `identity_changes_do_not_advance_the_conversation`; [conversation.rs](../../libraries/tacacsrs_protocol/src/conversation.rs) :: `sequence_exhaustion_never_wraps`; [conversation.rs](../../libraries/tacacsrs_protocol/src/conversation.rs) :: `completion_rejects_all_further_packets`; [conversation.rs](../../libraries/tacacsrs_protocol/src/conversation.rs) :: `request_requires_cleartext_flag_without_transport_or_custom_flags`.
- **Counterexample:** A response with the wrong session ID is accepted, or an exhausted conversation restarts at sequence 1.
- **Limit:** This is header-state validation. It does not validate reply bodies, authenticate peers, or establish that every transport adapter invokes the state machine.

## CTR-005: Secret wrappers redact debug formatting

- **Observed behavior:** `SecretBytes` and `SecretString` render redacted `Debug` output. `SecretBytes::into_unprotected_vec` transfers its allocation to a plain vector without retaining zeroization-on-drop protection.
- **Evidence:** [lib.rs](../../libraries/tacacsrs_secrets/src/lib.rs) :: `impl fmt::Debug for SecretBytes`; [lib.rs](../../libraries/tacacsrs_secrets/src/lib.rs) :: `impl fmt::Debug for SecretString`; [lib.rs](../../libraries/tacacsrs_secrets/src/lib.rs) :: `pub fn into_unprotected_vec`.
- **Tests:** [lib.rs](../../libraries/tacacsrs_secrets/src/lib.rs) :: `debug_redacts_secret_bytes`; [lib.rs](../../libraries/tacacsrs_secrets/src/lib.rs) :: `clones_compare_by_secret_value_and_redact_debug`; [lib.rs](../../libraries/tacacsrs_secrets/src/lib.rs) :: `ownership_handoff_reuses_the_secret_allocation`.
- **Counterexample:** Formatting either wrapper with `Debug` includes its secret contents.
- **Limit:** The tests establish formatting and ownership behavior, not end-to-end absence of secrets in logs or memory. Follow explicit exposure and ownership-transfer call sites.

## CTR-006: Socket preparation preserves unrelated paths

- **Observed behavior:** `prepare_unix_listener` rejects an existing regular file, symlink, or accepting Unix socket. Cooperating starters contend on an advisory lock. Cleanup leaves a replacement socket with a different recorded device/inode identity in place.
- **Evidence:** [listener.rs](../../libraries/tacacsrs_unix_socket/src/listener.rs) :: `pub async fn prepare_unix_listener`; [listener.rs](../../libraries/tacacsrs_unix_socket/src/listener.rs) :: `fn owns_current_path`.
- **Tests:** [listener.rs](../../libraries/tacacsrs_unix_socket/src/listener.rs) :: `refuses_to_remove_regular_file`; [listener.rs](../../libraries/tacacsrs_unix_socket/src/listener.rs) :: `refuses_to_remove_symlink`; [listener.rs](../../libraries/tacacsrs_unix_socket/src/listener.rs) :: `rejects_active_socket_path`; [listener.rs](../../libraries/tacacsrs_unix_socket/src/listener.rs) :: `two_concurrent_starters_only_one_binds`; [listener.rs](../../libraries/tacacsrs_unix_socket/src/listener.rs) :: `cleanup_leaves_successor_socket_untouched`.
- **Counterexample:** Starting the listener deletes an unrelated regular file, or cleanup removes a successor socket while its different identity is observable.
- **Limit:** The helper assumes a trusted parent directory and cooperating processes. Its checks are not atomic against a hostile directory writer. This contract does not establish that parent-directory ownership is validated or that callers are authorized.

## CTR-007: KubeSONiC publishes complete, current upstream candidates

- **Observed behavior:** The KubeSONiC mapper sorts eligible ConfigDB rows by descending priority and supplies mounted credential references. The runtime prepares the complete catalog and checks the source and credential revisions before publication. During a source outage, an existing catalog remains eligible while its credentials and source staleness budget remain valid. The runtime withdraws it when the source budget expires.
- **Evidence:** [datastore.rs](../../libraries/tacacsrs_kubesonic/src/datastore.rs) :: `map_rows`; [materialization_coordinator.rs](../../libraries/tacacsrs_agent/src/runtime/materialization_coordinator.rs) :: `publish`; [publication.rs](../../libraries/tacacsrs_agent/src/upstream/manager/publication.rs) :: `reload_shared_servers_then`.
- **Tests:** [three-peer scenario](../../tests/e2e/test_scenario_kubesonic_proxy_mtls.py) :: `test_proxy_applies_rotated_chain_and_recovers_configdb`; [configuration supervisor tests](../../libraries/tacacsrs_agent/src/runtime/config_supervisor/tests.rs) :: `stale_source_expiry_does_not_renew_and_valid_source_recovers`.
- **Limit:** Readiness can precede the first upstream handshake when the watchdog is disabled. Observe traffic and peer evidence separately.

## CTR-008: The raw proxy keeps downstream sessions distinct from upstream connections

- **Observed behavior:** A dedicated downstream socket carries one session. The proxy closes it when that session ends. If the upstream's first reply confirms single-connect, different downstream sessions can share one upstream TLS connection. Authentication continuations stay on the upstream conversation that issued the challenge.
- **Evidence:** [proxy bridge](../../libraries/tacacsrs_agent/src/services/tacacs_proxy/upstream_bridge/mod.rs) :: `DownstreamConnectionMode`; [proxy session](../../libraries/tacacsrs_agent/src/services/tacacs_proxy/upstream_bridge/session.rs) :: `run_pinned_proxy_session`; [session manager](../../libraries/tacacsrs_networking/src/session/manager.rs) :: `set_single_connection_state`.
- **Tests:** [three-peer scenario](../../tests/e2e/test_scenario_kubesonic_proxy_mtls.py) :: `test_three_mtls_peers_mix_aaa_and_fail_over`; [non-single-connect scenario](../../tests/e2e/test_scenario_proxy_non_single_connect_requests.py).
- **Limit:** The wire behavior does not establish a native client's stack, authorization, retry, or fallback policy.

## CTR-009: An uncertain accounting outcome stops proxy retry

- **Observed behavior:** The proxy classifies a failed first round trip whose delivery is uncertain as `OutcomeUnknown`. This includes an `ERROR` reply whose body fails validation. Neither proxy strategy replays such a request. Ordered safe retry allows another first-packet attempt after a valid server `ERROR` or a failure to open an upstream conversation, within the attempt and time budgets. A local validation failure ends the exchange without retry or a route change. A server `ERROR` affects the route for that operation. Losing the underlying transport affects sessions sharing that connection.
- **Evidence:** [proxy session](../../libraries/tacacsrs_agent/src/services/tacacs_proxy/upstream_bridge/session.rs) :: `ProxyAttempt::attempt`; [retry plan](../../libraries/tacacsrs_networking/src/retry/plan.rs) :: `retry_after`; [routing outcomes](../../libraries/tacacsrs_networking/src/routed/outcome.rs) :: `invalidate_failure`.
- **Tests:** [three-peer scenario](../../tests/e2e/test_scenario_kubesonic_proxy_mtls.py) :: `test_three_mtls_peers_mix_aaa_and_fail_over` observes peer receipt followed by a connection close or timeout before acknowledgment, with no backup receipt. [Routed client tests](../../libraries/tacacsrs_networking/src/routed/client.rs) :: `proven_transport_failure_moves_every_operation_to_shared_backup` checks shared-connection failover separately.
- **Limit:** A missing reply leaves the delivery outcome unknown. The [SONiC build recipe](https://github.com/sonic-net/sonic-buildimage/blob/0b4959b960562301a54d56239c9960e0c884db31/src/tacacs/audisp/Makefile) pins an [audit dispatcher](https://github.com/daveolson53/audisp-tacplus/blob/559c9f22edd4f2dea0ecedffb3ad9502b12a75b6/audisp-tacplus.c#L350-L399) that can submit the same record to the next configured destination after a non-success result. The [SONiC porting patch](https://github.com/sonic-net/sonic-buildimage/blob/0b4959b960562301a54d56239c9960e0c884db31/src/tacacs/audisp/patches/0001-Porting-to-sonic.patch#L351-L369) retains that behavior. The process tests exercise the proxy and test clients; verify the deployed dispatcher and its destination list separately.

## CTR-010: KubeSONiC requires verified upstream TLS

- **Observed behavior:** The profile requires certificate verification. The mounted provider supplies the client key, certificate chain, and CA trust. OpenSSL configures TLS 1.3 and verifies the upstream certificate and the configured DNS name or IP address. A failed handshake cannot send an upstream TACACS+ request on that connection.
- **Evidence:** [KubeSONiC profile](../../executables/tacacsrs_agentd/src/profiles/kubesonic.rs) :: `from_environment`; [mounted credentials](../../libraries/tacacsrs_kubesonic/src/credentials.rs) :: `MountedCredentials`; [TLS builder](../../libraries/tacacsrs_networking/src/transport/tls/config_builder.rs) :: `TlsConfigurationBuilder::build`; [TLS connection](../../libraries/tacacsrs_networking/src/transport/tls/mod.rs) :: `connect_tls`.
- **Tests:** [three-peer scenario](../../tests/e2e/test_scenario_kubesonic_proxy_mtls.py) :: `test_proxy_keeps_mtls_required_during_failover` observes certificate rejection before a request reaches the peer, and successful mutual authentication with the trusted peer; `test_proxy_applies_rotated_chain_and_recovers_configdb` observes the rotated client certificate on a new connection.
- **Limit:** The lab uses generated certificates. It does not verify the deployment's mount ownership, trust anchors, or optional revocation settings. A new handshake after rotation does not prove that an existing connection immediately reauthenticates.

## CTR-011: Waiting at an authentication prompt releases upstream admission

- **Observed behavior:** The raw listener limits active downstream connections. A multi-turn authentication session releases its upstream admission permit while waiting on the client and reacquires admission for the continuation. A stalled login may still occupy a downstream connection and an upstream session.
- **Evidence:** [proxy listener](../../libraries/tacacsrs_agent/src/services/tacacs_proxy/listener/mod.rs) :: `accept_loop`; [proxy session](../../libraries/tacacsrs_agent/src/services/tacacs_proxy/upstream_bridge/session.rs) :: `run_pinned_proxy_session`.
- **Tests:** [proxy admission tests](../../libraries/tacacsrs_agent/src/services/tacacs_proxy/upstream_bridge/tests/admission.rs) :: `stalled_ascii_prompts_release_permits_and_continuations_are_rate_limited`; [three-peer scenario](../../tests/e2e/test_scenario_kubesonic_proxy_mtls.py) :: `test_three_mtls_peers_mix_aaa_and_fail_over`.
- **Limit:** The fixture verifies isolation for a fixed login, authorization, and accounting workload. Measure the deployment's login bursts, queued audit traffic, and recovery load before setting capacity targets.

## Revalidate the baseline

Run the existing library tests from the repository root on Linux. Rust 1.91 is the workspace minimum; select an installed compatible toolchain explicitly if your default is older.

```bash
cargo +1.91.0 test --locked \
  -p tacacsrs-protocol \
  -p tacacsrs-secrets \
  -p tacacsrs-unix-socket \
  --lib
```

These packages cover the shared protocol, secret-wrapper, and socket contracts. For the KubeSONiC contracts, run the linked agent and networking tests and the release-mode [three-upstream scenario](../../tests/e2e/README.md#kubesonic-three-upstream-deployment-check).

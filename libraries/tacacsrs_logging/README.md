# tacacsrs-logging

`tacacsrs-logging` provides the workspace's structured JSON logging subscriber, device inventory enrichment, operational fault taxonomy, and lock-free failure rollup primitives.

## Capabilities

- **Schema `v: 1` compact NDJSON**: `CompactJsonLayer` writes deterministic single-line JSON records with UTC millisecond timestamps (`ts`), severity (`level`), semantic event names (`event`), stable fault codes (`code`), process identity (`service`, `profile`), and `device` metadata (`host`, `hwsku`, `role`, `deployment_id`, `subtype`).
- **Pre-allocated object context**: `EndpointLogIdentity`, `ConnectionLogIdentity`, and `JsonField` attach structured `server`, `conn`, `tls`, `cert`, and `crl` JSON objects to cold operational transitions without per-poll async span overhead.
- **Lock-free failure rollups**: `FailureRollupTable` aggregates repeated per-server or per-surface failures in fixed-size atomic slots, emitting an immediate first-edge warning followed by periodic summaries when bursts occur.
- **Non-blocking stderr output**: `NonBlockingWriter` isolates worker threads from slow stderr or journald consumers and reports queue drops as valid `logging.queue.dropped` JSON records.

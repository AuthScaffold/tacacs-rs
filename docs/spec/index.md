# Reviewing TACACS-rs with Mantis

Start with the KubeSONiC path from the native SONiC clients to the three mTLS upstreams. The [architecture](architecture.md) maps the code owners and request flow. The [production threat model](threat-model.md) identifies deployment assumptions and trust boundaries. The [proxy contracts](proxy-contracts.md) follow the request lifecycle. The [shared contracts](contracts.md) link the common guarantees to source and tests. The [routing contracts](routing-contracts.md) cover upstream server selection, failover attempts, and warm connection retention.

Mantis discovers those Markdown files directly during repository documentation discovery. Use the documents to choose what to examine. Verify each claim against the selected revision and its tests before using the claim as review evidence.

```{toctree}
:maxdepth: 1

architecture
threat-model
contracts
proxy-contracts
routing-contracts
```

## Set up the review

Use a checkout of the exact source revision you want to review and a separate [Google Mantis](https://github.com/google/mantis) checkout with the reference Python environment installed. Record both revisions. The commands below use the native discovery and structural index verified with Mantis `b83196c54c41b2ac1bc9b9abb8cba4e06acb6eb1`. They run locally without model credentials. Keep the Mantis state directory outside the source checkout. Keep production credentials and private data out of both the checkout and the review inputs.

From the TACACS-rs checkout, set the path to your Mantis reference directory. Then list the discovered documents, index the code, and look up a raw proxy entry point and a configuration caller:

```bash
repo=$(git rev-parse --show-toplevel)
mantis=/path/to/mantis/reference
state=$(mktemp -d)

(
    cd "$mantis" || exit
    .venv/bin/python - "$repo" "$state" <<'PY'
import sys

from core.repo_docs import discover_repo_docs
from scripts.mcp_server import MantisState, find_callers, find_symbol, reindex

repo, state_dir = sys.argv[1:]
state = MantisState(repo, home=state_dir)
for doc in discover_repo_docs(repo):
    print(f"{doc['category']}: {doc['path']}")
print(reindex(state))
print(find_symbol(state, "run_proxy_session"))
print(find_callers(
    state, "map_rows",
    "libraries/tacacsrs_kubesonic/src/datastore.rs",
))
PY
)
```

Look for the threat model, architecture, and both contract pages in the inventory. The caller results should include the configuration snapshot code in [datastore.rs](../../libraries/tacacsrs_kubesonic/src/datastore.rs). Check the index status and confirm the results against the source. In the verified Mantis version, the Rust index finds `run_proxy_session` but misses its call inside `tokio::select!` in the [raw proxy bridge](../../libraries/tacacsrs_agent/src/services/tacacs_proxy/upstream_bridge/mod.rs). When a result is incomplete, follow the call in the code and record any unresolved boundary. Indexed files have not necessarily been reviewed.

## Check a change and record the evidence

The native one-shot check can examine a list of files or read a unified diff on standard input. For example, check the raw proxy's session code using the state directory from the previous command:

```bash
"$mantis/.venv/bin/python" "$mantis/scripts/mcp_server.py" \
    --repo "$repo" --state-dir "$state" --check \
    --files libraries/tacacsrs_agent/src/services/tacacs_proxy/upstream_bridge/session.rs
```

Read the JSON verdict and its reasons. Exit status `0` (`PASS`) means that the check found no known issue intersecting the change; `1` (`REVIEW`) calls for attention, including when coverage is missing; `2` (`BLOCK`) marks an intersecting high-severity finding. A fresh index without review coverage should return `REVIEW`. Other exit statuses indicate an error with the check. For a real change, supply the diff to get line-level context and refresh the index after source changes.

1. Select the affected review boundary from the [proxy contracts](proxy-contracts.md) or [shared contracts](contracts.md). Follow its source links and inspect callers and neighboring operations.
2. Run the linked focused tests. For changes that affect the deployment path, run the [three-upstream scenario](../../tests/e2e/README.md#kubesonic-three-upstream-deployment-check) and check which tests actually ran.
3. Keep the revision, files and symbols examined, evidence, and unresolved questions with the review. Distinguish findings from untested behavior and assumptions about the deployed system. Update the matching contract when behavior or evidence changes.

Use read-only review tools and run the checked-in tests yourself. This procedure does not start the reference runner or schedule scans. Keep catalogs, databases, transcripts, and run logs outside Git. If maintainers later have reviewed native Mantis knowledge to share, use Mantis's documented `.mantis/knowledge/` export and verify that it imports into a clean database. Preserve the source revision and coverage gaps; do not convert the documentation or the structural index into findings or coverage records.

## Extend the review

After the KubeSONiC path, use the [workspace map](architecture.md#implementation-map) to prioritize Client API and IPC access, direct TCP and TLS including pre-shared keys, and the native SONiC configuration source. Then review platform and release boundaries. Verify production listener access, mounted trust, configured audit destinations, and representative load separately from source review and the lab.

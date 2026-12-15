# Review evidence contract

Store a version-1 JSON manifest and its artifacts together outside the checkout. Paths inside artifact references are relative to the manifest directory; parent traversal and escaping symlinks are rejected. References contain `path` and the SHA-256 digest of the file's exact bytes. Artifacts must be nonempty and at most 32 MiB.

Compute a digest after writing each artifact, without reformatting it afterward:

```bash
python3 -c "import hashlib,pathlib,sys; print(hashlib.sha256(pathlib.Path(sys.argv[1]).read_bytes()).hexdigest())" /absolute/session/artifacts/after.log
```

The gate uses Python's standard library plus `git` and authenticated `gh`. It never executes recorded check commands, uploads evidence files, changes source files, or posts review replies. Its only mutation is resolving already-replied-to GitHub threads when `resolve --apply` is used.

## Manifest shape

The following template is illustrative and deliberately cannot pass until real revisions, reports, logs, and findings replace its placeholders. A real snapshot comes from the `snapshot` command after the lead agent posts evidence replies.

```json
{
  "version": 1,
  "snapshot": {"path": "review-snapshot.json", "sha256": "<digest>"},
  "author_context_id": "<implementing session ID>",
  "invariants": [
    {
      "id": "ADMISSION-01",
      "statement": "Every initial request that waits consumes bounded queue capacity.",
      "source": "<user requirement or verified contract reference>"
    }
  ],
  "required_checks": ["zero-queue-regression", "integration"],
  "checks": [
    {
      "id": "zero-queue-regression",
      "kind": "regression",
      "before": {
        "revision": "<full pre-fix implementation SHA>",
        "command": ["cargo", "test", "-p", "tacacsrs-networking", "<test selector>"],
        "exit_code": 101,
        "failure_kind": "assertion",
        "failure": "<observed assertion and how the regression harness was applied>",
        "log": {"path": "before.log", "sha256": "<digest>"}
      },
      "after": {
        "revision": "<full final head SHA>",
        "command": ["cargo", "test", "-p", "tacacsrs-networking", "<test selector>"],
        "exit_code": 0,
        "log": {"path": "after.log", "sha256": "<digest>"}
      }
    },
    {
      "id": "integration",
      "kind": "validation",
      "after": {
        "revision": "<full final head SHA>",
        "command": ["cargo", "test", "-p", "tacacsrs-agent", "--all-features"],
        "exit_code": 0,
        "log": {"path": "integration.log", "sha256": "<digest>"}
      }
    }
  ],
  "reviews": [
    {"path": "reviewer-a.json", "sha256": "<digest>"},
    {"path": "reviewer-b.json", "sha256": "<digest>"}
  ],
  "findings": [
    {
      "id": "github-1",
      "thread_id": "<PRRT GraphQL ID>",
      "reply_comment_id": "<latest PRRC GraphQL ID>",
      "invariant": "ADMISSION-01",
      "category": "concurrency",
      "disposition": "fixed",
      "scenario": "<exact failing sequence>",
      "scope": ["libraries/tacacsrs_networking/src/admission.rs"],
      "checks": ["zero-queue-regression", "integration"],
      "rationale": "<why the correction covers this sequence and dependent paths>"
    }
  ]
}
```

## Required records

`snapshot` contains the repository, PR number, full base/head SHAs, open state, authenticated actor, and all paginated discussions. Its unresolved thread IDs must exactly match the manifest's `thread_id` entries. The final comment on each captured unresolved thread must be the recorded reply from the authenticated operator and must mention the full reviewed head SHA. Already-resolved historical threads need no new finding records.

`invariants` have unique IDs, requirement statements, and sources. The gate checks that each finding names a known invariant and that every final reviewer reports examining the complete invariant set.

`checks` have unique IDs and kinds:

| Kind | Evidence |
| --- | --- |
| `regression` | Nonzero baseline assertion failure and zero-exit final run of the same command; baseline revision is an ancestor of the final head |
| `validation` | Passing final-head build, lint, integration, documentation, or other required validation |
| `inspection` | Passing final-head inspection or model command supporting a source-level argument |

Every listed final run must pass. `required_checks` must name existing checks and include at least one `validation` check. Command arrays are records for inspection, not instructions executed by the gate. A baseline can include a newly added test harness applied to the old implementation; document that transfer in `failure` and retain its output. Do not present failure to discover or compile a new test as a reproduction.

`reviews` reference at least two unchanged JSON reports following [the reviewer prompt](reviewer-prompt.md). Reviewer identities and context IDs must be distinct, and reviewer contexts must differ from `author_context_id`. Reports must cover the cumulative PR and all invariants at the captured base/head, and attest that neither author conclusions nor other review reports were supplied. Model selection follows the user's current instructions; this contract does not prescribe model names.

`findings` include all GitHub findings and all final reviewer findings. Use each reviewer's finding ID unchanged for its adjudication record; omit `thread_id` and `reply_comment_id` for findings without a GitHub thread. Each record has a nonempty scenario, rationale, scope, and check references. Scope paths must exist in the final commit.

Categories are `behavior`, `concurrency`, `performance`, and `documentation`. Dispositions are:

- `fixed`: every non-documentation finding requires a referenced `regression` check.
- `disproved`: requires supporting check references plus a nonempty `documentation` array of paths in the final commit that explain the invariant.
- `accepted-limitation`: requires a `user_approval` artifact reference containing a JSON object with `finding_id`, the final `head_sha`, `approved: true`, the exact approval `quote`, and its `source` (for example, the user turn or comment reference). This is a human decision, not a substitute for missing evidence.

An unrecognized or unresolved disposition blocks closure. Reviewers' empty finding arrays are permitted, but empty check, invariant, or evidence-finding lists are not.

## Verification and race limits

`check` verifies artifacts and local revisions, then reads GitHub to compare base/head, actor, and discussion contents. It refuses new or reopened unresolved threads not covered by the evidence, changed comments on covered threads, and changes to the snapshot's top-level `comments` or `reviews` arrays. The gate checks those arrays for changes but cannot determine which comments require action. Re-capture discussions only after assessing the new content. Code changes require new final-head validation and fresh integration reviews.

`resolve --apply` repeats validation before each thread mutation and confirms the final remote state. A retry skips threads already resolved with unchanged discussions. It does not repeat evidence replies. If a later thread is blocked after an earlier one was resolved, the command fails and prints the IDs already resolved; the operator must report partial progress.

The gate rejects staged and unstaged tracked changes. Untracked files are not automatically deleted or incorporated into the reviewed commit. Before freezing a candidate, the operator must ensure no untracked source or generated input influences validation. Existing unrelated editor files can remain.

This is a workflow gate, not a security or proof boundary. Hashes detect changes relative to recorded artifacts; they do not certify that logs are genuine, reports are independent, the chosen validations are sufficient, or approval was genuinely supplied. GitHub provides no head-SHA precondition on thread-resolution mutations, so the read-before-mutate checks cannot eliminate a concurrent remote change between API calls. Branch protection and required CI remain separate controls.

CI runs the gate's refusal-path tests. It does not resolve threads or silently declare PR evidence sufficient; the authorized operator explicitly invokes the gate for the reviewed PR.

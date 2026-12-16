# From review feedback to regression evidence

The repository's [review feedback process](../../.github/skills/process-review-feedback/SKILL.md) associates each finding with a specific behavior, the revisions under review, and the evidence supporting its disposition. For a behavioral correction, the evidence includes a reproduction on the baseline revision and the result of running the same test on the corrected revision. The [evidence contract](../../.github/skills/process-review-feedback/evidence.md) defines the required files and fields.

For example, a report that a younger request passed a blocked retry needs to identify both queues and the dispatch order. The normal queue can progress while the retry queue is blocked. A younger retry of the same operation must wait. Reply order alone cannot distinguish these cases because the servers can complete requests independently.

## Turn a comment into a testable claim

An *invariant* is a rule that must remain true as the system changes state. “A younger retry cannot pass the retry head” is an invariant. “Replace this loop” is a proposed implementation. Keeping the two separate lets the author fix the component that owns the decision, even if the reviewer pointed to a symptom in another file.

```mermaid
flowchart TB
    Comment["Review finding"] --> Rule["Identify the invariant and affected paths"]
    Rule --> Trace["Construct the smallest counterexample"]
    Trace --> Baseline["Record the failing assertion"]
    Baseline --> Fix["Change the implementation and freeze the revision"]
    Fix --> Verify["Repeat the same check and integration checks"]
    Verify --> Review["Independent review of the cumulative change"]
    Review --> New{"New counterexample?"}
    New -->|Yes| Rule
    New -->|No| Gate["Verify evidence against the live discussion"]
```

*Figure 1. Each step produces evidence for the next. A new counterexample reopens the affected rule; reviewer agreement alone does not close it.*

For the example, put two requests in the retry FIFO, block the first, and make the second eligible. Offer a normal request that can use another server. Check that the normal request progresses, the second retry stays put, and the first retry wins when its server recovers. The [scheduler verification article](../scheduling/verification.md) explains which parts can be controlled with paused time and which need real sockets.

For a behavioral correction, keep the failing assertion, the exact command, and the baseline revision. Run the same command on the corrected revision. A missing test, compilation error, or unavailable prerequisite does not reproduce the reported behavior. For a performance claim, measure the relevant cost, such as the number of queue entries visited, rather than relying on an unrelated elapsed-time comparison.

## Keep independent review independent

Freeze the candidate before final checks. Give each reviewer the same requirements, invariant identifiers, source references, base revision, and head revision. The [neutral review template](../../.github/skills/process-review-feedback/reviewer-prompt.md) excludes the author's proposed diagnosis, previous findings, and claimed test results. Reviewers need separate contexts and access to the cumulative change.

Retain each report unchanged and record the author's assessment separately. A fixed finding needs evidence appropriate to its category. A disproved finding needs the specific step that cannot happen and the source or test that demonstrates why. An accepted limitation needs explicit approval for that finding and revision. If the source changes, the earlier reports still describe the earlier revision.

## Check the evidence before resolving a thread

The gate requires Python, Git, and an authenticated GitHub CLI. Keep the manifest and its artifacts outside the checkout. The following example uses an existing artifact directory and a pull request number supplied by the operator. The first command captures discussion data; the second assumes that the evidence manifest has already been prepared.

```bash
gate=.github/skills/process-review-feedback/scripts/review_gate.py
python3 "$gate" snapshot --repo AuthScaffold/tacacs-rs --pr "$PR_NUMBER" > "$ARTIFACTS/discussion.json"
python3 "$gate" check "$ARTIFACTS/evidence.json"
```

The snapshot includes inline threads, replies, top-level comments, and review bodies. The gate checks the manifest, file hashes, revision identities, check records, independent reports, and covered discussion. It does not run commands from the manifest, post replies, or prove that a test or review was sound. The author must inspect the evidence and post the appropriate replies before resolution.

**The next command changes GitHub review threads.** Use it only after the nonmutating check succeeds and the replies and dispositions have been reviewed.

```bash
python3 "$gate" resolve "$ARTIFACTS/evidence.json" --apply
```

The gate rechecks the evidence and current discussion before each mutation. If the revision or feedback changes, stop and assess the change. Feedback that exists only in a top-level comment can require an assessment even though it has no inline thread to resolve. The [gate tests](../../.github/skills/process-review-feedback/tests/test_review_gate.py) run with the repository's delivery-script checks in the [reusable pipeline](../../.github/workflows/reusable-pipeline.yml).

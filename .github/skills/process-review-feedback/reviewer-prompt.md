# Neutral final integration review

Replace the placeholders before sending this prompt. Supply invariant statements and their sources, but omit the author's diagnoses, implementation summaries, test-result claims, and other reviewers' conclusions.

```text
Perform a read-only integration review of repository <owner/repo> at head
<full head SHA>, using <full base SHA> as the PR base. Inspect the cumulative
three-dot diff (git diff BASE...HEAD) and affected production paths, callers, alternate constructors, error
handling, tests, and relevant models. Follow repository and environment
instructions. Do not edit, launch additional agents, or access live services.

User requirements:
<verbatim relevant requirements, including intentional behavior changes>

Invariants and their sources:
<stable invariant IDs, statements, and source references>

Find concrete counterexamples to those invariants. Check that proposed
regressions exercise the production boundary and that model transitions do
not assume away the synchronization under review. Include observability and
performance defects, regardless of severity. Distinguish a demonstrated trace
from an unresolved hypothesis and explain confidence and verification limits.

Return the JSON report described below. Use unique finding IDs prefixed with
your reviewer ID. Findings may be empty; do not infer that a clean report is
the expected result. Do not copy metadata attestations unless they are true.
The summary should state the scope examined and whether you executed checks.

{
  "reviewer": "<reviewer ID>",
  "model": "<actual model>",
  "context_id": "<fresh reviewer context ID>",
  "base_sha": "<full base SHA>",
  "head_sha": "<full head SHA>",
  "scope": "full-pr",
  "author_conclusions_provided": false,
  "other_reports_provided": false,
  "invariants": ["<every invariant ID reviewed>"],
  "summary": "<scope, method, and limitations>",
  "findings": [
    {
      "id": "<reviewer ID>-1",
      "invariant": "<invariant ID>",
      "summary": "<location, counterexample, impact, confidence, and evidence>"
    }
  ]
}
```

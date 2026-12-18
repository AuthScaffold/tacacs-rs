"""Fail-closed tests using real local Git commits and an in-memory GitHub peer."""

from copy import deepcopy
import hashlib
import importlib.util
import json
from pathlib import Path
import subprocess

import pytest


SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "review_gate.py"
SPEC = importlib.util.spec_from_file_location("review_feedback_gate", SCRIPT)
gate = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(gate)


def git_command(root, *args):
    return subprocess.check_output(
        ["git", "-c", "user.name=Review gate test", "-c", "user.email=test@example.invalid",
         "-c", "commit.gpgsign=false", *args],
        cwd=root, text=True, encoding="utf-8", stderr=subprocess.PIPE,
    ).strip()


class Hub:
    def __init__(self, snapshot):
        self.live = deepcopy(snapshot)
        self.calls = 0
        self.resolved = []
        self.on_read = lambda _: None

    def snapshot(self, repository, number):
        assert (repository, number) == ("example/project", 17)
        self.calls += 1
        self.on_read(self.calls)
        return deepcopy(self.live)

    def resolve(self, thread):
        self.resolved.append(thread)
        next(t for t in self.live["threads"] if t["id"] == thread)["resolved"] = True


class Evidence:
    def __init__(self, tmp_path):
        self.repo = tmp_path / "repo"
        self.repo.mkdir()
        git_command(self.repo, "init")
        (self.repo / "source.txt").write_text("old implementation\n", encoding="utf-8")
        git_command(self.repo, "add", "source.txt")
        git_command(self.repo, "commit", "-m", "baseline")
        self.base = git_command(self.repo, "rev-parse", "HEAD")
        (self.repo / "source.txt").write_text("fixed implementation\n", encoding="utf-8")
        git_command(self.repo, "commit", "-am", "fix")
        self.head = git_command(self.repo, "rev-parse", "HEAD")
        self.root = tmp_path / "evidence"
        self.root.mkdir()
        self.path = self.root / "evidence.json"
        self.snapshot = {
            "repository": "example/project", "pull_request": 17, "actor": "operator",
            "base_sha": self.base, "head_sha": self.head, "state": "OPEN",
            "comments": [], "reviews": [],
            "threads": [{
                "id": "THREAD-1", "resolved": False,
                "comments": [
                    {"id": "COMMENT-1", "body": "A request bypasses admission.",
                     "author": {"login": "reviewer"}},
                    {"id": "REPLY-1", "body": f"Fixed in {self.head}; regression admission_gate.",
                     "author": {"login": "operator"}},
                ],
            }],
        }
        self.reports = [{
            "reviewer": f"reviewer-{index}", "model": f"model-{index}",
            "context_id": f"fresh-{index}", "base_sha": self.base, "head_sha": self.head,
            "scope": "full-pr", "author_conclusions_provided": False,
            "other_reports_provided": False, "invariants": ["ADMISSION-01"],
            "summary": "Read-only review; examined callers and production regression. No execution.",
            "findings": [],
        } for index in (1, 2)]
        self.data = {
            "version": 1, "author_context_id": "implementer",
            "snapshot": self.save("snapshot.json", self.snapshot),
            "invariants": [{
                "id": "ADMISSION-01", "statement": "Every waiting request is accounted for.",
                "source": "User requirement: zero queued capacity rejects a contended request.",
            }],
            "required_checks": ["regression", "integration"],
            "checks": [
                {
                    "id": "regression", "kind": "regression",
                    "before": self.run_record("before.log", self.base, ["test", "admission"], 1),
                    "after": self.run_record("after.log", self.head, ["test", "admission"], 0),
                },
                {
                    "id": "integration", "kind": "validation",
                    "after": self.run_record("integration.log", self.head, ["test", "integration"], 0),
                },
            ],
            "reviews": [self.save(f"review-{i}.json", report)
                        for i, report in enumerate(self.reports)],
            "findings": [{
                "id": "github-1", "thread_id": "THREAD-1", "reply_comment_id": "REPLY-1",
                "invariant": "ADMISSION-01", "category": "concurrency", "disposition": "fixed",
                "scenario": "Pause after readiness check; register waiter; resume claim.",
                "scope": ["source.txt"], "checks": ["regression"],
                "rationale": "Registration and claim now share an atomic decision.",
            }],
        }
        self.write()
        self.git = gate.Git(self.repo)
        self.hub = Hub(self.snapshot)

    def save(self, name, data):
        contents = json.dumps(data).encode("utf-8") if isinstance(data, dict) else data
        (self.root / name).write_bytes(contents)
        return {"path": name, "sha256": hashlib.sha256(contents).hexdigest()}

    def run_record(self, name, revision, command, code):
        record = {
            "revision": revision, "command": command, "exit_code": code,
            "log": self.save(name, b"assertion failed: expected rejection\n" if code else b"passed\n"),
        }
        if code:
            record.update(failure_kind="assertion", failure="Expected rejection, observed admission.")
        return record

    def write(self):
        self.path.write_text(json.dumps(self.data), encoding="utf-8")

    def update_report(self, index):
        self.data["reviews"][index] = self.save(f"review-{index}.json", self.reports[index])
        self.write()


@pytest.fixture
def evidence(tmp_path):
    return Evidence(tmp_path)


def test_check_is_read_only_and_resolution_is_idempotent(evidence):
    assert "No mutation" in gate.process(evidence.path, evidence.git, evidence.hub)
    assert evidence.hub.resolved == []
    gate.process(evidence.path, evidence.git, evidence.hub, apply=True)
    assert evidence.hub.resolved == ["THREAD-1"]
    gate.process(evidence.path, evidence.git, evidence.hub, apply=True)
    assert evidence.hub.resolved == ["THREAD-1"]


@pytest.mark.parametrize("change, message", [
    (lambda e: e.data.update(reviews=[]), "reviews"),
    (lambda e: e.data.update(reviews=e.data["reviews"][:1]), "two independent"),
    (lambda e: e.data.update(required_checks=["missing"]), "required check"),
    (lambda e: e.data["checks"][0]["after"].update(revision=e.base), "stale run"),
    (lambda e: e.data["checks"][0]["after"].update(exit_code=1), "unexpected exit"),
    (lambda e: e.data["checks"][0]["before"].update(exit_code=0), "unexpected exit"),
    (lambda e: e.data["checks"][0]["before"].update(failure_kind="compile"), "assertion"),
    (lambda e: e.data["checks"][0]["before"].update(command=["different"]), "same regression"),
    (lambda e: e.data["checks"][0].pop("before"), "missing failing baseline"),
    (lambda e: e.data["findings"][0].update(disposition="open"), "unresolved"),
    (lambda e: e.data["findings"][0].update(checks=["integration"]), "failing-before"),
    (lambda e: e.data["findings"][0].update(scope=["absent.rs"]), "git failed"),
    (lambda e: e.data["findings"][0].update(reply_comment_id="COMMENT-1"), "latest captured"),
    (lambda e: e.data["findings"][0].update(disposition="accepted-limitation"), "artifact"),
    (lambda e: e.data["findings"][0].update(disposition="disproved"), "documentation"),
    (lambda e: e.data["findings"].append(deepcopy(e.data["findings"][0])), "duplicate finding"),
])
def test_incomplete_or_invalid_evidence_never_resolves(evidence, change, message):
    change(evidence)
    evidence.write()
    with pytest.raises(gate.GateError, match=message):
        gate.process(evidence.path, evidence.git, evidence.hub, apply=True)
    assert evidence.hub.resolved == []


@pytest.mark.parametrize("field, value, message", [
    ("head_sha", "a" * 40, "stale review"),
    ("base_sha", "a" * 40, "stale review"),
    ("scope", "last-patch", "cumulative PR"),
    ("context_id", "implementer", "fresh and distinct"),
    ("context_id", "fresh-2", "fresh and distinct"),
    ("reviewer", "reviewer-2", "identities must be distinct"),
    ("author_conclusions_provided", True, "independent review inputs"),
    ("other_reports_provided", True, "independent review inputs"),
    ("invariants", ["OTHER"], "coverage is incomplete"),
    ("findings", [{"id": "new-defect", "invariant": "ADMISSION-01", "summary": "Another bypass"}],
     "no disposition"),
])
def test_reviewer_inputs_and_all_findings_are_gated(evidence, field, value, message):
    evidence.reports[0][field] = value
    evidence.update_report(0)
    with pytest.raises(gate.GateError, match=message):
        gate.process(evidence.path, evidence.git, evidence.hub, apply=True)
    assert evidence.hub.resolved == []


def test_tampered_or_missing_log_is_rejected(evidence):
    (evidence.root / "after.log").write_text("replaced", encoding="utf-8")
    with pytest.raises(gate.GateError, match="digest mismatch"):
        gate.process(evidence.path, evidence.git, evidence.hub, apply=True)
    (evidence.root / "after.log").unlink()
    with pytest.raises(gate.GateError, match="artifact missing"):
        gate.process(evidence.path, evidence.git, evidence.hub, apply=True)
    assert evidence.hub.resolved == []


def test_artifact_cannot_escape_evidence_directory(evidence):
    evidence.data["checks"][0]["after"]["log"]["path"] = "../outside.log"
    evidence.write()
    with pytest.raises(gate.GateError, match="parent traversal"):
        gate.process(evidence.path, evidence.git, evidence.hub, apply=True)


def test_dirty_tree_or_different_local_head_is_rejected(evidence):
    source = evidence.repo / "source.txt"
    source.write_text("unreviewed change", encoding="utf-8")
    with pytest.raises(gate.GateError, match="tracked worktree"):
        gate.process(evidence.path, evidence.git, evidence.hub, apply=True)
    git_command(evidence.repo, "add", "source.txt")
    with pytest.raises(gate.GateError, match="tracked worktree"):
        gate.process(evidence.path, evidence.git, evidence.hub, apply=True)
    git_command(evidence.repo, "commit", "-m", "new head")
    with pytest.raises(gate.GateError, match="local HEAD"):
        gate.process(evidence.path, evidence.git, evidence.hub, apply=True)
    assert evidence.hub.resolved == []


@pytest.mark.parametrize("change, message", [
    (lambda s: s.update(head_sha="a" * 40), "head_sha changed"),
    (lambda s: s.update(base_sha="a" * 40), "base_sha changed"),
    (lambda s: s.update(state="CLOSED"), "no longer open"),
    (lambda s: s["reviews"].append({"id": "REVIEW", "body": "New finding"}), "discussion changed"),
    (lambda s: s["comments"].append({"id": "COMMENT", "body": "New finding"}), "discussion changed"),
    (lambda s: s["threads"][0]["comments"][0].update(body="Edited finding"), "discussion changed"),
    (lambda s: s["threads"].append({"id": "THREAD-2", "resolved": False, "comments": []}),
     "new or reopened"),
])
def test_remote_changes_block_before_mutation(evidence, change, message):
    # The first check passes; the change races the recheck immediately before mutation.
    evidence.hub.on_read = lambda count: change(evidence.hub.live) if count == 2 else None
    with pytest.raises(gate.GateError, match=message):
        gate.process(evidence.path, evidence.git, evidence.hub, apply=True)
    assert evidence.hub.resolved == []


def test_review_round11_top_level_only_feedback_has_no_resolution_mutation(evidence):
    evidence.snapshot["threads"] = []
    evidence.snapshot["reviews"] = [{"id": "R", "body": "Check admission"}]
    evidence.data["snapshot"] = evidence.save("snapshot.json", evidence.snapshot)
    finding = evidence.data["findings"][0]
    del finding["thread_id"], finding["reply_comment_id"]
    evidence.write()
    hub = Hub(evidence.snapshot)
    gate.process(evidence.path, evidence.git, hub, apply=True)
    assert hub.resolved == []


def test_disproved_and_user_accepted_dispositions_have_evidence(evidence):
    finding = evidence.data["findings"][0]
    finding.update(disposition="disproved", documentation=["source.txt"])
    evidence.write()
    gate.process(evidence.path, evidence.git, evidence.hub)
    finding.update(disposition="accepted-limitation",
                   user_approval=evidence.save("approval.json", {
                       "finding_id": "github-1", "head_sha": evidence.head, "approved": True,
                       "quote": "I accept this limitation.", "source": "User turn 123",
                   }))
    evidence.write()
    gate.process(evidence.path, evidence.git, evidence.hub)


def test_approval_for_another_finding_or_revision_is_not_reusable(evidence):
    finding = evidence.data["findings"][0]
    finding.update(disposition="accepted-limitation",
                   user_approval=evidence.save("approval.json", {
                       "finding_id": "another-finding", "head_sha": evidence.base,
                       "approved": True, "quote": "Accepted.", "source": "User turn 123",
                   }))
    evidence.write()
    with pytest.raises(gate.GateError, match="identify this finding and head"):
        gate.process(evidence.path, evidence.git, evidence.hub, apply=True)
    assert evidence.hub.resolved == []


def test_partial_resolution_stops_if_new_feedback_arrives(evidence, capsys):
    second = deepcopy(evidence.snapshot["threads"][0])
    second["id"] = "THREAD-2"
    second["comments"][-1]["id"] = "REPLY-2"
    evidence.snapshot["threads"].append(second)
    evidence.data["snapshot"] = evidence.save("snapshot.json", evidence.snapshot)
    finding = deepcopy(evidence.data["findings"][0])
    finding.update(id="github-2", thread_id="THREAD-2", reply_comment_id="REPLY-2")
    evidence.data["findings"].append(finding)
    evidence.write()
    evidence.hub = Hub(evidence.snapshot)

    def feedback_after_first_resolution(count):
        if count == 3:
            evidence.hub.live["threads"][1]["comments"].append({
                "id": "NEW-QUESTION", "body": "The fallback path still fails.",
                "author": {"login": "reviewer"},
            })

    evidence.hub.on_read = feedback_after_first_resolution
    with pytest.raises(gate.GateError, match="discussion changed"):
        gate.process(evidence.path, evidence.git, evidence.hub, apply=True)
    assert evidence.hub.resolved == ["THREAD-1"]
    assert "Resolved THREAD-1" in capsys.readouterr().out


def test_evidence_cannot_change_between_check_and_resolution(evidence):
    def change_after_first_check(count):
        if count == 1:
            evidence.data["findings"][0]["rationale"] = "Changed after validation."
            evidence.write()

    evidence.hub.on_read = change_after_first_check
    with pytest.raises(gate.GateError, match="evidence changed"):
        gate.process(evidence.path, evidence.git, evidence.hub, apply=True)
    assert evidence.hub.resolved == []


def test_documentation_correction_does_not_require_failing_behavior_test(evidence):
    evidence.data["findings"][0].update(category="documentation", checks=["integration"])
    evidence.data["checks"] = evidence.data["checks"][1:]
    evidence.data["required_checks"] = ["integration"]
    evidence.write()
    gate.process(evidence.path, evidence.git, evidence.hub)


def test_recorded_commands_are_never_executed(evidence):
    sentinel = evidence.root / "must-not-exist"
    command = ["python3", "-c", f"open({str(sentinel)!r}, 'w').write('unsafe')"]
    evidence.data["checks"][0]["before"]["command"] = command
    evidence.data["checks"][0]["after"]["command"] = command
    evidence.write()
    gate.process(evidence.path, evidence.git, evidence.hub)
    assert not sentinel.exists()


def test_resolve_cli_requires_explicit_apply(evidence):
    with pytest.raises(SystemExit) as error:
        gate.main(["resolve", str(evidence.path)])
    assert error.value.code == 2


def test_graphql_errors_fail_closed(monkeypatch):
    monkeypatch.setattr(gate, "run", lambda *args, **kwargs: '{"errors":[{"message":"denied"}]}')
    with pytest.raises(gate.GateError, match="GraphQL errors"):
        gate.GitHub().snapshot("example/project", 17)


def test_github_snapshot_paginates_threads_and_comments(evidence):
    for field in ("comments", "reviews"):
        evidence.snapshot[field] = [{"id": field + str(i), "body": "feedback"} for i in range(2)]

    class PagedHub(gate.GitHub):
        def graphql(self, query, **variables):
            for field in ("comments", "reviews"):
                if query == gate.DISCUSSION_QUERY.replace("FIELD", field):
                    page = int(variables["after"] or 0)
                    return {"repository": {"pullRequest": {
                        "headRefOid": evidence.head, "baseRefOid": evidence.base,
                        field: {"nodes": [evidence.snapshot[field][page]], "pageInfo": {
                            "hasNextPage": page == 0, "endCursor": str(page + 1),
                        }},
                    }}}
            if query == gate.COMMENTS_QUERY:
                assert variables == {"id": "THREAD-1", "after": "comment-cursor"}
                return {"node": {"comments": {
                    "nodes": [evidence.snapshot["threads"][0]["comments"][1]],
                    "pageInfo": {"hasNextPage": False, "endCursor": "last-comment"},
                }}}
            second = variables["after"] is not None
            nodes = [] if second else [{
                "id": "THREAD-1", "isResolved": False,
                "comments": {
                    "nodes": [evidence.snapshot["threads"][0]["comments"][0]],
                    "pageInfo": {"hasNextPage": True, "endCursor": "comment-cursor"},
                },
            }]
            return {"viewer": {"login": "operator"}, "repository": {"pullRequest": {
                "state": "OPEN", "headRefOid": evidence.head, "baseRefOid": evidence.base,
                "reviewThreads": {"nodes": nodes, "pageInfo": {
                    "hasNextPage": not second, "endCursor": "thread-cursor",
                }},
            }}}

    assert PagedHub().snapshot("example/project", 17) == evidence.snapshot

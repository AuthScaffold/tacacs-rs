#!/usr/bin/env python3
"""Validate review evidence and guard GitHub thread resolution.

This checks declared evidence and revision consistency, not the truth of a
reviewer's reasoning or a test log. It never executes commands from evidence.
"""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path, PurePosixPath
import re
import subprocess
import sys


class GateError(Exception):
    """Evidence or remote state does not permit resolution."""


def require(condition, message):
    if not condition:
        raise GateError(message)


def text(value, label):
    require(isinstance(value, str) and bool(value.strip()), f"{label}: required text")
    return value


def items(value, label, *, empty=False):
    require(isinstance(value, list), f"{label}: expected a list")
    require(empty or bool(value), f"{label}: must not be empty")
    return value


def unique(values, label):
    for value in values:
        text(value, label)
    require(len(values) == len(set(values)), f"{label}: duplicate entries")
    return set(values)


def revision(value, label):
    require(isinstance(value, str) and re.fullmatch(r"[0-9a-f]{40}", value),
            f"{label}: expected a full lowercase Git commit SHA")
    return value


def relative_path(value, label):
    value = text(value, label)
    path = PurePosixPath(value)
    require(not path.is_absolute() and ".." not in path.parts
            and "\\" not in value and ":" not in value,
            f"{label}: use a relative path without parent traversal")
    return value


def read_json(data, label):
    try:
        value = json.loads(data)
    except (ValueError, UnicodeError) as error:
        raise GateError(f"{label}: invalid JSON") from error
    require(isinstance(value, dict), f"{label}: expected an object")
    return value


def artifact(root, reference, *, as_json=False):
    require(isinstance(reference, dict), "artifact: expected path and sha256")
    name = relative_path(reference.get("path"), "artifact.path")
    path = (root / name).resolve()
    require(path.is_relative_to(root.resolve()), "artifact: symlink escapes evidence directory")
    require(path.is_file(), f"artifact missing: {name}")
    require(0 < path.stat().st_size <= 32 * 1024 * 1024,
            f"artifact empty or exceeds 32 MiB: {name}")
    data = path.read_bytes()
    require(hashlib.sha256(data).hexdigest() == reference.get("sha256"),
            f"artifact digest mismatch: {name}")
    return read_json(data, name) if as_json else data


def run(argv, *, cwd=None, input_text=None):
    result = subprocess.run(argv, cwd=cwd, input=input_text, capture_output=True,
                            text=True, encoding="utf-8", timeout=120, check=False)
    require(result.returncode == 0,
            f"{argv[0]} failed ({result.returncode}): {result.stderr.strip()}")
    return result.stdout


class Git:
    def __init__(self, directory):
        self.root = Path(run(["git", "rev-parse", "--show-toplevel"], cwd=directory).strip())

    def check(self, base, head):
        require(run(["git", "rev-parse", "HEAD"], cwd=self.root).strip() == head,
                "local HEAD differs from the evidence")
        require(not run(["git", "status", "--porcelain", "--untracked-files=no"],
                        cwd=self.root).strip(), "tracked worktree or index changes invalidate evidence")
        for sha in (base, head):
            run(["git", "cat-file", "-e", f"{sha}^{{commit}}"], cwd=self.root)

    def ancestor(self, earlier, head):
        run(["git", "merge-base", "--is-ancestor", earlier, head], cwd=self.root)

    def source(self, head, path):
        run(["git", "cat-file", "-e", f"{head}:{relative_path(path, 'scope')}"], cwd=self.root)


PULL_QUERY = """
query($owner:String!,$name:String!,$number:Int!,$after:String) {
  viewer { login }
  repository(owner:$owner,name:$name) {
    pullRequest(number:$number) {
      state baseRefOid headRefOid
      reviewThreads(first:100,after:$after) {
        pageInfo { hasNextPage endCursor }
        nodes {
          id isResolved
          comments(first:100) {
            pageInfo { hasNextPage endCursor }
            nodes { id body author { login } }
          }
        }
      }
    }
  }
}
"""

COMMENTS_QUERY = """
query($id:ID!,$after:String) {
  node(id:$id) {
    ... on PullRequestReviewThread {
      comments(first:100,after:$after) {
        pageInfo { hasNextPage endCursor }
        nodes { id body author { login } }
      }
    }
  }
}
"""

DISCUSSION_QUERY = """
query($owner:String!,$name:String!,$number:Int!,$after:String) {
  repository(owner:$owner,name:$name) {
    pullRequest(number:$number) {
      baseRefOid headRefOid
      FIELD(first:100,after:$after) {
        pageInfo { hasNextPage endCursor }
        nodes { id body author { login } }
      }
    }
  }
}
"""


class GitHub:
    def graphql(self, query, **variables):
        result = read_json(run(
            ["gh", "api", "graphql", "--input", "-"],
            input_text=json.dumps({"query": query, "variables": variables}),
        ), "GitHub response")
        require(not result.get("errors"), f"GitHub GraphQL errors: {result.get('errors')}")
        require(isinstance(result.get("data"), dict), "GitHub returned no data")
        return result["data"]

    def snapshot(self, repository, number):
        owner, name = repository.split("/")
        after = None
        snapshot = None
        while True:
            data = self.graphql(PULL_QUERY, owner=owner, name=name, number=number, after=after)
            pull = (data.get("repository") or {}).get("pullRequest")
            require(pull is not None, "pull request not found or inaccessible")
            identity = {
                "repository": repository, "pull_request": number,
                "base_sha": pull["baseRefOid"], "head_sha": pull["headRefOid"],
                "state": pull["state"], "actor": data["viewer"]["login"],
            }
            if snapshot is None:
                snapshot = {**identity, "threads": []}
            require(all(snapshot[key] == value for key, value in identity.items()),
                    "PR identity changed during pagination; capture it again")
            for thread in pull["reviewThreads"]["nodes"]:
                comments = thread["comments"]
                nodes = list(comments["nodes"])
                while comments["pageInfo"]["hasNextPage"]:
                    cursor = comments["pageInfo"]["endCursor"]
                    data = self.graphql(COMMENTS_QUERY, id=thread["id"],
                                        after=cursor)
                    require(data.get("node") is not None, "review thread disappeared")
                    comments = data["node"]["comments"]
                    require(not comments["pageInfo"]["hasNextPage"]
                            or comments["pageInfo"]["endCursor"] != cursor,
                            "GitHub comment pagination did not advance")
                    nodes.extend(comments["nodes"])
                snapshot["threads"].append({
                    "id": thread["id"], "resolved": thread["isResolved"], "comments": nodes,
                })
            page = pull["reviewThreads"]["pageInfo"]
            if not page["hasNextPage"]:
                break
            require(page["endCursor"] != after, "GitHub pagination did not advance")
            after = page["endCursor"]
        for field in ("comments", "reviews"):
            snapshot[field] = []
            after = None
            while True:
                data = self.graphql(DISCUSSION_QUERY.replace("FIELD", field), owner=owner,
                                    name=name, number=number, after=after)
                pull = (data.get("repository") or {}).get("pullRequest")
                require(pull and pull["headRefOid"] == snapshot["head_sha"]
                        and pull["baseRefOid"] == snapshot["base_sha"],
                        "PR identity changed during discussion pagination")
                snapshot[field].extend(pull[field]["nodes"])
                page = pull[field]["pageInfo"]
                if not page["hasNextPage"]:
                    break
                require(page["endCursor"] != after, "GitHub discussion pagination did not advance")
                after = page["endCursor"]
        return snapshot

    def resolve(self, thread):
        data = self.graphql("""
mutation($id:ID!) {
  resolveReviewThread(input:{threadId:$id}) { thread { id isResolved } }
}
""", id=thread)
        result = data["resolveReviewThread"]["thread"]
        require(result["id"] == thread and result["isResolved"] is True,
                f"GitHub did not confirm resolution: {thread}")


def validate_run(root, record, expected_revision, label, *, passing):
    require(isinstance(record, dict), f"{label}: missing run")
    require(revision(record.get("revision"), label) == expected_revision,
            f"{label}: stale run revision")
    command = items(record.get("command"), f"{label}.command")
    for argument in command:
        text(argument, f"{label}.command argument")
    code = record.get("exit_code")
    require(type(code) is int and code >= 0, f"{label}: invalid exit code")
    require((code == 0) == passing, f"{label}: unexpected exit code")
    artifact(root, record.get("log"))


def validate(manifest_path, git):
    manifest_path = manifest_path.resolve()
    root = manifest_path.parent
    evidence = read_json(manifest_path.read_bytes(), "evidence")
    require(type(evidence.get("version")) is int and evidence["version"] == 1,
            "unsupported evidence version")
    snapshot = artifact(root, evidence.get("snapshot"), as_json=True)
    repository = text(snapshot.get("repository"), "repository")
    require(re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repository),
            "repository must be owner/name")
    require(type(snapshot.get("pull_request")) is int and snapshot["pull_request"] > 0,
            "pull_request must be a positive integer")
    base = revision(snapshot.get("base_sha"), "base_sha")
    head = revision(snapshot.get("head_sha"), "head_sha")
    require(snapshot.get("state") == "OPEN", "captured pull request is not open")
    text(snapshot.get("actor"), "snapshot.actor")
    git.check(base, head)

    invariants = {}
    for invariant in items(evidence.get("invariants"), "invariants"):
        key = text(invariant.get("id"), "invariant.id")
        require(key not in invariants, f"duplicate invariant: {key}")
        text(invariant.get("statement"), f"{key}.statement")
        text(invariant.get("source"), f"{key}.source")
        invariants[key] = invariant

    checks = {}
    for check in items(evidence.get("checks"), "checks"):
        key = text(check.get("id"), "check.id")
        require(key not in checks, f"duplicate check: {key}")
        require(check.get("kind") in {"regression", "validation", "inspection"},
                f"{key}: unknown check kind")
        validate_run(root, check.get("after"), head, key, passing=True)
        if check["kind"] == "regression":
            before = check.get("before")
            require(isinstance(before, dict), f"{key}: missing failing baseline")
            bad_revision = revision(before.get("revision"), f"{key}.before.revision")
            require(bad_revision != head, f"{key}: baseline must precede fixed HEAD")
            git.ancestor(bad_revision, head)
            validate_run(root, before, bad_revision, f"{key}.before", passing=False)
            require(before["command"] == check["after"]["command"],
                    f"{key}: before and after must run the same regression command")
            require(before.get("failure_kind") == "assertion",
                    f"{key}: baseline must fail an assertion, not compilation or setup")
            text(before.get("failure"), f"{key}.before.failure")
        checks[key] = check
    required = unique(items(evidence.get("required_checks"), "required_checks"), "required_checks")
    require(required <= checks.keys(), "a required check has no passing evidence")
    require(any(checks[key]["kind"] == "validation" for key in required),
            "required_checks must include an integration/build/lint validation")

    findings = {}
    threads = {}
    for finding in items(evidence.get("findings"), "findings"):
        key = text(finding.get("id"), "finding.id")
        require(key not in findings, f"duplicate finding: {key}")
        require(finding.get("invariant") in invariants, f"{key}: unknown invariant")
        category = finding.get("category")
        require(category in {"behavior", "concurrency", "performance", "documentation"},
                f"{key}: unknown category")
        disposition = finding.get("disposition")
        require(disposition in {"fixed", "disproved", "accepted-limitation"},
                f"{key}: unresolved or invalid disposition")
        text(finding.get("scenario"), f"{key}.scenario")
        text(finding.get("rationale"), f"{key}.rationale")
        for path in items(finding.get("scope"), f"{key}.scope"):
            git.source(head, path)
        referenced = unique(items(finding.get("checks"), f"{key}.checks"), f"{key}.checks")
        require(referenced <= checks.keys(), f"{key}: unknown evidence check")
        if disposition == "fixed" and category != "documentation":
            require(any(checks[c]["kind"] == "regression" for c in referenced),
                    f"{key}: behavioral fixes require a failing-before/passing-after regression")
        if disposition == "disproved":
            for path in items(finding.get("documentation"), f"{key}.documentation"):
                git.source(head, path)
        if disposition == "accepted-limitation":
            approval = artifact(root, finding.get("user_approval"), as_json=True)
            require(approval.get("finding_id") == key and approval.get("head_sha") == head
                    and approval.get("approved") is True,
                    f"{key}: explicit approval must identify this finding and head")
            text(approval.get("quote"), f"{key}.approval.quote")
            text(approval.get("source"), f"{key}.approval.source")
        if "thread_id" in finding:
            thread = text(finding["thread_id"], f"{key}.thread_id")
            require(thread not in threads, f"duplicate GitHub thread: {thread}")
            text(finding.get("reply_comment_id"), f"{key}.reply_comment_id")
            threads[thread] = finding
        findings[key] = finding

    contexts = {text(evidence.get("author_context_id"), "author_context_id")}
    reviewer_ids = set()
    all_reported_ids = set()
    reports = items(evidence.get("reviews"), "reviews")
    require(len(reports) >= 2, "two independent final integration reviews are required")
    for reference in reports:
        report = artifact(root, reference, as_json=True)
        reviewer = text(report.get("reviewer"), "reviewer")
        require(reviewer not in reviewer_ids, "reviewer identities must be distinct")
        reviewer_ids.add(reviewer)
        context = text(report.get("context_id"), f"{reviewer}.context_id")
        require(context not in contexts, "reviewer contexts must be fresh and distinct from author")
        contexts.add(context)
        text(report.get("model"), f"{reviewer}.model")
        text(report.get("summary"), f"{reviewer}.summary")
        require(report.get("base_sha") == base and report.get("head_sha") == head,
                f"{reviewer}: stale review revision")
        require(report.get("scope") == "full-pr", f"{reviewer}: final review must cover cumulative PR")
        require(report.get("author_conclusions_provided") is False
                and report.get("other_reports_provided") is False,
                f"{reviewer}: independent review inputs not attested")
        covered = unique(items(report.get("invariants"), f"{reviewer}.invariants"),
                         f"{reviewer}.invariants")
        require(covered == invariants.keys(), f"{reviewer}: invariant coverage is incomplete")
        reported_ids = []
        for finding in items(report.get("findings"), f"{reviewer}.findings", empty=True):
            key = text(finding.get("id"), "review finding.id")
            reported_ids.append(key)
            require(key not in all_reported_ids, f"finding ID reused between reviewers: {key}")
            all_reported_ids.add(key)
            text(finding.get("summary"), f"{key}.summary")
            require(key in findings, f"reviewer finding has no disposition: {key}")
            require(finding.get("invariant") == findings[key]["invariant"],
                    f"{key}: reviewer and adjudication invariant differ")
        unique(reported_ids, f"{reviewer}.findings")

    captured_list = items(snapshot.get("threads"), "snapshot.threads", empty=True)
    unique([t["id"] for t in captured_list], "snapshot thread IDs")
    captured = {t["id"]: t for t in captured_list}
    require(set(threads) == {key for key, t in captured.items() if t["resolved"] is False},
            "evidence must cover every captured unresolved thread, and only those threads")
    for key, finding in threads.items():
        comments = items(captured[key].get("comments"), f"{key}.comments")
        reply = comments[-1]
        require(reply.get("id") == finding["reply_comment_id"],
                f"{key}: evidence reply is not the latest captured comment")
        require((reply.get("author") or {}).get("login") == snapshot["actor"],
                f"{key}: latest reply must belong to the authenticated gate operator")
        require(head in text(reply.get("body"), f"{key}.reply"),
                f"{key}: reply must identify the full reviewed head SHA")
    return evidence, snapshot, threads


def check_live(snapshot, threads, live):
    for key in ("repository", "pull_request", "base_sha", "head_sha", "actor"):
        require(live.get(key) == snapshot[key], f"GitHub {key} changed; evidence is stale")
    require(live.get("state") == "OPEN", "pull request is no longer open")
    for field in ("comments", "reviews"):
        require(isinstance(snapshot.get(field), list) and live.get(field) == snapshot[field],
                f"GitHub {field} discussion changed after evidence capture")
    current = {t["id"]: t for t in live["threads"]}
    require({key for key, t in current.items() if not t["resolved"]} <= threads.keys(),
            "new or reopened unresolved GitHub feedback has no evidence")
    captured = {t["id"]: t for t in snapshot["threads"]}
    for key in threads:
        require(key in current and current[key]["comments"] == captured[key]["comments"],
                f"{key}: discussion changed after evidence capture")
    return current


def process(manifest, git, github, *, apply=False):
    evidence, snapshot, threads = validate(manifest, git)
    live = github.snapshot(snapshot["repository"], snapshot["pull_request"])
    current = check_live(snapshot, threads, live)
    if not apply:
        return f"Evidence valid for {snapshot['head_sha']}; {len(threads)} threads covered. No mutation."
    if not threads:
        return f"Evidence valid for {snapshot['head_sha']}; no inline threads to resolve."
    for thread in threads:
        # Revalidate files and remote feedback before each irreversible API request.
        fresh_evidence, fresh_snapshot, fresh_threads = validate(manifest, git)
        require(fresh_evidence == evidence and fresh_snapshot == snapshot and fresh_threads == threads,
                "evidence changed during resolution")
        live = github.snapshot(snapshot["repository"], snapshot["pull_request"])
        current = check_live(snapshot, threads, live)
        if not current[thread]["resolved"]:
            github.resolve(thread)
            print(f"Resolved {thread}", flush=True)
    live = github.snapshot(snapshot["repository"], snapshot["pull_request"])
    current = check_live(snapshot, threads, live)
    require(all(current[key]["resolved"] for key in threads), "some threads remain unresolved")
    return f"Resolved evidence-backed threads at {snapshot['head_sha']}."


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="action", required=True)
    snapshot = commands.add_parser("snapshot", help="Read the PR and all review discussions as JSON")
    snapshot.add_argument("--repo", required=True)
    snapshot.add_argument("--pr", required=True, type=int)
    for name in ("check", "resolve"):
        command = commands.add_parser(name)
        command.add_argument("evidence", type=Path)
        command.add_argument("--repo-dir", type=Path, default=Path.cwd())
        if name == "resolve":
            command.add_argument("--apply", action="store_true", required=True)
    args = parser.parse_args(argv)
    try:
        github = GitHub()
        if args.action == "snapshot":
            require(re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", args.repo),
                    "repository must be owner/name")
            require(args.pr > 0, "PR number must be positive")
            print(json.dumps(github.snapshot(args.repo, args.pr), indent=2))
        else:
            print(process(args.evidence, Git(args.repo_dir), github,
                          apply=args.action == "resolve"))
        return 0
    except (GateError, OSError, ValueError, KeyError, TypeError, AttributeError,
            subprocess.TimeoutExpired) as error:
        print(f"Review gate refused: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())

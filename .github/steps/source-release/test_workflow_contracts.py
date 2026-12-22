"""Check source publication boundaries and required validation gates."""

from pathlib import Path
import json
import os
import shlex
import subprocess
import tomllib

import pytest
import yaml


ROOT = Path(__file__).resolve().parents[3]
LINUX_ONLY_BOUNDARY_PACKAGES = frozenset({
    "session-wrapper",
    "tacacsrs-ipc",
    "tacacsrs-kubesonic",
    "tacacsrs-sonic",
    "tacacsrs-unix-socket",
})


def workflow(name):
    return yaml.load((ROOT / ".github/workflows" / name).read_text(), Loader=yaml.BaseLoader)


def windows_excluded_packages() -> tuple[str, ...]:
    configs = workflow("reusable-pipeline.yml")["jobs"]["validation"]["strategy"]["matrix"]["config"]
    windows_config = next(config for config in configs if config["os"] == "windows-latest")
    args = shlex.split(windows_config["package_args"])
    assert args[0] == "--workspace"
    assert len(args) > 1 and len(args) % 2 == 1
    assert all(args[index] == "--exclude" for index in range(1, len(args), 2))
    excluded = tuple(args[2::2])
    assert len(excluded) == len(set(excluded))
    return excluded


def test_latest_main_push_cancels_older_release_runs():
    data = workflow("ci.yml")
    assert data["on"]["push"]["branches"] == ["main"]
    concurrency = data["concurrency"]
    assert concurrency["cancel-in-progress"] == "true"
    assert concurrency["group"] == (
        "ci-${{ github.workflow }}-${{ github.ref }}"
        "${{ github.event_name != 'push' && '-validation' || '' }}"
    )


def test_publication_requires_the_validated_candidate():
    jobs = workflow("ci.yml")["jobs"]
    assert set(jobs["release"]["needs"]) == {"ci-success", "prepare-release"}
    assert "needs.prepare-release.result == 'success'" in jobs["release"]["if"]
    assert "needs.ci-success.result == 'success'" in jobs["release"]["if"]
    publish = next(step for step in jobs["release"]["steps"]
                   if step.get("uses") == "./.github/steps/source-release")
    assert publish["with"]["command"] == "publish"
    assert publish["with"]["candidate"] == "${{ needs.prepare-release.outputs.candidate }}"
    prepare = jobs["prepare-release"]
    for condition in ("github.event_name == 'push'", "github.repository_owner == 'AuthScaffold'",
                      "skip-release != 'true'", "has-release == 'true'"):
        assert condition in prepare["if"]
    inputs = jobs["pipeline"]["with"]
    assert inputs["validation-ref"] == "${{ needs.prepare-release.outputs.candidate || github.sha }}"
    assert inputs["require-hydrated"] == "${{ needs.prepare-release.result == 'success' }}"
    assert "prepare-release" in jobs["pipeline"]["needs"]
    assert "needs.prepare-release.result" in jobs["pipeline"]["if"]
    assert set(jobs["ci-success"]["needs"]) == {"pipeline", "compute-versions", "release-policy", "prepare-release"}


def test_recovery_precedes_version_computation():
    steps = workflow("ci.yml")["jobs"]["compute-versions"]["steps"]
    names = [step.get("id") for step in steps]
    assert names.index("recover") < names.index("compute")
    assert steps[names.index("compute")]["if"] == "steps.recover.outputs.candidate == ''"
    condition = workflow("ci.yml")["jobs"]["compute-versions"]["if"]
    assert condition == "github.event_name == 'push' || github.event_name == 'workflow_dispatch'"
    assert steps[names.index("recover")]["if"] == "github.event_name == 'push'"


def test_manual_rehearsal_validates_a_candidate_without_publication():
    data = workflow("ci.yml")
    assert "workflow_dispatch" in data["on"]
    jobs = data["jobs"]
    assert "github.event_name == 'workflow_dispatch'" in jobs["prepare-release"]["if"]
    assert "github.event_name == 'workflow_dispatch'" not in jobs["release"]["if"]
    assert "github.event_name == 'push'" in jobs["release"]["if"]
    steps = jobs["ci-success"]["steps"]
    assert any("workflow_dispatch" in step.get("if", "") and "prepare-release.result" in step["if"] for step in steps)
    compute = next(step for step in jobs["compute-versions"]["steps"] if step.get("id") == "compute")
    assert compute["with"]["skip-semver-checks"] == "${{ github.event_name == 'workflow_dispatch' && 'true' || 'false' }}"


@pytest.mark.parametrize("message,labels,event,expected", [
    ("docs [no-release]", [], "push", "true"),
    ("docs [norelease]", [], "push", "true"),
    ("docs [skip-release]", [], "push", "true"),
    ("docs", ["no-release"], "push", "true"),
    ("docs", ["skip_release"], "push", "true"),
    ("docs", ["ordinary-label"], "push", "false"),
    ("feat: not-no-release", [], "push", "false"),
    ("", [], "schedule", "false"),
])
def test_release_policy_markers_and_labels(tmp_path, message, labels, event, expected):
    executable = tmp_path / "gh"
    executable.write_text('#!/bin/sh\nprintf "%s" "$FIXTURE_PRS"\n')
    executable.chmod(0o755)
    output = tmp_path / "output"
    env = {**os.environ, "PATH": f"{tmp_path}:{os.environ['PATH']}", "GITHUB_OUTPUT": str(output),
           "GITHUB_REPOSITORY": "fixture/repository", "EVENT_NAME": event, "COMMIT_SHA": "a" * 40,
           "HEAD_COMMIT_MESSAGE": message,
           "FIXTURE_PRS": json.dumps([{"labels": [{"name": name} for name in labels]}])}
    script = workflow("ci.yml")["jobs"]["release-policy"]["steps"][0]["run"]
    subprocess.run(["bash", "-c", script], env=env, check=True, capture_output=True)
    assert output.read_text().strip() == f"skip_release={expected}"


def test_release_policy_api_failure_is_not_release_enabled(tmp_path):
    executable = tmp_path / "gh"
    executable.write_text("#!/bin/sh\nexit 1\n")
    executable.chmod(0o755)
    output = tmp_path / "output"
    env = {**os.environ, "PATH": f"{tmp_path}:{os.environ['PATH']}", "GITHUB_OUTPUT": str(output),
           "GITHUB_REPOSITORY": "fixture/repository", "EVENT_NAME": "push", "COMMIT_SHA": "a" * 40,
           "HEAD_COMMIT_MESSAGE": "ordinary change"}
    script = workflow("ci.yml")["jobs"]["release-policy"]["steps"][0]["run"]
    result = subprocess.run(["bash", "-c", script], env=env, capture_output=True)
    assert result.returncode != 0
    assert not output.exists()


def test_every_validation_checkout_uses_the_exact_sha():
    jobs = workflow("reusable-pipeline.yml")["jobs"]
    for job in jobs.values():
        for index, step in enumerate(job["steps"]):
            if step.get("uses", "").startswith("actions/checkout@"):
                assert step["with"]["ref"] == "${{ inputs.validation-ref || github.sha }}"
                hydration = job["steps"][index + 1]
                assert hydration["uses"] == "./.github/steps/inject-versions"
                assert hydration["with"] == {
                    "versions": "${{ inputs.versions }}",
                    "require-hydrated": "${{ inputs.require-hydrated }}",
                }
    assert set(jobs["ci-success"]["needs"]) == set(jobs) - {"ci-success"}
    condition = jobs["ci-success"]["steps"][-1]["if"]
    for result in ("failure", "cancelled", "skipped"):
        assert f"'{result}'" in condition


def test_platform_checks_share_one_hydrated_validation_job():
    jobs = workflow("reusable-pipeline.yml")["jobs"]
    assert set(jobs) == {"armhf", "automation-tests", "docs", "msrv", "validation", "ci-success"}
    validation = jobs["validation"]
    assert "needs" not in validation
    configs = validation["strategy"]["matrix"]["config"]
    assert [(config["os"], config["target"], config["default_packages"]) for config in configs] == [
        ("ubuntu-latest", "x86_64-unknown-linux-gnu",
         "tacon tacacsrs-agentd tacacsrs-agent-health tacacsrs-bash-plugin"),
        ("windows-latest", "x86_64-pc-windows-msvc", "tacon"),
    ]
    assert configs[0]["package_args"] == "--workspace"
    assert windows_excluded_packages()
    steps = validation["steps"]
    uses = [step.get("uses", "") for step in steps]
    hydrate = uses.index("./.github/steps/inject-versions")
    for action in ("check-format", "check-unused-deps", "resolve-cargo-metadata",
                   "run-clippy", "build-docs", "run-tests", "run-e2e-tests",
                   "run-coverage", "run-miri", "run-fuzz-smoke"):
        assert hydrate < uses.index(f"./.github/steps/{action}")
    assert sum(use == "./.github/steps/run-tests" for use in uses) == 1
    for step in steps:
        if step.get("uses") in ("./.github/steps/run-clippy", "./.github/steps/build-docs", "./.github/steps/run-tests"):
            assert step["with"]["feature-args"] == "--all-features"
    caches = [step for step in steps if step.get("uses") == "./.github/steps/setup-rust" and step["with"].get("save-if") == "true"]
    assert {step["with"]["cache-key"] for step in caches} == {"nightly", "stable"}
    default_check = next(step for step in steps if step.get("name") == "Check default-feature package selections")
    assert "cargo check --locked --release" in default_check["run"]
    assert "--no-default-features" not in default_check["run"]
    assert "--all-features" not in default_check["run"]
    assert "for package in $PACKAGES" in default_check["run"]
    assert '--package "$package"' in default_check["run"]
    assert "cargo build" not in "\n".join(step.get("run", "") for step in steps)


@pytest.mark.parametrize("runner", ["ubuntu-latest", "windows-latest"])
def test_platform_test_runner_selects_the_workspace_with_only_platform_exclusions(tmp_path, runner):
    data = workflow("reusable-pipeline.yml")
    validation = data["jobs"]["validation"]
    config = next(config for config in validation["strategy"]["matrix"]["config"]
                  if config["os"] == runner)
    tests = next(step for step in validation["steps"]
                 if step.get("uses") == "./.github/steps/run-tests")
    inputs = dict(tests["with"])
    inputs["package-args"] = inputs["package-args"].replace("${{ matrix.config.package_args }}", config["package_args"])
    inputs["target"] = inputs["target"].replace("${{ matrix.config.target }}", config["target"])
    inputs["build-release"] = str(data["on"]["workflow_call"]["inputs"]["build-release"]["default"]).lower()
    action = yaml.load((ROOT / ".github/steps/run-tests/action.yml").read_text(), Loader=yaml.BaseLoader)
    assert action["runs"]["steps"][0]["uses"] == "./.github/steps/check-architecture"
    script = next(step["run"] for step in action["runs"]["steps"]
                  if step.get("name") == "Run unit, integration, and doc tests")
    for name, value in inputs.items():
        script = script.replace("${{ inputs." + name + " }}", value)
    executable = tmp_path / "cargo"
    executable.write_text('#!/bin/sh\nprintf "%s\\n" "$@" > "$TEST_ARGUMENTS"\n')
    executable.chmod(0o755)
    output = tmp_path / "arguments"
    env = {**os.environ, "PATH": f"{tmp_path}:{os.environ['PATH']}", "TEST_ARGUMENTS": str(output)}
    subprocess.run(["bash", "-e", "-c", script], env=env, check=True, capture_output=True)
    exclusions = windows_excluded_packages() if runner == "windows-latest" else ()
    target = "x86_64-pc-windows-msvc" if runner == "windows-latest" else "x86_64-unknown-linux-gnu"
    assert output.read_text().splitlines() == [
        "test", "--locked", "--workspace",
        *(arg for name in exclusions for arg in ("--exclude", name)),
        "--target", target,
        "--all-features", "--release",
    ]


def test_platform_selections_cover_expected_workspace_members():
    metadata = subprocess.run(
        [
            "cargo", "metadata", "--format-version", "1",
            "--filter-platform", "x86_64-pc-windows-msvc",
            "--all-features", "--locked",
        ],
        cwd=ROOT, check=True, capture_output=True, text=True,
    )
    metadata = json.loads(metadata.stdout)
    workspace_ids = set(metadata["workspace_members"])
    packages_by_id = {package["id"]: package for package in metadata["packages"]}
    members = {packages_by_id[pkg_id]["name"] for pkg_id in workspace_ids}

    configs = workflow("reusable-pipeline.yml")["jobs"]["validation"]["strategy"]["matrix"]["config"]
    selected = {}
    for config in configs:
        args = shlex.split(config["package_args"])
        assert args[0] == "--workspace"
        assert all(args[index] == "--exclude" for index in range(1, len(args), 2))
        excluded = set(args[2::2])
        assert excluded <= members
        selected[config["os"]] = members - excluded

    assert selected["ubuntu-latest"] == members
    windows_selected = selected["windows-latest"]
    assert "tacon" in windows_selected
    assert windows_selected.isdisjoint(LINUX_ONLY_BOUNDARY_PACKAGES)

    # Every selected Windows package must keep its Windows workspace dependencies selected.
    for node in metadata["resolve"]["nodes"]:
        if node["id"] not in workspace_ids:
            continue
        source_name = packages_by_id[node["id"]]["name"]
        if source_name not in windows_selected:
            continue
        for dep in node.get("deps", []):
            if dep["pkg"] not in workspace_ids:
                continue
            target_name = packages_by_id[dep["pkg"]]["name"]
            assert target_name in windows_selected, (
                f"Windows package '{source_name}' depends on excluded workspace package '{target_name}'"
            )


def test_validation_actions_fail_closed_and_audit_committed_lockfile():
    supported = set(workflow("reusable-pipeline.yml")["on"]["workflow_call"]["inputs"])
    assert "include-outdated" not in supported
    assert "include-clippy-nursery" not in supported
    assert not (ROOT / ".github/steps/check-outdated").exists()

    audit_text = (ROOT / ".github/steps/security-audit/action.yml").read_text()
    assert "generate-lockfile" not in audit_text
    assert "cargo audit --file Cargo.lock" in audit_text

    unused_text = (ROOT / ".github/steps/check-unused-deps/action.yml").read_text()
    assert "cargo-machete" in unused_text
    assert "cargo machete" in unused_text

    for step_dir in ("run-clippy", "run-miri", "proto-compat"):
        action_text = (ROOT / ".github/steps" / step_dir / "action.yml").read_text()
        assert "::warning::" not in action_text


def test_workflow_callers_use_only_supported_inputs():
    supported = set(workflow("reusable-pipeline.yml")["on"]["workflow_call"]["inputs"])
    assert "rust-test-matrix" not in supported
    for name in ("ci.yml", "pullrequest_workflow.yml"):
        assert set(workflow(name)["jobs"]["pipeline"]["with"]) <= supported


def test_no_distribution_jobs_or_registry_permissions_remain():
    for name in ("ci.yml", "pullrequest_workflow.yml", "reusable-pipeline.yml"):
        data = workflow(name)
        assert "packages" not in data.get("permissions", {})
        for job in data["jobs"].values():
            assert "packages" not in job.get("permissions", {})
            for step in job.get("steps", []):
                if step.get("uses", "").startswith("./"):
                    assert (ROOT / step["uses"] / "action.yml").is_file()
        text = (ROOT / ".github/workflows" / name).read_text()
        for retired in ("release-assets", "product-registry", "container-image", "official-build", "softprops/action-gh-release"):
            assert retired not in text
    assert not (ROOT / ".github/products.json").exists()
    jobs = workflow("ci.yml")["jobs"]
    assert {name for name, job in jobs.items() if job.get("permissions", {}).get("contents") == "write"} == {"prepare-release", "release"}
    assert workflow("pullrequest_workflow.yml")["permissions"]["contents"] == "read"
    required = workflow("reusable-pipeline.yml")["permissions"]
    for name in ("ci.yml", "pullrequest_workflow.yml"):
        granted = workflow(name)["jobs"]["pipeline"]["permissions"]
        for permission, level in required.items():
            assert granted.get(permission) in (level, "write")


def test_yaml_files_have_no_duplicate_keys():
    class UniqueLoader(yaml.BaseLoader):
        pass

    def mapping(loader, node):
        keys = [loader.construct_object(key) for key, _ in node.value]
        assert len(keys) == len(set(keys)), f"Duplicate YAML keys: {keys}"
        return dict(loader.construct_pairs(node))

    UniqueLoader.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, mapping)
    paths = list((ROOT / ".github/workflows").glob("*.yml"))
    paths += list((ROOT / ".github/steps").glob("*/action.yml"))
    for path in paths:
        yaml.load(path.read_text(), Loader=UniqueLoader)


def test_armhf_execution_is_a_required_unconditional_gate():
    jobs = workflow("reusable-pipeline.yml")["jobs"]
    armhf = jobs["armhf"]
    assert "if" not in armhf
    assert armhf.get("continue-on-error", "false") == "false"
    assert 60 <= int(armhf["timeout-minutes"]) <= 120
    assert "armhf" in jobs["ci-success"]["needs"]
    required = next(step for step in jobs["ci-success"]["steps"]
                    if step.get("name") == "Require executed ARMhf coverage")
    assert required["if"] == "needs.armhf.result != 'success'"
    assert required["run"] == "exit 1"
    build = next(step for step in armhf["steps"]
                 if step.get("name") == "Build and execute ARMhf coverage")
    assert "--no-cache-filter verify" in build["run"]
    assert ".github/steps/armhf/Dockerfile" in build["run"]
    for step in armhf["steps"]:
        assert step.get("continue-on-error", "false") == "false"


def test_pull_request_validation_targets_main_without_stack_allowlists():
    branches = workflow("pullrequest_workflow.yml")["on"]["pull_request"]["branches"]
    assert branches == ["main"]


def test_testkit_is_marked_internal_test_only_while_revocation_remains_released():
    testkit = tomllib.loads((ROOT / "libraries/tacacsrs_testkit/Cargo.toml").read_text())
    assert testkit["package"]["publish"] is False
    assert testkit["package"]["metadata"]["release"]["internal_test_only"] is True

    revocation = tomllib.loads((ROOT / "libraries/tacacsrs_revocation/Cargo.toml").read_text())
    assert revocation["package"]["publish"] is False
    assert not revocation["package"].get("metadata", {}).get("release", {}).get("internal_test_only", False)


def test_armhf_helper_builds_and_executes_the_affected_packages():
    helper = (ROOT / ".github/steps/armhf/verify.sh").read_text()
    assert "find Cargo.toml Cargo.lock .cargo libraries executables tests/e2e lde .github/steps/armhf" in helper
    assert "cargo build --locked --release --bins" in helper
    assert "cargo test --locked" in helper
    assert "--no-run" not in helper
    for package in ("tacacsrs-agentd", "tacacsrs-agent-health", "tacon",
                    "tacacsrs-logging", "tacacsrs-networking", "tacacsrs-revocation", "tacacsrs-config", "tacacsrs-agent",
                    "tacacsrs-lifecycle", "tacacsrs-composition",
                    "tacacsrs-sonic", "tacacsrs-kubesonic", "tacacsrs-provider",
                    "tacacsrs-ipc", "tacacsrs-agent-ipc-emulator", "tacacsrs-testkit"):
        assert f"-p {package} " in helper
    for check in ("ELF32", "Machine: +ARM", "hard-float ABI", '"${binary}" --help'):
        assert check in helper
    assert "python3 -m pytest -p no:cacheprovider -v tests/e2e --bin-dir /evidence" in helper
    dockerfile = (ROOT / ".github/steps/armhf/Dockerfile").read_text()
    assert "CARGO_BUILD_TARGET=armv7-unknown-linux-gnueabihf" in dockerfile
    assert "PROTOC=/usr/bin/protoc" in dockerfile
    assert "libssl-dev:armhf" in dockerfile
    assert 'RUNNER="qemu-arm -L /"' in dockerfile
    assert "COPY lde/labs lde/labs" in dockerfile
    assert "test_protoc.py" in helper
    context = (ROOT / ".dockerignore").read_text()
    for included in ("libraries/*/tests/**", "executables/*/tests/**",
                     "tests/e2e/**",
                     "lde/labs/runner/policies.py",
                     "lde/labs/runner/rates.py",
                     "lde/labs/runner/reporting.py",
                     "lde/labs/runner/comparison.html",
                     "lde/labs/topologies/multi-region/chaos/chaos.py",
                     "lde/labs/topologies/multi-region/chaos/proxies.json",
                     "lde/containers/config/certificates/**",
                     "libraries/tacacsrs_agent_ipc_emulator/examples/policy.rego",
                     "libraries/tacacsrs_agent_ipc_emulator/examples/policy_data.json"):
        assert f"!{included}" in context

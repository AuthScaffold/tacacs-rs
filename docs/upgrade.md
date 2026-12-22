# Upgrade and release

This chapter explains how TACACS-rs versions its source releases and how you move a deployment from one release to another. TACACS-rs releases contain source only, so an upgrade means that you build the new release, install the binaries, and restart the services that use them. The first section describes the upgrade of a running deployment. The [source release validation](#source-release-validation) section describes how CI produces and verifies each release.

TACACS-rs uses two version schemes. The managed executables `tacon`, `tacacsrs-agentd`, and `tacacsrs-agent-health` share one calendar version of the form `YYYY.MMDD.BUILD`, and the repository tag for a release is `tacacs-rs-YYYY.MMDD.BUILD`. Managed libraries receive semantic versions, with tags of the form `<crate>-vX.Y.Z`. CI computes the versions from the existing tags and bumps a library version when the library or one of its workspace dependencies changes. Manifests on `main` keep the placeholder version `0.0.0-dev`, so a binary built from `main` reports `0.0.0-dev`. CI writes the real versions into a generated source commit on the append-only `release` branch, and the release tags point to these commits. Each generated commit records the `main` commit that it came from. [Version names](#version-names) gives the complete naming rules.

## Upgrading a deployment

An upgrade replaces the executables on a host with binaries built from a newer release tag. The procedure is a build, an install, a restart, and a health check. The project does not state a compatibility guarantee between releases. Before you upgrade, read the documentation of the new release for changes that affect your configuration.

### Pick a release

Pick a `tacacs-rs-YYYY.MMDD.BUILD` tag. The GitHub Release with the title `TACACS-RS YYYY.MMDD.BUILD` lists the version of every workspace crate in that release and links to the source commit and the validation run. Build all executables of a host from the same tag, because `tacon`, `tacacsrs-agentd`, and `tacacsrs-agent-health` share one version and one IPC contract. [Installation](install.md#getting-the-source) shows how to check out and build a tag.

### Changes that need attention

The chapters document behavior changes next to the behavior that changed. Compare the documentation of your current release with the documentation of the new release. Changes of the following kinds were introduced in this way, and each one can make an older configuration or certificate fail after an upgrade:

- The runtime policy file must contain a `tacacsrs:runtime-policy` resource. A bare `{}` is no longer accepted. Read [runtime policy](agent.md#runtime-policy).
- Remove the old per-operation `max-in-flight-requests`, SONiC `max_in_flight_requests` or KubeSONiC `TACACSD_POLICY_<OP>_MAX_IN_FLIGHT_REQUESTS` before upgrading. A concurrency cap has no direct conversion to a scheduling weight. Use [the scheduler migration procedure](#migrate-the-upstream-scheduler) to choose separate controls for waiting, fairness, and outstanding packets.
- TLS servers without an explicit port use port 300 instead of the previous CLI default of 49. On SONiC, the omitted TLS port changed from 449 to 300. Read [TLS client certificates and keys](agent.md#tls-client-certificates-and-keys) and [SONiC TLS credentials and transport selection](sonic.md#tls-credentials-and-transport-selection).
- Certificate TLS requires a DNS or IP subject alternative name (SAN) that matches the server. Certificates that only had a matching common name (CN) now fail. Read [certificate peer identity](configuration.md#certificate-peer-identity).
- Listener endpoint paths must be absolute. Relative paths that the IPC parser accepted before are no longer valid. Read [canonical listener resource](agent.md#canonical-listener-resource).
- The raw proxy uses an explicit credential source instead of the previous implicit local-row override and missing-secret fallback. Read [raw TACACS+ proxy](agent.md#raw-tacacs-proxy).

To find problems before the restart, run the new `tacacsrs-agentd` with a copy of your configuration and runtime policy on a test host, and check its health. [Configuration](configuration.md) describes the validation rules.

### Migrate the upstream scheduler

Older policies used one per-operation concurrency limit to constrain active work. The current scheduler separates the number of requests that may wait, the relative service share of each operation, and the number of unanswered packets allowed on each socket. Copying an old concurrency value into `weight` would change priority without preserving the old ceiling.

1. Save the previous server definitions, policy, and executable versions together. Record the current request mix, completion rate, latency, and connection count so you can compare the same workload after the change.
2. Remove `max-in-flight-requests` from each operation container. For KubeSONiC, remove the corresponding `TACACSD_POLICY_<OP>_MAX_IN_FLIGHT_REQUESTS` variables, where `<OP>` is `AUTHENTICATION`, `AUTHORIZATION`, or `ACCOUNTING`.
3. Select a `weight` and `max-queued-requests` for each operation. The default weights are `4:2:1` in the order above. The default waiting limit is now 256 per operation, shared by normal requests and retries. Set an explicit limit if the deployment relies on a smaller waiting room. KubeSONiC uses the `WEIGHT` and `MAX_QUEUED_REQUESTS` suffixes.
4. Check the upstream server settings separately. `tacacsrs:max-connections` defaults to four pooled sockets and `tacacsrs:max-in-flight-per-connection` to 56 unanswered packets per socket. Check for other entries sharing the same destination cap. In KubeSONiC, use [the upstream environment settings](kubesonic.md).
5. If you used a development build with combined presets, replace explicit presets before loading the configuration. The table shows the equivalent ranking and window policies. Omitted settings retain the default behavior.

| Former `tacacsrs:congestion-control` | `tacacsrs:connection-selection` | `tacacsrs:congestion-control` |
| --- | --- | --- |
| `adaptive` | `latency-preferred` | `active-probing` |
| `least-outstanding` | `least-outstanding` | `passive` |
| `fixed` | `latency-preferred` | `fixed` |

Before rollout, exercise both a burst and a failed server on a test host. Verify the applied values, queue drain, use of the backup, and recovery of the preferred route using [scheduler diagnostics](scheduling/operations.md#reading-the-diagnostics). Backup traffic alone no longer indicates a failed primary.

Update monitoring before switching production traffic. A logical client request can produce multiple upstream attempts, and an abandoned packet can remain outstanding after its caller exits. Compare counter deltas only within a common epoch. If you roll back, restore the matching policy and server schema as well as the binaries.

### Upgrade a systemd host

On a host that runs `tacacsrs-agentd` as a systemd service, as in [systemd service](agent.md#systemd-service) or [install the systemd unit](sonic.md#install-the-systemd-unit), use this procedure:

1. Build the release binaries from the new tag, as [installation](install.md#building) describes.
2. Update the configuration and runtime policy files if the new release requires it.
3. Copy the new binaries over the installed binaries, for example `/usr/local/bin/tacacsrs-agentd` or the path that your unit file uses in `ExecStart`.
4. Restart the service with `sudo systemctl restart tacacsrs-agentd.service`.
5. Check readiness with `tacacsrs-agent-health --check readiness`. The command exits with status 0 when the agent is ready.

During the restart, the agent marks all health names as `NOT_SERVING` before its listeners stop accepting work, and the stop waits at most for the `shutdown-timeout-seconds` of the runtime policy. Local clients cannot reach the agent until the new process binds its listeners. With `Type=notify`, systemd reports the service as started when the listeners are bound, which is before readiness. Readiness also requires an applied configuration, at least one eligible upstream, and, if the upstream watchdog is enabled, a successful probe. An unavailable configuration source does not stop the agent: the agent starts, reports that it is not ready, and retries. Read [health and probes](agent.md#health-and-probes), [host integration](agent.md#host-integration), and [retirement and shutdown](agent.md#retirement-and-shutdown).

### Upgrade SONiC and container deployments

For a container deployment, build a new image from the new tag with `make -C containers/tacacsrs-agentd build`, then replace the running container. TACACS-rs does not publish product images, and the local `dev` image tag does not identify a source revision, so record the release tag that you built. The example `containers/compose.yml` uses `tacacsrs-agent-health --check readiness` as the container health check. Read [running as a Docker container](sonic.md#running-as-a-docker-container) and [container images](install.md#container-images).

For a native SONiC installation, build the binaries for the switch as [building for SONiC](sonic.md#building-for-sonic) describes, install them, and restart the unit as in the systemd procedure.

### Roll back

To roll back, build the previous release tag, install its binaries, and restart the services in the same way. If you changed the configuration or runtime policy for the new release, restore the previous files too, because an older release can reject a format that only the newer release accepts. Check readiness again after the rollback. For local clients that you moved to the raw proxy, [rollback](legacy-clients.md#rollback) describes how to point them back to their previous servers.

## Source release validation

TACACS-RS releases contain versioned source. CI does not publish binaries, archive SBOMs, debug symbols, checksums, or product container images. GitHub supplies source ZIP and TAR downloads for each release tag. Consumers such as SONiC build the components they need.

### Release sequence

Main-branch CI owns validation and publication in one workflow:

1. Apply the no-release policy.
2. Recover an interrupted publication for the same source, or compute versions from existing tags.
3. Hydrate the selected Cargo manifests and `Cargo.lock`.
4. Create a GitHub-signed commit object without changing branches or tags.
5. Require GitHub to report a verified signature.
6. Run the validation pipeline against that exact commit SHA.
7. Verify the candidate again.
8. Atomically advance `release` and create the intended tags.
9. Create the source-only GitHub Release.

The first generated commit has the source commit as its parent. Later commits have two parents: the previous release head first, then the source commit. The tree comes from the current source with hydrated versions, not a merge of old release files. The release branch retains its history and never merges into `main`.

New main pushes cancel older release runs instead of queuing another release. Checks within the latest run can still run in parallel. Manual and scheduled validation use a separate concurrency group, so they cannot cancel a release run. Cancellation does not undo refs that an earlier run already published.

### Automatic source downloads

The workflow starts on `main`, but the release does not use that triggering commit as its tag target. CI first creates and validates the signed hydrated commit object. The final publication step then atomically advances `release` and creates tags at that hydrated SHA. Only after this push succeeds does it create the GitHub Release for the existing tag.

GitHub generates the automatic **Source code (zip)** and **Source code (tar.gz)** downloads from the tag's commit. These downloads therefore contain the hydrated manifests and `Cargo.lock`. The workflow does not create or upload an additional source archive. The `source` input identifies the triggering commit for provenance validation. The `candidate` input identifies the hydrated commit to publish.

See [GitHub's release documentation](https://docs.github.com/en/repositories/releasing-projects-on-github/about-releases) for the automatic archive behavior.

### Version names

Library tags retain the form `<crate>-vX.Y.Z`. Repository tags use `tacacs-rs-YYYY.MMDD.BUILD`. GitHub Release titles use `TACACS-RS YYYY.MMDD.BUILD`. Historical `tacon-*` tags remain valid CalVer baselines. The same-day build counter includes both tag namespaces.

The `tacon`, `tacacsrs-agentd`, and `tacacsrs-agent-health` packages share the executable CalVer. The release description lists every workspace crate version from the hydrated source. Unchanged and experimental crates appear too. An unmanaged experimental executable can retain `0.0.0-dev`. The release description also links to the source commit, hydrated commit, and validation run.

### Candidate verification

The [source-release helper](../.github/steps/source-release/README.md) requires more than a commit subject or marker. It compares the complete candidate tree against deterministic hydration of the recorded source. It also verifies the parent order, version map, release metadata, and GitHub signature status. An unsigned commit or inconsistent tree stops publication. The workflow separately requires successful validation of the candidate SHA. A verified signature does not certify the test results.

The workflow uses the Git Database REST API with `GITHUB_TOKEN`. It does not require a PAT, a private signing key, or another commit action. It omits explicit author and committer fields so GitHub can sign the bot commit. An API or signature error has no unsigned fallback.

### Required validation

The reusable pipeline retains:

- AMD64 Linux builds and executed tests.
- ARMhf builds, executed QEMU tests, ABI validation, and startup checks.
- Windows direct-mode and portable-library tests.
- The minimum Rust version and default-feature compilation checks.
- Formatting, Clippy, documentation, coverage, and architecture guards.
- Dependency audit, unused dependency checks, and automation tests.
- Protobuf compatibility, pinned YANG validation, Miri, and fuzz smoke tests.

Required jobs cannot fail, cancel, or unexpectedly skip. CI diagnostic artifacts remain separate from release downloads. Local product-container recipes and development containers remain available.

Linux and Windows each use one platform validation job. Hydration precedes linting, documentation, default-feature checks, and tests in that same checkout. The jobs own their metadata reports and toolchain caches. There is no separate cache-warming or product-build job.

Unit and integration tests compile their required binaries. Independent `cargo check` commands retain default-feature coverage without another full product build. The Linux validation job selects the complete workspace with all features, including experimental members, and runs unit, integration, documentation, and black-box end-to-end (`pytest -v tests/e2e`) tests. Windows also selects the workspace, excludes the eleven Linux-only packages, and tests `tacon` together with all ten portable libraries (`tacacsrs-composition`, `tacacsrs-config`, `tacacsrs-credential-resolution`, `tacacsrs-lifecycle`, `tacacsrs-networking`, `tacacsrs-protocol`, `tacacsrs-provider`, `tacacsrs-revocation`, `tacacsrs-secrets`, and `tacacsrs-testkit`). The platform selection also applies to linting, documentation, and unused-dependency checks. There is no separate job that repeats these tests for individual crate groups. Architecture validation continues to enforce the dependency boundaries. ARMhf, minimum-version, and automation checks also hydrate before validation. An already hydrated candidate must remain unchanged by the hydration action. Unit tests use `--locked` to reject an inconsistent prepared lockfile.

### Nonpublishing paths

PRs compute prerelease versions for their local build validation. Scheduled runs validate the source without release version computation. A push without a version change does not force a release.

To suppress publication, use a `[norelease]`, `[no-release]`, or `[skip-release]` head-commit marker. Matching pull request labels also suppress publication. CI still computes versions and tests the hydrated validation worktrees. It does not create a remote candidate, move `release`, create tags, or create a GitHub Release.

### Manual signed rehearsal

Run a manual rehearsal against the selected branch:

```bash
gh workflow run ci.yml --ref main
```

This mode creates a signed commit object and runs the retained pipeline against its exact SHA. It never runs the publication job, even when the version computation finds new tags. The rehearsal uses patch-only version computation instead of public-API classification. Production releases retain the normal API classification. A candidate with no new tags remains valid for validation, but the publication helper rejects it. PRs and scheduled runs do not gain write permissions.

### Retry and conflict behavior

The generated commit records `Source-Commit`, `Versions`, and a versioned `Release-Plan` JSON trailer. Recovery reads this plan before fresh version computation. It revalidates the recovered candidate and runs CI against its SHA again. It does not allocate another version for an interrupted GitHub Release operation.

The final atomic push uses a lease for the captured release head. The candidate contains that head as its first parent. The lease rejects concurrent changes, including creation of the first release branch. Existing tags must all point to the candidate. A partial tag set, conflicting tag, or changed release head stops publication. Automation never replaces release tags or rewrites release history.

Git ref publication and GitHub Release creation are separate operations. If page creation fails, rerun the same workflow run. Recovery retains the existing refs and completes the page. An existing page must identify the same candidate and contain no uploaded assets. Investigate conflicting refs instead of deleting tags to force a retry.

### Local automation tests

```bash
python3 -m pip install -r .github/steps/inject-versions/requirements.txt
PYTHONDONTWRITEBYTECODE=1 python3 -m pytest -p no:cacheprovider \
  .github/steps/cargo-metadata .github/steps/check-architecture \
  .github/steps/compute-versions .github/steps/inject-versions \
  .github/steps/source-release
actionlint
```

The source-release tests use temporary Git repositories and mocked API responses. They exercise hydration, atomic refs, conflict rejection, and retry behavior without real publication. These tests do not prove GitHub signing or hosted-runner behavior. Actual signing, checkout of the unreferenced candidate SHA, and platform validation require a GitHub Actions run.

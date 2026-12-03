# Session wrapper

`session-wrapper` is a per-session login wrapper that mediates command execution through TACACS+ authorization. It is launched once per SSH login (typically by `sshd` via `ForceCommand`). It forks the user's shell under a seccomp user-notification filter and asks the local `tacacsrs-agentd` daemon whether to allow each `execve`.

For module-level architecture and the wrapper's process lifecycle, see the crate-level [README](../executables/session_wrapper/README.md). [Testing](#testing) covers local smoke and integration tests. For deploying the binary to SONiC, see [Building for SONiC](sonic.md#building-for-sonic).

## Architecture

```text
┌─────────┐  PAM/login   ┌────────────────────┐    seccomp notif     ┌────────┐
│  sshd   │─────────────▶│  session-wrapper   │◀════════════════════▶│  bash  │
│         │  ForceCommand│   (supervisor in   │       fork+exec      │ (user  │
│         │              │      parent)       │─────────────────────▶│ shell) │
└─────────┘              └─────────┬──────────┘                      └────────┘
                                   │ gRPC over Unix socket
                                   ▼
                         ┌────────────────────┐    TACACS+ TCP/TLS   ┌────────┐
                         │  tacacsrs-agentd   │─────────────────────▶│ TACACS+│
                         │  (long-running)    │                      │ server │
                         └────────────────────┘                      └────────┘
```

Key properties:

- The supervisor lives in the **parent** process. The user's shell runs in the **child**, after privilege drop, with the seccomp filter already installed.
- The seccomp filter is **inherited across `fork`/`clone`** and **preserved across `exec`**. As a result, nested shells, subshells, pipelines, background jobs, and shell scripts in the wrapped session all hit the same supervisor without any re-installation.
- The supervisor keeps processing notifications until the wrapped session is **drained** — that is, until the initial shell *and* every reparented descendant have exited. It does not stop when the first shell PID exits.

## SSH integration

`session-wrapper` is invoked by `sshd` after a successful authentication. There are two supported integration modes. Pick whichever fits your platform.

### Option 1: `sshd_config` `ForceCommand` (recommended)

Add a `Match` block to `/etc/ssh/sshd_config` so users in a designated group are forced through the wrapper regardless of which command they request:

`ForceCommand` takes a single command string and does not expand the SSH environment automatically. The cleanest pattern is a tiny shim script:

```text
Match Group tacacs-authorized
    ForceCommand /usr/local/sbin/tacacs-forcecommand
```

```bash
#!/bin/sh
# /usr/local/sbin/tacacs-forcecommand
#
# Invoked by sshd as the matched user, with $USER, $SSH_TTY, $SSH_CONNECTION,
# and (for non-interactive sessions) $SSH_ORIGINAL_COMMAND already in the
# environment. We translate those into session-wrapper flags and exec.
exec /usr/local/bin/session-wrapper \
    --user "$USER" \
    --user-uid "$(id -u)" \
    --user-gid "$(id -g)" \
    --service-endpoint /run/tacacs/tacacs.sock \
    --fail-policy closed \
    --port "${SSH_TTY:-ssh}" \
    --rem-addr "${SSH_CONNECTION%% *}" \
    -- /bin/bash ${SSH_ORIGINAL_COMMAND:+-c "$SSH_ORIGINAL_COMMAND"}
```

The shim must be `0755` and owned by `root:root`. `sshd` runs `ForceCommand` with `/bin/sh -c`, so any single command string works directly, but a shim is easier to maintain than a long inline command.

#### Why `ForceCommand`?

`ForceCommand` runs *unconditionally* for matched logins, even when the SSH client requests a specific command (`ssh user@host -- whoami`). The `SSH_ORIGINAL_COMMAND` environment variable exposes the original command to the forced command. The wrapper's seccomp filter still mediates everything the user shell tries to exec.

### Option 2: login shell via `/etc/passwd` or NSS

For platforms where modifying `sshd_config` is impractical, set `session-wrapper` as the user's login shell. There are two common patterns:

1. **Direct `/etc/passwd` entry** — set the shell field to a small wrapper script that exec's `session-wrapper` with the right arguments:

   ```
   tacuser:x:1100:100:TACACS user:/home/tacuser:/usr/local/sbin/tacacs-login
   ```

   ```bash
   #!/bin/sh
   # /usr/local/sbin/tacacs-login
   exec /usr/local/bin/session-wrapper \
       --user "$USER" \
       --user-uid "$(id -u)" \
       --user-gid "$(id -g)" \
       --service-endpoint /run/tacacs/tacacs.sock \
       --fail-policy closed \
       --port "${SSH_TTY:-login}" \
       --rem-addr "${SSH_CONNECTION%% *}" \
       -- /bin/bash -l "$@"
   ```

   The wrapper script must be listed in `/etc/shells` and have mode `0755`.

2. **NSS-provided shell** — when users come from `libnss-tacplus` or a similar NSS module, configure it to return the wrapper script path. The mechanics are NSS-module specific. The wrapper script itself is identical to the one above.

Compared to `ForceCommand`, the login-shell pattern relies on the user not being able to bypass their shell. For example, `ssh -t user@host /bin/bash` skips it. Use `ForceCommand` whenever possible.

### SSH environment variables

`sshd` exposes connection metadata as environment variables that map directly to TACACS+ context fields:

| SSH variable        | Format                                  | Wrapper flag |
|---------------------|-----------------------------------------|--------------|
| `SSH_CONNECTION`    | `<client_ip> <client_port> <server_ip> <server_port>` | `--rem-addr` (first field) |
| `SSH_CLIENT`        | `<client_ip> <client_port> <server_port>` (legacy) | `--rem-addr` (first field) |
| `SSH_TTY`           | `/dev/pts/N` when a tty is allocated    | `--port`     |
| `SSH_ORIGINAL_COMMAND` | command requested under `ForceCommand` | (logged via accounting) |

Recommended extraction:

```bash
REM_ADDR="${SSH_CONNECTION%% *}"   # first whitespace-delimited field
PORT="${SSH_TTY:-ssh}"             # fall back to "ssh" for non-tty sessions
```

Pass these to `--rem-addr` and `--port` in your `ForceCommand` or login-shell wrapper.

## CLI reference

```text
session-wrapper [OPTIONS] -- COMMAND [ARGS]...
```

| Option                          | Default              | Purpose |
|---------------------------------|----------------------|---------|
| `--user <NAME>`                 | *(required)*         | Target username for TACACS+ accounting context |
| `--user-uid <UID>`              | *(required)*         | UID to drop to before exec |
| `--user-gid <GID>`              | *(required)*         | Primary GID to drop to before exec |
| `--service-endpoint <PATH>`     | `/run/tacacs/tacacs.sock`   | Unix domain socket (or `host:port`) for `tacacsrs-agentd` IPC |
| `--fail-policy <closed\|open>`  | `closed`             | What to do when IPC is unreachable |
| `--authorization-timeout-ms <N>`| `5000`               | Per-request authorization timeout (ms) |
| `--privilege-level <0..=15>`    | `1`                  | Current TACACS+ privilege level |
| `--allowlist <FILE>`            | *(none)*             | Extra exec allowlist file (built-ins always active) |
| `--port <STR>`                  | *(none)*             | TACACS+ port context, typically `$SSH_TTY` |
| `--rem-addr <STR>`              | *(none)*             | TACACS+ remote address context, typically the first field of `$SSH_CONNECTION` |
| `-v` / `-vv` / `-vvv` / `-vvvv` | `0`                  | Increase log verbosity |
| `COMMAND [ARGS]...`             | *(required)*         | Program execed in the child after privilege drop |

Run `session-wrapper --help` for the authoritative list (it is generated from `clap` annotations and tracks the source).

## Configuration examples

### Fail-closed (production default)

If the local agent or the upstream TACACS+ server is unreachable, deny the session. This is the safe default for managed network devices.

```bash
session-wrapper \
    --user alice --user-uid 1100 --user-gid 100 \
    --service-endpoint /run/tacacs/tacacs.sock \
    --fail-policy closed \
    --authorization-timeout-ms 3000 \
    -- /bin/bash
```

### Fail-open (lab / bring-up only)

If authorization is unavailable, allow the session. Use this mode only for bring-up, lab tests, or break-glass roles where lockout is worse than unaudited access.

```bash
session-wrapper \
    --user alice --user-uid 1100 --user-gid 100 \
    --fail-policy open \
    -- /bin/bash
```

### Allowlist for high-frequency built-ins

Authorization round-trips on every `execve` are expensive for shells that fork frequently (prompt rendering, completion, pipelines). The wrapper ships a built-in allowlist for shell infrastructure (`/bin/bash`, `/bin/sh`, `/usr/bin/env`, `/usr/bin/id`, …). Add site-specific tools by file:

```text
# /etc/session-wrapper.allow
# One absolute path per line; '#' comments and blank lines are ignored.
/usr/local/bin/show-version
/usr/local/bin/show-interfaces
/opt/vendor/diag
```

```bash
session-wrapper \
    --user alice --user-uid 1100 --user-gid 100 \
    --allowlist /etc/session-wrapper.allow \
    -- /bin/bash
```

Allowlist entries match the resolved exec path. They bypass the IPC round-trip entirely, so they are not visible in TACACS+ accounting — keep the list to genuinely uninteresting helpers.

## Security considerations

### TOCTOU (time-of-check / time-of-use)

When a notification fires, the supervisor reads the target process's argv from `/proc/[pid]/mem` while the notifying thread is held at the syscall boundary. That does **not** make the process address space immutable. Another thread in the same process can still rewrite the exec path after the supervisor reads it and before the kernel resumes the syscall. `check_notification_valid()` only reports that the notification is still pending, for example because the target process was not killed or reaped mid-read. It does not prove that argv memory is unchanged.

This TOCTOU window is inherent to seccomp user notifications and cannot be completely eliminated inside the seccomp authorization path. Practical mitigations can reduce exploitability, such as denying `userfaultfd` and `process_vm_writev`. Complete protection requires a kernel-enforced execution boundary, such as Landlock, AppArmor, SELinux, or an equivalent LSM policy.

### `ptrace` is blocked

`ptrace(2)` is forced to fail with `EPERM` inside the wrapped session. This prevents a debugger inside the session from rewriting another process's argv between notify and exec, attaching to the supervisor, or detaching the seccomp filter. Tools that legitimately need `ptrace` (`gdb`, `strace`) will not work inside the wrapped shell — that is intentional.

### Privilege drop

The wrapper expects to be started as `root` (so it can `setgid`/`setuid` to the target user) and drops to `--user-uid` / `--user-gid` in the **child** before `execve`. The supervisor parent retains its original privileges only long enough to receive the seccomp listener fd. It then services notifications without any need to be root for the wrapped session itself.

If the wrapper is started as a non-root user that already matches `--user-uid`, the drop is a no-op. This is the expected configuration when launched from a PAM session that already changed identity.

### Descendant coverage

The seccomp filter is installed once, in the child, before its first `execve`. It is **inherited across `fork`/`clone` and preserved across `exec`**, so:

- Subshells, pipelines, and background jobs are mediated.
- Nested `bash`, `sh -c "…"`, and shell scripts are mediated.
- A long-lived background job that outlives the user's interactive shell is still mediated for its remaining `execve`s.

The parent registers itself as a **child subreaper** (`prctl(PR_SET_CHILD_SUBREAPER)`), so descendants whose original parent exits are reparented back to the wrapper. The supervisor keeps the notification fd open and continues to service notifications until it reaps the entire subtree. It does not stop just because the initial shell PID exits.

### IPC trust boundary

The wrapper only authenticates the IPC endpoint via filesystem permissions on the Unix domain socket (or network ACLs for TCP endpoints). The socket permissions must prevent untrusted users from connecting. Mode `0660` is suitable when the owning group includes the wrapper's UID. Do not point `--service-endpoint` at a user-writable path.

## Troubleshooting

### "child setup failed: …" on the first command

The child reports setup errors back to the parent over the control socket before exec. Look at the message text:

- **`execv …: No such file or directory`** — the wrapped command does not exist on the target. Make sure that the absolute path passed after `--` is correct.
- **`setgid` / `setuid` failure** — the wrapper was not started with enough privilege to drop to the requested UID/GID. Run as root, or have PAM hand the wrapper an already-correct identity and pass matching `--user-uid` / `--user-gid`.
- **`prctl(PR_SET_NO_NEW_PRIVS)` failure** — the kernel is older than 3.5 or the process already has restrictive flags. The wrapper requires `NO_NEW_PRIVS` to install an unprivileged seccomp filter.

### Session hangs immediately after login

The supervisor likely failed to start. Possible causes:

- `tacacsrs-agentd` is not running. Make sure that the socket exists (`ls -l /run/tacacs/tacacs.sock`) and the daemon is listening.
- The wrapper does not have permission to connect to the socket. Make sure that the socket's mode and the wrapped user's group membership allow the connection.
- A `--fail-policy closed` deployment combined with an unreachable agent hangs only briefly. Then the session is denied with a clear error in the wrapper's log. If you see an indefinite hang instead, increase verbosity with `-vv` and re-run.

### Session does not exit after the user logs out

The wrapper waits for the **entire** wrapped subtree, not just the interactive shell. Common causes:

- A background job (`some-tool &` or `nohup …`) is still running and still inherits the seccomp filter. Send SIGTERM/SIGKILL to that PID. Alternatively, have the user run `disown -h` and detach with `nohup … </dev/null >/dev/null 2>&1 &` before logging out, so the descendant is fully detached.
- A shell function or trap kept a subshell alive. Inspect `ps --ppid <wrapper_pid>` and the wider subtree (`pstree -p <wrapper_pid>`).
- A daemonized process forgot to `setsid` and is still parented to the subreaper. Either fix the daemon or kill the orphan.

This is by design. If supervision stops while a descendant is still alive, an authorization gap appears. If you need to forcibly tear down the wrapped session, signal the wrapper PID — it will propagate signals and reap descendants.

### Built-in commands cause unexpected denies

Built-in shell commands (`cd`, `echo` when implemented in the shell, `if`, `for`, …) do not call `execve` and are never seen by the wrapper. If the wrapper denies `/bin/echo` while `echo` still works, the user invokes the external binary explicitly. Add it to the allowlist or to TACACS+ command authorization rules.

### Authorization round-trips are slow

Every `execve` outside the allowlist costs a TACACS+ round-trip. For prompt-heavy interactive shells this is visible as latency on each command. Mitigations, in order of preference:

1. Add high-frequency, harmless binaries to `--allowlist`.
2. Tune `--authorization-timeout-ms` down so failed servers are detected faster (only useful with multiple agentd upstreams configured).
3. Make sure that `tacacsrs-agentd` is configured with multiple upstream servers so failover does not stall.

### Run the demo scripts

The wrapper ships allow-all demos in `executables/session_wrapper/demo/` that exercise the lifecycle without needing TACACS+ infrastructure:

```bash
executables/session_wrapper/demo/allow-all-basic.sh
executables/session_wrapper/demo/allow-all-descendants.sh
executables/session_wrapper/demo/allow-all-interactive-bash.sh
```

If these demos pass but a real SSH login does not, the problem is in the SSH integration (`ForceCommand` arguments, login shell wrapper, environment variables) rather than in the wrapper itself.

## Testing

These local tests make sure that the Linux `session-wrapper` path works as expected. The real process mediation backend is Linux x86_64 only. Other platforms build the portable CLI, allowlist, deny-message, and authorization decision logic over a mock PAL backend. This backend returns an explicit unsupported-platform error instead of executing or mediating commands.

For architecture, CLI shape, and current implementation scope, see the [session-wrapper README](../executables/session_wrapper/README.md).

### Current scope

These checks focus on process lifecycle, seccomp user notification wiring, and child/descendant supervision. The smoke tests below use fail-open behavior or the allow-all demo scripts. This lets them validate the Linux mediation path without a running `tacacsrs-agentd` service or TACACS+ server. They do not prove an end-to-end TACACS+ authorization policy.

The trailing `COMMAND [ARGS]...` is the process that the wrapper runs under supervision. Smoke tests use small temporary scripts as the wrapped command.

### Demo scripts

Runnable allow-all demos live in `executables/session_wrapper/demo/`:

| Script | Purpose |
| ------ | ------- |
| `allow-all-basic.sh` | Builds `session-wrapper`, runs a short wrapped script, and makes sure that the wrapped process wrote a marker file |
| `allow-all-descendants.sh` | Runs a wrapped script that exits while a descendant continues |
| `allow-all-interactive-bash.sh` | Starts an interactive Bash session under the current allow-all supervisor for manual exploration |

Run them from anywhere inside a Linux x86_64 checkout:

```bash
executables/session_wrapper/demo/allow-all-basic.sh
executables/session_wrapper/demo/allow-all-descendants.sh
executables/session_wrapper/demo/allow-all-interactive-bash.sh
```

### Prerequisites

On Debian or Ubuntu, install the native Linux dependencies:

```bash
sudo apt-get update
sudo apt-get install -y build-essential libseccomp-dev
```

### Compile-time integration checks

Run these checks on Linux GNU x86-64:

```bash
cargo clippy -p session-wrapper --all-targets -- -D warnings
cargo test -p session-wrapper
```

These tests cover CLI parsing, seccomp policy generation, file descriptor passing, child setup status reporting, and socket close handling.

They do not prove that the wrapper can run a real child process. Thus, also run the smoke tests that follow.

### Smoke test: child starts and exits

This test makes sure that the parent completes the full startup path. It receives the notification fd, starts the temporary allow-all supervisor, releases the child, handles the child's initial `execve`, and exits when the child exits.

```bash
cargo build -p session-wrapper

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

cat >"$tmp/exit-zero" <<'EOF'
#!/bin/sh
printf 'ok\n' > "$SESSION_WRAPPER_SMOKE_MARKER"
EOF
chmod +x "$tmp/exit-zero"

SESSION_WRAPPER_SMOKE_MARKER="$tmp/marker" \
timeout 10s target/debug/session-wrapper \
  --user "$(id -un)" \
  --user-uid "$(id -u)" \
  --user-gid "$(id -g)" \
  --fail-policy open \
  -- "$tmp/exit-zero"

test "$(cat "$tmp/marker")" = "ok"
```

Expected result: the command exits successfully and the marker contains `ok`. A timeout usually means the supervisor is not responding to seccomp notifications or the child was not released.

### Smoke test: child setup failures are reported

This test makes sure that the child reports setup errors back to the parent instead of hanging or silently exiting.

```bash
cargo build -p session-wrapper

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

if timeout 10s target/debug/session-wrapper \
  --user "$(id -un)" \
  --user-uid "$(id -u)" \
  --user-gid "$(id -g)" \
  --fail-policy open \
  -- "$tmp/does-not-exist" 2>"$tmp/error"; then
  echo "expected session-wrapper to fail for a missing command" >&2
  exit 1
fi

grep -E 'child setup failed|execv' "$tmp/error"
```

Expected result: the command fails quickly and stderr includes the child setup or `execv` failure.

### Smoke test: descendant execution remains supervised

This test makes sure that seccomp inheritance and subreaper lifecycle tracking work. The initial child starts a background descendant and exits. The wrapper must stay alive until the descendant has run its own exec path and exited.

```bash
cargo build -p session-wrapper

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

cat >"$tmp/descendant" <<'EOF'
#!/bin/sh
(
  sleep 0.2
  /bin/sh -c 'printf "descendant-ok\n" > "$SESSION_WRAPPER_DESCENDANT_MARKER"'
) &
exit 0
EOF
chmod +x "$tmp/descendant"

SESSION_WRAPPER_DESCENDANT_MARKER="$tmp/descendant-marker" \
timeout 10s target/debug/session-wrapper \
  --user "$(id -un)" \
  --user-uid "$(id -u)" \
  --user-gid "$(id -g)" \
  --fail-policy open \
  -- "$tmp/descendant"

test "$(cat "$tmp/descendant-marker")" = "descendant-ok"
```

Expected result: the marker contains `descendant-ok`. A missing marker or timeout indicates the wrapper stopped supervising before descendants completed, or fork/exec notifications were not continued.

### Optional smoke test: privileged identity drop

When you need to make sure that the root-to-user path used by login integrations works, run this test. It requires `sudo`.

```bash
cargo build -p session-wrapper

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

cat >"$tmp/identity" <<'EOF'
#!/bin/sh
printf '%s:%s\n' "$(id -u)" "$(id -g)" > "$SESSION_WRAPPER_IDENTITY_MARKER"
EOF
chmod +x "$tmp/identity"

target_user=$(id -un)
target_uid=$(id -u)
target_gid=$(id -g)

sudo env SESSION_WRAPPER_IDENTITY_MARKER="$tmp/identity-marker" \
  target/debug/session-wrapper \
  --user "$target_user" \
  --user-uid "$target_uid" \
  --user-gid "$target_gid" \
  --fail-policy open \
  -- "$tmp/identity"

test "$(cat "$tmp/identity-marker")" = "$target_uid:$target_gid"
```

Expected result: the marker contains the target user's UID and primary GID, not `0:0`.

### Automation candidates

These smoke tests are good candidates for a Linux-only integration test job once the wrapper behavior stabilizes:

| Check | Requires root | Purpose |
| ----- | ------------- | ------- |
| Compile-time integration checks | No | Covers Rust code, seccomp policy construction, and fd passing |
| Child starts and exits | No | Validate notification fd handoff, ready synchronization, and child exec |
| Missing shell failure | No | Validate child-to-parent setup error reporting |
| Descendant execution | No | Validate inherited seccomp coverage and subreaper lifecycle handling |
| Privileged identity drop | Yes | Validate login-style root-to-user execution |

When real IPC authorization is wired in, keep these smoke tests. Replace the allow-all assumption with a test IPC service that records each authorization request and responds with the desired decision.

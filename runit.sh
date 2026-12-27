#!/usr/bin/env bash
set -euo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")"

usage() {
  cat <<'EOF'
Usage: ./runit.sh [OPTIONS]

Profile through the agent's raw loopback proxy, or directly against lab1.
Both modes use max 2 connections and 56 in-flight packets per connection.

  --mode MODE                  proxy (default) or direct
  --connection-selection MODE  latency-preferred or least-outstanding
                               (default: least-outstanding)
  --congestion-control MODE     active-probing, passive, or fixed
                               (default: passive)
  --max-session-rate RATE       Steady accounting sessions per second across all
                               three upstreams, with a one-second burst capacity.
                               Omit to use the agent's default (currently 512).
  --debug                       Use target/debug binaries. The default is
                               target/release; a debug agent is CPU-bound and
                               caps the proxy far below the upstream's rate.
  --single-upstream             Proxy mode only: configure the agent with lab1
                               (:5449) only, matching the direct-mode upstream.
  --worker-threads N            Proxy mode only: agent Tokio worker threads.
  -h, --help                    Show this help.
EOF
}

fail() {
  printf '%s\n' "$1" >&2
  exit 2
}

selection=least-outstanding
control=passive
rate=
mode=proxy
profile=release
single=false
workers=
while (($#)); do
  case "$1" in
    -h|--help) usage; exit 0 ;;
    --debug) profile=debug; shift ;;
    --single-upstream) single=true; shift ;;
    --mode|--connection-selection|--congestion-control|--max-session-rate|--worker-threads)
      [[ -n ${2:-} && $2 != --* ]] || fail "$1 requires a value"
      case "$1" in
        --mode) mode=$2 ;;
        --connection-selection) selection=$2 ;;
        --congestion-control) control=$2 ;;
        --max-session-rate) rate=$2 ;;
        --worker-threads) workers=$2 ;;
      esac
      shift 2
      ;;
    *) fail "Unknown option: $1 (see --help)" ;;
  esac
done

case "$mode" in
  proxy|direct) ;;
  *) fail "Invalid --mode: $mode (see --help)" ;;
esac
if [[ "$mode" == direct ]] && [[ -n "$rate" || -n "$workers" || "$single" == true ]]; then
  fail "--max-session-rate, --worker-threads, and --single-upstream apply only to --mode proxy"
fi
if [[ -n "$workers" && ! $workers =~ ^[1-9][0-9]{0,2}$ ]]; then
  fail "--worker-threads must be an integer from 1 to 999"
fi
bin_dir=./target/$profile
cargo_profile_flag=' --release'
[[ "$profile" == debug ]] && cargo_profile_flag=''

case "$selection" in
  latency-preferred|least-outstanding) ;;
  *) fail "Invalid --connection-selection: $selection (see --help)" ;;
esac
case "$control" in
  active-probing|passive|fixed) ;;
  *) fail "Invalid --congestion-control: $control (see --help)" ;;
esac
if [[ -n "$rate" ]] && { [[ ! $rate =~ ^[1-9][0-9]{0,9}$ ]] || ((rate > 4294967295)); }; then
  fail "--max-session-rate must be an integer from 1 to 4294967295"
fi

for bin in tacon tacacsrs-agentd tacacsrs-agent-health; do
  if [[ ! -x "$bin_dir/$bin" ]]; then
    printf 'Missing %s. Run: cargo build%s -p tacon -p tacacsrs-agentd -p tacacsrs-agent-health\n' \
      "$bin_dir/$bin" "$cargo_profile_flag" >&2
    exit 1
  fi
done

lab=$(mktemp -d)
agent_pid=
cleanup() {
  if [[ -n "$agent_pid" ]]; then
    kill "$agent_pid" 2>/dev/null || true
    wait "$agent_pid" 2>/dev/null || true
  fi
  rm -f -- "$lab"/{agent.json,client.json,batch.json,agent.log,agent.sock,agent.sock.lock,policy.json}
  rmdir -- "$lab"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

lab_ca=$(curl --noproxy '*' -fsS --max-time 5 http://127.0.0.1:8080/ca.crt |
  openssl x509 -outform DER | base64 -w0)

jq -n --arg ca "$lab_ca" --arg sel "$selection" --arg cc "$control" \
  --argjson single "$single" '
  {"ietf-system-tacacs-plus:tacacs-plus": {server:
    ([{name:"containers-tacplus-1",   port:5449},
      {name:"containers-tacplus-2-1", port:6449},
      {name:"containers-tacplus-3-1", port:7449}]
     | if $single then .[:1] else . end
     | map(. + {
         address: "127.0.0.1",
         "server-type": "accounting",
         "domain-name": "MyServer",
         "sni-enabled": true,
         "single-connection": true,
         "tacacsrs:max-connections": 2,
         "tacacsrs:max-in-flight-per-connection": 56,
         "tacacsrs:connection-selection": $sel,
         "tacacsrs:congestion-control": $cc,
         "server-authentication": {"ca-certs": {"inline-definition": {
           certificate: [{name:"lab-ca", "cert-data":$ca}]
         }}}
       }))}}' > "$lab/agent.json"

jq '.metadata.load_test.repetitions = 10000' \
  executables/tacon/examples/load_test_batch.json > "$lab/batch.json"

agent_args=()
if [[ -n "$workers" ]]; then
  agent_args+=(--worker-threads "$workers")
fi
policy_args=()
if [[ -n "$rate" ]]; then
  jq -n --argjson rate "$rate" '
    {"tacacsrs:runtime-policy": {
      "accounting": {"max-packets-per-second": $rate},
      "max-upstream-packets-per-second": $rate
    }}' > "$lab/policy.json"
  policy_args=(--runtime-policy "$lab/policy.json")
fi

tui=()
if [[ -t 0 && -t 1 ]]; then
  tui=(--tui)
fi
if [[ "$mode" == direct ]]; then
  "$bin_dir/tacon" --config "$lab/agent.json" batch \
    --profile 1,2,4,8,16,32,64 --profile-sweeps 2 "${tui[@]}" "$lab/batch.json"
  exit
fi

socket="$lab/agent.sock"
proxy_endpoint=127.0.0.1:9049
jq -n --arg sel "$selection" --arg cc "$control" '
  {"ietf-system-tacacs-plus:tacacs-plus": {server: [{
    name: "agent-loopback", address: "127.0.0.1", port: 9049,
    "server-type": "accounting", "single-connection": true,
    "tacacsrs:max-connections": 2,
    "tacacsrs:max-in-flight-per-connection": 56,
    "tacacsrs:connection-selection": $sel,
    "tacacsrs:congestion-control": $cc
  }]}}' > "$lab/client.json"
"$bin_dir/tacacsrs-agentd" --config "$lab/agent.json" "${policy_args[@]}" "${agent_args[@]}" \
  --host-integration none --listen-endpoint "$socket" \
  --service-mode both --proxy-endpoint "$proxy_endpoint" > "$lab/agent.log" 2>&1 &
agent_pid=$!

ready=false
for ((attempt = 0; attempt < 40; attempt++)); do
  if [[ -S "$socket" ]] && "$bin_dir/tacacsrs-agent-health" \
    --endpoint "$socket" --check readiness --timeout-seconds 1 >/dev/null 2>&1; then
    ready=true
    break
  fi
  kill -0 "$agent_pid" 2>/dev/null || break
  sleep 0.1
done
if [[ "$ready" != true ]]; then
  printf 'The temporary TACACS+ agent did not become ready.\n' >&2
  tail -n 25 "$lab/agent.log" >&2
  exit 1
fi

if "$bin_dir/tacon" --config "$lab/client.json" \
  --validation-relaxation allow-plain-tcp-without-shared-secret batch \
  --diagnostics-endpoint "$socket" \
  --profile 1,2,4,8,16,32,64 --profile-sweeps 2 "${tui[@]}" "$lab/batch.json"; then
  exit 0
else
  result=$?
  printf '\nProxy profiling failed. Recent agent log:\n' >&2
  tail -n 25 "$lab/agent.log" >&2
  exit "$result"
fi

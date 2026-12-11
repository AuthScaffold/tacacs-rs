#!/bin/bash
set -euo pipefail
stage="${1:?Pass the staging directory created by Set-SonicLdeAgent.ps1.}"
if [[ ! "$stage" =~ ^/data/lde-agent-[0-9a-f]{32}$ ]]; then
    echo 'Use the staging directory created by Set-SonicLdeAgent.ps1.' >&2
    exit 1
fi

cleanup() {
    rm -f "$stage/tacon" "$stage/tacacsrs-agentd" "$stage/lde.json" \
        "$stage/90-lde-yang.conf" "$stage/tacacsrs-agentd.service" "$stage/install.sh" \
        "$stage/server-1.json" "$stage/server-2.json" "$stage/server-3.json" "$stage/ipc-check.log"
    rmdir "$stage"
}
trap cleanup EXIT

sudo -n true
"$stage/tacon" --config "$stage/lde.json" dump-yang-config >/dev/null
python3 - "$stage" <<'PY'
import copy
import json
import pathlib
import sys

stage = pathlib.Path(sys.argv[1])
config = json.loads((stage / "lde.json").read_text())
for index, server in enumerate(config["ietf-system-tacacs-plus:tacacs-plus"]["server"], 1):
    candidate = copy.deepcopy(config)
    tacacs = candidate["ietf-system-tacacs-plus:tacacs-plus"]
    tacacs["server"] = [server]
    del tacacs["tacacsrs:certificate-revocation"]["cache-directory"]
    (stage / f"server-{index}.json").write_text(json.dumps(candidate))
PY
for server in 1 2 3; do
    timeout 20 "$stage/tacon" --config "$stage/server-$server.json" \
        authorization --authentication-context unauthenticated \
        --user testuser --port lde-setup --rem-addr 127.0.0.1 session
done

sudo install -d -m 0755 /usr/local/libexec /etc/tacacsrs /etc/systemd/system/tacacsrs-agentd.service.d
sudo install -d -m 0750 /var/cache/tacacsrs/crl
unit_files=$(systemctl list-unit-files --no-legend --no-pager tacacsrs-agentd.service)
if test -z "$unit_files"; then
    sudo install -m 0644 "$stage/tacacsrs-agentd.service" /etc/systemd/system/tacacsrs-agentd.service
fi
sudo install -m 0755 "$stage/tacacsrs-agentd" /usr/local/libexec/tacacsrs-agentd-lde.next
sudo mv /usr/local/libexec/tacacsrs-agentd-lde.next /usr/local/libexec/tacacsrs-agentd-lde
sudo install -m 0640 "$stage/lde.json" /etc/tacacsrs/lde.json.next
sudo mv /etc/tacacsrs/lde.json.next /etc/tacacsrs/lde.json
sudo install -m 0644 "$stage/90-lde-yang.conf" /etc/systemd/system/tacacsrs-agentd.service.d/90-lde-yang.conf
sudo systemctl daemon-reload
sudo systemctl enable tacacsrs-agentd.service
sudo systemctl restart tacacsrs-agentd.service
sudo systemctl is-active --quiet tacacsrs-agentd.service

ready=false
for attempt in $(seq 1 10); do
    if timeout 20 "$stage/tacon" --service-endpoint /run/tacacs/tacacs.sock \
        authorization --authentication-context unauthenticated \
        --user testuser --port lde-setup --rem-addr 127.0.0.1 session > "$stage/ipc-check.log" 2>&1; then
        ready=true
        break
    fi
    cat "$stage/ipc-check.log" >&2
    sleep 1
done
cat "$stage/ipc-check.log"
test "$ready" = true

set -- --server-addr 127.0.0.1:49 --validation-relaxation allow-plain-tcp-without-shared-secret
printf 'lde-test-only\n' | timeout 20 "$stage/tacon" "$@" \
    authentication --user testuser --port lde-setup --rem-addr 127.0.0.1 --password-stdin
timeout 20 "$stage/tacon" "$@" authorization --authentication-context unauthenticated \
    --user testuser --port lde-setup --rem-addr 127.0.0.1 session
timeout 20 "$stage/tacon" "$@" accounting \
    --user testuser --port lde-setup --rem-addr 127.0.0.1 /usr/bin/true
sudo ss -ltnp 'sport = :49'
echo 'PASS: All three TLS upstreams, IPC, and the local TCP proxy are working.'

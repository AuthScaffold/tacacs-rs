"""Configuration, lifecycle and sampling for one isolated lab agent."""

import base64
import json
import ssl
import subprocess
import time
from contextlib import contextmanager
from pathlib import Path
from urllib.request import urlopen

import chaos
from policies import POLICIES

ROOT = "ietf-system-tacacs-plus:tacacs-plus"
CRL = "http://crl/crl/ca.crl"


def configure(mode, device=0, window=56):
    selection, control = POLICIES[mode]
    with urlopen("http://crl/ca.crt", timeout=5) as response:
        der = ssl.PEM_cert_to_DER_cert(response.read().decode())
    cert = {"name": "lab", "cert-data": base64.b64encode(der).decode()}
    servers = [{
        "name": name, "address": "toxiproxy", "port": port,
        "server-type": "authentication authorization accounting",
        "domain-name": "MyServer", "sni-enabled": True, "timeout": 5,
        "single-connection": True, "tacacsrs:max-connections": 3,
        "tacacsrs:max-in-flight-per-connection": window,
        "tacacsrs:connection-selection": selection,
        "tacacsrs:congestion-control": control,
        "server-authentication": {"ca-certs": {"inline-definition": {"certificate": [cert]}}},
    } for name, port in zip(chaos.VIP_PROXIES, (5449, 6449, 7449), strict=True)]
    revocation = {
        "enforcement": "hard-fail", "allow-private-addresses": True,
        "allowed-distribution-point": [CRL], "prefetch-distribution-point": [CRL],
        "cache-directory": f"/tmp/crl-cache-{device}",
    }
    path = Path(f"agent-{device}.json")
    path.write_text(json.dumps({ROOT: {
        "server": servers, "tacacsrs:certificate-revocation": revocation,
    }}))
    return path


@contextmanager
def running(command, *, stdin=None, stdout=subprocess.DEVNULL):
    with subprocess.Popen(command, stdin=stdin, stdout=stdout) as process:
        try:
            yield process
        finally:
            process.terminate()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()


def snapshot(endpoint):
    command = ["/binlab/tacacsrs-agent-health", "--endpoint", endpoint,
               "statistics", "--format", "json"]
    start = time.monotonic()
    stats = json.loads(subprocess.check_output(command, timeout=5))[ROOT]
    return (start + time.monotonic()) / 2, stats


@contextmanager
def agent_process(mode, raised, device=0, window=56):
    config = configure(mode, device, window)
    endpoint = f"/tmp/agent-{device}.sock"
    cmd = ["/binlab/tacacsrs-agentd", "--worker-threads", "1", "--config", str(config),
           "--service-mode", "both", "--listen-endpoint", endpoint,
           "--proxy-endpoint", f"127.0.0.1:{4949 + device}", "--proxy-credential-source", "unobfuscated"]
    if raised:
        policy = {op: {"max-packets-per-second": 1000000}
                  for op in ("authentication", "authorization", "accounting")}
        policy["max-upstream-packets-per-second"] = 1000000
        Path("policy.json").write_text(json.dumps({"tacacsrs:runtime-policy": policy}))
        cmd.extend(["--runtime-policy", "policy.json"])
    with running(cmd) as agent:
        for _ in range(100):
            if agent.poll() is not None:
                raise RuntimeError("agent exited before configuration")
            if Path(endpoint).exists() and len(snapshot(endpoint)[1]["server"]) == 3:
                break
            time.sleep(0.1)
        else:
            raise TimeoutError("agent did not load three regions")
        yield endpoint

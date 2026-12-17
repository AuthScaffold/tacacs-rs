"""Closed-loop jitter experiment for the isolated multi-region Compose project."""

import argparse
import base64
import csv
import json
import ssl
import subprocess
import sys
import time
from contextlib import contextmanager
from pathlib import Path
from statistics import mean, median
from urllib.request import urlopen

import chaos

ROOT = "ietf-system-tacacs-plus:tacacs-plus"
CRL = "http://crl/crl/ca.crl"
SOCKET = "/tmp/agent.sock"


def configure(mode):
    with urlopen("http://crl/ca.crt", timeout=5) as response:
        der = ssl.PEM_cert_to_DER_cert(response.read().decode())
    cert = {"name": "lab", "cert-data": base64.b64encode(der).decode()}
    servers = [{
        "name": name, "address": "toxiproxy", "port": port,
        "server-type": "authentication authorization accounting",
        "domain-name": "MyServer", "sni-enabled": True, "timeout": 5,
        "single-connection": True, "tacacsrs:max-connections": 3,
        "tacacsrs:congestion-control": mode,
        "server-authentication": {"ca-certs": {"inline-definition": {"certificate": [cert]}}},
    } for name, port in zip(chaos.VIP_PROXIES, (5449, 6449, 7449), strict=True)]
    revocation = {
        "enforcement": "hard-fail", "allow-private-addresses": True,
        "allowed-distribution-point": [CRL], "prefetch-distribution-point": [CRL],
        "cache-directory": "/tmp/crl-cache",
    }
    Path("agent.json").write_text(json.dumps({ROOT: {
        "server": servers, "tacacsrs:certificate-revocation": revocation,
    }}))


def workload(depth, repetitions):
    common = {"user": "testuser", "port": "jitter", "rem_addr": "127.0.0.1"}
    batch = {
        "metadata": {"load_test": {"repetitions": repetitions, "max_parallel": depth}},
        "requests": [
            dict(common, type="accounting", cmd="jitter"),
            dict(common, type="authorization", authentication_context="pap",
                 cmd="echo", cmd_args=["jitter"]),
        ],
    }
    Path("batch.json").write_text(json.dumps(batch))
    return ["/binlab/tacon", "--server-addr", "127.0.0.1:4949", "--dedicated",
            "--validation-relaxation", "allow-plain-tcp-without-shared-secret",
            "batch", "batch.json"]


@contextmanager
def running(command):
    with subprocess.Popen(command, stdout=subprocess.DEVNULL) as process:
        try:
            yield process
        finally:
            process.terminate()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()


def snapshot():
    command = ["/binlab/tacacsrs-agent-health", "--endpoint", SOCKET,
               "statistics", "--format", "json"]
    start = time.monotonic()
    stats = json.loads(subprocess.check_output(command, timeout=5))[ROOT]
    return (start + time.monotonic()) / 2, stats


def measure(depth, mode, raised):
    configure(mode)
    cmd = ["/binlab/tacacsrs-agentd", "--worker-threads", "1", "--config", "agent.json",
           "--service-mode", "both", "--listen-endpoint", SOCKET,
           "--proxy-endpoint", "127.0.0.1:4949", "--proxy-credential-source", "unobfuscated"]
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
            if Path(SOCKET).exists() and len(snapshot()[1]["server"]) == 3:
                break
            time.sleep(0.1)
        else:
            raise TimeoutError("agent did not load three regions")
        subprocess.run(workload(1, 1), timeout=15, check=True, stdout=subprocess.DEVNULL)
        with running(workload(depth, 2000000)) as driver:
            start = time.monotonic()
            points = []
            while True:
                now, stats = snapshot()
                if driver.poll() is not None:
                    raise RuntimeError("load generator stopped early")
                if now - start >= 6:
                    points.append((now, stats))
                if now - start >= 22:
                    break
                time.sleep(0.21)
    return summarize(points)


def summarize(points):
    start, first = points[0]
    end, last = points[-1]
    ingress = "tacacsrs:local-ingress"

    def count(stats, key):
        return sum(int(op[key]) for op in stats[ingress]["service-operation"]
                   if op["service"] == "tacacs-proxy")

    errors = sum(count(last, k) for k in ("execution-failures", "policy-denials",
                                         "protocol-errors", "cancelled", "unsupported-responses"))
    if errors or any(int(op["queue-full-rejections"]) for op in last[ingress]["admission"]):
        raise RuntimeError("failed or rejected operations")
    successes = count(last, "successes") - count(first, "successes")
    result = {"sessions_s": round(successes / (end - start), 1),
              "queued": round(mean(sum(int(op["queued"]) for op in s[ingress]["admission"])
                                   for _, s in points), 1)}
    for i, name in enumerate(chaos.VIP_PROXIES, 1):
        region = [next(r for r in s["server"] if r["name"] == name) for _, s in points]
        diagnostics = [r["tacacsrs:diagnostics"] for r in region]
        windows = [int(c["effective-window"]) for d in diagnostics
                   for c in d["connection"] if "effective-window" in c]
        result[f"r{i}_window"] = median(windows) if windows else ""
        result[f"r{i}_sockets"] = median(int(d["connected"]) for d in diagnostics)
        result[f"r{i}_sessions"] = (int(region[-1]["statistics"]["sessions"])
                                    - int(region[0]["statistics"]["sessions"]))
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--depth", type=int, choices=(1, 4, 16, 100, 200), nargs="+",
                        default=[1, 4, 16, 100])
    parser.add_argument("--jitter", type=int, choices=range(26), default=20)
    parser.add_argument("--raised", action="store_true")
    parser.add_argument("--mode", choices=("adaptive", "fixed"), nargs="+",
                        default=["adaptive", "fixed"])
    args = parser.parse_args()
    client = chaos.Client("http://toxiproxy:8474")
    client.validate()
    chaos.LOAD_BANDS["experiment"] = (25, args.jitter)
    writer = None
    try:
        client.apply_baseline("multi-region", "experiment")
        for depth in args.depth:
            for mode in args.mode:
                row = dict(depth=depth, mode=mode, raised=args.raised, jitter_ms=args.jitter)
                row.update(measure(depth, mode, args.raised))
                if writer is None:
                    writer = csv.DictWriter(sys.stdout, fieldnames=row.keys())
                    writer.writeheader()
                writer.writerow(row)
    finally:
        client.restore()


if __name__ == "__main__":
    main()

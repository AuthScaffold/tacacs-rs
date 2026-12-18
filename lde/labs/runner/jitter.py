"""Closed-loop jitter experiment for the isolated multi-region Compose project."""

import argparse
import csv
import json
import subprocess
import sys
import time
from pathlib import Path
from statistics import mean, median

import chaos
from agent import agent_process, running, snapshot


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


def measure(depth, mode, raised):
    with agent_process(mode, raised) as endpoint:
        subprocess.run(workload(1, 1), timeout=15, check=True, stdout=subprocess.DEVNULL)
        with running(workload(depth, 2000000)) as driver:
            start = time.monotonic()
            points = []
            while True:
                now, stats = snapshot(endpoint)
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
    delay = parser.add_mutually_exclusive_group()
    delay.add_argument("--jitter", type=int, choices=range(26), default=20)
    delay.add_argument("--no-stream-delay", action="store_true",
                       help="Keep WAN profiles but leave backend delay to the upstream emulator")
    parser.add_argument("--raised", action="store_true")
    parser.add_argument("--mode", choices=("adaptive", "fixed", "least-outstanding"), nargs="+",
                        default=["adaptive", "fixed", "least-outstanding"])
    args = parser.parse_args()
    client = chaos.Client("http://toxiproxy:8474")
    client.validate()
    latency, jitter = (0, 0) if args.no_stream_delay else (25, args.jitter)
    chaos.LOAD_BANDS["experiment"] = (latency, jitter)
    writer = None
    try:
        client.apply_baseline("multi-region", "experiment")
        for depth in args.depth:
            for mode in args.mode:
                row = dict(depth=depth, mode=mode, raised=args.raised,
                           stream_delay_ms=latency, jitter_ms=jitter)
                row.update(measure(depth, mode, args.raised))
                if writer is None:
                    writer = csv.DictWriter(sys.stdout, fieldnames=row.keys())
                    writer.writeheader()
                writer.writerow(row)
    finally:
        client.restore()


if __name__ == "__main__":
    main()

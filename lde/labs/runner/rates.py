"""Run reproducible arrival-rate comparisons from the multi-region Compose directory."""

import argparse
from collections import Counter
import csv
from datetime import datetime, timezone
import hashlib
from html import escape
import json
import math
import os
from pathlib import Path
import random
import re
from statistics import median
import subprocess
import time


ROOT = Path(__file__).resolve().parents[3]
COMPOSE = ["docker", "compose"]


def arrivals(profile, shape, seed):
    rng = random.Random(seed)
    rows = []
    sent = Counter()
    for second, rates in enumerate(profile):
        for device, rate in enumerate(rates):
            for i in range(rate):
                offset = rng.randrange(1_000_000) if shape == "random" else i * 1_000_000 // rate
                if shape == "burst":
                    offset -= offset % 100_000
                sent[device] += 1
                operation = "accounting" if sent[device] % 20 == 0 else "authorization"
                rows.append((second * 1_000_000 + offset, device, operation))
    rows.sort(key=lambda row: row[0])
    return rows


def percentile(values, fraction):
    if not values:
        return None
    return round(values[math.ceil(fraction * len(values)) - 1] / 1000, 3)


def report(directory, config):
    counts = Counter()
    latency, lag = [], []
    with (directory / "workload.csv").open() as stream:
        for row in csv.DictReader(stream):
            counts[row["outcome"]] += 1
            due = int(row["scheduled_us"])
            lag.append(int(row["started_us"]) - due)
            if row["outcome"] == "success":
                latency.append(int(row["finished_us"]) - due)
    if counts.total() != config["offered"]:
        raise RuntimeError("driver did not account for every scheduled request")
    latency.sort()
    summary = {
        "mode": config["mode"], "outcomes": dict(counts),
        "window": config["window"], "seconds": config["seconds"],
        "devices_offered": config["devices"], "raised": config["raised"],
        "driver_p99_ms": percentile(sorted(lag), .99),
        "success_ms": {str(p): percentile(latency, p / 100) for p in (50, 90, 99, 99.9, 100)},
    }
    regions = {}
    devices = {}
    with (directory / "agent.jsonl").open() as stream:
        for line in stream:
            point = json.loads(line)
            stats = point["data"]
            device = point["device"]
            entry = devices.setdefault(device, {"peak_queue": 0, "regions": {}})
            admission = stats["tacacsrs:local-ingress"]["admission"]
            entry["peak_queue"] = max(entry["peak_queue"], sum(int(r["queued"]) for r in admission))
            entry["queue_full"] = sum(int(r["queue-full-rejections"]) for r in admission)
            for server in stats["server"]:
                name = server["name"]
                diag = server["tacacsrs:diagnostics"]
                record = entry["regions"].setdefault(name, {"peak_sockets": 0, "windows": []})
                record["sessions"] = int(server["statistics"]["sessions"])
                record["peak_sockets"] = max(record["peak_sockets"], int(diag["connected"]))
                record["windows"].extend(int(c["effective-window"]) for c in diag["connection"]
                                         if "effective-window" in c)
    for entry in devices.values():
        for name, record in entry["regions"].items():
            windows = record.pop("windows")
            record["median_window"] = median(windows) if windows else None
            regions[name] = regions.get(name, 0) + record["sessions"]
    summary.update(regional_sessions=regions, devices=devices)
    return summary


def backend_totals(log):
    nodes = {}
    for line in log.splitlines():
        match = re.search(r"(tacplus-\d+-\d+)-\d+\s*\|\s*processed=", line)
        if not match:
            continue
        node = nodes.setdefault(match[1], Counter())
        for key, value in re.findall(r"(\w+)=(\d+)", line):
            if key.startswith("peak_"):
                node[key] = max(node[key], int(value))
            else:
                node[key] += int(value)
    return nodes


def binary_hash(path):
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def run(directory, config, schedule):
    directory.mkdir(parents=True)
    with (directory / "schedule.csv").open("w", newline="") as stream:
        csv.writer(stream).writerows(schedule)
    (directory / "manifest.json").write_text(json.dumps(config, indent=2))
    since = datetime.now(timezone.utc).isoformat()
    subprocess.run(COMPOSE + [
        "run", "--rm", "-T", "--no-deps", "--user", f"{os.getuid()}:{os.getgid()}",
        "-v", f"{directory}:/out", "--entrypoint", "python", "meter", "-B", "/runner/measure.py",
    ], check=True)
    summary = report(directory, config)
    for _ in range(10):
        log = subprocess.check_output(COMPOSE + ["logs", "--no-color", "--since", since,
            *config["backends"]], text=True)
        nodes = backend_totals(log)
        if sum(n["processed"] + n["rejected"] for n in nodes.values()) >= sum(summary["regional_sessions"].values()):
            break
        time.sleep(.25)
    (directory / "servers.log").write_text(log)
    summary["backends"] = nodes
    summary["backend_replies"] = sum(n["processed"] + n["rejected"] for n in nodes.values())
    summary["counts_match"] = summary["backend_replies"] == sum(summary["regional_sessions"].values())
    (directory / "summary.json").write_text(json.dumps(summary, indent=2))
    print(directory, summary["outcomes"], summary["success_ms"], summary["regional_sessions"],
          "backend replies:", summary["backend_replies"], flush=True)
    return summary


def comparison(folder, results):
    (folder / "comparison.json").write_text(json.dumps(results, indent=2))
    rows = []
    for i, result in enumerate(results, 1):
        mode = result["mode"]
        outcomes = result["outcomes"]
        ok = outcomes.get("success", 0)
        fields = [result["window"], ok, sum(outcomes.values()) - ok, result["driver_p99_ms"],
                  *[result["success_ms"][p] for p in ("50", "99", "99.9")],
                  *[result["regional_sessions"][f"lde-region-{region}"] for region in (1, 2, 3)],
                  max(node["peak_processing"] for node in result["backends"].values())
                  if result["backends"] else None,
                  sum(node["pauses"] for node in result["backends"].values()),
                  result["counts_match"]]
        cells = "".join(f"<td>{escape(str(value))}</td>" for value in fields)
        rows.append(f'<tr><td><a href="{i}-{mode}/summary.json">{mode}</a> '
                    f'(<a href="{i}-{mode}/manifest.json">settings</a>)</td>{cells}</tr>')
    (folder / "index.html").write_text(
        '<!doctype html><meta charset="utf-8"><title>Arrival replay</title>'
        '<style>body{font:16px system-ui;margin:3em}td,th{padding:.5em;text-align:right}'
        'tr:nth-child(odd){background:#eee}</style><h1>Arrival replay</h1>'
        '<p>Latency runs from scheduled arrival to successful reply, including cold starts. '
        'The driver column measures start delay. All times are in milliseconds.</p>'
        '<table><tr><th>Mode<th>Cap<th>Success<th>Other<th>Driver p99<th>p50<th>p99<th>p99.9'
        '<th>Region 1<th>Region 2<th>Region 3<th>Peak processing<th>Read pauses<th>Counts match</tr>'
        + "".join(rows) + '</table><p>Regional counts are sessions. Peak processing is per '
        'connection. Check that backend reply counts match regional sessions before interpreting '
        'the backend counters.</p>')


def check_backends(names):
    hashes = dict(line.split() for line in subprocess.check_output(
        COMPOSE + ["config", "--hash", "*"], text=True).splitlines())
    for line in subprocess.check_output(COMPOSE + ["ps", "--format", "json"], text=True).splitlines():
        service = json.loads(line)
        name = service["Service"]
        if name in names and f"com.docker.compose.config-hash={hashes[name]}" not in service["Labels"]:
            raise RuntimeError(f"{name} has a different configuration; run docker compose up again")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    source = parser.add_mutually_exclusive_group()
    source.add_argument("--rates", type=int, nargs="+", help="packets/s for each device")
    source.add_argument("--trace", help="CSV of counts, one row per second and one column per device")
    parser.add_argument("--seconds", type=int)
    parser.add_argument("--shape", choices=("even", "random", "burst"), default="even")
    parser.add_argument("--seed", type=int, default=69)
    parser.add_argument("--region-rtt", choices=("multi-region", "two-local", "flat"),
                        default="multi-region")
    parser.add_argument("--window", type=int, choices=(16, 32, 56), default=56)
    modes = ["adaptive", "fixed", "least-outstanding"]
    parser.add_argument("--mode", nargs="+", choices=modes, default=modes)
    parser.add_argument("--raised", action="store_true")
    args = parser.parse_args()
    if args.trace:
        if args.seconds is not None:
            parser.error("--trace sets the duration; omit --seconds")
        with open(args.trace) as stream:
            profile = [list(map(int, row)) for row in csv.reader(stream)]
    else:
        seconds = args.seconds if args.seconds is not None else 30
        if not 1 <= seconds <= 3600:
            parser.error("use 1–3600 seconds")
        profile = [args.rates or [133]] * seconds
    if not 1 <= len(profile) <= 3600 or not 1 <= len(profile[0]) <= 32:
        parser.error("use 1–32 devices and 1–3600 seconds")
    if any(len(row) != len(profile[0]) or min(row) < 0 for row in profile):
        parser.error("each second must have a nonnegative count for every device")
    offered = sum(map(sum, profile))
    if not 1 <= offered <= 2_000_000:
        parser.error("schedule must contain 1–2,000,000 requests")
    project = json.loads(subprocess.check_output(COMPOSE + ["config", "--format", "json"]))
    services = project["services"]
    backends = {name: {k: service["environment"][k] for k in
                       ("LAB_PROCESSING", "LAB_SESSIONS", "LAB_DELAY_MS", "LAB_JITTER_MS")}
                for name, service in services.items()
                if name.startswith("tacplus-") and "LAB_PROCESSING" in service.get("environment", {})}
    if len(backends) != 9 or "meter" not in services:
        parser.error("use compose.yml:emulator.yml:jitter.yml in the multi-region directory")
    running = subprocess.check_output(COMPOSE + ["ps", "--services", "--status", "running"], text=True).split()
    if "chaos" in running or not set(backends).issubset(running):
        parser.error("start the emulator topology and stop chaos before replay")
    check_backends(backends)
    folder = ROOT / "target/labs" / datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S.%fZ")
    config = dict(shape=args.shape, seed=args.seed, window=args.window, raised=args.raised,
                  region_rtt=args.region_rtt,
                  seconds=len(profile), devices=len(profile[0]), offered=offered, profile=profile,
                  project=project["name"], backends=backends,
                  revision=subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip(),
                  binaries={name: binary_hash(ROOT / "target/release" / name) for name in (
                      "tacacsrs-agentd", "tacacsrs-agent-health", "examples/lab_upstream",
                      "examples/lab_traffic")})
    schedule = arrivals(profile, args.shape, args.seed)
    results = [run(folder / f"{i}-{mode}", dict(config, mode=mode), schedule)
               for i, mode in enumerate(args.mode, 1)]
    comparison(folder, results)


if __name__ == "__main__":
    main()

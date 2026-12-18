"""Run reproducible arrival-rate comparisons from the multi-region Compose directory."""

import argparse
from collections import Counter
import csv
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import random
import subprocess
import time

from reporting import backend_totals, comparison, report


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


def binary_hash(path):
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def collect_backends(names, since, expected):
    # The emulator emits one summary per closed connection. Compose may
    # return before Docker has made the final summaries available.
    for _ in range(10):
        log = subprocess.check_output(
            COMPOSE + ["logs", "--no-color", "--since", since, *names], text=True)
        nodes = backend_totals(log)
        replies = sum(n["processed"] + n["rejected"] for n in nodes.values())
        if replies >= expected:
            break
        time.sleep(.25)
    return log, nodes, replies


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
    sessions = sum(summary["regional_sessions"].values())
    log, nodes, replies = collect_backends(config["backends"], since, sessions)
    (directory / "servers.log").write_text(log)
    summary.update(backends=nodes, backend_replies=replies, counts_match=replies == sessions)
    (directory / "summary.json").write_text(json.dumps(summary, indent=2))
    print(directory, summary["outcomes"], summary["success_ms"], summary["regional_sessions"],
          "backend replies:", summary["backend_replies"], flush=True)
    return summary


def check_backends(names):
    hashes = dict(line.split() for line in subprocess.check_output(
        COMPOSE + ["config", "--hash", "*"], text=True).splitlines())
    for line in subprocess.check_output(COMPOSE + ["ps", "--format", "json"], text=True).splitlines():
        service = json.loads(line)
        name = service["Service"]
        if name in names and f"com.docker.compose.config-hash={hashes[name]}" not in service["Labels"]:
            raise RuntimeError(f"{name} has a different configuration; run docker compose up again")


def parse_workload():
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
    return args, profile


def active_project():
    project = json.loads(subprocess.check_output(COMPOSE + ["config", "--format", "json"]))
    services = project["services"]
    backends = {name: {k: service["environment"][k] for k in
                       ("LAB_PROCESSING", "LAB_SESSIONS", "LAB_DELAY_MS", "LAB_JITTER_MS", "LAB_DELAY_SEED")}
                for name, service in services.items()
                if name.startswith("tacplus-") and "LAB_PROCESSING" in service.get("environment", {})}
    if len(backends) != 9 or "meter" not in services:
        raise SystemExit("use compose.yml:emulator.yml:jitter.yml in the multi-region directory")
    running = subprocess.check_output(COMPOSE + ["ps", "--services", "--status", "running"], text=True).split()
    if "chaos" in running or not set(backends).issubset(running):
        raise SystemExit("start the emulator topology and stop chaos before replay")
    check_backends(backends)
    return project["name"], backends


def main():
    args, profile = parse_workload()
    project, backends = active_project()
    schedule = arrivals(profile, args.shape, args.seed)
    folder = ROOT / "target/labs" / datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S.%fZ")
    config = dict(shape=args.shape, seed=args.seed, window=args.window, raised=args.raised,
                  region_rtt=args.region_rtt,
                  seconds=len(profile), devices=len(profile[0]), offered=len(schedule), profile=profile,
                  project=project, backends=backends,
                  revision=subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip(),
                  binaries={name: binary_hash(ROOT / "target/release" / name) for name in (
                      "tacacsrs-agentd", "tacacsrs-agent-health", "examples/lab_upstream",
                      "examples/lab_traffic")})
    results = [run(folder / f"{i}-{mode}", dict(config, mode=mode), schedule)
               for i, mode in enumerate(args.mode, 1)]
    comparison(folder, results)


if __name__ == "__main__":
    main()

import argparse
from dataclasses import dataclass
from datetime import datetime, timezone
import json
import logging
import os
from pathlib import Path
import random
import secrets
import signal
import socket
import ssl
import threading
from urllib.parse import urlsplit
from urllib.request import Request, urlopen


LOG = logging.getLogger("lde-chaos")
PROXIES = json.loads(Path(__file__).with_name("proxies.json").read_text())
# Toxiproxy can spend five seconds draining a removed toxic before replying.
API_TIMEOUT_SECONDS = 10


@dataclass(frozen=True)
class Mode:
    targets: tuple[int, ...]
    faults: tuple[str, ...]
    duration: tuple[int, int]
    recovery: tuple[int, int]
    latency: tuple[int, int]
    bandwidth: int


MODES = {
    "lite": Mode((1,), ("latency", "reset"), (4, 8), (45, 75), (100, 400), 64),
    "standard": Mode(
        (1, 2), ("latency", "reset", "down", "stall", "bandwidth"),
        (8, 15), (25, 40), (500, 1500), 16,
    ),
    "wow": Mode(
        (2,), ("latency", "reset", "down", "stall", "bandwidth"),
        (15, 30), (20, 30), (2500, 7000), 2,
    ),
    "hardcore": Mode(
        (2, 3, 3), ("latency", "reset", "down", "stall", "bandwidth"),
        (20, 40), (5, 10), (6000, 15000), 1,
    ),
}


def report(event, **fields):
    LOG.info(json.dumps({
        "time": datetime.now(timezone.utc).isoformat(),
        "event": event,
        **fields,
    }))


class Client:
    def __init__(self, base_url):
        self.base_url = base_url.rstrip("/")

    def request(self, method, path, body=None):
        data = None if body is None else json.dumps(body).encode()
        request = Request(
            self.base_url + path, data=data, method=method,
            headers={"Content-Type": "application/json"},
        )
        with urlopen(request, timeout=API_TIMEOUT_SECONDS) as response:
            data = response.read()
        return json.loads(data) if data else None

    def validate(self):
        for expected in PROXIES:
            actual = self.request("GET", f"/proxies/{expected['name']}")
            for field in ("name", "upstream"):
                if actual[field] != expected[field]:
                    raise ValueError(f"Unexpected {field} for {expected['name']}")
            port = expected["listen"].rsplit(":", 1)[1]
            if actual["listen"] not in (f"0.0.0.0:{port}", f"[::]:{port}"):
                raise ValueError(f"Unexpected listen for {expected['name']}")

    def restore(self):
        pending = [proxy["name"] for proxy in PROXIES]
        for attempt in range(2):
            failures = {}
            for name in pending:
                try:
                    state = self.request("GET", f"/proxies/{name}")
                    for toxic in state["toxics"]:
                        self.request("DELETE", f"/proxies/{name}/toxics/{toxic['name']}")
                    if not state["enabled"]:
                        self.request("POST", f"/proxies/{name}", {"enabled": True})
                except (OSError, ValueError) as error:
                    failures[name] = error
                    if attempt == 0:
                        LOG.warning("Retrying restore of %s after API failure: %s", name, error)
                    else:
                        LOG.error("Failed to restore %s: %s", name, error)
            if not failures:
                return
            pending = list(failures)
        details = ", ".join(f"{name} ({error})" for name, error in failures.items())
        raise RuntimeError(f"Could not restore proxies: {details}") from next(iter(failures.values()))

    def apply(self, fault):
        name = fault["proxy"]
        if fault["kind"] == "down":
            self.request("POST", f"/proxies/{name}", {"enabled": False})
        else:
            for toxic in fault["toxics"]:
                self.request("POST", f"/proxies/{name}/toxics", toxic)
            if fault["kind"] == "reset":
                # reset_peer waits for traffic; also cut idle single-connect streams.
                self.request("POST", f"/proxies/{name}", {"enabled": False})
                self.request("POST", f"/proxies/{name}", {"enabled": True})


def make_fault(name, kind, mode, rng):
    if kind == "down":
        return {"proxy": name, "kind": kind, "toxics": []}
    if kind == "latency":
        latency = rng.randint(*mode.latency)
        toxic_type, attributes = "latency", {"latency": latency, "jitter": latency // 4}
    elif kind == "reset":
        toxic_type, attributes = "reset_peer", {"timeout": 0}
    elif kind == "stall":
        toxic_type, attributes = "timeout", {"timeout": 0}
    elif kind == "bandwidth":
        toxic_type, attributes = "bandwidth", {"rate": mode.bandwidth}
    else:
        raise ValueError(f"Unknown fault: {kind}")
    return {
        "proxy": name,
        "kind": kind,
        "toxics": [
            {
                "name": f"lde-{stream}", "type": toxic_type, "stream": stream,
                "toxicity": 1.0, "attributes": attributes,
            }
            for stream in ("upstream", "downstream")
        ],
    }


def plan(mode_name, rng, healthy):
    mode = MODES[mode_name]
    if not healthy:
        raise RuntimeError("No verified healthy TLS path; refusing to inject faults")
    guard = rng.choice(healthy)
    candidates = [
        proxy["name"] for proxy in PROXIES
        if mode_name == "hardcore" or proxy["name"] != guard
    ]
    targets = rng.sample(candidates, rng.choice(mode.targets))
    faults = [
        make_fault(name, rng.choice(mode.faults), mode, rng) for name in targets
    ]
    return {
        "guard": None if guard in targets else guard,
        "faults": faults,
        "duration": rng.randint(*mode.duration),
        "recovery": rng.randint(*mode.recovery),
    }


def healthy_paths(api_url, ca_file):
    host = urlsplit(api_url).hostname
    context = ssl.create_default_context(cafile=ca_file)
    healthy = []
    for proxy in PROXIES:
        port = int(proxy["listen"].rsplit(":", 1)[1])
        try:
            with socket.create_connection((host, port), timeout=3) as connection:
                with context.wrap_socket(connection, server_hostname="MyServer"):
                    healthy.append(proxy["name"])
        except OSError as error:
            LOG.warning("TLS health check failed for %s: %s", proxy["name"], error)
    return healthy


def run(client, mode_name, rng, stopped, probe, cycles=0):
    client.validate()
    try:
        client.restore()
        if mode_name == "off":
            report("disabled")
            stopped.wait()
            return
        # Give existing callers time to finish after a controller restart.
        if stopped.wait(10):
            return
        cycle = 0
        while not stopped.is_set() and (cycles == 0 or cycle < cycles):
            wave = plan(mode_name, rng, probe())
            cycle += 1
            report("faults", mode=mode_name, cycle=cycle, **wave)
            for fault in wave["faults"]:
                if stopped.is_set():
                    return
                client.apply(fault)
            interrupted = stopped.wait(wave["duration"])
            client.restore()
            report("restored", cycle=cycle, recovery_seconds=wave["recovery"])
            if interrupted or (cycles and cycle >= cycles):
                break
            if stopped.wait(wave["recovery"]):
                break
    finally:
        client.restore()
        report("clean")


def nonnegative(value):
    number = int(value)
    if number < 0:
        raise argparse.ArgumentTypeError("must be zero or a positive integer")
    return number


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--api", default="http://toxiproxy:8474")
    parser.add_argument("--ca", default="/trust/ca.crt")
    parser.add_argument("--mode", choices=("off", *MODES), default=os.getenv("CHAOS_MODE", "lite"))
    parser.add_argument("--seed", type=int, default=os.getenv("CHAOS_SEED") or None)
    parser.add_argument("--cycles", type=nonnegative, default=os.getenv("CHAOS_CYCLES", "0"))
    parser.add_argument("--reset", action="store_true")
    args = parser.parse_args()
    if args.mode not in ("off", *MODES):
        parser.error(f"unknown CHAOS_MODE: {args.mode}")
    logging.basicConfig(level=logging.INFO, format="%(message)s")
    client = Client(args.api)
    if args.reset:
        client.validate()
        client.restore()
        report("clean")
        return
    seed = args.seed if args.seed is not None else secrets.randbits(64)
    report("starting", mode=args.mode, seed=seed, cycles=args.cycles)
    stopped = threading.Event()
    for signum in (signal.SIGINT, signal.SIGTERM):
        signal.signal(signum, lambda _signum, _frame: stopped.set())
    run(
        client, args.mode, random.Random(seed), stopped,
        lambda: healthy_paths(args.api, args.ca), args.cycles,
    )


if __name__ == "__main__":
    main()

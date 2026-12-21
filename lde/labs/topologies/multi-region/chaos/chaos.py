import argparse
import contextlib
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
from urllib.parse import quote, urlsplit
from urllib.request import Request, urlopen


LOG = logging.getLogger("lde-multi-region-chaos")
PROXIES = json.loads(Path(__file__).with_name("proxies.json").read_text())
API_TIMEOUT_SECONDS = 10

VIP_PROXIES = ("lde-region-1", "lde-region-2", "lde-region-3")
REGION_BACKENDS = {
    "lde-region-1": ("r1-node-1", "r1-node-2", "r1-node-3"),
    "lde-region-2": ("r2-node-1", "r2-node-2", "r2-node-3"),
    "lde-region-3": ("r3-node-1", "r3-node-2", "r3-node-3"),
}
BACKEND_PROXIES = tuple(
    node for region in VIP_PROXIES for node in REGION_BACKENDS[region]
)

# Per-direction WAN baseline latency (latency_ms, jitter_ms) for unfaulted VIPs.
REGION_RTT_PROFILES = {
    "two-local": {
        "lde-region-1": (1, 0),
        "lde-region-2": (1, 0),
        "lde-region-3": (45, 8),
    },
    "multi-region": {
        "lde-region-1": (1, 0),
        "lde-region-2": (18, 3),
        "lde-region-3": (45, 8),
    },
    "flat": {name: (0, 0) for name in VIP_PROXIES},
}

# Synthetic downstream reply delay and jitter in milliseconds.
LOAD_BANDS = {
    "off": (0, 0),
    "normal": (1, 1),
    "elevated": (2, 2),
    "burst": (6, 6),
    "overloaded": (25, 20),
}


@dataclass(frozen=True)
class Mode:
    vip_targets: tuple[int, ...]
    faults: tuple[str, ...]
    duration: tuple[int, int]
    recovery: tuple[int, int]
    latency: tuple[int, int]
    bandwidth: int
    maintenance_down: tuple[int, ...]
    min_guard_backends: int
    load_choices: tuple[str, ...]


MODES = {
    "steady": Mode(
        (0,), (), (30, 30), (0, 0), (0, 0), 0, (0,), 3, ("normal",),
    ),
    "lite": Mode(
        (0, 1), ("latency", "reset"), (4, 8), (45, 75), (100, 400), 64,
        (0, 1), 2, ("normal", "normal", "elevated"),
    ),
    "standard": Mode(
        (1, 2), ("latency", "reset", "down", "stall", "bandwidth"),
        (8, 15), (25, 40), (500, 1500), 16,
        (1, 2), 2, ("normal", "elevated", "burst"),
    ),
    "wow": Mode(
        (2,), ("latency", "reset", "down", "stall", "bandwidth"),
        (15, 30), (20, 30), (2500, 7000), 2,
        (2, 3, 4), 1, ("elevated", "burst", "overloaded"),
    ),
    "hardcore": Mode(
        (2, 3, 3), ("latency", "reset", "down", "stall", "bandwidth"),
        (20, 40), (5, 10), (6000, 15000), 1,
        (2, 4, 6), 0, ("burst", "overloaded"),
    ),
}


def report(event, **fields):
    LOG.info(json.dumps({
        "time": datetime.now(timezone.utc).isoformat(),
        "event": event,
        **fields,
    }))


def wan_toxics(region_name, region_rtt):
    latency, jitter = REGION_RTT_PROFILES[region_rtt][region_name]
    if latency <= 0 and jitter <= 0:
        return []
    return [
        {
            "name": f"wan-{stream}",
            "type": "latency",
            "stream": stream,
            "toxicity": 1.0,
            "attributes": {"latency": latency, "jitter": jitter},
        }
        for stream in ("upstream", "downstream")
    ]


def load_toxics(band):
    latency, jitter = LOAD_BANDS[band]
    if latency <= 0 and jitter <= 0:
        return []
    return [{
        "name": "load-downstream",
        "type": "latency",
        "stream": "downstream",
        "toxicity": 1.0,
        "attributes": {"latency": latency, "jitter": jitter},
    }]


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
            payload = response.read()
        return json.loads(payload) if payload else None

    def validate(self):
        for expected in PROXIES:
            actual = self.request("GET", f"/proxies/{quote(expected['name'], safe='')}")
            for field in ("name", "upstream"):
                if actual[field] != expected[field]:
                    raise ValueError(f"Unexpected {field} for {expected['name']}")
            port = expected["listen"].rsplit(":", 1)[1]
            if actual["listen"] not in (f"0.0.0.0:{port}", f"[::]:{port}"):
                raise ValueError(f"Unexpected listen for {expected['name']}")

    def sync_proxies(self, desired):
        pending = list(desired)
        for attempt in range(2):
            failures = {}
            for name in pending:
                target = desired[name]
                proxy_path = f"/proxies/{quote(name, safe='')}"
                try:
                    state = self.request("GET", proxy_path)
                    for toxic in state["toxics"]:
                        self.request(
                            "DELETE",
                            f"{proxy_path}/toxics/{quote(toxic['name'], safe='')}",
                        )
                    if state["enabled"] != target["enabled"]:
                        self.request("POST", proxy_path, {"enabled": target["enabled"]})
                    if target["enabled"]:
                        for toxic in target["toxics"]:
                            self.request("POST", f"{proxy_path}/toxics", toxic)
                        if target.get("cut_idle"):
                            self.request("POST", proxy_path, {"enabled": False})
                            self.request("POST", proxy_path, {"enabled": True})
                except (OSError, ValueError) as error:
                    failures[name] = error
                    if attempt == 0:
                        LOG.warning("Retrying sync of %s after API failure: %s", name, error)
                    else:
                        LOG.error("Failed to sync %s: %s", name, error)
            if not failures:
                return
            pending = list(failures)
        details = ", ".join(f"{name} ({error})" for name, error in failures.items())
        raise RuntimeError(f"Could not sync proxies: {details}") from next(iter(failures.values()))

    def restore(self):
        self.sync_proxies({
            proxy["name"]: {"enabled": True, "toxics": []}
            for proxy in PROXIES
        })

    def apply_baseline(self, region_rtt="multi-region", backend_load="auto"):
        steady_band = "normal" if backend_load == "auto" else backend_load
        desired = {
            region: {"enabled": True, "toxics": wan_toxics(region, region_rtt)}
            for region in VIP_PROXIES
        }
        for node in BACKEND_PROXIES:
            desired[node] = {"enabled": True, "toxics": load_toxics(steady_band)}
        self.sync_proxies(desired)

    def apply_wave(self, wave, region_rtt="multi-region"):
        vip_faults = {fault["proxy"]: fault for fault in wave["vip_faults"]}
        desired = {}
        for region in VIP_PROXIES:
            fault = vip_faults.get(region)
            if fault is None:
                desired[region] = {
                    "enabled": True,
                    "toxics": wan_toxics(region, region_rtt),
                }
            elif fault["kind"] == "down":
                desired[region] = {"enabled": False, "toxics": []}
            else:
                toxics = []
                if fault["kind"] != "latency":
                    toxics.extend(wan_toxics(region, region_rtt))
                toxics.extend(fault["toxics"])
                desired[region] = {
                    "enabled": True,
                    "toxics": toxics,
                    "cut_idle": fault["kind"] == "reset",
                }
        down_nodes = set(wave["maintenance_down"])
        for node in BACKEND_PROXIES:
            if node in down_nodes:
                desired[node] = {"enabled": False, "toxics": []}
            else:
                band = wave["backend_loads"][node]
                desired[node] = {"enabled": True, "toxics": load_toxics(band)}
        self.sync_proxies(desired)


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
                "name": f"lde-{stream}",
                "type": toxic_type,
                "stream": stream,
                "toxicity": 1.0,
                "attributes": attributes,
            }
            for stream in ("upstream", "downstream")
        ],
    }


def plan(mode_name, rng, healthy, backend_load="auto"):
    mode = MODES[mode_name]
    if not healthy:
        raise RuntimeError("No verified healthy regional VIP; refusing to inject faults")
    guard = rng.choice(healthy)
    candidates = [
        region for region in VIP_PROXIES
        if mode_name == "hardcore" or region != guard
    ]
    vip_count = min(len(candidates), rng.choice(mode.vip_targets))
    vip_targets = rng.sample(candidates, vip_count)
    vip_faults = [
        make_fault(name, rng.choice(mode.faults), mode, rng)
        for name in vip_targets
    ]
    effective_guard = None if guard in vip_targets else guard

    protected_nodes = set()
    if effective_guard is not None and mode.min_guard_backends > 0:
        protected_nodes.update(
            rng.sample(
                list(REGION_BACKENDS[effective_guard]),
                mode.min_guard_backends,
            )
        )
    eligible_down = [n for n in BACKEND_PROXIES if n not in protected_nodes]
    down_count = min(len(eligible_down), rng.choice(mode.maintenance_down))
    maintenance_down = sorted(rng.sample(eligible_down, down_count))

    backend_loads = {}
    survivor = next(iter(sorted(protected_nodes)), None)
    for node in BACKEND_PROXIES:
        if node in maintenance_down:
            continue
        if backend_load != "auto":
            band = backend_load
        else:
            band = rng.choice(mode.load_choices)
            if node == survivor and band == "overloaded":
                band = "burst"
        backend_loads[node] = band

    return {
        "guard": effective_guard,
        "vip_faults": vip_faults,
        "maintenance_down": maintenance_down,
        "backend_loads": backend_loads,
        "duration": rng.randint(*mode.duration),
        "recovery": rng.randint(*mode.recovery),
    }


def healthy_paths(api_url, ca_file, ports=None):
    host = urlsplit(api_url).hostname
    context = ssl.create_default_context(cafile=ca_file)
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    healthy = []
    for region in VIP_PROXIES:
        proxy = next(item for item in PROXIES if item["name"] == region)
        port = (ports or {}).get(region) or int(proxy["listen"].rsplit(":", 1)[1])
        try:
            with socket.create_connection((host, port), timeout=3) as connection:
                with context.wrap_socket(connection, server_hostname="MyServer") as tls_sock:
                    with contextlib.suppress(OSError, ssl.SSLError):
                        tls_sock.settimeout(0.5)
                        tls_sock.unwrap()
                    healthy.append(region)
        except OSError as error:
            LOG.warning("TLS health check failed for %s: %s", region, error)
    return healthy


def run(
    client,
    mode_name,
    rng,
    stopped,
    probe,
    cycles=0,
    region_rtt="multi-region",
    backend_load="auto",
):
    client.validate()
    try:
        if mode_name == "off":
            client.restore()
            report("disabled")
            stopped.wait()
            return
        client.apply_baseline(region_rtt=region_rtt, backend_load=backend_load)
        if mode_name == "steady":
            healthy = probe()
            if not healthy:
                raise RuntimeError("No verified healthy regional VIP in steady mode")
            report(
                "steady",
                region_rtt=region_rtt,
                backend_load=backend_load,
                healthy=healthy,
            )
            if cycles > 0:
                return
            stopped.wait()
            return
        if stopped.wait(10):
            return
        cycle = 0
        while not stopped.is_set() and (cycles == 0 or cycle < cycles):
            wave = plan(mode_name, rng, probe(), backend_load=backend_load)
            cycle += 1
            report(
                "faults",
                mode=mode_name,
                cycle=cycle,
                region_rtt=region_rtt,
                **wave,
            )
            if stopped.is_set():
                return
            client.apply_wave(wave, region_rtt=region_rtt)
            interrupted = stopped.wait(wave["duration"])
            client.apply_baseline(region_rtt=region_rtt, backend_load=backend_load)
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
    parser.add_argument(
        "--mode",
        choices=("off", *MODES),
        default=os.getenv("CHAOS_MODE", "lite"),
    )
    parser.add_argument(
        "--region-rtt",
        choices=tuple(REGION_RTT_PROFILES),
        default=os.getenv("CHAOS_REGION_RTT", "multi-region"),
    )
    parser.add_argument(
        "--backend-load",
        choices=("auto", *LOAD_BANDS),
        default=os.getenv("CHAOS_BACKEND_LOAD", "auto"),
    )
    parser.add_argument("--seed", type=int, default=os.getenv("CHAOS_SEED") or None)
    parser.add_argument("--cycles", type=nonnegative, default=os.getenv("CHAOS_CYCLES", "0"))
    parser.add_argument("--reset", action="store_true")
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(message)s")
    client = Client(args.api)
    if args.reset:
        client.validate()
        client.restore()
        report("clean")
        return
    seed = args.seed if args.seed is not None else secrets.randbits(64)
    report(
        "starting",
        mode=args.mode,
        region_rtt=args.region_rtt,
        backend_load=args.backend_load,
        seed=seed,
        cycles=args.cycles,
    )
    stopped = threading.Event()
    for signum in (signal.SIGINT, signal.SIGTERM):
        signal.signal(signum, lambda _signum, _frame: stopped.set())
    run(
        client,
        args.mode,
        random.Random(seed),
        stopped,
        lambda: healthy_paths(args.api, args.ca),
        cycles=args.cycles,
        region_rtt=args.region_rtt,
        backend_load=args.backend_load,
    )


if __name__ == "__main__":
    main()

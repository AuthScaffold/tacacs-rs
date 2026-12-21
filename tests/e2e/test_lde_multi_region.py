"""Tests the multi-region Compose fault and load controller without Docker."""

import copy
import importlib.util
from pathlib import Path
import random
import ssl
import sys
import unittest
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[2]
CONTROLLER = ROOT / "lde" / "labs" / "topologies" / "multi-region" / "chaos" / "chaos.py"
SPEC = importlib.util.spec_from_file_location("lde_multi_region_chaos", CONTROLLER)
chaos = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = chaos
SPEC.loader.exec_module(chaos)


class Clock:
    def __init__(self, interrupt=False):
        self.waits = []
        self.interrupt = interrupt

    def is_set(self):
        return False

    def wait(self, seconds=None):
        self.waits.append(seconds)
        return self.interrupt and len(self.waits) > 1


class FakeClient(chaos.Client):
    def __init__(self):
        self.states = {
            proxy["name"]: {**copy.deepcopy(proxy), "toxics": []}
            for proxy in chaos.PROXIES
        }
        self.snapshots = []
        self.fail_toxic_count = 0
        self.restore_failures = set()

    def request(self, method, path, body=None):
        parts = path.split("/")
        name = parts[2]
        if method == "GET" and name in self.restore_failures:
            raise OSError("injected API failure")
        state = self.states[name]
        if method == "GET":
            return copy.deepcopy(state)
        if method == "DELETE":
            state["toxics"] = [
                toxic for toxic in state["toxics"] if toxic["name"] != parts[4]
            ]
        elif len(parts) == 3:
            state.update(body)
        else:
            if self.fail_toxic_count > 0:
                self.fail_toxic_count -= 1
                raise OSError("injected toxic creation failure")
            if any(toxic["name"] == body["name"] for toxic in state["toxics"]):
                raise ValueError(f"duplicate toxic name {body['name']} on {name}")
            state["toxics"].append(copy.deepcopy(body))
        self.snapshots.append(copy.deepcopy(self.states))


class MultiRegionChaosTests(unittest.TestCase):
    def test_health_probe_requires_the_agents_tls_version(self):
        context = ssl.create_default_context()
        with (
            patch.object(chaos.ssl, "create_default_context", return_value=context),
            patch.object(chaos.socket, "create_connection", side_effect=OSError),
            self.assertLogs(chaos.LOG, level="WARNING"),
        ):
            chaos.healthy_paths("http://localhost", None)
        self.assertEqual(context.minimum_version, ssl.TLSVersion.TLSv1_3)

    def assert_clean(self, client):
        self.assertEqual(len(client.states), 12)
        self.assertTrue(all(
            state["enabled"] and not state["toxics"]
            for state in client.states.values()
        ))

    def test_topology_maps_three_vips_to_nine_unique_backends(self):
        self.assertEqual(len(chaos.PROXIES), 12)
        self.assertEqual(len(chaos.VIP_PROXIES), 3)
        self.assertEqual(len(chaos.BACKEND_PROXIES), 9)
        self.assertEqual(len(set(chaos.BACKEND_PROXIES)), 9)
        for region in chaos.VIP_PROXIES:
            self.assertEqual(len(chaos.REGION_BACKENDS[region]), 3)

    def test_non_hardcore_always_keeps_guarded_vip_and_healthy_backend(self):
        for mode in ("lite", "standard", "wow"):
            for seed in range(250):
                healthy = [chaos.VIP_PROXIES[seed % 3]]
                wave = chaos.plan(mode, random.Random(seed), healthy)
                guard = wave["guard"]
                self.assertEqual(guard, healthy[0])
                self.assertNotIn(guard, [f["proxy"] for f in wave["vip_faults"]])
                guard_nodes = chaos.REGION_BACKENDS[guard]
                online = [
                    node for node in guard_nodes
                    if node not in wave["maintenance_down"]
                ]
                self.assertGreaterEqual(
                    len(online),
                    chaos.MODES[mode].min_guard_backends,
                )
                self.assertTrue(any(
                    wave["backend_loads"][node] != "overloaded"
                    for node in online
                ))

    def test_hardcore_can_fault_all_vips_and_drain_region_backends(self):
        waves = [
            chaos.plan("hardcore", random.Random(seed), list(chaos.VIP_PROXIES))
            for seed in range(60)
        ]
        self.assertTrue(any(len(wave["vip_faults"]) == 3 for wave in waves))
        self.assertTrue(any(len(wave["maintenance_down"]) >= 4 for wave in waves))
        for wave in waves:
            self.assertLessEqual(wave["duration"], 40)
            self.assertGreaterEqual(wave["recovery"], 5)

    def test_backend_load_bands_inject_downstream_reply_delay_only(self):
        client = FakeClient()
        client.apply_baseline(region_rtt="multi-region", backend_load="burst")
        for region in chaos.VIP_PROXIES:
            streams = {t["stream"] for t in client.states[region]["toxics"]}
            self.assertEqual(streams, {"upstream", "downstream"})
        for node in chaos.BACKEND_PROXIES:
            toxics = client.states[node]["toxics"]
            self.assertEqual(len(toxics), 1)
            self.assertEqual(toxics[0]["name"], "load-downstream")
            self.assertEqual(toxics[0]["stream"], "downstream")
            self.assertEqual(
                toxics[0]["attributes"],
                {"latency": 6, "jitter": 6},
            )

    def test_seed_replays_identical_two_tier_waves(self):
        left, right = random.Random(77), random.Random(77)
        self.assertEqual(
            [chaos.plan("standard", left, list(chaos.VIP_PROXIES)) for _ in range(12)],
            [chaos.plan("standard", right, list(chaos.VIP_PROXIES)) for _ in range(12)],
        )

    def test_waves_preserve_reachable_region_and_exit_clean(self):
        for mode in ("lite", "standard", "wow"):
            client = FakeClient()
            clock = Clock()
            chaos.run(
                client,
                mode,
                random.Random(19),
                clock,
                lambda: list(chaos.VIP_PROXIES),
                cycles=15,
            )
            self.assert_clean(client)

    def test_steady_mode_applies_wan_and_load_profile_then_cleans_up_on_stop(self):
        client = FakeClient()
        clock = Clock()
        chaos.run(
            client,
            "steady",
            random.Random(1),
            clock,
            lambda: list(chaos.VIP_PROXIES),
            cycles=1,
            region_rtt="multi-region",
            backend_load="elevated",
        )
        self.assert_clean(client)

    def test_transient_sync_failure_recovers_on_retry(self):
        client = FakeClient()
        client.fail_toxic_count = 1
        with self.assertLogs("lde-multi-region-chaos", level="WARNING"):
            chaos.run(
                client,
                "standard",
                random.Random(4),
                Clock(),
                lambda: list(chaos.VIP_PROXIES),
                cycles=1,
            )
        self.assert_clean(client)

    def test_persistent_apply_failure_restores_all_twelve_proxies(self):
        client = FakeClient()
        original_apply_wave = client.apply_wave

        def fail_during_wave(*args, **kwargs):
            client.fail_toxic_count = 100
            try:
                return original_apply_wave(*args, **kwargs)
            finally:
                client.fail_toxic_count = 0

        client.apply_wave = fail_during_wave
        with self.assertLogs("lde-multi-region-chaos", level="ERROR"):
            with self.assertRaisesRegex(RuntimeError, "Could not sync proxies"):
                chaos.run(
                    client,
                    "standard",
                    random.Random(4),
                    Clock(),
                    lambda: list(chaos.VIP_PROXIES),
                    cycles=1,
                )
        self.assert_clean(client)


if __name__ == "__main__":
    unittest.main()

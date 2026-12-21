"""Tests the Compose chaos controller without requiring product builds."""

import copy
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import importlib.util
import json
import os
from pathlib import Path
import random
import socket
import ssl
import sys
import threading
import time
import unittest
from unittest.mock import patch
from urllib.parse import urlsplit


CONTROLLER = Path(__file__).resolve().parents[2] / "lde" / "containers" / "chaos" / "chaos.py"
if not CONTROLLER.is_file():
    raise unittest.SkipTest("LDE controller is not included in this source image")
SPEC = importlib.util.spec_from_file_location("lde_chaos", CONTROLLER)
chaos = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = chaos
SPEC.loader.exec_module(chaos)
NAMES = [proxy["name"] for proxy in chaos.PROXIES]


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
        self.mutations = []
        self.fail_toxic = False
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
            if self.fail_toxic:
                self.fail_toxic = False
                raise OSError("injected toxic creation failure")
            state["toxics"].append(copy.deepcopy(body))
        self.mutations.append(copy.deepcopy(self.states))


class ChaosTests(unittest.TestCase):
    def assert_clean(self, client):
        self.assertTrue(all(
            state["enabled"] and not state["toxics"]
            for state in client.states.values()
        ))

    def test_non_hardcore_always_preserves_verified_guard(self):
        for mode in ("lite", "standard", "wow"):
            for seed in range(300):
                healthy = [NAMES[seed % 3]]
                wave = chaos.plan(mode, random.Random(seed), healthy)
                self.assertEqual(wave["guard"], healthy[0])
                self.assertNotIn(healthy[0], [fault["proxy"] for fault in wave["faults"]])
                self.assertLessEqual(len(wave["faults"]), 2)

    def test_hardcore_can_fault_every_server_but_has_bounded_recovery(self):
        waves = [chaos.plan("hardcore", random.Random(seed), NAMES) for seed in range(30)]
        self.assertTrue(any(len(wave["faults"]) == 3 for wave in waves))
        for wave in waves:
            self.assertLessEqual(wave["duration"], 40)
            self.assertGreaterEqual(wave["recovery"], 5)

    def test_seed_replays_plans(self):
        left, right = random.Random(42), random.Random(42)
        self.assertEqual(
            [chaos.plan("wow", left, NAMES) for _ in range(10)],
            [chaos.plan("wow", right, NAMES) for _ in range(10)],
        )

    def test_waves_and_handoffs_never_fault_all_paths(self):
        for mode in ("lite", "standard", "wow"):
            client = FakeClient()
            clock = Clock()
            chaos.run(client, mode, random.Random(19), clock, lambda: NAMES, cycles=40)
            for states in client.mutations:
                self.assertTrue(any(
                    state["enabled"] and not state["toxics"]
                    for state in states.values()
                ))
            self.assert_clean(client)
            self.assertEqual(len(clock.waits), 80)

    def test_partial_apply_failure_restores_every_path(self):
        client = FakeClient()
        client.states[NAMES[0]]["enabled"] = False
        client.fail_toxic = True
        with self.assertRaisesRegex(OSError, "creation failure"):
            chaos.run(client, "lite", random.Random(4), Clock(), lambda: NAMES, cycles=1)
        self.assert_clean(client)

    def test_interruption_restores_without_waiting_for_recovery(self):
        client = FakeClient()
        clock = Clock(interrupt=True)
        chaos.run(client, "wow", random.Random(8), clock, lambda: NAMES)
        self.assert_clean(client)
        self.assertEqual(len(clock.waits), 2)

    def test_missing_healthy_guard_fails_without_injecting(self):
        client = FakeClient()
        with self.assertRaisesRegex(RuntimeError, "No verified healthy"):
            chaos.run(client, "standard", random.Random(1), Clock(), lambda: [], cycles=1)
        self.assert_clean(client)
        self.assertEqual(client.mutations, [])

    def test_restore_failure_is_reported_and_other_paths_are_still_restored(self):
        client = FakeClient()
        for state in client.states.values():
            state["enabled"] = False
        client.restore_failures.add(NAMES[0])
        with self.assertLogs("lde-chaos", level="ERROR"):
            with self.assertRaisesRegex(RuntimeError, f"{NAMES[0]}.*injected API failure"):
                client.restore()
        self.assertTrue(client.states[NAMES[1]]["enabled"])
        self.assertTrue(client.states[NAMES[2]]["enabled"])

    def test_restore_rechecks_state_after_a_mutation_succeeds_but_response_times_out(self):
        for timed_out_method in ("DELETE", "POST"):
            with self.subTest(method=timed_out_method):
                client = FakeClient()
                client.states[NAMES[0]]["enabled"] = False
                client.states[NAMES[0]]["toxics"] = [{"name": "lde-upstream"}]
                request = client.request
                timed_out = False
                mutations = []

                def uncertain_response(method, path, body=None):
                    nonlocal timed_out
                    result = request(method, path, body)
                    if method != "GET":
                        mutations.append((method, path))
                    if method == timed_out_method and not timed_out:
                        timed_out = True
                        raise TimeoutError("response timed out after applying change")
                    return result

                with patch.object(client, "request", side_effect=uncertain_response):
                    with self.assertLogs("lde-chaos", level="WARNING"):
                        chaos.run(client, "off", random.Random(1), Clock(), lambda: NAMES)
                self.assert_clean(client)
                self.assertEqual(len([m for m in mutations if m[0] == "DELETE"]), 1)
                self.assertEqual(len([m for m in mutations if m[0] == "POST"]), 1)

    def test_restore_waits_for_slow_toxic_removal(self):
        backend = FakeClient()
        backend.states[NAMES[0]]["toxics"] = [{"name": "lde-upstream"}]

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                body = json.dumps(backend.request("GET", self.path)).encode()
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_DELETE(self):
                time.sleep(5)
                backend.request("DELETE", self.path)
                self.send_response(204)
                self.end_headers()

            def log_message(self, _format, *args):
                pass

        with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
            worker = threading.Thread(target=server.serve_forever)
            worker.start()
            try:
                chaos.Client(f"http://127.0.0.1:{server.server_port}").restore()
                self.assert_clean(backend)
            finally:
                server.shutdown()
                worker.join()

    def test_off_restores_stale_faults_and_waits_for_shutdown_without_probing(self):
        client = FakeClient()
        client.states[NAMES[0]]["enabled"] = False
        client.states[NAMES[1]]["toxics"] = [{"name": "lde-upstream"}]
        clock = Clock()
        chaos.run(client, "off", random.Random(1), clock, lambda: self.fail("unexpected probe"))
        self.assert_clean(client)
        self.assertEqual(clock.waits, [None])

    def test_mismatched_upstream_is_rejected_without_mutating(self):
        client = FakeClient()
        client.states[NAMES[0]]["upstream"] = "unrelated:4449"
        with self.assertRaisesRegex(ValueError, "Unexpected upstream"):
            chaos.run(client, "wow", random.Random(1), Clock(), lambda: NAMES, cycles=1)
        self.assertEqual(client.mutations, [])

    def test_api_canonical_dual_stack_listeners_are_accepted(self):
        client = FakeClient()
        for state in client.states.values():
            state["listen"] = state["listen"].replace("0.0.0.0", "[::]")
        client.validate()
        client.states[NAMES[0]]["listen"] = "[::]:1234"
        with self.assertRaisesRegex(ValueError, "Unexpected listen"):
            client.validate()

    def test_tls_health_probe_uses_ca_and_sni_and_excludes_failed_paths(self):
        with patch.object(chaos.ssl, "create_default_context") as context:
            with patch.object(chaos.socket, "create_connection") as connect:
                connect.side_effect = [OSError("unavailable"), connect.return_value, connect.return_value]
                with self.assertLogs("lde-chaos", level="WARNING"):
                    healthy = chaos.healthy_paths("http://toxiproxy:8474", "/trust/ca.crt")
                self.assertEqual(healthy, NAMES[1:])
                context.assert_called_once_with(cafile="/trust/ca.crt")
                for call in context.return_value.wrap_socket.call_args_list:
                    self.assertEqual(call.kwargs["server_hostname"], "MyServer")


@unittest.skipUnless(os.getenv("CHAOS_TEST_API"), "requires a dedicated LDE Toxiproxy")
class LiveChaosTests(unittest.TestCase):
    def setUp(self):
        self.api = os.environ["CHAOS_TEST_API"]
        self.ca = os.environ["CHAOS_TEST_CA"]
        self.client = chaos.Client(self.api)
        self.client.validate()
        self.addCleanup(self.client.restore)
        self.client.restore()

    def test_fault_types_preserve_guard_and_restore_tls(self):
        for kind in ("latency", "reset", "down", "stall", "bandwidth"):
            for name in NAMES[:2]:
                self.client.apply(chaos.make_fault(name, kind, chaos.MODES["wow"], random.Random(1)))
            host = urlsplit(self.api).hostname
            context = ssl.create_default_context(cafile=self.ca)
            with socket.create_connection((host, 7449), timeout=3) as connection:
                with context.wrap_socket(connection, server_hostname="MyServer"):
                    pass
            self.client.restore()
            self.assertEqual(chaos.healthy_paths(self.api, self.ca), NAMES)

    def test_reset_interrupts_an_established_tls_connection(self):
        host = urlsplit(self.api).hostname
        context = ssl.create_default_context(cafile=self.ca)
        with socket.create_connection((host, 5449), timeout=3) as connection:
            with context.wrap_socket(connection, server_hostname="MyServer") as secure:
                self.client.apply(chaos.make_fault(
                    NAMES[0], "reset", chaos.MODES["standard"], random.Random(1),
                ))
                try:
                    self.assertEqual(secure.recv(1), b"")
                except (ConnectionResetError, ssl.SSLEOFError):
                    pass

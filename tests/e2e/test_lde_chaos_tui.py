"""Host-side chaos controls, tested without Docker or product builds."""

import asyncio
import copy
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import importlib.util
import json
from pathlib import Path
import sys
import threading
import time
import unittest
from urllib.parse import unquote


TUI = Path(__file__).resolve().parents[2] / "lde" / "containers" / "chaos" / "tui.py"
if not TUI.is_file():
    raise unittest.SkipTest("LDE TUI is not included in this source image")
try:
    import textual
except ModuleNotFoundError:
    raise unittest.SkipTest("Install chaos/requirements-tui.txt to test the TUI") from None

sys.path.insert(0, str(TUI.parent))
try:
    SPEC = importlib.util.spec_from_file_location("lde_chaos_tui", TUI)
    tui = importlib.util.module_from_spec(SPEC)
    SPEC.loader.exec_module(tui)
finally:
    sys.path.pop(0)


class FakeClient:
    base_url = "http://fake:8474"

    def __init__(self):
        self.states = {
            proxy["name"]: {**copy.deepcopy(proxy), "toxics": []}
            for proxy in tui.PROXIES
        }
        self.writes = []
        self.fail_read = False
        self.fail_write = False
        self.fail_after = None
        self.delay = 0

    def request(self, method, path, body=None):
        if self.delay:
            time.sleep(self.delay)
        if method == "GET":
            if self.fail_read:
                raise OSError("injected read failure")
            return copy.deepcopy(self.states)
        if self.fail_write or self.fail_after == len(self.writes):
            raise OSError("injected write failure")
        self.writes.append((method, path, copy.deepcopy(body)))
        parts = path.split("/")
        state = self.states[parts[2]]
        if method == "DELETE":
            name = unquote(parts[4])
            state["toxics"] = [toxic for toxic in state["toxics"] if toxic["name"] != name]
        elif len(parts) == 3:
            state.update(body)
        else:
            if any(toxic["name"] == body["name"] for toxic in state["toxics"]):
                raise ValueError("duplicate toxic name")
            state["toxics"].append(copy.deepcopy(body))


def toxic(kind="latency", stream="upstream", name="lde-upstream", toxicity=1):
    return {
        "name": name, "type": kind, "stream": stream,
        "toxicity": toxicity, "attributes": {"latency": 900},
    }


class ControlsTests(unittest.TestCase):
    def setUp(self):
        self.client = FakeClient()
        self.name = tui.NAMES[0]

    def test_multiple_defects_have_unique_names_and_targeted_removal(self):
        for kind in ("latency", "stall", "bandwidth"):
            tui.set_defect(self.client, self.name, kind, True, "standard")
        state = self.client.states[self.name]
        self.assertEqual(len({entry["name"] for entry in state["toxics"]}), 6)
        state["toxics"].append(toxic("slicer", name="external/odd name"))
        tui.set_defect(self.client, self.name, "stall", False, "standard")
        self.assertEqual(
            [entry["type"] for entry in state["toxics"]],
            ["latency", "latency", "bandwidth", "bandwidth", "slicer"],
        )
        self.assertEqual(self.client.states[tui.NAMES[1]]["toxics"], [])

    def test_controller_toxics_are_observed_and_removed_by_type(self):
        state = self.client.states[self.name]
        state["toxics"] = [
            toxic(), toxic("timeout", "downstream", "lde-downstream"),
        ]
        self.assertTrue(tui.selected(state, "latency"))
        self.assertTrue(tui.selected(state, "stall"))
        tui.set_defect(self.client, self.name, "latency", False, "lite")
        self.assertEqual([entry["type"] for entry in state["toxics"]], ["timeout"])

    def test_reset_cuts_connections_but_preserves_disabled_state_and_other_faults(self):
        for initially_enabled in (True, False):
            with self.subTest(enabled=initially_enabled):
                client = FakeClient()
                state = client.states[self.name]
                state["enabled"] = initially_enabled
                state["toxics"] = [toxic()]
                tui.set_defect(client, self.name, "reset", True, "standard")
                self.assertEqual(state["enabled"], initially_enabled)
                self.assertTrue(tui.selected(state, "latency"))
                self.assertTrue(tui.selected(state, "reset"))
                flags = [body for _, path, body in client.writes if path.endswith(self.name)]
                self.assertEqual(flags, [{"enabled": False}, {"enabled": True}] if initially_enabled else [])

    def test_disconnect_and_reconnect_preserve_toxics(self):
        state = self.client.states[self.name]
        state["toxics"] = [toxic()]
        tui.set_defect(self.client, self.name, "down", True, "standard")
        self.assertEqual(tui.status(state), ("disconnected", "DISCONNECTED"))
        tui.set_defect(self.client, self.name, "down", False, "standard")
        self.assertEqual(tui.status(state), ("faulted", "DEFECTS ACTIVE"))
        self.assertEqual(len(state["toxics"]), 1)

    def test_zero_toxicity_and_unknown_active_toxics(self):
        state = self.client.states[self.name]
        state["toxics"] = [toxic(toxicity=0)]
        self.assertTrue(tui.selected(state, "latency"))
        self.assertEqual(tui.status(state)[0], "clear")
        state["toxics"].append(toxic("slicer", name="external"))
        self.assertEqual(tui.status(state)[0], "faulted")

    def test_new_defects_reuse_each_mode_parameters(self):
        for mode, preset in tui.MODES.items():
            tui.set_defect(self.client, self.name, "latency", True, mode)
            tui.set_defect(self.client, self.name, "bandwidth", True, mode)
            for entry in self.client.states[self.name]["toxics"]:
                if entry["type"] == "latency":
                    delay = entry["attributes"]["latency"]
                    self.assertGreaterEqual(delay, preset.latency[0])
                    self.assertLessEqual(delay, preset.latency[1])
                    self.assertEqual(entry["attributes"]["jitter"], delay // 4)
                if entry["type"] == "bandwidth":
                    self.assertEqual(entry["attributes"]["rate"], preset.bandwidth)

    def test_unmanaged_and_missing_proxies_cannot_be_mutated(self):
        self.client.states["unrelated"] = {"enabled": True, "toxics": []}
        self.assertNotIn("unrelated", tui.read_states(self.client))
        with self.assertRaisesRegex(ValueError, "Unmanaged"):
            tui.set_defect(self.client, "unrelated", "down", True, "standard")
        del self.client.states[self.name]
        with self.assertRaisesRegex(ValueError, "Missing"):
            tui.set_defect(self.client, self.name, "down", True, "standard")
        self.assertEqual(self.client.writes, [])

    def test_partial_failure_is_raised_and_actual_state_remains_readable(self):
        self.client.fail_after = 1
        with self.assertRaisesRegex(OSError, "write failure"):
            tui.set_defect(self.client, self.name, "latency", True, "standard")
        state = tui.read_states(self.client)[self.name]
        self.assertEqual(len(state["toxics"]), 1)
        self.assertTrue(tui.selected(state, "latency"))

    def test_malformed_api_state_is_reported_before_mutation(self):
        state = self.client.states[self.name]
        state["toxics"] = [{"name": "incomplete"}]
        with self.assertRaisesRegex(ValueError, "Invalid toxic"):
            tui.set_defect(self.client, self.name, "down", True, "standard")
        self.assertEqual(self.client.writes, [])

    def test_http_client_round_trip_uses_toxiproxy_api(self):
        backend = self.client

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                payload = json.dumps(backend.request("GET", self.path)).encode()
                self.send_response(200)
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

            def do_POST(self):
                body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                backend.request("POST", self.path, body)
                self.send_response(204)
                self.end_headers()

            def do_DELETE(self):
                backend.request("DELETE", self.path)
                self.send_response(204)
                self.end_headers()

            def log_message(self, _format, *args):
                pass

        with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
            worker = threading.Thread(target=server.serve_forever)
            worker.start()
            try:
                client = tui.Client(f"http://127.0.0.1:{server.server_port}")
                tui.set_defect(client, self.name, "latency", True, "standard")
                self.assertTrue(tui.selected(tui.read_states(client)[self.name], "latency"))
                tui.set_defect(client, self.name, "latency", False, "standard")
                self.assertEqual(tui.read_states(client)[self.name]["toxics"], [])
            finally:
                server.shutdown()
                worker.join()


class InterfaceTests(unittest.IsolatedAsyncioTestCase):
    async def settled(self, app, pilot):
        for _ in range(100):
            await pilot.pause(0.02)
            if not app.busy:
                return
        self.fail("UI operation did not settle")

    async def test_external_changes_refresh_without_writes_and_status_precedence(self):
        client = FakeClient()
        app = tui.ChaosTui(client)
        async with app.run_test(size=(110, 40)) as pilot:
            await self.settled(app, pilot)
            self.assertTrue(app.query_one("#server-0").has_class("clear"))
            state = client.states[tui.NAMES[0]]
            state["toxics"] = [toxic()]
            app.action_refresh()
            await self.settled(app, pilot)
            self.assertTrue(app.query_one("#defect-0-latency").value)
            self.assertTrue(app.query_one("#server-0").has_class("faulted"))
            state["enabled"] = False
            app.action_refresh()
            await self.settled(app, pilot)
            self.assertTrue(app.query_one("#server-0").has_class("disconnected"))
            self.assertTrue(app.query_one("#defect-0-down").value)
        self.assertEqual(client.writes, [])

    async def test_checkbox_and_header_actions_and_faults_survive_exit(self):
        client = FakeClient()
        app = tui.ChaosTui(client)
        async with app.run_test(size=(110, 40)) as pilot:
            await self.settled(app, pilot)
            await pilot.click("#defect-0-latency")
            await self.settled(app, pilot)
            await pilot.click("#defect-0-bandwidth")
            await self.settled(app, pilot)
            await pilot.click("#server-0")
            await self.settled(app, pilot)
            self.assertTrue(app.query_one("#defect-0-down").value)
            await pilot.click("#server-0")
            await self.settled(app, pilot)
            self.assertFalse(app.query_one("#defect-0-down").value)
            await pilot.press("q")
        state = client.states[tui.NAMES[0]]
        self.assertTrue(tui.selected(state, "latency"))
        self.assertTrue(tui.selected(state, "bandwidth"))
        self.assertTrue(state["enabled"])

    async def test_one_to_three_servers_keep_missing_controls_disabled(self):
        for count in (1, 2, 3):
            client = FakeClient()
            client.states = {name: client.states[name] for name in tui.NAMES[:count]}
            app = tui.ChaosTui(client)
            async with app.run_test(size=(90, 30)) as pilot:
                await self.settled(app, pilot)
                for index in range(3):
                    self.assertEqual(app.query_one(f"#server-{index}").disabled, index >= count)
                    self.assertEqual(app.query_one(f"#defect-{index}-latency").disabled, index >= count)
            self.assertEqual(client.writes, [])

    async def test_read_failure_disables_controls_then_recovers(self):
        client = FakeClient()
        app = tui.ChaosTui(client)
        async with app.run_test(size=(110, 40)) as pilot:
            await self.settled(app, pilot)
            client.fail_read = True
            app.action_refresh()
            await self.settled(app, pilot)
            self.assertTrue(app.stale)
            self.assertTrue(app.query_one("#server-0").has_class("unavailable"))
            self.assertTrue(app.query_one("#defect-0-latency").disabled)
            self.assertIn("stale", str(app.query_one("#connection").render()))
            client.fail_read = False
            app.action_refresh()
            await self.settled(app, pilot)
            self.assertFalse(app.stale)
            self.assertFalse(app.query_one("#server-0").disabled)

    async def test_partial_write_failure_reports_error_and_refreshes_checkboxes(self):
        client = FakeClient()
        client.fail_after = 1
        app = tui.ChaosTui(client)
        async with app.run_test(size=(110, 40)) as pilot:
            await self.settled(app, pilot)
            await pilot.click("#defect-0-latency")
            await self.settled(app, pilot)
            self.assertIn("partially applied", app.action_message)
            self.assertTrue(app.query_one("#defect-0-latency").value)
            self.assertTrue(app.query_one("#server-0").has_class("faulted"))
            self.assertEqual(len(client.states[tui.NAMES[0]]["toxics"]), 1)

    async def test_slow_api_keeps_event_loop_responsive_and_serializes_requests(self):
        client = FakeClient()
        app = tui.ChaosTui(client)
        async with app.run_test(size=(110, 40)) as pilot:
            await self.settled(app, pilot)
            client.delay = 0.1
            app.start_sync((tui.NAMES[0], "down", True, "standard"))
            app.start_sync((tui.NAMES[1], "down", True, "standard"))
            await asyncio.sleep(0.02)
            self.assertTrue(app.busy)
            self.assertTrue(app.query_one("#server-0").disabled)
            await self.settled(app, pilot)
            self.assertEqual(len(client.writes), 1)
            self.assertFalse(client.states[tui.NAMES[0]]["enabled"])
            self.assertTrue(client.states[tui.NAMES[1]]["enabled"])

    async def test_manual_action_during_poll_is_queued_and_severity_changes_are_read_only(self):
        client = FakeClient()
        app = tui.ChaosTui(client)
        async with app.run_test(size=(110, 40)) as pilot:
            await self.settled(app, pilot)
            app.query_one("#severity").value = "hardcore"
            await pilot.pause()
            self.assertEqual(app.mode, "hardcore")
            self.assertEqual(client.writes, [])
            client.delay = 0.1
            app.action_refresh()
            self.assertTrue(app.busy)
            self.assertFalse(app.query_one("#server-0").disabled)
            app.start_sync((tui.NAMES[0], "bandwidth", True, app.mode))
            self.assertTrue(app.query_one("#server-0").disabled)
            await self.settled(app, pilot)
            state = client.states[tui.NAMES[0]]
            self.assertEqual(len(state["toxics"]), 2)
            self.assertEqual(
                [entry["attributes"]["rate"] for entry in state["toxics"]],
                [tui.MODES["hardcore"].bandwidth] * 2,
            )

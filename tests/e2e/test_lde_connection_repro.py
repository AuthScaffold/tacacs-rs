"""Focused tests for the isolated connection reproduction harness."""

import importlib.util
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
from unittest.mock import Mock


DIRECTORY = Path(__file__).resolve().parents[2] / "lde/connection-repro"
if not DIRECTORY.is_dir():
    raise unittest.SkipTest("Connection reproduction harness is not included")


def load(name):
    spec = importlib.util.spec_from_file_location(name, DIRECTORY / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


host = load("run")
worker = load("experiment")


class ConnectionReproTests(unittest.TestCase):
    def test_connections_are_gauges_not_boolean_strings(self):
        stats = {"server": [{
            "name": "one",
            "tacacsrs:diagnostics": {
                "connected": "2", "connecting": "0", "connection-policy": {},
            },
        }]}
        self.assertFalse(worker.all_cold(worker.endpoint_state(stats)))
        stats["server"][0]["tacacsrs:diagnostics"]["connected"] = "0"
        self.assertTrue(worker.all_cold(worker.endpoint_state(stats)))
        stats["server"][0]["tacacsrs:diagnostics"]["connecting"] = "1"
        self.assertFalse(worker.all_cold(worker.endpoint_state(stats)))
        self.assertFalse(worker.all_cold([]))

    def test_outcome_deltas_join_by_service_and_operation(self):
        before = [
            {"service": "tacacs-proxy", "operation": "accounting", "successes": "5", "execution-failures": "2"},
            {"service": "client-api", "operation": "accounting", "successes": "1", "execution-failures": "0"},
        ]
        after = [
            {"service": "client-api", "operation": "accounting", "successes": "1", "execution-failures": "0"},
            {"service": "tacacs-proxy", "operation": "accounting", "successes": "8", "execution-failures": "6"},
        ]
        result = worker.counter_delta(before, after)
        self.assertEqual(result[0]["successes"], 0)
        self.assertEqual(result[1]["successes"], 3)
        self.assertEqual(result[1]["execution-failures"], 4)

    def test_short_lived_connections_still_arm_outage_detection(self):
        stats = {"server": [{"statistics": {"tacacsrs:connection-successes": "1"}}]}
        self.assertTrue(worker.has_connected(stats))
        stats["server"][0]["statistics"]["tacacsrs:connection-successes"] = "0"
        self.assertFalse(worker.has_connected(stats))

    @unittest.skipUnless(shutil.which("openssl"), "requires OpenSSL")
    def test_fresh_ca_issues_distinct_certificates_for_the_same_sni(self):
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory)
            host.make_pki(target)
            serials = set()
            for index in range(1, 4):
                certificate = target / "certificates" / str(index) / "server.crt"
                serials.add(subprocess.check_output(
                    ["openssl", "x509", "-in", str(certificate), "-noout", "-serial"],
                    text=True,
                ))
                subprocess.run(
                    ["openssl", "verify", "-CAfile", str(target / "public/ca.crt"),
                     "-verify_hostname", "MyServer", str(certificate)],
                    stdout=subprocess.DEVNULL, check=True,
                )
            self.assertEqual(len(serials), 3)
            subprocess.run(
                ["openssl", "crl", "-inform", "DER", "-in", str(target / "public/ca.crl"),
                 "-CAfile", str(target / "public/ca.crt"), "-verify", "-noout"],
                stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, check=True,
            )


class ScenarioTests(unittest.IsolatedAsyncioTestCase):
    async def test_control_scenarios_only_probe_or_mutate_when_selected(self):
        async def sleep(_seconds):
            pass

        for scenario, probes, faults in [
            ("baseline", 0, 0), ("probes", 1, 0),
            ("latency", 1, 1), ("latency-no-probes", 0, 1),
        ]:
            with self.subTest(scenario=scenario):
                client = Mock()
                probe = Mock(return_value=["one", "two", "three"])
                settings = {"scenario": scenario, "warmup": 0, "time_scale": 1,
                            "waves": host.WAVES[:1]}
                await worker.run_waves(settings, client, probe, Mock(), sleep)
                self.assertEqual(probe.call_count, probes)
                self.assertEqual(client.apply.call_count, faults)
                self.assertEqual(client.restore.call_count, faults)

    async def test_partial_fault_application_is_restored_and_reported(self):
        async def sleep(_seconds):
            pass

        client = Mock()
        client.apply.side_effect = OSError("injected API failure")
        settings = {"scenario": "latency", "warmup": 0, "time_scale": 1,
                    "waves": host.WAVES[:1]}
        with self.assertRaisesRegex(OSError, "injected API failure"):
            await worker.run_waves(settings, client, lambda: ["one", "two", "three"], Mock(), sleep)
        client.restore.assert_called_once()


if __name__ == "__main__":
    unittest.main()

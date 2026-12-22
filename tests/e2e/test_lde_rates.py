"""Offline checks for open-loop fleet experiments."""

from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[2]
with patch.object(sys, "path", [str(ROOT / "lde/labs/runner"), *sys.path]):
    import rates
    import reporting


class ArrivalTests(unittest.TestCase):
    def test_trace_preserves_silence_and_independent_device_mix(self):
        for shape in ("even", "random", "burst"):
            timing = rates.arrivals([[10, 20], [0, 0], [10, 20]], shape, 69)
            self.assertEqual(timing, rates.arrivals([[10, 20], [0, 0], [10, 20]], shape, 69))
            self.assertEqual(len(timing), 60)
            self.assertEqual(sorted(timing, key=lambda r: r[0]), timing)
            self.assertFalse(any(1_000_000 <= t < 2_000_000 for t, _, _ in timing))
            for device, expected in enumerate((1, 2)):
                self.assertEqual(sum(d == device and op == "accounting" for _, d, op in timing),
                                 expected)

    def test_microbursts_change_spacing_without_changing_demand(self):
        timing = rates.arrivals([[100]], "burst", 69)
        self.assertEqual([t for t, _, _ in timing], [i // 10 * 100_000 for i in range(100)])


class ReportTests(unittest.TestCase):
    def test_latency_includes_driver_lag_but_excludes_failed_requests(self):
        with TemporaryDirectory() as tmp:
            workload = Path(tmp) / "workload.csv"
            workload.write_text("scheduled_us,started_us,finished_us,outcome\n"
                                "0,10,1000,success\n500,900,1000000,timeout\n")
            metrics = reporting.request_metrics(workload, 2)
            self.assertEqual(metrics["success_ms"]["99"], 1)
            self.assertEqual(metrics["driver_p99_ms"], 0.4)
            self.assertEqual(metrics["outcomes"], {"success": 1, "timeout": 1})
            with self.assertRaisesRegex(RuntimeError, "every scheduled request"):
                reporting.request_metrics(workload, 3)

    def test_all_failed_trial_does_not_report_zero_latency(self):
        result = {
            "mode": "fixed", "window": 56, "seconds": 1, "devices_offered": 1,
            "raised": False, "outcomes": {"timeout": 5}, "driver_p99_ms": 2,
            "success_ms": dict.fromkeys(("50", "99", "99.9")),
            "regional_sessions": {f"lde-region-{i}": 0 for i in range(1, 4)},
            "backends": {}, "counts_match": True,
        }
        with TemporaryDirectory() as tmp:
            reporting.comparison(Path(tmp), [result])
            html = (Path(tmp) / "index.html").read_text(encoding="utf-8")
            self.assertIn("No successful replies", html)
            self.assertIn("1-fixed/summary.json", html)

    def test_backend_counts_sum_connections_but_keep_the_per_connection_peak(self):
        summary = reporting.backend_totals(
            "tacplus-1-1-1 | processed=321 rejected=1 peak_processing=5 pauses=3\n"
            "tacplus-1-1-1 | processed=20 rejected=0 peak_processing=4 pauses=1\n"
            "tacplus-2-3-1 | processed=7 rejected=0 peak_processing=2 pauses=0\n")
        self.assertEqual(summary["tacplus-1-1"], {
            "processed": 341, "rejected": 1, "peak_processing": 5, "pauses": 4,
        })
        self.assertEqual(summary["tacplus-2-3"]["processed"], 7)

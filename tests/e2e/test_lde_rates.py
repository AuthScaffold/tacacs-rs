"""Offline checks for open-loop fleet experiments."""

import importlib.util
from pathlib import Path
import unittest


ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location("rates", ROOT / "lde/labs/runner/rates.py")
rates = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(rates)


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

    def test_backend_counts_sum_connections_but_keep_the_per_connection_peak(self):
        summary = rates.backend_totals(
            "tacplus-1-1-1 | processed=321 rejected=1 peak_processing=5 pauses=3\n"
            "tacplus-1-1-1 | processed=20 rejected=0 peak_processing=4 pauses=1\n"
            "tacplus-2-3-1 | processed=7 rejected=0 peak_processing=2 pauses=0\n")
        self.assertEqual(summary["tacplus-1-1"], {
            "processed": 341, "rejected": 1, "peak_processing": 5, "pauses": 4,
        })
        self.assertEqual(summary["tacplus-2-3"]["processed"], 7)

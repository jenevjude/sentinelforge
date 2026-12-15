"""Phase 6 performance benchmark gate for 10,000-signal correlation (<2s)."""
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from src.sentinelforge.correlation.benchmark import run_correlation_benchmark


class TestBenchmarkPhase6(unittest.TestCase):
    def test_10k_signal_correlation_completes_under_two_seconds(self):
        result = run_correlation_benchmark(count=10_000, budget_seconds=2.0, seed=42)
        self.assertEqual(result.signal_count, 10_000)
        self.assertGreater(result.incident_count, 0)
        self.assertTrue(
            result.passed,
            f"10,000-signal correlation took {result.elapsed_seconds}s (budget < {result.budget_seconds}s)",
        )


if __name__ == "__main__":
    unittest.main()

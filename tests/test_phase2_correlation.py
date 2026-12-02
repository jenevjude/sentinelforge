"""Phase 2 unit tests for weighted correlation, lateral movement, tactics, sliding window, suppression, graphs, and merge."""
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from src.sentinelforge.correlation.engine import compute_edge_weight, correlate_signals
from src.sentinelforge.correlation.lateral import detect_lateral_movement
from src.sentinelforge.models import SecuritySignal


class TestCorrelationPhase2(unittest.TestCase):
    def test_weighted_edge_decay_separates_weak_stale_links(self):
        s1 = SecuritySignal(
            signal_id="w1",
            source="edr",
            timestamp="2025-01-01T00:00:00Z",
            entity_type="host",
            entity_id="host:APP-1",
            host="APP-1",
            event_type="suspicious_login",
            severity="HIGH",
        )
        s2 = SecuritySignal(
            signal_id="w2",
            source="edr",
            timestamp="2025-01-02T12:00:00Z",
            entity_type="host",
            entity_id="host:APP-1",
            host="APP-1",
            event_type="process_start",
            severity="HIGH",
        )
        # 36h apart with 12h half-life -> 0.55 * (0.5 ** 3) = 0.0688
        weight = compute_edge_weight(s1, s2, window_hours=48.0, half_life_hours=12.0)
        self.assertLess(weight, 0.1)
        incidents = correlate_signals([s1, s2], half_life_hours=12.0, min_edge_weight=0.15)
        self.assertEqual(len(incidents), 2)

    def test_lateral_movement_chain_links_source_ip_pivots(self):
        s1 = SecuritySignal(
            signal_id="lat-1",
            source="edr",
            timestamp="2025-01-01T01:00:00Z",
            entity_type="host",
            entity_id="host:JUMP-01",
            host="JUMP-01",
            event_type="suspicious_login",
            severity="HIGH",
            details={"source_ip": "10.10.5.20"},
        )
        s2 = SecuritySignal(
            signal_id="lat-2",
            source="edr",
            timestamp="2025-01-01T01:05:00Z",
            entity_type="host",
            entity_id="host:DB-01",
            host="DB-01",
            event_type="smb_exec",
            severity="CRITICAL",
            details={"source_ip": "10.10.5.20"},
        )
        hops = detect_lateral_movement([s1, s2])
        self.assertEqual(len(hops), 1)
        self.assertEqual(hops[0].from_host, "JUMP-01")
        self.assertEqual(hops[0].to_host, "DB-01")
        self.assertEqual(hops[0].source_ip, "10.10.5.20")
        incidents = correlate_signals([s1, s2])
        self.assertEqual(len(incidents), 1)
        self.assertEqual(incidents[0].affected_hosts, ["DB-01", "JUMP-01"])


if __name__ == "__main__":
    unittest.main()

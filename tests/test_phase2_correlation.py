"""Phase 2 unit tests for weighted correlation, lateral movement, tactics, sliding window, suppression, graphs, and merge."""
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from src.sentinelforge.copilot.tactics import order_tactic_progression
from src.sentinelforge.correlation.engine import (
    compute_edge_weight,
    correlate_signals,
    correlate_sliding_window,
    merge_late_signals,
)
from src.sentinelforge.correlation.lateral import detect_lateral_movement
from src.sentinelforge.correlation.suppression import MaintenanceWindowRule, apply_suppression_rules
from src.sentinelforge.models import SecuritySignal
from src.sentinelforge.reporter.graph_export import to_dot, to_mermaid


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

    def test_tactic_progression_orders_kill_chain_stages(self):
        signals = [
            SecuritySignal("s1", "cloud", "2025-01-01T02:00:00Z", "resource", "s3", "aws-s3", "mass_data_access", "CRITICAL", "T1530"),
            SecuritySignal("s2", "edr", "2025-01-01T01:00:00Z", "user", "user:a", "WS-1", "suspicious_login", "HIGH", "T1078"),
            SecuritySignal("s3", "edr", "2025-01-01T01:20:00Z", "process", "lsass", "WS-1", "credential_dumping_attempt", "CRITICAL", "T1003"),
            SecuritySignal("s4", "cloud", "2025-01-01T01:30:00Z", "user", "user:a", "aws-console", "privilege_escalation", "CRITICAL", "T1078.004"),
        ]
        ordered = order_tactic_progression(signals)
        self.assertEqual(ordered, ["Initial Access", "Privilege Escalation", "Credential Access", "Collection"])

    def test_sliding_window_correlates_slow_and_low_multiday_campaign(self):
        signals = [
            SecuritySignal("sl-1", "edr", "2025-01-01T09:00:00Z", "user", "user:alice", "WS-1", "suspicious_login", "MEDIUM", "T1078"),
            SecuritySignal("sl-2", "edr", "2025-01-02T18:00:00Z", "user", "user:alice", "WS-1", "credential_dumping_attempt", "HIGH", "T1003"),
            SecuritySignal("sl-3", "cloud", "2025-01-04T06:00:00Z", "user", "user:alice", "aws-console", "privilege_escalation", "CRITICAL", "T1078.004"),
            SecuritySignal("sl-4", "cloud", "2025-01-05T18:00:00Z", "resource", "s3", "aws-s3", "mass_data_access", "CRITICAL", "T1530", {"user": "alice"}),
        ]
        incidents = correlate_sliding_window(signals, hop_hours=40.0, max_campaign_days=7.0)
        self.assertEqual(len(incidents), 1)
        self.assertEqual(len(incidents[0].signals), 4)

    def test_maintenance_window_suppression_filters_approved_activity(self):
        rule = MaintenanceWindowRule(
            rule_id="MW-2025-01",
            reason="Scheduled patch Sunday",
            start_ts="2025-01-05T02:00:00Z",
            end_ts="2025-01-05T04:00:00Z",
            hosts=["SRV-PATCH-01"],
            event_types=["privilege_escalation"],
        )
        s_in = SecuritySignal("m1", "cloud", "2025-01-05T03:00:00Z", "user", "user:ops", "SRV-PATCH-01", "privilege_escalation", "HIGH")
        s_out = SecuritySignal("m2", "cloud", "2025-01-05T05:00:00Z", "user", "user:ops", "SRV-PATCH-01", "privilege_escalation", "HIGH")
        kept, suppressed = apply_suppression_rules([s_in, s_out], [rule])
        self.assertEqual([s.signal_id for s in kept], ["m2"])
        self.assertEqual([s.signal_id for s in suppressed], ["m1"])
        self.assertEqual(suppressed[0].details.get("suppressed_by_rule"), "MW-2025-01")

    def test_graph_exporters_emit_mermaid_and_dot(self):
        signals = [
            SecuritySignal("g1", "edr", "2025-01-01T00:00:00Z", "user", "user:alice", "WS-1", "suspicious_login", "HIGH", "T1078"),
            SecuritySignal("g2", "cloud", "2025-01-01T00:05:00Z", "user", "user:alice", "aws-console", "privilege_escalation", "CRITICAL", "T1078.004"),
        ]
        inc = correlate_signals(signals)[0]
        mermaid = to_mermaid(inc)
        dot = to_dot(inc)
        self.assertIn("flowchart LR", mermaid)
        self.assertIn("user:alice", mermaid)
        self.assertIn("T1078.004", mermaid)
        self.assertIn(f'digraph "{inc.incident_id}"', dot)
        self.assertIn("->", dot)

    def test_merge_late_signals_bridges_two_open_incidents(self):
        # Case A: host WS-10 (no user); Case B: user alice on aws-console
        s_host = SecuritySignal("b1", "edr", "2025-01-01T00:00:00Z", "host", "host:WS-10", "WS-10", "credential_dumping_attempt", "CRITICAL", "T1003")
        s_cloud = SecuritySignal("b2", "cloud", "2025-01-01T00:10:00Z", "user", "user:alice", "aws-console", "privilege_escalation", "CRITICAL", "T1078.004")
        open_cases = correlate_signals([s_host, s_cloud])
        self.assertEqual(len(open_cases), 2)

        # Late-arriving EDR login on WS-10 by user:alice bridges Case A and Case B
        s_bridge = SecuritySignal("b3", "edr", "2025-01-01T00:02:00Z", "user", "user:alice", "WS-10", "suspicious_login", "HIGH", "T1078")
        merged = merge_late_signals(open_cases, [s_bridge])
        self.assertEqual(len(merged), 1)
        self.assertEqual(len(merged[0].signals), 3)
        self.assertEqual(merged[0].incident_id, "INC-0001")


if __name__ == "__main__":
    unittest.main()

"""Unit and integration tests for SentinelForge."""
import json
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from src.sentinelforge.ingestor.loader import load_signals
from src.sentinelforge.correlation.engine import correlate_signals
from src.sentinelforge.scoring.risk import score_incident, priority_from_score
from src.sentinelforge.response.gate import ResponseGate
from src.sentinelforge.reporter.report import to_json, to_markdown

SAMPLE_PATH = os.path.join(os.path.dirname(__file__), "..", "data", "signals", "sample_signals.json")


class TestSentinelForgePipeline(unittest.TestCase):
    def test_load_signals_sorted_chronologically(self):
        signals = load_signals(SAMPLE_PATH)
        self.assertEqual(len(signals), 7)
        timestamps = [s.timestamp for s in signals]
        self.assertEqual(timestamps, sorted(timestamps))

    def test_correlate_fuses_alice_and_workstation_42_into_one_p1_incident(self):
        signals = load_signals(SAMPLE_PATH)
        incidents = correlate_signals(signals, asset_criticality={"WORKSTATION-42": 1.1})
        self.assertEqual(len(incidents), 1)
        inc = incidents[0]
        self.assertEqual(inc.priority, "P1")
        self.assertGreaterEqual(inc.risk_score, 85.0)
        self.assertIn("T1003", inc.mitre_techniques)
        self.assertIn("T1078.004", inc.mitre_techniques)
        self.assertIn("WORKSTATION-42", inc.affected_hosts)
        # Benign bob INFO login should be filtered out of incidents
        sig_ids = {s.signal_id for s in inc.signals}
        self.assertNotIn("sig-edr-003", sig_ids)
        self.assertEqual(len(sig_ids), 6)

    def test_attack_chain_contains_evidence_citations(self):
        signals = load_signals(SAMPLE_PATH)
        incidents = correlate_signals(signals)
        chain = incidents[0].attack_chain_summary
        self.assertIn("[ref:sig-edr-001]", chain)
        self.assertIn("[ref:sig-edr-002]", chain)
        self.assertIn("[ref:sig-cloud-001]", chain)

    def test_approval_gate_blocks_unapproved_execution(self):
        signals = load_signals(SAMPLE_PATH)
        inc = correlate_signals(signals)[0]
        gate = ResponseGate()
        actions = gate.propose_actions_for_incident(inc)
        self.assertGreaterEqual(len(actions), 2)
        first = actions[0]
        self.assertEqual(first.status, "PENDING_APPROVAL")
        with self.assertRaises(PermissionError):
            gate.execute(first.action_id)

    def test_approval_then_execute_records_full_audit_trail(self):
        signals = load_signals(SAMPLE_PATH)
        inc = correlate_signals(signals)[0]
        gate = ResponseGate()
        actions = gate.propose_actions_for_incident(inc)
        target_act = actions[0]
        gate.approve(target_act.action_id, approver="soc-lead@corp.com")
        executed = gate.execute(target_act.action_id)
        self.assertEqual(executed.status, "EXECUTED")
        events = [e.event for e in gate.audit_log if e.action_id == target_act.action_id]
        self.assertEqual(events, ["ACTION_PROPOSED", "ACTION_APPROVED", "ACTION_EXECUTED"])

    def test_reject_prevents_execution(self):
        signals = load_signals(SAMPLE_PATH)
        inc = correlate_signals(signals)[0]
        gate = ResponseGate()
        act = gate.propose_actions_for_incident(inc)[0]
        gate.reject(act.action_id, approver="soc-lead@corp.com", reason="False positive confirmed")
        self.assertEqual(act.status, "REJECTED")
        with self.assertRaises(PermissionError):
            gate.execute(act.action_id)

    def test_reporters_generate_valid_json_and_markdown(self):
        signals = load_signals(SAMPLE_PATH)
        incidents = correlate_signals(signals)
        gate = ResponseGate()
        actions = gate.propose_actions_for_incident(incidents[0])
        parsed = json.loads(to_json(incidents, actions, gate.audit_log))
        self.assertEqual(parsed["incident_count"], 1)
        self.assertGreaterEqual(len(parsed["response_actions"]), 2)
        md = to_markdown(incidents, actions)
        self.assertIn("SentinelForge Cyber Fusion Incident Report", md)
        self.assertIn("Evidence-Cited Attack Chain", md)

    def test_priority_thresholds(self):
        self.assertEqual(priority_from_score(90.0), "P1")
        self.assertEqual(priority_from_score(65.0), "P2")
        self.assertEqual(priority_from_score(35.0), "P3")
        self.assertEqual(priority_from_score(10.0), "P4")
        self.assertEqual(score_incident([]), 0.0)


if __name__ == "__main__":
    unittest.main()

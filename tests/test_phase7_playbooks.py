"""Unit tests for Phase 7 ATT&CK tactic expansion, checklists, and playbooks."""
import os
import unittest

from src.sentinelforge.copilot.advisor import build_investigation_checklist, build_attack_chain
from src.sentinelforge.copilot.playbooks import render_playbook_markdown, select_playbooks_for_incident
from src.sentinelforge.copilot.tactics import (
    order_tactic_progression,
    resolve_tactic_for_technique,
    summarize_attack_coverage,
    tactic_for_signal,
)
from src.sentinelforge.correlation.engine import correlate_signals
from src.sentinelforge.ingestor.loader import load_signals
from src.sentinelforge.models import SecuritySignal


class TestPlaybooksPhase7(unittest.TestCase):
    def test_subtechnique_parent_fallback_and_new_tactics(self):
        self.assertEqual(resolve_tactic_for_technique("T1059.001"), "Execution")
        self.assertEqual(resolve_tactic_for_technique("T1059.009"), "Execution")
        self.assertEqual(resolve_tactic_for_technique("T1053.005"), "Persistence")
        self.assertEqual(resolve_tactic_for_technique("T1070.001"), "Defense Evasion")
        self.assertEqual(resolve_tactic_for_technique("T1021.002"), "Lateral Movement")
        self.assertEqual(resolve_tactic_for_technique("T1490"), "Impact")

        sig = SecuritySignal(
            signal_id="ev-1",
            source="edr",
            timestamp="2026-12-14T10:00:00Z",
            entity_type="host",
            entity_id="host:srv1",
            host="srv1",
            event_type="clear_event_log",
            severity="HIGH",
            mitre_technique=None,
            details={},
        )
        self.assertEqual(tactic_for_signal(sig), "Defense Evasion")

    def test_expanded_checklists_support_subtechniques_and_ransomware(self):
        checklist = build_investigation_checklist(["T1059.001", "T1053.005", "T1021.002", "T1490"])
        self.assertTrue(any("4104" in step for step in checklist["T1059.001"]))
        self.assertTrue(any("4698" in step for step in checklist["T1053.005"]))
        self.assertTrue(any("SMB" in step for step in checklist["T1021.002"]))
        self.assertTrue(any("shadow-copy" in step for step in checklist["T1490"]))

    def test_ransomware_multistage_dataset_triggers_all_new_playbooks(self):
        repo_root = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
        dataset = os.path.join(repo_root, "data", "signals", "ransomware_multistage.json")
        signals = load_signals(dataset)
        self.assertEqual(len(signals), 7)

        tactics = order_tactic_progression(signals)
        self.assertEqual(
            tactics,
            [
                "Initial Access",
                "Execution",
                "Persistence",
                "Defense Evasion",
                "Lateral Movement",
                "Impact",
            ],
        )

        coverage = summarize_attack_coverage(signals)
        self.assertIn("Impact", coverage)
        self.assertEqual(coverage["Impact"], ["T1490", "T1486"])

        incidents = correlate_signals(signals, min_severity="MEDIUM")
        self.assertEqual(len(incidents), 1)
        inc = incidents[0]
        self.assertEqual(inc.priority, "P1")

        playbooks = select_playbooks_for_incident(inc)
        pb_ids = [pb.playbook_id for pb in playbooks]
        self.assertEqual(
            pb_ids,
            ["PB-IA-01", "PB-EX-02", "PB-PS-06", "PB-DE-07", "PB-LM-05", "PB-IM-08"],
        )

        md = render_playbook_markdown(inc)
        self.assertIn("PB-IM-08", md)
        self.assertIn("PB-DE-07", md)
        chain = build_attack_chain(signals)
        self.assertIn("PowerShell Execution", chain)


if __name__ == "__main__":
    unittest.main()

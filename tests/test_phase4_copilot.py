"""Phase 4 unit tests for ATT&CK checklists and structured evidence tables."""
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from src.sentinelforge.copilot.advisor import (
    build_evidence_table,
    build_investigation_checklist,
    render_evidence_markdown_table,
)
from src.sentinelforge.copilot.executive import generate_executive_brief
from src.sentinelforge.copilot.feedback import FeedbackStore
from src.sentinelforge.copilot.ioc import extract_incident_iocs
from src.sentinelforge.copilot.playbooks import render_playbook_markdown, select_playbooks_for_incident
from src.sentinelforge.correlation.engine import correlate_signals
from src.sentinelforge.models import SecuritySignal
from src.sentinelforge.response.impact import preview_containment_impact


class TestCopilotPhase4(unittest.TestCase):
    def test_investigation_checklist_maps_attack_techniques(self):
        checklist = build_investigation_checklist(["T1003", "T1078.004", "T9999"])
        self.assertIn("T1003", checklist)
        self.assertTrue(any("lsass.exe" in item for item in checklist["T1003"]))
        self.assertIn("T1078.004", checklist)
        self.assertTrue(any("T9999" in item for item in checklist["T9999"]))

    def test_evidence_table_links_claims_to_signal_id_and_raw_fields(self):
        sigs = [
            SecuritySignal(
                "ev-1",
                "edr",
                "2025-01-01T00:00:00Z",
                "process",
                "process:lsass.exe",
                "WS-42",
                "credential_dumping_attempt",
                "CRITICAL",
                "T1003",
                {"command_line": "procdump -ma lsass.exe", "user": "alice"},
            )
        ]
        table = build_evidence_table(sigs)
        self.assertEqual(len(table), 1)
        self.assertEqual(table[0]["signal_id"], "ev-1")
        self.assertEqual(table[0]["raw_fields"]["command_line"], "procdump -ma lsass.exe")
        md = render_evidence_markdown_table(sigs)
        self.assertIn("`ev-1`", md)
        self.assertIn("command_line=procdump -ma lsass.exe", md)

    def test_markdown_playbooks_triggered_by_kill_chain_stage(self):
        sigs = [
            SecuritySignal("pb1", "edr", "2025-01-01T00:00:00Z", "user", "user:alice", "WS-42", "suspicious_login", "HIGH", "T1078"),
            SecuritySignal("pb2", "edr", "2025-01-01T00:02:00Z", "process", "process:lsass.exe", "WS-42", "credential_dumping_attempt", "CRITICAL", "T1003", {"user": "alice"}),
            SecuritySignal("pb3", "cloud", "2025-01-01T00:05:00Z", "user", "user:alice", "aws-console", "privilege_escalation", "CRITICAL", "T1078.004"),
        ]
        inc = correlate_signals(sigs)[0]
        selected = select_playbooks_for_incident(inc)
        self.assertEqual([p.playbook_id for p in selected], ["PB-IA-01", "PB-PE-03", "PB-CA-02"])
        md = render_playbook_markdown(inc)
        self.assertIn("[PB-CA-02]", md)
        self.assertIn("Approval-Gated Containment", md)

    def test_what_if_containment_impact_preview_estimates_blast_radius(self):
        from src.sentinelforge.models import ResponseAction

        sigs = [
            SecuritySignal("im1", "edr", "2025-01-01T00:00:00Z", "user", "user:alice", "WS-42", "credential_dumping_attempt", "CRITICAL", "T1003"),
        ]
        inc = correlate_signals(sigs)[0]
        action = ResponseAction("ACT-0001", inc.incident_id, "isolate_host", "WS-42", "LSASS dump")
        preview = preview_containment_impact(action, incident=inc)
        self.assertEqual(preview.blast_radius, "HIGH")
        self.assertTrue(preview.reversible)
        self.assertIn("user:alice", preview.affected_dependencies)

    def test_response_gate_previews_pending_actions(self):
        from src.sentinelforge.response.gate import ResponseGate

        sigs = [
            SecuritySignal("rg1", "edr", "2025-01-01T00:00:00Z", "user", "user:alice", "WS-42", "suspicious_login", "HIGH", "T1078"),
            SecuritySignal("rg2", "edr", "2025-01-01T00:02:00Z", "process", "process:lsass.exe", "WS-42", "credential_dumping_attempt", "CRITICAL", "T1003", {"user": "alice"}),
        ]
        inc = correlate_signals(sigs)[0]
        gate = ResponseGate()
        gate.propose_actions_for_incident(inc)
        previews = gate.preview_pending(incident=inc)
        self.assertGreaterEqual(len(previews), 2)
        self.assertEqual({p.action_type for p in previews}, {"isolate_host", "disable_session"})

    def test_executive_brief_summarizes_risk_tactics_and_containment(self):
        from src.sentinelforge.response.gate import ResponseGate

        sigs = [
            SecuritySignal("ex1", "edr", "2025-01-01T00:00:00Z", "user", "user:alice", "WS-42", "suspicious_login", "HIGH", "T1078"),
            SecuritySignal("ex2", "edr", "2025-01-01T00:02:00Z", "process", "process:lsass.exe", "WS-42", "credential_dumping_attempt", "CRITICAL", "T1003", {"user": "alice"}),
            SecuritySignal("ex3", "cloud", "2025-01-01T00:05:00Z", "user", "user:alice", "aws-console", "privilege_escalation", "CRITICAL", "T1078.004"),
        ]
        inc = correlate_signals(sigs)[0]
        gate = ResponseGate()
        actions = gate.propose_actions_for_incident(inc)
        brief = generate_executive_brief(inc, actions=actions)
        self.assertIn("Executive Brief: INC-0001 [P1]", brief)
        self.assertIn("awaiting human approval", brief)
        self.assertIn("T1003", brief)

    def test_feedback_store_tracks_verdicts_precision_and_jsonl_roundtrip(self):
        store = FeedbackStore()
        store.record("INC-0001", "True Positive", "analyst@corp.com", "Confirmed LSASS + S3 exfil")
        store.record("INC-0002", "Benign Positive", "analyst@corp.com", "Authorized pen-test")
        store.record("INC-0003", "False Positive", "analyst@corp.com", "Scanner noise")
        with self.assertRaises(ValueError):
            store.record("INC-0004", "UNKNOWN", "analyst@corp.com")

        summary = store.precision_summary()
        self.assertEqual(summary["total"], 3)
        self.assertEqual(summary["precision"], 0.5)

        with tempfile.NamedTemporaryFile("w", suffix=".jsonl", delete=False, encoding="utf-8") as tmp:
            fb_path = tmp.name
        try:
            store.save_jsonl(fb_path)
            reloaded = FeedbackStore.load_jsonl(fb_path)
            self.assertEqual(len(reloaded.for_incident("INC-0001")), 1)
            self.assertEqual(reloaded.precision_summary()["total"], 3)
        finally:
            os.unlink(fb_path)

    def test_ioc_extractor_collects_ips_hashes_domains_and_arns(self):
        fake_sha256 = "a" * 64
        sigs = [
            SecuritySignal(
                "ioc-1",
                "edr",
                "2025-01-01T00:00:00Z",
                "process",
                "process:dropper.exe",
                "WS-42",
                "malware_exec",
                "CRITICAL",
                "T1059",
                {
                    "sha256": fake_sha256,
                    "callback_domain": "c2.evil-example.xyz",
                    "remote_ip": "185.220.101.45",
                    "user": "alice",
                },
            ),
            SecuritySignal(
                "ioc-2",
                "cloud",
                "2025-01-01T00:02:00Z",
                "user",
                "arn:aws:iam::123456789012:user/alice",
                "aws-console",
                "privilege_escalation",
                "CRITICAL",
                "T1078.004",
                {"user": "alice"},
            ),
        ]
        inc = correlate_signals(sigs)[0]
        iocs = extract_incident_iocs(inc)
        self.assertEqual(iocs.ips, ["185.220.101.45"])
        self.assertEqual(iocs.hashes, [fake_sha256])
        self.assertEqual(iocs.domains, ["c2.evil-example.xyz"])
        self.assertEqual(iocs.arns, ["arn:aws:iam::123456789012:user/alice"])

    def test_reporter_embeds_executive_brief_and_iocs(self):
        import json
        from src.sentinelforge.reporter.report import to_json, to_markdown

        sigs = [
            SecuritySignal("rp1", "cloud", "2025-01-01T00:00:00Z", "user", "user:alice", "aws-s3", "mass_data_access", "CRITICAL", "T1530", {"ip": "185.220.101.45"}),
        ]
        inc = correlate_signals(sigs)[0]
        payload = json.loads(to_json([inc], [], []))
        self.assertIn("executive_brief", payload["incidents"][0])
        self.assertEqual(payload["incidents"][0]["iocs"]["ips"], ["185.220.101.45"])
        md = to_markdown([inc], [])
        self.assertIn("Extracted IOCs", md)
        self.assertIn("Executive Brief:", md)


if __name__ == "__main__":
    unittest.main()

"""Unit tests for Phase 8 compliance control mapping and posture reporting."""
import json
import os
import tempfile
import unittest

from src.sentinelforge.cli import main as cli_main
from src.sentinelforge.compliance import (
    compliance_to_json,
    compliance_to_markdown,
    map_incident_controls,
    summarize_compliance_posture,
)
from src.sentinelforge.correlation.engine import correlate_signals
from src.sentinelforge.ingestor.loader import load_signals
from src.sentinelforge.reporter.report import to_json, to_markdown


class TestCompliancePhase8(unittest.TestCase):
    def test_map_incident_controls_and_posture_summary(self):
        repo_root = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
        sigs = load_signals(os.path.join(repo_root, "data", "signals", "ransomware_multistage.json"))
        incidents = correlate_signals(sigs, min_severity="MEDIUM")
        self.assertEqual(len(incidents), 1)

        rep = map_incident_controls(incidents[0], now_ts="2026-12-14T11:30:00Z")
        self.assertFalse(rep.sla_breached)
        fw_ids = {(c.framework, c.control_id) for c in rep.controls}
        self.assertIn(("NIST-800-53", "CP-9"), fw_ids)
        self.assertIn(("CIS-v8", "CIS-11.2"), fw_ids)
        self.assertIn(("SOC2-CC", "CC7.4"), fw_ids)
        self.assertIn(("NIST-800-53", "IR-4"), fw_ids)

        summary = summarize_compliance_posture(incidents, now_ts="2026-12-14T12:30:00Z")
        self.assertEqual(summary.incident_count, 1)
        self.assertEqual(summary.sla_breached_count, 1)
        parsed = json.loads(compliance_to_json(summary))
        self.assertIn("NIST-800-53", parsed["controls_by_framework"])

        md = compliance_to_markdown(summary)
        self.assertIn("# SentinelForge Compliance Control Mapping Report", md)
        self.assertIn("BREACHED", md)

    def test_reporter_embeds_compliance_controls_in_json_and_markdown(self):
        repo_root = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
        sigs = load_signals(os.path.join(repo_root, "data", "signals", "sample_signals.json"))
        incidents = correlate_signals(sigs, min_severity="MEDIUM")

        payload = json.loads(to_json(incidents, [], []))
        self.assertTrue(len(payload["incidents"][0]["compliance_controls"]) >= 5)

        md = to_markdown(incidents, [])
        self.assertIn("### Mapped Compliance Controls", md)

    def test_cli_compliance_report_flag_outputs_json_and_markdown(self):
        repo_root = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
        sample_path = os.path.join(repo_root, "data", "signals", "sample_signals.json")

        with tempfile.TemporaryDirectory() as tmpdir:
            json_out = os.path.join(tmpdir, "compliance.json")
            md_out = os.path.join(tmpdir, "compliance.md")

            self.assertEqual(
                cli_main(["--signals", sample_path, "--compliance-report", "--format", "json", "--output", json_out]),
                0,
            )
            with open(json_out, "r", encoding="utf-8") as fh:
                data = json.load(fh)
            self.assertEqual(data["incident_count"], 1)
            self.assertIn("SOC2-CC", data["controls_by_framework"])

            self.assertEqual(
                cli_main(["--signals", sample_path, "--compliance-report", "--format", "markdown", "--output", md_out]),
                0,
            )
            with open(md_out, "r", encoding="utf-8") as fh:
                self.assertIn("Triggered Controls by Framework", fh.read())


if __name__ == "__main__":
    unittest.main()

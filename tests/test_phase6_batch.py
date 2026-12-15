"""Unit tests for Phase 6 multi-case batch correlation and cross-case actor tracking."""
import json
import os
import tempfile
import unittest

from src.sentinelforge.cli import main as cli_main
from src.sentinelforge.correlation.batch import (
    batch_to_json,
    batch_to_markdown,
    correlate_batch,
)


class TestBatchCorrelationPhase6(unittest.TestCase):
    def _write_case_files(self, tmpdir: str):
        case1 = os.path.join(tmpdir, "case_alpha.json")
        case2 = os.path.join(tmpdir, "case_beta.jsonl")
        case3 = os.path.join(tmpdir, "case_gamma.json")

        with open(case1, "w", encoding="utf-8") as fh:
            json.dump(
                [
                    {
                        "signal_id": "c1-s1",
                        "source": "entra_id",
                        "timestamp": "2026-12-10T09:00:00Z",
                        "entity_type": "user",
                        "entity_id": "alice",
                        "host": "srv-alpha",
                        "event_type": "impossible_travel",
                        "severity": "HIGH",
                        "mitre_technique": "T1078",
                        "details": {"source_ip": "198.51.100.10", "summary": "Suspicious token replay"},
                    },
                    {
                        "signal_id": "c1-s2",
                        "source": "edr",
                        "timestamp": "2026-12-10T09:10:00Z",
                        "entity_type": "user",
                        "entity_id": "alice",
                        "host": "srv-alpha",
                        "event_type": "encoded_powershell",
                        "severity": "CRITICAL",
                        "mitre_technique": "T1059.001",
                        "details": {"source_ip": "198.51.100.10", "summary": "Encoded PowerShell execution"},
                    },
                    {
                        "signal_id": "c1-s3",
                        "source": "edr",
                        "timestamp": "2026-12-10T10:00:00Z",
                        "entity_type": "user",
                        "entity_id": "bob",
                        "host": "wkstn-bob",
                        "event_type": "rdp_session",
                        "severity": "HIGH",
                        "mitre_technique": "T1021",
                        "details": {"source_ip": "10.20.0.15", "summary": "Single-case admin RDP session"},
                    },
                ],
                fh,
            )

        with open(case2, "w", encoding="utf-8") as fh:
            for row in [
                {
                    "signal_id": "c2-s1",
                    "source": "siem",
                    "timestamp": "2026-12-11T11:00:00Z",
                    "entity_type": "user",
                    "entity_id": "alice",
                    "host": "srv-beta",
                    "event_type": "lateral_rdp",
                    "severity": "HIGH",
                    "mitre_technique": "T1021.001",
                    "details": {"source_ip": "198.51.100.20", "summary": "Lateral pivot by alice"},
                },
                {
                    "signal_id": "c2-s2",
                    "source": "edr",
                    "timestamp": "2026-12-11T11:12:00Z",
                    "entity_type": "user",
                    "entity_id": "alice",
                    "host": "srv-beta",
                    "event_type": "lsass_access",
                    "severity": "HIGH",
                    "mitre_technique": "T1003",
                    "details": {"source_ip": "198.51.100.20", "summary": "Credential access attempt"},
                },
                {
                    "signal_id": "c2-s3",
                    "source": "dlp",
                    "timestamp": "2026-12-11T12:00:00Z",
                    "entity_type": "user",
                    "entity_id": "charlie",
                    "host": "wkstn-charlie",
                    "event_type": "archive_upload",
                    "severity": "HIGH",
                    "mitre_technique": "T1041",
                    "details": {"source_ip": "10.30.0.22", "summary": "Single-case archive upload"},
                },
            ]:
                fh.write(json.dumps(row) + "\n")

        with open(case3, "w", encoding="utf-8") as fh:
            json.dump(
                [
                    {
                        "signal_id": "c3-s1",
                        "source": "cloud_audit",
                        "timestamp": "2026-12-12T14:00:00Z",
                        "entity_type": "user",
                        "entity_id": "alice",
                        "host": "srv-gamma",
                        "event_type": "ransom_staging",
                        "severity": "CRITICAL",
                        "mitre_technique": "T1486",
                        "details": {"source_ip": "198.51.100.30", "summary": "Mass encryption staging attempt"},
                    },
                    {
                        "signal_id": "c3-s2",
                        "source": "edr",
                        "timestamp": "2026-12-12T14:05:00Z",
                        "entity_type": "user",
                        "entity_id": "alice",
                        "host": "srv-gamma",
                        "event_type": "shadow_delete",
                        "severity": "HIGH",
                        "mitre_technique": "T1490",
                        "details": {"source_ip": "198.51.100.30", "summary": "Shadow copy inhibit attempt"},
                    },
                ],
                fh,
            )

        return case1, case2, case3

    def test_correlate_batch_tracks_multi_case_actors_and_excludes_single_case(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            c1, c2, c3 = self._write_case_files(tmpdir)
            report = correlate_batch([c1, c2, c3])

            self.assertEqual(report.cases_processed, 3)
            self.assertGreaterEqual(report.total_incidents, 3)

            cross_actors = {a.actor_key: a for a in report.cross_case_actors}
            self.assertIn("alice", cross_actors)
            self.assertNotIn("bob", cross_actors)
            self.assertNotIn("charlie", cross_actors)

            alice = cross_actors["alice"]
            self.assertEqual(len(alice.cases), 3)
            self.assertGreaterEqual(len(alice.incident_ids), 3)
            self.assertIn("srv-alpha", alice.hosts)
            self.assertIn("srv-beta", alice.hosts)
            self.assertIn("srv-gamma", alice.hosts)
            self.assertGreaterEqual(alice.total_signals, 6)
            self.assertGreater(alice.peak_risk_score, 0.0)

            payload = json.loads(batch_to_json(report))
            self.assertEqual(payload["cases_processed"], 3)
            self.assertEqual(len(payload["cases"]), 3)
            self.assertEqual(payload["cross_case_actors"][0]["actor_key"], "alice")

            md = batch_to_markdown(report)
            self.assertIn("# SentinelForge Multi-Case Batch Correlation Report", md)
            self.assertIn("## Cross-Case Actor Tracking", md)
            self.assertIn("alice", md)

    def test_cli_batch_signals_supports_json_and_markdown_outputs(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            c1, c2, c3 = self._write_case_files(tmpdir)
            json_out = os.path.join(tmpdir, "batch_report.json")
            md_out = os.path.join(tmpdir, "batch_report.md")

            rc_json = cli_main(
                ["--batch-signals", c1, c2, c3, "--format", "json", "--output", json_out]
            )
            self.assertEqual(rc_json, 0)
            with open(json_out, "r", encoding="utf-8") as fh:
                parsed = json.load(fh)
            self.assertEqual(parsed["cases_processed"], 3)
            self.assertEqual(parsed["cross_case_actors"][0]["actor_key"], "alice")

            rc_md = cli_main(
                ["--batch-signals", c1, c2, c3, "--format", "markdown", "--output", md_out]
            )
            self.assertEqual(rc_md, 0)
            with open(md_out, "r", encoding="utf-8") as fh:
                md_text = fh.read()
            self.assertIn("## Cross-Case Actor Tracking", md_text)
            self.assertIn("alice", md_text)


if __name__ == "__main__":
    unittest.main()

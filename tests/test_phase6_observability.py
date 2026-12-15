"""Phase 6 unit tests for SIEM exporters (SARIF 2.1.0, CEF, OCSF v1.1.0) and CLI integration."""
from contextlib import redirect_stdout
import io
import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from src.sentinelforge.cli import main as cli_main
from src.sentinelforge.correlation.engine import correlate_signals
from src.sentinelforge.models import SecuritySignal
from src.sentinelforge.reporter.dashboard import to_html
from src.sentinelforge.reporter.siem import to_cef, to_ocsf, to_sarif
from src.sentinelforge.response.gate import ResponseGate


def _sample_p1_incident():
    sigs = [
        SecuritySignal(
            "p6-1",
            "edr",
            "2025-03-01T12:00:00Z",
            "user",
            "user:alice",
            "WS-42",
            "suspicious_login",
            "HIGH",
            "T1078",
            {"remote_ip": "185.220.101.45"},
        ),
        SecuritySignal(
            "p6-2",
            "edr",
            "2025-03-01T12:03:00Z",
            "process",
            "process:lsass.exe",
            "WS-42",
            "credential_dumping_attempt",
            "CRITICAL",
            "T1003",
            {"user": "alice", "sha256": "b" * 64},
        ),
        SecuritySignal(
            "p6-3",
            "cloud",
            "2025-03-01T12:05:00Z",
            "user",
            "user:alice",
            "aws-console",
            "privilege_escalation",
            "CRITICAL",
            "T1078.004",
            {"callback_domain": "c2.evil-example.xyz"},
        ),
    ]
    return correlate_signals(sigs)[0]


class TestObservabilityPhase6(unittest.TestCase):
    def test_sarif_formatter_emits_valid_sarif_2_1_0(self):
        inc = _sample_p1_incident()
        sarif = json.loads(to_sarif([inc]))
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual(len(sarif["runs"]), 1)
        run = sarif["runs"][0]
        self.assertEqual(run["tool"]["driver"]["name"], "SentinelForge")
        self.assertEqual(len(run["tool"]["driver"]["rules"]), 1)
        self.assertEqual(len(run["results"]), 1)
        result = run["results"][0]
        self.assertEqual(result["level"], "error")
        self.assertEqual(result["properties"]["incident_id"], inc.incident_id)
        self.assertIn("T1003", result["properties"]["mitre_techniques"])

    def test_cef_formatter_escapes_header_and_extension_delimiters(self):
        inc = _sample_p1_incident()
        inc.title = "Lateral|Pivot=Test\\Case"
        cef = to_cef([inc])
        self.assertTrue(cef.startswith("CEF:0|SentinelForge|CyberFusion|1.0|"))
        self.assertIn("Lateral\\|Pivot=Test\\\\Case", cef)
        self.assertIn("cs1Label=IncidentID", cef)
        self.assertIn("cs2=P1", cef)

    def test_ocsf_formatter_emits_detection_finding_v1_1_0(self):
        inc = _sample_p1_incident()
        ocsf = json.loads(to_ocsf([inc]))
        self.assertEqual(ocsf["schema_version"], "1.1.0")
        self.assertEqual(len(ocsf["findings"]), 1)
        finding = ocsf["findings"][0]
        self.assertEqual(finding["class_uid"], 2004)
        self.assertEqual(finding["severity"], "Critical")
        self.assertEqual(finding["finding_info"]["uid"], inc.incident_id)
        obs_values = {o["value"] for o in finding["observables"]}
        self.assertIn("185.220.101.45", obs_values)
        self.assertIn("c2.evil-example.xyz", obs_values)
        self.assertIn("b" * 64, obs_values)

    def test_cli_siem_formats_sarif_cef_and_ocsf(self):
        sample_signals = os.path.join(os.path.dirname(__file__), "..", "data", "signals", "sample_signals.json")
        with tempfile.TemporaryDirectory() as tmpdir:
            for fmt in ("sarif", "cef", "ocsf"):
                out_path = os.path.join(tmpdir, f"report.{fmt}")
                with redirect_stdout(io.StringIO()):
                    rc = cli_main(["--signals", sample_signals, "--format", fmt, "--output", out_path])
                self.assertEqual(rc, 0)
                with open(out_path, "r", encoding="utf-8") as fh:
                    content = fh.read()
                if fmt == "sarif":
                    self.assertEqual(json.loads(content)["version"], "2.1.0")
                elif fmt == "cef":
                    self.assertTrue(content.startswith("CEF:0|SentinelForge|"))
                else:
                    self.assertEqual(json.loads(content)["findings"][0]["class_uid"], 2004)

    def test_html_dashboard_is_self_contained_escapes_xss_and_works_via_cli(self):
        inc = _sample_p1_incident()
        inc.title = "<script>alert('xss')</script> Intrusion"
        gate = ResponseGate()
        actions = gate.propose_actions_for_incident(inc)

        html_doc = to_html([inc], actions)
        self.assertTrue(html_doc.startswith("<!DOCTYPE html>"))
        self.assertNotIn("<script src=", html_doc)
        self.assertNotIn("<link rel=\"stylesheet\"", html_doc)
        self.assertNotIn("<script>alert('xss')</script>", html_doc)
        self.assertIn("&lt;script&gt;alert(&#x27;xss&#x27;)&lt;/script&gt;", html_doc)
        self.assertIn("id=\"case-search\"", html_doc)
        self.assertIn("data-filter=\"P1\"", html_doc)
        self.assertIn("isolate_host", html_doc)

        sample_signals = os.path.join(os.path.dirname(__file__), "..", "data", "signals", "sample_signals.json")
        with tempfile.TemporaryDirectory() as tmpdir:
            out_path = os.path.join(tmpdir, "dashboard.html")
            with redirect_stdout(io.StringIO()):
                rc = cli_main(["--signals", sample_signals, "--format", "html", "--output", out_path])
            self.assertEqual(rc, 0)
            with open(out_path, "r", encoding="utf-8") as fh:
                cli_html = fh.read()
            self.assertIn("SentinelForge Case Management Dashboard", cli_html)
            self.assertIn("INC-0001", cli_html)

    def test_ci_lint_check_passes_cleanly_on_repository(self):
        from pathlib import Path
        from scripts.lint_check import run_lint

        repo_root = Path(__file__).resolve().parent.parent
        self.assertEqual(run_lint(repo_root), [])


if __name__ == "__main__":
    unittest.main()

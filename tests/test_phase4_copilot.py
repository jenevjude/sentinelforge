"""Phase 4 unit tests for ATT&CK checklists and structured evidence tables."""
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from src.sentinelforge.copilot.advisor import (
    build_evidence_table,
    build_investigation_checklist,
    render_evidence_markdown_table,
)
from src.sentinelforge.models import SecuritySignal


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


if __name__ == "__main__":
    unittest.main()

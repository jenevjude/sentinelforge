"""Phase 4 unit tests for ATT&CK checklists and structured evidence tables."""
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from src.sentinelforge.copilot.advisor import build_investigation_checklist


class TestCopilotPhase4(unittest.TestCase):
    def test_investigation_checklist_maps_attack_techniques(self):
        checklist = build_investigation_checklist(["T1003", "T1078.004", "T9999"])
        self.assertIn("T1003", checklist)
        self.assertTrue(any("lsass.exe" in item for item in checklist["T1003"]))
        self.assertIn("T1078.004", checklist)
        self.assertTrue(any("T9999" in item for item in checklist["T9999"]))


if __name__ == "__main__":
    unittest.main()

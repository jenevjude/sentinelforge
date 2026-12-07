"""Phase 5 unit tests for approval gate persistence, dual-control, rollback, adapters, escalation, audit, and SOAR export."""
import os
import tempfile
import unittest
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from src.sentinelforge.correlation.engine import correlate_signals
from src.sentinelforge.models import SecuritySignal
from src.sentinelforge.response.gate import ResponseGate


def _sample_incident():
    sigs = [
        SecuritySignal(
            "p5-1",
            "edr",
            "2025-02-01T10:00:00Z",
            "user",
            "user:alice",
            "WS-42",
            "suspicious_login",
            "HIGH",
            "T1078",
        ),
        SecuritySignal(
            "p5-2",
            "edr",
            "2025-02-01T10:02:00Z",
            "process",
            "process:lsass.exe",
            "WS-42",
            "credential_dumping_attempt",
            "CRITICAL",
            "T1003",
            {"user": "alice"},
        ),
        SecuritySignal(
            "p5-3",
            "cloud",
            "2025-02-01T10:05:00Z",
            "user",
            "user:alice",
            "aws-console",
            "privilege_escalation",
            "CRITICAL",
            "T1078.004",
        ),
    ]
    return correlate_signals(sigs)[0]


class TestResponsePhase5(unittest.TestCase):
    def test_response_gate_jsonl_and_sqlite_persistence_roundtrip(self):
        inc = _sample_incident()
        gate = ResponseGate()
        actions = gate.propose_actions_for_incident(inc)
        gate.approve(actions[0].action_id, approver="lead-1@corp.com")
        gate.execute(actions[0].action_id)

        with tempfile.TemporaryDirectory() as tmpdir:
            jsonl_path = os.path.join(tmpdir, "gate.jsonl")
            sqlite_path = os.path.join(tmpdir, "gate.sqlite3")

            gate.save(jsonl_path)
            reloaded_jsonl = ResponseGate.load(jsonl_path)
            self.assertEqual(len(reloaded_jsonl.actions), len(gate.actions))
            self.assertEqual(reloaded_jsonl.actions[actions[0].action_id].status, "EXECUTED")
            self.assertEqual(len(reloaded_jsonl.audit_log), len(gate.audit_log))

            gate.save(sqlite_path)
            reloaded_sqlite = ResponseGate.load(sqlite_path)
            self.assertEqual(len(reloaded_sqlite.actions), len(gate.actions))
            self.assertEqual(reloaded_sqlite.actions[actions[0].action_id].approver, "lead-1@corp.com")
            self.assertEqual(len(reloaded_sqlite.audit_log), len(gate.audit_log))

            # Ensure counter advances past existing ACT-XXXX entries
            extra = reloaded_sqlite.propose_actions_for_incident(inc)
            self.assertTrue(all(a.action_id not in gate.actions for a in extra))


if __name__ == "__main__":
    unittest.main()

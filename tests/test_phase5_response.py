"""Phase 5 unit tests for approval gate persistence, dual-control, rollback, adapters, escalation, audit, and SOAR export."""
import os
import tempfile
import unittest
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from src.sentinelforge.correlation.engine import correlate_signals
from src.sentinelforge.models import ResponseAction, SecuritySignal
from src.sentinelforge.response.adapters import (
    AdapterRegistry,
    CloudIAMAdapter,
    EDRAdapter,
    FirewallAdapter,
    IdPAdapter,
)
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

    def test_dual_control_requires_two_distinct_approvers_for_revoke_iam(self):
        inc = _sample_incident()
        gate = ResponseGate()
        actions = gate.propose_actions_for_incident(inc)
        revoke_act = next(a for a in actions if a.action_type == "revoke_iam_policy")
        self.assertEqual(revoke_act.required_approvals, 2)

        # First approval leaves action partially approved and blocks execution
        gate.approve(revoke_act.action_id, approver="soc-analyst@corp.com")
        self.assertEqual(revoke_act.status, "PARTIALLY_APPROVED")
        with self.assertRaises(PermissionError):
            gate.execute(revoke_act.action_id)

        # Same approver cannot provide the second approval
        with self.assertRaises(ValueError):
            gate.approve(revoke_act.action_id, approver="soc-analyst@corp.com")

        # Distinct second approver unlocks execution
        gate.approve(revoke_act.action_id, approver="iam-admin@corp.com")
        self.assertEqual(revoke_act.status, "APPROVED")
        self.assertEqual(revoke_act.approvals, ["soc-analyst@corp.com", "iam-admin@corp.com"])
        executed = gate.execute(revoke_act.action_id)
        self.assertEqual(executed.status, "EXECUTED")

    def test_dry_run_and_rollback_plan_metadata_on_queued_actions(self):
        inc = _sample_incident()
        gate = ResponseGate()
        actions = gate.propose_actions_for_incident(inc)
        host_act = next(a for a in actions if a.action_type == "isolate_host")

        self.assertTrue(host_act.rollback_plan.get("reversible"))
        self.assertIn("release-containment", host_act.rollback_plan.get("rollback_command", ""))

        dry = gate.dry_run(host_act.action_id)
        self.assertTrue(dry.prechecks_passed)
        self.assertIn("[DRY-RUN]", dry.simulated_outcome)
        self.assertTrue(host_act.dry_run)
        self.assertEqual(host_act.status, "PENDING_APPROVAL")

        gate.approve(host_act.action_id, approver="soc-lead@corp.com")
        sim_exec = gate.execute(host_act.action_id, dry_run=True)
        self.assertEqual(sim_exec.status, "APPROVED")

    def test_pluggable_response_adapters_dispatch_execute_and_rollback(self):
        edr = EDRAdapter()
        idp = IdPAdapter()
        iam = CloudIAMAdapter()
        fw = FirewallAdapter()
        registry = AdapterRegistry([edr, idp, iam, fw])

        inc = _sample_incident()
        gate = ResponseGate(adapter_registry=registry)
        actions = gate.propose_actions_for_incident(inc)
        host_act = next(a for a in actions if a.action_type == "isolate_host")
        sess_act = next(a for a in actions if a.action_type == "disable_session")

        gate.approve(host_act.action_id, approver="lead@corp.com")
        gate.execute(host_act.action_id)
        self.assertEqual(len(edr.history), 1)
        self.assertEqual(edr.history[0].adapter_name, "edr-stub")

        rb_res = gate.rollback(host_act.action_id, actor="lead@corp.com")
        self.assertTrue(rb_res.success)
        self.assertEqual(host_act.status, "ROLLED_BACK")
        self.assertEqual(len(edr.history), 2)

        gate.approve(sess_act.action_id, approver="lead@corp.com")
        gate.execute(sess_act.action_id)
        self.assertEqual(len(idp.history), 1)

        fw_res = registry.dispatch(ResponseAction("ACT-9001", "INC-9", "block_ip", "185.220.101.45", "C2 IP"))
        self.assertEqual(fw_res.adapter_name, "firewall-stub")
        iam_res = registry.dispatch(ResponseAction("ACT-9002", "INC-9", "revoke_iam_policy", "user:alice", "PrivEsc"))
        self.assertEqual(iam_res.adapter_name, "cloud-iam-stub")

    def test_p1_sla_escalation_alerts_for_overdue_unapproved_actions(self):
        import json
        from src.sentinelforge.reporter.report import to_json, to_markdown

        inc = _sample_incident()
        self.assertEqual(inc.priority, "P1")
        gate = ResponseGate()
        actions = gate.propose_actions_for_incident(inc)
        # Backdate proposed timestamps to simulate a 40-minute wait past 15m P1 SLA
        for entry in gate.audit_log:
            if entry.event == "ACTION_PROPOSED":
                entry.timestamp = "2025-02-01T10:05:00+00:00"

        # Approve only the first action; remaining pending/partial actions should escalate
        gate.approve(actions[0].action_id, approver="lead@corp.com")
        alerts = gate.check_sla_escalations(
            [inc],
            now_ts="2025-02-01T10:45:00Z",
            p1_threshold_minutes=15.0,
            record_audit=True,
        )
        alert_ids = {a.action_id for a in alerts}
        self.assertNotIn(actions[0].action_id, alert_ids)
        self.assertGreaterEqual(len(alerts), 2)
        self.assertEqual(alerts[0].severity, "CRITICAL")
        self.assertAlmostEqual(alerts[0].overdue_minutes, 25.0)
        self.assertTrue(any(e.event == "SLA_ESCALATION_ALERT" for e in gate.audit_log))

        md = to_markdown([inc], actions, escalations=alerts)
        self.assertIn("P1 SLA Escalation Alerts", md)
        parsed = json.loads(to_json([inc], actions, gate.audit_log, escalations=alerts))
        self.assertEqual(len(parsed["sla_escalations"]), len(alerts))

    def test_audit_hash_chain_tamper_detection_and_cli_verifier(self):
        import io
        from contextlib import redirect_stdout
        from src.sentinelforge.cli import main as cli_main
        from src.sentinelforge.response.audit import GENESIS_HASH, verify_audit_file

        sample_signals = os.path.join(os.path.dirname(__file__), "..", "data", "signals", "sample_signals.json")
        with tempfile.TemporaryDirectory() as tmpdir:
            gate_path = os.path.join(tmpdir, "gate_audit.jsonl")
            report_path = os.path.join(tmpdir, "report.json")

            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = cli_main(
                    [
                        "--signals",
                        sample_signals,
                        "--format",
                        "json",
                        "--output",
                        report_path,
                        "--save-gate",
                        gate_path,
                    ]
                )
            self.assertEqual(rc, 0)

            reloaded = ResponseGate.load(gate_path)
            self.assertEqual(reloaded.audit_log[0].prev_hash, GENESIS_HASH)
            self.assertTrue(reloaded.verify_audit_integrity().valid)

            with redirect_stdout(io.StringIO()):
                self.assertEqual(cli_main(["--verify-audit", gate_path]), 0)

            # Tamper with an audit entry actor in the persisted JSONL and verify detection
            with open(gate_path, "r", encoding="utf-8") as fh:
                lines = fh.readlines()
            tampered_lines = []
            tampered_once = False
            for line in lines:
                if not tampered_once and '"record_type": "audit"' in line:
                    line = line.replace("sentinelforge-engine", "rogue-actor", 1)
                    tampered_once = True
                tampered_lines.append(line)
            with open(gate_path, "w", encoding="utf-8") as fh:
                fh.writelines(tampered_lines)

            tampered_res = verify_audit_file(gate_path)
            self.assertFalse(tampered_res.valid)
            self.assertEqual(tampered_res.broken_index, 0)
            with redirect_stdout(io.StringIO()):
                self.assertEqual(cli_main(["--verify-audit", gate_path]), 1)

    def test_soar_jsonrpc_and_signed_webhook_export_and_cli(self):
        import io
        import json
        from contextlib import redirect_stdout
        from src.sentinelforge.cli import main as cli_main
        from src.sentinelforge.reporter.soar import (
            build_soar_webhook_payload,
            export_soar_jsonrpc_batch,
            sign_webhook_payload,
        )

        inc = _sample_incident()
        gate = ResponseGate()
        actions = gate.propose_actions_for_incident(inc)

        rpc_batch = json.loads(export_soar_jsonrpc_batch([inc], actions))
        self.assertEqual(len(rpc_batch), 1)
        self.assertEqual(rpc_batch[0]["jsonrpc"], "2.0")
        self.assertEqual(rpc_batch[0]["method"], "sentinelforge.incident.alert")
        self.assertEqual(rpc_batch[0]["params"]["incident_id"], inc.incident_id)
        self.assertEqual(len(rpc_batch[0]["params"]["proposed_actions"]), len(actions))

        webhook_payload = build_soar_webhook_payload([inc], actions)
        self.assertEqual(webhook_payload["event_type"], "sentinelforge.triage.batch")
        sig = sign_webhook_payload(json.dumps(webhook_payload, sort_keys=True).encode("utf-8"), "soar-secret")
        self.assertTrue(sig.startswith("sha256="))
        self.assertEqual(len(sig), 71)

        sample_signals = os.path.join(os.path.dirname(__file__), "..", "data", "signals", "sample_signals.json")
        with tempfile.TemporaryDirectory() as tmpdir:
            soar_path = os.path.join(tmpdir, "soar.json")
            out_path = os.path.join(tmpdir, "webhook.json")
            with redirect_stdout(io.StringIO()):
                rc = cli_main(
                    [
                        "--signals",
                        sample_signals,
                        "--format",
                        "webhook",
                        "--output",
                        out_path,
                        "--soar-output",
                        soar_path,
                    ]
                )
            self.assertEqual(rc, 0)
            with open(soar_path, "r", encoding="utf-8") as fh:
                cli_rpc = json.load(fh)
            self.assertEqual(cli_rpc[0]["jsonrpc"], "2.0")
            with open(out_path, "r", encoding="utf-8") as fh:
                cli_wh = json.load(fh)
            self.assertEqual(cli_wh["event_type"], "sentinelforge.triage.batch")


if __name__ == "__main__":
    unittest.main()

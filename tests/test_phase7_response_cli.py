"""Unit tests for Phase 7 CLI ResponseGate lifecycle workflows."""
import os
import tempfile
import unittest

from src.sentinelforge.cli import main as cli_main
from src.sentinelforge.response.queue_ops import list_gate_actions


class TestResponseGateCLILifecyclePhase7(unittest.TestCase):
    def test_persisted_gate_cli_approve_dual_control_execute_rollback_and_audit(self):
        repo_root = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
        sample_signals = os.path.join(repo_root, "data", "signals", "sample_signals.json")

        with tempfile.TemporaryDirectory() as tmpdir:
            gate_db = os.path.join(tmpdir, "gate_state.db")
            out_md = os.path.join(tmpdir, "report.md")

            rc_init = cli_main(
                ["--signals", sample_signals, "--save-gate", gate_db, "--output", out_md]
            )
            self.assertEqual(rc_init, 0)

            actions = {a["action_type"]: a for a in list_gate_actions(gate_db)}
            self.assertIn("isolate_host", actions)
            self.assertIn("revoke_iam_policy", actions)

            isolate_id = actions["isolate_host"]["action_id"]
            iam_id = actions["revoke_iam_policy"]["action_id"]

            # Unapproved execution must fail with PermissionError
            with self.assertRaises(PermissionError):
                cli_main(["--gate-store", gate_db, "--execute-action", isolate_id])

            # Single approver unlocks isolate_host -> APPROVED -> EXECUTED -> ROLLED_BACK
            self.assertEqual(
                cli_main(
                    ["--gate-store", gate_db, "--approve-action", isolate_id, "--approver", "analyst.one"]
                ),
                0,
            )
            self.assertEqual(
                cli_main(["--gate-store", gate_db, "--execute-action", isolate_id]),
                0,
            )
            self.assertEqual(
                cli_main(
                    ["--gate-store", gate_db, "--rollback-action", isolate_id, "--approver", "analyst.one"]
                ),
                0,
            )

            # Dual-control action requires two distinct approvers before execution
            self.assertEqual(
                cli_main(
                    ["--gate-store", gate_db, "--approve-action", iam_id, "--approver", "analyst.one"]
                ),
                0,
            )
            with self.assertRaises(PermissionError):
                cli_main(["--gate-store", gate_db, "--execute-action", iam_id])
            with self.assertRaises(ValueError):
                cli_main(
                    ["--gate-store", gate_db, "--approve-action", iam_id, "--approver", "analyst.one"]
                )

            self.assertEqual(
                cli_main(
                    ["--gate-store", gate_db, "--approve-action", iam_id, "--approver", "sec.lead"]
                ),
                0,
            )
            self.assertEqual(
                cli_main(["--gate-store", gate_db, "--execute-action", iam_id, "--dry-run"]),
                0,
            )

            # Reject session action with explicit reason
            disable_id = actions["disable_session"]["action_id"]
            self.assertEqual(
                cli_main(
                    [
                        "--gate-store",
                        gate_db,
                        "--reject-action",
                        disable_id,
                        "--approver",
                        "analyst.two",
                        "--reason",
                        "Verified travel",
                    ]
                ),
                0,
            )

            # Gate status + audit hash chain remain VALID throughout lifecycle
            self.assertEqual(cli_main(["--gate-store", gate_db, "--gate-status"]), 0)
            self.assertEqual(cli_main(["--verify-audit", gate_db]), 0)

            final_states = {a["action_id"]: a["status"] for a in list_gate_actions(gate_db)}
            self.assertEqual(final_states[isolate_id], "ROLLED_BACK")
            self.assertEqual(final_states[iam_id], "APPROVED")
            self.assertEqual(final_states[disable_id], "REJECTED")


if __name__ == "__main__":
    unittest.main()

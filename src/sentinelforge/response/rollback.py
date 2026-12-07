"""Dry-run simulation and structured rollback plan metadata for response actions."""
from dataclasses import dataclass, field
from typing import Dict, List
from ..models import ResponseAction


@dataclass(frozen=True)
class RollbackPlan:
    action_type: str
    target: str
    reversible: bool
    rollback_command: str
    verification_steps: List[str] = field(default_factory=list)
    estimated_recovery_minutes: int = 5

    def to_dict(self) -> Dict[str, object]:
        return {
            "action_type": self.action_type,
            "target": self.target,
            "reversible": self.reversible,
            "rollback_command": self.rollback_command,
            "verification_steps": list(self.verification_steps),
            "estimated_recovery_minutes": self.estimated_recovery_minutes,
        }


@dataclass(frozen=True)
class DryRunResult:
    action_id: str
    action_type: str
    target: str
    simulated_outcome: str
    prechecks_passed: bool
    warnings: List[str] = field(default_factory=list)
    rollback_plan: Dict[str, object] = field(default_factory=dict)


_ROLLBACK_TEMPLATES: Dict[str, Dict[str, object]] = {
    "isolate_host": {
        "reversible": True,
        "command": "edr-cli release-containment --host {target}",
        "steps": [
            "Confirm forensic memory/disk artifacts were collected before release.",
            "Verify host heartbeat and EDR sensor health after lifting isolation.",
        ],
        "recovery_minutes": 5,
    },
    "disable_session": {
        "reversible": True,
        "command": "idp-cli enable-user --principal {target} --require-mfa-reset",
        "steps": [
            "Confirm password/MFA reset with identity owner out-of-band.",
            "Verify no rogue OAuth grants or refresh tokens remain active.",
        ],
        "recovery_minutes": 10,
    },
    "revoke_iam_policy": {
        "reversible": True,
        "command": "aws iam attach-user-policy --user-name {target} --policy-arn <reviewed-least-priv-arn>",
        "steps": [
            "Audit CloudTrail events before re-attaching least-privilege policy.",
            "Validate affected automation/service workloads resume cleanly.",
        ],
        "recovery_minutes": 15,
    },
    "block_ip": {
        "reversible": True,
        "command": "fw-cli allow-ip --ip {target} --reason ticket-approved",
        "steps": [
            "Confirm threat-intel indicator expiry or false-positive sign-off.",
            "Check perimeter logs for restored legitimate traffic.",
        ],
        "recovery_minutes": 3,
    },
}


def build_rollback_plan(action: ResponseAction) -> RollbackPlan:
    """Construct a deterministic rollback plan for a proposed response action."""
    template = _ROLLBACK_TEMPLATES.get(action.action_type)
    if template is None:
        return RollbackPlan(
            action_type=action.action_type,
            target=action.target,
            reversible=True,
            rollback_command=f"revert-{action.action_type} --target {action.target}",
            verification_steps=[f"Verify {action.target} returns to baseline operational state."],
            estimated_recovery_minutes=10,
        )
    return RollbackPlan(
        action_type=action.action_type,
        target=action.target,
        reversible=bool(template["reversible"]),
        rollback_command=str(template["command"]).format(target=action.target),
        verification_steps=list(template["steps"]),
        estimated_recovery_minutes=int(template["recovery_minutes"]),
    )


def simulate_dry_run(action: ResponseAction) -> DryRunResult:
    """Simulate a response action without mutating production controls."""
    warnings: List[str] = []
    prechecks_passed = bool(action.target.strip())
    if not prechecks_passed:
        warnings.append("Target identifier is empty; execution would fail validation.")
    if action.required_approvals > 1 and len(action.approvals) < action.required_approvals:
        warnings.append(
            f"Dual-control requirement pending ({len(action.approvals)}/{action.required_approvals} approvals)."
        )
    plan = build_rollback_plan(action).to_dict()
    outcome = (
        f"[DRY-RUN] Would execute {action.action_type} against {action.target} "
        f"(status={action.status}, reversible={plan['reversible']})."
    )
    return DryRunResult(
        action_id=action.action_id,
        action_type=action.action_type,
        target=action.target,
        simulated_outcome=outcome,
        prechecks_passed=prechecks_passed,
        warnings=warnings,
        rollback_plan=plan,
    )

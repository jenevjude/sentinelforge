"""What-if containment impact preview before analyst approval."""
from dataclasses import dataclass, field
from typing import Dict, List, Optional
from ..models import Incident, ResponseAction


@dataclass(frozen=True)
class ContainmentImpactPreview:
    action_id: str
    action_type: str
    target: str
    blast_radius: str           # LOW | MEDIUM | HIGH
    reversible: bool
    estimated_disruption: str
    affected_dependencies: List[str] = field(default_factory=list)
    rollback_summary: str = ""


_ACTION_PROFILES: Dict[str, Dict[str, object]] = {
    "isolate_host": {
        "blast_radius": "HIGH",
        "reversible": True,
        "estimated_disruption": "Severs non-EDR network connectivity for the endpoint until released.",
        "rollback_summary": "Lift EDR network containment policy for the host.",
    },
    "disable_session": {
        "blast_radius": "MEDIUM",
        "reversible": True,
        "estimated_disruption": "Terminates active SSO/IdP refresh tokens; user must re-authenticate with MFA.",
        "rollback_summary": "Re-enable user session and issue fresh MFA challenge.",
    },
    "revoke_iam_policy": {
        "blast_radius": "HIGH",
        "reversible": True,
        "estimated_disruption": "Breaks workloads or scripts relying on the detached IAM policy.",
        "rollback_summary": "Re-attach audited least-privilege IAM policy version.",
    },
    "block_ip": {
        "blast_radius": "LOW",
        "reversible": True,
        "estimated_disruption": "Drops inbound/outbound traffic to the indicator IP at perimeter firewall.",
        "rollback_summary": "Remove IP entry from dynamic perimeter blocklist.",
    },
}


def preview_containment_impact(
    action: ResponseAction,
    incident: Optional[Incident] = None,
) -> ContainmentImpactPreview:
    """Estimate operational impact, dependencies, and rollback path before approving an action."""
    profile = _ACTION_PROFILES.get(
        action.action_type,
        {
            "blast_radius": "MEDIUM",
            "reversible": True,
            "estimated_disruption": f"Executes {action.action_type} on {action.target}.",
            "rollback_summary": f"Revert {action.action_type} on {action.target}.",
        },
    )
    deps: List[str] = []
    if incident is not None:
        if action.action_type == "isolate_host":
            deps = sorted({s.actor_key for s in incident.signals if s.host == action.target})
        elif action.action_type in {"disable_session", "revoke_iam_policy"}:
            deps = sorted({s.host for s in incident.signals if s.actor_key == action.target})
    if not deps:
        deps = [action.target]

    return ContainmentImpactPreview(
        action_id=action.action_id,
        action_type=action.action_type,
        target=action.target,
        blast_radius=str(profile["blast_radius"]),
        reversible=bool(profile["reversible"]),
        estimated_disruption=str(profile["estimated_disruption"]),
        affected_dependencies=deps,
        rollback_summary=str(profile["rollback_summary"]),
    )

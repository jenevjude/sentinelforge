"""SLA escalation alerting for unapproved P1 containment actions past threshold."""
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Dict, List, Optional
from ..models import AuditEntry, Incident, ResponseAction

DEFAULT_P1_APPROVAL_THRESHOLD_MINUTES = 15.0


def _parse_ts(ts: str) -> datetime:
    dt = datetime.fromisoformat(ts.replace("Z", "+00:00"))
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt


@dataclass(frozen=True)
class EscalationAlert:
    action_id: str
    incident_id: str
    priority: str
    action_type: str
    target: str
    status: str
    proposed_at: str
    elapsed_minutes: float
    threshold_minutes: float
    overdue_minutes: float
    severity: str               # HIGH | CRITICAL
    escalation_target: str
    message: str

    def to_dict(self) -> Dict[str, object]:
        return {
            "action_id": self.action_id,
            "incident_id": self.incident_id,
            "priority": self.priority,
            "action_type": self.action_type,
            "target": self.target,
            "status": self.status,
            "proposed_at": self.proposed_at,
            "elapsed_minutes": self.elapsed_minutes,
            "threshold_minutes": self.threshold_minutes,
            "overdue_minutes": self.overdue_minutes,
            "severity": self.severity,
            "escalation_target": self.escalation_target,
            "message": self.message,
        }


def evaluate_pending_escalations(
    actions: List[ResponseAction],
    incidents: List[Incident],
    audit_log: Optional[List[AuditEntry]] = None,
    now_ts: Optional[str] = None,
    p1_threshold_minutes: float = DEFAULT_P1_APPROVAL_THRESHOLD_MINUTES,
    escalation_target: str = "soc-incident-commander@corp.com",
) -> List[EscalationAlert]:
    """Identify unapproved P1 response actions exceeding the approval SLA threshold."""
    inc_by_id: Dict[str, Incident] = {inc.incident_id: inc for inc in incidents}
    proposed_at_by_action: Dict[str, str] = {}
    for entry in audit_log or []:
        if entry.event == "ACTION_PROPOSED" and entry.action_id:
            proposed_at_by_action.setdefault(entry.action_id, entry.timestamp)

    now_dt = _parse_ts(now_ts) if now_ts else datetime.now(timezone.utc)
    alerts: List[EscalationAlert] = []
    for action in actions:
        if action.status not in {"PENDING_APPROVAL", "PARTIALLY_APPROVED"}:
            continue
        incident = inc_by_id.get(action.incident_id)
        if incident is None or incident.priority != "P1":
            continue

        proposed_str = proposed_at_by_action.get(action.action_id)
        if not proposed_str and incident.signals:
            proposed_str = max(s.timestamp for s in incident.signals)
        if not proposed_str:
            continue

        proposed_dt = _parse_ts(proposed_str)
        elapsed = round((now_dt - proposed_dt).total_seconds() / 60.0, 2)
        if elapsed <= p1_threshold_minutes:
            continue

        overdue = round(elapsed - p1_threshold_minutes, 2)
        severity = "CRITICAL" if elapsed >= p1_threshold_minutes * 2.0 else "HIGH"
        alerts.append(
            EscalationAlert(
                action_id=action.action_id,
                incident_id=action.incident_id,
                priority=incident.priority,
                action_type=action.action_type,
                target=action.target,
                status=action.status,
                proposed_at=proposed_dt.isoformat(),
                elapsed_minutes=elapsed,
                threshold_minutes=p1_threshold_minutes,
                overdue_minutes=overdue,
                severity=severity,
                escalation_target=escalation_target,
                message=(
                    f"[{severity}] P1 action {action.action_id} ({action.action_type} -> {action.target}) "
                    f"unapproved for {elapsed:.1f}m (SLA {p1_threshold_minutes:.1f}m, overdue by {overdue:.1f}m); "
                    f"escalate to {escalation_target}."
                ),
            )
        )
    alerts.sort(key=lambda a: a.overdue_minutes, reverse=True)
    return alerts

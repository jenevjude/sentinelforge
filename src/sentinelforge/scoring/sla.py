"""SLA countdown timers per incident priority tier."""
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Dict, Optional
from ..models import Incident

SLA_MINUTES: Dict[str, int] = {
    "P1": 15,
    "P2": 60,
    "P3": 24 * 60,
    "P4": 72 * 60,
}


def _parse_ts(ts: str) -> datetime:
    return datetime.fromisoformat(ts.replace("Z", "+00:00"))


@dataclass
class SLAStatus:
    incident_id: str
    priority: str
    target_minutes: int
    opened_at: str
    deadline_at: str
    remaining_minutes: float
    breached: bool


def evaluate_incident_sla(incident: Incident, now_ts: Optional[str] = None) -> SLAStatus:
    """Compute SLA countdown status for an incident relative to now_ts (UTC)."""
    opened_str = max((s.timestamp for s in incident.signals), default=datetime.now(timezone.utc).isoformat())
    opened_dt = _parse_ts(opened_str)
    target_mins = SLA_MINUTES.get(incident.priority, 24 * 60)
    deadline_dt = opened_dt + timedelta(minutes=target_mins)
    now_dt = _parse_ts(now_ts) if now_ts else datetime.now(timezone.utc)
    remaining = round((deadline_dt - now_dt).total_seconds() / 60.0, 2)
    return SLAStatus(
        incident_id=incident.incident_id,
        priority=incident.priority,
        target_minutes=target_mins,
        opened_at=opened_dt.isoformat(),
        deadline_at=deadline_dt.isoformat(),
        remaining_minutes=remaining,
        breached=remaining < 0,
    )

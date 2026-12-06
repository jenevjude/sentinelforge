"""Natural-language executive incident brief generator."""
from typing import List, Optional
from ..models import Incident, ResponseAction
from ..scoring.risk import compute_confidence_score
from .tactics import order_tactic_progression


def generate_executive_brief(
    incident: Incident,
    actions: Optional[List[ResponseAction]] = None,
) -> str:
    """Generate a concise executive-level incident brief suitable for CISO/leadership review."""
    tactics = order_tactic_progression(incident.signals)
    confidence = compute_confidence_score(incident.signals)
    sources = sorted({s.source for s in incident.signals})
    entities = ", ".join(incident.primary_entities) or "unknown entities"
    hosts = ", ".join(incident.affected_hosts) or "unspecified assets"
    tactic_phrase = " -> ".join(tactics) if tactics else "suspicious telemetry"

    inc_actions = [a for a in (actions or []) if a.incident_id == incident.incident_id]
    pending = sum(1 for a in inc_actions if a.status == "PENDING_APPROVAL")
    approved_or_done = sum(1 for a in inc_actions if a.status in {"APPROVED", "EXECUTED"})

    if incident.priority == "P1":
        urgency = "Immediate executive attention and containment approval required."
    elif incident.priority == "P2":
        urgency = "Prompt SOC triage and containment review recommended within 1 hour."
    else:
        urgency = "Scheduled analyst review recommended within standard SLA."

    summary_lines = [
        f"### Executive Brief: {incident.incident_id} [{incident.priority}]",
        (
            f"SentinelForge correlated {len(incident.signals)} security signals across "
            f"{len(sources)} telemetry source(s) ({', '.join(sources)}) affecting {entities} "
            f"on {hosts}. The incident carries a business risk score of {incident.risk_score}/100 "
            f"with {int(round(confidence * 100))}% multi-source confidence."
        ),
        (
            f"Observed activity progressed across: {tactic_phrase}"
            + (f" (MITRE ATT&CK: {', '.join(incident.mitre_techniques)})." if incident.mitre_techniques else ".")
        ),
        (
            f"Containment posture: {len(inc_actions)} response action(s) proposed "
            f"({pending} awaiting human approval, {approved_or_done} approved/executed). {urgency}"
        ),
    ]
    return "\n\n".join(summary_lines)

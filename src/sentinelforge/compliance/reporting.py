"""Framework posture aggregation and JSON/Markdown exporters for compliance reports."""
from collections import Counter
from dataclasses import dataclass
from datetime import datetime, timezone
import json
from typing import Dict, List, Optional
from ..models import Incident
from .controls import IncidentComplianceReport, map_incident_controls


@dataclass(frozen=True)
class CompliancePostureSummary:
    incident_count: int
    sla_breached_count: int
    controls_by_framework: Dict[str, List[str]]
    control_trigger_counts: Dict[str, int]
    incident_reports: List[IncidentComplianceReport]


def summarize_compliance_posture(
    incidents: List[Incident],
    now_ts: Optional[str] = None,
) -> CompliancePostureSummary:
    """Aggregate NIST 800-53, CIS v8, and SOC 2 control mappings across incidents."""
    reports = [map_incident_controls(inc, now_ts=now_ts) for inc in incidents]
    by_fw: Dict[str, set[str]] = {}
    counts: Counter[str] = Counter()
    breached = 0

    for rep in reports:
        if rep.sla_breached:
            breached += 1
        for ctrl in rep.controls:
            by_fw.setdefault(ctrl.framework, set()).add(ctrl.control_id)
            counts[f"{ctrl.framework}:{ctrl.control_id}"] += 1

    return CompliancePostureSummary(
        incident_count=len(reports),
        sla_breached_count=breached,
        controls_by_framework={fw: sorted(ids) for fw, ids in sorted(by_fw.items())},
        control_trigger_counts=dict(sorted(counts.items())),
        incident_reports=reports,
    )


def compliance_to_json(summary: CompliancePostureSummary) -> str:
    """Serialize a CompliancePostureSummary to formatted JSON."""
    payload = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "incident_count": summary.incident_count,
        "sla_breached_count": summary.sla_breached_count,
        "controls_by_framework": summary.controls_by_framework,
        "control_trigger_counts": summary.control_trigger_counts,
        "incidents": [rep.to_dict() for rep in summary.incident_reports],
    }
    return json.dumps(payload, indent=2)


def compliance_to_markdown(summary: CompliancePostureSummary) -> str:
    """Render a CompliancePostureSummary as a Markdown audit readiness report."""
    lines = [
        "# SentinelForge Compliance Control Mapping Report",
        f"\n**Incidents Assessed:** {summary.incident_count}",
        f"**SLA Breaches Observed:** {summary.sla_breached_count}\n",
        "## Triggered Controls by Framework",
    ]
    if not summary.controls_by_framework:
        lines.append("- No compliance controls triggered.")
    else:
        for fw, ids in summary.controls_by_framework.items():
            lines.append(f"- **{fw}:** {', '.join(ids)}")

    lines.append("\n## Per-Incident Compliance Breakdown")
    for rep in summary.incident_reports:
        sla_state = "BREACHED" if rep.sla_breached else "WITHIN_SLA"
        lines.append(
            f"### {rep.incident_id} [{rep.priority}] (SLA: `{sla_state}`, remaining `{rep.sla_remaining_minutes}m`)"
        )
        lines.append(f"- **Tactics:** {', '.join(rep.tactics) or 'None'}")
        for ctrl in rep.controls:
            lines.append(f"- `{ctrl.framework} {ctrl.control_id}` — {ctrl.title} ({', '.join(ctrl.tactics) or 'Baseline'})")
    return "\n".join(lines)

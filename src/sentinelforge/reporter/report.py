"""Incident report generator — Markdown and JSON formats."""
import json
from datetime import datetime, timezone
from typing import List, Optional
from ..compliance.controls import map_incident_controls
from ..copilot.advisor import build_evidence_table, render_evidence_markdown_table
from ..copilot.executive import generate_executive_brief
from ..copilot.ioc import extract_incident_iocs
from ..models import AuditEntry, Incident, ResponseAction
from ..response.escalation import EscalationAlert


def to_json(
    incidents: List[Incident],
    actions: List[ResponseAction],
    audit_log: List[AuditEntry],
    escalations: Optional[List[EscalationAlert]] = None,
) -> str:
    payload = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "incident_count": len(incidents),
        "incidents": [
            {
                "incident_id": inc.incident_id,
                "priority": inc.priority,
                "risk_score": inc.risk_score,
                "title": inc.title,
                "primary_entities": inc.primary_entities,
                "affected_hosts": inc.affected_hosts,
                "mitre_techniques": inc.mitre_techniques,
                "attack_chain_summary": inc.attack_chain_summary,
                "recommended_steps": inc.recommended_steps,
                "executive_brief": generate_executive_brief(inc, actions),
                "iocs": extract_incident_iocs(inc).to_dict(),
                "evidence_table": build_evidence_table(inc.signals),
                "compliance_controls": [c.to_dict() for c in map_incident_controls(inc).controls],
                "signal_ids": [s.signal_id for s in inc.signals],
            }
            for inc in incidents
        ],
        "response_actions": [
            {
                "action_id": a.action_id,
                "incident_id": a.incident_id,
                "action_type": a.action_type,
                "target": a.target,
                "status": a.status,
                "approver": a.approver,
                "required_approvals": a.required_approvals,
                "approvals": list(a.approvals),
                "dry_run": a.dry_run,
                "rollback_plan": dict(a.rollback_plan),
            }
            for a in actions
        ],
        "audit_entries": len(audit_log),
        "sla_escalations": [esc.to_dict() for esc in (escalations or [])],
    }
    return json.dumps(payload, indent=2)


def to_markdown(
    incidents: List[Incident],
    actions: List[ResponseAction],
    escalations: Optional[List[EscalationAlert]] = None,
) -> str:
    lines = [
        "# SentinelForge Cyber Fusion Incident Report",
        f"\n**Generated:** {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')}",
        f"**Correlated Incidents:** {len(incidents)}",
        f"**Queued Response Actions:** {len(actions)}\n",
        "---\n",
    ]
    for inc in incidents:
        iocs = extract_incident_iocs(inc)
        lines += [
            f"## [{inc.priority}] {inc.incident_id} — {inc.title}",
            f"- **Risk Score:** {inc.risk_score}/100",
            f"- **Entities:** {', '.join(inc.primary_entities)}",
            f"- **Affected Hosts/Planes:** {', '.join(inc.affected_hosts)}",
            f"- **MITRE ATT&CK:** {', '.join(inc.mitre_techniques) if inc.mitre_techniques else 'None'}",
            f"\n{generate_executive_brief(inc, actions)}",
            f"\n### Extracted IOCs\n- **IPs:** {', '.join(iocs.ips) or 'None'}\n- **Domains:** {', '.join(iocs.domains) or 'None'}\n- **Hashes:** {', '.join(iocs.hashes) or 'None'}\n- **ARNs:** {', '.join(iocs.arns) or 'None'}",
            f"\n### Evidence-Cited Attack Chain\n{inc.attack_chain_summary}",
            "\n### Structured Evidence Table",
            render_evidence_markdown_table(inc.signals),
            "\n### Copilot Recommended Investigation Steps",
        ]
        for step in inc.recommended_steps:
            lines.append(f"- {step}")
        inc_actions = [a for a in actions if a.incident_id == inc.incident_id]
        if inc_actions:
            lines.append("\n### Approval-Gated Response Queue")
            for act in inc_actions:
                approval_note = (
                    f" [approvals: {len(act.approvals)}/{act.required_approvals}]"
                    if act.required_approvals > 1
                    else ""
                )
                rollback_cmd = act.rollback_plan.get("rollback_command") if act.rollback_plan else None
                rollback_note = f" | rollback: `{rollback_cmd}`" if rollback_cmd else ""
                lines.append(
                    f"- `{act.action_id}` **{act.action_type}** -> `{act.target}` "
                    f"(`{act.status}`{approval_note}) — {act.justification}{rollback_note}"
                )
        inc_escalations = [e for e in (escalations or []) if e.incident_id == inc.incident_id]
        if inc_escalations:
            lines.append("\n### P1 SLA Escalation Alerts")
            for esc in inc_escalations:
                lines.append(f"- {esc.message}")
        comp = map_incident_controls(inc)
        if comp.controls:
            fw_summary = ", ".join(f"{c.framework}:{c.control_id}" for c in comp.controls[:8])
            lines.append(f"\n### Mapped Compliance Controls\n- {fw_summary}")
        lines.append("\n---\n")
    return "\n".join(lines)

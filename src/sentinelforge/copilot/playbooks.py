"""Markdown playbook templates triggered by incident MITRE ATT&CK kill-chain stage."""
from dataclasses import dataclass
from typing import Dict, List
from ..models import Incident
from .tactics import order_tactic_progression


@dataclass(frozen=True)
class PlaybookTemplate:
    playbook_id: str
    tactic: str
    title: str
    objective: str
    triage_steps: List[str]
    containment_gates: List[str]


PLAYBOOK_TEMPLATES: Dict[str, PlaybookTemplate] = {
    "Initial Access": PlaybookTemplate(
        playbook_id="PB-IA-01",
        tactic="Initial Access",
        title="Suspicious Access & Phishing Vector Triage",
        objective="Confirm initial entry vector and scope compromised user sessions.",
        triage_steps=[
            "Inspect IdP sign-in telemetry for impossible travel, unfamiliar ASN, or missing MFA.",
            "Correlate endpoint mail/browser downloads prior to the initial alert timestamp.",
        ],
        containment_gates=[
            "Queue `disable_session` for affected user identities.",
        ],
    ),
    "Credential Access": PlaybookTemplate(
        playbook_id="PB-CA-02",
        tactic="Credential Access",
        title="Credential Dumping & Token Theft Response",
        objective="Contain credential harvesting before lateral movement or cloud escalation.",
        triage_steps=[
            "Verify LSASS handle access / memory dump command lines on affected hosts.",
            "Identify any accounts logged onto the host within the preceding 24 hours.",
        ],
        containment_gates=[
            "Queue `isolate_host` via EDR containment gate.",
            "Rotate Kerberos/local/cloud credentials for exposed principals.",
        ],
    ),
    "Privilege Escalation": PlaybookTemplate(
        playbook_id="PB-PE-03",
        tactic="Privilege Escalation",
        title="Cloud & Identity Privilege Escalation Containment",
        objective="Revert unauthorized role/policy attachments and audit downstream API calls.",
        triage_steps=[
            "Audit CloudTrail AttachUserPolicy / PutRolePolicy / AssumeRole events.",
            "Enumerate newly created access keys or federated trust modifications.",
        ],
        containment_gates=[
            "Queue `revoke_iam_policy` for escalated IAM principals.",
        ],
    ),
    "Collection": PlaybookTemplate(
        playbook_id="PB-EX-04",
        tactic="Collection",
        title="Mass Cloud Data Access & Exfiltration Scoping",
        objective="Scope accessed buckets/objects and preserve forensic access logs.",
        triage_steps=[
            "Export S3/storage access logs filtered by source IP and IAM principal.",
            "Classify impacted prefixes (PII/PCI/Secret) for breach notification review.",
        ],
        containment_gates=[
            "Queue `block_ip` for external egress indicators and revoke pre-signed URLs.",
        ],
    ),
    "Exfiltration": PlaybookTemplate(
        playbook_id="PB-EX-04",
        tactic="Exfiltration",
        title="Mass Cloud Data Access & Exfiltration Scoping",
        objective="Scope accessed buckets/objects and preserve forensic access logs.",
        triage_steps=[
            "Export S3/storage access logs filtered by source IP and IAM principal.",
            "Classify impacted prefixes (PII/PCI/Secret) for breach notification review.",
        ],
        containment_gates=[
            "Queue `block_ip` for external egress indicators and revoke pre-signed URLs.",
        ],
    ),
    "Lateral Movement": PlaybookTemplate(
        playbook_id="PB-LM-05",
        tactic="Lateral Movement",
        title="East-West Lateral Pivot Containment",
        objective="Sever source-IP pivot paths and isolate compromised jump hosts.",
        triage_steps=[
            "Trace SMB/WinRM/RDP/SSH sessions across source-IP to destination-host hops.",
            "Check newly scheduled tasks or remote services on destination hosts.",
        ],
        containment_gates=[
            "Queue `isolate_host` for both pivot origin and target endpoints.",
        ],
    ),
    "Execution": PlaybookTemplate(
        playbook_id="PB-EX-02",
        tactic="Execution",
        title="Malicious Script & Command Interpreter Triage",
        objective="Decode obfuscated scripts and terminate unauthorized child process chains.",
        triage_steps=[
            "Inspect PowerShell ScriptBlock (4104) and command-line parent-child lineage.",
            "Collect dropped scripts/binaries from Temp or ProgramData and hash for IOC lookup.",
        ],
        containment_gates=[
            "Queue `isolate_host` on affected workstation before lateral staging occurs.",
        ],
    ),
    "Persistence": PlaybookTemplate(
        playbook_id="PB-PS-06",
        tactic="Persistence",
        title="Persistence Mechanism Eradication",
        objective="Remove unauthorized scheduled tasks, Run keys, or rogue accounts.",
        triage_steps=[
            "Audit Scheduled Task creations (4698), Registry Run keys, and new user grants.",
            "Verify whether persistence triggers execute from user-writable paths.",
        ],
        containment_gates=[
            "Queue `disable_session` and account disablement for compromised principals.",
        ],
    ),
    "Defense Evasion": PlaybookTemplate(
        playbook_id="PB-DE-07",
        tactic="Defense Evasion",
        title="Tamper Protection & Log Clearing Investigation",
        objective="Restore disabled security sensors and reconstruct telemetry gaps.",
        triage_steps=[
            "Correlate Event ID 1102 / 104 log clearing with prior interactive logon sessions.",
            "Verify EDR service health and tamper-protection policy enforcement.",
        ],
        containment_gates=[
            "Queue `isolate_host` immediately when EDR or audit logging is impaired.",
        ],
    ),
    "Impact": PlaybookTemplate(
        playbook_id="PB-IM-08",
        tactic="Impact",
        title="Ransomware Encryption & Recovery Protection",
        objective="Halt file encryption propagation and preserve immutable backups.",
        triage_steps=[
            "Confirm shadow-copy deletion commands (`vssadmin`/`wbadmin`) and affected SMB shares.",
            "Verify offline/immutable backup status and identify patient-zero endpoint.",
        ],
        containment_gates=[
            "Queue `isolate_host` for all encrypting hosts and `disable_session` for active actors.",
        ],
    ),
}


def select_playbooks_for_incident(incident: Incident) -> List[PlaybookTemplate]:
    """Select ordered unique Markdown playbook templates matching observed kill-chain tactics."""
    tactics = order_tactic_progression(incident.signals)
    selected: List[PlaybookTemplate] = []
    seen_ids: set[str] = set()
    for tactic in tactics:
        tpl = PLAYBOOK_TEMPLATES.get(tactic)
        if tpl and tpl.playbook_id not in seen_ids:
            seen_ids.add(tpl.playbook_id)
            selected.append(tpl)
    return selected


def render_playbook_markdown(incident: Incident) -> str:
    """Render triggered incident response playbooks as a Markdown runbook."""
    playbooks = select_playbooks_for_incident(incident)
    lines = [
        f"# Response Playbooks for {incident.incident_id} ({incident.priority})",
        f"\n**Entities:** {', '.join(incident.primary_entities) or 'N/A'}",
        f"**Affected Hosts:** {', '.join(incident.affected_hosts) or 'N/A'}\n",
    ]
    if not playbooks:
        lines.append("No stage-specific playbook triggered; follow standard SOC triage SOP.")
        return "\n".join(lines)

    for pb in playbooks:
        lines.extend(
            [
                f"## [{pb.playbook_id}] {pb.title} (`{pb.tactic}`)",
                f"**Objective:** {pb.objective}\n",
                "### Triage Steps",
            ]
        )
        for step in pb.triage_steps:
            lines.append(f"- [ ] {step}")
        lines.append("\n### Approval-Gated Containment")
        for gate_item in pb.containment_gates:
            lines.append(f"- [ ] {gate_item}")
        lines.append("")
    return "\n".join(lines)

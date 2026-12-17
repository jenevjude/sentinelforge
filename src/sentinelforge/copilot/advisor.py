"""Evidence-grounded investigation copilot."""
from typing import Any, Dict, List
from ..models import SecuritySignal
from .tactics import order_tactic_progression, tactic_for_signal

TECHNIQUE_NAMES = {
    "T1078": "Valid Accounts",
    "T1078.004": "Cloud Accounts Privilege Abuse",
    "T1059": "Command and Scripting Interpreter",
    "T1059.001": "PowerShell Execution",
    "T1059.003": "Windows Command Shell",
    "T1053.005": "Scheduled Task Persistence",
    "T1547.001": "Registry Run Keys / Startup Folder",
    "T1136": "Create Account",
    "T1070.001": "Clear Windows Event Logs",
    "T1562.001": "Impair Defenses: Disable or Modify Tools",
    "T1003": "OS Credential Dumping",
    "T1021": "Remote Services",
    "T1021.001": "Remote Desktop Protocol",
    "T1021.002": "SMB/Windows Admin Shares",
    "T1530": "Data from Cloud Storage",
    "T1550": "Use Alternate Authentication Material",
    "T1566": "Phishing / Initial Access Vector",
    "T1486": "Data Encrypted for Impact",
    "T1490": "Inhibit System Recovery",
}

TECHNIQUE_CHECKLISTS: Dict[str, List[str]] = {
    "T1078": [
        "Verify source IP ASN/geo against user's historical login baseline.",
        "Confirm whether MFA challenge succeeded or was bypassed via trusted device.",
    ],
    "T1078.004": [
        "Inspect CloudTrail AttachUserPolicy / PutRolePolicy caller identity and session ARN.",
        "Audit newly granted IAM permissions for wildcard administrative actions.",
    ],
    "T1059": [
        "Decode obfuscated script/command arguments and trace parent-child process tree.",
        "Search proxy/DNS logs for secondary payload downloads immediately following execution.",
    ],
    "T1059.001": [
        "Inspect PowerShell ScriptBlock (Event ID 4104) logs and decode Base64 commands.",
        "Verify whether AMSI bypass or unsigned module loading occurred on the host.",
    ],
    "T1053.005": [
        "Enumerate newly registered scheduled tasks (Event ID 4698) and binary targets.",
        "Verify task creator account and remove unauthorized scheduled triggers.",
    ],
    "T1547.001": [
        "Audit HKLM/HKCU Run keys and startup folders for newly dropped executables.",
        "Capture SHA-256 hashes of referenced binaries and quarantine suspicious payloads.",
    ],
    "T1136": [
        "Verify change-management approval for newly created local, domain, or cloud accounts.",
        "Disable unauthorized accounts and inspect group memberships added post-creation.",
    ],
    "T1070.001": [
        "Correlate Event ID 1102 / 104 log-clearing alerts with preceding interactive sessions.",
        "Preserve SIEM forwarder cache and off-box logs captured prior to clearing.",
    ],
    "T1562.001": [
        "Check EDR sensor heartbeat, tamper-protection alerts, and service stop events.",
        "Re-enable security tooling and isolate affected endpoints before deeper triage.",
    ],
    "T1003": [
        "Check EDR process tree for lsass.exe handle access (Sysmon Event ID 10).",
        "Capture memory artifacts and rotate cached credentials on affected endpoint.",
    ],
    "T1021": [
        "Trace lateral RDP/SMB/WinRM authentication hops between source IP and target hosts.",
        "Audit newly spawned remote services or admin-share writes on destination hosts.",
    ],
    "T1530": [
        "Enumerate S3/object storage GetObject keys accessed during the burst window.",
        "Confirm data classification of accessed prefixes and check egress destination IPs.",
    ],
    "T1550": [
        "Correlate concurrent IdP session IDs, user-agents, and device fingerprints.",
        "Revoke active OAuth refresh tokens and force re-authentication.",
    ],
    "T1566": [
        "Check email gateway quarantine/headers and affected endpoint Outlook patch level.",
        "Search proxy/DNS logs for follow-on payload retrieval from the host.",
    ],
    "T1486": [
        "Immediately isolate affected endpoints to halt rapid file encryption propagation.",
        "Identify ransomware process hash, ransom note extension, and C2 egress endpoints.",
    ],
    "T1490": [
        "Verify vssadmin/wbadmin shadow-copy deletion command lines and isolate host.",
        "Confirm integrity and immutability of offline/air-gapped backups before recovery.",
    ],
}


def build_investigation_checklist(techniques: List[str]) -> Dict[str, List[str]]:
    """Return concrete analyst investigation checklists keyed by ATT&CK technique ID."""
    checklist: Dict[str, List[str]] = {}
    for tech in techniques:
        if tech in TECHNIQUE_CHECKLISTS:
            checklist[tech] = list(TECHNIQUE_CHECKLISTS[tech])
        else:
            parent = tech.split(".", 1)[0]
            if parent in TECHNIQUE_CHECKLISTS:
                checklist[tech] = list(TECHNIQUE_CHECKLISTS[parent])
            else:
                checklist[tech] = [f"Inspect raw telemetry and process/API lineage associated with {tech}."]
    return checklist


def build_attack_chain(signals: List[SecuritySignal]) -> str:
    """Generate a chronological, evidence-cited attack chain summary with ATT&CK tactic progression."""
    ordered = sorted(signals, key=lambda s: s.timestamp)
    parts = []
    for sig in ordered:
        tactic = tactic_for_signal(sig)
        tech = f" [{sig.mitre_technique}: {TECHNIQUE_NAMES.get(sig.mitre_technique, sig.mitre_technique)} | {tactic}]" if sig.mitre_technique else ""
        parts.append(f"{sig.timestamp} ({sig.source}/{sig.host}) {sig.event_type}{tech} [ref:{sig.signal_id}]")
    progression = order_tactic_progression(ordered)
    if progression:
        return f"Tactic Progression: {' -> '.join(progression)} || " + " -> ".join(parts)
    return " -> ".join(parts)


def recommend_steps(signals: List[SecuritySignal], techniques: List[str]) -> List[str]:
    """Recommend concrete SOC investigation and containment steps grounded in signal types."""
    steps: List[str] = []
    events = {s.event_type for s in signals}
    if "critical_vulnerability" in events:
        steps.append("Verify patch status on affected host and inspect for exploitation indicators before containment.")
    if "suspicious_login" in events or "session_anomaly" in events:
        steps.append("Audit IdP sign-in logs and revoke active refresh tokens/sessions upon analyst approval.")
    if "credential_dumping_attempt" in events:
        steps.append("Isolate endpoint via EDR containment gate and acquire volatile memory / LSASS access logs.")
    if "privilege_escalation" in events or "T1078.004" in techniques:
        steps.append("Review CloudTrail IAM AttachUserPolicy events and queue policy detachment for approval.")
    if "mass_data_access" in events:
        steps.append("Inspect S3/cloud storage access logs to scope accessed objects and rotate exposed secrets.")
    if not steps:
        steps.append("Review raw signal evidence and confirm whether activity matches authorized baseline.")
    return steps


def build_evidence_table(signals: List[SecuritySignal]) -> List[Dict[str, Any]]:
    """Build structured evidence rows linking each claim to its signal_id and raw fields."""
    rows: List[Dict[str, Any]] = []
    for sig in sorted(signals, key=lambda s: s.timestamp):
        rows.append(
            {
                "signal_id": sig.signal_id,
                "timestamp": sig.timestamp,
                "source": sig.source,
                "actor": sig.actor_key,
                "host": sig.host,
                "event_type": sig.event_type,
                "severity": sig.severity,
                "mitre_technique": sig.mitre_technique or "-",
                "raw_fields": dict(sig.details),
            }
        )
    return rows


def render_evidence_markdown_table(signals: List[SecuritySignal]) -> str:
    """Render a Markdown evidence table linking each signal claim to raw telemetry fields."""
    rows = build_evidence_table(signals)
    lines = [
        "| Signal ID | Timestamp | Source | Host | Event | Technique | Raw Fields |",
        "|---|---|---|---|---|---|---|",
    ]
    for r in rows:
        raw_summary = ", ".join(f"{k}={v}" for k, v in sorted(r["raw_fields"].items())) or "-"
        lines.append(
            f"| `{r['signal_id']}` | {r['timestamp']} | {r['source']} | {r['host']} | "
            f"{r['event_type']} ({r['severity']}) | {r['mitre_technique']} | {raw_summary} |"
        )
    return "\n".join(lines)

"""Evidence-grounded investigation copilot."""
from typing import List
from ..models import SecuritySignal
from .tactics import order_tactic_progression, tactic_for_signal

TECHNIQUE_NAMES = {
    "T1078": "Valid Accounts",
    "T1078.004": "Cloud Accounts Privilege Abuse",
    "T1003": "OS Credential Dumping",
    "T1530": "Data from Cloud Storage",
    "T1550": "Use Alternate Authentication Material",
    "T1566": "Phishing / Initial Access Vector",
}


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

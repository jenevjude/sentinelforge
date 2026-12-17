"""MITRE ATT&CK tactic progression mapping, coverage summaries, and kill-chain ordering."""
from typing import Dict, List, Optional, Tuple
from ..models import SecuritySignal

TACTIC_ORDER: Dict[str, int] = {
    "Initial Access": 1,
    "Execution": 2,
    "Persistence": 3,
    "Privilege Escalation": 4,
    "Defense Evasion": 5,
    "Credential Access": 6,
    "Discovery": 7,
    "Lateral Movement": 8,
    "Collection": 9,
    "Command and Control": 10,
    "Exfiltration": 11,
    "Impact": 12,
}

TECHNIQUE_TO_TACTIC: Dict[str, str] = {
    "T1566": "Initial Access",
    "T1190": "Initial Access",
    "T1078": "Initial Access",
    "T1059": "Execution",
    "T1059.001": "Execution",
    "T1059.003": "Execution",
    "T1053": "Persistence",
    "T1053.005": "Persistence",
    "T1547": "Persistence",
    "T1547.001": "Persistence",
    "T1136": "Persistence",
    "T1098": "Persistence",
    "T1078.004": "Privilege Escalation",
    "T1548": "Privilege Escalation",
    "T1070": "Defense Evasion",
    "T1070.001": "Defense Evasion",
    "T1562": "Defense Evasion",
    "T1562.001": "Defense Evasion",
    "T1003": "Credential Access",
    "T1003.001": "Credential Access",
    "T1550": "Credential Access",
    "T1087": "Discovery",
    "T1046": "Discovery",
    "T1082": "Discovery",
    "T1021": "Lateral Movement",
    "T1021.001": "Lateral Movement",
    "T1021.002": "Lateral Movement",
    "T1530": "Collection",
    "T1071": "Command and Control",
    "T1041": "Exfiltration",
    "T1048": "Exfiltration",
    "T1567": "Exfiltration",
    "T1486": "Impact",
    "T1490": "Impact",
}


def resolve_tactic_for_technique(technique_id: Optional[str]) -> Optional[str]:
    """Resolve tactic for an exact ATT&CK ID or its parent technique (e.g., T1059.001 -> T1059)."""
    if not technique_id:
        return None
    tech = str(technique_id).strip().upper()
    if tech in TECHNIQUE_TO_TACTIC:
        return TECHNIQUE_TO_TACTIC[tech]
    parent = tech.split(".", 1)[0]
    return TECHNIQUE_TO_TACTIC.get(parent)


def tactic_for_signal(signal: SecuritySignal) -> str:
    """Resolve the ATT&CK tactic for a signal, defaulting by event_type if unmapped."""
    mapped = resolve_tactic_for_technique(signal.mitre_technique)
    if mapped:
        return mapped
    event = (signal.event_type or "").lower()
    if event in {"mass_data_access", "exfiltration"}:
        return "Exfiltration"
    if event in {"smb_exec", "lateral_movement", "rdp_session"}:
        return "Lateral Movement"
    if event in {"scheduled_task", "persistence_run_key", "account_created"}:
        return "Persistence"
    if event in {"clear_event_log", "disable_edr", "defense_evasion"}:
        return "Defense Evasion"
    if event in {"ransomware_encryption", "shadow_copy_inhibit", "ransom_staging"}:
        return "Impact"
    if event in {"encoded_powershell", "script_execution"}:
        return "Execution"
    return "Discovery"


def order_tactic_progression(signals: List[SecuritySignal]) -> List[str]:
    """Return ordered unique ATT&CK tactics observed across a correlated signal cluster."""
    seen: Dict[str, Tuple[int, str]] = {}
    for sig in sorted(signals, key=lambda s: s.timestamp):
        tactic = tactic_for_signal(sig)
        rank = TACTIC_ORDER.get(tactic, 99)
        if tactic not in seen:
            seen[tactic] = (rank, sig.timestamp)
    return [t for t, _ in sorted(seen.items(), key=lambda kv: (kv[1][0], kv[1][1]))]


def summarize_attack_coverage(signals: List[SecuritySignal]) -> Dict[str, List[str]]:
    """Group unique observed MITRE ATT&CK techniques by ordered kill-chain tactic."""
    by_tactic: Dict[str, List[str]] = {}
    for sig in sorted(signals, key=lambda s: s.timestamp):
        tactic = tactic_for_signal(sig)
        tech = sig.mitre_technique or "UNMAPPED"
        bucket = by_tactic.setdefault(tactic, [])
        if tech not in bucket:
            bucket.append(tech)
    return {
        tactic: by_tactic[tactic]
        for tactic in sorted(by_tactic.keys(), key=lambda t: TACTIC_ORDER.get(t, 99))
    }

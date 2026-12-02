"""MITRE ATT&CK tactic progression mapping and kill-chain ordering."""
from typing import Dict, List, Tuple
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
    "T1098": "Persistence",
    "T1078.004": "Privilege Escalation",
    "T1548": "Privilege Escalation",
    "T1003": "Credential Access",
    "T1550": "Credential Access",
    "T1087": "Discovery",
    "T1021": "Lateral Movement",
    "T1530": "Collection",
    "T1071": "Command and Control",
    "T1041": "Exfiltration",
    "T1567": "Exfiltration",
    "T1486": "Impact",
}


def tactic_for_signal(signal: SecuritySignal) -> str:
    """Resolve the ATT&CK tactic for a signal, defaulting by event_type if unmapped."""
    if signal.mitre_technique and signal.mitre_technique in TECHNIQUE_TO_TACTIC:
        return TECHNIQUE_TO_TACTIC[signal.mitre_technique]
    if signal.event_type == "mass_data_access":
        return "Exfiltration"
    if signal.event_type in {"smb_exec", "lateral_movement"}:
        return "Lateral Movement"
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

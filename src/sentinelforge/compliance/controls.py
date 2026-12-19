"""Maps incident MITRE ATT&CK tactics to NIST 800-53 Rev.5, CIS v8, and SOC 2 controls."""
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple
from ..copilot.tactics import order_tactic_progression
from ..models import Incident
from ..scoring.sla import evaluate_incident_sla


@dataclass(frozen=True)
class ControlMapping:
    framework: str
    control_id: str
    title: str
    tactics: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, object]:
        return {
            "framework": self.framework,
            "control_id": self.control_id,
            "title": self.title,
            "tactics": list(self.tactics),
        }


@dataclass(frozen=True)
class IncidentComplianceReport:
    incident_id: str
    priority: str
    tactics: List[str]
    techniques: List[str]
    controls: List[ControlMapping]
    sla_breached: bool
    sla_remaining_minutes: float

    def to_dict(self) -> Dict[str, object]:
        return {
            "incident_id": self.incident_id,
            "priority": self.priority,
            "tactics": list(self.tactics),
            "techniques": list(self.techniques),
            "sla_breached": self.sla_breached,
            "sla_remaining_minutes": self.sla_remaining_minutes,
            "controls": [c.to_dict() for c in self.controls],
        }


# (framework, control_id, title)
_ControlSpec = Tuple[str, str, str]

TACTIC_CONTROL_CATALOG: Dict[str, List[_ControlSpec]] = {
    "Initial Access": [
        ("NIST-800-53", "IA-2", "Identification and Authentication (Organizational Users)"),
        ("CIS-v8", "CIS-6.3", "Require MFA for Externally Exposed Applications"),
        ("SOC2-CC", "CC6.1", "Logical Access Security Software and Authentication"),
    ],
    "Execution": [
        ("NIST-800-53", "CM-7", "Least Functionality and Script Execution Restrictions"),
        ("CIS-v8", "CIS-2.7", "Allowlist Authorized Scripts"),
        ("SOC2-CC", "CC6.8", "Prevent or Detect Unauthorized Software"),
    ],
    "Persistence": [
        ("NIST-800-53", "AC-2", "Account Management and Lifecycle Review"),
        ("CIS-v8", "CIS-5.2", "Use Unique Passwords and Monitor Account Creation"),
        ("SOC2-CC", "CC6.2", "Prior Authorization for Access Registration"),
    ],
    "Privilege Escalation": [
        ("NIST-800-53", "AC-6", "Least Privilege and Privileged Role Auditing"),
        ("CIS-v8", "CIS-5.4", "Restrict Administrator Privileges to Dedicated Accounts"),
        ("SOC2-CC", "CC6.3", "Role-Based Access Modification Review"),
    ],
    "Defense Evasion": [
        ("NIST-800-53", "AU-9", "Protection of Audit Information and Security Sensors"),
        ("CIS-v8", "CIS-8.2", "Collect and Protect Audit Logs"),
        ("SOC2-CC", "CC7.2", "Monitor System Components for Anomalies"),
    ],
    "Credential Access": [
        ("NIST-800-53", "IA-5", "Authenticator Management and Credential Protection"),
        ("CIS-v8", "CIS-10.1", "Deploy and Maintain Anti-Malware / Credential Guard"),
        ("SOC2-CC", "CC6.1", "Logical Access Security Software and Authentication"),
    ],
    "Discovery": [
        ("NIST-800-53", "SI-4", "System Monitoring for Enumeration Activity"),
        ("CIS-v8", "CIS-13.1", "Centralize Security Event Alerting"),
        ("SOC2-CC", "CC7.2", "Monitor System Components for Anomalies"),
    ],
    "Lateral Movement": [
        ("NIST-800-53", "SC-7", "Boundary Protection and East-West Segmentation"),
        ("CIS-v8", "CIS-12.2", "Establish and Maintain a Secure Network Architecture"),
        ("SOC2-CC", "CC6.6", "Implement Boundary Protection Against Threats"),
    ],
    "Collection": [
        ("NIST-800-53", "SC-28", "Protection of Information at Rest"),
        ("CIS-v8", "CIS-3.3", "Configure Data Access Control Lists"),
        ("SOC2-CC", "CC6.7", "Restrict Transmission and Movement of Sensitive Data"),
    ],
    "Exfiltration": [
        ("NIST-800-53", "SC-7", "Boundary Protection and Egress Filtering"),
        ("CIS-v8", "CIS-13.3", "Deploy Network Intrusion / DLP Egress Monitoring"),
        ("SOC2-CC", "CC6.7", "Restrict Transmission and Movement of Sensitive Data"),
    ],
    "Impact": [
        ("NIST-800-53", "CP-9", "System Backup and Recovery Protection"),
        ("CIS-v8", "CIS-11.2", "Perform Automated and Immutable Backups"),
        ("SOC2-CC", "CC7.4", "Respond to Identified Security Incidents"),
    ],
}

_BASELINE_INCIDENT_CONTROLS: List[_ControlSpec] = [
    ("NIST-800-53", "IR-4", "Incident Handling and Containment Execution"),
    ("SOC2-CC", "CC7.3", "Evaluate Security Events to Determine Incidents"),
]


def map_incident_controls(
    incident: Incident,
    now_ts: Optional[str] = None,
) -> IncidentComplianceReport:
    """Map an Incident's observed tactics and SLA status to compliance framework controls."""
    tactics = order_tactic_progression(incident.signals)
    merged: Dict[Tuple[str, str], Tuple[str, List[str]]] = {}

    for tactic in tactics:
        for fw, cid, title in TACTIC_CONTROL_CATALOG.get(tactic, []):
            key = (fw, cid)
            if key not in merged:
                merged[key] = (title, [])
            if tactic not in merged[key][1]:
                merged[key][1].append(tactic)

    for fw, cid, title in _BASELINE_INCIDENT_CONTROLS:
        key = (fw, cid)
        if key not in merged:
            merged[key] = (title, list(tactics))

    controls = [
        ControlMapping(
            framework=fw,
            control_id=cid,
            title=title,
            tactics=mapped_tactics,
        )
        for (fw, cid), (title, mapped_tactics) in sorted(merged.items())
    ]

    try:
        sla = evaluate_incident_sla(incident, now_ts=now_ts)
        breached = sla.breached
        remaining = sla.remaining_minutes
    except Exception:
        breached = False
        remaining = 0.0

    return IncidentComplianceReport(
        incident_id=incident.incident_id,
        priority=incident.priority,
        tactics=tactics,
        techniques=list(incident.mitre_techniques),
        controls=controls,
        sla_breached=breached,
        sla_remaining_minutes=remaining,
    )

"""Built-in threat hunting rule catalog and JSON/TOML hunt pack loader."""
import json
from pathlib import Path
import tomllib
from typing import Any, Dict, List
from .models import HuntRule

DEFAULT_HUNT_RULES: List[HuntRule] = [
    HuntRule(
        rule_id="HUNT-CRED-001",
        title="LSASS Memory Dump & Credential Harvesting",
        description="Detects LSASS access, procdump, comsvcs.dll MiniDump, and credential-dumping telemetry.",
        severity="CRITICAL",
        mitre_techniques=["T1003"],
        event_types=["credential_dumping_attempt"],
        regex_patterns=[r"lsass\.exe", r"comsvcs\.dll.*minidump", r"procdump"],
        tags=["credential-access", "edr"],
    ),
    HuntRule(
        rule_id="HUNT-PS-002",
        title="Obfuscated or Encoded PowerShell Execution",
        description="Flags PowerShell executions using encoded commands or AMSI bypass patterns.",
        severity="HIGH",
        mitre_techniques=["T1059.001"],
        event_types=["encoded_powershell"],
        regex_patterns=[r"powershell.*-enc", r"-encodedcommand"],
        tags=["execution", "powershell"],
    ),
    HuntRule(
        rule_id="HUNT-IAM-003",
        title="Cloud IAM Administrative Privilege Escalation",
        description="Detects unauthorized role/policy attachments across AWS IAM, Entra ID, and GCP IAM.",
        severity="CRITICAL",
        mitre_techniques=["T1078.004", "T1098"],
        event_types=["privilege_escalation"],
        contains_any=["AdministratorAccess", "SetIamPolicy", "AttachUserPolicy"],
        tags=["cloud", "iam", "privilege-escalation"],
    ),
    HuntRule(
        rule_id="HUNT-IDP-004",
        title="Anomalous Identity & Impossible Travel Session",
        description="Identifies high-risk IdP logins, missing MFA, or suspected session token replay.",
        severity="HIGH",
        mitre_techniques=["T1078", "T1550"],
        event_types=["suspicious_login", "session_anomaly"],
        contains_any=["threat_suspected", "anomalous_token"],
        tags=["identity", "idp"],
    ),
    HuntRule(
        rule_id="HUNT-RW-005",
        title="Ransomware Shadow-Copy Deletion & Encryption Staging",
        description="Detects vssadmin/wbadmin recovery inhibition and active ransomware encryption indicators.",
        severity="CRITICAL",
        mitre_techniques=["T1486", "T1490"],
        event_types=["shadow_copy_inhibit", "ransomware_encryption", "ransom_staging"],
        regex_patterns=[r"vssadmin\s+delete\s+shadows", r"wevtutil\s+cl"],
        tags=["impact", "ransomware"],
    ),
]


def _rule_from_dict(raw: Dict[str, Any], index: int) -> HuntRule:
    return HuntRule(
        rule_id=str(raw.get("rule_id") or f"HUNT-CUSTOM-{index:03d}"),
        title=str(raw.get("title") or f"Custom Hunt Rule {index}"),
        description=str(raw.get("description") or ""),
        severity=str(raw.get("severity") or "HIGH").upper(),
        mitre_techniques=[str(x) for x in (raw.get("mitre_techniques") or []) if x],
        sources=[str(x) for x in (raw.get("sources") or []) if x],
        event_types=[str(x) for x in (raw.get("event_types") or []) if x],
        contains_any=[str(x) for x in (raw.get("contains_any") or []) if x],
        regex_patterns=[str(x) for x in (raw.get("regex_patterns") or []) if x],
        tags=[str(x) for x in (raw.get("tags") or []) if x],
    )


def load_hunt_rules(path: str) -> List[HuntRule]:
    """Load HuntRule definitions from a JSON array/object or TOML [[rules]] file."""
    file_path = Path(path)
    suffix = file_path.suffix.lower()
    if suffix == ".toml":
        with open(file_path, "rb") as fh:
            payload = tomllib.load(fh)
    else:
        with open(file_path, "r", encoding="utf-8") as fh:
            payload = json.load(fh)

    if isinstance(payload, dict):
        raw_rules = payload.get("rules", [])
    elif isinstance(payload, list):
        raw_rules = payload
    else:
        raw_rules = []

    return [
        _rule_from_dict(item, idx)
        for idx, item in enumerate(raw_rules, start=1)
        if isinstance(item, dict)
    ]

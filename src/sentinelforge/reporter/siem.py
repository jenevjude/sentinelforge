"""SIEM interoperability formatters: SARIF 2.1.0, CEF, and OCSF v1.1.0 Detection Findings."""
from datetime import datetime, timezone
import json
from typing import Dict, List
from ..copilot.ioc import extract_incident_iocs
from ..models import Incident

_SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"

_PRIORITY_TO_SARIF_LEVEL: Dict[str, str] = {
    "P1": "error",
    "P2": "warning",
    "P3": "note",
    "P4": "note",
}

_PRIORITY_TO_CEF_SEVERITY: Dict[str, int] = {
    "P1": 10,
    "P2": 7,
    "P3": 4,
    "P4": 2,
}

_PRIORITY_TO_OCSF_SEVERITY: Dict[str, tuple[int, str]] = {
    "P1": (5, "Critical"),
    "P2": (4, "High"),
    "P3": (3, "Medium"),
    "P4": (2, "Low"),
}


def _escape_cef_header(value: str) -> str:
    return value.replace("\\", "\\\\").replace("|", "\\|").replace("\r", " ").replace("\n", " ")


def _escape_cef_ext(value: str) -> str:
    return value.replace("\\", "\\\\").replace("=", "\\=").replace("\r", " ").replace("\n", "\\n")


def to_sarif(incidents: List[Incident]) -> str:
    """Export correlated incidents as a SARIF 2.1.0 JSON report."""
    rules_by_id: Dict[str, Dict[str, object]] = {}
    results: List[Dict[str, object]] = []

    for inc in incidents:
        rule_id = inc.mitre_techniques[0] if inc.mitre_techniques else f"SF-{inc.priority}"
        if rule_id not in rules_by_id:
            rules_by_id[rule_id] = {
                "id": rule_id,
                "name": f"SentinelForge.{rule_id}",
                "shortDescription": {"text": inc.title},
                "helpUri": (
                    f"https://attack.mitre.org/techniques/{rule_id.replace('.', '/')}/"
                    if rule_id.startswith("T")
                    else "https://github.com/jenevjude/sentinelforge"
                ),
            }

        results.append(
            {
                "ruleId": rule_id,
                "level": _PRIORITY_TO_SARIF_LEVEL.get(inc.priority, "warning"),
                "message": {
                    "text": f"[{inc.priority}] {inc.incident_id}: {inc.title} (risk {inc.risk_score}/100)"
                },
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {
                                "uri": f"host://{host}",
                            }
                        }
                    }
                    for host in (inc.affected_hosts or ["unknown-host"])
                ],
                "properties": {
                    "incident_id": inc.incident_id,
                    "priority": inc.priority,
                    "risk_score": inc.risk_score,
                    "primary_entities": list(inc.primary_entities),
                    "affected_hosts": list(inc.affected_hosts),
                    "mitre_techniques": list(inc.mitre_techniques),
                    "signal_ids": [s.signal_id for s in inc.signals],
                },
            }
        )

    sarif_doc = {
        "$schema": _SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "SentinelForge",
                        "version": "1.0.0",
                        "informationUri": "https://github.com/jenevjude/sentinelforge",
                        "rules": list(rules_by_id.values()),
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(sarif_doc, indent=2)


def to_cef(incidents: List[Incident]) -> str:
    """Export correlated incidents as ArcSight Common Event Format (CEF:0) lines."""
    lines: List[str] = []
    for inc in incidents:
        sig_id = _escape_cef_header(inc.mitre_techniques[0] if inc.mitre_techniques else inc.incident_id)
        name = _escape_cef_header(inc.title)
        sev = _PRIORITY_TO_CEF_SEVERITY.get(inc.priority, 5)

        ext_pairs = [
            f"cs1={_escape_cef_ext(inc.incident_id)}",
            "cs1Label=IncidentID",
            f"cs2={_escape_cef_ext(inc.priority)}",
            "cs2Label=Priority",
            f"cn1={inc.risk_score}",
            "cn1Label=RiskScore",
            f"dhost={_escape_cef_ext(','.join(inc.affected_hosts) or 'unknown')}",
            f"suser={_escape_cef_ext(','.join(inc.primary_entities) or 'unknown')}",
            f"cs3={_escape_cef_ext(','.join(inc.mitre_techniques) or 'None')}",
            "cs3Label=MitreTechniques",
            f"msg={_escape_cef_ext(inc.attack_chain_summary)}",
        ]
        header = f"CEF:0|SentinelForge|CyberFusion|1.0|{sig_id}|{name}|{sev}"
        lines.append(f"{header}|{' '.join(ext_pairs)}")
    return "\n".join(lines)


def to_ocsf(incidents: List[Incident]) -> str:
    """Export correlated incidents as OCSF v1.1.0 Detection Finding (class_uid=2004) JSON."""
    now_iso = datetime.now(timezone.utc).isoformat()
    findings: List[Dict[str, object]] = []

    for inc in incidents:
        sev_id, sev_label = _PRIORITY_TO_OCSF_SEVERITY.get(inc.priority, (3, "Medium"))
        iocs = extract_incident_iocs(inc)
        observables: List[Dict[str, object]] = []
        for ip in iocs.ips:
            observables.append({"name": "ip", "type_id": 2, "value": ip})
        for domain in iocs.domains:
            observables.append({"name": "domain", "type_id": 1, "value": domain})
        for digest in iocs.hashes:
            observables.append({"name": "hash", "type_id": 8, "value": digest})

        event_time = max((s.timestamp for s in inc.signals), default=now_iso)
        findings.append(
            {
                "class_uid": 2004,
                "class_name": "Detection Finding",
                "category_uid": 2,
                "category_name": "Findings",
                "activity_id": 1,
                "activity_name": "Create",
                "type_uid": 200401,
                "time": event_time,
                "severity_id": sev_id,
                "severity": sev_label,
                "status_id": 1,
                "status": "New",
                "risk_score": inc.risk_score,
                "finding_info": {
                    "uid": inc.incident_id,
                    "title": inc.title,
                    "desc": inc.attack_chain_summary,
                    "types": list(inc.mitre_techniques),
                },
                "resources": [
                    {"uid": host, "name": host, "type": "Host"}
                    for host in inc.affected_hosts
                ],
                "evidences": [
                    {
                        "uid": s.signal_id,
                        "src_endpoint": {"hostname": s.host},
                        "actor": {"user": {"name": s.actor_key}},
                        "event_type": s.event_type,
                    }
                    for s in inc.signals
                ],
                "observables": observables,
                "metadata": {
                    "version": "1.1.0",
                    "product": {
                        "name": "SentinelForge",
                        "vendor_name": "SentinelForge",
                        "version": "1.0.0",
                    },
                },
            }
        )

    return json.dumps({"schema_version": "1.1.0", "findings": findings}, indent=2)

"""JSON-RPC 2.0 and HMAC-signed Webhook exporters for SOAR integration."""
from datetime import datetime, timezone
import hashlib
import hmac
import json
from typing import Dict, List, Optional, Tuple
from urllib.request import Request, urlopen
from ..copilot.ioc import extract_incident_iocs
from ..models import Incident, ResponseAction
from ..response.escalation import EscalationAlert


def build_jsonrpc_notification(
    incident: Incident,
    actions: List[ResponseAction],
    request_id: Optional[str] = None,
    method: str = "sentinelforge.incident.alert",
) -> Dict[str, object]:
    """Build a JSON-RPC 2.0 request/notification payload for a correlated incident."""
    inc_actions = [a for a in actions if a.incident_id == incident.incident_id]
    payload: Dict[str, object] = {
        "jsonrpc": "2.0",
        "method": method,
        "params": {
            "incident_id": incident.incident_id,
            "priority": incident.priority,
            "risk_score": incident.risk_score,
            "title": incident.title,
            "primary_entities": list(incident.primary_entities),
            "affected_hosts": list(incident.affected_hosts),
            "mitre_techniques": list(incident.mitre_techniques),
            "iocs": extract_incident_iocs(incident).to_dict(),
            "proposed_actions": [
                {
                    "action_id": act.action_id,
                    "action_type": act.action_type,
                    "target": act.target,
                    "status": act.status,
                    "required_approvals": act.required_approvals,
                    "rollback_plan": dict(act.rollback_plan),
                }
                for act in inc_actions
            ],
        },
    }
    if request_id is not None:
        payload["id"] = request_id
    return payload


def export_soar_jsonrpc_batch(
    incidents: List[Incident],
    actions: List[ResponseAction],
    method: str = "sentinelforge.incident.alert",
    with_ids: bool = True,
) -> str:
    """Serialize incidents and pending actions as a JSON-RPC 2.0 batch document."""
    batch = [
        build_jsonrpc_notification(
            inc,
            actions,
            request_id=f"sf-{idx}" if with_ids else None,
            method=method,
        )
        for idx, inc in enumerate(incidents, start=1)
    ]
    return json.dumps(batch, indent=2)


def build_soar_webhook_payload(
    incidents: List[Incident],
    actions: List[ResponseAction],
    escalations: Optional[List[EscalationAlert]] = None,
    source: str = "sentinelforge",
) -> Dict[str, object]:
    """Build a structured SOAR webhook envelope containing incidents, actions, and escalations."""
    return {
        "event_type": "sentinelforge.triage.batch",
        "source": source,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "incident_count": len(incidents),
        "incidents": [
            {
                "incident_id": inc.incident_id,
                "priority": inc.priority,
                "risk_score": inc.risk_score,
                "title": inc.title,
                "mitre_techniques": list(inc.mitre_techniques),
                "iocs": extract_incident_iocs(inc).to_dict(),
            }
            for inc in incidents
        ],
        "response_actions": [
            {
                "action_id": act.action_id,
                "incident_id": act.incident_id,
                "action_type": act.action_type,
                "target": act.target,
                "status": act.status,
                "required_approvals": act.required_approvals,
                "rollback_plan": dict(act.rollback_plan),
            }
            for act in actions
        ],
        "sla_escalations": [esc.to_dict() for esc in (escalations or [])],
    }


def export_soar_webhook_json(
    incidents: List[Incident],
    actions: List[ResponseAction],
    escalations: Optional[List[EscalationAlert]] = None,
    source: str = "sentinelforge",
) -> str:
    """Serialize a SOAR webhook envelope as formatted JSON."""
    return json.dumps(
        build_soar_webhook_payload(incidents, actions, escalations=escalations, source=source),
        indent=2,
    )


def sign_webhook_payload(payload_bytes: bytes, secret: str) -> str:
    """Compute an HMAC-SHA256 signature header value for SOAR webhook verification."""
    digest = hmac.new(secret.encode("utf-8"), payload_bytes, hashlib.sha256).hexdigest()
    return f"sha256={digest}"


def dispatch_soar_webhook(
    url: str,
    payload: Dict[str, object],
    secret: Optional[str] = None,
    timeout_seconds: float = 5.0,
) -> Tuple[int, str]:
    """POST a JSON SOAR payload (webhook or JSON-RPC) to an HTTP endpoint via stdlib urllib."""
    body = json.dumps(payload, sort_keys=True).encode("utf-8")
    headers = {"Content-Type": "application/json", "User-Agent": "SentinelForge/1.0"}
    if secret:
        headers["X-SentinelForge-Signature"] = sign_webhook_payload(body, secret)
    req = Request(url, data=body, headers=headers, method="POST")
    with urlopen(req, timeout=timeout_seconds) as resp:
        return int(resp.status), resp.read().decode("utf-8", errors="replace")

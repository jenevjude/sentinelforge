"""Vendor telemetry normalizers for Azure/Entra ID, GCP Audit, Okta, and EDR feeds."""
from typing import Any, Callable, Dict, List, Optional
from ..models import SecuritySignal

VALID_SEVERITIES = {"CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"}

_LEVEL_MAP: Dict[str, str] = {
    "CRITICAL": "CRITICAL",
    "EMERGENCY": "CRITICAL",
    "ALERT": "CRITICAL",
    "ERROR": "HIGH",
    "HIGH": "HIGH",
    "WARNING": "MEDIUM",
    "WARN": "MEDIUM",
    "MEDIUM": "MEDIUM",
    "NOTICE": "LOW",
    "LOW": "LOW",
    "INFORMATIONAL": "INFO",
    "INFO": "INFO",
    "DEBUG": "INFO",
}


def _normalize_severity(raw: Any, default: str = "MEDIUM") -> str:
    if raw is None:
        return default
    token = str(raw).strip().upper()
    if token in VALID_SEVERITIES:
        return token
    return _LEVEL_MAP.get(token, default)


def _safe_dict(value: Any) -> Dict[str, Any]:
    return dict(value) if isinstance(value, dict) else {}


def _safe_str(value: Any, default: str = "") -> str:
    if value is None:
        return default
    text = str(value).strip()
    return text if text else default


def _infer_mitre(record: Dict[str, Any], event_type: str) -> Optional[str]:
    if record.get("mitre_technique"):
        return _safe_str(record.get("mitre_technique"))
    low = event_type.lower()
    if "setiampolicy" in low or "role" in low or "policy" in low:
        return "T1078.004"
    if "sign" in low or "login" in low or "auth" in low:
        return "T1078"
    if "storage" in low or "bucket" in low or "objects.get" in low:
        return "T1530"
    if "dump" in low or "lsass" in low or "credential" in low:
        return "T1003"
    return None


def normalize_azure_event(record: Dict[str, Any], index: int = 0) -> SecuritySignal:
    """Normalize an Azure Activity Log or Entra ID sign-in/audit record into SecuritySignal."""
    props = _safe_dict(record.get("properties"))
    identity = _safe_dict(record.get("identity"))
    claims = _safe_dict(identity.get("claims"))
    caller = (
        _safe_str(record.get("userPrincipalName"))
        or _safe_str(record.get("caller"))
        or _safe_str(claims.get("upn"))
        or _safe_str(props.get("userPrincipalName"))
        or "unknown"
    )
    op = record.get("operationName")
    if isinstance(op, dict):
        event_type = _safe_str(op.get("value") or op.get("localizedValue"), "azure_activity")
    else:
        event_type = _safe_str(op or record.get("activityDisplayName"), "azure_activity")
    source_ip = (
        _safe_str(record.get("callerIpAddress"))
        or _safe_str(record.get("ipAddress"))
        or _safe_str(props.get("ipAddress"))
    )
    host = (
        _safe_str(record.get("resourceId")).split("/")[-1]
        if record.get("resourceId")
        else _safe_str(props.get("appDisplayName"), "azure-tenant")
    )
    risk_raw = record.get("riskLevelDuringSignIn") or record.get("level") or props.get("severity")
    severity = _normalize_severity(risk_raw, default="MEDIUM")
    if "signin" in event_type.lower() and _safe_str(record.get("riskState")).lower() == "atrisk":
        severity = "HIGH"
    ts = _safe_str(
        record.get("time") or record.get("createdDateTime") or record.get("eventTimestamp"),
        "1970-01-01T00:00:00Z",
    )
    signal_id = _safe_str(record.get("correlationId") or record.get("id"), f"azure-{index:04d}")
    details: Dict[str, Any] = {
        "vendor": "azure",
        "operation": event_type,
        "tenant_id": _safe_str(record.get("tenantId")),
        "result_type": _safe_str(record.get("resultType") or _safe_dict(record.get("status")).get("errorCode")),
    }
    if source_ip:
        details["source_ip"] = source_ip
    return SecuritySignal(
        signal_id=signal_id,
        source="azure_entra",
        timestamp=ts,
        entity_type="user",
        entity_id=caller if caller.startswith("user:") else f"user:{caller}",
        host=host or "azure-tenant",
        event_type=event_type.lower().replace(" ", "_"),
        severity=severity,
        mitre_technique=_infer_mitre(record, event_type),
        details=details,
    )


def normalize_gcp_audit(record: Dict[str, Any], index: int = 0) -> SecuritySignal:
    """Normalize a GCP Cloud Audit Log entry into a canonical SecuritySignal."""
    proto = _safe_dict(record.get("protoPayload"))
    auth = _safe_dict(proto.get("authenticationInfo"))
    req_meta = _safe_dict(proto.get("requestMetadata"))
    resource = _safe_dict(record.get("resource"))
    labels = _safe_dict(resource.get("labels"))

    principal = _safe_str(auth.get("principalEmail") or record.get("principalEmail"), "unknown")
    method = _safe_str(proto.get("methodName") or record.get("methodName"), "gcp_audit_event")
    source_ip = _safe_str(req_meta.get("callerIp") or record.get("callerIp"))
    host = (
        _safe_str(labels.get("instance_id"))
        or _safe_str(labels.get("bucket_name"))
        or _safe_str(labels.get("project_id"))
        or _safe_str(resource.get("type"), "gcp-project")
    )
    severity = _normalize_severity(record.get("severity"), default="MEDIUM")
    if "setiampolicy" in method.lower() and severity in {"LOW", "INFO"}:
        severity = "HIGH"
    ts = _safe_str(record.get("timestamp") or record.get("receiveTimestamp"), "1970-01-01T00:00:00Z")
    signal_id = _safe_str(record.get("insertId") or record.get("id"), f"gcp-{index:04d}")
    details: Dict[str, Any] = {
        "vendor": "gcp",
        "method_name": method,
        "service_name": _safe_str(proto.get("serviceName")),
        "resource_name": _safe_str(proto.get("resourceName")),
    }
    if source_ip:
        details["source_ip"] = source_ip
    return SecuritySignal(
        signal_id=signal_id,
        source="gcp_audit",
        timestamp=ts,
        entity_type="user",
        entity_id=principal if principal.startswith("user:") else f"user:{principal}",
        host=host or "gcp-project",
        event_type=method.lower().replace(".", "_"),
        severity=severity,
        mitre_technique=_infer_mitre(record, method),
        details=details,
    )


def normalize_okta_event(record: Dict[str, Any], index: int = 0) -> SecuritySignal:
    """Normalize an Okta System Log event into a canonical SecuritySignal."""
    actor = _safe_dict(record.get("actor"))
    client = _safe_dict(record.get("client"))
    outcome = _safe_dict(record.get("outcome"))
    debug_ctx = _safe_dict(record.get("debugContext"))
    debug_data = _safe_dict(debug_ctx.get("debugData"))

    user_id = (
        _safe_str(actor.get("alternateId"))
        or _safe_str(actor.get("displayName"))
        or _safe_str(record.get("actor_id"))
        or "unknown"
    )
    event_type = _safe_str(record.get("eventType"), "okta_event")
    source_ip = _safe_str(client.get("ipAddress") or record.get("source_ip"))
    device = _safe_str(client.get("device"), "okta-idp")
    severity = _normalize_severity(record.get("severity"), default="MEDIUM")
    if _safe_str(outcome.get("result")).upper() == "FAILURE" and "user.session" in event_type:
        severity = "HIGH"
    if "threat_suspected" in _safe_str(debug_data.get("risk")).lower() or "anomalous" in event_type.lower():
        severity = "HIGH"
    ts = _safe_str(record.get("published") or record.get("timestamp"), "1970-01-01T00:00:00Z")
    signal_id = _safe_str(record.get("uuid") or record.get("id"), f"okta-{index:04d}")
    details: Dict[str, Any] = {
        "vendor": "okta",
        "outcome": _safe_str(outcome.get("result")),
        "reason": _safe_str(outcome.get("reason")),
        "user_agent": _safe_str(_safe_dict(client.get("userAgent")).get("rawUserAgent")),
    }
    if source_ip:
        details["source_ip"] = source_ip
    return SecuritySignal(
        signal_id=signal_id,
        source="okta",
        timestamp=ts,
        entity_type="user",
        entity_id=user_id if user_id.startswith("user:") else f"user:{user_id}",
        host=device or "okta-idp",
        event_type=event_type.lower().replace(".", "_"),
        severity=severity,
        mitre_technique=_infer_mitre(record, event_type) or ("T1550" if "session" in event_type else None),
        details=details,
    )


def normalize_edr_event(record: Dict[str, Any], index: int = 0) -> SecuritySignal:
    """Normalize CrowdStrike/Sysmon-style EDR detection records into SecuritySignal."""
    user = (
        _safe_str(record.get("UserName"))
        or _safe_str(record.get("user"))
        or _safe_str(record.get("actor"))
        or "unknown"
    )
    host = (
        _safe_str(record.get("ComputerName"))
        or _safe_str(record.get("Hostname"))
        or _safe_str(record.get("host"))
        or "unknown-host"
    )
    event_type = _safe_str(
        record.get("DetectName") or record.get("EventName") or record.get("event_type"),
        "edr_detection",
    )
    severity = _normalize_severity(
        record.get("SeverityName") or record.get("Severity") or record.get("severity"),
        default="HIGH",
    )
    source_ip = _safe_str(record.get("LocalIP") or record.get("RemoteIP") or record.get("source_ip"))
    ts = _safe_str(
        record.get("ProcessStartTime") or record.get("Timestamp") or record.get("timestamp"),
        "1970-01-01T00:00:00Z",
    )
    signal_id = _safe_str(record.get("DetectId") or record.get("EventId") or record.get("id"), f"edr-{index:04d}")
    details: Dict[str, Any] = {
        "vendor": "edr",
        "command_line": _safe_str(record.get("CommandLine") or record.get("command_line")),
        "process_name": _safe_str(record.get("FileName") or record.get("Image")),
        "parent_process": _safe_str(record.get("ParentBaseFileName") or record.get("ParentImage")),
        "sha256": _safe_str(record.get("SHA256String") or record.get("sha256")),
    }
    if source_ip:
        details["source_ip"] = source_ip
    mitre = _safe_str(record.get("TechniqueId") or record.get("mitre_technique")) or _infer_mitre(record, event_type)
    return SecuritySignal(
        signal_id=signal_id,
        source="edr",
        timestamp=ts,
        entity_type="user",
        entity_id=user if user.startswith("user:") else f"user:{user}",
        host=host,
        event_type=event_type.lower().replace(" ", "_"),
        severity=severity,
        mitre_technique=mitre or None,
        details=details,
    )


NormalizerFn = Callable[[Dict[str, Any], int], SecuritySignal]


class NormalizerRegistry:
    """Registry mapping vendor format identifiers to record normalizer functions."""

    def __init__(self) -> None:
        self._normalizers: Dict[str, NormalizerFn] = {
            "azure": normalize_azure_event,
            "gcp": normalize_gcp_audit,
            "okta": normalize_okta_event,
            "edr": normalize_edr_event,
        }

    def register(self, format_name: str, fn: NormalizerFn) -> None:
        self._normalizers[format_name.strip().lower()] = fn

    def supported_formats(self) -> List[str]:
        return sorted(self._normalizers.keys())

    def normalize_record(self, format_name: str, record: Dict[str, Any], index: int = 0) -> SecuritySignal:
        key = format_name.strip().lower()
        if key not in self._normalizers:
            raise ValueError(f"Unsupported vendor format: {format_name}")
        return self._normalizers[key](record, index)

    def normalize_batch(self, format_name: str, records: List[Dict[str, Any]]) -> List[SecuritySignal]:
        return [
            self.normalize_record(format_name, rec, idx)
            for idx, rec in enumerate(records)
            if isinstance(rec, dict)
        ]


DEFAULT_REGISTRY = NormalizerRegistry()


def detect_vendor_format(record: Dict[str, Any]) -> str:
    """Infer telemetry vendor format from a raw event record, returning 'native' if canonical."""
    if not isinstance(record, dict):
        return "native"
    explicit = _safe_str(record.get("vendor_format") or record.get("format")).lower()
    if explicit in DEFAULT_REGISTRY.supported_formats():
        return explicit
    if "protoPayload" in record or ("insertId" in record and "resource" in record):
        return "gcp"
    if "operationName" in record or "userPrincipalName" in record or "correlationId" in record:
        return "azure"
    if "eventType" in record and ("actor" in record or "published" in record):
        return "okta"
    if any(k in record for k in ("DetectName", "ComputerName", "CommandLine", "ProcessStartTime", "ParentBaseFileName")):
        return "edr"
    return "native"


def extract_vendor_records(payload: Any) -> List[Dict[str, Any]]:
    """Extract raw record dicts from a list or common cloud export envelope."""
    if isinstance(payload, list):
        return [r for r in payload if isinstance(r, dict)]
    if isinstance(payload, dict):
        for key in ("records", "events", "items", "value"):
            nested = payload.get(key)
            if isinstance(nested, list):
                return [r for r in nested if isinstance(r, dict)]
        return [payload]
    return []


def normalize_vendor_payload(
    payload: Any,
    vendor_format: str = "auto",
    registry: Optional[NormalizerRegistry] = None,
) -> List[SecuritySignal]:
    """Normalize a single record, envelope, or list of vendor telemetry payloads into SecuritySignals."""
    reg = registry or DEFAULT_REGISTRY
    fmt = vendor_format.strip().lower()
    records = extract_vendor_records(payload)
    out: List[SecuritySignal] = []
    for idx, rec in enumerate(records):
        target_fmt = detect_vendor_format(rec) if fmt == "auto" else fmt
        if target_fmt == "native":
            continue
        out.append(reg.normalize_record(target_fmt, rec, idx))
    return out

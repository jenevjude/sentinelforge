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
    if record.get("mitre_technique"):
        mitre: Optional[str] = _safe_str(record.get("mitre_technique"))
    elif "role" in event_type.lower() or "policy" in event_type.lower():
        mitre = "T1078.004"
    elif "sign" in event_type.lower():
        mitre = "T1078"
    else:
        mitre = None
    return SecuritySignal(
        signal_id=signal_id,
        source="azure_entra",
        timestamp=ts,
        entity_type="user",
        entity_id=caller if caller.startswith("user:") else f"user:{caller}",
        host=host or "azure-tenant",
        event_type=event_type.lower().replace(" ", "_"),
        severity=severity,
        mitre_technique=mitre,
        details=details,
    )


NormalizerFn = Callable[[Dict[str, Any], int], SecuritySignal]


class NormalizerRegistry:
    """Registry mapping vendor format identifiers to record normalizer functions."""

    def __init__(self) -> None:
        self._normalizers: Dict[str, NormalizerFn] = {
            "azure": normalize_azure_event,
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


DEFAULT_REGISTRY = NormalizerRegistry()

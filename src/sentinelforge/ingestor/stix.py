"""STIX 2.1 threat-intelligence indicator signal normalizer."""
import json
import re
from typing import Any, Dict, List, Optional, Tuple
from ..models import SecuritySignal

_PATTERN_RE = re.compile(
    r"\[?\s*([a-zA-Z0-9_-]+:[a-zA-Z0-9_.'-]+)\s*=\s*'([^']+)'\s*\]?"
)


def _extract_indicator_ioc(pattern: str) -> Tuple[str, str]:
    """Extract (ioc_type, ioc_value) from a STIX 2.1 pattern string."""
    match = _PATTERN_RE.search(pattern or "")
    if not match:
        return ("unknown", pattern.strip())
    lhs, value = match.group(1), match.group(2)
    if lhs.startswith("ipv4-addr"):
        return ("ip", value)
    if lhs.startswith("domain-name"):
        return ("domain", value)
    if lhs.startswith("url"):
        return ("url", value)
    if lhs.startswith("file:hashes"):
        return ("hash", value)
    return (lhs, value)


def _severity_from_stix(obj: Dict[str, Any]) -> str:
    confidence = int(obj.get("confidence", 50) or 50)
    labels = {str(lbl).lower() for lbl in obj.get("indicator_types", obj.get("labels", []))}
    if confidence >= 85 or "malicious-activity" in labels or "anomalous-activity" in labels and confidence >= 75:
        return "HIGH"
    if confidence >= 60:
        return "MEDIUM"
    return "LOW"


def _extract_mitre_technique(obj: Dict[str, Any]) -> Optional[str]:
    for ref in obj.get("external_references", []):
        if ref.get("source_name") == "mitre-attack" and ref.get("external_id"):
            return str(ref["external_id"])
    return None


def normalize_stix_bundle(bundle: Dict[str, Any]) -> List[SecuritySignal]:
    """Convert STIX 2.1 bundle indicator objects into normalized SecuritySignal items."""
    objects = bundle.get("objects", []) if isinstance(bundle, dict) else []
    signals: List[SecuritySignal] = []
    for obj in objects:
        if not isinstance(obj, dict) or obj.get("type") != "indicator":
            continue
        ioc_type, ioc_value = _extract_indicator_ioc(obj.get("pattern", ""))
        ts = obj.get("valid_from") or obj.get("created") or "1970-01-01T00:00:00Z"
        signals.append(
            SecuritySignal(
                signal_id=obj["id"],
                source="threat_intel",
                timestamp=ts,
                entity_type="indicator",
                entity_id=f"indicator:{ioc_type}:{ioc_value}",
                host="threat-intel-feed",
                event_type="threat_intel_indicator",
                severity=_severity_from_stix(obj),
                mitre_technique=_extract_mitre_technique(obj),
                details={
                    "ioc_type": ioc_type,
                    "ioc_value": ioc_value,
                    "name": obj.get("name", ""),
                    "confidence": obj.get("confidence", 50),
                    "pattern": obj.get("pattern", ""),
                },
            )
        )
    return sorted(signals, key=lambda s: s.timestamp)


def load_stix_bundle(path: str) -> List[SecuritySignal]:
    """Load and normalize a STIX 2.1 bundle JSON file."""
    with open(path, "r", encoding="utf-8") as fh:
        payload = json.load(fh)
    return normalize_stix_bundle(payload)

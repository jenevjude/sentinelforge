"""Multi-source signal ingestor and normalizer."""
import json
from pathlib import Path
from typing import Any, Dict, Iterator, List
from ..models import SecuritySignal
from .stix import normalize_stix_bundle
from .validator import SignalValidationError, ValidationDiagnostic, validate_signal_record

VALID_SEVERITIES = {"CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"}


def _build_signal(item: Dict[str, Any]) -> SecuritySignal:
    sev = str(item.get("severity") or "INFO").upper()
    if sev not in VALID_SEVERITIES:
        sev = "INFO"
    raw_details = item.get("details")
    details = dict(raw_details) if isinstance(raw_details, dict) else {}
    raw_ts = item.get("timestamp")
    ts = raw_ts if isinstance(raw_ts, str) else (str(raw_ts) if raw_ts is not None else "")
    return SecuritySignal(
        signal_id=str(item.get("signal_id") or ""),
        source=str(item.get("source") or "unknown"),
        timestamp=ts,
        entity_type=str(item.get("entity_type") or "resource"),
        entity_id=str(item.get("entity_id") or ""),
        host=str(item.get("host") or ""),
        event_type=str(item.get("event_type") or "unknown"),
        severity=sev,
        mitre_technique=item.get("mitre_technique"),
        details=details,
    )


def stream_signals(path: str, strict: bool = False) -> Iterator[SecuritySignal]:
    """Stream security signals lazily from a JSONL/NDJSON file or JSON array file."""
    file_path = Path(path)
    if file_path.suffix.lower() in {".jsonl", ".ndjson"}:
        with open(file_path, "r", encoding="utf-8") as fh:
            idx = 0
            for line in fh:
                stripped = line.strip()
                if not stripped:
                    continue
                item = json.loads(stripped)
                if strict:
                    errs = validate_signal_record(item, index=idx)
                    if errs:
                        raise SignalValidationError(errs)
                idx += 1
                yield _build_signal(item)
        return

    with open(file_path, "r", encoding="utf-8") as fh:
        raw_items = json.load(fh)
    if isinstance(raw_items, dict) and raw_items.get("type") == "bundle":
        for sig in normalize_stix_bundle(raw_items):
            yield sig
        return
    if strict:
        all_errors: List[ValidationDiagnostic] = []
        for idx, item in enumerate(raw_items):
            all_errors.extend(validate_signal_record(item, index=idx))
        if all_errors:
            raise SignalValidationError(all_errors)
    for item in raw_items:
        yield _build_signal(item)


def load_signals(path: str, strict: bool = False) -> List[SecuritySignal]:
    """Load and normalize security signals from a JSON array or JSONL file."""
    return sorted(stream_signals(path, strict=strict), key=lambda s: s.timestamp)

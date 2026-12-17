"""Multi-source signal ingestor and normalizer."""
import json
from pathlib import Path
from typing import Any, Dict, Iterator, List
from ..models import SecuritySignal
from .normalizers import DEFAULT_REGISTRY, detect_vendor_format, extract_vendor_records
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


def _normalize_or_build(
    item: Dict[str, Any],
    idx: int,
    vendor_format: str,
) -> SecuritySignal:
    fmt = vendor_format.strip().lower()
    target_fmt = detect_vendor_format(item) if fmt == "auto" else fmt
    if target_fmt != "native":
        return DEFAULT_REGISTRY.normalize_record(target_fmt, item, idx)
    return _build_signal(item)


def stream_signals(
    path: str,
    strict: bool = False,
    vendor_format: str = "auto",
) -> Iterator[SecuritySignal]:
    """Stream security signals lazily from JSON, JSONL/NDJSON, STIX, or vendor logs."""
    file_path = Path(path)
    fmt = vendor_format.strip().lower()
    if file_path.suffix.lower() in {".jsonl", ".ndjson"}:
        with open(file_path, "r", encoding="utf-8") as fh:
            idx = 0
            for line in fh:
                stripped = line.strip()
                if not stripped:
                    continue
                item = json.loads(stripped)
                target_fmt = detect_vendor_format(item) if fmt == "auto" else fmt
                if strict and target_fmt == "native":
                    errs = validate_signal_record(item, index=idx)
                    if errs:
                        raise SignalValidationError(errs)
                yield _normalize_or_build(item, idx, fmt)
                idx += 1
        return

    with open(file_path, "r", encoding="utf-8") as fh:
        raw_items = json.load(fh)
    if (isinstance(raw_items, dict) and raw_items.get("type") == "bundle") or fmt == "stix":
        for sig in normalize_stix_bundle(raw_items):
            yield sig
        return

    records = raw_items if isinstance(raw_items, list) else extract_vendor_records(raw_items)
    if strict:
        all_errors: List[ValidationDiagnostic] = []
        for idx, item in enumerate(records):
            target_fmt = detect_vendor_format(item) if fmt == "auto" else fmt
            if target_fmt == "native":
                all_errors.extend(validate_signal_record(item, index=idx))
        if all_errors:
            raise SignalValidationError(all_errors)
    for idx, item in enumerate(records):
        yield _normalize_or_build(item, idx, fmt)


def load_signals(
    path: str,
    strict: bool = False,
    vendor_format: str = "auto",
) -> List[SecuritySignal]:
    """Load and normalize security signals from native, STIX, or vendor telemetry files."""
    return sorted(
        stream_signals(path, strict=strict, vendor_format=vendor_format),
        key=lambda s: s.timestamp,
    )

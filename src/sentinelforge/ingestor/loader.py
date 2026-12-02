"""Multi-source signal ingestor and normalizer."""
import json
from pathlib import Path
from typing import Any, Dict, Iterator, List
from ..models import SecuritySignal
from .stix import normalize_stix_bundle
from .validator import SignalValidationError, ValidationDiagnostic, validate_signal_record

VALID_SEVERITIES = {"CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"}


def _build_signal(item: Dict[str, Any]) -> SecuritySignal:
    sev = str(item.get("severity", "INFO")).upper()
    if sev not in VALID_SEVERITIES:
        sev = "INFO"
    return SecuritySignal(
        signal_id=item["signal_id"],
        source=item["source"],
        timestamp=item["timestamp"],
        entity_type=item["entity_type"],
        entity_id=item["entity_id"],
        host=item["host"],
        event_type=item["event_type"],
        severity=sev,
        mitre_technique=item.get("mitre_technique"),
        details=item.get("details", {}),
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

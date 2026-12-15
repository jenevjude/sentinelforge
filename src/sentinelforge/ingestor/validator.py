"""Strict signal schema validation with structured error diagnostics."""
from dataclasses import dataclass
from datetime import datetime
from typing import Any, Dict, List

REQUIRED_FIELDS = (
    "signal_id",
    "source",
    "timestamp",
    "entity_type",
    "entity_id",
    "host",
    "event_type",
)
VALID_SOURCES = {"edr", "cloud", "identity", "vulnerability", "threat_intel"}
VALID_ENTITY_TYPES = {"user", "host", "process", "resource", "indicator"}
VALID_SEVERITIES = {"CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"}


@dataclass
class ValidationDiagnostic:
    index: int
    field: str
    message: str
    signal_id: str = "<unknown>"


class SignalValidationError(ValueError):
    """Raised when strict signal schema validation fails."""

    def __init__(self, diagnostics: List[ValidationDiagnostic]) -> None:
        self.diagnostics = diagnostics
        summary = "; ".join(
            f"[record {d.index} / {d.signal_id}] {d.field}: {d.message}" for d in diagnostics
        )
        super().__init__(f"Signal validation failed with {len(diagnostics)} error(s): {summary}")


def validate_signal_record(item: Any, index: int = 0) -> List[ValidationDiagnostic]:
    """Validate a raw signal dict and return structured diagnostics for any schema errors."""
    if not isinstance(item, dict):
        return [ValidationDiagnostic(index=index, field="$", message="Record must be a JSON object")]

    signal_id = str(item.get("signal_id") or "<unknown>")
    errors: List[ValidationDiagnostic] = []

    for req in REQUIRED_FIELDS:
        val = item.get(req)
        if val is None or (isinstance(val, str) and not val.strip()):
            errors.append(ValidationDiagnostic(index=index, field=req, message="Missing or empty required field", signal_id=signal_id))

    source = item.get("source")
    if source is not None and str(source).lower() not in VALID_SOURCES:
        errors.append(
            ValidationDiagnostic(
                index=index,
                field="source",
                message=f"Unsupported source '{source}' (expected one of {sorted(VALID_SOURCES)})",
                signal_id=signal_id,
            )
        )

    entity_type = item.get("entity_type")
    if entity_type is not None and str(entity_type).lower() not in VALID_ENTITY_TYPES:
        errors.append(
            ValidationDiagnostic(
                index=index,
                field="entity_type",
                message=f"Unsupported entity_type '{entity_type}' (expected one of {sorted(VALID_ENTITY_TYPES)})",
                signal_id=signal_id,
            )
        )

    sev = item.get("severity")
    if sev is not None and str(sev).upper() not in VALID_SEVERITIES:
        errors.append(
            ValidationDiagnostic(
                index=index,
                field="severity",
                message=f"Invalid severity '{sev}' (expected one of {sorted(VALID_SEVERITIES)})",
                signal_id=signal_id,
            )
        )

    ts = item.get("timestamp")
    if isinstance(ts, str) and ts.strip():
        try:
            datetime.fromisoformat(ts.replace("Z", "+00:00"))
        except ValueError:
            errors.append(
                ValidationDiagnostic(
                    index=index,
                    field="timestamp",
                    message=f"Invalid ISO-8601 timestamp '{ts}'",
                    signal_id=signal_id,
                )
            )
    elif ts is not None and not isinstance(ts, str):
        errors.append(
            ValidationDiagnostic(
                index=index,
                field="timestamp",
                message=f"Timestamp must be an ISO-8601 string, got {type(ts).__name__}",
                signal_id=signal_id,
            )
        )

    details = item.get("details")
    if details is not None and not isinstance(details, dict):
        errors.append(
            ValidationDiagnostic(index=index, field="details", message="'details' must be an object/dict", signal_id=signal_id)
        )

    return errors

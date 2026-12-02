"""Multi-source signal ingestor and normalizer."""
import json
from typing import List
from ..models import SecuritySignal

VALID_SEVERITIES = {"CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"}


def load_signals(path: str) -> List[SecuritySignal]:
    """Load and normalize security signals from a JSON array file."""
    with open(path, "r", encoding="utf-8") as fh:
        raw_items = json.load(fh)
    signals: List[SecuritySignal] = []
    for item in raw_items:
        sev = str(item.get("severity", "INFO")).upper()
        if sev not in VALID_SEVERITIES:
            sev = "INFO"
        signals.append(
            SecuritySignal(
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
        )
    return sorted(signals, key=lambda s: s.timestamp)

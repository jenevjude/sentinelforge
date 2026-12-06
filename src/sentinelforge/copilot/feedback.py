"""Analyst verdict feedback tracking (True Positive / Benign Positive / False Positive)."""
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
import json
from pathlib import Path
from typing import Dict, List, Optional

VALID_VERDICTS = {"TRUE_POSITIVE", "BENIGN_POSITIVE", "FALSE_POSITIVE"}


@dataclass
class AnalystFeedback:
    incident_id: str
    verdict: str
    analyst: str
    notes: str = ""
    recorded_at: str = ""


class FeedbackStore:
    """In-memory and JSONL-backed store for SOC analyst disposition feedback."""

    def __init__(self) -> None:
        self._entries: List[AnalystFeedback] = []

    def record(
        self,
        incident_id: str,
        verdict: str,
        analyst: str,
        notes: str = "",
        recorded_at: Optional[str] = None,
    ) -> AnalystFeedback:
        normalized = verdict.strip().upper().replace(" ", "_")
        if normalized not in VALID_VERDICTS:
            raise ValueError(f"Unsupported verdict '{verdict}' (expected one of {sorted(VALID_VERDICTS)})")
        entry = AnalystFeedback(
            incident_id=incident_id,
            verdict=normalized,
            analyst=analyst,
            notes=notes,
            recorded_at=recorded_at or datetime.now(timezone.utc).isoformat(),
        )
        self._entries.append(entry)
        return entry

    def for_incident(self, incident_id: str) -> List[AnalystFeedback]:
        return [e for e in self._entries if e.incident_id == incident_id]

    def precision_summary(self) -> Dict[str, float | int]:
        """Compute verdict counts and True Positive precision ratio."""
        counts = {v: 0 for v in VALID_VERDICTS}
        for entry in self._entries:
            counts[entry.verdict] += 1
        total = len(self._entries)
        tp = counts["TRUE_POSITIVE"]
        fp = counts["FALSE_POSITIVE"]
        denom = tp + fp
        precision = round(tp / denom, 4) if denom > 0 else 0.0
        return {
            "total": total,
            "true_positive": tp,
            "benign_positive": counts["BENIGN_POSITIVE"],
            "false_positive": fp,
            "precision": precision,
        }

    def save_jsonl(self, path: str) -> None:
        with open(path, "w", encoding="utf-8") as fh:
            for entry in self._entries:
                fh.write(json.dumps(asdict(entry)) + "\n")

    @classmethod
    def load_jsonl(cls, path: str) -> "FeedbackStore":
        store = cls()
        file_path = Path(path)
        if not file_path.exists():
            return store
        with open(file_path, "r", encoding="utf-8") as fh:
            for line in fh:
                stripped = line.strip()
                if not stripped:
                    continue
                item = json.loads(stripped)
                store.record(
                    incident_id=item["incident_id"],
                    verdict=item["verdict"],
                    analyst=item["analyst"],
                    notes=item.get("notes", ""),
                    recorded_at=item.get("recorded_at"),
                )
        return store

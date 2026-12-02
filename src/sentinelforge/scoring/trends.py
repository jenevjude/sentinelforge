"""Historical risk trend tracking across incident snapshots."""
from dataclasses import dataclass
import json
from typing import Dict, List
from ..models import Incident


@dataclass
class RiskSnapshot:
    incident_id: str
    timestamp: str
    risk_score: float
    priority: str
    signal_count: int


@dataclass
class RiskTrendSummary:
    incident_id: str
    latest_score: float
    previous_score: float
    delta: float
    direction: str          # ESCALATING | DEESCALATING | STABLE
    peak_score: float
    average_score: float
    snapshot_count: int


class RiskTrendTracker:
    """Stores time-ordered incident risk snapshots and computes trend metrics."""

    def __init__(self) -> None:
        self._history: Dict[str, List[RiskSnapshot]] = {}

    def record_snapshot(self, incident: Incident, timestamp: str) -> RiskSnapshot:
        snap = RiskSnapshot(
            incident_id=incident.incident_id,
            timestamp=timestamp,
            risk_score=incident.risk_score,
            priority=incident.priority,
            signal_count=len(incident.signals),
        )
        entries = self._history.setdefault(incident.incident_id, [])
        entries.append(snap)
        entries.sort(key=lambda s: s.timestamp)
        return snap

    def summarize(self, incident_id: str) -> RiskTrendSummary:
        entries = self._history.get(incident_id, [])
        if not entries:
            raise KeyError(f"No risk snapshots recorded for {incident_id}")
        latest = entries[-1].risk_score
        prev = entries[-2].risk_score if len(entries) >= 2 else latest
        delta = round(latest - prev, 2)
        if delta > 0.5:
            direction = "ESCALATING"
        elif delta < -0.5:
            direction = "DEESCALATING"
        else:
            direction = "STABLE"
        scores = [e.risk_score for e in entries]
        return RiskTrendSummary(
            incident_id=incident_id,
            latest_score=latest,
            previous_score=prev,
            delta=delta,
            direction=direction,
            peak_score=max(scores),
            average_score=round(sum(scores) / len(scores), 2),
            snapshot_count=len(entries),
        )

    def to_json(self) -> str:
        payload = {
            inc_id: [
                {
                    "timestamp": s.timestamp,
                    "risk_score": s.risk_score,
                    "priority": s.priority,
                    "signal_count": s.signal_count,
                }
                for s in snaps
            ]
            for inc_id, snaps in self._history.items()
        }
        return json.dumps(payload, indent=2)

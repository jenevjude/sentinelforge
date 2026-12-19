"""Statistical entity behavioral baselines and hourly burst anomaly detection."""
from collections import Counter, defaultdict
from dataclasses import dataclass
from datetime import datetime, timezone
import statistics
from typing import Dict, List, Optional, Set
from ..models import SecuritySignal
from .timeline import _parse_iso_utc


@dataclass(frozen=True)
class EntityBaseline:
    actor_key: str
    total_signals: int
    distinct_hosts: int
    distinct_sources: int
    high_or_critical_count: int
    mean_per_hour: float
    stdev_per_hour: float
    peak_hour_count: int
    z_score: float
    anomalous: bool

    def to_dict(self) -> Dict[str, object]:
        return {
            "actor_key": self.actor_key,
            "total_signals": self.total_signals,
            "distinct_hosts": self.distinct_hosts,
            "distinct_sources": self.distinct_sources,
            "high_or_critical_count": self.high_or_critical_count,
            "mean_per_hour": self.mean_per_hour,
            "stdev_per_hour": self.stdev_per_hour,
            "peak_hour_count": self.peak_hour_count,
            "z_score": self.z_score,
            "anomalous": self.anomalous,
        }


def _hour_epoch(dt: Optional[datetime]) -> Optional[int]:
    if dt is None:
        return None
    return int(dt.astimezone(timezone.utc).timestamp() // 3600)


def compute_entity_baselines(
    signals: List[SecuritySignal],
    z_threshold: float = 1.8,
    min_burst: int = 3,
) -> List[EntityBaseline]:
    """Compute hourly activity baselines and z-score burst anomalies per actor_key."""
    if not signals:
        return []

    actor_hours: Dict[str, Counter[int]] = defaultdict(Counter)
    actor_hosts: Dict[str, Set[str]] = defaultdict(set)
    actor_sources: Dict[str, Set[str]] = defaultdict(set)
    actor_high: Dict[str, int] = defaultdict(int)
    actor_totals: Counter[str] = Counter()

    all_hours: List[int] = []
    for sig in signals:
        actor = sig.actor_key
        actor_totals[actor] += 1
        if sig.host:
            actor_hosts[actor].add(sig.host)
        if sig.source:
            actor_sources[actor].add(sig.source)
        if str(sig.severity).upper() in {"CRITICAL", "HIGH"}:
            actor_high[actor] += 1
        hour_idx = _hour_epoch(_parse_iso_utc(sig.timestamp))
        if hour_idx is not None:
            actor_hours[actor][hour_idx] += 1
            all_hours.append(hour_idx)

    min_h = min(all_hours) if all_hours else 0
    max_h = max(all_hours) if all_hours else 0
    span = min(max(1, (max_h - min_h) + 1), 168)

    baselines: List[EntityBaseline] = []
    for actor, total in actor_totals.items():
        counts = actor_hours[actor]
        if counts:
            series = [counts.get(min_h + offset, 0) for offset in range(span)]
            peak = max(series)
            mean_v = round(statistics.mean(series), 3)
            stdev_v = round(statistics.pstdev(series), 3) if len(series) > 1 else 0.0
            z_val = round((peak - mean_v) / stdev_v, 3) if stdev_v > 0.0 else 0.0
        else:
            peak = total
            mean_v = float(total)
            stdev_v = 0.0
            z_val = 0.0

        anomalous = (z_val >= z_threshold and peak >= min_burst) or (
            actor_high[actor] >= min_burst and len(actor_sources[actor]) >= 3
        )
        baselines.append(
            EntityBaseline(
                actor_key=actor,
                total_signals=total,
                distinct_hosts=len(actor_hosts[actor]),
                distinct_sources=len(actor_sources[actor]),
                high_or_critical_count=actor_high[actor],
                mean_per_hour=mean_v,
                stdev_per_hour=stdev_v,
                peak_hour_count=peak,
                z_score=z_val,
                anomalous=anomalous,
            )
        )

    baselines.sort(key=lambda b: (b.anomalous, b.z_score, b.total_signals), reverse=True)
    return baselines


def detect_volume_anomalies(
    signals: List[SecuritySignal],
    z_threshold: float = 1.8,
    min_burst: int = 3,
) -> List[EntityBaseline]:
    """Return only EntityBaselines flagged as statistically anomalous."""
    return [b for b in compute_entity_baselines(signals, z_threshold=z_threshold, min_burst=min_burst) if b.anomalous]

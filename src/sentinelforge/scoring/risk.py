"""Business risk scoring for correlated incidents."""
from typing import Dict, List
from ..models import SecuritySignal

SEVERITY_WEIGHTS = {
    "CRITICAL": 30.0,
    "HIGH": 20.0,
    "MEDIUM": 10.0,
    "LOW": 4.0,
    "INFO": 0.5,
}


def score_incident(signals: List[SecuritySignal], asset_criticality: Dict[str, float] | None = None) -> float:
    """Compute bounded 0-100 risk score combining signal severity, multi-source breadth, and criticality."""
    if not signals:
        return 0.0
    criticality_map = asset_criticality or {}
    base = sum(SEVERITY_WEIGHTS.get(s.severity, 1.0) for s in signals)
    unique_sources = len({s.source for s in signals})
    unique_techniques = len({s.mitre_technique for s in signals if s.mitre_technique})
    breadth_bonus = (unique_sources - 1) * 8.0 + unique_techniques * 3.0
    max_crit = max([criticality_map.get(s.host, 1.0) for s in signals], default=1.0)
    raw = (base + breadth_bonus) * max_crit
    return round(min(100.0, raw), 2)


def priority_from_score(score: float) -> str:
    if score >= 85.0:
        return "P1"
    if score >= 60.0:
        return "P2"
    if score >= 30.0:
        return "P3"
    return "P4"

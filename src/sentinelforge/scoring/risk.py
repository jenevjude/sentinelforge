"""Business risk scoring for correlated incidents."""
from typing import Dict, List, Optional
from ..models import SecuritySignal

SEVERITY_WEIGHTS = {
    "CRITICAL": 30.0,
    "HIGH": 20.0,
    "MEDIUM": 10.0,
    "LOW": 4.0,
    "INFO": 0.5,
}


def compute_cve_exposure_boost(
    signals: List[SecuritySignal],
    kev_cves: Optional[set[str]] = None,
    epss_scores: Optional[Dict[str, float]] = None,
) -> float:
    """Compute risk boost from CISA KEV flags and EPSS exploitation probability scores."""
    kev_set = {c.upper() for c in (kev_cves or set())}
    epss_map = {k.upper(): v for k, v in (epss_scores or {}).items()}
    boost = 0.0
    seen_cves: set[str] = set()

    for sig in signals:
        cve = str(sig.details.get("cve", "")).upper().strip()
        is_kev = bool(sig.details.get("kev")) or (cve in kev_set if cve else False)
        epss_raw = sig.details.get("epss", epss_map.get(cve, 0.0) if cve else 0.0)
        epss = max(0.0, min(1.0, float(epss_raw or 0.0)))

        dedup_key = cve or sig.signal_id
        if dedup_key in seen_cves:
            continue
        seen_cves.add(dedup_key)

        if is_kev:
            boost += 12.0
        if epss > 0.0:
            boost += round(epss * 10.0, 2)
    return round(boost, 2)


def score_incident(
    signals: List[SecuritySignal],
    asset_criticality: Dict[str, float] | None = None,
    kev_cves: Optional[set[str]] = None,
    epss_scores: Optional[Dict[str, float]] = None,
) -> float:
    """Compute bounded 0-100 risk score combining severity, breadth, CVE EPSS/KEV boost, and criticality."""
    if not signals:
        return 0.0
    criticality_map = asset_criticality or {}
    base = sum(SEVERITY_WEIGHTS.get(s.severity, 1.0) for s in signals)
    unique_sources = len({s.source for s in signals})
    unique_techniques = len({s.mitre_technique for s in signals if s.mitre_technique})
    breadth_bonus = (unique_sources - 1) * 8.0 + unique_techniques * 3.0
    cve_boost = compute_cve_exposure_boost(signals, kev_cves=kev_cves, epss_scores=epss_scores)
    max_crit = max([criticality_map.get(s.host, 1.0) for s in signals], default=1.0)
    raw = (base + breadth_bonus + cve_boost) * max_crit
    return round(min(100.0, raw), 2)


def priority_from_score(score: float) -> str:
    if score >= 85.0:
        return "P1"
    if score >= 60.0:
        return "P2"
    if score >= 30.0:
        return "P3"
    return "P4"

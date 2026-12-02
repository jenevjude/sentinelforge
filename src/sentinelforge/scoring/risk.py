"""Business risk scoring for correlated incidents."""
from typing import Dict, List, Optional
from ..models import SecuritySignal
from .policy import ScoringPolicy

SEVERITY_WEIGHTS = {
    "CRITICAL": 30.0,
    "HIGH": 20.0,
    "MEDIUM": 10.0,
    "LOW": 4.0,
    "INFO": 0.5,
}

DATA_CLASSIFICATION_MULTIPLIERS: Dict[str, float] = {
    "SECRET": 1.35,
    "PCI": 1.30,
    "PII": 1.25,
    "CONFIDENTIAL": 1.15,
    "INTERNAL": 1.05,
    "PUBLIC": 1.0,
}


def compute_data_classification_multiplier(
    signals: List[SecuritySignal],
    asset_classifications: Optional[Dict[str, str]] = None,
) -> float:
    """Return the highest blast-radius multiplier across signal data-classification tags."""
    cls_map = asset_classifications or {}
    best = 1.0
    for sig in signals:
        tags: List[str] = []
        raw_tag = sig.details.get("data_classification")
        if raw_tag:
            tags.append(str(raw_tag))
        raw_list = sig.details.get("tags")
        if isinstance(raw_list, list):
            tags.extend(str(t) for t in raw_list)
        if sig.host in cls_map:
            tags.append(cls_map[sig.host])
        if sig.entity_id in cls_map:
            tags.append(cls_map[sig.entity_id])

        for tag in tags:
            mult = DATA_CLASSIFICATION_MULTIPLIERS.get(tag.strip().upper(), 1.0)
            if mult > best:
                best = mult
    return best


def compute_cve_exposure_boost(
    signals: List[SecuritySignal],
    kev_cves: Optional[set[str]] = None,
    epss_scores: Optional[Dict[str, float]] = None,
    kev_boost: float = 12.0,
    epss_scale: float = 10.0,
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
            boost += kev_boost
        if epss > 0.0:
            boost += round(epss * epss_scale, 2)
    return round(boost, 2)


def score_incident(
    signals: List[SecuritySignal],
    asset_criticality: Dict[str, float] | None = None,
    kev_cves: Optional[set[str]] = None,
    epss_scores: Optional[Dict[str, float]] = None,
    asset_classifications: Optional[Dict[str, str]] = None,
    policy: Optional[ScoringPolicy] = None,
) -> float:
    """Compute bounded 0-100 risk score combining severity, breadth, CVE boost, classification, and criticality."""
    if not signals:
        return 0.0
    active_policy = policy or ScoringPolicy()
    criticality_map = asset_criticality or {}
    base = sum(active_policy.severity_weights.get(s.severity, 1.0) for s in signals)
    unique_sources = len({s.source for s in signals})
    unique_techniques = len({s.mitre_technique for s in signals if s.mitre_technique})
    breadth_bonus = (
        (unique_sources - 1) * active_policy.source_breadth_bonus
        + unique_techniques * active_policy.technique_bonus
    )
    cve_boost = compute_cve_exposure_boost(
        signals,
        kev_cves=kev_cves,
        epss_scores=epss_scores,
        kev_boost=active_policy.kev_boost,
        epss_scale=active_policy.epss_scale,
    )
    max_crit = max([criticality_map.get(s.host, 1.0) for s in signals], default=1.0)
    data_mult = compute_data_classification_multiplier(signals, asset_classifications=asset_classifications)
    raw = (base + breadth_bonus + cve_boost) * max_crit * data_mult
    return round(min(100.0, raw), 2)


def priority_from_score(score: float, policy: Optional[ScoringPolicy] = None) -> str:
    active_policy = policy or ScoringPolicy()
    if score >= active_policy.p1_threshold:
        return "P1"
    if score >= active_policy.p2_threshold:
        return "P2"
    if score >= active_policy.p3_threshold:
        return "P3"
    return "P4"


def compute_confidence_score(signals: List[SecuritySignal]) -> float:
    """Compute bounded [0.0, 1.0] incident confidence from multi-source corroboration."""
    if not signals:
        return 0.0
    unique_sources = len({s.source for s in signals})
    unique_techniques = len({s.mitre_technique for s in signals if s.mitre_technique})
    has_high_sev = any(s.severity in {"CRITICAL", "HIGH"} for s in signals)

    score = 0.25 + min(unique_sources, 4) * 0.15 + min(len(signals), 5) * 0.02 + min(unique_techniques, 3) * 0.03
    if not has_high_sev:
        score *= 0.75
    return round(min(1.0, score), 2)

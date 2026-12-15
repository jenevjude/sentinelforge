"""Signal correlation engine — groups multi-source signals into incidents via weighted entity-host graph."""
from collections import defaultdict
from datetime import datetime, timezone
from typing import Dict, List, Set
from ..models import Incident, SecuritySignal
from ..scoring.risk import score_incident, priority_from_score
from ..copilot.advisor import build_attack_chain, recommend_steps
from .lateral import extract_source_ip

CLOUD_CONTROL_PLANES = {"aws-console", "aws-s3", "idp-okta"}


_EPOCH_UTC = datetime(1970, 1, 1, tzinfo=timezone.utc)


def _parse_ts(ts: str) -> datetime:
    if not isinstance(ts, str) or not ts.strip():
        return _EPOCH_UTC
    try:
        dt = datetime.fromisoformat(ts.strip().replace("Z", "+00:00"))
    except ValueError:
        return _EPOCH_UTC
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt


def _parse_ts_hours(ts: str) -> float:
    return _parse_ts(ts).timestamp() / 3600.0


def compute_edge_weight(
    s1: SecuritySignal,
    s2: SecuritySignal,
    window_hours: float = 48.0,
    half_life_hours: float = 24.0,
) -> float:
    """Compute decayed correlation weight in [0, 1] between two signals."""
    dt_hours = abs((_parse_ts(s1.timestamp) - _parse_ts(s2.timestamp)).total_seconds()) / 3600.0
    if dt_hours > window_hours:
        return 0.0

    same_actor = s1.actor_key.startswith("user:") and s1.actor_key == s2.actor_key
    same_host = s1.host not in CLOUD_CONTROL_PLANES and s1.host == s2.host
    ip1, ip2 = extract_source_ip(s1), extract_source_ip(s2)
    same_ip = bool(ip1 and ip1 == ip2)
    if not (same_actor or same_host or same_ip):
        return 0.0

    base = 0.0
    if same_actor:
        base += 0.65
    if same_host:
        base += 0.55
    if same_ip:
        base += 0.50
    base = min(1.0, base)
    decay = 0.5 ** (dt_hours / max(half_life_hours, 1e-6))
    return round(base * decay, 4)


def _connected_components(
    signals: List[SecuritySignal],
    window_hours: float = 48.0,
    half_life_hours: float = 24.0,
    min_edge_weight: float = 0.15,
) -> List[List[SecuritySignal]]:
    """Cluster signals via inverted entity-host buckets and Union-Find with temporal edge decay."""
    n = len(signals)
    if n == 0:
        return []

    epoch_hours = [_parse_ts_hours(s.timestamp) for s in signals]
    actors = [s.actor_key if s.actor_key.startswith("user:") else "" for s in signals]
    hosts = [s.host if s.host and s.host not in CLOUD_CONTROL_PLANES else "" for s in signals]
    ips = [extract_source_ip(s) or "" for s in signals]

    actor_buckets: Dict[str, List[int]] = defaultdict(list)
    host_buckets: Dict[str, List[int]] = defaultdict(list)
    ip_buckets: Dict[str, List[int]] = defaultdict(list)

    for idx in range(n):
        if actors[idx]:
            actor_buckets[actors[idx]].append(idx)
        if hosts[idx]:
            host_buckets[hosts[idx]].append(idx)
        if ips[idx]:
            ip_buckets[ips[idx]].append(idx)

    parent = list(range(n))
    rank = [0] * n

    def find(x: int) -> int:
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    def union(a: int, b: int) -> None:
        ra, rb = find(a), find(b)
        if ra == rb:
            return
        if rank[ra] < rank[rb]:
            parent[ra] = rb
        elif rank[ra] > rank[rb]:
            parent[rb] = ra
        else:
            parent[rb] = ra
            rank[ra] += 1

    hl = max(half_life_hours, 1e-6)
    for bucket_map in (actor_buckets, host_buckets, ip_buckets):
        for indices in bucket_map.values():
            if len(indices) < 2:
                continue
            indices.sort(key=epoch_hours.__getitem__)
            for pos_j in range(1, len(indices)):
                j = indices[pos_j]
                t_j = epoch_hours[j]
                a_j, h_j, ip_j = actors[j], hosts[j], ips[j]
                for pos_i in range(pos_j - 1, -1, -1):
                    i = indices[pos_i]
                    dt_hours = t_j - epoch_hours[i]
                    if dt_hours > window_hours:
                        break
                    if find(i) == find(j):
                        continue
                    base = 0.0
                    if a_j and actors[i] == a_j:
                        base += 0.65
                    if h_j and hosts[i] == h_j:
                        base += 0.55
                    if ip_j and ips[i] == ip_j:
                        base += 0.50
                    if base > 1.0:
                        base = 1.0
                    weight = round(base * (0.5 ** (dt_hours / hl)), 4)
                    if weight >= min_edge_weight:
                        union(i, j)

    grouped: Dict[int, List[SecuritySignal]] = defaultdict(list)
    for idx, sig in enumerate(signals):
        grouped[find(idx)].append(sig)
    return [sorted(comp, key=lambda s: s.timestamp) for comp in grouped.values()]


def _build_incidents_from_clusters(
    clusters: List[List[SecuritySignal]],
    asset_criticality: Dict[str, float] | None,
    min_severity: str,
) -> List[Incident]:
    sev_rank = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0}
    threshold = sev_rank.get(min_severity.upper(), 2)
    incidents: List[Incident] = []
    idx = 1
    for cluster in clusters:
        if max(sev_rank.get(s.severity, 0) for s in cluster) < threshold:
            continue
        entities = sorted({s.actor_key for s in cluster})
        hosts = sorted({s.host for s in cluster})
        techniques = sorted({s.mitre_technique for s in cluster if s.mitre_technique})
        score = score_incident(cluster, asset_criticality or {})
        sources = sorted({s.source for s in cluster})
        incidents.append(
            Incident(
                incident_id=f"INC-{idx:04d}",
                title=(
                    f"Multi-stage activity across {', '.join(sources)} "
                    f"({len(cluster)} signals, {len(techniques)} ATT&CK techniques)"
                ),
                primary_entities=entities,
                affected_hosts=hosts,
                signals=cluster,
                mitre_techniques=techniques,
                risk_score=score,
                priority=priority_from_score(score),
                attack_chain_summary=build_attack_chain(cluster),
                recommended_steps=recommend_steps(cluster, techniques),
            )
        )
        idx += 1
    return sorted(incidents, key=lambda inc: inc.risk_score, reverse=True)


def correlate_signals(
    signals: List[SecuritySignal],
    asset_criticality: Dict[str, float] | None = None,
    min_severity: str = "MEDIUM",
    window_hours: float = 48.0,
    half_life_hours: float = 24.0,
    min_edge_weight: float = 0.15,
) -> List[Incident]:
    """Correlate signals into prioritized Incidents, filtering out standalone INFO noise."""
    clusters = _connected_components(
        signals,
        window_hours=window_hours,
        half_life_hours=half_life_hours,
        min_edge_weight=min_edge_weight,
    )
    return _build_incidents_from_clusters(clusters, asset_criticality, min_severity)


def correlate_sliding_window(
    signals: List[SecuritySignal],
    asset_criticality: Dict[str, float] | None = None,
    min_severity: str = "MEDIUM",
    hop_hours: float = 48.0,
    max_campaign_days: float = 14.0,
) -> List[Incident]:
    """Correlate slow-and-low multi-day campaigns where consecutive hops fall within hop_hours."""
    if not signals:
        return []
    ordered = sorted(signals, key=lambda s: s.timestamp)
    max_span_hours = max_campaign_days * 24.0

    groups: List[List[SecuritySignal]] = []
    for sig in ordered:
        sig_ts = _parse_ts(sig.timestamp)
        placed = False
        for grp in groups:
            first_ts = _parse_ts(grp[0].timestamp)
            if (sig_ts - first_ts).total_seconds() / 3600.0 > max_span_hours:
                continue
            for member in reversed(grp):
                dt = (sig_ts - _parse_ts(member.timestamp)).total_seconds() / 3600.0
                if dt > hop_hours:
                    break
                if compute_edge_weight(member, sig, window_hours=hop_hours, half_life_hours=hop_hours) > 0.0:
                    grp.append(sig)
                    placed = True
                    break
            if placed:
                break
        if not placed:
            groups.append([sig])

    return _build_incidents_from_clusters(groups, asset_criticality, min_severity)


def merge_late_signals(
    open_incidents: List[Incident],
    late_signals: List[SecuritySignal],
    asset_criticality: Dict[str, float] | None = None,
    min_severity: str = "MEDIUM",
    window_hours: float = 48.0,
) -> List[Incident]:
    """Re-correlate open incidents with late-arriving signals so bridging signals merge linked cases."""
    combined: List[SecuritySignal] = []
    seen_ids: Set[str] = set()
    origin_by_sig: Dict[str, str] = {}

    for inc in open_incidents:
        for sig in inc.signals:
            if sig.signal_id not in seen_ids:
                seen_ids.add(sig.signal_id)
                combined.append(sig)
                origin_by_sig[sig.signal_id] = inc.incident_id

    for sig in late_signals:
        if sig.signal_id not in seen_ids:
            seen_ids.add(sig.signal_id)
            combined.append(sig)

    merged = correlate_signals(
        combined,
        asset_criticality=asset_criticality,
        min_severity=min_severity,
        window_hours=window_hours,
    )
    for inc in merged:
        prior_ids = sorted({origin_by_sig[s.signal_id] for s in inc.signals if s.signal_id in origin_by_sig})
        if prior_ids:
            inc.incident_id = prior_ids[0]
    return merged

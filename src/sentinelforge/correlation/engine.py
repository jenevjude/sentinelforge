"""Signal correlation engine — groups multi-source signals into incidents via entity-host graph."""
from collections import defaultdict
from datetime import datetime
from typing import Dict, List, Set
from ..models import Incident, SecuritySignal
from ..scoring.risk import score_incident, priority_from_score
from ..copilot.advisor import build_attack_chain, recommend_steps


def _parse_ts(ts: str) -> datetime:
    return datetime.fromisoformat(ts.replace("Z", "+00:00"))


def _connected_components(signals: List[SecuritySignal], window_hours: float = 48.0) -> List[List[SecuritySignal]]:
    """Cluster signals that share an actor or non-cloud host within the correlation time window."""
    n = len(signals)
    adj: Dict[int, Set[int]] = defaultdict(set)

    for i in range(n):
        for j in range(i + 1, n):
            s1, s2 = signals[i], signals[j]
            dt_hours = abs((_parse_ts(s1.timestamp) - _parse_ts(s2.timestamp)).total_seconds()) / 3600.0
            if dt_hours > window_hours:
                continue
            same_actor = s1.actor_key.startswith("user:") and s1.actor_key == s2.actor_key
            same_host = s1.host not in ("aws-console", "aws-s3", "idp-okta") and s1.host == s2.host
            if same_actor or same_host:
                adj[i].add(j)
                adj[j].add(i)

    visited: Set[int] = set()
    clusters: List[List[SecuritySignal]] = []
    for i in range(n):
        if i in visited:
            continue
        stack = [i]
        comp: List[SecuritySignal] = []
        while stack:
            node = stack.pop()
            if node in visited:
                continue
            visited.add(node)
            comp.append(signals[node])
            stack.extend(adj[node] - visited)
        clusters.append(sorted(comp, key=lambda s: s.timestamp))
    return clusters


def correlate_signals(
    signals: List[SecuritySignal],
    asset_criticality: Dict[str, float] | None = None,
    min_severity: str = "MEDIUM",
    window_hours: float = 48.0,
) -> List[Incident]:
    """Correlate signals into prioritized Incidents, filtering out standalone INFO noise."""
    sev_rank = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0}
    threshold = sev_rank.get(min_severity.upper(), 2)

    incidents: List[Incident] = []
    clusters = _connected_components(signals, window_hours=window_hours)
    idx = 1
    for cluster in clusters:
        max_sev = max(sev_rank.get(s.severity, 0) for s in cluster)
        if max_sev < threshold:
            continue

        entities = sorted({s.actor_key for s in cluster})
        hosts = sorted({s.host for s in cluster})
        techniques = sorted({s.mitre_technique for s in cluster if s.mitre_technique})
        score = score_incident(cluster, asset_criticality or {})
        priority = priority_from_score(score)
        chain = build_attack_chain(cluster)
        steps = recommend_steps(cluster, techniques)
        sources = sorted({s.source for s in cluster})
        title = (
            f"Multi-stage activity across {', '.join(sources)} "
            f"({len(cluster)} signals, {len(techniques)} ATT&CK techniques)"
        )
        incidents.append(
            Incident(
                incident_id=f"INC-{idx:04d}",
                title=title,
                primary_entities=entities,
                affected_hosts=hosts,
                signals=cluster,
                mitre_techniques=techniques,
                risk_score=score,
                priority=priority,
                attack_chain_summary=chain,
                recommended_steps=steps,
            )
        )
        idx += 1

    return sorted(incidents, key=lambda inc: inc.risk_score, reverse=True)

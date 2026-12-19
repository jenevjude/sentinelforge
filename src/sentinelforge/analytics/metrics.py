"""SOC operational KPI calculator and JSON/Markdown metrics exporters."""
from collections import Counter
from dataclasses import dataclass
from datetime import datetime, timezone
import json
import statistics
from typing import Dict, List
from ..models import Incident, ResponseAction, SecuritySignal
from .baseline import EntityBaseline, compute_entity_baselines


@dataclass(frozen=True)
class SOCMetricsSnapshot:
    raw_signal_count: int
    deduped_signal_count: int
    noise_reduction_pct: float
    incident_count: int
    priority_breakdown: Dict[str, int]
    mean_risk_score: float
    queued_actions: int
    approved_actions: int
    pending_actions: int
    anomalous_actors: List[EntityBaseline]

    def to_dict(self) -> Dict[str, object]:
        return {
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "raw_signal_count": self.raw_signal_count,
            "deduped_signal_count": self.deduped_signal_count,
            "noise_reduction_pct": self.noise_reduction_pct,
            "incident_count": self.incident_count,
            "priority_breakdown": dict(self.priority_breakdown),
            "mean_risk_score": self.mean_risk_score,
            "queued_actions": self.queued_actions,
            "approved_actions": self.approved_actions,
            "pending_actions": self.pending_actions,
            "anomalous_actors": [a.to_dict() for a in self.anomalous_actors],
        }


def compute_soc_metrics(
    raw_signals: List[SecuritySignal],
    correlated_signals: List[SecuritySignal],
    incidents: List[Incident],
    actions: List[ResponseAction],
) -> SOCMetricsSnapshot:
    """Compute operational SOC metrics covering noise reduction, risk, queue, and baselines."""
    raw_n = len(raw_signals)
    dedup_n = len(correlated_signals)
    noise_pct = round(((raw_n - dedup_n) / raw_n) * 100.0, 2) if raw_n > 0 else 0.0

    prio_counts: Counter[str] = Counter({"P1": 0, "P2": 0, "P3": 0, "P4": 0})
    for inc in incidents:
        prio_counts[inc.priority] += 1

    mean_risk = round(statistics.mean(inc.risk_score for inc in incidents), 2) if incidents else 0.0
    approved_n = sum(1 for a in actions if a.status in {"APPROVED", "EXECUTED", "ROLLED_BACK"})
    pending_n = sum(1 for a in actions if a.status in {"PENDING_APPROVAL", "PARTIALLY_APPROVED"})
    anomalies = [b for b in compute_entity_baselines(correlated_signals) if b.anomalous]

    return SOCMetricsSnapshot(
        raw_signal_count=raw_n,
        deduped_signal_count=dedup_n,
        noise_reduction_pct=noise_pct,
        incident_count=len(incidents),
        priority_breakdown=dict(prio_counts),
        mean_risk_score=mean_risk,
        queued_actions=len(actions),
        approved_actions=approved_n,
        pending_actions=pending_n,
        anomalous_actors=anomalies,
    )


def metrics_to_json(snapshot: SOCMetricsSnapshot) -> str:
    """Serialize SOCMetricsSnapshot as formatted JSON."""
    return json.dumps(snapshot.to_dict(), indent=2)


def metrics_to_markdown(snapshot: SOCMetricsSnapshot) -> str:
    """Render SOCMetricsSnapshot as a Markdown executive KPI report."""
    lines = [
        "# SentinelForge SOC Operational Metrics",
        f"\n- **Raw Signals:** {snapshot.raw_signal_count}",
        f"- **Processed Signals:** {snapshot.deduped_signal_count} (Noise Reduction: `{snapshot.noise_reduction_pct}%`)",
        f"- **Correlated Incidents:** {snapshot.incident_count} (Mean Risk: `{snapshot.mean_risk_score}/100`)",
        f"- **Priority Breakdown:** P1={snapshot.priority_breakdown.get('P1', 0)}, P2={snapshot.priority_breakdown.get('P2', 0)}, P3={snapshot.priority_breakdown.get('P3', 0)}, P4={snapshot.priority_breakdown.get('P4', 0)}",
        f"- **Response Queue:** {snapshot.queued_actions} total (`{snapshot.pending_actions}` pending, `{snapshot.approved_actions}` approved/executed)",
        "\n## Behavioral Baseline Anomalies",
    ]
    if not snapshot.anomalous_actors:
        lines.append("- No anomalous entity volume bursts detected.")
    else:
        for b in snapshot.anomalous_actors:
            lines.append(
                f"- **{b.actor_key}**: peak/hr=`{b.peak_hour_count}` (z=`{b.z_score}`), "
                f"sources=`{b.distinct_sources}`, hosts=`{b.distinct_hosts}`, high/crit=`{b.high_or_critical_count}`"
            )
    return "\n".join(lines)

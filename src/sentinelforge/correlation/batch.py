"""Multi-case batch correlation with cross-case actor tracking."""
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timezone
import json
from pathlib import Path
from typing import Dict, List, Optional, Set
from ..ingestor.loader import load_signals
from ..models import Incident
from .engine import correlate_signals


@dataclass(frozen=True)
class ActorCrossCaseSummary:
    actor_key: str
    cases: List[str]
    incident_ids: List[str]
    hosts: List[str]
    techniques: List[str]
    peak_risk_score: float
    total_signals: int

    def to_dict(self) -> Dict[str, object]:
        return {
            "actor_key": self.actor_key,
            "cases": list(self.cases),
            "incident_ids": list(self.incident_ids),
            "hosts": list(self.hosts),
            "techniques": list(self.techniques),
            "peak_risk_score": self.peak_risk_score,
            "total_signals": self.total_signals,
        }


@dataclass(frozen=True)
class CaseCorrelationSummary:
    case_id: str
    source_path: str
    signal_count: int
    incident_count: int
    peak_priority: str
    peak_risk_score: float
    incidents: List[Incident] = field(default_factory=list)

    def to_dict(self) -> Dict[str, object]:
        return {
            "case_id": self.case_id,
            "source_path": self.source_path,
            "signal_count": self.signal_count,
            "incident_count": self.incident_count,
            "peak_priority": self.peak_priority,
            "peak_risk_score": self.peak_risk_score,
            "incident_ids": [inc.incident_id for inc in self.incidents],
        }


@dataclass(frozen=True)
class BatchCorrelationReport:
    cases_processed: int
    total_incidents: int
    case_results: List[CaseCorrelationSummary]
    cross_case_actors: List[ActorCrossCaseSummary]


def correlate_batch(
    case_paths: List[str],
    asset_criticality: Optional[Dict[str, float]] = None,
    min_severity: str = "MEDIUM",
    window_hours: float = 48.0,
    strict: bool = False,
) -> BatchCorrelationReport:
    """Correlate multiple case files independently and identify actors spanning >= 2 cases."""
    case_results: List[CaseCorrelationSummary] = []
    actor_cases: Dict[str, Set[str]] = defaultdict(set)
    actor_incidents: Dict[str, Set[str]] = defaultdict(set)
    actor_hosts: Dict[str, Set[str]] = defaultdict(set)
    actor_techs: Dict[str, Set[str]] = defaultdict(set)
    actor_peak: Dict[str, float] = defaultdict(float)
    actor_signals: Dict[str, int] = defaultdict(int)

    for idx, raw_path in enumerate(case_paths, start=1):
        path = Path(raw_path)
        case_id = f"CASE-{idx:03d}:{path.stem}"
        signals = load_signals(str(path), strict=strict)
        incidents = correlate_signals(
            signals,
            asset_criticality=asset_criticality,
            min_severity=min_severity,
            window_hours=window_hours,
        )
        peak_score = max((inc.risk_score for inc in incidents), default=0.0)
        peak_prio = incidents[0].priority if incidents else "NONE"
        case_results.append(
            CaseCorrelationSummary(
                case_id=case_id,
                source_path=str(path),
                signal_count=len(signals),
                incident_count=len(incidents),
                peak_priority=peak_prio,
                peak_risk_score=peak_score,
                incidents=incidents,
            )
        )

        for inc in incidents:
            scoped_id = f"{case_id}/{inc.incident_id}"
            for actor in inc.primary_entities:
                actor_cases[actor].add(case_id)
                actor_incidents[actor].add(scoped_id)
                actor_hosts[actor].update(inc.affected_hosts)
                actor_techs[actor].update(inc.mitre_techniques)
                if inc.risk_score > actor_peak[actor]:
                    actor_peak[actor] = inc.risk_score
                actor_signals[actor] += sum(1 for s in inc.signals if s.actor_key == actor)

    cross_case: List[ActorCrossCaseSummary] = []
    for actor, cases in actor_cases.items():
        if len(cases) < 2:
            continue
        cross_case.append(
            ActorCrossCaseSummary(
                actor_key=actor,
                cases=sorted(cases),
                incident_ids=sorted(actor_incidents[actor]),
                hosts=sorted(actor_hosts[actor]),
                techniques=sorted(actor_techs[actor]),
                peak_risk_score=actor_peak[actor],
                total_signals=actor_signals[actor],
            )
        )

    cross_case.sort(key=lambda a: (len(a.cases), a.peak_risk_score), reverse=True)
    return BatchCorrelationReport(
        cases_processed=len(case_results),
        total_incidents=sum(c.incident_count for c in case_results),
        case_results=case_results,
        cross_case_actors=cross_case,
    )


def batch_to_json(report: BatchCorrelationReport) -> str:
    """Serialize a BatchCorrelationReport as formatted JSON."""
    payload = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "cases_processed": report.cases_processed,
        "total_incidents": report.total_incidents,
        "cases": [c.to_dict() for c in report.case_results],
        "cross_case_actors": [a.to_dict() for a in report.cross_case_actors],
    }
    return json.dumps(payload, indent=2)


def batch_to_markdown(report: BatchCorrelationReport) -> str:
    """Render a BatchCorrelationReport as a Markdown summary."""
    lines = [
        "# SentinelForge Multi-Case Batch Correlation Report",
        f"\n**Cases Processed:** {report.cases_processed}",
        f"**Total Correlated Incidents:** {report.total_incidents}",
        f"**Cross-Case Actors Tracked:** {len(report.cross_case_actors)}\n",
        "## Case Summaries",
    ]
    for case in report.case_results:
        lines.append(
            f"- `{case.case_id}` (`{case.source_path}`): {case.signal_count} signals -> "
            f"{case.incident_count} incident(s), peak `{case.peak_priority}` ({case.peak_risk_score}/100)"
        )

    lines.append("\n## Cross-Case Actor Tracking")
    if not report.cross_case_actors:
        lines.append("- No actors observed across multiple cases.")
    else:
        for actor in report.cross_case_actors:
            lines.append(
                f"- **{actor.actor_key}** across {len(actor.cases)} cases ({', '.join(actor.cases)}) | "
                f"peak risk `{actor.peak_risk_score}/100` | hosts: {', '.join(actor.hosts) or 'None'} | "
                f"ATT&CK: {', '.join(actor.techniques) or 'None'}"
            )
    return "\n".join(lines)

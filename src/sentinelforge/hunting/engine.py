"""Threat hunting query evaluator, IOC watchlist sweep, and Markdown/JSON exporters."""
from collections import Counter
from datetime import datetime, timezone
import json
import re
from typing import Dict, Iterable, List
from ..models import SecuritySignal
from .models import HuntMatch, HuntRule, HuntSummary


def _signal_blob(signal: SecuritySignal) -> str:
    details_blob = json.dumps(signal.details, sort_keys=True) if isinstance(signal.details, dict) else ""
    return " ".join(
        [
            str(signal.signal_id or ""),
            str(signal.source or ""),
            str(signal.entity_id or ""),
            str(signal.actor_key or ""),
            str(signal.host or ""),
            str(signal.event_type or ""),
            str(signal.mitre_technique or ""),
            details_blob,
        ]
    )


def match_signal(rule: HuntRule, signal: SecuritySignal) -> List[str]:
    """Evaluate a HuntRule against a single SecuritySignal, returning matched predicates."""
    if rule.sources and str(signal.source).lower() not in {s.lower() for s in rule.sources}:
        return []

    has_predicates = any(
        [rule.mitre_techniques, rule.event_types, rule.contains_any, rule.regex_patterns]
    )
    if not has_predicates:
        return []

    matched: List[str] = []
    if rule.mitre_techniques and signal.mitre_technique:
        tech_upper = str(signal.mitre_technique).upper()
        for target in rule.mitre_techniques:
            t_up = str(target).upper()
            if tech_upper == t_up or tech_upper.startswith(f"{t_up}."):
                matched.append(f"mitre:{signal.mitre_technique}")
                break

    if rule.event_types:
        ev_low = str(signal.event_type or "").lower()
        if any(str(et).lower() == ev_low for et in rule.event_types):
            matched.append(f"event_type:{signal.event_type}")

    if rule.contains_any or rule.regex_patterns:
        blob = _signal_blob(signal)
        blob_low = blob.lower()
        for needle in rule.contains_any:
            n_str = str(needle).strip()
            if n_str and n_str.lower() in blob_low:
                matched.append(f"contains:{n_str}")
        for pattern in rule.regex_patterns:
            p_str = str(pattern)
            if not p_str:
                continue
            try:
                if re.search(p_str, blob, flags=re.IGNORECASE):
                    matched.append(f"regex:{p_str}")
            except re.error:
                continue

    return matched


def run_hunt_rules(signals: List[SecuritySignal], rules: List[HuntRule]) -> HuntSummary:
    """Scan signals across a list of HuntRules and return structured match results."""
    ordered = sorted(signals, key=lambda s: str(s.timestamp or ""))
    matches: List[HuntMatch] = []
    counts: Counter[str] = Counter()

    for rule in rules:
        for sig in ordered:
            reasons = match_signal(rule, sig)
            if reasons:
                counts[rule.rule_id] += 1
                matches.append(
                    HuntMatch(
                        rule_id=rule.rule_id,
                        rule_title=rule.title,
                        severity=rule.severity,
                        signal_id=sig.signal_id,
                        timestamp=sig.timestamp,
                        source=sig.source,
                        actor_key=sig.actor_key,
                        host=sig.host,
                        matched_on=reasons,
                    )
                )

    return HuntSummary(
        rules_evaluated=len(rules),
        signals_scanned=len(signals),
        match_count=len(matches),
        matches=matches,
        hits_by_rule=dict(counts),
    )


def sweep_iocs(signals: List[SecuritySignal], watchlist: Iterable[str]) -> List[HuntMatch]:
    """Sweep signals against an explicit list of IOC strings (IPs, hashes, domains, ARNs)."""
    needles = sorted({str(item).strip() for item in watchlist if str(item).strip()})
    if not needles:
        return []
    rule = HuntRule(
        rule_id="HUNT-IOC-SWEEP",
        title="Explicit IOC Watchlist Sweep",
        description="Matches telemetry fields against analyst-supplied IOC watchlist tokens.",
        severity="HIGH",
        contains_any=needles,
    )
    return run_hunt_rules(signals, [rule]).matches


def hunt_to_json(summary: HuntSummary) -> str:
    """Serialize HuntSummary as formatted JSON."""
    payload: Dict[str, object] = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "rules_evaluated": summary.rules_evaluated,
        "signals_scanned": summary.signals_scanned,
        "match_count": summary.match_count,
        "hits_by_rule": summary.hits_by_rule,
        "matches": [m.to_dict() for m in summary.matches],
    }
    return json.dumps(payload, indent=2)


def hunt_to_markdown(summary: HuntSummary) -> str:
    """Render HuntSummary as an analyst-ready Markdown report."""
    lines = [
        "# SentinelForge Threat Hunting Report",
        f"\n**Rules Evaluated:** {summary.rules_evaluated}",
        f"**Signals Scanned:** {summary.signals_scanned}",
        f"**Total Matches:** {summary.match_count}\n",
        "## Hits by Rule",
    ]
    if not summary.hits_by_rule:
        lines.append("- No threat-hunting rules triggered.")
    else:
        for rule_id, count in sorted(summary.hits_by_rule.items()):
            lines.append(f"- `{rule_id}`: {count} match(es)")

    lines.append("\n## Match Details")
    if not summary.matches:
        lines.append("- None")
    else:
        for m in summary.matches:
            lines.append(
                f"- **[{m.severity}] {m.rule_id}** (`{m.rule_title}`) | "
                f"signal=`{m.signal_id}` actor=`{m.actor_key}` host=`{m.host}` "
                f"({', '.join(m.matched_on)})"
            )
    return "\n".join(lines)

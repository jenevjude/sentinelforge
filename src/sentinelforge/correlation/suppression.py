"""Automated false-positive suppression rules for approved maintenance windows."""
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Dict, List, Optional, Tuple
from ..models import SecuritySignal


def _parse_ts(ts: str) -> datetime:
    return datetime.fromisoformat(ts.replace("Z", "+00:00"))


@dataclass
class MaintenanceWindowRule:
    rule_id: str
    reason: str
    start_ts: str
    end_ts: str
    hosts: List[str] = field(default_factory=list)
    event_types: List[str] = field(default_factory=list)
    actors: List[str] = field(default_factory=list)
    expires_at: Optional[str] = None

    def matches(self, signal: SecuritySignal, reference_ts: Optional[str] = None) -> bool:
        sig_dt = _parse_ts(signal.timestamp)
        if not (_parse_ts(self.start_ts) <= sig_dt <= _parse_ts(self.end_ts)):
            return False
        if self.expires_at:
            ref_dt = _parse_ts(reference_ts) if reference_ts else sig_dt
            if ref_dt > _parse_ts(self.expires_at):
                return False
        if self.hosts and signal.host not in self.hosts:
            return False
        if self.event_types and signal.event_type not in self.event_types:
            return False
        if self.actors and signal.actor_key not in self.actors:
            return False
        return True


def apply_suppression_rules(
    signals: List[SecuritySignal],
    rules: List[MaintenanceWindowRule],
) -> Tuple[List[SecuritySignal], List[SecuritySignal]]:
    """Filter out signals matched by active maintenance suppression rules.

    Returns (remaining_signals, suppressed_signals).
    """
    remaining: List[SecuritySignal] = []
    suppressed: List[SecuritySignal] = []
    for sig in signals:
        matched_rule = next((r for r in rules if r.matches(sig)), None)
        if matched_rule is not None:
            sig.details["suppressed_by_rule"] = matched_rule.rule_id
            suppressed.append(sig)
        else:
            remaining.append(sig)
    return remaining, suppressed


@dataclass
class SuppressionExpiryAudit:
    rule_id: str
    reason: str
    status: str               # ACTIVE | EXPIRING_SOON | EXPIRED | NO_EXPIRY
    expires_at: Optional[str]
    hours_remaining: Optional[float]


def audit_suppression_expiries(
    rules: List[MaintenanceWindowRule],
    now_ts: Optional[str] = None,
    warn_within_hours: float = 48.0,
) -> Dict[str, List[SuppressionExpiryAudit]]:
    """Audit accepted-risk suppression rules and classify active, expiring-soon, and expired rules."""
    now_dt = _parse_ts(now_ts) if now_ts else datetime.now(timezone.utc)
    report: Dict[str, List[SuppressionExpiryAudit]] = {
        "ACTIVE": [],
        "EXPIRING_SOON": [],
        "EXPIRED": [],
        "NO_EXPIRY": [],
    }
    for rule in rules:
        if not rule.expires_at:
            entry = SuppressionExpiryAudit(rule.rule_id, rule.reason, "NO_EXPIRY", None, None)
            report["NO_EXPIRY"].append(entry)
            continue
        exp_dt = _parse_ts(rule.expires_at)
        hrs = round((exp_dt - now_dt).total_seconds() / 3600.0, 2)
        if hrs < 0:
            status = "EXPIRED"
        elif hrs <= warn_within_hours:
            status = "EXPIRING_SOON"
        else:
            status = "ACTIVE"
        report[status].append(SuppressionExpiryAudit(rule.rule_id, rule.reason, status, rule.expires_at, hrs))
    return report

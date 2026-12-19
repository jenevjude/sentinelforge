"""Data models for threat hunting queries, matches, and hunt summaries."""
from dataclasses import dataclass, field
from typing import Dict, List


@dataclass(frozen=True)
class HuntRule:
    rule_id: str
    title: str
    description: str
    severity: str = "HIGH"
    mitre_techniques: List[str] = field(default_factory=list)
    sources: List[str] = field(default_factory=list)
    event_types: List[str] = field(default_factory=list)
    contains_any: List[str] = field(default_factory=list)
    regex_patterns: List[str] = field(default_factory=list)
    tags: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, object]:
        return {
            "rule_id": self.rule_id,
            "title": self.title,
            "description": self.description,
            "severity": self.severity,
            "mitre_techniques": list(self.mitre_techniques),
            "sources": list(self.sources),
            "event_types": list(self.event_types),
            "contains_any": list(self.contains_any),
            "regex_patterns": list(self.regex_patterns),
            "tags": list(self.tags),
        }


@dataclass(frozen=True)
class HuntMatch:
    rule_id: str
    rule_title: str
    severity: str
    signal_id: str
    timestamp: str
    source: str
    actor_key: str
    host: str
    matched_on: List[str]

    def to_dict(self) -> Dict[str, object]:
        return {
            "rule_id": self.rule_id,
            "rule_title": self.rule_title,
            "severity": self.severity,
            "signal_id": self.signal_id,
            "timestamp": self.timestamp,
            "source": self.source,
            "actor_key": self.actor_key,
            "host": self.host,
            "matched_on": list(self.matched_on),
        }


@dataclass(frozen=True)
class HuntSummary:
    rules_evaluated: int
    signals_scanned: int
    match_count: int
    matches: List[HuntMatch]
    hits_by_rule: Dict[str, int]

"""Core data models for SentinelForge signals, incidents, response actions, and audit records."""
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional


@dataclass
class SecuritySignal:
    signal_id: str
    source: str                 # edr | cloud | identity | vulnerability | threat_intel
    timestamp: str              # ISO-8601 UTC
    entity_type: str            # user | host | process | resource
    entity_id: str
    host: str
    event_type: str
    severity: str               # CRITICAL | HIGH | MEDIUM | LOW | INFO
    mitre_technique: Optional[str] = None
    details: Dict[str, Any] = field(default_factory=dict)

    @property
    def actor_key(self) -> str:
        """Primary user/entity key used for cross-source correlation."""
        details = self.details if isinstance(self.details, dict) else {}
        canonical = details.get("canonical_user")
        if canonical is not None and str(canonical).strip():
            c = str(canonical).strip()
            return f"user:{c}" if ":" not in c else c
        user = details.get("user") or details.get("target_user")
        if user is not None and str(user).strip():
            u = str(user).strip()
            return f"user:{u}" if ":" not in u else u
        entity = str(self.entity_id or "").strip()
        if self.entity_type == "user":
            # Normalize user:alice@corp.com -> user:alice for cross-source linking
            return entity.split("@")[0] if entity else "user:unknown"
        if entity:
            return entity
        host = str(self.host or "").strip()
        return f"host:{host}" if host else "entity:unknown"


@dataclass
class Incident:
    incident_id: str
    title: str
    primary_entities: List[str]
    affected_hosts: List[str]
    signals: List[SecuritySignal]
    mitre_techniques: List[str]
    risk_score: float
    priority: str               # P1 | P2 | P3 | P4
    attack_chain_summary: str
    recommended_steps: List[str]


@dataclass
class ResponseAction:
    action_id: str
    incident_id: str
    action_type: str            # isolate_host | disable_session | revoke_iam_policy | block_ip
    target: str
    justification: str
    status: str = "PENDING_APPROVAL"   # PENDING_APPROVAL | PARTIALLY_APPROVED | APPROVED | REJECTED | EXECUTED
    approver: Optional[str] = None
    decided_at: Optional[str] = None
    required_approvals: int = 1
    approvals: List[str] = field(default_factory=list)
    dry_run: bool = False
    rollback_plan: Dict[str, Any] = field(default_factory=dict)


@dataclass
class AuditEntry:
    timestamp: str
    actor: str
    event: str
    action_id: Optional[str]
    incident_id: str
    details: Dict[str, Any] = field(default_factory=dict)
    prev_hash: Optional[str] = None
    entry_hash: Optional[str] = None

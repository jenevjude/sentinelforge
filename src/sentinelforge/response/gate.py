"""Approval-gated response engine and forensic audit trail."""
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Set
from ..models import AuditEntry, Incident, ResponseAction
from .adapters import AdapterExecutionResult, AdapterRegistry
from .audit import AuditVerificationResult, append_chained_entry, verify_audit_chain
from .escalation import (
    DEFAULT_P1_APPROVAL_THRESHOLD_MINUTES,
    EscalationAlert,
    evaluate_pending_escalations,
)
from .impact import ContainmentImpactPreview, preview_containment_impact
from .rollback import DryRunResult, build_rollback_plan, simulate_dry_run
from .store import load_jsonl, load_sqlite, save_jsonl, save_sqlite

DEFAULT_DUAL_CONTROL_ACTIONS: frozenset[str] = frozenset({"revoke_iam_policy"})


class ResponseGate:
    """Enforces human approval before executing any containment or remediation action."""

    def __init__(
        self,
        dual_control_actions: Optional[Iterable[str]] = None,
        adapter_registry: Optional[AdapterRegistry] = None,
    ) -> None:
        self.actions: Dict[str, ResponseAction] = {}
        self.audit_log: List[AuditEntry] = []
        self._counter = 1
        self.dual_control_actions: Set[str] = (
            set(dual_control_actions)
            if dual_control_actions is not None
            else set(DEFAULT_DUAL_CONTROL_ACTIONS)
        )
        self.adapter_registry: AdapterRegistry = (
            adapter_registry if adapter_registry is not None else AdapterRegistry.default()
        )
        self.execution_results: List[AdapterExecutionResult] = []

    def _now(self) -> str:
        return datetime.now(timezone.utc).isoformat()

    def _record_audit(
        self,
        *,
        timestamp: str,
        actor: str,
        event: str,
        action_id: Optional[str],
        incident_id: str,
        details: Dict[str, object],
    ) -> AuditEntry:
        return append_chained_entry(
            self.audit_log,
            AuditEntry(
                timestamp=timestamp,
                actor=actor,
                event=event,
                action_id=action_id,
                incident_id=incident_id,
                details=details,
            ),
        )

    def verify_audit_integrity(self) -> AuditVerificationResult:
        """Verify SHA-256 hash chain integrity across all recorded audit entries."""
        return verify_audit_chain(self.audit_log)

    def propose_actions_for_incident(self, incident: Incident) -> List[ResponseAction]:
        proposed: List[ResponseAction] = []
        events = {s.event_type for s in incident.signals}
        techs = {str(t).upper() for t in incident.mitre_techniques if t}
        non_endpoint_hosts = {
            "aws-console",
            "aws-s3",
            "aws-iam",
            "idp-okta",
            "okta-idp",
            "azure-tenant",
            "gcp-project",
            "threat-intel-feed",
        }

        isolate_hosts: List[str] = []
        seen_hosts: Set[str] = set()
        for sig in incident.signals:
            sig_tech = str(sig.mitre_technique or "").upper()
            if (
                sig.event_type in {"credential_dumping_attempt", "ransomware_encryption", "shadow_copy_inhibit"}
                or sig_tech in {"T1003", "T1486", "T1490"}
            ):
                if sig.host and sig.host not in non_endpoint_hosts and sig.host not in seen_hosts:
                    seen_hosts.add(sig.host)
                    isolate_hosts.append(sig.host)

        if isolate_hosts:
            reason = (
                "Ransomware or credential-dumping telemetry detected"
                if bool(techs & {"T1486", "T1490"}) or "ransomware_encryption" in events
                else "Credential dumping telemetry detected"
            )
            for host in isolate_hosts:
                proposed.append(self._queue(incident.incident_id, "isolate_host", host, reason))
        if (
            "suspicious_login" in events
            or "session_anomaly" in events
            or bool(techs & {"T1078", "T1550"})
        ):
            for ent in incident.primary_entities:
                if ent.startswith("user:"):
                    proposed.append(self._queue(incident.incident_id, "disable_session", ent, "Anomalous identity/login signals correlated"))
        if "privilege_escalation" in events or "T1078.004" in techs:
            for ent in incident.primary_entities:
                if ent.startswith("user:"):
                    proposed.append(self._queue(incident.incident_id, "revoke_iam_policy", ent, "Unauthorized IAM privilege escalation detected"))
        return proposed

    def _queue(self, incident_id: str, action_type: str, target: str, justification: str) -> ResponseAction:
        action_id = f"ACT-{self._counter:04d}"
        self._counter += 1
        required_approvals = 2 if action_type in self.dual_control_actions else 1
        action = ResponseAction(
            action_id=action_id,
            incident_id=incident_id,
            action_type=action_type,
            target=target,
            justification=justification,
            status="PENDING_APPROVAL",
            required_approvals=required_approvals,
        )
        action.rollback_plan = build_rollback_plan(action).to_dict()
        self.actions[action_id] = action
        self._record_audit(
            timestamp=self._now(),
            actor="sentinelforge-engine",
            event="ACTION_PROPOSED",
            action_id=action_id,
            incident_id=incident_id,
            details={
                "action_type": action_type,
                "target": target,
                "required_approvals": required_approvals,
                "rollback_command": action.rollback_plan.get("rollback_command"),
            },
        )
        return action

    def approve(self, action_id: str, approver: str) -> ResponseAction:
        clean_approver = approver.strip()
        if not clean_approver:
            raise ValueError("Approver identity must be non-empty")
        action = self.actions[action_id]
        if action.status not in {"PENDING_APPROVAL", "PARTIALLY_APPROVED"}:
            raise ValueError(f"Action {action_id} is {action.status}, cannot approve")
        if clean_approver in action.approvals:
            raise ValueError(
                f"Approver {clean_approver!r} has already approved {action_id}; "
                "dual-control requires a distinct second approver"
            )
        action.approvals.append(clean_approver)
        action.approver = ", ".join(action.approvals)
        now_ts = self._now()
        if len(action.approvals) < action.required_approvals:
            action.status = "PARTIALLY_APPROVED"
            self._record_audit(
                timestamp=now_ts,
                actor=clean_approver,
                event="ACTION_PARTIAL_APPROVAL",
                action_id=action_id,
                incident_id=action.incident_id,
                details={
                    "action_type": action.action_type,
                    "target": action.target,
                    "approvals": list(action.approvals),
                    "required_approvals": action.required_approvals,
                },
            )
        else:
            action.status = "APPROVED"
            action.decided_at = now_ts
            self._record_audit(
                timestamp=now_ts,
                actor=clean_approver,
                event="ACTION_APPROVED",
                action_id=action_id,
                incident_id=action.incident_id,
                details={
                    "action_type": action.action_type,
                    "target": action.target,
                    "approvals": list(action.approvals),
                    "required_approvals": action.required_approvals,
                },
            )
        return action

    def reject(self, action_id: str, approver: str, reason: str = "") -> ResponseAction:
        action = self.actions[action_id]
        if action.status not in {"PENDING_APPROVAL", "PARTIALLY_APPROVED"}:
            raise ValueError(f"Action {action_id} is {action.status}, cannot reject")
        action.status = "REJECTED"
        action.approver = approver
        action.decided_at = self._now()
        self._record_audit(
            timestamp=action.decided_at,
            actor=approver,
            event="ACTION_REJECTED",
            action_id=action_id,
            incident_id=action.incident_id,
            details={"reason": reason},
        )
        return action

    def preview_action(
        self,
        action_id: str,
        incident: Optional[Incident] = None,
    ) -> ContainmentImpactPreview:
        """Preview the operational blast radius and rollback plan for a queued action."""
        action = self.actions[action_id]
        return preview_containment_impact(action, incident=incident)

    def preview_pending(
        self,
        incident: Optional[Incident] = None,
    ) -> List[ContainmentImpactPreview]:
        """Return impact previews for all actions currently awaiting analyst approval."""
        return [
            preview_containment_impact(act, incident=incident)
            for act in self.actions.values()
            if act.status in {"PENDING_APPROVAL", "PARTIALLY_APPROVED"}
        ]

    def check_sla_escalations(
        self,
        incidents: List[Incident],
        now_ts: Optional[str] = None,
        p1_threshold_minutes: float = DEFAULT_P1_APPROVAL_THRESHOLD_MINUTES,
        escalation_target: str = "soc-incident-commander@corp.com",
        record_audit: bool = False,
    ) -> List[EscalationAlert]:
        """Evaluate unapproved P1 actions past SLA threshold and optionally log escalation events."""
        alerts = evaluate_pending_escalations(
            actions=list(self.actions.values()),
            incidents=incidents,
            audit_log=self.audit_log,
            now_ts=now_ts,
            p1_threshold_minutes=p1_threshold_minutes,
            escalation_target=escalation_target,
        )
        if record_audit:
            for alert in alerts:
                self._record_audit(
                    timestamp=now_ts or self._now(),
                    actor="sentinelforge-sla-monitor",
                    event="SLA_ESCALATION_ALERT",
                    action_id=alert.action_id,
                    incident_id=alert.incident_id,
                    details=alert.to_dict(),
                )
        return alerts

    def dry_run(self, action_id: str) -> DryRunResult:
        """Simulate a queued response action and record dry-run telemetry without executing it."""
        action = self.actions[action_id]
        if not action.rollback_plan:
            action.rollback_plan = build_rollback_plan(action).to_dict()
        action.dry_run = True
        result = simulate_dry_run(action)
        self._record_audit(
            timestamp=self._now(),
            actor="sentinelforge-engine",
            event="ACTION_DRY_RUN",
            action_id=action_id,
            incident_id=action.incident_id,
            details={
                "action_type": action.action_type,
                "target": action.target,
                "prechecks_passed": result.prechecks_passed,
                "warnings": list(result.warnings),
            },
        )
        return result

    def execute(self, action_id: str, dry_run: bool = False) -> ResponseAction:
        action = self.actions[action_id]
        if action.status != "APPROVED":
            raise PermissionError(f"Approval required before executing {action_id} (current status: {action.status})")
        distinct_approvals = len(set(action.approvals)) if action.approvals else (1 if action.approver else 0)
        if distinct_approvals < action.required_approvals:
            raise PermissionError(
                f"Dual-control approval incomplete for {action_id}: "
                f"{distinct_approvals}/{action.required_approvals} approvals recorded"
            )
        if dry_run:
            self.dry_run(action_id)
            return action
        details: Dict[str, object] = {"action_type": action.action_type, "target": action.target}
        adapter = self.adapter_registry.resolve(action.action_type)
        if adapter is not None:
            result = adapter.execute(action, dry_run=False)
            self.execution_results.append(result)
            if not result.success:
                raise RuntimeError(f"Adapter {result.adapter_name} failed for {action_id}: {result.message}")
            details.update(
                {
                    "adapter": result.adapter_name,
                    "provider_ref": result.provider_ref,
                    "adapter_message": result.message,
                }
            )
        action.status = "EXECUTED"
        self._record_audit(
            timestamp=self._now(),
            actor=f"executor(approved_by={action.approver})",
            event="ACTION_EXECUTED",
            action_id=action_id,
            incident_id=action.incident_id,
            details=details,
        )
        return action

    def rollback(self, action_id: str, actor: str) -> AdapterExecutionResult:
        """Roll back an already executed action via its registered response adapter."""
        action = self.actions[action_id]
        if action.status != "EXECUTED":
            raise ValueError(f"Action {action_id} is {action.status}; only EXECUTED actions can be rolled back")
        adapter = self.adapter_registry.resolve(action.action_type)
        if adapter is None:
            raise LookupError(f"No response adapter registered for rollback of {action.action_type!r}")
        result = adapter.rollback(action)
        self.execution_results.append(result)
        action.status = "ROLLED_BACK"
        self._record_audit(
            timestamp=self._now(),
            actor=actor,
            event="ACTION_ROLLED_BACK",
            action_id=action_id,
            incident_id=action.incident_id,
            details={
                "action_type": action.action_type,
                "target": action.target,
                "adapter": result.adapter_name,
                "provider_ref": result.provider_ref,
                "adapter_message": result.message,
            },
        )
        return result

    @staticmethod
    def _resolve_backend(path: str, backend: str) -> str:
        if backend != "auto":
            if backend not in {"jsonl", "sqlite"}:
                raise ValueError(f"Unsupported persistence backend: {backend!r}")
            return backend
        suffix = Path(path).suffix.lower()
        return "sqlite" if suffix in {".db", ".sqlite", ".sqlite3"} else "jsonl"

    def save(self, path: str, backend: str = "auto") -> None:
        """Persist action queue and audit log to JSONL or SQLite."""
        resolved = self._resolve_backend(path, backend)
        actions = list(self.actions.values())
        if resolved == "sqlite":
            save_sqlite(path, actions, self.audit_log)
        else:
            save_jsonl(path, actions, self.audit_log)

    @classmethod
    def load(cls, path: str, backend: str = "auto") -> "ResponseGate":
        """Restore ResponseGate queue, audit log, and ID counter from JSONL or SQLite."""
        resolved = cls._resolve_backend(path, backend)
        actions, audit_log = load_sqlite(path) if resolved == "sqlite" else load_jsonl(path)
        gate = cls()
        gate.actions = {act.action_id: act for act in actions}
        gate.audit_log = list(audit_log)
        max_num = 0
        for action_id in gate.actions:
            if action_id.startswith("ACT-"):
                tail = action_id.split("-", 1)[1]
                if tail.isdigit():
                    max_num = max(max_num, int(tail))
        gate._counter = max_num + 1
        return gate

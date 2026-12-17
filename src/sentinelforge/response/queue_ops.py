"""Persisted ResponseGate queue inspection, approval, execution, and rollback helpers."""
from typing import Callable, Dict, List, TypeVar
from ..models import ResponseAction
from .adapters import AdapterExecutionResult
from .gate import ResponseGate

_T = TypeVar("_T")


def _with_persisted_gate(store_path: str, fn: Callable[[ResponseGate], _T], save: bool = True) -> _T:
    gate = ResponseGate.load(store_path)
    integrity = gate.verify_audit_integrity()
    if not integrity.valid:
        raise ValueError(f"Refusing operation on tampered audit store {store_path!r}: {integrity.reason}")
    result = fn(gate)
    if save:
        gate.save(store_path)
    return result


def list_gate_actions(store_path: str) -> List[Dict[str, object]]:
    """Return structured status dictionaries for all actions in a persisted ResponseGate store."""
    def _inspect(gate: ResponseGate) -> List[Dict[str, object]]:
        rows: List[Dict[str, object]] = []
        for act in gate.actions.values():
            rows.append(
                {
                    "action_id": act.action_id,
                    "incident_id": act.incident_id,
                    "action_type": act.action_type,
                    "target": act.target,
                    "status": act.status,
                    "approvals": list(act.approvals),
                    "required_approvals": act.required_approvals,
                    "approver": act.approver,
                }
            )
        return rows

    return _with_persisted_gate(store_path, _inspect, save=False)


def format_gate_status(store_path: str) -> str:
    """Format a concise human-readable status summary for a persisted ResponseGate queue."""
    gate = ResponseGate.load(store_path)
    integrity = gate.verify_audit_integrity()
    status_label = "VALID" if integrity.valid else "INVALID"
    lines = [
        f"ResponseGate Store: {store_path}",
        f"Audit Chain: {status_label} ({integrity.entries_checked} entries, head={integrity.head_hash})",
        f"Actions ({len(gate.actions)}):",
    ]
    for act in gate.actions.values():
        approvals = f"{len(act.approvals)}/{act.required_approvals}"
        lines.append(
            f"- {act.action_id} [{act.status}] {act.action_type} -> {act.target} "
            f"(incident={act.incident_id}, approvals={approvals})"
        )
    return "\n".join(lines)


def approve_gate_action(store_path: str, action_id: str, approver: str) -> ResponseAction:
    """Approve an action in a persisted ResponseGate store and persist the updated audit chain."""
    return _with_persisted_gate(store_path, lambda g: g.approve(action_id, approver=approver))


def reject_gate_action(
    store_path: str,
    action_id: str,
    approver: str,
    reason: str = "",
) -> ResponseAction:
    """Reject an action in a persisted ResponseGate store and persist the updated audit chain."""
    return _with_persisted_gate(store_path, lambda g: g.reject(action_id, approver=approver, reason=reason))


def execute_gate_action(
    store_path: str,
    action_id: str,
    dry_run: bool = False,
) -> ResponseAction:
    """Execute an approved action from a persisted ResponseGate store and persist the result."""
    return _with_persisted_gate(store_path, lambda g: g.execute(action_id, dry_run=dry_run))


def rollback_gate_action(
    store_path: str,
    action_id: str,
    actor: str,
) -> AdapterExecutionResult:
    """Roll back an executed action from a persisted ResponseGate store."""
    return _with_persisted_gate(store_path, lambda g: g.rollback(action_id, actor=actor))

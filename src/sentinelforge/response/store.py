"""JSONL and SQLite persistence for ResponseGate action queues and forensic audit logs."""
from contextlib import closing
import json
import sqlite3
from pathlib import Path
from typing import Dict, List, Tuple, Union
from ..models import AuditEntry, ResponseAction


def _action_to_dict(action: ResponseAction) -> Dict[str, object]:
    return {
        "action_id": action.action_id,
        "incident_id": action.incident_id,
        "action_type": action.action_type,
        "target": action.target,
        "justification": action.justification,
        "status": action.status,
        "approver": action.approver,
        "decided_at": action.decided_at,
        "required_approvals": action.required_approvals,
        "approvals": list(action.approvals),
        "dry_run": action.dry_run,
        "rollback_plan": dict(action.rollback_plan),
    }


def _dict_to_action(data: Dict[str, object]) -> ResponseAction:
    raw_approvals = data.get("approvals")
    approvals = [str(item) for item in raw_approvals] if isinstance(raw_approvals, list) else []
    raw_rollback = data.get("rollback_plan")
    rollback_plan = dict(raw_rollback) if isinstance(raw_rollback, dict) else {}
    return ResponseAction(
        action_id=str(data["action_id"]),
        incident_id=str(data["incident_id"]),
        action_type=str(data["action_type"]),
        target=str(data["target"]),
        justification=str(data["justification"]),
        status=str(data.get("status", "PENDING_APPROVAL")),
        approver=str(data["approver"]) if data.get("approver") is not None else None,
        decided_at=str(data["decided_at"]) if data.get("decided_at") is not None else None,
        required_approvals=int(data.get("required_approvals", 1)),
        approvals=approvals,
        dry_run=bool(data.get("dry_run", False)),
        rollback_plan=rollback_plan,
    )


def _audit_to_dict(entry: AuditEntry) -> Dict[str, object]:
    return {
        "timestamp": entry.timestamp,
        "actor": entry.actor,
        "event": entry.event,
        "action_id": entry.action_id,
        "incident_id": entry.incident_id,
        "details": entry.details,
        "prev_hash": entry.prev_hash,
        "entry_hash": entry.entry_hash,
    }


def _dict_to_audit(data: Dict[str, object]) -> AuditEntry:
    raw_details = data.get("details")
    details = dict(raw_details) if isinstance(raw_details, dict) else {}
    return AuditEntry(
        timestamp=str(data["timestamp"]),
        actor=str(data["actor"]),
        event=str(data["event"]),
        action_id=str(data["action_id"]) if data.get("action_id") is not None else None,
        incident_id=str(data["incident_id"]),
        details=details,
        prev_hash=str(data["prev_hash"]) if data.get("prev_hash") is not None else None,
        entry_hash=str(data["entry_hash"]) if data.get("entry_hash") is not None else None,
    )


def save_jsonl(
    path: Union[str, Path],
    actions: List[ResponseAction],
    audit_log: List[AuditEntry],
) -> None:
    """Persist response actions and audit entries to a single JSONL file."""
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    with target.open("w", encoding="utf-8") as fh:
        for action in actions:
            record = {"record_type": "action", **_action_to_dict(action)}
            fh.write(json.dumps(record, sort_keys=True) + "\n")
        for entry in audit_log:
            record = {"record_type": "audit", **_audit_to_dict(entry)}
            fh.write(json.dumps(record, sort_keys=True) + "\n")


def load_jsonl(path: Union[str, Path]) -> Tuple[List[ResponseAction], List[AuditEntry]]:
    """Load response actions and audit entries from a JSONL persistence file."""
    target = Path(path)
    if not target.exists():
        return [], []
    actions: List[ResponseAction] = []
    audit_log: List[AuditEntry] = []
    with target.open("r", encoding="utf-8") as fh:
        for line_no, raw in enumerate(fh, start=1):
            stripped = raw.strip()
            if not stripped:
                continue
            data = json.loads(stripped)
            rtype = data.get("record_type")
            if rtype == "action":
                actions.append(_dict_to_action(data))
            elif rtype == "audit":
                audit_log.append(_dict_to_audit(data))
            else:
                raise ValueError(f"Unknown record_type {rtype!r} at line {line_no}")
    return actions, audit_log


def save_sqlite(
    path: Union[str, Path],
    actions: List[ResponseAction],
    audit_log: List[AuditEntry],
) -> None:
    """Persist response actions and audit entries into a SQLite database."""
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    with closing(sqlite3.connect(str(target))) as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS response_actions (
                action_id TEXT PRIMARY KEY,
                incident_id TEXT NOT NULL,
                action_type TEXT NOT NULL,
                target TEXT NOT NULL,
                justification TEXT NOT NULL,
                status TEXT NOT NULL,
                approver TEXT,
                decided_at TEXT,
                payload_json TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS audit_entries (
                seq INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                actor TEXT NOT NULL,
                event TEXT NOT NULL,
                action_id TEXT,
                incident_id TEXT NOT NULL,
                details_json TEXT NOT NULL,
                payload_json TEXT NOT NULL
            )
            """
        )
        conn.execute("DELETE FROM response_actions")
        conn.execute("DELETE FROM audit_entries")
        for action in actions:
            payload = _action_to_dict(action)
            conn.execute(
                """
                INSERT INTO response_actions (
                    action_id, incident_id, action_type, target,
                    justification, status, approver, decided_at, payload_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    action.action_id,
                    action.incident_id,
                    action.action_type,
                    action.target,
                    action.justification,
                    action.status,
                    action.approver,
                    action.decided_at,
                    json.dumps(payload, sort_keys=True),
                ),
            )
        for entry in audit_log:
            payload = _audit_to_dict(entry)
            conn.execute(
                """
                INSERT INTO audit_entries (
                    timestamp, actor, event, action_id, incident_id,
                    details_json, payload_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    entry.timestamp,
                    entry.actor,
                    entry.event,
                    entry.action_id,
                    entry.incident_id,
                    json.dumps(entry.details, sort_keys=True),
                    json.dumps(payload, sort_keys=True),
                ),
            )
        conn.commit()


def load_sqlite(path: Union[str, Path]) -> Tuple[List[ResponseAction], List[AuditEntry]]:
    """Load response actions and audit entries from a SQLite database."""
    target = Path(path)
    if not target.exists():
        return [], []
    with closing(sqlite3.connect(str(target))) as conn:
        action_rows = conn.execute(
            "SELECT payload_json FROM response_actions ORDER BY action_id ASC"
        ).fetchall()
        audit_rows = conn.execute(
            "SELECT payload_json FROM audit_entries ORDER BY seq ASC"
        ).fetchall()
    actions = [_dict_to_action(json.loads(row[0])) for row in action_rows]
    audit_log = [_dict_to_audit(json.loads(row[0])) for row in audit_rows]
    return actions, audit_log

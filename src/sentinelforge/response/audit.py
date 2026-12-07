"""Cryptographic SHA-256 hash chaining and tamper detection for AuditEntry logs."""
from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
from typing import List, Optional
from ..models import AuditEntry
from .store import load_jsonl, load_sqlite

GENESIS_HASH = "0" * 64


@dataclass(frozen=True)
class AuditVerificationResult:
    valid: bool
    entries_checked: int
    broken_index: Optional[int]
    reason: str
    head_hash: Optional[str] = None

    def to_dict(self) -> dict[str, object]:
        return {
            "valid": self.valid,
            "entries_checked": self.entries_checked,
            "broken_index": self.broken_index,
            "reason": self.reason,
            "head_hash": self.head_hash,
        }


def compute_entry_hash(entry: AuditEntry, prev_hash: str) -> str:
    """Compute canonical SHA-256 digest linking an AuditEntry to its predecessor."""
    canonical = json.dumps(
        {
            "prev_hash": prev_hash,
            "timestamp": entry.timestamp,
            "actor": entry.actor,
            "event": entry.event,
            "action_id": entry.action_id,
            "incident_id": entry.incident_id,
            "details": entry.details,
        },
        sort_keys=True,
        separators=(",", ":"),
        default=str,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def append_chained_entry(audit_log: List[AuditEntry], entry: AuditEntry) -> AuditEntry:
    """Link an AuditEntry to the current chain head and append it to audit_log."""
    prev_hash = audit_log[-1].entry_hash if audit_log and audit_log[-1].entry_hash else GENESIS_HASH
    entry.prev_hash = prev_hash
    entry.entry_hash = compute_entry_hash(entry, prev_hash)
    audit_log.append(entry)
    return entry


def verify_audit_chain(audit_log: List[AuditEntry]) -> AuditVerificationResult:
    """Verify the SHA-256 hash chain across all AuditEntry records."""
    if not audit_log:
        return AuditVerificationResult(
            valid=True,
            entries_checked=0,
            broken_index=None,
            reason="Audit log is empty (no records to verify).",
            head_hash=GENESIS_HASH,
        )

    expected_prev = GENESIS_HASH
    for idx, entry in enumerate(audit_log):
        if entry.prev_hash != expected_prev:
            return AuditVerificationResult(
                valid=False,
                entries_checked=idx + 1,
                broken_index=idx,
                reason=(
                    f"prev_hash mismatch at index {idx}: "
                    f"expected {expected_prev}, got {entry.prev_hash!r}"
                ),
                head_hash=audit_log[idx - 1].entry_hash if idx > 0 else None,
            )
        expected_hash = compute_entry_hash(entry, expected_prev)
        if entry.entry_hash != expected_hash:
            return AuditVerificationResult(
                valid=False,
                entries_checked=idx + 1,
                broken_index=idx,
                reason=(
                    f"entry_hash mismatch at index {idx} (event={entry.event}): "
                    f"expected {expected_hash}, got {entry.entry_hash!r}"
                ),
                head_hash=audit_log[idx - 1].entry_hash if idx > 0 else None,
            )
        expected_prev = expected_hash

    return AuditVerificationResult(
        valid=True,
        entries_checked=len(audit_log),
        broken_index=None,
        reason="SHA-256 audit hash chain verified.",
        head_hash=expected_prev,
    )


def verify_audit_file(path: str, backend: str = "auto") -> AuditVerificationResult:
    """Load a persisted JSONL or SQLite ResponseGate file and verify its audit chain."""
    resolved = backend
    if resolved == "auto":
        suffix = Path(path).suffix.lower()
        resolved = "sqlite" if suffix in {".db", ".sqlite", ".sqlite3"} else "jsonl"
    if resolved not in {"jsonl", "sqlite"}:
        raise ValueError(f"Unsupported audit persistence backend: {resolved!r}")
    _, audit_log = load_sqlite(path) if resolved == "sqlite" else load_jsonl(path)
    return verify_audit_chain(audit_log)

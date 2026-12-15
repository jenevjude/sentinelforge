# SentinelForge Security Model & Defensive Scope

## Core Safety Invariants

SentinelForge is built strictly for **defensive SOC triage, incident fusion, and containment readiness**. Every containment path enforces explicit human accountability:

1. **No Unapproved Automated Execution:**
   `ResponseGate` queues proposed actions (`block_ip`, `disable_user`, `isolate_host`, `revoke_iam`) in `PENDING` state. Direct execution attempts on unapproved or rejected actions raise a blocking error and append a violation/denial audit record.
2. **Dual-Control Enforcement for High-Impact Actions:**
   High-blast-radius actions such as `revoke_iam` require `approvals_required = 2` from **two distinct approvers** (`approved_by` uniqueness check) before entering `APPROVED` status and becoming eligible for dispatch.
3. **Dry-Run by Default & Explicit Rollback Contracts:**
   Containment adapters (`FirewallAdapter`, `IAMAdapter`, `EDRAdapter`) operate in `dry_run=True` mode by default and pair every `ResponseAction` with concrete rollback metadata (`rollback_available`, `rollback_command`) and reversible execution tracking (`rolled_back`).
4. **What-If Containment Impact Preview:**
   Before approval, `src/sentinelforge/response/impact.py` summarizes affected hosts, accounts, and operational blast radius so responders can weigh service impact alongside containment urgency.

---

## Tamper-Evident Forensic Audit Trail

Every state transition (`PROPOSED`, `APPROVED`, `REJECTED`, `EXECUTED`, `ROLLED_BACK`, `BLOCKED`) inside `ResponseGate` is recorded as an `AuditEntry` protected by a sequential SHA-256 hash chain (`src/sentinelforge/response/audit.py`):

- Each entry links `prev_hash` (genesis sentinel `"0" * 64` for index `0`) and deterministic payload fields into `entry_hash`.
- Persisted stores (`store.py` JSONL and SQLite backends) preserve the exact hash links across restarts.
- Running `python -m src.sentinelforge.cli --verify-audit <path>` recomputes the full chain from entry `0` to `head_hash`, exiting non-zero and pinpointing the first broken or tampered index if any field or hash was altered.

---

## Telemetry & Output Hardening

- **Malformed Input Resilience:**
  - `loader.py` and `validator.py` sanitize non-dict `details` payloads, non-string timestamps, and missing entity identifiers without crashing correlation or deduplication pipelines (continuously verified by `tests/test_phase6_fuzz.py`).
  - Strict validation mode (`--strict`) rejects schema violations early with structured `ValidationDiagnostic` line/field locations.
- **HTML Dashboard XSS Protection:**
  - `src/sentinelforge/reporter/dashboard.py` passes every dynamic incident attribute, host name, actor ID, IOC, and action summary through `html.escape(..., quote=True)` and embeds zero external JavaScript URLs (`<script src=...>`).
- **SIEM Delimiter Escaping:**
  - `src/sentinelforge/reporter/siem.py` escapes CEF header pipes (`|`) and extension equals/newlines (`=`, `\n`, `\r`) to prevent log injection in downstream syslog/SIEM collectors.
- **SOAR Webhook Integrity:**
  - `src/sentinelforge/reporter/soar.py` attaches an HMAC-SHA256 signature (`X-SentinelForge-Signature` metadata) for webhook authenticity verification when configured with a shared signing secret.

---

## Defensive-Only Boundary

SentinelForge processes **defensive detection telemetry** (EDR alerts, identity logs, cloud audit trails, SIEM findings, and STIX 2.1 threat indicators). It intentionally excludes offensive scanning, exploitation, credential brute-forcing, or autonomous destructive action modules.

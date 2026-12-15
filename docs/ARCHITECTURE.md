# SentinelForge Architecture

SentinelForge is a **zero-dependency, Python 3.13 standard-library-only** cyber fusion, incident correlation, and human-in-the-loop defensive response platform. It normalizes heterogeneous telemetry into canonical `SecuritySignal` records, fuses multi-stage attacker activity into `Incident` cases, computes business-context risk scores and SLA deadlines, generates analyst-ready briefings and evidence tables, and stages reversible containment actions behind a dual-control, tamper-evident `ResponseGate`.

---

## End-to-End Fusion Pipeline

```mermaid
flowchart TD
    A["Telemetry Sources (JSON, JSONL, STIX 2.1)"] --> B["Ingestor (loader, validator, aliases, dedup, inventory)"]
    B --> C["Correlation Engine (inverted buckets, decay weights, Union-Find)"]
    C --> D["Lateral & Kill-Chain Analysis (lateral, tactics, suppression)"]
    D --> E["Risk Scoring & Policy (EPSS/KEV, data class, confidence, SLA, TOML)"]
    E --> F["SOC Copilot (executive brief, checklists, IOCs, evidence, playbooks)"]
    F --> G["ResponseGate (dual-control, impact preview, adapters, rollback)"]
    G --> H["Forensic Persistence (JSONL / SQLite + SHA-256 audit hash chain)"]
    E --> I["Exports (Markdown, JSON, HTML Dashboard, SARIF, CEF, OCSF, SOAR)"]
    G --> I
```

---

## Package & Module Design

### 1. Canonical Models (`src/sentinelforge/models.py`)
- **`SecuritySignal`**: Immutable-style telemetry dataclass (`signal_id`, `source`, `timestamp`, `entity_type`, `entity_id`, `host`, `event_type`, `severity`, `mitre_technique`, `details`), exposing `actor_key` and `source_ip` helpers resilient to non-string/missing metadata.
- **`Incident`**: Correlated case record tracking `incident_id`, `priority` (`P1`–`P4`), `risk_score`, `confidence_score`, `status`, `primary_entities`, `affected_hosts`, `mitre_techniques`, `tactic_progression`, `evidence_chains`, `sla_target_hours`, and `risk_trend`.
- **`ResponseAction` & `AuditEntry`**: Action lifecycle records tracking approval state, dual-control (`approvals_required`, `approved_by`), dry-run/rollback metadata (`dry_run`, `rollback_available`, `rollback_command`, `rolled_back`), and hash-chained audit entries (`prev_hash`, `entry_hash`).

### 2. Ingestion & Normalization (`src/sentinelforge/ingestor/`)
- **`loader.py`**: Streams JSON arrays and JSONL/NDJSON files chronologically (`stream_signals`, `load_signals`), preserving diagnostics cleanly for non-strict vs strict modes.
- **`validator.py`**: Structured schema validation emitting `ValidationDiagnostic` and `SignalValidationError` (`validate_signal_record`) on missing fields, bad severities, or invalid timestamps.
- **`stix.py`**: Maps STIX 2.1 `bundle` JSON payloads into canonical `SecuritySignal` records.
- **`aliases.py` & `dedup.py` & `inventory.py`**: Canonicalizes identity aliases (SAM account, email, AWS IAM ARN), deduplicates burst alerts within configurable cooldown windows, and loads JSON/YAML asset criticality & data-classification inventories.

### 3. Correlation & Graph Engine (`src/sentinelforge/correlation/`)
- **`engine.py`**:
  - Parses ISO-8601 timestamps into UTC epoch hours (`_parse_ts`), returning `None` safely on malformed values.
  - Connects signals via inverted entity buckets (`actor_key`, `host`, `source_ip`) bounded by a configurable time window (`window_hours`, default `48.0`), evaluating exponential decay edge weights (`compute_edge_weight`) and fusing components with path-compressed Union-Find (`_connected_components`).
  - Supports multi-day slow-and-low sliding windows (`correlate_sliding_window`) and late-arriving signal merges (`merge_late_signals`).
- **`lateral.py` & `tactics.py`**: Extracts source-IP-to-host lateral pivots and orders MITRE ATT&CK kill-chain progression.
- **`suppression.py` & `graph_export.py`**: Evaluates scheduled maintenance windows with rule expiry auditing and exports Mermaid / Graphviz DOT attack graphs.
- **`batch.py` & `benchmark.py`**:
  - `correlate_batch`: Processes multiple independent case files and outputs `ActorCrossCaseSummary` records for actors observed across `>= 2` cases (`--batch-signals`).
  - `run_correlation_benchmark`: Generates synthetic signals and verifies 10,000-signal correlation completes within the `< 2.0s` gate.

### 4. Risk Scoring, Policy & SLA (`src/sentinelforge/scoring/`)
- **`risk.py`**: Computes `0–100` incident risk combining peak severity, asset criticality, multi-technique breadth, vulnerability EPSS/KEV enrichment, data-classification multipliers (`PII`/`PCI`/`SECRET`), and multi-source corroboration `confidence_score`.
- **`sla.py` & `trends.py` & `policy.py`**: Enforces response SLA countdowns (`P1` 1h, `P2` 4h, `P3` 24h, `P4` 72h), tracks risk escalation deltas across updates, and loads custom TOML policy overrides via stdlib `tomllib`.

### 5. SOC Copilot & Evidence (`src/sentinelforge/copilot/`)
- **`brief.py` & `checklists.py` & `evidence.py`**: Produces concise executive summaries, MITRE ATT&CK investigation checklists, and row-level evidence tables citing `signal_id` and raw telemetry attributes.
- **`iocs.py` & `playbooks.py` & `feedback.py`**: Extracts deduplicated IOCs (IPs, SHA-256/MD5 hashes, domains, IAM ARNs), renders stage-triggered containment playbooks, and logs analyst verdict precision to JSONL.

### 6. Human-Gated Response & Forensics (`src/sentinelforge/response/`)
- **`gate.py`**: Guarantees **no containment action executes automatically**. Actions require explicit human approval, enforce distinct second-person approval when `approvals_required == 2` (e.g., `revoke_iam`), and capture pre-execution impact previews (`impact.py`).
- **`adapters.py` & `rollback.py`**: Pluggable `FirewallAdapter`, `IAMAdapter`, and `EDRAdapter` (dry-run by default) with tracked rollback commands and reversal workflows.
- **`escalation.py`, `store.py`, `audit.py`**: Emits SLA breach alerts for stale unapproved P1 actions, persists queue/audit state to JSONL or SQLite (`sqlite3` with `contextlib.closing`), and maintains a SHA-256 hash chain verifiable via `--verify-audit`.

### 7. Reporting, SIEM & SOAR (`src/sentinelforge/reporter/`)
- **`report.py`**: Generates structured Markdown and JSON incident reports embedding executive briefs, IOCs, evidence citations, and response audit trails.
- **`dashboard.py`**: Exports a self-contained HTML case-management dashboard (`--format html`) with zero external JS dependencies and strict `html.escape` XSS sanitization.
- **`siem.py` & `soar.py`**: Formats findings as SARIF 2.1.0, escaped CEF, OCSF v1.1.0 Detection Finding JSON, SOAR JSON-RPC 2.0 batches, and HMAC-SHA256 signed webhook payloads.

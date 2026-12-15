# SentinelForge Deployment & Operations Guide

## Runtime Requirements

- **Python:** Python `3.13` (zero external third-party packages required; runs solely on the Python standard library).
- **OS Compatibility:** Cross-platform (Windows, Linux, macOS). SQLite persistence uses explicit `contextlib.closing` resource cleanup for clean Windows file-handle release.
- **Repository Check:** Verify syntax, AST cleanliness, and tests directly with stdlib tooling:
  ```bash
  python scripts/lint_check.py
  python -m unittest discover -s tests -t . -v
  ```

---

## CLI Operations Reference

Invoke the CLI via `python -m src.sentinelforge.cli` (or `py -m src.sentinelforge.cli` on Windows):

### 1. Single-Case Correlation & Reporting
```bash
# Default Markdown report to stdout
python -m src.sentinelforge.cli --signals data/signals/sample_signals.json

# JSON report with asset inventory criticality, strict validation, and dedup cooldown
python -m src.sentinelforge.cli \
  --signals data/signals/sample_signals.json \
  --assets path/to/assets.yaml \
  --strict \
  --dedup-cooldown 60 \
  --window-hours 48 \
  --min-severity MEDIUM \
  --format json \
  --output incident_report.json
```

### 2. Multi-Case Batch Correlation (`--batch-signals`)
Correlate multiple JSON/JSONL signal files in one run and surface actors active across `>= 2` cases:
```bash
python -m src.sentinelforge.cli \
  --batch-signals case_alpha.json case_beta.jsonl case_gamma.json \
  --format markdown \
  --output batch_report.md

# Machine-readable JSON output
python -m src.sentinelforge.cli \
  --batch-signals case_alpha.json case_beta.jsonl case_gamma.json \
  --format json \
  --output batch_report.json
```

### 3. Self-Contained HTML Dashboard Export
```bash
python -m src.sentinelforge.cli \
  --signals data/signals/sample_signals.json \
  --format html \
  --output dashboard.html
```
The generated `dashboard.html` bundles all CSS and vanilla JavaScript inline (zero CDN or external script dependencies) and supports priority/status/text filtering plus analyst checklist tracking offline.

### 4. SIEM & SOAR Interoperability Exports
```bash
# SARIF 2.1.0 (for code/security finding ingestion)
python -m src.sentinelforge.cli --signals data/signals/sample_signals.json --format sarif --output findings.sarif.json

# Common Event Format (CEF)
python -m src.sentinelforge.cli --signals data/signals/sample_signals.json --format cef --output findings.cef

# Open Cybersecurity Schema Framework (OCSF v1.1.0 Detection Finding)
python -m src.sentinelforge.cli --signals data/signals/sample_signals.json --format ocsf --output findings.ocsf.json

# SOAR JSON-RPC 2.0 batch alongside a primary Markdown report
python -m src.sentinelforge.cli \
  --signals data/signals/sample_signals.json \
  --format markdown \
  --output report.md \
  --soar-output soar_batch.json
```
Supported `--format` values: `markdown`, `json`, `jsonrpc`, `webhook`, `sarif`, `cef`, `ocsf`, `html`.

### 5. Persistent Response Gate & Audit Chain Verification
```bash
# Persist queued actions and SHA-256 hash-chained audit log to SQLite (or .jsonl)
python -m src.sentinelforge.cli \
  --signals data/signals/sample_signals.json \
  --save-gate state/response_gate.db

# Independently verify audit chain integrity (returns exit code 0 if VALID, 1 if tampered)
python -m src.sentinelforge.cli --verify-audit state/response_gate.db
```

---

## CI/CD Pipeline (`.github/workflows/ci.yml`)

Every push and pull request targeting `main` executes the following automated verification stages on `ubuntu-latest` with Python `3.13`:
1. **Static & AST Lint Gate:** `python scripts/lint_check.py` (tab checks, `ast.parse` syntax check, wildcard-import rejection, bare-except rejection across `src/`, `tests/`, and `scripts/`).
2. **Bytecode Compilation:** `python -m compileall -q src tests scripts`.
3. **Full Test & Benchmark Suite:** `python -m unittest discover -s tests -t . -v` (includes functional, 10k-signal `<2s` performance benchmark, fuzz, and property tests).
4. **CLI Smoke Verification:** Runs sample correlation (`--format sarif`), gate persistence (`--save-gate`), and tamper verification (`--verify-audit`).

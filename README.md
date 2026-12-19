# SentinelForge — Autonomous Cyber Fusion & Response Platform

> Unified security operations platform correlating EDR, cloud, identity, and vulnerability signals into MITRE ATT&CK-mapped incidents with evidence-cited copilot guidance and approval-gated response.

---

## Overview

Modern SOC teams drown in disconnected alerts across EDR, CloudTrail/CSPM, Identity Providers (Okta/Entra), and vulnerability scanners. **SentinelForge** fuses multi-source signals into unified incidents, calculates business risk, generates evidence-grounded investigation timelines, and enforces human-in-the-loop approval before any containment action runs.

### Key Capabilities (Version 1)
- **Multi-Source Signal Ingestion:** Normalizes EDR, cloud IAM/storage, identity session, and vulnerability signals chronologically.
- **Entity-Graph Correlation:** Clusters related signals across shared actors and endpoints within a configurable time window while filtering benign `INFO` noise.
- **MITRE ATT&CK Mapping & Risk Scoring:** Aggregates ATT&CK techniques and computes bounded `0–100` business risk scores (`P1`–`P4`) using signal severity, cross-source breadth, and asset criticality.
- **Evidence-Cited Investigation Copilot:** Reconstructs chronological attack chains with explicit `[ref:signal_id]` citations and concrete analyst next steps.
- **Approval-Gated Response & Forensic Audit Trail:** Queues containment actions (`isolate_host`, `disable_session`, `revoke_iam_policy`), blocks unapproved execution, and records every proposal, approval, rejection, and execution in an audit log.

---

## Architecture

```mermaid
flowchart LR
    A[EDR / Cloud / IdP / Vuln Signals] --> B[Signal Ingestor & Normalizer]
    B --> C[Entity-Host Correlation Engine]
    C --> D[MITRE ATT&CK & Risk Scorer]
    D --> E[Evidence-Cited Copilot Advisor]
    D --> F[Approval-Gated Response Queue]
    F -->|Human Approval| G[Containment Executor]
    F --> H[Forensic Audit Trail]
    E --> I[Markdown / JSON Incident Report]
```

---

## Directory Layout

```text
sentinelforge/
├── data/
│   └── signals/
│       ├── sample_signals.json      # Multi-stage intrusion scenario + benign baseline
│       ├── multicloud_intrusion.json # Entra ID, Okta, GCP Audit & EDR attack campaign
│       ├── ransomware_multistage.json # Phishing-to-impact multi-stage ransomware fixture
│       └── apt_supply_chain.json    # CI/CD OIDC token abuse & APT supply-chain campaign
├── src/
│   └── sentinelforge/
│       ├── __init__.py
│       ├── models.py                # SecuritySignal, Incident, ResponseAction, AuditEntry
│       ├── ingestor/
│       │   ├── loader.py            # JSON array & JSONL/NDJSON streaming signal loader
│       │   ├── normalizers.py       # Azure/Entra, GCP Audit, Okta & EDR auto-normalizers
│       │   ├── validator.py         # Strict schema validation & structured diagnostics
│       │   ├── stix.py              # STIX 2.1 indicator bundle normalizer
│       │   ├── aliases.py           # Email / SAMAccountName / IAM ARN alias resolver
│       │   ├── dedup.py             # Cooldown-window alert deduplication
│       │   └── inventory.py         # JSON/YAML host & bucket criticality loader
│       ├── correlation/
│       │   ├── engine.py            # Weighted decay graph, sliding-window & case merge
│       │   ├── lateral.py           # Source-IP to destination-host lateral movement hops
│       │   ├── suppression.py       # Maintenance-window rules & expiry auditing
│       │   ├── batch.py             # Multi-case batch correlation & cross-case actor tracking
│       │   └── benchmark.py         # Synthetic 10k-signal <2s correlation benchmark
│       ├── scoring/
│       │   ├── risk.py              # Risk scoring, EPSS/KEV, data-class & confidence
│       │   ├── policy.py            # Custom TOML/JSON scoring policy loader
│       │   ├── sla.py               # Priority-tier SLA countdown timers
│       │   └── trends.py            # Historical incident risk snapshot tracker
│       ├── copilot/
│       │   ├── advisor.py           # Attack-chain, ATT&CK checklists & evidence tables
│       │   ├── executive.py         # Natural-language executive incident brief generator
│       │   ├── feedback.py          # Analyst TP/BP/FP feedback tracking & JSONL store
│       │   ├── ioc.py               # Automated IP/hash/domain/ARN IOC extraction
│       │   ├── playbooks.py         # Kill-chain stage Markdown playbook templates
│       │   └── tactics.py           # MITRE ATT&CK kill-chain tactic progression
│       ├── response/
│       │   ├── adapters.py          # Pluggable EDR, IdP, Cloud IAM & Firewall adapter stubs
│       │   ├── audit.py             # SHA-256 hash chaining & tamper-detection verifier
│       │   ├── escalation.py        # P1 unapproved-action SLA escalation alerts
│       │   ├── gate.py              # Dual-control approval gate & adapter-routed executor
│       │   ├── impact.py            # What-if containment blast-radius & rollback preview
│       │   ├── queue_ops.py         # Persisted queue status, approve, execute & rollback helpers
│       │   ├── rollback.py          # Dry-run simulator & structured rollback plans
│       │   └── store.py             # JSONL & SQLite persistence for queue and audit log
│       ├── hunting/
│       │   ├── models.py            # HuntRule, HuntMatch, and HuntSummary models
│       │   ├── engine.py            # Regex/substring hunt evaluator & IOC watchlist sweep
│       │   └── catalog.py           # Built-in SOC hunt rules & JSON/TOML pack loader
│       ├── compliance/
│       │   ├── controls.py          # ATT&CK tactic mapper for NIST 800-53, CIS v8 & SOC 2
│       │   └── reporting.py         # Framework posture summary & audit exporters
│       ├── analytics/
│       │   ├── timeline.py          # Chronological T+ timeline & formula-safe CSV export
│       │   ├── baseline.py          # Entity hourly z-score burst anomaly detector
│       │   └── metrics.py           # Operational SOC KPI & noise-reduction calculator
│       ├── reporter/
│       │   ├── dashboard.py         # Zero-dependency interactive HTML case-management dashboard
│       │   ├── report.py            # Markdown & JSON report exporters
│       │   ├── graph_export.py      # Mermaid & Graphviz DOT incident graph exporters
│       │   ├── siem.py              # SARIF 2.1.0, CEF & OCSF v1.1.0 SIEM exporters
│       │   └── soar.py              # JSON-RPC 2.0 & HMAC-signed SOAR webhook exporters
│       └── cli.py                   # CLI entrypoint
├── .github/
│   └── workflows/
│       └── ci.yml                   # GitHub Actions CI (lint, compileall, unittest, smoke)
├── docs/
│   ├── ARCHITECTURE.md              # Pipeline, module architecture, and Mermaid overview
│   ├── DEPLOYMENT.md                # Zero-dependency runtime, CLI operations, and CI setup
│   ├── HUNTING_AND_COMPLIANCE.md    # Threat hunting rules, NIST/CIS/SOC2 & SOC analytics
│   ├── NORMALIZERS.md               # Multi-cloud/EDR normalizers, ATT&CK & CLI gate guide
│   └── SECURITY.md                  # Dual-control invariants, audit chain, and defensive scope
├── scripts/
│   └── lint_check.py                # Zero-dependency AST, compile, and style checker
├── tests/
│   ├── __init__.py
│   ├── test_sentinelforge.py        # End-to-end unit & integration test suite
│   ├── test_phase1_ingestion.py     # Ingestion, validation, STIX, aliases, dedup, CLI tests
│   ├── test_phase2_correlation.py   # Weighted graph, lateral, tactics, suppression, DOT/Mermaid
│   ├── test_phase3_risk.py          # EPSS/KEV, classification, SLA, trends, policy, confidence
│   ├── test_phase4_copilot.py       # ATT&CK checklists, evidence tables, playbooks & impact preview
│   ├── test_phase5_response.py      # Persistence, dual-control, rollback, adapters, audit & SOAR tests
│   ├── test_phase6_observability.py # SARIF, CEF, OCSF, HTML dashboard, CLI & lint tests
│   ├── test_phase6_benchmark.py     # Synthetic 10k-signal <2s correlation benchmark gate
│   ├── test_phase6_fuzz.py          # Fuzzing & property tests for malformed timestamps and missing entity keys
│   ├── test_phase6_batch.py         # Multi-case batch correlation & cross-case actor tracking
│   ├── test_phase7_normalizers.py   # Azure, GCP, Okta, EDR normalizers & CLI alias tests
│   ├── test_phase7_playbooks.py     # Expanded ATT&CK tactics, checklists & ransomware playbooks
│   ├── test_phase7_response_cli.py  # End-to-end CLI ResponseGate lifecycle tests
│   ├── test_phase7_fuzz_multicloud.py # Multi-cloud normalizer fuzz & correlation property tests
│   ├── test_phase8_hunting.py       # Hunt rule engine, TOML catalog & IOC sweep tests
│   ├── test_phase8_compliance.py    # NIST 800-53, CIS v8 & SOC 2 control mapping tests
│   ├── test_phase8_analytics.py     # Timeline CSV, hourly z-score baseline & SOC metrics tests
│   └── test_phase8_fuzz_hunt_analytics.py # Fuzz & property tests for hunting, compliance & analytics
├── .gitignore
├── README.md
└── ROADMAP.md                       # 54-milestone upgrade plan (54/54 completed)
```

---

## Quickstart

Requires **Python 3.13+** (uses standard library only—no external packages needed).

```bash
git clone https://github.com/jenevjude/sentinelforge.git
cd sentinelforge

# Generate a Markdown cyber fusion report
py -m src.sentinelforge.cli --signals data/signals/sample_signals.json

# Export structured JSON with strict validation, persist the approval gate, and verify audit integrity
py -m src.sentinelforge.cli --signals data/signals/sample_signals.json --strict --min-severity MEDIUM --window-hours 48 --format json --output incident_report.json --save-gate gate_state.jsonl
py -m src.sentinelforge.cli --verify-audit gate_state.jsonl

# Export SIEM interoperability findings (SARIF 2.1.0, CEF, or OCSF v1.1.0)
py -m src.sentinelforge.cli --signals data/signals/sample_signals.json --format ocsf --output findings.ocsf.json

# Export a self-contained interactive HTML case-management dashboard
py -m src.sentinelforge.cli --signals data/signals/sample_signals.json --format html --output dashboard.html

# Correlate multiple case files and track actors across cases
py -m src.sentinelforge.cli --batch-signals case_a.json case_b.jsonl --format markdown --output batch_report.md

# Auto-normalize mixed Entra ID, Okta, GCP Audit & EDR telemetry, then inspect/approve response actions
py -m src.sentinelforge.cli --signals data/signals/multicloud_intrusion.json --vendor-format auto
py -m src.sentinelforge.cli --gate-store gate_state.jsonl --gate-status

# Run threat hunting, NIST/CIS/SOC2 compliance mapping, formula-safe timeline CSV, and SOC metrics
py -m src.sentinelforge.cli --signals data/signals/apt_supply_chain.json --hunt --format markdown
py -m src.sentinelforge.cli --signals data/signals/apt_supply_chain.json --compliance-report --format json --output compliance.json
py -m src.sentinelforge.cli --signals data/signals/apt_supply_chain.json --timeline-csv --output timeline.csv
py -m src.sentinelforge.cli --signals data/signals/apt_supply_chain.json --metrics --format markdown
```

---

## Example Demo Output

Running on `data/signals/sample_signals.json` correlates an anomalous login (`sig-edr-001`), an Okta session anomaly (`sig-identity-001`), an unpatched Outlook CVE (`sig-vuln-001`), an LSASS credential-dumping attempt (`sig-edr-002`), an AWS IAM `AdministratorAccess` escalation (`sig-cloud-001`), and mass S3 object reads (`sig-cloud-002`) into **`INC-0001 [P1]`** while ignoring Alice/Bob benign baseline noise:

- **Pending Approval Queue:** `isolate_host -> WORKSTATION-42`, `disable_session -> user:alice`, `revoke_iam_policy -> user:alice`
- **Safety Guarantee:** Attempting to execute any action without analyst approval raises `PermissionError`.

---

## Testing & Lint

```bash
py scripts/lint_check.py
py -m unittest discover -s tests -t . -v
```

---

## Documentation

- [System Architecture](docs/ARCHITECTURE.md)
- [Deployment & CLI Operations](docs/DEPLOYMENT.md)
- [Threat Hunting, Compliance & SOC Analytics](docs/HUNTING_AND_COMPLIANCE.md)
- [Multi-Cloud Normalizers & ATT&CK Guide](docs/NORMALIZERS.md)
- [Security Model & Defensive Scope](docs/SECURITY.md)

---

## Defensive Scope

SentinelForge is built strictly for defensive SOC triage, alert correlation, investigation support, and approval-gated containment workflows using synthetic/controlled telemetry.

---

## Roadmap

See [ROADMAP.md](ROADMAP.md) for all 54 completed milestones across 8 phases.

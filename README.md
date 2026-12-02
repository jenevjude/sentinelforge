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
│       └── sample_signals.json      # Multi-stage intrusion scenario + benign baseline
├── src/
│   └── sentinelforge/
│       ├── __init__.py
│       ├── models.py                # SecuritySignal, Incident, ResponseAction, AuditEntry
│       ├── ingestor/loader.py       # Multi-source JSON signal loader & normalizer
│       ├── correlation/engine.py    # Connected-components entity/host correlation
│       ├── scoring/risk.py          # Business risk scoring & P1-P4 prioritization
│       ├── copilot/advisor.py       # Attack-chain reconstruction & analyst steps
│       ├── response/gate.py         # Human approval gate & audit logger
│       ├── reporter/report.py       # Markdown & JSON report exporters
│       └── cli.py                   # CLI entrypoint
├── tests/
│   ├── __init__.py
│   └── test_sentinelforge.py        # End-to-end unit & integration test suite
├── .gitignore
├── README.md
└── ROADMAP.md                       # 42-milestone upgrade backlog
```

---

## Quickstart

Requires **Python 3.13+** (uses standard library only—no external packages needed).

```bash
git clone https://github.com/jenevjude/sentinelforge.git
cd sentinelforge

# Generate a Markdown cyber fusion report
py -m src.sentinelforge.cli --signals data/signals/sample_signals.json

# Export structured JSON
py -m src.sentinelforge.cli --signals data/signals/sample_signals.json --format json --output incident_report.json
```

---

## Example Demo Output

Running on `data/signals/sample_signals.json` correlates an anomalous login (`sig-edr-001`), an Okta session anomaly (`sig-identity-001`), an unpatched Outlook CVE (`sig-vuln-001`), an LSASS credential-dumping attempt (`sig-edr-002`), an AWS IAM `AdministratorAccess` escalation (`sig-cloud-001`), and mass S3 object reads (`sig-cloud-002`) into **`INC-0001 [P1]`** while ignoring Alice/Bob benign baseline noise:

- **Pending Approval Queue:** `isolate_host -> WORKSTATION-42`, `disable_session -> user:alice`, `revoke_iam_policy -> user:alice`
- **Safety Guarantee:** Attempting to execute any action without analyst approval raises `PermissionError`.

---

## Testing

```bash
py -m unittest discover -s tests -v
```

---

## Defensive Scope

SentinelForge is built strictly for defensive SOC triage, alert correlation, investigation support, and approval-gated containment workflows using synthetic/controlled telemetry.

---

## Roadmap

See [ROADMAP.md](ROADMAP.md) for the 42-milestone incremental upgrade plan across 6 phases.

# SentinelForge Threat Hunting, Compliance Mapping & SOC Analytics

Phase 8 adds proactive threat hunting, regulatory framework mapping, behavioral volume baselines, and operational SOC KPI tracking using Python 3.13 standard library primitives only.

---

## 1. Threat Hunting Engine (`src/sentinelforge/hunting/`)

Evaluate built-in rules (`DEFAULT_HUNT_RULES`) or custom JSON/TOML rule packs (`--hunt-rules`) across telemetry signals without modifying correlation state:

- **`HuntRule` Predicates:** Filter by `sources`, `mitre_techniques` (with parent-technique matching such as `T1059` -> `T1059.001`), `event_types`, case-insensitive substrings (`contains_any`), and compiled-safe regular expressions (`regex_patterns`). Invalid regex syntax is ignored safely rather than crashing the sweep.
- **Explicit IOC Sweep:** `sweep_iocs(signals, watchlist)` scans entity IDs, hosts, and serialized `details` payloads against analyst-supplied IPs, hashes, domains, or ARNs.

```bash
# Built-in SOC hunt catalog
python -m src.sentinelforge.cli --signals data/signals/ransomware_multistage.json --hunt --format markdown

# Custom TOML/JSON rule pack
python -m src.sentinelforge.cli --signals data/signals/sample_signals.json --hunt --hunt-rules rules.toml --format json --output hunt.json
```

---

## 2. Regulatory Compliance Mapping (`src/sentinelforge/compliance/`)

Every correlated `Incident` maps observed ATT&CK tactics to concrete **NIST 800-53 Rev.5**, **CIS Controls v8**, and **SOC 2 Trust Services Criteria (`CC`)** controls alongside SLA breach evaluation (`evaluate_incident_sla`):

| Tactic Stage | NIST 800-53 Rev.5 | CIS Controls v8 | SOC 2 CC |
| :--- | :--- | :--- | :--- |
| Initial Access / Credential Access | `IA-2`, `IA-5` | `CIS-6.3`, `CIS-10.1` | `CC6.1` |
| Execution / Persistence / PrivEsc | `CM-7`, `AC-2`, `AC-6` | `CIS-2.7`, `CIS-5.2`, `CIS-5.4` | `CC6.8`, `CC6.2`, `CC6.3` |
| Defense Evasion / Discovery | `AU-9`, `SI-4` | `CIS-8.2`, `CIS-13.1` | `CC7.2` |
| Lateral / Collection / Exfiltration | `SC-7`, `SC-28` | `CIS-12.2`, `CIS-3.3`, `CIS-13.3` | `CC6.6`, `CC6.7` |
| Impact | `CP-9` | `CIS-11.2` | `CC7.4` |
| Incident Baseline | `IR-4` | — | `CC7.3` |

Generate standalone compliance posture reports via CLI (`--compliance-report`):
```bash
python -m src.sentinelforge.cli --signals data/signals/apt_supply_chain.json --compliance-report --format markdown --output compliance.md
```

---

## 3. Timeline Reconstruction, Behavioral Baselines & SOC Metrics (`src/sentinelforge/analytics/`)

- **Chronological Timeline (`timeline.py`):** Orders signals per incident, annotates `T+` elapsed offsets from first observed signal, and exports formula-safe CSV (`timeline_to_csv` neutralizes leading `=`, `+`, `-`, `@` tokens).
- **Entity Hourly Baselines (`baseline.py`):** Aggregates UTC hourly counts per `actor_key` using `statistics.mean` and `statistics.pstdev` to flag z-score volume bursts (`detect_volume_anomalies`).
- **Operational KPIs (`metrics.py`):** Summarizes raw vs. deduplicated signal reduction (`noise_reduction_pct`), P1–P4 breakdown, mean risk score, approval queue status, and anomalous actors.

```bash
# Formula-safe timeline CSV export
python -m src.sentinelforge.cli --signals data/signals/apt_supply_chain.json --timeline-csv --output timeline.csv

# SOC operational metrics & behavioral anomaly report
python -m src.sentinelforge.cli --signals data/signals/apt_supply_chain.json --metrics --format json --output metrics.json
```

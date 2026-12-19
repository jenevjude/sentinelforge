# SentinelForge — Upgrade Roadmap

42 incremental engineering milestones across 6 phases.

## Phase 1 — Ingestion & Schema Hardening
- [x] 1. Add JSONL streaming signal ingestion for high-volume SOC feeds.
- [x] 2. Add strict signal schema validation with structured error diagnostics.
- [x] 3. Support STIX 2.1 threat-intelligence indicator signal normalization.
- [x] 4. Add configurable entity-alias resolution (email, SAMAccountName, ARN mapping).
- [x] 5. Add deduplication of repeated identical alerts within a configurable cooldown window.
- [x] 6. Add YAML/JSON asset inventory loader for per-host and per-bucket criticality weights.
- [x] 7. Add CLI `--min-severity` and `--window-hours` flags.

## Phase 2 — Correlation & Graph Intelligence
- [x] 8. Upgrade correlation to weighted graph clustering with configurable edge decay.
- [x] 9. Detect lateral-movement chains across source-IP to destination-host pivots.
- [x] 10. Add MITRE ATT&CK tactic progression ordering (Initial Access -> Credential Access -> PrivEsc -> Exfil).
- [x] 11. Support sliding-window correlation across multi-day slow-and-low campaigns.
- [x] 12. Add automated false-positive suppression rules for approved maintenance windows.
- [x] 13. Export incident entity graphs as Mermaid and Graphviz DOT diagrams.
- [x] 14. Add incident merging when late-arriving signals link two open cases.

## Phase 3 — Business Risk & Prioritization
- [x] 15. Incorporate CVE EPSS/KEV boost into host risk scoring.
- [x] 16. Factor data-classification tags (PII/PCI/Secret) into blast-radius multipliers.
- [x] 17. Add SLA countdown timers per priority tier (`P1=15m`, `P2=1h`, `P3=24h`).
- [x] 18. Add historical risk trend tracking across incident snapshots.
- [x] 19. Support custom scoring weights via TOML/JSON policy file.
- [x] 20. Add confidence scoring based on multi-source corroboration count.
- [x] 21. Implement suppression expiry auditing for accepted-risk overrides.

## Phase 4 — Evidence-Grounded Copilot & Playbooks
- [x] 22. Add per-technique analyst investigation checklists mapped to ATT&CK IDs.
- [x] 23. Generate structured evidence tables linking every claim to `signal_id` and raw fields.
- [x] 24. Support Markdown playbook templates triggered by incident kill-chain stage.
- [x] 25. Add "what-if" containment impact preview before analyst approval.
- [x] 26. Add natural-language executive incident brief generator.
- [x] 27. Add analyst feedback tracking (True Positive / Benign Positive / False Positive).
- [x] 28. Support automated IOC extraction (IPs, hashes, domains, ARNs) per incident.

## Phase 5 — Approval Gate & Response Adapters
- [x] 29. Persist `ResponseGate` queue and tamper-evident hash-chained audit log to JSONL/SQLite.
- [x] 30. Add dual-control (two-person approval) requirement for high-impact actions like `revoke_iam_policy`.
- [x] 31. Add dry-run / rollback plan metadata for every proposed response action.
- [x] 32. Implement pluggable response adapter interface (EDR, IdP, Cloud IAM, Firewall stubs).
- [x] 33. Add SLA escalation alerts for unapproved `P1` actions past threshold.
- [x] 34. Add cryptographic SHA-256 hash chaining on `AuditEntry` records with integrity verifier CLI.
- [x] 35. Support JSON-RPC/Webhook export for SOAR integration.

## Phase 6 — CI/CD, Observability & Benchmarks
- [x] 36. Add SARIF/CEF/OCSF export formatters for downstream SIEM interoperability.
- [x] 37. Add HTML interactive case-management dashboard export (zero external JS dependencies).
- [x] 38. Add synthetic 10,000-signal performance benchmark test (`<2s` correlation gate).
- [x] 39. Add property-based / fuzz tests for malformed timestamps and missing entity keys.
- [x] 40. Add GitHub Actions CI workflow running unit tests and lint checks on push.
- [x] 41. Add multi-case batch correlation command with cross-case actor tracking.
- [x] 42. Publish full architecture & deployment documentation under `docs/`.

## Phase 7 — Multi-Cloud Telemetry, ATT&CK Expansion & CLI Response Ops
- [x] 43. Add Azure/Entra ID, GCP Cloud Audit, Okta System Log, and CrowdStrike/Sysmon EDR normalizers (`--vendor-format`).
- [x] 44. Integrate vendor auto-detection and `--aliases` resolution into streaming loader and CLI.
- [x] 45. Expand MITRE ATT&CK tactics, checklists, and playbooks (Execution, Persistence, Defense Evasion, Impact).
- [x] 46. Add synthetic `multicloud_intrusion.json` and `ransomware_multistage.json` campaign fixtures.
- [x] 47. Add persisted `ResponseGate` queue CLI lifecycle (`--gate-store`, `--approve-action`, `--execute-action`, `--rollback-action`).
- [x] 48. Add multi-cloud fuzz/property tests and publish `docs/NORMALIZERS.md`.

## Phase 8 — Threat Hunting, Compliance & SOC Analytics
- [x] 49. Add `hunting/` rule engine, default SOC hunt catalog, IOC watchlist sweep, and JSON/TOML pack loader (`--hunt`).
- [x] 50. Add NIST 800-53 Rev.5, CIS v8, and SOC 2 compliance control mapper & posture exporter (`--compliance-report`).
- [x] 51. Embed mapped compliance controls into core JSON and Markdown incident reports.
- [x] 52. Add chronological incident timeline builder & formula-safe CSV exporter (`--timeline-csv`).
- [x] 53. Add hourly entity z-score anomaly detector and SOC operational KPI snapshot metrics (`--metrics`).
- [x] 54. Add synthetic `apt_supply_chain.json` dataset, Phase 8 fuzz tests, CI smoke checks, and `docs/HUNTING_AND_COMPLIANCE.md`.

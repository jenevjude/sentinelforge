# SentinelForge Multi-Cloud Normalizers & ATT&CK Expansion

SentinelForge Phase 7 adds native, zero-dependency normalization for cloud control planes, identity providers, and endpoint detection feeds alongside expanded MITRE ATT&CK tactic/playbook coverage and CLI-driven `ResponseGate` queue operations.

---

## Supported Vendor Formats (`src/sentinelforge/ingestor/normalizers.py`)

| Vendor Format (`--vendor-format`) | Auto-Detection Keys | Canonical `source` | Extracted Identity / Target / MITRE |
| :--- | :--- | :--- | :--- |
| `azure` (Azure Activity / Entra ID) | `operationName`, `userPrincipalName`, `correlationId` | `azure_entra` | `userPrincipalName` / `caller`, `callerIpAddress`, `T1078` / `T1078.004` |
| `gcp` (GCP Cloud Audit Logs) | `protoPayload`, `insertId` + `resource` | `gcp_audit` | `authenticationInfo.principalEmail`, `callerIp`, `T1078.004` / `T1530` |
| `okta` (Okta System Log) | `eventType` + (`actor` or `published`) | `okta` | `actor.alternateId`, `client.ipAddress`, `T1550` / `T1078` |
| `edr` (CrowdStrike / Sysmon style) | `DetectName`, `ComputerName`, `CommandLine`, `ProcessStartTime` | `edr` | `UserName`, `ComputerName`, `RemoteIP`/`LocalIP`, `TechniqueId` |
| `stix` (STIX 2.1 Bundle) | `"type": "bundle"` | `threat_intel` | Indicator pattern IOC + `mitre-attack` external ref |

Envelopes containing top-level arrays or `records` / `events` / `items` / `value` lists are unpacked automatically via `extract_vendor_records` and `normalize_vendor_payload(..., vendor_format="auto")`.

### Usage with Identity Aliases
Map disparate emails, UPNs, and usernames into one actor key before correlation:
```bash
python -m src.sentinelforge.cli \
  --signals data/signals/multicloud_intrusion.json \
  --vendor-format auto \
  --aliases path/to/aliases.json \
  --format markdown
```

---

## Expanded MITRE ATT&CK Playbooks (`src/sentinelforge/copilot/`)

- **Execution (`PB-EX-02`)**: Covers `T1059`, `T1059.001` (PowerShell), `T1059.003` (Windows Command Shell) with parent-technique lookup fallback.
- **Persistence (`PB-PS-06`)**: Covers `T1053.005` (Scheduled Task), `T1547.001` (Registry Run Keys), `T1136` (Create Account), `T1098`.
- **Defense Evasion (`PB-DE-07`)**: Covers `T1070.001` (Event Log Clearing) and `T1562.001` (Impair Defenses).
- **Impact (`PB-IM-08`)**: Covers `T1486` (Data Encrypted for Impact) and `T1490` (Inhibit System Recovery).

Verify end-to-end with the multi-stage fixture:
```bash
python -m src.sentinelforge.cli --signals data/signals/ransomware_multistage.json --format markdown
```

---

## CLI ResponseGate Lifecycle Workflow

Inspect, approve (including dual-control second approvers), dry-run, execute, reject, and roll back persisted actions directly via CLI:
```bash
# 1. Persist queued actions to SQLite
python -m src.sentinelforge.cli --signals data/signals/sample_signals.json --save-gate state/gate.db

# 2. Inspect queue and verify SHA-256 hash chain
python -m src.sentinelforge.cli --gate-store state/gate.db --gate-status

# 3. Approve, execute, and optionally roll back
python -m src.sentinelforge.cli --gate-store state/gate.db --approve-action ACT-0001 --approver analyst.one
python -m src.sentinelforge.cli --gate-store state/gate.db --execute-action ACT-0001
python -m src.sentinelforge.cli --gate-store state/gate.db --verify-audit state/gate.db
```

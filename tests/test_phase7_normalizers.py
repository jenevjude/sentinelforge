"""Unit tests for Phase 7 multi-cloud, identity, and EDR telemetry normalizers."""
import json
import os
import tempfile
import unittest

from src.sentinelforge.cli import main as cli_main
from src.sentinelforge.correlation.engine import correlate_signals
from src.sentinelforge.response.gate import ResponseGate
from src.sentinelforge.ingestor.loader import load_signals
from src.sentinelforge.ingestor.normalizers import (
    DEFAULT_REGISTRY,
    detect_vendor_format,
    normalize_azure_event,
    normalize_edr_event,
    normalize_gcp_audit,
    normalize_okta_event,
    normalize_vendor_payload,
)


class TestVendorNormalizersPhase7(unittest.TestCase):
    def test_azure_gcp_okta_and_edr_individual_normalizers(self):
        az = normalize_azure_event(
            {
                "id": "az-1",
                "createdDateTime": "2026-12-10T01:00:00Z",
                "operationName": {"value": "Sign-in activity"},
                "userPrincipalName": "alice@corp.example",
                "callerIpAddress": "198.51.100.7",
                "riskLevelDuringSignIn": "high",
                "riskState": "atRisk",
            }
        )
        self.assertEqual(az.source, "azure_entra")
        self.assertEqual(az.severity, "HIGH")
        self.assertEqual(az.mitre_technique, "T1078")
        self.assertEqual(az.details["source_ip"], "198.51.100.7")

        gcp = normalize_gcp_audit(
            {
                "insertId": "gcp-1",
                "timestamp": "2026-12-10T01:05:00Z",
                "severity": "NOTICE",
                "resource": {"type": "project", "labels": {"project_id": "sec-prod"}},
                "protoPayload": {
                    "serviceName": "iam.googleapis.com",
                    "methodName": "google.iam.admin.v1.SetIamPolicy",
                    "authenticationInfo": {"principalEmail": "alice@corp.example"},
                    "requestMetadata": {"callerIp": "198.51.100.7"},
                },
            }
        )
        self.assertEqual(gcp.source, "gcp_audit")
        self.assertEqual(gcp.severity, "HIGH")
        self.assertEqual(gcp.mitre_technique, "T1078.004")
        self.assertEqual(gcp.host, "sec-prod")

        okta = normalize_okta_event(
            {
                "uuid": "okta-1",
                "published": "2026-12-10T01:08:00Z",
                "eventType": "user.session.start",
                "severity": "WARN",
                "actor": {"alternateId": "alice@corp.example"},
                "client": {"ipAddress": "198.51.100.7", "device": "MacBook-Pro"},
                "outcome": {"result": "FAILURE", "reason": "INVALID_CREDENTIALS"},
            }
        )
        self.assertEqual(okta.source, "okta")
        self.assertEqual(okta.severity, "HIGH")
        self.assertEqual(okta.mitre_technique, "T1550")

        edr = normalize_edr_event(
            {
                "DetectId": "edr-1",
                "ProcessStartTime": "2026-12-10T01:12:00Z",
                "DetectName": "Credential Dump Tool",
                "SeverityName": "Critical",
                "UserName": "alice",
                "ComputerName": "ENG-01",
                "RemoteIP": "198.51.100.7",
                "CommandLine": "procdump.exe -ma lsass.exe",
                "TechniqueId": "T1003",
            }
        )
        self.assertEqual(edr.source, "edr")
        self.assertEqual(edr.severity, "CRITICAL")
        self.assertEqual(edr.host, "ENG-01")
        self.assertEqual(edr.mitre_technique, "T1003")

    def test_registry_and_envelope_auto_detection(self):
        self.assertEqual(sorted(DEFAULT_REGISTRY.supported_formats()), ["azure", "edr", "gcp", "okta"])
        envelope = {
            "records": [
                {
                    "insertId": "g-env-1",
                    "timestamp": "2026-12-10T02:00:00Z",
                    "severity": "HIGH",
                    "protoPayload": {
                        "methodName": "storage.objects.get",
                        "authenticationInfo": {"principalEmail": "bob@corp.example"},
                    },
                }
            ]
        }
        self.assertEqual(detect_vendor_format(envelope["records"][0]), "gcp")
        normalized = normalize_vendor_payload(envelope)
        self.assertEqual(len(normalized), 1)
        self.assertEqual(normalized[0].mitre_technique, "T1530")

    def test_multicloud_intrusion_dataset_loads_and_correlates(self):
        repo_root = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
        dataset = os.path.join(repo_root, "data", "signals", "multicloud_intrusion.json")
        signals = load_signals(dataset)
        self.assertEqual(len(signals), 6)
        sources = {s.source for s in signals}
        self.assertEqual(sources, {"azure_entra", "okta", "gcp_audit", "edr"})

        incidents = correlate_signals(signals, min_severity="MEDIUM")
        self.assertEqual(len(incidents), 1)
        inc = incidents[0]
        self.assertIn("user:maya.patel", inc.primary_entities)
        self.assertEqual(len(inc.signals), 5)
        self.assertEqual(inc.priority, "P1")

        gate = ResponseGate()
        proposed = gate.propose_actions_for_incident(inc)
        targets = {(a.action_type, a.target) for a in proposed}
        self.assertEqual(
            targets,
            {
                ("isolate_host", "ENG-LAPTOP-19"),
                ("disable_session", "user:maya.patel"),
                ("revoke_iam_policy", "user:maya.patel"),
            },
        )

    def test_cli_vendor_format_and_aliases_merge_identities(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            raw_path = os.path.join(tmpdir, "azure_logs.json")
            alias_path = os.path.join(tmpdir, "aliases.json")
            out_path = os.path.join(tmpdir, "report.json")

            with open(raw_path, "w", encoding="utf-8") as fh:
                json.dump(
                    [
                        {
                            "id": "a1",
                            "createdDateTime": "2026-12-10T04:00:00Z",
                            "operationName": "Sign-in activity",
                            "userPrincipalName": "maya.p@corp.example",
                            "callerIpAddress": "203.0.113.5",
                            "riskLevelDuringSignIn": "high",
                            "riskState": "atRisk",
                        },
                        {
                            "id": "a2",
                            "createdDateTime": "2026-12-10T04:05:00Z",
                            "operationName": "Add member to role",
                            "userPrincipalName": "mpatel_admin@corp.example",
                            "callerIpAddress": "203.0.113.5",
                            "level": "Critical",
                        },
                    ],
                    fh,
                )

            with open(alias_path, "w", encoding="utf-8") as fh:
                json.dump(
                    {
                        "maya.p@corp.example": "maya.patel",
                        "mpatel_admin@corp.example": "maya.patel",
                    },
                    fh,
                )

            rc = cli_main(
                [
                    "--signals",
                    raw_path,
                    "--vendor-format",
                    "azure",
                    "--aliases",
                    alias_path,
                    "--format",
                    "json",
                    "--output",
                    out_path,
                ]
            )
            self.assertEqual(rc, 0)
            with open(out_path, "r", encoding="utf-8") as fh:
                report = json.load(fh)
            self.assertEqual(len(report["incidents"]), 1)
            self.assertEqual(report["incidents"][0]["primary_entities"], ["user:maya.patel"])
            action_types = {a["action_type"] for a in report["response_actions"]}
            self.assertEqual(action_types, {"disable_session", "revoke_iam_policy"})


if __name__ == "__main__":
    unittest.main()

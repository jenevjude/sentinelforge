"""Phase 1 unit tests for signal ingestion, validation, STIX, aliases, dedup, and inventory."""
import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from src.sentinelforge.cli import main as cli_main
from src.sentinelforge.ingestor.aliases import AliasResolver
from src.sentinelforge.ingestor.dedup import deduplicate_with_stats
from src.sentinelforge.ingestor.inventory import load_asset_inventory
from src.sentinelforge.ingestor.loader import load_signals, stream_signals
from src.sentinelforge.ingestor.stix import normalize_stix_bundle
from src.sentinelforge.ingestor.validator import SignalValidationError
from src.sentinelforge.models import SecuritySignal


class TestIngestionPhase1(unittest.TestCase):
    def test_stream_and_load_jsonl_signals(self):
        records = [
            {
                "signal_id": "sig-j-2",
                "source": "edr",
                "timestamp": "2025-01-01T00:05:00Z",
                "entity_type": "host",
                "entity_id": "host:SRV-1",
                "host": "SRV-1",
                "event_type": "process_start",
                "severity": "medium",
            },
            {
                "signal_id": "sig-j-1",
                "source": "cloud",
                "timestamp": "2025-01-01T00:01:00Z",
                "entity_type": "user",
                "entity_id": "user:bob",
                "host": "aws-console",
                "event_type": "api_call",
                "severity": "INVALID",
            },
        ]
        with tempfile.NamedTemporaryFile("w", suffix=".jsonl", delete=False, encoding="utf-8") as tmp:
            tmp.write(json.dumps(records[0]) + "\n\n" + json.dumps(records[1]) + "\n")
            tmp_path = tmp.name

        try:
            streamed = list(stream_signals(tmp_path))
            self.assertEqual(len(streamed), 2)
            loaded = load_signals(tmp_path)
            self.assertEqual([s.signal_id for s in loaded], ["sig-j-1", "sig-j-2"])
            self.assertEqual(loaded[0].severity, "INFO")
            self.assertEqual(loaded[1].severity, "MEDIUM")
        finally:
            os.unlink(tmp_path)

    def test_strict_schema_validation_reports_structured_diagnostics(self):
        bad_records = [
            {
                "signal_id": "sig-bad-1",
                "source": "unknown_feed",
                "timestamp": "not-a-timestamp",
                "entity_type": "user",
                "entity_id": "user:eve",
                "host": "WS-1",
                "event_type": "login",
                "severity": "EXTREME",
                "details": "must-be-dict",
            }
        ]
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False, encoding="utf-8") as tmp:
            json.dump(bad_records, tmp)
            tmp_path = tmp.name

        try:
            with self.assertRaises(SignalValidationError) as ctx:
                load_signals(tmp_path, strict=True)
            fields = {d.field for d in ctx.exception.diagnostics}
            self.assertEqual(fields, {"source", "timestamp", "severity", "details"})
        finally:
            os.unlink(tmp_path)

    def test_stix_bundle_normalizes_indicators(self):
        bundle = {
            "type": "bundle",
            "id": "bundle--1111",
            "objects": [
                {
                    "type": "indicator",
                    "id": "indicator--2222",
                    "name": "Tor Exit Exfil Node",
                    "pattern": "[ipv4-addr:value = '185.220.101.45']",
                    "valid_from": "2024-01-15T08:00:00Z",
                    "confidence": 90,
                    "indicator_types": ["malicious-activity"],
                    "external_references": [{"source_name": "mitre-attack", "external_id": "T1071"}],
                },
                {"type": "malware", "id": "malware--3333", "name": "Ignored non-indicator"},
            ],
        }
        sigs = normalize_stix_bundle(bundle)
        self.assertEqual(len(sigs), 1)
        self.assertEqual(sigs[0].source, "threat_intel")
        self.assertEqual(sigs[0].entity_id, "indicator:ip:185.220.101.45")
        self.assertEqual(sigs[0].severity, "HIGH")
        self.assertEqual(sigs[0].mitre_technique, "T1071")

    def test_alias_resolver_normalizes_sam_email_and_arn(self):
        resolver = AliasResolver({"asmith": "alice", "corp\\a.smith": "user:alice"})
        s_sam = SecuritySignal(
            signal_id="s1",
            source="edr",
            timestamp="2025-01-01T00:00:00Z",
            entity_type="user",
            entity_id=r"CORP\a.smith",
            host="WS-9",
            event_type="suspicious_login",
            severity="HIGH",
        )
        s_arn = SecuritySignal(
            signal_id="s2",
            source="cloud",
            timestamp="2025-01-01T00:02:00Z",
            entity_type="user",
            entity_id="arn:aws:iam::123456789012:user/asmith",
            host="aws-console",
            event_type="privilege_escalation",
            severity="CRITICAL",
        )
        s_mail = SecuritySignal(
            signal_id="s3",
            source="identity",
            timestamp="2025-01-01T00:03:00Z",
            entity_type="user",
            entity_id="user:alice@corp.com",
            host="idp-okta",
            event_type="session_anomaly",
            severity="MEDIUM",
        )
        resolver.resolve_all([s_sam, s_arn, s_mail])
        self.assertEqual(s_sam.actor_key, "user:alice")
        self.assertEqual(s_arn.actor_key, "user:alice")
        self.assertEqual(s_mail.actor_key, "user:alice")

    def test_deduplicate_suppresses_repeated_alerts_within_cooldown(self):
        base = dict(
            source="edr",
            entity_type="user",
            entity_id="user:alice",
            host="WS-1",
            event_type="suspicious_login",
            severity="HIGH",
        )
        s1 = SecuritySignal(signal_id="d1", timestamp="2025-01-01T00:00:00Z", **base)
        s2 = SecuritySignal(signal_id="d2", timestamp="2025-01-01T00:02:00Z", **base)
        s3 = SecuritySignal(signal_id="d3", timestamp="2025-01-01T00:10:00Z", **base)
        kept, suppressed = deduplicate_with_stats([s1, s2, s3], cooldown_seconds=300)
        self.assertEqual([s.signal_id for s in kept], ["d1", "d3"])
        self.assertEqual(suppressed, 1)
        self.assertEqual(kept[0].details.get("suppressed_duplicates"), 1)

    def test_load_asset_inventory_supports_json_and_yaml(self):
        yaml_body = (
            "# Criticality weights\n"
            "hosts:\n"
            "  WORKSTATION-42: 1.25\n"
            "  DC-01: 1.5\n"
            "buckets:\n"
            "  aws-s3: 1.4\n"
        )
        with tempfile.NamedTemporaryFile("w", suffix=".yaml", delete=False, encoding="utf-8") as tmp_y:
            tmp_y.write(yaml_body)
            yaml_path = tmp_y.name

        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False, encoding="utf-8") as tmp_j:
            json.dump({"hosts": {"WORKSTATION-42": 1.3}, "aws-s3": 1.2}, tmp_j)
            json_path = tmp_j.name

        try:
            y_weights = load_asset_inventory(yaml_path)
            j_weights = load_asset_inventory(json_path)
            self.assertEqual(y_weights["WORKSTATION-42"], 1.25)
            self.assertEqual(y_weights["DC-01"], 1.5)
            self.assertEqual(y_weights["aws-s3"], 1.4)
            self.assertEqual(j_weights["WORKSTATION-42"], 1.3)
            self.assertEqual(j_weights["aws-s3"], 1.2)
        finally:
            os.unlink(yaml_path)
            os.unlink(json_path)

    def test_cli_min_severity_and_window_hours_flags(self):
        sample = os.path.join(os.path.dirname(__file__), "..", "data", "signals", "sample_signals.json")
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False, encoding="utf-8") as tmp:
            out_path = tmp.name
        try:
            rc = cli_main([
                "--signals", sample,
                "--format", "json",
                "--min-severity", "INFO",
                "--window-hours", "1.0",
                "--strict",
                "--output", out_path,
            ])
            self.assertEqual(rc, 0)
            with open(out_path, "r", encoding="utf-8") as fh:
                report = json.load(fh)
            # With 1h window and INFO included, vuln (24h earlier) and bob's INFO login split out
            self.assertGreaterEqual(report["incident_count"], 2)
        finally:
            os.unlink(out_path)


if __name__ == "__main__":
    unittest.main()

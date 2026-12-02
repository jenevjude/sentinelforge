"""Phase 1 unit tests for signal ingestion, validation, STIX, aliases, dedup, and inventory."""
import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from src.sentinelforge.ingestor.loader import load_signals, stream_signals
from src.sentinelforge.ingestor.stix import normalize_stix_bundle
from src.sentinelforge.ingestor.validator import SignalValidationError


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


if __name__ == "__main__":
    unittest.main()

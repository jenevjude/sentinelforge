"""Fuzz and property-based tests for Phase 7 multi-cloud & EDR normalizers."""
import random
import unittest

from src.sentinelforge.correlation.engine import correlate_signals
from src.sentinelforge.ingestor.normalizers import (
    DEFAULT_REGISTRY,
    detect_vendor_format,
    normalize_vendor_payload,
)


class TestMulticloudFuzzPhase7(unittest.TestCase):
    def test_fuzz_malformed_vendor_payloads_never_crash_normalizers(self):
        rng = random.Random(20261217)
        weird_values = [None, "", 0, -1, 3.14, [], {}, {"nested": "x"}, "not-a-timestamp"]

        for fmt in DEFAULT_REGISTRY.supported_formats():
            for idx in range(50):
                record = {
                    "id": rng.choice(weird_values),
                    "insertId": rng.choice(weird_values),
                    "uuid": rng.choice(weird_values),
                    "DetectId": rng.choice(weird_values),
                    "createdDateTime": rng.choice(weird_values),
                    "timestamp": rng.choice(weird_values),
                    "published": rng.choice(weird_values),
                    "ProcessStartTime": rng.choice(weird_values),
                    "operationName": rng.choice(weird_values),
                    "protoPayload": rng.choice(weird_values),
                    "resource": rng.choice(weird_values),
                    "actor": rng.choice(weird_values),
                    "client": rng.choice(weird_values),
                    "outcome": rng.choice(weird_values),
                    "severity": rng.choice(weird_values),
                    "level": rng.choice(weird_values),
                    "SeverityName": rng.choice(weird_values),
                    "userPrincipalName": rng.choice(weird_values),
                    "ComputerName": rng.choice(weird_values),
                }
                sig = DEFAULT_REGISTRY.normalize_record(fmt, record, idx)
                self.assertIn(sig.severity, {"CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"})
                self.assertTrue(sig.signal_id)
                self.assertTrue(sig.actor_key)

    def test_property_auto_normalized_multicloud_batch_correlates_safely(self):
        rng = random.Random(99)
        templates = [
            lambda i: {
                "id": f"az-{i}",
                "createdDateTime": f"2026-12-16T0{(i % 9)}:10:00Z",
                "operationName": "Sign-in activity",
                "userPrincipalName": f"actor{i % 5}@corp.example",
                "callerIpAddress": f"198.51.100.{i % 7}",
                "riskLevelDuringSignIn": rng.choice(["high", "medium", "low", "informational"]),
            },
            lambda i: {
                "insertId": f"gcp-{i}",
                "timestamp": f"2026-12-16T0{(i % 9)}:15:00Z",
                "severity": rng.choice(["CRITICAL", "HIGH", "NOTICE"]),
                "protoPayload": {
                    "methodName": rng.choice(["storage.objects.get", "SetIamPolicy"]),
                    "authenticationInfo": {"principalEmail": f"actor{i % 5}@corp.example"},
                    "requestMetadata": {"callerIp": f"198.51.100.{i % 7}"},
                },
            },
            lambda i: {
                "DetectId": f"edr-{i}",
                "ProcessStartTime": f"2026-12-16T0{(i % 9)}:20:00Z",
                "DetectName": "Suspicious Process",
                "SeverityName": rng.choice(["Critical", "High", "Medium"]),
                "UserName": f"actor{i % 5}",
                "ComputerName": f"HOST-{i % 4}",
                "RemoteIP": f"198.51.100.{i % 7}",
            },
        ]
        batch = [templates[i % len(templates)](i) for i in range(60)]
        for rec in batch:
            self.assertIn(detect_vendor_format(rec), {"azure", "gcp", "edr"})

        signals = normalize_vendor_payload({"records": batch}, vendor_format="auto")
        self.assertEqual(len(signals), 60)

        incidents = correlate_signals(signals, min_severity="MEDIUM", window_hours=48.0)
        seen_ids = []
        for inc in incidents:
            self.assertGreaterEqual(inc.risk_score, 0.0)
            self.assertLessEqual(inc.risk_score, 100.0)
            for sig in inc.signals:
                seen_ids.append(sig.signal_id)
        self.assertEqual(len(seen_ids), len(set(seen_ids)))


if __name__ == "__main__":
    unittest.main()

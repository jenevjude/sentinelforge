"""Phase 3 unit tests for EPSS/KEV boost, data-classification multipliers, SLA timers, trends, policy, confidence, and expiry audit."""
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from src.sentinelforge.correlation.engine import correlate_signals
from src.sentinelforge.models import SecuritySignal
from src.sentinelforge.scoring.risk import (
    compute_cve_exposure_boost,
    compute_data_classification_multiplier,
    score_incident,
)
from src.sentinelforge.scoring.sla import evaluate_incident_sla


class TestRiskPhase3(unittest.TestCase):
    def test_epss_and_kev_boost_raises_vulnerability_risk_score(self):
        plain = SecuritySignal(
            signal_id="v1",
            source="vulnerability",
            timestamp="2025-01-01T00:00:00Z",
            entity_type="host",
            entity_id="host:APP-1",
            host="APP-1",
            event_type="critical_vulnerability",
            severity="HIGH",
            details={"cve": "CVE-2024-0001"},
        )
        kev_epss = SecuritySignal(
            signal_id="v2",
            source="vulnerability",
            timestamp="2025-01-01T00:00:00Z",
            entity_type="host",
            entity_id="host:APP-1",
            host="APP-1",
            event_type="critical_vulnerability",
            severity="HIGH",
            details={"cve": "CVE-2023-23397", "kev": True, "epss": 0.9},
        )
        self.assertEqual(compute_cve_exposure_boost([plain]), 0.0)
        self.assertEqual(compute_cve_exposure_boost([kev_epss]), 21.0)
        self.assertGreater(score_incident([kev_epss]), score_incident([plain]))

    def test_data_classification_tags_scale_blast_radius(self):
        base_sig = SecuritySignal(
            signal_id="dc1",
            source="cloud",
            timestamp="2025-01-01T00:00:00Z",
            entity_type="resource",
            entity_id="resource:s3://logs",
            host="aws-s3",
            event_type="mass_data_access",
            severity="HIGH",
        )
        pci_sig = SecuritySignal(
            signal_id="dc2",
            source="cloud",
            timestamp="2025-01-01T00:00:00Z",
            entity_type="resource",
            entity_id="resource:s3://cardholder-vault",
            host="aws-s3",
            event_type="mass_data_access",
            severity="HIGH",
            details={"data_classification": "PCI"},
        )
        self.assertEqual(compute_data_classification_multiplier([base_sig]), 1.0)
        self.assertEqual(compute_data_classification_multiplier([pci_sig]), 1.3)
        self.assertGreater(score_incident([pci_sig]), score_incident([base_sig]))

    def test_sla_countdown_tracks_remaining_and_breached_tiers(self):
        sigs = [
            SecuritySignal("sla1", "edr", "2025-01-01T10:00:00Z", "user", "user:a", "WS-1", "credential_dumping_attempt", "CRITICAL", "T1003"),
            SecuritySignal("sla2", "cloud", "2025-01-01T10:00:00Z", "user", "user:a", "aws-console", "privilege_escalation", "CRITICAL", "T1078.004"),
            SecuritySignal("sla3", "cloud", "2025-01-01T10:00:00Z", "resource", "s3", "aws-s3", "mass_data_access", "CRITICAL", "T1530", {"user": "a"}),
        ]
        inc = correlate_signals(sigs)[0]
        self.assertEqual(inc.priority, "P1")
        within = evaluate_incident_sla(inc, now_ts="2025-01-01T10:10:00Z")
        self.assertFalse(within.breached)
        self.assertEqual(within.remaining_minutes, 5.0)
        breached = evaluate_incident_sla(inc, now_ts="2025-01-01T10:20:00Z")
        self.assertTrue(breached.breached)
        self.assertEqual(breached.remaining_minutes, -5.0)


if __name__ == "__main__":
    unittest.main()

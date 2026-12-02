"""Phase 3 unit tests for EPSS/KEV boost, data-classification multipliers, SLA timers, trends, policy, confidence, and expiry audit."""
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from src.sentinelforge.correlation.engine import correlate_signals
from src.sentinelforge.correlation.suppression import MaintenanceWindowRule, audit_suppression_expiries
from src.sentinelforge.models import SecuritySignal
from src.sentinelforge.scoring.policy import load_scoring_policy
from src.sentinelforge.scoring.risk import (
    compute_confidence_score,
    compute_cve_exposure_boost,
    compute_data_classification_multiplier,
    priority_from_score,
    score_incident,
)
from src.sentinelforge.scoring.sla import evaluate_incident_sla
from src.sentinelforge.scoring.trends import RiskTrendTracker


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

    def test_risk_trend_tracker_captures_escalation_trajectory(self):
        s1 = SecuritySignal("tr1", "edr", "2025-01-01T00:00:00Z", "user", "user:a", "WS-1", "suspicious_login", "MEDIUM", "T1078")
        s2 = SecuritySignal("tr2", "edr", "2025-01-01T00:05:00Z", "user", "user:a", "WS-1", "credential_dumping_attempt", "CRITICAL", "T1003")
        s3 = SecuritySignal("tr3", "cloud", "2025-01-01T00:10:00Z", "user", "user:a", "aws-console", "privilege_escalation", "CRITICAL", "T1078.004")

        tracker = RiskTrendTracker()
        inc1 = correlate_signals([s1])[0]
        tracker.record_snapshot(inc1, "2025-01-01T00:01:00Z")
        inc2 = correlate_signals([s1, s2])[0]
        tracker.record_snapshot(inc2, "2025-01-01T00:06:00Z")
        inc3 = correlate_signals([s1, s2, s3])[0]
        tracker.record_snapshot(inc3, "2025-01-01T00:11:00Z")

        summary = tracker.summarize("INC-0001")
        self.assertEqual(summary.snapshot_count, 3)
        self.assertEqual(summary.direction, "ESCALATING")
        self.assertGreater(summary.delta, 0.0)
        self.assertEqual(summary.peak_score, summary.latest_score)

    def test_custom_toml_scoring_policy_overrides_weights_and_thresholds(self):
        toml_body = (
            "[severity_weights]\n"
            "HIGH = 50.0\n"
            "[thresholds]\n"
            "p1_threshold = 70.0\n"
        )
        with tempfile.NamedTemporaryFile("w", suffix=".toml", delete=False, encoding="utf-8") as tmp:
            tmp.write(toml_body)
            toml_path = tmp.name

        try:
            policy = load_scoring_policy(toml_path)
            sig = SecuritySignal("p1", "edr", "2025-01-01T00:00:00Z", "host", "host:WS-1", "WS-1", "login", "HIGH", "T1078")
            score = score_incident([sig], policy=policy)
            self.assertEqual(score, 53.0)
            self.assertEqual(priority_from_score(75.0, policy=policy), "P1")
        finally:
            os.unlink(toml_path)

    def test_confidence_score_increases_with_multi_source_corroboration(self):
        single = [SecuritySignal("c1", "edr", "2025-01-01T00:00:00Z", "user", "user:a", "WS-1", "login", "MEDIUM", "T1078")]
        multi = single + [
            SecuritySignal("c2", "identity", "2025-01-01T00:01:00Z", "user", "user:a", "idp-okta", "session_anomaly", "HIGH", "T1550"),
            SecuritySignal("c3", "cloud", "2025-01-01T00:02:00Z", "user", "user:a", "aws-console", "privilege_escalation", "CRITICAL", "T1078.004"),
            SecuritySignal("c4", "threat_intel", "2025-01-01T00:03:00Z", "user", "user:a", "WS-1", "threat_intel_indicator", "HIGH", "T1071"),
        ]
        self.assertEqual(compute_confidence_score([]), 0.0)
        self.assertGreater(compute_confidence_score(multi), compute_confidence_score(single))
        self.assertGreaterEqual(compute_confidence_score(multi), 0.9)

    def test_suppression_expiry_audit_flags_expired_and_expiring_rules(self):
        rules = [
            MaintenanceWindowRule("R-EXP", "Old exception", "2025-01-01T00:00:00Z", "2025-01-31T00:00:00Z", expires_at="2025-01-10T00:00:00Z"),
            MaintenanceWindowRule("R-SOON", "Expiring exception", "2025-01-01T00:00:00Z", "2025-01-31T00:00:00Z", expires_at="2025-01-13T00:00:00Z"),
            MaintenanceWindowRule("R-ACT", "Long exception", "2025-01-01T00:00:00Z", "2025-03-01T00:00:00Z", expires_at="2025-02-15T00:00:00Z"),
            MaintenanceWindowRule("R-NONE", "Permanent lab rule", "2025-01-01T00:00:00Z", "2025-12-31T00:00:00Z"),
        ]
        audit = audit_suppression_expiries(rules, now_ts="2025-01-12T00:00:00Z", warn_within_hours=48.0)
        self.assertEqual([e.rule_id for e in audit["EXPIRED"]], ["R-EXP"])
        self.assertEqual([e.rule_id for e in audit["EXPIRING_SOON"]], ["R-SOON"])
        self.assertEqual([e.rule_id for e in audit["ACTIVE"]], ["R-ACT"])
        self.assertEqual([e.rule_id for e in audit["NO_EXPIRY"]], ["R-NONE"])


if __name__ == "__main__":
    unittest.main()

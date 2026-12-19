"""Fuzz and property tests for Phase 8 hunting, compliance, and analytics modules."""
import random
import unittest

from src.sentinelforge.analytics import (
    build_incident_timeline,
    compute_entity_baselines,
    compute_soc_metrics,
    timeline_to_csv,
)
from src.sentinelforge.compliance import map_incident_controls, summarize_compliance_posture
from src.sentinelforge.hunting import HuntRule, run_hunt_rules
from src.sentinelforge.models import Incident, SecuritySignal


class TestPhase8FuzzAndProperties(unittest.TestCase):
    def test_fuzz_degenerate_rules_timestamps_and_zero_variance_baselines(self):
        rng = random.Random(20261219)
        bad_timestamps = ["", "not-a-date", "2026-99-99T00:00:00Z", "2026-12-19T10:00:00Z"]
        signals = [
            SecuritySignal(
                signal_id=f"fz-{i}",
                source=rng.choice(["edr", "cloud", ""]),
                timestamp=rng.choice(bad_timestamps),
                entity_type="user",
                entity_id=rng.choice(["user:alpha", "user:beta", ""]),
                host=rng.choice(["=SUM(1,2)", "HOST-1", ""]),
                event_type=rng.choice(["suspicious_login", "unknown", ""]),
                severity=rng.choice(["HIGH", "LOW", "INFO"]),
                mitre_technique=rng.choice(["T1078", "T9999.999", None]),
                details={"raw": rng.choice(["ok", None, 42])},
            )
            for i in range(40)
        ]

        # Bad regexes and empty predicates must never crash run_hunt_rules
        rules = [
            HuntRule(rule_id="EMPTY", title="No Predicates", description=""),
            HuntRule(rule_id="BADRE", title="Invalid Regex", description="", regex_patterns=["(unclosed["]),
            HuntRule(rule_id="GOOD", title="Valid Match", description="", mitre_techniques=["T1078"]),
        ]
        summary = run_hunt_rules(signals, rules)
        self.assertGreaterEqual(summary.match_count, 0)
        self.assertNotIn("EMPTY", summary.hits_by_rule)
        self.assertNotIn("BADRE", summary.hits_by_rule)

        # Baselines and metrics tolerate bad timestamps & zero variance
        baselines = compute_entity_baselines(signals)
        self.assertTrue(all(b.z_score >= 0.0 for b in baselines))

        inc = Incident(
            incident_id="INC-FUZZ",
            title="Fuzz Incident",
            primary_entities=["user:alpha"],
            affected_hosts=["HOST-1"],
            signals=signals[:10],
            mitre_techniques=["T1078", "T9999.999"],
            risk_score=75.0,
            priority="P2",
            attack_chain_summary="fuzz-chain",
            recommended_steps=["review telemetry"],
        )
        timeline = build_incident_timeline(inc)
        self.assertEqual(len(timeline), 10)
        csv_text = timeline_to_csv([inc])
        self.assertIn("INC-FUZZ", csv_text)

        comp = map_incident_controls(inc, now_ts="invalid-ts")
        self.assertGreaterEqual(len(comp.controls), 2)
        posture = summarize_compliance_posture([inc], now_ts="invalid-ts")
        self.assertEqual(posture.incident_count, 1)

        snap = compute_soc_metrics(signals, signals[:10], [inc], [])
        self.assertGreaterEqual(snap.noise_reduction_pct, 0.0)


if __name__ == "__main__":
    unittest.main()

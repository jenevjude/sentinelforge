"""Unit tests for Phase 8 timeline reconstruction, entity baselines, and SOC metrics."""
import csv
import io
import json
import os
import tempfile
import unittest

from src.sentinelforge.analytics import (
    build_incident_timeline,
    compute_entity_baselines,
    compute_soc_metrics,
    detect_volume_anomalies,
    metrics_to_json,
    metrics_to_markdown,
    timeline_to_csv,
    timeline_to_markdown,
)
from src.sentinelforge.cli import main as cli_main
from src.sentinelforge.correlation.engine import correlate_signals
from src.sentinelforge.ingestor.loader import load_signals
from src.sentinelforge.models import SecuritySignal
from src.sentinelforge.response.gate import ResponseGate


class TestAnalyticsPhase8(unittest.TestCase):
    def test_timeline_builder_markdown_and_formula_safe_csv(self):
        repo_root = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
        sigs = load_signals(os.path.join(repo_root, "data", "signals", "apt_supply_chain.json"))
        incidents = correlate_signals(sigs, min_severity="MEDIUM")
        self.assertEqual(len(incidents), 1)

        events = build_incident_timeline(incidents[0])
        self.assertEqual(len(events), 5)
        self.assertEqual(events[0].offset_label, "T+0m 00s")
        self.assertEqual(events[1].offset_label, "T+4m 00s")

        md = timeline_to_markdown(incidents[0], events)
        self.assertIn("| Step | Timestamp | Offset |", md)
        self.assertIn("T+25m 00s", md)

        # Inject a spreadsheet formula trigger into host to verify CSV formula neutralization
        incidents[0].signals[0].host = "=cmd|' /C calc'!A0"
        csv_str = timeline_to_csv(incidents)
        rows = list(csv.reader(io.StringIO(csv_str)))
        self.assertEqual(len(rows), 6)  # header + 5 signals
        self.assertTrue(rows[1][7].startswith("'="))

    def test_entity_baseline_z_score_detects_hourly_burst_anomaly(self):
        signals = [
            SecuritySignal(
                signal_id=f"quiet-{h}",
                source="idp",
                timestamp=f"2026-12-18T{h:02d}:00:00Z",
                entity_type="user",
                entity_id="user:spike",
                host="idp",
                event_type="login",
                severity="LOW",
            )
            for h in range(0, 6)
        ] + [
            SecuritySignal(
                signal_id=f"burst-{k}",
                source="edr",
                timestamp=f"2026-12-18T06:{k:02d}:00Z",
                entity_type="user",
                entity_id="user:spike",
                host="HOST-99",
                event_type="credential_dumping_attempt",
                severity="CRITICAL",
            )
            for k in range(10)
        ]

        baselines = compute_entity_baselines(signals)
        self.assertEqual(len(baselines), 1)
        b = baselines[0]
        self.assertEqual(b.peak_hour_count, 10)
        self.assertGreaterEqual(b.z_score, 2.0)
        self.assertTrue(b.anomalous)

        anomalies = detect_volume_anomalies(signals)
        self.assertEqual(len(anomalies), 1)

    def test_soc_metrics_and_cli_timeline_csv_and_metrics_flags(self):
        repo_root = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
        apt_path = os.path.join(repo_root, "data", "signals", "apt_supply_chain.json")
        sigs = load_signals(apt_path)
        incidents = correlate_signals(sigs, min_severity="MEDIUM")
        gate = ResponseGate()
        actions = []
        for inc in incidents:
            actions.extend(gate.propose_actions_for_incident(inc))

        snap = compute_soc_metrics(sigs, sigs, incidents, actions)
        self.assertEqual(snap.incident_count, 1)
        self.assertGreater(snap.mean_risk_score, 0.0)
        self.assertIn("incident_count", json.loads(metrics_to_json(snap)))
        self.assertIn("# SentinelForge SOC Operational Metrics", metrics_to_markdown(snap))

        with tempfile.TemporaryDirectory() as tmpdir:
            csv_out = os.path.join(tmpdir, "timeline.csv")
            metrics_out = os.path.join(tmpdir, "metrics.json")

            self.assertEqual(
                cli_main(["--signals", apt_path, "--timeline-csv", "--output", csv_out]),
                0,
            )
            with open(csv_out, "r", encoding="utf-8") as fh:
                csv_rows = list(csv.reader(fh))
            self.assertEqual(len(csv_rows), 6)

            self.assertEqual(
                cli_main(["--signals", apt_path, "--metrics", "--format", "json", "--output", metrics_out]),
                0,
            )
            with open(metrics_out, "r", encoding="utf-8") as fh:
                m_data = json.load(fh)
            self.assertEqual(m_data["raw_signal_count"], 5)
            self.assertEqual(m_data["incident_count"], 1)


if __name__ == "__main__":
    unittest.main()

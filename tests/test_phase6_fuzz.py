"""Phase 6 property-based and fuzz tests for malformed timestamps, missing entity keys, and invariants."""
import json
import os
import random
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from src.sentinelforge.correlation.engine import compute_edge_weight, correlate_signals
from src.sentinelforge.ingestor.dedup import deduplicate_signals
from src.sentinelforge.ingestor.loader import _build_signal, load_signals
from src.sentinelforge.ingestor.validator import SignalValidationError, validate_signal_record
from src.sentinelforge.models import SecuritySignal

_MALFORMED_TIMESTAMPS = (
    "",
    "   ",
    "not-a-timestamp",
    "2026-13-45T99:99:99Z",
    "2026/01/02 12:00:00",
    "1700000000",
    1700000000,
    None,
    "2026-05-01T10:00:00",  # naive ISO
    "2026-05-01T10:00:00+05:30",
    "2026-05-01T10:00:00Z",
)


class TestFuzzPhase6(unittest.TestCase):
    def test_fuzz_malformed_timestamps_across_validator_dedup_and_correlator(self):
        rng = random.Random(20261215)
        fuzzed_signals = []

        for idx in range(200):
            ts = rng.choice(_MALFORMED_TIMESTAMPS)
            raw = {
                "signal_id": f"fz-ts-{idx}",
                "source": rng.choice(["edr", "cloud", "identity", "vulnerability"]),
                "timestamp": ts,
                "entity_type": "user",
                "entity_id": f"user:fuzz{idx % 12}@corp.com",
                "host": f"WS-{idx % 6}",
                "event_type": "suspicious_login",
                "severity": rng.choice(["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]),
            }
            diags = validate_signal_record(raw, index=idx)
            is_valid_iso = isinstance(ts, str) and ts.strip() in {
                "2026-05-01T10:00:00",
                "2026-05-01T10:00:00+05:30",
                "2026-05-01T10:00:00Z",
            }
            if is_valid_iso:
                self.assertEqual(diags, [])
            else:
                self.assertTrue(any(d.field == "timestamp" for d in diags))

            fuzzed_signals.append(_build_signal(raw))

        deduped = deduplicate_signals(fuzzed_signals, cooldown_seconds=300.0)
        self.assertLessEqual(len(deduped), len(fuzzed_signals))
        incidents = correlate_signals(deduped, min_severity="LOW")
        self.assertIsInstance(incidents, list)
        for s1, s2 in zip(fuzzed_signals, fuzzed_signals[1:]):
            w = compute_edge_weight(s1, s2)
            self.assertGreaterEqual(w, 0.0)
            self.assertLessEqual(w, 1.0)

    def test_fuzz_missing_entity_keys_and_non_strict_vs_strict_loader(self):
        rng = random.Random(9911)
        raw_records = []
        for idx in range(150):
            rec = {
                "signal_id": f"fz-ent-{idx}",
                "source": "edr",
                "timestamp": "2026-05-01T10:00:00Z",
                "event_type": "process_start",
                "severity": rng.choice(["HIGH", "MEDIUM", "INFO"]),
            }
            if rng.random() > 0.4:
                rec["entity_type"] = rng.choice(["user", "host", "process", "", None])
            if rng.random() > 0.4:
                rec["entity_id"] = rng.choice(["user:alice", "", None, "process:cmd.exe"])
            if rng.random() > 0.4:
                rec["host"] = rng.choice(["WS-01", "", None])
            if rng.random() > 0.5:
                rec["details"] = rng.choice([None, {}, {"user": ""}, {"canonical_user": "bob"}])

            diags = validate_signal_record(rec, index=idx)
            self.assertIsInstance(diags, list)
            sig = _build_signal(rec)
            self.assertTrue(isinstance(sig.actor_key, str) and len(sig.actor_key) > 0)
            raw_records.append(rec)

        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False, encoding="utf-8") as tmp:
            json.dump(raw_records, tmp)
            tmp_path = tmp.name
        try:
            loaded = load_signals(tmp_path, strict=False)
            self.assertEqual(len(loaded), len(raw_records))
            correlate_signals(loaded, min_severity="MEDIUM")
            with self.assertRaises(SignalValidationError):
                load_signals(tmp_path, strict=True)
        finally:
            os.unlink(tmp_path)

    def test_property_invariants_bounded_scores_and_disjoint_incident_clusters(self):
        rng = random.Random(7331)
        for trial in range(40):
            batch = []
            for idx in range(rng.randint(10, 60)):
                batch.append(
                    SecuritySignal(
                        signal_id=f"inv-{trial}-{idx}",
                        source=rng.choice(["edr", "cloud", "identity", "vulnerability"]),
                        timestamp=f"2026-06-{(idx % 20) + 1:02d}T{idx % 24:02d}:00:00Z",
                        entity_type=rng.choice(["user", "host", "process"]),
                        entity_id=f"user:u{idx % 8}@corp.com",
                        host=f"WS-{idx % 5}",
                        event_type=rng.choice(["suspicious_login", "credential_dumping_attempt", "normal_auth"]),
                        severity=rng.choice(["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]),
                        mitre_technique=rng.choice(["T1078", "T1003", None]),
                        details={"source_ip": f"10.0.0.{(idx % 4) + 1}"},
                    )
                )
            incidents = correlate_signals(batch, min_severity="MEDIUM", window_hours=72.0)
            seen_signal_ids = set()
            for inc in incidents:
                self.assertGreaterEqual(inc.risk_score, 0.0)
                self.assertLessEqual(inc.risk_score, 100.0)
                self.assertIn(inc.priority, {"P1", "P2", "P3", "P4"})
                self.assertTrue(
                    any(s.severity in {"CRITICAL", "HIGH", "MEDIUM"} for s in inc.signals)
                )
                for sig in inc.signals:
                    self.assertNotIn(sig.signal_id, seen_signal_ids)
                    seen_signal_ids.add(sig.signal_id)


if __name__ == "__main__":
    unittest.main()

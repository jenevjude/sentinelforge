"""Unit tests for Phase 8 threat hunting engine, rule packs, and CLI flags."""
import json
import os
import tempfile
import unittest

from src.sentinelforge.cli import main as cli_main
from src.sentinelforge.hunting import (
    DEFAULT_HUNT_RULES,
    HuntRule,
    hunt_to_json,
    hunt_to_markdown,
    load_hunt_rules,
    match_signal,
    run_hunt_rules,
    sweep_iocs,
)
from src.sentinelforge.ingestor.loader import load_signals
from src.sentinelforge.models import SecuritySignal


class TestThreatHuntingPhase8(unittest.TestCase):
    def test_match_signal_handles_mitre_substring_regex_and_bad_regex_safely(self):
        sig = SecuritySignal(
            signal_id="sig-ps-1",
            source="edr",
            timestamp="2026-12-18T02:00:00Z",
            entity_type="user",
            entity_id="user:dana",
            host="WKSTN-10",
            event_type="encoded_powershell",
            severity="HIGH",
            mitre_technique="T1059.001",
            details={"command_line": "powershell -EncodedCommand SQBFAFgA"},
        )
        rule = HuntRule(
            rule_id="H-1",
            title="PowerShell Hunt",
            description="Parent mitre + invalid regex + valid regex",
            mitre_techniques=["T1059"],
            contains_any=["encodedcommand"],
            regex_patterns=[r"[unclosed(", r"powershell.*-encoded"],
        )
        matched = match_signal(rule, sig)
        self.assertIn("mitre:T1059.001", matched)
        self.assertIn("contains:encodedcommand", matched)
        self.assertTrue(any(m.startswith("regex:") for m in matched))

        wrong_source = HuntRule(
            rule_id="H-2",
            title="Cloud Only",
            description="Source filter skips EDR",
            sources=["aws_cloudtrail"],
            mitre_techniques=["T1059"],
        )
        self.assertEqual(match_signal(wrong_source, sig), [])

    def test_default_hunt_catalog_and_ioc_sweep_on_sample_and_ransomware_fixtures(self):
        repo_root = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
        sample_sigs = load_signals(os.path.join(repo_root, "data", "signals", "sample_signals.json"))
        rw_sigs = load_signals(os.path.join(repo_root, "data", "signals", "ransomware_multistage.json"))

        summary = run_hunt_rules(sample_sigs + rw_sigs, DEFAULT_HUNT_RULES)
        self.assertGreaterEqual(summary.match_count, 5)
        self.assertIn("HUNT-CRED-001", summary.hits_by_rule)
        self.assertIn("HUNT-RW-005", summary.hits_by_rule)
        self.assertIn("HUNT-PS-002", summary.hits_by_rule)

        parsed = json.loads(hunt_to_json(summary))
        self.assertEqual(parsed["rules_evaluated"], len(DEFAULT_HUNT_RULES))
        self.assertEqual(parsed["match_count"], summary.match_count)

        md = hunt_to_markdown(summary)
        self.assertIn("# SentinelForge Threat Hunting Report", md)
        self.assertIn("HUNT-RW-005", md)

        ioc_hits = sweep_iocs(rw_sigs, ["198.51.100.88"])
        self.assertEqual(len(ioc_hits), 2)

    def test_load_hunt_rules_json_and_toml_and_cli_hunt_flag(self):
        repo_root = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
        sample_path = os.path.join(repo_root, "data", "signals", "sample_signals.json")

        with tempfile.TemporaryDirectory() as tmpdir:
            toml_path = os.path.join(tmpdir, "rules.toml")
            json_out = os.path.join(tmpdir, "hunt.json")
            md_out = os.path.join(tmpdir, "hunt.md")

            with open(toml_path, "w", encoding="utf-8") as fh:
                fh.write(
                    '[[rules]]\n'
                    'rule_id = "HUNT-TOML-01"\n'
                    'title = "Detect Procdump"\n'
                    'severity = "CRITICAL"\n'
                    'contains_any = ["procdump"]\n'
                )

            loaded = load_hunt_rules(toml_path)
            self.assertEqual(len(loaded), 1)
            self.assertEqual(loaded[0].rule_id, "HUNT-TOML-01")

            self.assertEqual(
                cli_main(["--signals", sample_path, "--hunt", "--hunt-rules", toml_path, "--format", "json", "--output", json_out]),
                0,
            )
            with open(json_out, "r", encoding="utf-8") as fh:
                out_data = json.load(fh)
            self.assertEqual(out_data["match_count"], 1)
            self.assertEqual(out_data["matches"][0]["rule_id"], "HUNT-TOML-01")

            self.assertEqual(
                cli_main(["--signals", sample_path, "--hunt", "--format", "markdown", "--output", md_out]),
                0,
            )
            with open(md_out, "r", encoding="utf-8") as fh:
                self.assertIn("SentinelForge Threat Hunting Report", fh.read())


if __name__ == "__main__":
    unittest.main()

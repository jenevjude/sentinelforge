"""CLI entrypoint for SentinelForge — py -m src.sentinelforge.cli"""
import argparse
import os
import sys
from typing import List, Optional

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", ".."))
from src.sentinelforge.ingestor.dedup import deduplicate_signals
from src.sentinelforge.ingestor.inventory import load_asset_inventory
from src.sentinelforge.ingestor.loader import load_signals
from src.sentinelforge.correlation.engine import correlate_signals
from src.sentinelforge.response.gate import ResponseGate
from src.sentinelforge.reporter.report import to_json, to_markdown


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="sentinelforge", description="SentinelForge Cyber Fusion & Response CLI")
    parser.add_argument("--signals", required=True, help="Path to multi-source signals JSON/JSONL file")
    parser.add_argument("--format", choices=["markdown", "json"], default="markdown", help="Report output format")
    parser.add_argument("--output", help="Optional output file path")
    parser.add_argument(
        "--min-severity",
        choices=["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"],
        default="MEDIUM",
        help="Minimum incident peak severity threshold",
    )
    parser.add_argument(
        "--window-hours",
        type=float,
        default=48.0,
        help="Correlation time window in hours",
    )
    parser.add_argument("--assets", help="Optional JSON/YAML asset criticality inventory path")
    parser.add_argument("--strict", action="store_true", help="Enable strict schema validation")
    parser.add_argument(
        "--dedup-cooldown",
        type=float,
        default=0.0,
        help="Optional deduplication cooldown window in seconds (0 disables dedup)",
    )
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    signals = load_signals(args.signals, strict=args.strict)
    if args.dedup_cooldown > 0:
        signals = deduplicate_signals(signals, cooldown_seconds=args.dedup_cooldown)
    asset_criticality = load_asset_inventory(args.assets) if args.assets else None

    incidents = correlate_signals(
        signals,
        asset_criticality=asset_criticality,
        min_severity=args.min_severity,
        window_hours=args.window_hours,
    )
    gate = ResponseGate()
    all_actions = []
    for inc in incidents:
        all_actions.extend(gate.propose_actions_for_incident(inc))

    output = to_markdown(incidents, all_actions) if args.format == "markdown" else to_json(incidents, all_actions, gate.audit_log)
    if args.output:
        with open(args.output, "w", encoding="utf-8") as fh:
            fh.write(output)
        print(f"Report saved to {args.output} ({len(incidents)} incidents, {len(all_actions)} pending actions)")
    else:
        print(output)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

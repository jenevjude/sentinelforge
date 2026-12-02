"""CLI entrypoint for SentinelForge — py -m src.sentinelforge.cli"""
import argparse
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", ".."))
from src.sentinelforge.ingestor.loader import load_signals
from src.sentinelforge.correlation.engine import correlate_signals
from src.sentinelforge.response.gate import ResponseGate
from src.sentinelforge.reporter.report import to_json, to_markdown


def main() -> None:
    parser = argparse.ArgumentParser(prog="sentinelforge", description="SentinelForge Cyber Fusion & Response CLI")
    parser.add_argument("--signals", required=True, help="Path to multi-source signals JSON file")
    parser.add_argument("--format", choices=["markdown", "json"], default="markdown", help="Report output format")
    parser.add_argument("--output", help="Optional output file path")
    args = parser.parse_args()

    signals = load_signals(args.signals)
    incidents = correlate_signals(signals)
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


if __name__ == "__main__":
    main()

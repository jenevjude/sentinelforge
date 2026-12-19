"""CLI entrypoint for SentinelForge — py -m src.sentinelforge.cli"""
import argparse
import os
import sys
from typing import List, Optional

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", ".."))
from src.sentinelforge.ingestor.aliases import AliasResolver
from src.sentinelforge.ingestor.dedup import deduplicate_signals
from src.sentinelforge.ingestor.inventory import load_asset_inventory
from src.sentinelforge.ingestor.loader import load_signals
from src.sentinelforge.analytics import compute_soc_metrics, metrics_to_json, metrics_to_markdown, timeline_to_csv
from src.sentinelforge.compliance import compliance_to_json, compliance_to_markdown, summarize_compliance_posture
from src.sentinelforge.correlation.batch import batch_to_json, batch_to_markdown, correlate_batch
from src.sentinelforge.correlation.engine import correlate_signals
from src.sentinelforge.hunting import DEFAULT_HUNT_RULES, hunt_to_json, hunt_to_markdown, load_hunt_rules, run_hunt_rules
from src.sentinelforge.response.audit import verify_audit_file
from src.sentinelforge.response.gate import ResponseGate
from src.sentinelforge.response.queue_ops import (
    approve_gate_action,
    execute_gate_action,
    format_gate_status,
    list_gate_actions,
    reject_gate_action,
    rollback_gate_action,
)
from src.sentinelforge.reporter.dashboard import to_html
from src.sentinelforge.reporter.report import to_json, to_markdown
from src.sentinelforge.reporter.siem import to_cef, to_ocsf, to_sarif
from src.sentinelforge.reporter.soar import export_soar_jsonrpc_batch, export_soar_webhook_json


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="sentinelforge", description="SentinelForge Cyber Fusion & Response CLI")
    parser.add_argument("--signals", help="Path to multi-source signals JSON/JSONL file")
    parser.add_argument(
        "--batch-signals",
        nargs="+",
        help="Correlate multiple signal files and track actors across cases",
    )
    parser.add_argument(
        "--format",
        choices=["markdown", "json", "jsonrpc", "webhook", "sarif", "cef", "ocsf", "html"],
        default="markdown",
        help="Report output format",
    )
    parser.add_argument("--output", help="Optional output file path")
    parser.add_argument("--soar-output", help="Optional file path for SOAR JSON-RPC 2.0 batch export")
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
    parser.add_argument("--aliases", help="Optional JSON identity alias mapping file path")
    parser.add_argument(
        "--vendor-format",
        choices=["auto", "native", "stix", "azure", "gcp", "okta", "edr"],
        default="auto",
        help="Input telemetry schema mode (default: auto-detect native, STIX, Azure, GCP, Okta, EDR)",
    )
    parser.add_argument("--strict", action="store_true", help="Enable strict schema validation")
    parser.add_argument(
        "--dedup-cooldown",
        type=float,
        default=0.0,
        help="Optional deduplication cooldown window in seconds (0 disables dedup)",
    )
    parser.add_argument(
        "--save-gate",
        help="Optional JSONL or SQLite path to persist ResponseGate queue and hash-chained audit log",
    )
    parser.add_argument(
        "--verify-audit",
        help="Verify SHA-256 hash chain integrity of a persisted JSONL or SQLite ResponseGate file",
    )
    parser.add_argument("--gate-store", help="Path to persisted JSONL/SQLite ResponseGate store for action commands")
    parser.add_argument("--gate-status", action="store_true", help="Inspect action queue and audit status in --gate-store")
    parser.add_argument("--approve-action", help="Approve action_id in --gate-store (requires --approver)")
    parser.add_argument("--reject-action", help="Reject action_id in --gate-store (requires --approver)")
    parser.add_argument("--execute-action", help="Execute approved action_id in --gate-store")
    parser.add_argument("--rollback-action", help="Roll back executed action_id in --gate-store (requires --approver)")
    parser.add_argument("--approver", help="Analyst identity approving, rejecting, or rolling back an action")
    parser.add_argument("--reason", default="", help="Justification or rejection reason for --reject-action")
    parser.add_argument("--dry-run", action="store_true", help="Run preflight checks without mutating adapter state")
    parser.add_argument("--hunt", action="store_true", help="Run threat hunting rules over loaded signals")
    parser.add_argument("--hunt-rules", help="Optional JSON/TOML custom hunt rules pack path")
    parser.add_argument(
        "--compliance-report",
        action="store_true",
        help="Generate NIST 800-53, CIS v8, and SOC 2 compliance control report for incidents",
    )
    parser.add_argument(
        "--timeline-csv",
        action="store_true",
        help="Export correlated incident signal timelines as formula-safe CSV",
    )
    parser.add_argument(
        "--metrics",
        action="store_true",
        help="Compute SOC operational KPIs and behavioral baseline anomaly metrics",
    )
    return parser


def _handle_gate_command(args: argparse.Namespace, parser: argparse.ArgumentParser) -> Optional[int]:
    has_gate_op = any(
        [args.gate_status, args.approve_action, args.reject_action, args.execute_action, args.rollback_action]
    )
    if not has_gate_op:
        return None
    if not args.gate_store:
        parser.error("--gate-store is required with response gate lifecycle flags")

    if args.gate_status:
        if args.format == "json":
            import json
            print(json.dumps(list_gate_actions(args.gate_store), indent=2))
        else:
            print(format_gate_status(args.gate_store))
        return 0

    if args.approve_action:
        if not args.approver:
            parser.error("--approver is required with --approve-action")
        act = approve_gate_action(args.gate_store, args.approve_action, args.approver)
        print(f"{act.action_id}: status={act.status} approvals={len(act.approvals)}/{act.required_approvals}")
        return 0

    if args.reject_action:
        if not args.approver:
            parser.error("--approver is required with --reject-action")
        act = reject_gate_action(args.gate_store, args.reject_action, args.approver, reason=args.reason)
        print(f"{act.action_id}: status={act.status}")
        return 0

    if args.execute_action:
        act = execute_gate_action(args.gate_store, args.execute_action, dry_run=args.dry_run)
        print(f"{act.action_id}: status={act.status} dry_run={act.dry_run}")
        return 0

    if args.rollback_action:
        if not args.approver:
            parser.error("--approver is required with --rollback-action")
        res = rollback_gate_action(args.gate_store, args.rollback_action, actor=args.approver)
        print(f"{args.rollback_action}: status=ROLLED_BACK adapter={res.adapter_name} ref={res.provider_ref}")
        return 0
    return None


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.verify_audit:
        result = verify_audit_file(args.verify_audit)
        status = "VALID" if result.valid else "INVALID"
        print(
            f"Audit chain {status}: {result.reason} "
            f"(checked={result.entries_checked}, head={result.head_hash})"
        )
        return 0 if result.valid else 1

    gate_rc = _handle_gate_command(args, parser)
    if gate_rc is not None:
        return gate_rc

    if args.batch_signals:
        asset_criticality = load_asset_inventory(args.assets) if args.assets else None
        batch_report = correlate_batch(
            args.batch_signals,
            asset_criticality=asset_criticality,
            min_severity=args.min_severity,
            window_hours=args.window_hours,
            strict=args.strict,
        )
        batch_out = batch_to_json(batch_report) if args.format == "json" else batch_to_markdown(batch_report)
        if args.output:
            with open(args.output, "w", encoding="utf-8") as fh:
                fh.write(batch_out)
            print(
                f"Batch report saved to {args.output} "
                f"({batch_report.cases_processed} cases, {batch_report.total_incidents} incidents)"
            )
        else:
            print(batch_out)
        return 0

    if not args.signals:
        parser.error("--signals is required unless --batch-signals, --gate-store lifecycle, or --verify-audit is specified")

    signals = load_signals(args.signals, strict=args.strict, vendor_format=args.vendor_format)
    if args.aliases:
        signals = AliasResolver.from_json(args.aliases).resolve_all(signals)
    raw_signal_snapshot = list(signals)
    if args.dedup_cooldown > 0:
        signals = deduplicate_signals(signals, cooldown_seconds=args.dedup_cooldown)

    if args.hunt:
        rules = load_hunt_rules(args.hunt_rules) if args.hunt_rules else list(DEFAULT_HUNT_RULES)
        hunt_summary = run_hunt_rules(signals, rules)
        hunt_out = hunt_to_json(hunt_summary) if args.format == "json" else hunt_to_markdown(hunt_summary)
        if args.output:
            with open(args.output, "w", encoding="utf-8") as fh:
                fh.write(hunt_out)
            print(
                f"Hunt report saved to {args.output} "
                f"({hunt_summary.match_count} matches across {hunt_summary.rules_evaluated} rules)"
            )
        else:
            print(hunt_out)
        return 0

    asset_criticality = load_asset_inventory(args.assets) if args.assets else None

    incidents = correlate_signals(
        signals,
        asset_criticality=asset_criticality,
        min_severity=args.min_severity,
        window_hours=args.window_hours,
    )
    if args.compliance_report:
        comp_summary = summarize_compliance_posture(incidents)
        comp_out = compliance_to_json(comp_summary) if args.format == "json" else compliance_to_markdown(comp_summary)
        if args.output:
            with open(args.output, "w", encoding="utf-8") as fh:
                fh.write(comp_out)
            print(f"Compliance report saved to {args.output} ({comp_summary.incident_count} incidents assessed)")
        else:
            print(comp_out)
        return 0

    gate = ResponseGate()
    all_actions = []
    for inc in incidents:
        all_actions.extend(gate.propose_actions_for_incident(inc))

    if args.timeline_csv:
        csv_text = timeline_to_csv(incidents)
        if args.output:
            with open(args.output, "w", encoding="utf-8", newline="") as fh:
                fh.write(csv_text)
            print(f"Timeline CSV saved to {args.output} ({len(incidents)} incidents)")
        else:
            print(csv_text)
        return 0

    if args.metrics:
        snapshot = compute_soc_metrics(raw_signal_snapshot, signals, incidents, all_actions)
        metrics_out = metrics_to_json(snapshot) if args.format == "json" else metrics_to_markdown(snapshot)
        if args.output:
            with open(args.output, "w", encoding="utf-8") as fh:
                fh.write(metrics_out)
            print(f"Metrics report saved to {args.output} ({snapshot.incident_count} incidents)")
        else:
            print(metrics_out)
        return 0

    if args.save_gate:
        gate.save(args.save_gate)

    if args.soar_output:
        soar_payload = export_soar_jsonrpc_batch(incidents, all_actions)
        with open(args.soar_output, "w", encoding="utf-8") as fh:
            fh.write(soar_payload)

    formatters = {
        "markdown": lambda: to_markdown(incidents, all_actions),
        "json": lambda: to_json(incidents, all_actions, gate.audit_log),
        "jsonrpc": lambda: export_soar_jsonrpc_batch(incidents, all_actions),
        "webhook": lambda: export_soar_webhook_json(incidents, all_actions),
        "sarif": lambda: to_sarif(incidents),
        "cef": lambda: to_cef(incidents),
        "ocsf": lambda: to_ocsf(incidents),
        "html": lambda: to_html(incidents, all_actions),
    }
    output = formatters[args.format]()
    if args.output:
        with open(args.output, "w", encoding="utf-8") as fh:
            fh.write(output)
        print(f"Report saved to {args.output} ({len(incidents)} incidents, {len(all_actions)} pending actions)")
    else:
        print(output)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

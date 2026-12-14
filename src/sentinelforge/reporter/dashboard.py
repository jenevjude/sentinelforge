"""Self-contained interactive HTML case-management dashboard exporter (zero external dependencies)."""
from datetime import datetime, timezone
import html
from typing import Dict, List, Optional
from ..copilot.advisor import build_evidence_table
from ..copilot.executive import generate_executive_brief
from ..copilot.ioc import extract_incident_iocs
from ..models import Incident, ResponseAction
from ..response.escalation import EscalationAlert

_PRIORITY_ORDER = ("P1", "P2", "P3", "P4")


def _esc(value: object) -> str:
    return html.escape(str(value), quote=True)


def _render_action_rows(actions: List[ResponseAction]) -> str:
    if not actions:
        return "<p class=\"muted\">No response actions queued for this incident.</p>"
    rows: List[str] = []
    for act in actions:
        rollback_cmd = act.rollback_plan.get("rollback_command") if act.rollback_plan else ""
        approvals_txt = f"{len(act.approvals)}/{act.required_approvals}"
        rows.append(
            "<tr>"
            f"<td><code>{_esc(act.action_id)}</code></td>"
            f"<td><strong>{_esc(act.action_type)}</strong></td>"
            f"<td><code>{_esc(act.target)}</code></td>"
            f"<td><span class=\"badge status-{_esc(act.status.lower())}\">{_esc(act.status)}</span></td>"
            f"<td>{_esc(approvals_txt)}</td>"
            f"<td><code>{_esc(rollback_cmd or 'n/a')}</code></td>"
            "</tr>"
        )
    return (
        "<table class=\"data-table\"><thead><tr>"
        "<th>Action ID</th><th>Type</th><th>Target</th><th>Status</th><th>Approvals</th><th>Rollback</th>"
        "</tr></thead><tbody>"
        + "".join(rows)
        + "</tbody></table>"
    )


def _render_evidence_rows(inc: Incident) -> str:
    evidence = build_evidence_table(inc.signals)
    if not evidence:
        return "<p class=\"muted\">No correlated signals recorded.</p>"
    rows: List[str] = []
    for item in evidence:
        raw_pairs = ", ".join(f"{k}={v}" for k, v in sorted(item.get("raw_fields", {}).items()))
        rows.append(
            "<tr>"
            f"<td><code>{_esc(item['signal_id'])}</code></td>"
            f"<td>{_esc(item['timestamp'])}</td>"
            f"<td>{_esc(item['source'])}</td>"
            f"<td><span class=\"sev sev-{_esc(str(item['severity']).lower())}\">{_esc(item['severity'])}</span></td>"
            f"<td>{_esc(item['event_type'])}</td>"
            f"<td><code>{_esc(raw_pairs or '-')}</code></td>"
            "</tr>"
        )
    return (
        "<table class=\"data-table\"><thead><tr>"
        "<th>Signal ID</th><th>Timestamp</th><th>Source</th><th>Severity</th><th>Event</th><th>Raw Fields</th>"
        "</tr></thead><tbody>"
        + "".join(rows)
        + "</tbody></table>"
    )


def _render_incident_card(
    inc: Incident,
    actions: List[ResponseAction],
    escalations: List[EscalationAlert],
) -> str:
    inc_actions = [a for a in actions if a.incident_id == inc.incident_id]
    inc_escalations = [e for e in escalations if e.incident_id == inc.incident_id]
    iocs = extract_incident_iocs(inc)
    brief = generate_executive_brief(inc, inc_actions)
    tech_badges = "".join(f"<span class=\"chip\">{_esc(t)}</span>" for t in inc.mitre_techniques) or "<span class=\"muted\">None</span>"

    search_blob = " ".join(
        [
            inc.incident_id,
            inc.priority,
            inc.title,
            " ".join(inc.primary_entities),
            " ".join(inc.affected_hosts),
            " ".join(inc.mitre_techniques),
        ]
    ).lower()

    esc_html = ""
    if inc_escalations:
        esc_items = "".join(f"<li>{_esc(e.message)}</li>" for e in inc_escalations)
        esc_html = f"<div class=\"alert-box\"><strong>P1 SLA Escalations</strong><ul>{esc_items}</ul></div>"

    steps_html = "".join(f"<li>{_esc(step)}</li>" for step in inc.recommended_steps)
    ioc_summary = (
        f"IPs: {', '.join(iocs.ips) or 'None'} | "
        f"Domains: {', '.join(iocs.domains) or 'None'} | "
        f"Hashes: {', '.join(iocs.hashes) or 'None'} | "
        f"ARNs: {', '.join(iocs.arns) or 'None'}"
    )

    return (
        f"<article class=\"card\" data-priority=\"{_esc(inc.priority)}\" data-search=\"{_esc(search_blob)}\">"
        "<div class=\"card-head\">"
        f"<div class=\"card-title\"><span class=\"prio prio-{_esc(inc.priority.lower())}\">{_esc(inc.priority)}</span>"
        f"<h2>{_esc(inc.incident_id)} — {_esc(inc.title)}</h2></div>"
        f"<div class=\"score\">Risk <strong>{_esc(inc.risk_score)}</strong>/100</div>"
        "</div>"
        "<div class=\"meta-row\">"
        f"<span><strong>Entities:</strong> {_esc(', '.join(inc.primary_entities) or 'None')}</span>"
        f"<span><strong>Hosts/Planes:</strong> {_esc(', '.join(inc.affected_hosts) or 'None')}</span>"
        "</div>"
        f"<div class=\"chips\">{tech_badges}</div>"
        f"{esc_html}"
        "<details open><summary>Executive Brief &amp; IOCs</summary>"
        f"<pre class=\"brief\">{_esc(brief)}</pre>"
        f"<p class=\"ioc-line\"><strong>IOCs:</strong> <code>{_esc(ioc_summary)}</code></p>"
        "</details>"
        "<details><summary>Evidence Table &amp; Attack Chain</summary>"
        f"<pre class=\"brief\">{_esc(inc.attack_chain_summary)}</pre>"
        f"{_render_evidence_rows(inc)}"
        "</details>"
        "<details><summary>Approval-Gated Response Queue &amp; Playbook Steps</summary>"
        f"{_render_action_rows(inc_actions)}"
        f"<ul>{steps_html}</ul>"
        "</details>"
        "</article>"
    )


def to_html(
    incidents: List[Incident],
    actions: Optional[List[ResponseAction]] = None,
    escalations: Optional[List[EscalationAlert]] = None,
) -> str:
    """Render a zero-dependency interactive HTML SOC case-management dashboard."""
    action_list = actions or []
    escalation_list = escalations or []
    counts: Dict[str, int] = {p: 0 for p in _PRIORITY_ORDER}
    for inc in incidents:
        counts[inc.priority] = counts.get(inc.priority, 0) + 1

    cards_html = "".join(
        _render_incident_card(inc, action_list, escalation_list) for inc in incidents
    ) or "<p class=\"muted\">No correlated incidents match the current filter.</p>"

    generated_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>SentinelForge Case Management Dashboard</title>
<style>
  :root {{
    --bg: #0b1220; --panel: #111a2e; --border: #24324d;
    --text: #e6edf7; --muted: #93a4bf; --accent: #38bdf8;
    --p1: #ef4444; --p2: #f97316; --p3: #eab308; --p4: #22c55e;
  }}
  * {{ box-sizing: border-box; }}
  body {{ margin: 0; font-family: system-ui, -apple-system, Segoe UI, Roboto, sans-serif; background: var(--bg); color: var(--text); line-height: 1.45; }}
  header {{ padding: 1.25rem 2rem; border-bottom: 1px solid var(--border); background: #0f172a; display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 1rem; }}
  header h1 {{ margin: 0; font-size: 1.25rem; }}
  .muted {{ color: var(--muted); font-size: 0.9rem; }}
  main {{ max-width: 1200px; margin: 0 auto; padding: 1.5rem; }}
  .kpis {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(160px, 1fr)); gap: 0.75rem; margin-bottom: 1.25rem; }}
  .kpi {{ background: var(--panel); border: 1px solid var(--border); border-radius: 8px; padding: 0.85rem 1rem; }}
  .kpi .label {{ color: var(--muted); font-size: 0.78rem; text-transform: uppercase; letter-spacing: 0.04em; }}
  .kpi .val {{ font-size: 1.5rem; font-weight: 700; margin-top: 0.25rem; }}
  .toolbar {{ display: flex; flex-wrap: wrap; gap: 0.5rem; align-items: center; margin-bottom: 1.25rem; }}
  .filter-btn {{ background: var(--panel); color: var(--text); border: 1px solid var(--border); padding: 0.45rem 0.85rem; border-radius: 6px; cursor: pointer; font-weight: 600; }}
  .filter-btn.active {{ border-color: var(--accent); color: var(--accent); }}
  input[type="search"] {{ flex: 1; min-width: 220px; background: var(--panel); color: var(--text); border: 1px solid var(--border); border-radius: 6px; padding: 0.45rem 0.75rem; }}
  .card {{ background: var(--panel); border: 1px solid var(--border); border-radius: 10px; padding: 1rem 1.25rem; margin-bottom: 1rem; }}
  .card-head {{ display: flex; justify-content: space-between; align-items: center; gap: 1rem; flex-wrap: wrap; }}
  .card-title {{ display: flex; align-items: center; gap: 0.6rem; }}
  .card-title h2 {{ margin: 0; font-size: 1.05rem; }}
  .prio {{ padding: 0.2rem 0.55rem; border-radius: 4px; font-weight: 700; font-size: 0.78rem; color: #fff; }}
  .prio-p1 {{ background: var(--p1); }} .prio-p2 {{ background: var(--p2); }} .prio-p3 {{ background: var(--p3); color: #111; }} .prio-p4 {{ background: var(--p4); color: #111; }}
  .score {{ font-size: 0.95rem; color: var(--accent); }}
  .meta-row {{ display: flex; flex-wrap: wrap; gap: 1.25rem; margin: 0.6rem 0; font-size: 0.9rem; color: var(--muted); }}
  .chips {{ display: flex; flex-wrap: wrap; gap: 0.35rem; margin-bottom: 0.75rem; }}
  .chip {{ background: #1c2942; border: 1px solid var(--border); border-radius: 999px; padding: 0.15rem 0.55rem; font-size: 0.78rem; }}
  .alert-box {{ background: rgba(239, 68, 68, 0.14); border: 1px solid var(--p1); border-radius: 6px; padding: 0.6rem 0.9rem; margin-bottom: 0.75rem; }}
  details {{ border-top: 1px solid var(--border); padding-top: 0.55rem; margin-top: 0.55rem; }}
  summary {{ cursor: pointer; font-weight: 600; color: var(--accent); margin-bottom: 0.4rem; }}
  pre.brief {{ white-space: pre-wrap; background: #0d1526; border: 1px solid var(--border); border-radius: 6px; padding: 0.65rem; font-size: 0.84rem; }}
  .data-table {{ width: 100%; border-collapse: collapse; font-size: 0.84rem; margin: 0.5rem 0; }}
  .data-table th, .data-table td {{ border: 1px solid var(--border); padding: 0.4rem 0.55rem; text-align: left; vertical-align: top; }}
  .data-table th {{ background: #16223a; }}
  .badge {{ padding: 0.12rem 0.4rem; border-radius: 4px; background: #1e293b; font-size: 0.75rem; }}
  code {{ font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 0.82rem; }}
</style>
</head>
<body>
<header>
  <div>
    <h1>SentinelForge Case Management Dashboard</h1>
    <div class="muted">Generated {_esc(generated_at)} &middot; Zero-dependency offline SOC console</div>
  </div>
  <div class="muted" id="visible-count">{len(incidents)} incident(s) shown</div>
</header>
<main>
  <section class="kpis">
    <div class="kpi"><div class="label">Incidents</div><div class="val">{len(incidents)}</div></div>
    <div class="kpi"><div class="label">P1 Critical</div><div class="val">{counts['P1']}</div></div>
    <div class="kpi"><div class="label">P2 High</div><div class="val">{counts['P2']}</div></div>
    <div class="kpi"><div class="label">Queued Actions</div><div class="val">{len(action_list)}</div></div>
    <div class="kpi"><div class="label">SLA Escalations</div><div class="val">{len(escalation_list)}</div></div>
  </section>
  <section class="toolbar" aria-label="Case filters">
    <button type="button" class="filter-btn active" data-filter="ALL">All</button>
    <button type="button" class="filter-btn" data-filter="P1">P1</button>
    <button type="button" class="filter-btn" data-filter="P2">P2</button>
    <button type="button" class="filter-btn" data-filter="P3">P3</button>
    <button type="button" class="filter-btn" data-filter="P4">P4</button>
    <input type="search" id="case-search" placeholder="Filter by incident ID, host, user, or MITRE technique...">
  </section>
  <section id="case-list">
    {cards_html}
  </section>
</main>
<script>
(function() {{
  var activePriority = "ALL";
  var searchEl = document.getElementById("case-search");
  var buttons = document.querySelectorAll(".filter-btn");
  var cards = document.querySelectorAll("#case-list .card");
  var countEl = document.getElementById("visible-count");

  function applyFilters() {{
    var query = (searchEl.value || "").toLowerCase().trim();
    var shown = 0;
    cards.forEach(function(card) {{
      var prio = card.getAttribute("data-priority") || "";
      var hay = card.getAttribute("data-search") || "";
      var okPrio = activePriority === "ALL" || prio === activePriority;
      var okQuery = !query || hay.indexOf(query) !== -1;
      var visible = okPrio && okQuery;
      card.style.display = visible ? "" : "none";
      if (visible) shown += 1;
    }});
    countEl.textContent = shown + " incident(s) shown";
  }}

  buttons.forEach(function(btn) {{
    btn.addEventListener("click", function() {{
      buttons.forEach(function(b) {{ b.classList.remove("active"); }});
      btn.classList.add("active");
      activePriority = btn.getAttribute("data-filter") || "ALL";
      applyFilters();
    }});
  }});
  searchEl.addEventListener("input", applyFilters);
}})();
</script>
</body>
</html>
"""

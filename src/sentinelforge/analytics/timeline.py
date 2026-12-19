"""Chronological incident timeline reconstruction and Markdown/CSV exporters."""
import csv
from dataclasses import dataclass
from datetime import datetime, timezone
import io
from typing import List, Optional
from ..models import Incident


def _parse_iso_utc(ts: str) -> Optional[datetime]:
    if not isinstance(ts, str) or not ts.strip():
        return None
    try:
        dt = datetime.fromisoformat(ts.strip().replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except ValueError:
        return None


def _format_offset(seconds: Optional[float]) -> str:
    if seconds is None:
        return "T+?"
    total = max(0, int(round(seconds)))
    hours, rem = divmod(total, 3600)
    mins, secs = divmod(rem, 60)
    if hours > 0:
        return f"T+{hours}h {mins:02d}m {secs:02d}s"
    return f"T+{mins}m {secs:02d}s"


def _csv_safe(value: object) -> str:
    text = str(value if value is not None else "")
    if text.startswith(("=", "+", "-", "@")):
        return f"'{text}"
    return text


@dataclass(frozen=True)
class TimelineEvent:
    step: int
    timestamp: str
    offset_seconds: Optional[float]
    offset_label: str
    source: str
    actor_key: str
    host: str
    event_type: str
    severity: str
    mitre_technique: str
    signal_id: str


def build_incident_timeline(incident: Incident) -> List[TimelineEvent]:
    """Reconstruct an incident's ordered signal timeline with T+ offset annotations."""
    ordered = sorted(incident.signals, key=lambda s: str(s.timestamp or ""))
    t0: Optional[datetime] = None
    for sig in ordered:
        t0 = _parse_iso_utc(sig.timestamp)
        if t0 is not None:
            break

    events: List[TimelineEvent] = []
    for idx, sig in enumerate(ordered, start=1):
        dt = _parse_iso_utc(sig.timestamp)
        offset: Optional[float] = None
        if t0 is not None and dt is not None:
            offset = round((dt - t0).total_seconds(), 2)
        events.append(
            TimelineEvent(
                step=idx,
                timestamp=sig.timestamp,
                offset_seconds=offset,
                offset_label=_format_offset(offset),
                source=sig.source,
                actor_key=sig.actor_key,
                host=sig.host,
                event_type=sig.event_type,
                severity=sig.severity,
                mitre_technique=sig.mitre_technique or "-",
                signal_id=sig.signal_id,
            )
        )
    return events


def timeline_to_markdown(incident: Incident, events: List[TimelineEvent]) -> str:
    """Render an incident timeline as a Markdown table."""
    lines = [
        f"## Timeline for {incident.incident_id} ({incident.priority})",
        "",
        "| Step | Timestamp | Offset | Source | Actor | Host | Event | Severity | ATT&CK | Signal |",
        "| ---: | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |",
    ]
    for ev in events:
        lines.append(
            f"| {ev.step} | `{ev.timestamp}` | `{ev.offset_label}` | `{ev.source}` | "
            f"`{ev.actor_key}` | `{ev.host}` | `{ev.event_type}` | `{ev.severity}` | "
            f"`{ev.mitre_technique}` | `{ev.signal_id}` |"
        )
    return "\n".join(lines)


def timeline_to_csv(incidents: List[Incident]) -> str:
    """Export correlated incident timelines as a formula-safe CSV string."""
    buf = io.StringIO(newline="")
    writer = csv.writer(buf)
    writer.writerow(
        [
            "incident_id",
            "priority",
            "step",
            "timestamp",
            "offset_label",
            "source",
            "actor_key",
            "host",
            "event_type",
            "severity",
            "mitre_technique",
            "signal_id",
        ]
    )
    for inc in incidents:
        for ev in build_incident_timeline(inc):
            writer.writerow(
                [
                    _csv_safe(inc.incident_id),
                    _csv_safe(inc.priority),
                    ev.step,
                    _csv_safe(ev.timestamp),
                    _csv_safe(ev.offset_label),
                    _csv_safe(ev.source),
                    _csv_safe(ev.actor_key),
                    _csv_safe(ev.host),
                    _csv_safe(ev.event_type),
                    _csv_safe(ev.severity),
                    _csv_safe(ev.mitre_technique),
                    _csv_safe(ev.signal_id),
                ]
            )
    return buf.getvalue()

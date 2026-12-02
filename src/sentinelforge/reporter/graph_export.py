"""Incident entity-graph exporters in Mermaid and Graphviz DOT formats."""
import re
from typing import List, Set, Tuple
from ..models import Incident


def _safe_id(label: str) -> str:
    return re.sub(r"[^a-zA-Z0-9_]", "_", label)


def _extract_entity_edges(incident: Incident) -> Tuple[Set[str], List[Tuple[str, str, str]]]:
    """Extract unique nodes and labeled edges (src, dst, edge_label) from an Incident."""
    nodes: Set[str] = set()
    edges: List[Tuple[str, str, str]] = []
    seen_edges: Set[Tuple[str, str, str]] = set()

    for sig in incident.signals:
        actor = sig.actor_key
        host = f"host:{sig.host}"
        nodes.add(actor)
        nodes.add(host)
        edge_label = sig.mitre_technique or sig.event_type
        edge = (actor, host, f"{sig.event_type} ({edge_label})")
        if actor != host and edge not in seen_edges:
            seen_edges.add(edge)
            edges.append(edge)
    return nodes, edges


def to_mermaid(incident: Incident) -> str:
    """Render an incident entity-relationship graph as a Mermaid flowchart."""
    nodes, edges = _extract_entity_edges(incident)
    lines = ["flowchart LR"]
    for node in sorted(nodes):
        lines.append(f'    {_safe_id(node)}["{node}"]')
    for src, dst, label in edges:
        lines.append(f'    {_safe_id(src)} -->|"{label}"| {_safe_id(dst)}')
    return "\n".join(lines)


def to_dot(incident: Incident) -> str:
    """Render an incident entity-relationship graph as a Graphviz DOT digraph."""
    nodes, edges = _extract_entity_edges(incident)
    lines = [f'digraph "{incident.incident_id}" {{', "  rankdir=LR;"]
    for node in sorted(nodes):
        lines.append(f'  "{_safe_id(node)}" [label="{node}"];')
    for src, dst, label in edges:
        lines.append(f'  "{_safe_id(src)}" -> "{_safe_id(dst)}" [label="{label}"];')
    lines.append("}")
    return "\n".join(lines)

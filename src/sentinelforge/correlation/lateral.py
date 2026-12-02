"""Lateral-movement chain detection across source-IP to destination-host pivots."""
from dataclasses import dataclass
from typing import Dict, List
from ..models import SecuritySignal


@dataclass
class LateralMovementHop:
    source_ip: str
    from_host: str
    to_host: str
    actor: str
    timestamp: str
    signal_id: str


def extract_source_ip(signal: SecuritySignal) -> str:
    """Extract source IP from signal details if present."""
    for key in ("source_ip", "src_ip", "ip", "remote_ip"):
        val = signal.details.get(key)
        if val:
            return str(val)
    return ""


def detect_lateral_movement(signals: List[SecuritySignal]) -> List[LateralMovementHop]:
    """Identify multi-host pivot hops sharing an actor or source IP in chronological order."""
    ordered = sorted(signals, key=lambda s: s.timestamp)
    last_host_by_ip: Dict[str, str] = {}
    last_host_by_actor: Dict[str, str] = {}
    hops: List[LateralMovementHop] = []

    for sig in ordered:
        src_ip = extract_source_ip(sig)
        dest_host = str(sig.details.get("destination_host") or sig.host)
        actor = sig.actor_key

        prev_host = last_host_by_ip.get(src_ip) if src_ip else None
        if not prev_host and actor.startswith("user:"):
            prev_host = last_host_by_actor.get(actor)

        if prev_host and dest_host != prev_host and (src_ip or sig.event_type in {"lateral_movement", "remote_exec", "suspicious_login", "smb_exec"}):
            hops.append(
                LateralMovementHop(
                    source_ip=src_ip or "<actor-pivot>",
                    from_host=prev_host,
                    to_host=dest_host,
                    actor=actor,
                    timestamp=sig.timestamp,
                    signal_id=sig.signal_id,
                )
            )

        if src_ip:
            last_host_by_ip[src_ip] = dest_host
        if actor.startswith("user:"):
            last_host_by_actor[actor] = dest_host

    return hops

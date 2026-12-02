"""Alert deduplication within a configurable cooldown window."""
from datetime import datetime
from typing import Dict, List, Tuple
from ..models import SecuritySignal


def _parse_ts(ts: str) -> datetime:
    return datetime.fromisoformat(ts.replace("Z", "+00:00"))


def deduplicate_with_stats(
    signals: List[SecuritySignal],
    cooldown_seconds: float = 300.0,
) -> Tuple[List[SecuritySignal], int]:
    """Suppress repeated identical alerts occurring within cooldown_seconds of the last kept alert."""
    if cooldown_seconds <= 0:
        return list(signals), 0

    ordered = sorted(signals, key=lambda s: s.timestamp)
    last_kept: Dict[Tuple[str, str, str, str, str], SecuritySignal] = {}
    kept: List[SecuritySignal] = []
    suppressed = 0

    for sig in ordered:
        key = (sig.source, sig.actor_key, sig.host, sig.event_type, sig.severity)
        prev = last_kept.get(key)
        if prev is not None:
            dt = (_parse_ts(sig.timestamp) - _parse_ts(prev.timestamp)).total_seconds()
            if dt <= cooldown_seconds:
                prev.details["suppressed_duplicates"] = int(prev.details.get("suppressed_duplicates", 0)) + 1
                suppressed += 1
                continue
        last_kept[key] = sig
        kept.append(sig)

    return kept, suppressed


def deduplicate_signals(signals: List[SecuritySignal], cooldown_seconds: float = 300.0) -> List[SecuritySignal]:
    """Return deduplicated signals within the specified cooldown window."""
    kept, _ = deduplicate_with_stats(signals, cooldown_seconds=cooldown_seconds)
    return kept

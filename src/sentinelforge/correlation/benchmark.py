"""Synthetic high-volume signal generator and correlation latency benchmark."""
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import random
import time
from typing import Dict, List
from ..models import SecuritySignal
from .engine import correlate_signals


@dataclass(frozen=True)
class BenchmarkResult:
    signal_count: int
    incident_count: int
    elapsed_seconds: float
    budget_seconds: float
    passed: bool

    def to_dict(self) -> Dict[str, object]:
        return {
            "signal_count": self.signal_count,
            "incident_count": self.incident_count,
            "elapsed_seconds": self.elapsed_seconds,
            "budget_seconds": self.budget_seconds,
            "passed": self.passed,
        }


def generate_synthetic_signals(count: int = 10_000, seed: int = 42) -> List[SecuritySignal]:
    """Generate deterministic multi-source synthetic SOC signals across actors, hosts, and time."""
    rng = random.Random(seed)
    base_dt = datetime(2026, 1, 1, 0, 0, 0, tzinfo=timezone.utc)
    sources = ("edr", "cloud", "identity", "vulnerability")
    events = ("suspicious_login", "session_anomaly", "credential_dumping_attempt", "privilege_escalation", "normal_auth")
    severities = ("INFO", "INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL")
    techniques = ("T1078", "T1003", "T1078.004", "T1530", None)

    num_actors = max(100, count // 10)
    signals: List[SecuritySignal] = []
    for idx in range(count):
        actor_num = idx % num_actors
        host_num = actor_num % max(50, num_actors // 2)
        dt = base_dt + timedelta(seconds=idx * 5)
        source = sources[idx % len(sources)]
        sev = severities[rng.randrange(len(severities))]
        evt = events[rng.randrange(len(events))]
        tech = techniques[rng.randrange(len(techniques))]
        host = f"WS-{host_num:04d}" if source != "cloud" else "aws-console"
        signals.append(
            SecuritySignal(
                signal_id=f"bench-{idx:05d}",
                source=source,
                timestamp=dt.isoformat().replace("+00:00", "Z"),
                entity_type="user",
                entity_id=f"user:actor{actor_num:04d}@corp.com",
                host=host,
                event_type=evt,
                severity=sev,
                mitre_technique=tech,
                details={"source_ip": f"10.20.{actor_num // 250}.{(actor_num % 250) + 1}"},
            )
        )
    return signals


def run_correlation_benchmark(
    count: int = 10_000,
    budget_seconds: float = 2.0,
    seed: int = 42,
) -> BenchmarkResult:
    """Measure correlate_signals latency on `count` synthetic signals against `budget_seconds`."""
    signals = generate_synthetic_signals(count=count, seed=seed)
    t0 = time.perf_counter()
    incidents = correlate_signals(signals, min_severity="MEDIUM", window_hours=48.0)
    elapsed = round(time.perf_counter() - t0, 4)
    return BenchmarkResult(
        signal_count=len(signals),
        incident_count=len(incidents),
        elapsed_seconds=elapsed,
        budget_seconds=budget_seconds,
        passed=elapsed < budget_seconds,
    )

"""Custom risk scoring weights and priority thresholds loaded from TOML or JSON policy files."""
from dataclasses import dataclass, field
import json
from pathlib import Path
import tomllib
from typing import Dict


@dataclass
class ScoringPolicy:
    severity_weights: Dict[str, float] = field(
        default_factory=lambda: {
            "CRITICAL": 30.0,
            "HIGH": 20.0,
            "MEDIUM": 10.0,
            "LOW": 4.0,
            "INFO": 0.5,
        }
    )
    source_breadth_bonus: float = 8.0
    technique_bonus: float = 3.0
    kev_boost: float = 12.0
    epss_scale: float = 10.0
    p1_threshold: float = 85.0
    p2_threshold: float = 60.0
    p3_threshold: float = 30.0

    @classmethod
    def from_dict(cls, raw: Dict[str, object]) -> "ScoringPolicy":
        policy = cls()
        sev = raw.get("severity_weights")
        if isinstance(sev, dict):
            merged = dict(policy.severity_weights)
            for k, v in sev.items():
                merged[str(k).upper()] = float(v)
            policy.severity_weights = merged

        weights = raw.get("weights")
        src = weights if isinstance(weights, dict) else raw
        for field_name in (
            "source_breadth_bonus",
            "technique_bonus",
            "kev_boost",
            "epss_scale",
            "p1_threshold",
            "p2_threshold",
            "p3_threshold",
        ):
            if field_name in src:
                setattr(policy, field_name, float(src[field_name]))

        thresholds = raw.get("thresholds")
        if isinstance(thresholds, dict):
            for t_key in ("p1_threshold", "p2_threshold", "p3_threshold"):
                if t_key in thresholds:
                    setattr(policy, t_key, float(thresholds[t_key]))
        return policy


def load_scoring_policy(path: str) -> ScoringPolicy:
    """Load a ScoringPolicy from a .toml or .json file using stdlib parsers."""
    file_path = Path(path)
    if file_path.suffix.lower() == ".toml":
        with open(file_path, "rb") as fh:
            data = tomllib.load(fh)
    else:
        with open(file_path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
    return ScoringPolicy.from_dict(data if isinstance(data, dict) else {})

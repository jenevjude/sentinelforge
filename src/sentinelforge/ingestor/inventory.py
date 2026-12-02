"""Asset inventory loader (JSON and stdlib YAML subset) for host and bucket criticality weights."""
import json
from pathlib import Path
from typing import Dict


def _parse_simple_yaml(text: str) -> Dict[str, float]:
    """Parse flat or one-level nested YAML key: float mappings using stdlib only."""
    weights: Dict[str, float] = {}
    current_section: str | None = None
    for raw_line in text.splitlines():
        cleaned = raw_line.split("#", 1)[0].rstrip()
        if not cleaned.strip():
            continue
        indent = len(cleaned) - len(cleaned.lstrip(" "))
        stripped = cleaned.strip()
        if ":" not in stripped:
            continue
        key, val = stripped.split(":", 1)
        key = key.strip().strip("\"'")
        val = val.strip().strip("\"'")
        if not val:
            current_section = key
            continue
        if indent == 0:
            current_section = None
        try:
            weights[key] = float(val)
        except ValueError:
            if current_section and key == "weight":
                weights[current_section] = float(val)
    return weights


def load_asset_inventory(path: str) -> Dict[str, float]:
    """Load per-host and per-bucket criticality weights from a JSON or YAML file."""
    file_path = Path(path)
    text = file_path.read_text(encoding="utf-8")
    if file_path.suffix.lower() in {".yaml", ".yml"}:
        return _parse_simple_yaml(text)

    raw = json.loads(text)
    weights: Dict[str, float] = {}
    if isinstance(raw, dict):
        for k, v in raw.items():
            if isinstance(v, dict):
                for sub_k, sub_v in v.items():
                    weights[str(sub_k)] = float(sub_v)
            else:
                weights[str(k)] = float(v)
    return weights

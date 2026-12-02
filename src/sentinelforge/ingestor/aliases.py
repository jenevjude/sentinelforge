"""Configurable entity-alias resolution across email, SAMAccountName, and IAM ARN formats."""
import json
from typing import Dict, Iterable, List, Optional
from ..models import SecuritySignal


def normalize_identity_token(raw: str) -> str:
    """Normalize email, DOMAIN\\SAMAccountName, or AWS IAM ARN into a canonical user:<name> key."""
    token = raw.strip()
    if token.startswith("user:"):
        token = token[5:]
    if token.startswith("arn:aws:iam::") and ":user/" in token:
        token = token.split(":user/", 1)[1].split("/")[-1]
    elif "\\" in token:
        token = token.split("\\", 1)[1]
    if "@" in token:
        token = token.split("@", 1)[0]
    return f"user:{token.lower()}"


class AliasResolver:
    """Maps heterogeneous identity aliases to canonical actor keys."""

    def __init__(self, alias_map: Optional[Dict[str, str]] = None) -> None:
        self._map: Dict[str, str] = {}
        if alias_map:
            for alias, canonical in alias_map.items():
                canon = canonical if canonical.startswith("user:") else f"user:{canonical}"
                self._map[alias.strip().lower()] = canon.lower()

    @classmethod
    def from_json(cls, path: str) -> "AliasResolver":
        with open(path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
        return cls(data if isinstance(data, dict) else {})

    def resolve(self, raw_identity: str) -> str:
        key = raw_identity.strip().lower()
        if key in self._map:
            return self._map[key]
        stripped = key[5:] if key.startswith("user:") else key
        if stripped in self._map:
            return self._map[stripped]
        normalized = normalize_identity_token(raw_identity)
        norm_short = normalized[5:] if normalized.startswith("user:") else normalized
        if normalized in self._map:
            return self._map[normalized]
        if norm_short in self._map:
            return self._map[norm_short]
        return normalized

    def resolve_signal(self, signal: SecuritySignal) -> SecuritySignal:
        """Annotate a user/identity signal with its canonical actor key."""
        raw_user = signal.details.get("user") or signal.details.get("target_user")
        if raw_user:
            signal.details["canonical_user"] = self.resolve(str(raw_user))
        elif signal.entity_type == "user":
            signal.details["canonical_user"] = self.resolve(signal.entity_id)
        return signal

    def resolve_all(self, signals: Iterable[SecuritySignal]) -> List[SecuritySignal]:
        return [self.resolve_signal(s) for s in signals]

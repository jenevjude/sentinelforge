"""Automated Indicator of Compromise (IOC) extraction for correlated incidents."""
from dataclasses import dataclass, field
import json
import re
from typing import Dict, List, Set
from ..models import Incident

_IPV4_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")
_SHA256_RE = re.compile(r"\b[a-fA-F0-9]{64}\b")
_SHA1_RE = re.compile(r"\b[a-fA-F0-9]{40}\b")
_MD5_RE = re.compile(r"\b[a-fA-F0-9]{32}\b")
_ARN_RE = re.compile(r"arn:aws[a-z-]*:[a-z0-9-]+:[a-z0-9-]*:\d{0,12}:[^\s\"',}]+")
_DOMAIN_RE = re.compile(r"(?<![@\w.-])\b(?:[a-zA-Z0-9-]+\.)+(?:com|net|org|io|ru|cn|xyz|info|biz|top|dev|cloud)\b")


@dataclass
class IncidentIOCs:
    incident_id: str
    ips: List[str] = field(default_factory=list)
    hashes: List[str] = field(default_factory=list)
    domains: List[str] = field(default_factory=list)
    arns: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, List[str]]:
        return {
            "ips": self.ips,
            "hashes": self.hashes,
            "domains": self.domains,
            "arns": self.arns,
        }


def extract_incident_iocs(incident: Incident) -> IncidentIOCs:
    """Extract deduplicated IPv4s, file hashes, domains, and AWS ARNs from incident signals."""
    ips: Set[str] = set()
    hashes: Set[str] = set()
    domains: Set[str] = set()
    arns: Set[str] = set()

    for sig in incident.signals:
        blob = " ".join(
            [
                sig.entity_id,
                sig.host,
                json.dumps(sig.details, sort_keys=True),
            ]
        )
        ips.update(_IPV4_RE.findall(blob))
        arns.update(_ARN_RE.findall(blob))
        domains.update(m.lower() for m in _DOMAIN_RE.findall(blob))

        sha256_hits = {h.lower() for h in _SHA256_RE.findall(blob)}
        sha1_hits = {h.lower() for h in _SHA1_RE.findall(blob)}
        md5_hits = {h.lower() for h in _MD5_RE.findall(blob)}
        hashes.update(sha256_hits | sha1_hits | md5_hits)

    return IncidentIOCs(
        incident_id=incident.incident_id,
        ips=sorted(ips),
        hashes=sorted(hashes),
        domains=sorted(domains),
        arns=sorted(arns),
    )

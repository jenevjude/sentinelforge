"""Pluggable response adapter interface and built-in EDR, IdP, Cloud IAM, and Firewall stubs."""
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Dict, List, Optional
from ..models import ResponseAction


@dataclass(frozen=True)
class AdapterExecutionResult:
    adapter_name: str
    action_id: str
    action_type: str
    target: str
    success: bool
    provider_ref: str
    message: str
    executed_at: str
    dry_run: bool = False

    def to_dict(self) -> Dict[str, object]:
        return {
            "adapter_name": self.adapter_name,
            "action_id": self.action_id,
            "action_type": self.action_type,
            "target": self.target,
            "success": self.success,
            "provider_ref": self.provider_ref,
            "message": self.message,
            "executed_at": self.executed_at,
            "dry_run": self.dry_run,
        }


class ResponseAdapter(ABC):
    """Abstract base class for downstream containment adapters."""

    adapter_name: str = "base"
    supported_actions: frozenset[str] = frozenset()

    def supports(self, action_type: str) -> bool:
        return action_type in self.supported_actions

    @abstractmethod
    def execute(self, action: ResponseAction, dry_run: bool = False) -> AdapterExecutionResult:
        """Execute or dry-run the containment action against the downstream plane."""

    @abstractmethod
    def rollback(self, action: ResponseAction) -> AdapterExecutionResult:
        """Revert a previously executed containment action."""


class _StubPlaneAdapter(ResponseAdapter):
    """Shared deterministic stub implementation for offline defensive response planes."""

    def __init__(self, adapter_name: str, supported_actions: frozenset[str], verb: str, rollback_verb: str) -> None:
        self.adapter_name = adapter_name
        self.supported_actions = supported_actions
        self._verb = verb
        self._rollback_verb = rollback_verb
        self.history: List[AdapterExecutionResult] = []

    def _now(self) -> str:
        return datetime.now(timezone.utc).isoformat()

    def execute(self, action: ResponseAction, dry_run: bool = False) -> AdapterExecutionResult:
        prefix = "[DRY-RUN] " if dry_run else ""
        result = AdapterExecutionResult(
            adapter_name=self.adapter_name,
            action_id=action.action_id,
            action_type=action.action_type,
            target=action.target,
            success=True,
            provider_ref=f"{self.adapter_name}:{action.action_id}",
            message=f"{prefix}{self._verb} on {action.target}",
            executed_at=self._now(),
            dry_run=dry_run,
        )
        self.history.append(result)
        return result

    def rollback(self, action: ResponseAction) -> AdapterExecutionResult:
        result = AdapterExecutionResult(
            adapter_name=self.adapter_name,
            action_id=action.action_id,
            action_type=action.action_type,
            target=action.target,
            success=True,
            provider_ref=f"{self.adapter_name}:rollback:{action.action_id}",
            message=f"{self._rollback_verb} on {action.target}",
            executed_at=self._now(),
            dry_run=False,
        )
        self.history.append(result)
        return result


class EDRAdapter(_StubPlaneAdapter):
    """Endpoint Detection & Response containment stub (host network isolation)."""

    def __init__(self) -> None:
        super().__init__(
            adapter_name="edr-stub",
            supported_actions=frozenset({"isolate_host"}),
            verb="Applied host network containment",
            rollback_verb="Released host network containment",
        )


class IdPAdapter(_StubPlaneAdapter):
    """Identity Provider containment stub (session revocation / suspension)."""

    def __init__(self) -> None:
        super().__init__(
            adapter_name="idp-stub",
            supported_actions=frozenset({"disable_session"}),
            verb="Revoked active SSO sessions",
            rollback_verb="Re-enabled SSO principal with MFA reset",
        )


class CloudIAMAdapter(_StubPlaneAdapter):
    """Cloud IAM containment stub (policy detachment / privilege revocation)."""

    def __init__(self) -> None:
        super().__init__(
            adapter_name="cloud-iam-stub",
            supported_actions=frozenset({"revoke_iam_policy"}),
            verb="Detached elevated IAM policies",
            rollback_verb="Restored least-privilege IAM policy baseline",
        )


class FirewallAdapter(_StubPlaneAdapter):
    """Perimeter Firewall containment stub (IP blocklist enforcement)."""

    def __init__(self) -> None:
        super().__init__(
            adapter_name="firewall-stub",
            supported_actions=frozenset({"block_ip"}),
            verb="Added IP to perimeter deny policy",
            rollback_verb="Removed IP from perimeter deny policy",
        )


class AdapterRegistry:
    """Registry routing response actions to registered containment adapters."""

    def __init__(self, adapters: Optional[List[ResponseAdapter]] = None) -> None:
        self._adapters: List[ResponseAdapter] = []
        for adapter in adapters or []:
            self.register(adapter)

    def register(self, adapter: ResponseAdapter) -> None:
        self._adapters.append(adapter)

    def resolve(self, action_type: str) -> Optional[ResponseAdapter]:
        for adapter in reversed(self._adapters):
            if adapter.supports(action_type):
                return adapter
        return None

    def dispatch(self, action: ResponseAction, dry_run: bool = False) -> AdapterExecutionResult:
        adapter = self.resolve(action.action_type)
        if adapter is None:
            raise LookupError(f"No response adapter registered for action_type={action.action_type!r}")
        return adapter.execute(action, dry_run=dry_run)

    @classmethod
    def default(cls) -> "AdapterRegistry":
        return cls([EDRAdapter(), IdPAdapter(), CloudIAMAdapter(), FirewallAdapter()])

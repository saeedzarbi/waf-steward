"""Public, offline-first adapter contract. No device write interface."""

from __future__ import annotations

from abc import ABC, abstractmethod
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from waf_steward.models import Finding, RequestRecord
from waf_steward.triage import TriageOptions


@dataclass(frozen=True)
class PolicySnapshot:
    """Vendor-tagged policy snapshot; native semantics remain with the adapter."""

    adapter: str
    native: Any


@dataclass(frozen=True)
class RuleRef:
    """Identity of an observed rule, not proof it is installed or enabled."""

    id: str
    ruleset: str
    version: str


@dataclass(frozen=True)
class ExclusionScope:
    """Exact, observed application scope for human review, never executable configuration."""

    rule: RuleRef
    host: str
    method: str
    path: str
    parameter: str
    collection: str


class BaseWAFAdapter(ABC):
    name: str
    supports_policy = False

    def load_policy(self, path: str | Path) -> PolicySnapshot:
        raise ValueError(f"{self.name} policy import is not supported")

    @abstractmethod
    def load_events(self, paths: Iterable[str | Path], fmt: str = "auto") -> list[RequestRecord]:
        """Normalize local event files; never fetch or change a device."""

    @abstractmethod
    def triage(
        self,
        records: list[RequestRecord],
        policy: PolicySnapshot | None,
        options: TriageOptions,
        reviewed_cases: frozenset[str] = frozenset(),
    ) -> list[Finding]:
        """Produce advisory findings and, where supported, review-only proposals."""

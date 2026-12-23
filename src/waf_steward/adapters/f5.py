"""Compatibility adapter for the existing F5 implementation."""

from __future__ import annotations

from collections.abc import Iterable
from pathlib import Path

from waf_steward.adapters.base import BaseWAFAdapter, PolicySnapshot
from waf_steward.logs import load_requests
from waf_steward.models import Finding, RequestRecord
from waf_steward.policy import Policy, load_policy
from waf_steward.triage import TriageOptions, triage


class F5Adapter(BaseWAFAdapter):
    name = "f5"
    supports_policy = True

    def load_policy(self, path: str | Path) -> PolicySnapshot:
        return PolicySnapshot(self.name, load_policy(path))

    def load_events(self, paths: Iterable[str | Path], fmt: str = "auto") -> list[RequestRecord]:
        return load_requests(paths, fmt)

    def triage(
        self,
        records: list[RequestRecord],
        policy: PolicySnapshot | None,
        options: TriageOptions,
        reviewed_cases: frozenset[str] = frozenset(),
    ) -> list[Finding]:
        if reviewed_cases:
            raise ValueError("reviewed cases are only supported by the ModSecurity adapter")
        if policy is not None and (policy.adapter != self.name or not isinstance(policy.native, Policy)):
            raise ValueError("policy snapshot is not an F5 policy")
        return triage(records, policy.native if policy else None, options)

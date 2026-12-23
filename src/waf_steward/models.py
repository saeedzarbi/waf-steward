"""Core data model shared by the parsers and analyzers."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime
from enum import Enum
from typing import Any


class Severity(str, Enum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"

    @property
    def rank(self) -> int:
        return ["info", "low", "medium", "high"].index(self.value)

    @classmethod
    def parse(cls, value: str) -> Severity:
        return cls(value.lower())


@dataclass
class Violation:
    """One violation inside a request, normalised from any log format."""

    name: str  # e.g. VIOL_ATTACK_SIGNATURE
    sig_id: str | None = None
    sig_name: str | None = None
    parameter: str | None = None
    # Raw (unmasked) value kept in memory only for deterministic classification.
    # Never serialised; reports use masked samples.
    parameter_value: str | None = None
    context: str | None = None  # request / parameter / header / cookie / url
    metachar: str | None = None


@dataclass
class RequestRecord:
    """A single logged request (normalised)."""

    time: datetime | None
    client_ip: str | None
    method: str
    uri: str
    query_string: str
    status: str  # blocked / alerted / passed / unknown
    policy: str | None
    support_id: str | None
    violations: list[Violation] = field(default_factory=list)
    attack_types: list[str] = field(default_factory=list)
    raw_request: str | None = None
    response_code: str | None = None
    host: str | None = None
    content_type: str | None = None
    # Parameters parsed from query string / body (raw, in memory only).
    params: dict[str, list[str]] = field(default_factory=dict)
    # Optional engine observations. F5 records leave these unset.
    interrupted: bool | None = None
    engine_mode: str | None = None

    @property
    def is_blocked(self) -> bool:
        return self.status == "blocked"


@dataclass
class Evidence:
    """Evidence attached to every finding/proposal. All strings are masked."""

    count: int = 0
    distinct_clients: int = 0
    first_seen: str | None = None
    last_seen: str | None = None
    samples: list[str] = field(default_factory=list)
    support_ids: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)


@dataclass
class Proposal:
    """A narrowly scoped, human-reviewed change suggestion. Never applied by the tool."""

    kind: str  # e.g. parameter_signature_override, parameter_base64, url_signature_override
    summary: str
    scope: dict[str, Any]
    policy_fragment: dict[str, Any]
    validated: bool = False
    validation_errors: list[str] = field(default_factory=list)


@dataclass
class Finding:
    id: str
    category: str  # triage / audit / profile
    rule: str
    title: str
    severity: Severity
    detail: str
    evidence: Evidence = field(default_factory=Evidence)
    proposal: Proposal | None = None
    tags: list[str] = field(default_factory=list)
    score: float | None = None

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["severity"] = self.severity.value
        return d

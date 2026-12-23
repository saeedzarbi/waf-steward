"""Vendor-neutral WAF policy snapshots.

The model records what was observed in source data. It does not force F5 and
ModSecurity into equivalent semantics, and it does not treat an incomplete
import as an effective installed policy.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from typing import Any


def _stable(value: Any) -> Any:
    if isinstance(value, dict):
        return {k: _stable(value[k]) for k in sorted(value)}
    if isinstance(value, (list, tuple)):
        return [_stable(v) for v in value]
    return value


@dataclass(frozen=True)
class Provenance:
    """Where a fact came from. `kind` is never upgraded without evidence."""

    kind: str  # observed / inferred / missing / unsupported / analyst
    file: str | None = None
    line: int | None = None

    def to_dict(self) -> dict[str, Any]:
        return {"kind": self.kind, "file": self.file, "line": self.line}


@dataclass(frozen=True)
class CanonicalRule:
    id: str
    enabled: bool | None
    severity: str | None = None
    phase: str | None = None
    tags: tuple[str, ...] = ()
    targets: tuple[str, ...] = ()
    provenance: Provenance = Provenance("observed")

    def sort_key(self) -> tuple[str, str, str]:
        return (self.id, self.provenance.file or "", str(self.provenance.line or 0))

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "enabled": self.enabled,
            "severity": self.severity,
            "phase": self.phase,
            "tags": list(self.tags),
            "targets": list(self.targets),
            "provenance": self.provenance.to_dict(),
        }


@dataclass(frozen=True)
class CanonicalExclusion:
    id: str
    kind: str
    rule_id: str | None = None
    tag: str | None = None
    host: str | None = None
    method: str | None = None
    path: str | None = None
    parameter: str | None = None
    collection: str | None = None
    target: str | None = None
    broad: bool = False
    uncertain: bool = False
    provenance: Provenance = Provenance("observed")

    def sort_key(self) -> tuple[str, str, str, str]:
        return (self.kind, self.rule_id or "", self.tag or "", self.id)

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "kind": self.kind,
            "rule_id": self.rule_id,
            "tag": self.tag,
            "host": self.host,
            "method": self.method,
            "path": self.path,
            "parameter": self.parameter,
            "collection": self.collection,
            "target": self.target,
            "broad": self.broad,
            "uncertain": self.uncertain,
            "provenance": self.provenance.to_dict(),
        }


@dataclass(frozen=True)
class UnsupportedItem:
    directive: str
    detail: str
    provenance: Provenance

    def to_dict(self) -> dict[str, Any]:
        return {
            "directive": self.directive,
            "detail": self.detail,
            "provenance": self.provenance.to_dict(),
        }


@dataclass(frozen=True)
class CanonicalPolicy:
    adapter: str
    vendor: str
    engine: str
    policy_id: str
    completeness: str  # complete / incomplete
    engine_version: str | None = None
    ruleset: str | None = None
    ruleset_version: str | None = None
    mode: str | None = None
    rules: tuple[CanonicalRule, ...] = ()
    exclusions: tuple[CanonicalExclusion, ...] = ()
    settings: tuple[tuple[str, str], ...] = ()
    unsupported: tuple[UnsupportedItem, ...] = ()
    unknown_fields: tuple[str, ...] = ()
    source_files: tuple[str, ...] = ()
    notes: tuple[str, ...] = ()
    imported_at: str | None = None

    def comparable_dict(self) -> dict[str, Any]:
        """Deterministic representation used for hashing and comparison.

        Import timestamps are omitted so two identical policies hash equally.
        """
        rules = tuple(sorted(self.rules, key=lambda r: r.sort_key()))
        exclusions = tuple(sorted(self.exclusions, key=lambda e: e.sort_key()))
        unsupported = tuple(
            sorted(
                self.unsupported,
                key=lambda u: (u.directive, u.detail, u.provenance.file or "", u.provenance.line or 0),
            )
        )
        return {
            "adapter": self.adapter,
            "vendor": self.vendor,
            "engine": self.engine,
            "engine_version": self.engine_version,
            "ruleset": self.ruleset,
            "ruleset_version": self.ruleset_version,
            "policy_id": self.policy_id,
            "mode": self.mode,
            "completeness": self.completeness,
            "rules": [r.to_dict() for r in rules],
            "exclusions": [e.to_dict() for e in exclusions],
            "settings": [{"name": k, "value": v} for k, v in sorted(self.settings)],
            "unsupported": [u.to_dict() for u in unsupported],
            "unknown_fields": sorted(self.unknown_fields),
            "source_files": sorted(self.source_files),
            "notes": list(self.notes),
        }

    def snapshot_hash(self) -> str:
        payload = self.comparable_dict()
        payload.pop("policy_id", None)
        payload.pop("source_files", None)
        encoded = json.dumps(_stable(payload), separators=(",", ":"), ensure_ascii=True)
        return hashlib.sha256(encoded.encode("utf-8")).hexdigest()

    def to_dict(self) -> dict[str, Any]:
        data = self.comparable_dict()
        data["imported_at"] = self.imported_at
        data["snapshot_hash"] = self.snapshot_hash()
        return data


def policy_from_dict(data: dict[str, Any]) -> CanonicalPolicy:
    def prov(raw: dict[str, Any] | None) -> Provenance:
        raw = raw or {}
        return Provenance(str(raw.get("kind") or "observed"), raw.get("file"), raw.get("line"))

    rules = tuple(
        CanonicalRule(
            id=str(item["id"]),
            enabled=item.get("enabled"),
            severity=item.get("severity"),
            phase=item.get("phase"),
            tags=tuple(item.get("tags") or ()),
            targets=tuple(item.get("targets") or ()),
            provenance=prov(item.get("provenance")),
        )
        for item in data.get("rules") or []
    )
    exclusions = tuple(
        CanonicalExclusion(
            id=str(item["id"]),
            kind=str(item["kind"]),
            rule_id=item.get("rule_id"),
            tag=item.get("tag"),
            host=item.get("host"),
            method=item.get("method"),
            path=item.get("path"),
            parameter=item.get("parameter"),
            collection=item.get("collection"),
            target=item.get("target"),
            broad=bool(item.get("broad")),
            uncertain=bool(item.get("uncertain")),
            provenance=prov(item.get("provenance")),
        )
        for item in data.get("exclusions") or []
    )
    unsupported = tuple(
        UnsupportedItem(str(item["directive"]), str(item.get("detail") or ""), prov(item.get("provenance")))
        for item in data.get("unsupported") or []
    )
    settings = tuple((str(item["name"]), str(item["value"])) for item in data.get("settings") or [])
    return CanonicalPolicy(
        adapter=str(data["adapter"]),
        vendor=str(data["vendor"]),
        engine=str(data["engine"]),
        policy_id=str(data["policy_id"]),
        completeness=str(data.get("completeness") or "incomplete"),
        engine_version=data.get("engine_version"),
        ruleset=data.get("ruleset"),
        ruleset_version=data.get("ruleset_version"),
        mode=data.get("mode"),
        rules=rules,
        exclusions=exclusions,
        settings=settings,
        unsupported=unsupported,
        unknown_fields=tuple(data.get("unknown_fields") or ()),
        source_files=tuple(data.get("source_files") or ()),
        notes=tuple(data.get("notes") or ()),
        imported_at=data.get("imported_at"),
    )


def dumps_policy(policy: CanonicalPolicy) -> str:
    return json.dumps(policy.to_dict(), indent=2, ensure_ascii=False) + "\n"

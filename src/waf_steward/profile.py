"""Inferred application profile.

For legacy applications with no OpenAPI, the profile is learned from traffic:
endpoints (method + URL template), parameters, coarse value types and lengths.
Raw values are never stored, only their type and length. Optionally an OpenAPI
spec is used as a second source, and both are compared with the ASM policy.

Note: ASM remote logs often contain only requests with violations. For a
representative profile, use logs from a transparent policy or a logging profile
that logs all requests ("request type: all requests").
"""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field
from typing import Any

from waf_steward.benign import value_type
from waf_steward.models import Evidence, Finding, RequestRecord, Severity
from waf_steward.openapi import SpecEndpoint
from waf_steward.policy import Policy
from waf_steward.util import path_template, short_hash, template_matches

RISKY_TYPES = {"html", "base64", "json", "xml", "free_text", "persian_text"}


@dataclass
class ParamProfile:
    name: str
    count: int = 0
    types: Counter[str] = field(default_factory=Counter)
    min_len: int | None = None
    max_len: int = 0

    def observe(self, value: str) -> None:
        self.count += 1
        self.types[value_type(value)] += 1
        n = len(value)
        self.min_len = n if self.min_len is None else min(self.min_len, n)
        self.max_len = max(self.max_len, n)

    @property
    def dominant_type(self) -> str:
        return self.types.most_common(1)[0][0] if self.types else "unknown"

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "count": self.count,
            "types": dict(self.types),
            "dominant_type": self.dominant_type,
            "min_length": self.min_len,
            "max_length": self.max_len,
        }


@dataclass
class EndpointProfile:
    method: str
    template: str
    count: int = 0
    statuses: Counter[str] = field(default_factory=Counter)
    content_types: Counter[str] = field(default_factory=Counter)
    params: dict[str, ParamProfile] = field(default_factory=dict)
    clients: set[str] = field(default_factory=set)

    def to_dict(self) -> dict[str, Any]:
        return {
            "method": self.method,
            "url": self.template,
            "count": self.count,
            "distinct_clients": len(self.clients),
            "statuses": dict(self.statuses),
            "content_types": dict(self.content_types),
            "parameters": [p.to_dict() for p in sorted(self.params.values(), key=lambda p: p.name)],
        }


@dataclass
class AppProfile:
    endpoints: dict[tuple[str, str], EndpointProfile] = field(default_factory=dict)
    records: int = 0
    first_seen: str | None = None
    last_seen: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "records": self.records,
            "window": {"first_seen": self.first_seen, "last_seen": self.last_seen},
            "endpoints": [
                e.to_dict() for e in sorted(self.endpoints.values(), key=lambda e: (e.template, e.method))
            ],
        }


def infer_profile(records: list[RequestRecord]) -> AppProfile:
    prof = AppProfile(records=len(records))
    times = sorted(r.time for r in records if r.time)
    if times:
        prof.first_seen, prof.last_seen = times[0].isoformat(sep=" "), times[-1].isoformat(sep=" ")
    for r in records:
        key = (r.method, path_template(r.uri))
        ep = prof.endpoints.setdefault(key, EndpointProfile(*key))
        ep.count += 1
        ep.statuses[r.status] += 1
        if r.content_type:
            ep.content_types[r.content_type.split(";")[0].strip()] += 1
        if r.client_ip:
            ep.clients.add(r.client_ip)
        for name, values in r.params.items():
            pp = ep.params.setdefault(name, ParamProfile(name))
            for v in values:
                pp.observe(v)
    return prof


def _finding(
    rule: str, title: str, sev: Severity, detail: str, target: str, ev: Evidence | None = None
) -> Finding:
    return Finding(
        id=f"{rule}-{short_hash(rule, target)}",
        category="profile",
        rule=rule,
        title=title,
        severity=sev,
        detail=detail,
        evidence=ev or Evidence(notes=[target]),
        tags=["profile"],
    )


def diff_profile_policy(prof: AppProfile, policy: Policy) -> list[Finding]:
    """PRF001 endpoint only covered by a wildcard / not at all.
    PRF002 parameter not modelled explicitly in the policy.
    PRF003 parameter carries a value type that commonly triggers false positives
           (HTML, base64, JSON, free text) but the policy has no matching setting.
    PRF004 explicit policy URL never seen in traffic.
    """
    out: list[Finding] = []
    for ep in prof.endpoints.values():
        probe = ep.template.replace("{id}", "1")
        pu = policy.url_for(probe, ep.method)
        ev = Evidence(
            count=ep.count,
            distinct_clients=len(ep.clients),
            first_seen=prof.first_seen,
            last_seen=prof.last_seen,
        )
        if pu is None or pu.is_wildcard:
            out.append(
                _finding(
                    "PRF001",
                    f"{ep.method} {ep.template} is not modelled explicitly in the policy",
                    Severity.LOW,
                    "Only " + (f"wildcard '{pu.name}'" if pu else "no URL entry") + " covers it. "
                    "Explicit entries let you scope exceptions and limits to this endpoint.",
                    f"{ep.method} {ep.template}",
                    ev,
                )
            )
        for pp in ep.params.values():
            pol_p = policy.parameter_for(pp.name, ep.template)
            pev = Evidence(
                count=pp.count,
                first_seen=prof.first_seen,
                last_seen=prof.last_seen,
                notes=[f"types={dict(pp.types)}, length {pp.min_len}..{pp.max_len}"],
            )
            if pol_p is None or pol_p.is_wildcard:
                out.append(
                    _finding(
                        "PRF002",
                        f"Parameter '{pp.name}' on {ep.method} {ep.template} is not in the policy",
                        Severity.LOW,
                        "Covered only by "
                        + (f"wildcard '{pol_p.name}'" if pol_p else "default handling")
                        + ".",
                        f"{ep.method} {ep.template} {pp.name}",
                        pev,
                    )
                )
            dom = pp.dominant_type
            if dom in RISKY_TYPES:
                handled = (
                    pol_p is not None
                    and not pol_p.is_wildcard
                    and (
                        (dom == "base64" and pol_p.is_base64)
                        or (dom in ("json", "xml") and (pol_p.value_type or "").lower() in ("json", "xml"))
                        or bool(pol_p.signature_overrides)
                        or bool(pol_p.value_metachar_overrides)
                    )
                )
                if not handled:
                    out.append(
                        _finding(
                            "PRF003",
                            f"Parameter '{pp.name}' on {ep.method} {ep.template} carries {dom} values",
                            Severity.MEDIUM if dom in ("html", "base64", "json", "xml") else Severity.LOW,
                            "This value shape commonly triggers signature/meta-character false positives. "
                            "Model the parameter explicitly (e.g. isBase64, JSON value type, scoped overrides).",
                            f"{ep.method} {ep.template} {pp.name} {dom}",
                            pev,
                        )
                    )
    seen = list(prof.endpoints.values())
    for u in policy.urls:
        if u.is_wildcard:
            continue
        if not any(
            u.matches(e.template.replace("{id}", "1"), e.method) or u.name == e.template for e in seen
        ):
            out.append(
                _finding(
                    "PRF004",
                    f"Policy URL '{u.name}' was not seen in traffic",
                    Severity.INFO,
                    "Possibly stale. Confirm with the application owner before removing.",
                    f"url {u.name}",
                )
            )
    return _sorted(out)


def diff_openapi(spec: list[SpecEndpoint], prof: AppProfile | None, policy: Policy | None) -> list[Finding]:
    """OAS001 spec endpoint missing from the policy (only wildcard / no entry).
    OAS002 spec parameter missing from the policy.
    OAS003 endpoint seen in traffic but absent from the spec (undocumented / shadow API).
    OAS004 explicit policy URL absent from the spec.
    """
    out: list[Finding] = []
    if policy is not None:
        for ep in spec:
            probe = _probe(ep.path)
            pu = policy.url_for(probe, ep.method)
            if pu is None or pu.is_wildcard:
                out.append(
                    _finding(
                        "OAS001",
                        f"Spec endpoint {ep.method} {ep.path} has no explicit policy URL",
                        Severity.LOW,
                        "Declared in OpenAPI but only covered by "
                        + (f"wildcard '{pu.name}'." if pu else "default handling."),
                        f"{ep.method} {ep.path}",
                    )
                )
            for sp in ep.params:
                if sp.location in ("header", "cookie", "path"):
                    continue
                pp = policy.parameter_for(sp.name, probe)
                if pp is None or pp.is_wildcard:
                    out.append(
                        _finding(
                            "OAS002",
                            f"Spec parameter '{sp.name}' ({sp.location}) on {ep.method} "
                            f"{ep.path} not in policy",
                            Severity.LOW,
                            f"Type {sp.type or '?'}"
                            + (f", maxLength {sp.max_length}" if sp.max_length else "")
                            + ". Add it so length/type limits are enforced instead of defaults.",
                            f"{ep.method} {ep.path} {sp.name}",
                        )
                    )
        for u in policy.urls:
            if u.is_wildcard:
                continue
            if not any(template_matches(e.path, u.name) for e in spec):
                out.append(
                    _finding(
                        "OAS004",
                        f"Policy URL '{u.name}' is not in the OpenAPI spec",
                        Severity.INFO,
                        "Either the spec is incomplete or the policy entry is stale.",
                        f"url {u.name}",
                    )
                )
    if prof is not None:
        for e in prof.endpoints.values():
            if not any(s.method == e.method and template_matches(s.path, e.template) for s in spec):
                out.append(
                    _finding(
                        "OAS003",
                        f"{e.method} {e.template} seen in traffic but not in the spec",
                        Severity.MEDIUM,
                        "Undocumented endpoint. Confirm it is expected before creating exceptions for it.",
                        f"{e.method} {e.template}",
                        Evidence(count=e.count, distinct_clients=len(e.clients)),
                    )
                )
    return _sorted(out)


def _sorted(findings: list[Finding]) -> list[Finding]:
    return sorted(findings, key=lambda f: (-f.severity.rank, f.rule, f.title))


def _probe(path: str) -> str:
    import re

    return re.sub(r"\{[^/}]+\}", "1", path)

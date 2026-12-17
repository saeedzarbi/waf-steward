"""Exception debt audit over an ASM policy.

Rules (IDs are stable and appear in reports):

AUD001 signature disabled policy-wide
AUD002 wildcard URL carrying signature exceptions or with signature checks off
AUD003 wildcard parameter carrying exceptions (signatures, metachars, checks off)
AUD004 explicit parameter / cookie / header with all signature checks off
AUD005 exception without a description (no recorded reason / owner)
AUD006 exception with no matching traffic in the supplied logs
AUD007 broad IP exception (never block / trusted) on a large network
AUD008 critical violation not set to block while the policy is in blocking mode
AUD009 signature set not blocking
AUD010 policy in transparent mode
AUD011 allowed dangerous meta characters on a parameter
AUD012 entity left in staging
"""

from __future__ import annotations

from dataclasses import dataclass

from waf_steward.models import Evidence, Finding, RequestRecord, Severity
from waf_steward.policy import EntityWithChecks, Policy, PolicyParameter, PolicyUrl
from waf_steward.proposals import DANGEROUS_METACHARS
from waf_steward.util import build_evidence, short_hash

CRITICAL_VIOLATIONS = {
    "VIOL_ATTACK_SIGNATURE",
    "VIOL_THREAT_CAMPAIGN",
    "VIOL_PARAMETER_VALUE_METACHAR",
    "VIOL_EVASION",
    "VIOL_HTTP_PROTOCOL",
    "VIOL_FILETYPE",
    "VIOL_METHOD",
    "VIOL_MALICIOUS_IP",
}


@dataclass
class _Ctx:
    policy: Policy
    records: list[RequestRecord] | None
    findings: list[Finding]

    def add(
        self,
        rule: str,
        title: str,
        severity: Severity,
        detail: str,
        target: str,
        evidence: Evidence | None = None,
    ) -> None:
        self.findings.append(
            Finding(
                id=f"{rule}-{short_hash(self.policy.name, rule, target)}",
                category="audit",
                rule=rule,
                title=title,
                severity=severity,
                detail=detail,
                evidence=evidence or Evidence(notes=[f"policy: {self.policy.name}", f"entity: {target}"]),
                tags=["exception-debt"],
            )
        )


def _has_exception_url(u: PolicyUrl) -> bool:
    return not u.attack_signatures_check or any(not o.enabled for o in u.signature_overrides)


def _has_exception_param(p: PolicyParameter) -> bool:
    return (
        not p.attack_signatures_check
        or any(not o.enabled for o in p.signature_overrides)
        or any(m.get("isAllowed") for m in p.value_metachar_overrides)
        or not p.check_metachars
    )


def _disabled_sigs(overrides: list) -> str:
    ids = [str(o.signature_id) for o in overrides if not o.enabled]
    return ", ".join(ids) if ids else "-"


def audit(policy: Policy, records: list[RequestRecord] | None = None) -> list[Finding]:
    ctx = _Ctx(policy, records, [])
    _global_signatures(ctx)
    _urls(ctx)
    _parameters(ctx)
    _entities(ctx, policy.cookies + policy.headers)
    _whitelist(ctx)
    _blocking(ctx)
    if records is not None:
        _usage(ctx)
    ctx.findings.sort(key=lambda f: (-f.severity.rank, f.rule, f.id))
    return ctx.findings


def _global_signatures(ctx: _Ctx) -> None:
    for s in ctx.policy.signatures:
        if not s.enabled:
            ctx.add(
                "AUD001",
                f"Signature {s.signature_id} disabled for the whole policy",
                Severity.HIGH,
                "A policy-wide disable removes this detection from every URL and parameter. "
                "Replace it with a URL/parameter-scoped signature override where the false positive occurs.",
                f"signature:{s.signature_id}",
            )


def _protocol_twins(urls: list[PolicyUrl]) -> list[list[PolicyUrl]]:
    """Group URL entries that differ only by protocol (http / https).

    F5 templates define the wildcard URL ``*`` twice, once per protocol. When the twins carry
    the same settings they are one logical URL and should produce one finding.
    """
    groups: dict[tuple[object, ...], list[PolicyUrl]] = {}
    for u in urls:
        key = (
            u.name,
            u.method,
            u.type,
            u.attack_signatures_check,
            tuple(sorted((o.signature_id or 0, o.enabled) for o in u.signature_overrides)),
            u.perform_staging,
            u.description.strip(),
        )
        groups.setdefault(key, []).append(u)
    return list(groups.values())


def _urls(ctx: _Ctx) -> None:
    for twins in _protocol_twins(ctx.policy.urls):
        u = twins[0]
        protocols = sorted({t.protocol for t in twins})
        suffix = f" ({'/'.join(protocols)})" if len(protocols) > 1 else ""
        target = f"url:{u.method} {u.name}"
        if u.is_wildcard and _has_exception_url(u):
            broad = u.name.strip() in ("*", "/*")
            what = (
                "signature checks disabled"
                if not u.attack_signatures_check
                else (f"signatures disabled: {_disabled_sigs(u.signature_overrides)}")
            )
            ctx.add(
                "AUD002",
                f"Wildcard URL '{u.name}'{suffix} carries signature exceptions ({what})",
                Severity.HIGH if broad or not u.attack_signatures_check else Severity.MEDIUM,
                "Exceptions on wildcard URLs apply to every matching path, including endpoints added later.",
                target,
            )
        elif not u.attack_signatures_check:
            ctx.add(
                "AUD004",
                f"All signature checks disabled on URL '{u.name}'{suffix}",
                Severity.MEDIUM,
                "Disable only the specific signatures that cause false positives, not all checks.",
                target,
            )
        if _has_exception_url(u) and not u.description.strip():
            ctx.add(
                "AUD005",
                f"URL exception on '{u.name}'{suffix} has no description",
                Severity.LOW,
                "No recorded reason, owner or review date. Exception debt grows from entries like this.",
                target,
            )
        if u.perform_staging:
            ctx.add(
                "AUD012",
                f"URL '{u.name}'{suffix} is in staging",
                Severity.LOW,
                "Violations on staged entities are not enforced. Confirm staging is still intended.",
                target,
            )


def _is_default_wildcard_parameter(p: PolicyParameter) -> bool:
    """The global wildcard parameter ``*`` as F5's default templates ship it.

    In the Rapid Deployment and Fundamental templates this entry has
    ``metacharsOnParameterValueCheck: false`` and nothing else relaxed: signature checks are
    on, no signature is overridden and no meta character is explicitly allowed. That is a
    template default, not an exception someone added, so it is reported once at low severity
    instead of as a high "exception". Any additional relaxation is treated as before.
    """
    return (
        p.name.strip() == "*"
        and p.level == "global"
        and p.attack_signatures_check
        and not any(not o.enabled for o in p.signature_overrides)
        and not any(m.get("isAllowed") for m in p.value_metachar_overrides)
        and not p.check_metachars
    )


def _parameters(ctx: _Ctx) -> None:
    for p in ctx.policy.parameters:
        scope = f" on {p.url}" if p.level == "url" and p.url else " (global)"
        target = f"parameter:{p.name}{scope}"
        if _is_default_wildcard_parameter(p):
            ctx.add(
                "AUD003",
                "Global wildcard parameter '*' does not check meta characters (template default)",
                Severity.LOW,
                "Signature checks are still on, but the 'Illegal meta character in value' violation "
                "is not evaluated for parameters that have no explicit definition. This is how F5's "
                "Rapid Deployment and Fundamental templates ship. Enable the meta character check if "
                "your policy relies on that violation.",
                target,
            )
        elif p.is_wildcard and _has_exception_param(p):
            broad = p.name.strip() == "*"
            ctx.add(
                "AUD003",
                f"Wildcard parameter '{p.name}'{scope} carries exceptions",
                Severity.HIGH
                if broad or (p.level == "global" and not p.attack_signatures_check)
                else Severity.MEDIUM,
                "Every parameter matching this wildcard inherits the exception "
                f"(signature checks {'off' if not p.attack_signatures_check else 'on'}, "
                f"disabled signatures: {_disabled_sigs(p.signature_overrides)}).",
                target,
            )
        elif not p.attack_signatures_check:
            ctx.add(
                "AUD004",
                f"All signature checks disabled on parameter '{p.name}'{scope}",
                Severity.MEDIUM if p.level == "url" else Severity.HIGH,
                "Prefer specific signature overrides or base64 decoding (isBase64) over disabling all checks.",
                target,
            )
        allowed = sorted(
            str(m.get("metachar", "")).lower()
            for m in p.value_metachar_overrides
            if m.get("isAllowed") and str(m.get("metachar", "")).lower() in DANGEROUS_METACHARS
        )
        if allowed:
            ctx.add(
                "AUD011",
                f"Parameter '{p.name}'{scope} allows dangerous meta characters {', '.join(allowed)}",
                Severity.MEDIUM if not p.is_wildcard else Severity.HIGH,
                "These characters are building blocks of XSS/SQLi. Make sure signatures still inspect this parameter.",
                target,
            )
        if _has_exception_param(p) and not p.description.strip() and not _is_default_wildcard_parameter(p):
            ctx.add(
                "AUD005",
                f"Parameter exception '{p.name}'{scope} has no description",
                Severity.LOW,
                "No recorded reason, owner or review date.",
                target,
            )
        if p.perform_staging:
            ctx.add(
                "AUD012",
                f"Parameter '{p.name}'{scope} is in staging",
                Severity.LOW,
                "Violations on staged entities are not enforced.",
                target,
            )


def _entities(ctx: _Ctx, entities: list[EntityWithChecks]) -> None:
    for e in entities:
        target = f"{e.kind}:{e.name}"
        if not e.attack_signatures_check and e.is_wildcard:
            ctx.add(
                "AUD003" if e.kind == "cookie" else "AUD004",
                f"Signature checks disabled on wildcard {e.kind} '{e.name}'",
                Severity.MEDIUM,
                f"Every {e.kind} matching '{e.name}' is exempt from attack signatures.",
                target,
            )
        has_exc = not e.attack_signatures_check or any(not o.enabled for o in e.signature_overrides)
        # The built-in "cookie" header has signature checks off in every F5 template, because
        # cookies are inspected as cookie entities. That is not an undocumented exception.
        if (
            e.kind == "header"
            and e.name.strip().lower() == "cookie"
            and not any(not o.enabled for o in e.signature_overrides)
        ):
            has_exc = False
        if has_exc and not e.description.strip():
            ctx.add(
                "AUD005",
                f"{e.kind.title()} exception '{e.name}' has no description",
                Severity.LOW,
                "No recorded reason, owner or review date.",
                target,
            )


def _whitelist(ctx: _Ctx) -> None:
    for ip in ctx.policy.whitelist_ips:
        risky = ip.block_requests == "never" or ip.trusted_by_policy_builder or ip.ignore_anomalies
        if not risky:
            continue
        target = f"ip:{ip.ip_address}/{ip.prefix_len}"
        sev = (
            Severity.HIGH if ip.prefix_len <= 16 else Severity.MEDIUM if ip.prefix_len < 32 else Severity.LOW
        )
        flags = [
            n
            for n, on in (
                ("never block", ip.block_requests == "never"),
                ("trusted by policy builder", ip.trusted_by_policy_builder),
                ("ignore anomalies", ip.ignore_anomalies),
                ("never log", ip.never_log_requests),
            )
            if on
        ]
        ctx.add(
            "AUD007",
            f"IP exception {ip.ip_address}/{ip.prefix_len}: {', '.join(flags)}",
            sev,
            "Traffic from this range bypasses enforcement or teaches the policy builder. "
            "A compromised host inside the range inherits the exception.",
            target,
        )
        if not ip.description.strip():
            ctx.add(
                "AUD005",
                f"IP exception {ip.ip_address}/{ip.prefix_len} has no description",
                Severity.LOW,
                "No recorded reason, owner or review date.",
                target,
            )


def _blocking(ctx: _Ctx) -> None:
    pol = ctx.policy
    if pol.enforcement_mode.lower() == "transparent":
        ctx.add(
            "AUD010",
            f"Policy '{pol.name}' is in transparent mode",
            Severity.MEDIUM,
            "Nothing is blocked. Fine during learning; risky if it became permanent.",
            "policy",
        )
        return
    for v in pol.violations:
        if v.name in CRITICAL_VIOLATIONS and v.block is False:
            ctx.add(
                "AUD008",
                f"Critical violation {v.name} is not blocking",
                Severity.MEDIUM,
                "The policy is in blocking mode but this violation only alarms.",
                f"violation:{v.name}",
            )
    for s in pol.signature_sets:
        if not s.block:
            ctx.add(
                "AUD009",
                f"Signature set '{s.name}' does not block",
                Severity.MEDIUM,
                "Signatures in this set only alarm (unless another set blocks them).",
                f"signature-set:{s.name}",
            )


def _usage(ctx: _Ctx) -> None:
    records = ctx.records or []
    has_passed = any(r.status == "passed" for r in records)
    note = (
        "logs include passed requests; usage is measured on all traffic"
        if has_passed
        else "logs contain no passed requests, only violations: an exception that works hides its own "
        "traffic, so 'unused' here is a weak signal"
    )
    sev = Severity.MEDIUM if has_passed else Severity.INFO
    for u in ctx.policy.urls:
        if not _has_exception_url(u) or u.name.strip() in ("*", "/*"):
            continue
        hits = [r for r in records if u.matches(r.uri, r.method)]
        if not hits:
            ev = build_evidence([])
            ev.notes = [note, f"records examined: {len(records)}"]
            ctx.add(
                "AUD006",
                f"URL exception '{u.name}' saw no traffic in the supplied logs",
                sev,
                "Candidate for removal after owner confirmation.",
                f"url:{u.method} {u.name}",
                ev,
            )
    for p in ctx.policy.parameters:
        if not _has_exception_param(p) or p.name.strip() == "*":
            continue
        hits = [
            r
            for r in records
            if (p.level != "url" or not p.url or _url_hit(p.url, r.uri))
            and (
                any(p.matches(k) for k in r.params)
                or any(v.parameter and p.matches(v.parameter) for v in r.violations)
            )
        ]
        if not hits:
            ev = build_evidence([])
            ev.notes = [note, f"records examined: {len(records)}"]
            scope = f" on {p.url}" if p.url else ""
            ctx.add(
                "AUD006",
                f"Parameter exception '{p.name}'{scope} saw no traffic in the supplied logs",
                sev,
                "Candidate for removal after owner confirmation.",
                f"parameter:{p.name}{scope}",
                ev,
            )


def _url_hit(pattern: str, path: str) -> bool:
    import fnmatch

    return pattern == path or fnmatch.fnmatchcase(path, pattern)

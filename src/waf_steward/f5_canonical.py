"""Map the existing F5 policy parser onto the canonical snapshot model.

F5 signatures, URL entities and parameter exceptions are not treated as
ModSecurity/CRS rules. Vendor-specific fields remain in notes and unknown
or incomparable markers where a cross-engine reading would be misleading.
"""

from __future__ import annotations

from waf_steward.canonical import CanonicalExclusion, CanonicalPolicy, CanonicalRule, Provenance
from waf_steward.policy import Policy
from waf_steward.seclang import _short_id


def _prov(kind: str = "observed") -> Provenance:
    return Provenance(kind, file=None, line=None)


def f5_to_canonical(policy: Policy) -> CanonicalPolicy:
    rules: list[CanonicalRule] = []
    exclusions: list[CanonicalExclusion] = []
    notes = [
        "F5 signature identifiers are not OWASP CRS rule identifiers.",
        "Observed F5 export fields only; learning suggestions are not treated as installed exceptions.",
    ]
    for sig in policy.signatures:
        if sig.signature_id is None:
            continue
        rules.append(
            CanonicalRule(
                id=str(sig.signature_id),
                enabled=sig.enabled,
                provenance=_prov(),
            )
        )
        if not sig.enabled:
            exclusions.append(
                CanonicalExclusion(
                    id=_short_id("f5-signature-disabled", sig.signature_id),
                    kind="f5_signature_disabled",
                    rule_id=str(sig.signature_id),
                    broad=True,
                    provenance=_prov(),
                )
            )
    for url in policy.urls:
        if not url.attack_signatures_check:
            exclusions.append(
                CanonicalExclusion(
                    id=_short_id("f5-url-checks-off", url.name, url.method),
                    kind="f5_url_signature_checks_off",
                    method=None if url.method in {"*", ""} else url.method,
                    path=url.name,
                    broad=url.is_wildcard,
                    uncertain=url.is_wildcard,
                    provenance=_prov(),
                )
            )
        for override in url.signature_overrides:
            if override.enabled or override.signature_id is None:
                continue
            exclusions.append(
                CanonicalExclusion(
                    id=_short_id("f5-url-override", url.name, url.method, override.signature_id),
                    kind="f5_url_signature_override",
                    rule_id=str(override.signature_id),
                    method=None if url.method in {"*", ""} else url.method,
                    path=url.name,
                    broad=url.is_wildcard,
                    uncertain=url.is_wildcard,
                    provenance=_prov(),
                )
            )
    for param in policy.parameters:
        if not param.attack_signatures_check:
            exclusions.append(
                CanonicalExclusion(
                    id=_short_id("f5-param-checks-off", param.name, param.url, param.level),
                    kind="f5_parameter_signature_checks_off",
                    method=param.url_method,
                    path=param.url,
                    parameter=param.name,
                    collection="ARGS",
                    broad=param.is_wildcard or (param.level == "global" and param.url is None),
                    uncertain=param.is_wildcard,
                    provenance=_prov(),
                )
            )
        for override in param.signature_overrides:
            if override.enabled or override.signature_id is None:
                continue
            exclusions.append(
                CanonicalExclusion(
                    id=_short_id("f5-param-override", param.name, param.url, override.signature_id),
                    kind="f5_parameter_signature_override",
                    rule_id=str(override.signature_id),
                    method=param.url_method,
                    path=param.url,
                    parameter=param.name,
                    collection="ARGS",
                    broad=param.is_wildcard,
                    uncertain=param.is_wildcard,
                    provenance=_prov(),
                )
            )
    settings = [("enforcementMode", policy.enforcement_mode)]
    unknown = []
    if policy.whitelist_ips:
        unknown.append("whitelist-ips")
        notes.append(
            "IP whitelist entries are retained as F5-specific data and are not mapped to CRS exclusions."
        )
    if policy.signature_sets:
        unknown.append("signature-sets")
    return CanonicalPolicy(
        adapter="f5",
        vendor="F5",
        engine="BIG-IP ASM / Advanced WAF",
        policy_id=policy.full_path or policy.name,
        completeness="complete",
        ruleset="F5 attack signatures",
        mode=policy.enforcement_mode,
        rules=tuple(rules),
        exclusions=tuple(exclusions),
        settings=tuple(settings),
        unknown_fields=tuple(unknown),
        notes=tuple(notes),
    )

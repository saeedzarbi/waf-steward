"""Builders and validators for narrowly scoped exception proposals.

Proposals are fragments in F5's declarative policy format (the same shape as the
JSON policy export) so a reviewer can read them next to the current policy and
apply them through their normal change process. waf-steward never applies them.

Every proposal, whether built by rules or suggested by an optional AI advisor,
goes through :func:`validate_proposal` before it is shown.
"""

from __future__ import annotations

import math
from datetime import date, timedelta
from typing import Any

from waf_steward.models import Proposal

ALLOWED_TOP_LEVEL = {"parameters", "urls"}
FORBIDDEN_KEYS = {
    "signatures",
    "signature-sets",
    "blocking-settings",
    "whitelist-ips",
    "enforcementMode",
    "general",
}
# Fields a proposal may set on a parameter / URL entry.
ALLOWED_PARAMETER_FIELDS = {
    "name",
    "type",
    "level",
    "url",
    "signatureOverrides",
    "valueMetacharOverrides",
    "metacharsOnParameterValueCheck",
    "isBase64",
    "checkMaxValueLength",
    "maximumLength",
    "description",
}
ALLOWED_URL_FIELDS = {"name", "method", "protocol", "type", "signatureOverrides", "description"}
DANGEROUS_METACHARS = {"0x3c", "0x3e", "0x27", "0x22", "0x3b", "0x60"}  # < > ' " ; backtick


def review_by(days: int = 90, today: date | None = None) -> str:
    return ((today or date.today()) + timedelta(days=days)).isoformat()


def _description(finding_id: str, reason: str) -> str:
    return f"waf-steward {finding_id}: {reason}. owner: TBD; review-by: {review_by()}"


def url_ref(path: str, method: str, protocol: str) -> dict[str, Any]:
    is_wild = "*" in path
    return {
        "name": path,
        "method": method or "*",
        "protocol": protocol,
        "type": "wildcard" if is_wild else "explicit",
    }


def parameter_signature_override(
    finding_id: str, param: str, path: str, method: str, protocol: str, sig_ids: list[int], reason: str
) -> Proposal:
    entry = {
        "name": param,
        "type": "explicit",
        "level": "url",
        "url": url_ref(path, method, protocol),
        "signatureOverrides": [{"signatureId": s, "enabled": False} for s in sig_ids],
        "description": _description(finding_id, reason),
    }
    return Proposal(
        kind="parameter_signature_override",
        summary=(
            f"Disable signature(s) {', '.join(map(str, sig_ids))} only for parameter "
            f"'{param}' on {method} {path}"
        ),
        scope={"parameter": param, "url": path, "method": method, "signatures": sig_ids},
        policy_fragment={"parameters": [entry]},
    )


def url_signature_override(
    finding_id: str, path: str, method: str, protocol: str, sig_ids: list[int], reason: str
) -> Proposal:
    entry = dict(url_ref(path, method, protocol))
    entry["signatureOverrides"] = [{"signatureId": s, "enabled": False} for s in sig_ids]
    entry["description"] = _description(finding_id, reason)
    return Proposal(
        kind="url_signature_override",
        summary=f"Disable signature(s) {', '.join(map(str, sig_ids))} only on {method} {path}",
        scope={"url": path, "method": method, "signatures": sig_ids},
        policy_fragment={"urls": [entry]},
    )


def parameter_base64(finding_id: str, param: str, path: str, method: str, protocol: str) -> Proposal:
    entry = {
        "name": param,
        "type": "explicit",
        "level": "url",
        "url": url_ref(path, method, protocol),
        "isBase64": True,
        "description": _description(
            finding_id, "value is base64; decode before signature inspection instead of disabling checks"
        ),
    }
    return Proposal(
        kind="parameter_base64_decoding",
        summary=(
            f"Mark parameter '{param}' on {method} {path} as base64 so ASM decodes it and keeps "
            "inspecting the decoded value (no check is disabled)"
        ),
        scope={"parameter": param, "url": path, "method": method},
        policy_fragment={"parameters": [entry]},
    )


def parameter_metachar_override(
    finding_id: str, param: str, path: str, method: str, protocol: str, metachars: list[str], reason: str
) -> Proposal:
    entry = {
        "name": param,
        "type": "explicit",
        "level": "url",
        "url": url_ref(path, method, protocol),
        "metacharsOnParameterValueCheck": True,
        "valueMetacharOverrides": [{"metachar": m, "isAllowed": True} for m in metachars],
        "description": _description(finding_id, reason),
    }
    return Proposal(
        kind="parameter_metachar_override",
        summary=f"Allow meta character(s) {', '.join(metachars)} only in '{param}' on {method} {path}",
        scope={"parameter": param, "url": path, "method": method, "metachars": metachars},
        policy_fragment={"parameters": [entry]},
    )


def parameter_max_length(
    finding_id: str, param: str, path: str, method: str, protocol: str, observed_max: int
) -> Proposal:
    limit = max(16, math.ceil(observed_max * 1.25))
    entry = {
        "name": param,
        "type": "explicit",
        "level": "url",
        "url": url_ref(path, method, protocol),
        "checkMaxValueLength": True,
        "maximumLength": limit,
        "description": _description(finding_id, f"observed max length {observed_max}; limit = 1.25x"),
    }
    return Proposal(
        kind="parameter_max_length",
        summary=f"Set max length of '{param}' on {method} {path} to {limit} (observed {observed_max})",
        scope={"parameter": param, "url": path, "method": method, "maximumLength": limit},
        policy_fragment={"parameters": [entry]},
    )


def validate_proposal(proposal: Proposal) -> Proposal:
    """Re-check that a proposal is narrowly scoped. Sets validated / validation_errors."""
    errors: list[str] = []
    frag = proposal.policy_fragment
    if not isinstance(frag, dict) or not frag:
        errors.append("policy_fragment must be a non-empty object")
        frag = {}
    for key in frag:
        if key in FORBIDDEN_KEYS:
            errors.append(f"'{key}' changes are policy-wide and are never proposed")
        elif key not in ALLOWED_TOP_LEVEL:
            errors.append(f"unsupported section '{key}'")
    for p in frag.get("parameters", []) or []:
        if not isinstance(p, dict):
            errors.append("parameter entry must be an object")
            continue
        extra = set(p) - ALLOWED_PARAMETER_FIELDS
        if extra:
            errors.append(f"parameter fields not allowed: {sorted(extra)}")
        name = str(p.get("name", ""))
        if not name or any(ch in name for ch in "*?["):
            errors.append("parameter proposals must name one explicit parameter (no wildcards)")
        if p.get("level") != "url" or not isinstance(p.get("url"), dict) or not p["url"].get("name"):
            errors.append(f"parameter '{name}' must be scoped to a URL (level=url)")
        elif str(p["url"]["name"]).strip() in ("*", "/*", ""):
            errors.append(f"parameter '{name}' is scoped to a catch-all URL")
        if p.get("attackSignaturesCheck") is False:
            errors.append("disabling all signature checks on a parameter is not allowed")
        errors.extend(_check_sig_overrides(p.get("signatureOverrides")))
        for m in p.get("valueMetacharOverrides", []) or []:
            if not isinstance(m, dict) or not str(m.get("metachar", "")).startswith("0x"):
                errors.append("metachar overrides must list explicit hex metachars (0x..)")
        if not p.get("description"):
            errors.append(f"parameter '{name}' has no description (reason/owner/review date)")
    for u in frag.get("urls", []) or []:
        if not isinstance(u, dict):
            errors.append("url entry must be an object")
            continue
        extra = set(u) - ALLOWED_URL_FIELDS
        if extra:
            errors.append(f"url fields not allowed: {sorted(extra)}")
        name = str(u.get("name", "")).strip()
        if name in ("", "*", "/*") or name.count("*") > 1:
            errors.append(f"url '{name}' is too broad")
        if not u.get("signatureOverrides"):
            errors.append(f"url '{name}' proposal must carry specific signatureOverrides")
        errors.extend(_check_sig_overrides(u.get("signatureOverrides")))
        if not u.get("description"):
            errors.append(f"url '{name}' has no description (reason/owner/review date)")
    proposal.validation_errors = errors
    proposal.validated = not errors
    return proposal


def _check_sig_overrides(items: Any) -> list[str]:
    errs = []
    for o in items or []:
        if not isinstance(o, dict) or not isinstance(o.get("signatureId"), int):
            errs.append("signature overrides must reference a numeric signatureId")
    if items is not None and len(items or []) > 5:
        errs.append("more than 5 signatures in one override: split and justify each")
    return errs

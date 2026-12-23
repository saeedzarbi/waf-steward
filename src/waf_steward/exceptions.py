"""Exception inventory and lifecycle review.

Native WAF configuration and WAF Steward governance metadata are kept
separate. An unused exception in a limited log sample is not treated as
unnecessary, and nothing is removed automatically.
"""

from __future__ import annotations

from datetime import date
from pathlib import Path
from typing import Any

from waf_steward.canonical import CanonicalExclusion, CanonicalPolicy
from waf_steward.jsonutil import loads
from waf_steward.models import Evidence, Finding, Severity
from waf_steward.util import short_hash

SIDECAR_SCHEMA = "waf-steward-exception-metadata/v1"


def parse_as_of(value: str | None) -> date:
    if not value:
        raise ValueError("an explicit --as-of date is required for reproducible review")
    try:
        return date.fromisoformat(value)
    except ValueError as exc:
        raise ValueError("as-of date must be YYYY-MM-DD") from exc


def load_metadata(path: str | Path | None) -> dict[str, dict[str, Any]]:
    if path is None:
        return {}
    doc = loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(doc, dict) or doc.get("schema") != SIDECAR_SCHEMA:
        raise ValueError("exception metadata must use schema waf-steward-exception-metadata/v1")
    items = doc.get("exceptions")
    if not isinstance(items, list):
        raise ValueError("exception metadata requires an exceptions array")
    out: dict[str, dict[str, Any]] = {}
    for item in items:
        if not isinstance(item, dict) or not item.get("id"):
            raise ValueError("each metadata record requires an id")
        key = str(item["id"])
        if key in out:
            raise ValueError("duplicate exception metadata id")
        out[key] = item
    return out


def _parse_day(value: Any, field: str) -> date | None:
    if value in (None, ""):
        return None
    if not isinstance(value, str):
        raise ValueError(f"{field} must be a YYYY-MM-DD date")
    try:
        return date.fromisoformat(value)
    except ValueError as exc:
        raise ValueError(f"{field} must be a YYYY-MM-DD date") from exc


def inventory(policy: CanonicalPolicy) -> list[dict[str, Any]]:
    rows = []
    for item in sorted(policy.exclusions, key=lambda e: e.sort_key()):
        rows.append(
            {
                "id": item.id,
                "vendor": policy.vendor,
                "policy": policy.policy_id,
                "kind": item.kind,
                "rule_id": item.rule_id,
                "tag": item.tag,
                "host": item.host,
                "method": item.method,
                "path": item.path,
                "parameter": item.parameter,
                "collection": item.collection,
                "target": item.target,
                "broad": item.broad,
                "uncertain": item.uncertain,
                "provenance": item.provenance.to_dict(),
            }
        )
    return rows


def _finding(rule: str, title: str, severity: Severity, detail: str, target: str) -> Finding:
    return Finding(
        id=f"{rule}-{short_hash(rule, target)}",
        category="exceptions",
        rule=rule,
        title=title,
        severity=severity,
        detail=detail,
        evidence=Evidence(notes=[f"exception: {target}"]),
        tags=["exception-lifecycle"],
    )


def review(
    policy: CanonicalPolicy,
    metadata: dict[str, dict[str, Any]] | None = None,
    as_of: date | None = None,
    approaching_days: int = 30,
) -> list[Finding]:
    if as_of is None:
        raise ValueError("an explicit as-of date is required")
    meta = metadata or {}
    findings: list[Finding] = []
    seen_family: dict[str, list[CanonicalExclusion]] = {}
    known_rules = {rule.id for rule in policy.rules}
    for item in policy.exclusions:
        rec = meta.get(item.id, {})
        family = f"{item.kind}|{item.rule_id or ''}|{item.tag or ''}|{item.path or ''}|{item.parameter or ''}"
        seen_family.setdefault(family, []).append(item)
        owner = rec.get("owner")
        justification = rec.get("justification")
        evidence = rec.get("evidence")
        expires = _parse_day(rec.get("expires"), "expires")
        last_review = _parse_day(rec.get("last_review"), "last_review")
        _parse_day(rec.get("created"), "created")
        _parse_day(rec.get("review_by"), "review_by")
        if not rec:
            findings.append(
                _finding(
                    "EXC001",
                    f"Exception {item.id} has no governance metadata",
                    Severity.MEDIUM,
                    "Native configuration has no sidecar record for owner, justification or review dates.",
                    item.id,
                )
            )
        if rec and not owner:
            findings.append(
                _finding(
                    "EXC002",
                    f"Exception {item.id} has no owner",
                    Severity.MEDIUM,
                    "Lifecycle review requires a named owner in sidecar metadata.",
                    item.id,
                )
            )
        if rec and not justification:
            findings.append(
                _finding(
                    "EXC003",
                    f"Exception {item.id} has no documented justification",
                    Severity.MEDIUM,
                    "A missing justification is a governance gap, not proof the exception is unused.",
                    item.id,
                )
            )
        if rec and not evidence:
            findings.append(
                _finding(
                    "EXC004",
                    f"Exception {item.id} has no supporting evidence references",
                    Severity.LOW,
                    "Evidence references are sidecar metadata; absence does not remove the native exception.",
                    item.id,
                )
            )
        if expires is not None and expires < as_of:
            findings.append(
                _finding(
                    "EXC005",
                    f"Exception {item.id} expired on {expires.isoformat()}",
                    Severity.HIGH,
                    f"Evaluated as of {as_of.isoformat()}. The tool does not remove the exception.",
                    item.id,
                )
            )
        elif expires is not None and 0 <= (expires - as_of).days <= approaching_days:
            findings.append(
                _finding(
                    "EXC006",
                    f"Exception {item.id} expires on {expires.isoformat()}",
                    Severity.MEDIUM,
                    f"Review deadline is within {approaching_days} days of {as_of.isoformat()}.",
                    item.id,
                )
            )
        if item.broad:
            findings.append(
                _finding(
                    "EXC007",
                    f"Exception {item.id} has a broad scope",
                    Severity.HIGH,
                    "Broad removals, wildcards or tag-wide updates require explicit review.",
                    item.id,
                )
            )
        if item.uncertain:
            findings.append(
                _finding(
                    "EXC008",
                    f"Exception {item.id} has uncertain scope",
                    Severity.MEDIUM,
                    "The importer could not confirm a single named parameter, host or rule target.",
                    item.id,
                )
            )
        if item.rule_id and policy.adapter == "modsecurity" and item.rule_id not in known_rules:
            if policy.completeness != "complete" or not known_rules:
                findings.append(
                    _finding(
                        "EXC013",
                        f"Exception {item.id} refers to rule {item.rule_id} whose existence is unknown",
                        Severity.INFO,
                        "The imported subset does not establish whether the rule is absent from the installed policy.",
                        item.id,
                    )
                )
            else:
                findings.append(
                    _finding(
                        "EXC009",
                        f"Exception {item.id} refers to rule {item.rule_id} that was not observed in the imported subset",
                        Severity.MEDIUM,
                        "The referenced rule was not observed in the imported files. This is not confirmation that the rule is absent from the installed engine.",
                        item.id,
                    )
                )
        if (
            last_review
            and policy.ruleset_version
            and rec.get("ruleset_version") not in (None, policy.ruleset_version)
        ):
            findings.append(
                _finding(
                    "EXC010",
                    f"Exception {item.id} was last reviewed against a different ruleset version",
                    Severity.MEDIUM,
                    "Ruleset version changed since the recorded review metadata.",
                    item.id,
                )
            )
    for family, items in seen_family.items():
        if len(items) > 1:
            findings.append(
                _finding(
                    "EXC011",
                    f"Possible duplicate exceptions for {family}",
                    Severity.LOW,
                    "Multiple native exclusions share the same family key. They are reported, not removed.",
                    family,
                )
            )
    unused = sorted(set(meta) - {item.id for item in policy.exclusions})
    for extra in unused:
        findings.append(
            _finding(
                "EXC012",
                f"Metadata record {extra} does not match an imported exception",
                Severity.INFO,
                "Sidecar metadata is not applied to the WAF and is ignored for enforcement.",
                extra,
            )
        )
    findings.sort(key=lambda f: (f.rule, f.id))
    return findings


def inventory_markdown(policy: CanonicalPolicy, rows: list[dict[str, Any]]) -> str:
    lines = [
        "# waf-steward: exception inventory",
        "",
        f"- Adapter: `{policy.adapter}`",
        f"- Policy: `{policy.policy_id}`",
        f"- Exceptions: **{len(rows)}**",
        "",
        "| ID | Kind | Rule | Path | Parameter | Broad | Uncertain |",
        "|---|---|---|---|---|---|---|",
    ]
    for row in rows:
        lines.append(
            f"| {row['id']} | {row['kind']} | {row['rule_id'] or row['tag'] or '-'} | "
            f"{row['path'] or '-'} | {row['parameter'] or '-'} | {row['broad']} | {row['uncertain']} |"
        )
    lines.append("")
    lines.append("Native configuration is listed separately from WAF Steward sidecar metadata.")
    lines.append("")
    return "\n".join(lines)

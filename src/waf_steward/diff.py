"""Deterministic, read-only comparison of canonical policy snapshots."""

from __future__ import annotations

from typing import Any

from waf_steward.canonical import CanonicalExclusion, CanonicalPolicy, CanonicalRule


def _rule_map(policy: CanonicalPolicy) -> tuple[dict[str, CanonicalRule], list[str]]:
    out: dict[str, CanonicalRule] = {}
    duplicates: list[str] = []
    for rule in policy.rules:
        if rule.id in out:
            duplicates.append(rule.id)
            continue
        out[rule.id] = rule
    return out, sorted(set(duplicates))


def _excl_key(item: CanonicalExclusion) -> str:
    return "|".join(
        [
            item.kind,
            item.rule_id or "",
            item.tag or "",
            item.host or "",
            item.method or "",
            item.path or "",
            item.parameter or "",
            item.collection or "",
            item.target or "",
        ]
    )


def _scope_width(item: CanonicalExclusion) -> tuple[int, int, int]:
    return (
        1 if item.broad else 0,
        0 if item.parameter else 1,
        0 if item.path and item.path not in {"*", "/*"} else 1,
    )


def compare_policies(before: CanonicalPolicy, after: CanonicalPolicy) -> dict[str, Any]:
    if before.adapter != after.adapter:
        raise ValueError("policy comparison requires the same adapter")
    comparable = before.completeness == "complete" and after.completeness == "complete"
    notes = [
        "A configuration change is not a confirmed vulnerability.",
        "Formatting is ignored. Directive order is preserved only as provenance; ModSecurity evaluation order can be security-relevant.",
    ]
    if not comparable:
        notes.append(
            "At least one snapshot is incomplete because unsupported or missing directives were present. Semantic equivalence is not claimed."
        )
    before_rules, before_dupes = _rule_map(before)
    after_rules, after_dupes = _rule_map(after)
    duplicate_rule_ids = sorted(set(before_dupes) | set(after_dupes))
    if duplicate_rule_ids:
        comparable = False
        notes.append(
            "Duplicate rule identifiers were present. Later duplicates were not treated as a silent replacement."
        )
    added = sorted(set(after_rules) - set(before_rules))
    removed = sorted(set(before_rules) - set(after_rules))
    enabled: list[str] = []
    disabled: list[str] = []
    scope_changed: list[str] = []
    for rule_id in sorted(set(before_rules) & set(after_rules)):
        left, right = before_rules[rule_id], after_rules[rule_id]
        if left.enabled is False and right.enabled is True:
            enabled.append(rule_id)
        elif left.enabled is True and right.enabled is False:
            disabled.append(rule_id)
        if left.targets != right.targets or left.phase != right.phase:
            scope_changed.append(rule_id)
    before_ex = {_excl_key(e): e for e in before.exclusions}
    after_ex = {_excl_key(e): e for e in after.exclusions}
    added_ex = [after_ex[k].to_dict() for k in sorted(set(after_ex) - set(before_ex))]
    removed_ex = [before_ex[k].to_dict() for k in sorted(set(before_ex) - set(after_ex))]
    broadened: list[dict[str, Any]] = []
    narrowed: list[dict[str, Any]] = []

    # Pair exclusions that share kind+rule/tag but differ in scope.
    def family(item: CanonicalExclusion) -> str:
        return f"{item.kind}|{item.rule_id or ''}|{item.tag or ''}"

    before_fam: dict[str, list[CanonicalExclusion]] = {}
    after_fam: dict[str, list[CanonicalExclusion]] = {}
    for item in before.exclusions:
        before_fam.setdefault(family(item), []).append(item)
    for item in after.exclusions:
        after_fam.setdefault(family(item), []).append(item)
    for key in sorted(set(before_fam) & set(after_fam)):
        left_w = max(_scope_width(i) for i in before_fam[key])
        right_w = max(_scope_width(i) for i in after_fam[key])
        if right_w > left_w:
            broadened.append({"family": key, "before": left_w, "after": right_w})
        elif right_w < left_w:
            narrowed.append({"family": key, "before": left_w, "after": right_w})
    settings_changed = []
    before_settings = dict(before.settings)
    after_settings = dict(after.settings)
    for name in sorted(set(before_settings) | set(after_settings)):
        if before_settings.get(name) != after_settings.get(name):
            settings_changed.append(
                {"name": name, "before": before_settings.get(name), "after": after_settings.get(name)}
            )
    security_relevant = bool(
        added
        or removed
        or enabled
        or disabled
        or added_ex
        or removed_ex
        or broadened
        or narrowed
        or before.mode != after.mode
        or before.ruleset_version != after.ruleset_version
        or settings_changed
    )
    identical = before.snapshot_hash() == after.snapshot_hash() and not duplicate_rule_ids
    order_sensitive = bool(before.exclusions or after.exclusions or before_dupes or after_dupes)
    if order_sensitive:
        notes.append(
            "Exclusion or duplicate-rule order can change ModSecurity behaviour. This diff does not prove order-equivalent evaluation."
        )
    return {
        "adapter": before.adapter,
        "comparable": comparable,
        "identical": identical,
        "duplicate_rule_ids": duplicate_rule_ids,
        "order_sensitive": order_sensitive,
        "before_hash": before.snapshot_hash(),
        "after_hash": after.snapshot_hash(),
        "mode": {"before": before.mode, "after": after.mode, "changed": before.mode != after.mode},
        "ruleset_version": {
            "before": before.ruleset_version,
            "after": after.ruleset_version,
            "changed": before.ruleset_version != after.ruleset_version,
        },
        "added_rules": added,
        "removed_rules": removed,
        "enabled_rules": enabled,
        "disabled_rules": disabled,
        "changed_rule_scope": scope_changed,
        "added_exclusions": added_ex,
        "removed_exclusions": removed_ex,
        "broadened_exclusions": broadened,
        "narrowed_exclusions": narrowed,
        "changed_settings": settings_changed,
        "unsupported_before": [u.to_dict() for u in before.unsupported],
        "unsupported_after": [u.to_dict() for u in after.unsupported],
        "security_relevant": security_relevant and not identical,
        "confirmed_security_regression": False,
        "notes": notes,
    }


def diff_to_markdown(diff: dict[str, Any]) -> str:
    lines = [
        "# waf-steward: policy diff",
        "",
        f"- Adapter: `{diff['adapter']}`",
        f"- Comparable: **{diff['comparable']}**",
        f"- Identical snapshots: **{diff['identical']}**",
        f"- Security-relevant change: **{diff['security_relevant']}**",
        "- Confirmed security regression: **false** (a policy change alone is not a confirmed vulnerability)",
        "",
        f"- Added rules: {', '.join(diff['added_rules']) or 'none'}",
        f"- Removed rules: {', '.join(diff['removed_rules']) or 'none'}",
        f"- Disabled rules: {', '.join(diff['disabled_rules']) or 'none'}",
        f"- Enabled rules: {', '.join(diff['enabled_rules']) or 'none'}",
        f"- Added exclusions: {len(diff['added_exclusions'])}",
        f"- Removed exclusions: {len(diff['removed_exclusions'])}",
        f"- Broadened exclusions: {len(diff['broadened_exclusions'])}",
        f"- Narrowed exclusions: {len(diff['narrowed_exclusions'])}",
        "",
    ]
    for note in diff["notes"]:
        lines.append(f"- {note}")
    lines.append("")
    return "\n".join(lines)

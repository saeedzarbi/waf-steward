"""Compare baseline and candidate laboratory outcomes.

HTTP status alone never establishes a WAF block. Missing interruption or
audit evidence stays inconclusive. Rule matches are not false positives.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

BLOCKED = "confirmed_waf_block"
ALLOWED = {"allowed", "detection_only_pass", "application_http_error"}
INCONCLUSIVE = {"uncertain", "infrastructure", "missing_audit", "parser_failure", None}


def load_results(path: str | Path) -> dict[str, Any]:
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(data, dict) or not isinstance(data.get("cases"), list):
        raise ValueError("replay results must be a JSON object with a cases array")
    return data


def _index(payload: dict[str, Any]) -> dict[str, dict[str, Any]]:
    out: dict[str, dict[str, Any]] = {}
    for case in payload["cases"]:
        if not isinstance(case, dict) or not case.get("id"):
            raise ValueError("each replay case requires an id")
        case_id = str(case["id"])
        if case_id in out:
            raise ValueError(f"duplicate replay case id: {case_id}")
        out[case_id] = case
    return out


def _observation(case: dict[str, Any]) -> str | None:
    value = case.get("observation")
    return str(value) if value is not None else None


def compare_results(baseline: dict[str, Any], candidate: dict[str, Any]) -> dict[str, Any]:
    left = _index(baseline)
    right = _index(candidate)
    ids = sorted(set(left) | set(right))
    rows: list[dict[str, Any]] = []
    newly_blocked_legit: list[str] = []
    newly_allowed_security: list[str] = []
    inconclusive: list[str] = []
    unchanged: list[str] = []
    detection_changes: list[str] = []
    infrastructure: list[str] = []
    missing: list[str] = []
    for case_id in ids:
        before = left.get(case_id)
        after = right.get(case_id)
        if before is None or after is None:
            missing.append(case_id)
            rows.append(
                {"id": case_id, "classification": "missing_audit", "baseline": before, "candidate": after}
            )
            continue
        b_obs = _observation(before)
        a_obs = _observation(after)
        intent = after.get("intent") or before.get("intent")
        expected = after.get("expected_waf") or before.get("expected_waf") or before.get("expected")
        classification = "unchanged"
        if b_obs in INCONCLUSIVE or a_obs in INCONCLUSIVE:
            classification = "inconclusive"
            inconclusive.append(case_id)
            if b_obs == "infrastructure" or a_obs == "infrastructure":
                infrastructure.append(case_id)
        elif intent == "legitimate" and b_obs in ALLOWED and a_obs == BLOCKED:
            classification = "legitimate_newly_blocked"
            newly_blocked_legit.append(case_id)
        elif expected == "block" and b_obs == BLOCKED and a_obs in ALLOWED:
            classification = "security_newly_allowed"
            newly_allowed_security.append(case_id)
        elif b_obs != a_obs and (b_obs == "detection_only_pass" or a_obs == "detection_only_pass"):
            classification = "detection_only_change"
            detection_changes.append(case_id)
        elif b_obs != a_obs:
            classification = "changed"
        else:
            unchanged.append(case_id)
        rows.append(
            {
                "id": case_id,
                "intent": intent,
                "expected_waf": expected,
                "baseline_observation": b_obs,
                "candidate_observation": a_obs,
                "baseline_interrupted": before.get(
                    "interrupted", (before.get("audit") or {}).get("is_interrupted")
                ),
                "candidate_interrupted": after.get(
                    "interrupted", (after.get("audit") or {}).get("is_interrupted")
                ),
                "classification": classification,
            }
        )
    return {
        "baseline_policy": baseline.get("policy"),
        "candidate_policy": candidate.get("policy"),
        "corpus_version": candidate.get("corpus_version") or baseline.get("corpus_version"),
        "cases": rows,
        "newly_blocked_legitimate": newly_blocked_legit,
        "newly_allowed_security": newly_allowed_security,
        "inconclusive": inconclusive,
        "unchanged": unchanged,
        "detection_only_changes": detection_changes,
        "infrastructure": infrastructure,
        "missing": missing,
        "notes": [
            "WAF blocking requires engine interruption evidence when available.",
            "HTTP status alone is not treated as a WAF block.",
            "A rule match is not classified as a false positive.",
        ],
    }


def gate_decision(comparison: dict[str, Any], fail_on_regression: bool = True) -> dict[str, Any]:
    reasons: list[str] = []
    status = "PASS"
    if comparison["newly_blocked_legitimate"]:
        reasons.append("labeled legitimate request became newly blocked")
        status = "FAIL"
    if comparison["newly_allowed_security"]:
        reasons.append("labeled security regression case became newly allowed")
        status = "FAIL"
    if comparison["missing"] or comparison["inconclusive"] or comparison["infrastructure"]:
        reasons.append("critical evidence is missing or inconclusive")
        if status != "FAIL":
            status = "INCONCLUSIVE"
    if not fail_on_regression and status == "FAIL":
        # Still report FAIL in the document; CLI may choose not to exit 1.
        pass
    if status == "PASS" and not comparison["cases"]:
        status = "INCONCLUSIVE"
        reasons.append("no comparable cases were present")
    return {
        "decision": status,
        "reasons": reasons,
        "fail_on_regression": fail_on_regression,
        "counts": {
            "cases": len(comparison["cases"]),
            "newly_blocked_legitimate": len(comparison["newly_blocked_legitimate"]),
            "newly_allowed_security": len(comparison["newly_allowed_security"]),
            "inconclusive": len(comparison["inconclusive"]) + len(comparison["missing"]),
            "unchanged": len(comparison["unchanged"]),
        },
    }


def comparison_markdown(comparison: dict[str, Any], gate: dict[str, Any]) -> str:
    counts = gate["counts"]
    lines = [
        "# waf-steward: replay comparison",
        "",
        f"- Gate decision: **{gate['decision']}**",
        f"- Cases: {counts['cases']}",
        f"- Newly blocked legitimate cases: {counts['newly_blocked_legitimate']}",
        f"- Newly allowed security cases: {counts['newly_allowed_security']}",
        f"- Inconclusive cases: {counts['inconclusive']}",
        "",
        "| Case | Intent | Baseline | Candidate | Classification |",
        "|---|---|---|---|---|",
    ]
    for row in comparison["cases"]:
        lines.append(
            f"| {row['id']} | {row.get('intent') or '-'} | {row.get('baseline_observation') or '-'} | "
            f"{row.get('candidate_observation') or '-'} | {row['classification']} |"
        )
    lines.append("")
    for reason in gate["reasons"]:
        lines.append(f"- {reason}")
    lines.append("")
    return "\n".join(lines)


def gate_exit_code(decision: str, fail_on_regression: bool) -> int:
    if decision == "PASS":
        return 0
    if decision == "FAIL":
        return 1 if fail_on_regression else 0
    return 3

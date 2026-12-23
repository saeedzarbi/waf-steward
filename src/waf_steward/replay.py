"""Compare baseline and candidate laboratory outcomes.

HTTP status alone never establishes a WAF block. Missing interruption or
audit evidence stays inconclusive. Rule matches are not false positives.
The gate returns PASS only when labeled evidence is complete and consistent.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from waf_steward.jsonutil import loads

BLOCKED = "confirmed_waf_block"
ALLOWED = {"allowed", "detection_only_pass", "application_http_error"}
INCONCLUSIVE_OBS = {"uncertain", "infrastructure", "missing_audit", "parser_failure", "skipped", None}
KNOWN_OBS = {
    BLOCKED,
    "allowed",
    "detection_only_pass",
    "application_http_error",
    "uncertain",
    "infrastructure",
    "missing_audit",
    "parser_failure",
    "skipped",
}
IDENTITY_KEYS = ("corpus_hash", "corpus_version", "engine_version", "crs_version", "image")
LABEL_KEYS = ("intent", "expected_waf")


def load_results(path: str | Path) -> dict[str, Any]:
    data = loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(data, dict) or not isinstance(data.get("cases"), list):
        raise ValueError("replay results must be a JSON object with a cases array")
    for case in data["cases"]:
        _validate_case(case)
    return data


def _validate_case(case: Any) -> None:
    if not isinstance(case, dict) or not case.get("id"):
        raise ValueError("each replay case requires an id")
    observation = case.get("observation")
    if observation is not None and str(observation) not in KNOWN_OBS:
        raise ValueError(f"unsupported replay observation: {observation}")
    interrupted = _interrupted(case)
    if interrupted is not None and not isinstance(interrupted, bool):
        raise ValueError("replay interruption evidence must be a boolean")


def _index(payload: dict[str, Any]) -> dict[str, dict[str, Any]]:
    out: dict[str, dict[str, Any]] = {}
    for case in payload["cases"]:
        _validate_case(case)
        case_id = str(case["id"])
        if case_id in out:
            raise ValueError(f"duplicate replay case id: {case_id}")
        out[case_id] = case
    return out


def _observation(case: dict[str, Any]) -> str | None:
    if case.get("skipped") is True:
        return "skipped"
    value = case.get("observation")
    return str(value) if value is not None else None


def _interrupted(case: dict[str, Any]) -> bool | None:
    if "interrupted" in case:
        value = case.get("interrupted")
    else:
        audit = case.get("audit")
        value = audit.get("is_interrupted") if isinstance(audit, dict) else None
        if "interrupted" not in case and not isinstance(audit, dict):
            return None
    if value is None:
        return None
    if isinstance(value, bool):
        return value
    raise ValueError("replay interruption evidence must be a boolean")


def _label(case: dict[str, Any], key: str) -> str | None:
    value = case.get(key)
    if value in (None, ""):
        return None
    return str(value)


def _identity_gaps(baseline: dict[str, Any], candidate: dict[str, Any]) -> list[str]:
    gaps: list[str] = []
    for key in IDENTITY_KEYS:
        left = baseline.get(key)
        right = candidate.get(key)
        if left in (None, "") or right in (None, ""):
            gaps.append(f"{key} is missing from baseline or candidate evidence")
        elif left != right:
            gaps.append(f"{key} differs between baseline and candidate evidence")
    for side, payload in (("baseline", baseline), ("candidate", candidate)):
        if payload.get("policy_hash") in (None, ""):
            gaps.append(f"{side} policy_hash is missing from replay evidence")
    return gaps


def _interruption_gap(observation: str | None, interrupted: bool | None) -> str | None:
    if observation == BLOCKED and interrupted is not True:
        return "confirmed WAF block is missing matching interruption evidence"
    if observation in ALLOWED and interrupted is not False:
        return "allowed observation is missing matching non-interruption evidence"
    return None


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
    changed: list[str] = []
    evidence_gaps: list[str] = _identity_gaps(baseline, candidate)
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
        b_intent = _label(before, "intent")
        a_intent = _label(after, "intent")
        b_expected = _label(before, "expected_waf") or _label(before, "expected")
        a_expected = _label(after, "expected_waf") or _label(after, "expected")
        intent = a_intent or b_intent
        expected = a_expected or b_expected
        b_interrupted = _interrupted(before)
        a_interrupted = _interrupted(after)
        classification = "unchanged"
        gap_reasons: list[str] = []
        if (b_intent and a_intent and b_intent != a_intent) or (
            b_expected and a_expected and b_expected != a_expected
        ):
            classification = "inconclusive"
            gap_reasons.append("baseline and candidate labels differ")
        elif not intent or not expected:
            classification = "inconclusive"
            gap_reasons.append("required case labels are missing")
        elif b_obs in INCONCLUSIVE_OBS or a_obs in INCONCLUSIVE_OBS:
            classification = "inconclusive"
            if b_obs == "infrastructure" or a_obs == "infrastructure":
                infrastructure.append(case_id)
        else:
            before_gap = _interruption_gap(b_obs, b_interrupted)
            after_gap = _interruption_gap(a_obs, a_interrupted)
            if before_gap or after_gap:
                classification = "inconclusive"
                gap_reasons.append(before_gap or after_gap or "interruption evidence is incomplete")
            elif expected == "allow" and b_obs in ALLOWED and a_obs == BLOCKED:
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
                changed.append(case_id)
            else:
                unchanged.append(case_id)
        if classification == "inconclusive":
            inconclusive.append(case_id)
            evidence_gaps.extend(f"{case_id}: {reason}" for reason in gap_reasons)
        rows.append(
            {
                "id": case_id,
                "intent": intent,
                "expected_waf": expected,
                "baseline_observation": b_obs,
                "candidate_observation": a_obs,
                "baseline_interrupted": b_interrupted,
                "candidate_interrupted": a_interrupted,
                "classification": classification,
            }
        )
    return {
        "baseline_policy": baseline.get("policy"),
        "candidate_policy": candidate.get("policy"),
        "baseline_policy_hash": baseline.get("policy_hash"),
        "candidate_policy_hash": candidate.get("policy_hash"),
        "corpus_version": candidate.get("corpus_version") or baseline.get("corpus_version"),
        "corpus_hash": candidate.get("corpus_hash") or baseline.get("corpus_hash"),
        "engine_version": candidate.get("engine_version") or baseline.get("engine_version"),
        "crs_version": candidate.get("crs_version") or baseline.get("crs_version"),
        "image": candidate.get("image") or baseline.get("image"),
        "generated_at": {
            "baseline": baseline.get("generated_at"),
            "candidate": candidate.get("generated_at"),
        },
        "cases": rows,
        "newly_blocked_legitimate": newly_blocked_legit,
        "newly_allowed_security": newly_allowed_security,
        "inconclusive": inconclusive,
        "unchanged": unchanged,
        "changed": changed,
        "detection_only_changes": detection_changes,
        "infrastructure": infrastructure,
        "missing": missing,
        "evidence_gaps": evidence_gaps,
        "notes": [
            "WAF blocking requires engine interruption evidence when available.",
            "HTTP status alone is not treated as a WAF block.",
            "A rule match is not classified as a false positive.",
            "Hashes identify local inputs; they do not authenticate the producer.",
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
    incomplete = (
        comparison["missing"]
        or comparison["inconclusive"]
        or comparison["infrastructure"]
        or comparison.get("changed")
        or comparison.get("detection_only_changes")
        or comparison.get("evidence_gaps")
    )
    if incomplete:
        reasons.append("critical evidence is missing, inconsistent or inconclusive")
        if status != "FAIL":
            status = "INCONCLUSIVE"
    if not fail_on_regression and status == "FAIL":
        # Still report FAIL in the document; CLI may choose not to exit 1.
        pass
    if status == "PASS" and not comparison["cases"]:
        status = "INCONCLUSIVE"
        reasons.append("no comparable cases were present")
    if status == "PASS" and comparison["unchanged"] != [row["id"] for row in comparison["cases"]]:
        status = "INCONCLUSIVE"
        reasons.append("not every case was an unchanged comparable observation")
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
        f"- Corpus hash: `{comparison.get('corpus_hash') or 'missing'}`",
        f"- Engine version: `{comparison.get('engine_version') or 'missing'}`",
        f"- CRS version: `{comparison.get('crs_version') or 'missing'}`",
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
    for gap in comparison.get("evidence_gaps") or []:
        lines.append(f"- {gap}")
    lines.append("")
    return "\n".join(lines)


def gate_exit_code(decision: str, fail_on_regression: bool = True) -> int:
    if decision == "PASS":
        return 0
    if decision == "FAIL":
        return 1 if fail_on_regression else 0
    return 3

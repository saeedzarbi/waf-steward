"""Consolidated policy-change review. Metrics come only from supplied inputs."""

from __future__ import annotations

from typing import Any

from waf_steward.canonical import CanonicalPolicy
from waf_steward.diff import compare_policies
from waf_steward.exceptions import inventory, review
from waf_steward.models import Finding
from waf_steward.replay import compare_results, gate_decision


def build_review(
    before: CanonicalPolicy,
    after: CanonicalPolicy,
    *,
    metadata_findings: list[Finding] | None = None,
    as_of=None,
    metadata=None,
    baseline_results: dict[str, Any] | None = None,
    candidate_results: dict[str, Any] | None = None,
    change_id: str | None = None,
    description: str | None = None,
    reviewer: str | None = None,
    rollback_ref: str | None = None,
    fail_on_regression: bool = True,
) -> dict[str, Any]:
    diff = compare_policies(before, after)
    exceptions = inventory(after)
    lifecycle = metadata_findings
    if lifecycle is None and as_of is not None:
        lifecycle = review(after, metadata or {}, as_of)
    comparison = None
    gate = None
    if baseline_results is not None and candidate_results is not None:
        comparison = compare_results(baseline_results, candidate_results)
        gate = gate_decision(comparison, fail_on_regression=fail_on_regression)
    elif baseline_results is not None or candidate_results is not None:
        gate = {
            "decision": "INCONCLUSIVE",
            "reasons": ["baseline and candidate replay results are both required"],
            "counts": {},
        }
    else:
        gate = {
            "decision": "INCONCLUSIVE",
            "reasons": ["regression evidence was not supplied"],
            "counts": {},
        }
    if (after.completeness != "complete" or before.completeness != "complete") and gate["decision"] == "PASS":
        gate = {
            **gate,
            "decision": "INCONCLUSIVE",
            "reasons": [*(gate.get("reasons") or []), "policy import is incomplete"],
        }
    return {
        "change_id": change_id,
        "description": description,
        "reviewer_metadata": reviewer,
        "reviewer_authenticated": False,
        "rollback_ref": rollback_ref,
        "baseline_hash": before.snapshot_hash(),
        "candidate_hash": after.snapshot_hash(),
        "replay_identity": None
        if comparison is None
        else {
            "corpus_hash": comparison.get("corpus_hash"),
            "corpus_version": comparison.get("corpus_version"),
            "engine_version": comparison.get("engine_version"),
            "crs_version": comparison.get("crs_version"),
            "image": comparison.get("image"),
            "baseline_policy_hash": comparison.get("baseline_policy_hash"),
            "candidate_policy_hash": comparison.get("candidate_policy_hash"),
            "evidence_gaps": comparison.get("evidence_gaps") or [],
        },
        "import": {
            "before_completeness": before.completeness,
            "after_completeness": after.completeness,
            "before_unsupported": len(before.unsupported),
            "after_unsupported": len(after.unsupported),
        },
        "diff": diff,
        "exceptions": exceptions,
        "lifecycle": [f.to_dict() for f in (lifecycle or [])],
        "regression": comparison,
        "gate": gate,
        "notes": [
            "Reviewer metadata is not authenticated approval.",
            "Snapshot hashes identify local inputs; they are not a tamper-proof audit chain.",
            "The tool does not deploy or modify an operational WAF.",
        ],
    }


def review_markdown(report: dict[str, Any]) -> str:
    diff = report["diff"]
    gate = report["gate"]
    counts = gate.get("counts") or {}
    expired = sum(1 for f in report["lifecycle"] if f.get("rule") == "EXC005")
    missing_owner = sum(1 for f in report["lifecycle"] if f.get("rule") in {"EXC001", "EXC002"})
    broad = sum(1 for f in report["lifecycle"] if f.get("rule") == "EXC007")
    lines = [
        "WAF STEWARD — POLICY CHANGE REVIEW",
        "",
        f"Adapter: {diff['adapter']}",
        f"Change identifier: {report.get('change_id') or 'none'}",
        f"Baseline snapshot: {report['baseline_hash']}",
        f"Candidate snapshot: {report['candidate_hash']}",
        "",
        "Policy comparison:",
        f"  Added rules: {len(diff['added_rules'])}",
        f"  Removed rules: {len(diff['removed_rules'])}",
        f"  Changed exclusions: {len(diff['added_exclusions']) + len(diff['removed_exclusions'])}",
        f"  Import completeness: {report['import']['before_completeness']} -> {report['import']['after_completeness']}",
        "",
        "Exception lifecycle:",
        f"  Expired exceptions: {expired}",
        f"  Missing ownership: {missing_owner}",
        f"  Broad exclusions: {broad}",
        "",
        "Regression verification:",
        f"  Newly blocked legitimate cases: {counts.get('newly_blocked_legitimate', 'n/a')}",
        f"  Newly allowed security cases: {counts.get('newly_allowed_security', 'n/a')}",
        f"  Inconclusive cases: {counts.get('inconclusive', 'n/a')}",
        "",
        f"Gate decision: {gate['decision']}",
        "",
    ]
    for reason in gate.get("reasons") or []:
        lines.append(f"  {reason}")
    lines.append("")
    for note in report["notes"]:
        lines.append(note)
    lines.append("")
    return "\n".join(lines)

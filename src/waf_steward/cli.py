"""Command line interface.

Exit codes (stable, for CI):
  0  success, no finding at or above --fail-on
  1  at least one finding at or above --fail-on, or a regression-gate FAIL
  2  usage or input error (unreadable/invalid file)
  3  regression-gate INCONCLUSIVE (new policy-evolution commands only)
"""

from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from waf_steward import __version__
from waf_steward.adapters import ADAPTERS, get_adapter
from waf_steward.audit import audit
from waf_steward.canonical import dumps_policy
from waf_steward.diff import compare_policies, diff_to_markdown
from waf_steward.exceptions import inventory, inventory_markdown, load_metadata, parse_as_of, review
from waf_steward.inspect import load_canonical
from waf_steward.masking import mask_with_counts
from waf_steward.models import Finding, Severity
from waf_steward.openapi import load_openapi
from waf_steward.profile import diff_openapi, diff_profile_policy, infer_profile
from waf_steward.replay import (
    compare_results,
    comparison_markdown,
    gate_decision,
    gate_exit_code,
    load_results,
)
from waf_steward.report import build_report, to_json, to_markdown
from waf_steward.review import build_review, review_markdown
from waf_steward.triage import TriageOptions
from waf_steward.util import sha256_file

EXIT_OK, EXIT_FINDINGS, EXIT_ERROR, EXIT_INCONCLUSIVE = 0, 1, 2, 3


def _add_output(p: argparse.ArgumentParser) -> None:
    p.add_argument("--format", choices=("markdown", "json"), default="markdown", help="report format")
    p.add_argument("-o", "--output", help="write the report to this file (default: stdout)")
    p.add_argument(
        "--fail-on",
        choices=("none", "info", "low", "medium", "high"),
        default="none",
        help="exit 1 if any finding has this severity or higher (for CI)",
    )


def _add_logs(p: argparse.ArgumentParser, required: bool) -> None:
    p.add_argument("--logs", nargs="+", required=required, metavar="FILE", help="ASM request log file(s)")
    p.add_argument(
        "--log-format",
        choices=("auto", "jsonl", "json", "csv", "kv"),
        default="auto",
        help="log format (default: auto-detect)",
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="waf-steward",
        description="Offline, read-only WAF analysis (F5 and experimental ModSecurity).",
    )
    parser.add_argument("--version", action="version", version=f"waf-steward {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    t = sub.add_parser("triage", help="rank false positive candidates and propose narrow exceptions")
    t.add_argument("--policy", help="ASM policy JSON export (optional, adds context)")
    _add_logs(t, required=True)
    t.add_argument(
        "--include-alerted", action="store_true", help="also triage alerted (not blocked) requests"
    )
    t.add_argument("--min-count", type=int, default=1, help="ignore groups with fewer requests")
    t.add_argument("--top", type=int, help="show only the top N candidates")
    t.add_argument(
        "--advisor",
        choices=("none",),
        default="none",
        help="optional AI advisor for undecided cases (v0.1: none)",
    )
    t.add_argument("--adapter", choices=tuple(ADAPTERS), default="f5", help="WAF input adapter")
    t.add_argument(
        "--reviewed-case",
        action="append",
        default=[],
        metavar="ID",
        help="ModSecurity case independently reviewed by an analyst; repeatable",
    )
    _add_output(t)

    a = sub.add_parser("audit", help="audit exception debt in an ASM policy")
    a.add_argument("--policy", required=True, help="ASM policy JSON export")
    _add_logs(a, required=False)
    _add_output(a)

    pr = sub.add_parser("profile", help="infer an application profile from logs; diff with policy/OpenAPI")
    _add_logs(pr, required=True)
    pr.add_argument("--policy", help="ASM policy JSON export to diff against")
    pr.add_argument("--openapi", help="OpenAPI/Swagger spec (JSON, or YAML with PyYAML)")
    _add_output(pr)

    an = sub.add_parser("analyze", help="run audit, triage and profile together")
    an.add_argument("--policy", required=True, help="ASM policy JSON export")
    _add_logs(an, required=True)
    an.add_argument("--openapi", help="OpenAPI/Swagger spec")
    _add_output(an)

    m = sub.add_parser("mask", help="mask sensitive data in a file or stdin")
    m.add_argument("file", nargs="?", help="input file (default: stdin)")
    m.add_argument("--stats", action="store_true", help="print counts of masked values to stderr")

    pol = sub.add_parser("policy", help="inspect or compare canonical policy snapshots")
    pol_sub = pol.add_subparsers(dest="policy_command", required=True)
    pi = pol_sub.add_parser("inspect", help="import a policy into the canonical snapshot model")
    pi.add_argument("--adapter", choices=tuple(ADAPTERS), required=True)
    pi.add_argument("--policy", required=True, help="F5 JSON export or ModSecurity file/directory")
    pi.add_argument("--format", choices=("markdown", "json"), default="json")
    pi.add_argument("-o", "--output", help="write the report to this file (default: stdout)")
    pd = pol_sub.add_parser("diff", help="compare two snapshots of the same adapter")
    pd.add_argument("--adapter", choices=tuple(ADAPTERS), required=True)
    pd.add_argument("--before", required=True)
    pd.add_argument("--after", required=True)
    pd.add_argument("--format", choices=("markdown", "json"), default="markdown")
    pd.add_argument("-o", "--output", help="write the report to this file (default: stdout)")

    ex = sub.add_parser("exceptions", help="inventory or review exception lifecycle metadata")
    ex_sub = ex.add_subparsers(dest="exceptions_command", required=True)
    ei = ex_sub.add_parser("inventory", help="list native exceptions from an imported policy")
    ei.add_argument("--adapter", choices=tuple(ADAPTERS), required=True)
    ei.add_argument("--policy", required=True)
    ei.add_argument("--format", choices=("markdown", "json"), default="markdown")
    ei.add_argument("-o", "--output", help="write the report to this file (default: stdout)")
    er = ex_sub.add_parser("review", help="evaluate exception lifecycle findings")
    er.add_argument("--adapter", choices=tuple(ADAPTERS), required=True)
    er.add_argument("--policy", required=True)
    er.add_argument("--metadata", help="sidecar JSON with owner, justification and dates")
    er.add_argument("--as-of", required=True, help="evaluation date YYYY-MM-DD")
    _add_output(er)

    rp = sub.add_parser("replay", help="compare baseline and candidate laboratory outcomes")
    rp_sub = rp.add_subparsers(dest="replay_command", required=True)
    rc = rp_sub.add_parser("compare", help="compare two replay result files")
    rc.add_argument("--baseline", required=True)
    rc.add_argument("--candidate", required=True)
    rc.add_argument("--format", choices=("markdown", "json"), default="markdown")
    rc.add_argument("-o", "--output", help="write the report to this file (default: stdout)")
    rc.add_argument(
        "--fail-on-regression",
        action="store_true",
        default=True,
        help="exit 1 when the gate decision is FAIL (default)",
    )
    rc.add_argument(
        "--no-fail-on-regression",
        action="store_false",
        dest="fail_on_regression",
        help="keep exit 0 on FAIL and report the decision in the output only",
    )

    rv = sub.add_parser("review", help="consolidated policy-change review")
    rv.add_argument("--adapter", choices=tuple(ADAPTERS), required=True)
    rv.add_argument("--before", required=True)
    rv.add_argument("--after", required=True)
    rv.add_argument("--metadata", help="sidecar JSON for candidate exception lifecycle")
    rv.add_argument("--as-of", help="evaluation date YYYY-MM-DD")
    rv.add_argument("--baseline-results", help="baseline replay results JSON")
    rv.add_argument("--candidate-results", help="candidate replay results JSON")
    rv.add_argument("--change-id", help="operator-supplied change identifier")
    rv.add_argument("--description", help="proposed change description")
    rv.add_argument("--reviewer", help="unauthenticated reviewer metadata")
    rv.add_argument("--rollback-ref", help="rollback reference supplied by the operator")
    rv.add_argument("--format", choices=("markdown", "json"), default="markdown")
    rv.add_argument("-o", "--output", help="write the report to this file (default: stdout)")
    rv.add_argument("--fail-on-regression", action="store_true", default=True)
    rv.add_argument("--no-fail-on-regression", action="store_false", dest="fail_on_regression")
    return parser


def _inputs(args: argparse.Namespace) -> dict[str, str]:
    out: dict[str, str] = {}
    for key in ("policy", "openapi"):
        val = getattr(args, key, None)
        if val:
            out[key] = f"{Path(val).name} (sha256 {sha256_file(val)[:16]})"
    for i, log in enumerate(getattr(args, "logs", None) or []):
        out[f"logs[{i}]"] = f"{Path(log).name} (sha256 {sha256_file(log)[:16]})"
    return out


def _write(args: argparse.Namespace, text: str) -> None:
    if getattr(args, "output", None):
        Path(args.output).write_text(text, encoding="utf-8")
    else:
        sys.stdout.write(text)


def _emit(args: argparse.Namespace, report: dict[str, Any]) -> None:
    text = to_json(report) if args.format == "json" else to_markdown(report)
    _write(args, text)


def _exit_code(findings: list[Finding], fail_on: str) -> int:
    if fail_on == "none":
        return EXIT_OK
    threshold = Severity.parse(fail_on).rank
    return EXIT_FINDINGS if any(f.severity.rank >= threshold for f in findings) else EXIT_OK


def _run_policy(args: argparse.Namespace) -> int:
    import json

    if args.policy_command == "inspect":
        snap = load_canonical(args.adapter, args.policy)
        if args.format == "json":
            _write(args, dumps_policy(snap))
        else:
            lines = [
                "# waf-steward: policy inspect",
                "",
                f"- Adapter: `{snap.adapter}`",
                f"- Policy: `{snap.policy_id}`",
                f"- Completeness: **{snap.completeness}**",
                f"- Mode: `{snap.mode}`",
                f"- Rules: {len(snap.rules)}",
                f"- Exclusions: {len(snap.exclusions)}",
                f"- Unsupported directives: {len(snap.unsupported)}",
                f"- Snapshot hash: `{snap.snapshot_hash()}`",
                "",
            ]
            _write(args, "\n".join(lines))
        return EXIT_OK
    before = load_canonical(args.adapter, args.before)
    after = load_canonical(args.adapter, args.after)
    diff = compare_policies(before, after)
    text = (
        json.dumps(diff, indent=2, ensure_ascii=False) + "\n"
        if args.format == "json"
        else diff_to_markdown(diff)
    )
    _write(args, text)
    return EXIT_OK


def _run_exceptions(args: argparse.Namespace) -> int:
    import json

    snap = load_canonical(args.adapter, args.policy)
    if args.exceptions_command == "inventory":
        rows = inventory(snap)
        if args.format == "json":
            _write(args, json.dumps({"policy": snap.policy_id, "exceptions": rows}, indent=2) + "\n")
        else:
            _write(args, inventory_markdown(snap, rows))
        return EXIT_OK
    findings = review(snap, load_metadata(args.metadata), parse_as_of(args.as_of))
    report = build_report("exceptions", findings, {"policy": Path(args.policy).name})
    _emit(args, report)
    return _exit_code(findings, args.fail_on)


def _run_replay(args: argparse.Namespace) -> int:
    import json

    comparison = compare_results(load_results(args.baseline), load_results(args.candidate))
    gate = gate_decision(comparison, fail_on_regression=args.fail_on_regression)
    payload = {"comparison": comparison, "gate": gate}
    if args.format == "json":
        _write(args, json.dumps(payload, indent=2, ensure_ascii=False) + "\n")
    else:
        _write(args, comparison_markdown(comparison, gate))
    return gate_exit_code(gate["decision"], args.fail_on_regression)


def _run_review(args: argparse.Namespace) -> int:
    import json

    before = load_canonical(args.adapter, args.before)
    after = load_canonical(args.adapter, args.after)
    as_of = parse_as_of(args.as_of) if args.as_of else None
    metadata = load_metadata(args.metadata) if args.metadata else {}
    baseline = load_results(args.baseline_results) if args.baseline_results else None
    candidate = load_results(args.candidate_results) if args.candidate_results else None
    report = build_review(
        before,
        after,
        as_of=as_of,
        metadata=metadata,
        baseline_results=baseline,
        candidate_results=candidate,
        change_id=args.change_id,
        description=args.description,
        reviewer=args.reviewer,
        rollback_ref=args.rollback_ref,
        fail_on_regression=args.fail_on_regression,
    )
    if args.format == "json":
        _write(args, json.dumps(report, indent=2, ensure_ascii=False) + "\n")
    else:
        _write(args, review_markdown(report))
    return gate_exit_code(report["gate"]["decision"], args.fail_on_regression)


def _run(args: argparse.Namespace) -> int:
    if args.command == "policy":
        return _run_policy(args)
    if args.command == "exceptions":
        return _run_exceptions(args)
    if args.command == "replay":
        return _run_replay(args)
    if args.command == "review":
        return _run_review(args)
    if args.command == "mask":
        text = Path(args.file).read_text(encoding="utf-8") if args.file else sys.stdin.read()
        res = mask_with_counts(text)
        sys.stdout.write(res.text)
        if args.stats:
            print(f"masked: {res.counts}", file=sys.stderr)
        return EXIT_OK

    adapter = get_adapter(getattr(args, "adapter", "f5"))
    snapshot = adapter.load_policy(args.policy) if getattr(args, "policy", None) else None
    policy = snapshot.native if snapshot else None
    records = adapter.load_events(args.logs, args.log_format) if getattr(args, "logs", None) else None
    findings: list[Finding] = []
    extra: dict[str, Any] = {}

    if args.command in ("audit", "analyze"):
        assert policy is not None
        findings += audit(policy, records)
    if args.command in ("triage", "analyze"):
        opts = TriageOptions(
            include_alerted=getattr(args, "include_alerted", False),
            min_count=getattr(args, "min_count", 1),
            top=getattr(args, "top", None),
        )
        findings += adapter.triage(
            records or [], snapshot, opts, frozenset(getattr(args, "reviewed_case", []))
        )
        if adapter.name != "f5":
            extra["adapter"] = adapter.name
    if args.command in ("profile", "analyze"):
        prof = infer_profile(records or [])
        extra["profile"] = prof.to_dict()
        if policy is not None:
            findings += diff_profile_policy(prof, policy)
        if getattr(args, "openapi", None):
            findings += diff_openapi(load_openapi(args.openapi), prof, policy)
    if records is not None:
        extra["records_analyzed"] = len(records)
    report = build_report(args.command, findings, _inputs(args), extra)
    _emit(args, report)
    return _exit_code(findings, args.fail_on)


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return _run(args)
    except (OSError, ValueError, RuntimeError) as exc:
        print(f"waf-steward: error: {exc}", file=sys.stderr)
        return EXIT_ERROR

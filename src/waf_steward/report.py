"""Markdown and JSON reports. Every string is masked again before output."""

from __future__ import annotations

import json
from collections import Counter
from datetime import datetime, timezone
from typing import Any

from waf_steward import __version__
from waf_steward.masking import mask, mask_obj
from waf_steward.models import Finding, Severity

READ_ONLY_NOTE = (
    "waf-steward is read-only: nothing in this report has been applied to any device. "
    "Proposals must be reviewed, tested on staging and applied through your change process."
)


def build_report(
    command: str,
    findings: list[Finding],
    inputs: dict[str, str],
    extra: dict[str, Any] | None = None,
) -> dict[str, Any]:
    by_sev = Counter(f.severity.value for f in findings)
    by_rule = Counter(f.rule for f in findings)
    report = {
        "tool": "waf-steward",
        "version": __version__,
        "command": command,
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "read_only": True,
        "note": READ_ONLY_NOTE,
        "inputs": inputs,
        "summary": {
            "findings": len(findings),
            "by_severity": {s.value: by_sev.get(s.value, 0) for s in reversed(list(Severity))},
            "by_rule": dict(sorted(by_rule.items())),
        },
        "findings": [f.to_dict() for f in findings],
    }
    if extra:
        report.update(extra)
    return mask_obj(report)  # type: ignore[return-value]


def to_json(report: dict[str, Any]) -> str:
    return json.dumps(report, indent=2, ensure_ascii=False, sort_keys=False) + "\n"


def _md_escape(s: str) -> str:
    return mask(s).replace("|", "\\|").replace("\n", " ")


def to_markdown(report: dict[str, Any]) -> str:
    lines: list[str] = []
    title = {
        "triage": "False positive triage",
        "audit": "Exception debt audit",
        "profile": "Inferred application profile",
        "analyze": "WAF policy analysis",
        "exceptions": "Exception lifecycle review",
    }.get(report["command"], report["command"])
    lines.append(f"# waf-steward: {title}")
    lines.append("")
    lines.append(f"_Generated {report['generated_at']} by waf-steward {report['version']}._")
    lines.append("")
    lines.append(f"> {report['note']}")
    lines.append("")
    if report.get("inputs"):
        lines.append("## Inputs")
        lines.append("")
        for k, v in report["inputs"].items():
            lines.append(f"- **{k}**: {v}")
        lines.append("")
    s = report["summary"]
    lines.append("## Summary")
    lines.append("")
    sev = ", ".join(f"{k}: {v}" for k, v in s["by_severity"].items())
    lines.append(f"- Findings: **{s['findings']}** ({sev})")
    for rule, n in s["by_rule"].items():
        lines.append(f"- {rule}: {n}")
    lines.append("")
    if report.get("profile"):
        lines.extend(_profile_md(report["profile"]))
    if report["findings"]:
        lines.append("## Findings")
        lines.append("")
        lines.append("| # | Severity | Rule | Score | Title |")
        lines.append("|---|---|---|---|---|")
        for i, f in enumerate(report["findings"], 1):
            score = "" if f.get("score") is None else f"{f['score']:.0f}"
            lines.append(f"| {i} | {f['severity']} | {f['rule']} | {score} | {_md_escape(f['title'])} |")
        lines.append("")
        for f in report["findings"]:
            lines.extend(_finding_md(f))
    return "\n".join(lines).rstrip() + "\n"


def _finding_md(f: dict[str, Any]) -> list[str]:
    out = [f"### {f['id']}: {mask(f['title'])}", ""]
    out.append(
        f"- Severity: **{f['severity']}**, rule: {f['rule']}"
        + (f", score: {f['score']}" if f.get("score") is not None else "")
    )
    out.append(f"- {mask(f['detail'])}")
    ev = f.get("evidence") or {}
    if ev.get("count"):
        window = f"{ev.get('first_seen') or '?'} .. {ev.get('last_seen') or '?'}"
        out.append(
            f"- Evidence: {ev['count']} requests, {ev.get('distinct_clients', 0)} clients, window {window}"
        )
    if ev.get("support_ids"):
        out.append(f"- Support IDs: {', '.join(ev['support_ids'])}")
    for n in ev.get("notes") or []:
        out.append(f"- {mask(n)}")
    if ev.get("samples"):
        out.append("- Samples (masked):")
        for smp in ev["samples"]:
            out.append(f"  - `{mask(smp).replace('`', chr(39))}`")
    prop = f.get("proposal")
    if prop:
        status = (
            "validated"
            if prop.get("validated")
            else "REJECTED: " + "; ".join(prop.get("validation_errors") or [])
        )
        out.append(f"- Proposal ({prop['kind']}, {status}): {mask(prop['summary'])}")
        out.append("")
        out.append("```json")
        out.append(json.dumps(prop["policy_fragment"], indent=2, ensure_ascii=False))
        out.append("```")
    out.append("")
    return out


def _profile_md(profile: dict[str, Any]) -> list[str]:
    out = ["## Endpoints", ""]
    w = profile.get("window") or {}
    out.append(f"{profile.get('records', 0)} records, window {w.get('first_seen')} .. {w.get('last_seen')}.")
    out.append("")
    out.append("| Method | URL | Requests | Clients | Parameters (type, max len) |")
    out.append("|---|---|---|---|---|")
    for e in profile.get("endpoints", []):
        params = ", ".join(f"{p['name']} ({p['dominant_type']}, {p['max_length']})" for p in e["parameters"])
        out.append(
            f"| {e['method']} | {_md_escape(e['url'])} | {e['count']} | {e['distinct_clients']} | {_md_escape(params) or '-'} |"
        )
    out.append("")
    return out

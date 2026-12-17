"""False positive triage.

Pipeline (all deterministic):

1. Take blocked (and optionally alerted) requests.
2. Explode each request into (violation, signature, method, URL template, parameter) groups.
3. For each group, classify the observed parameter values with waf_steward.benign:
   known benign shapes raise the score; strong attack indicators sink it.
4. Score and rank. Add client breadth and volume (an FP usually hits many normal
   users; an attack usually comes from few sources with varied payloads).
5. Build the narrowest proposal that would fix the group, then validate it.
6. Groups that rules cannot decide are offered to the optional advisor (AI layer).
   Its answer is validated again and only annotates the finding.
"""

from __future__ import annotations

import math
from collections import Counter, defaultdict
from dataclasses import dataclass, field

from waf_steward.ai import Advisor, NoopAdvisor, TriageCase, apply_opinion
from waf_steward.benign import attack_indicators, benign_tags
from waf_steward.models import Evidence, Finding, Proposal, RequestRecord, Severity
from waf_steward.policy import Policy
from waf_steward.proposals import (
    parameter_base64,
    parameter_max_length,
    parameter_metachar_override,
    parameter_signature_override,
    url_signature_override,
    validate_proposal,
)
from waf_steward.util import build_evidence, path_template, short_hash, template_to_wildcard

LIKELY_FP_SCORE = 60.0


@dataclass
class Group:
    policy: str | None
    violation: str
    sig_id: str | None
    sig_name: str | None
    method: str
    template: str
    parameter: str | None
    records: list[RequestRecord] = field(default_factory=list)
    values: list[str] = field(default_factory=list)
    metachars: Counter[str] = field(default_factory=Counter)

    @property
    def key(self) -> tuple[object, ...]:
        return (self.policy, self.violation, self.sig_id, self.method, self.template, self.parameter)


@dataclass
class TriageOptions:
    include_alerted: bool = False
    min_count: int = 1
    top: int | None = None


def _metachars_in(value: str) -> list[str]:
    return sorted({f"0x{ord(c):02x}" for c in value if not c.isalnum() and ord(c) < 128 and c not in " _-.@"})


def group_requests(records: list[RequestRecord], include_alerted: bool = False) -> list[Group]:
    groups: dict[tuple[object, ...], Group] = {}
    for r in records:
        if not (r.is_blocked or (include_alerted and r.status == "alerted")):
            continue
        tmpl = path_template(r.uri)
        for v in r.violations:
            g = Group(r.policy, v.name, v.sig_id, v.sig_name, r.method, tmpl, v.parameter)
            g = groups.setdefault(g.key, g)
            if not g.sig_name and v.sig_name:
                g.sig_name = v.sig_name
            g.records.append(r)
            if v.parameter_value is not None:
                g.values.append(v.parameter_value)
            for raw_mc in (v.metachar or "").split(","):
                mc = raw_mc.strip().lower()
                if not mc:
                    continue
                if not mc.startswith("0x"):
                    try:
                        mc = f"0x{int(mc):02x}"
                    except ValueError:
                        mc = f"0x{ord(mc[0]):02x}"
                g.metachars[mc] += 1
    return list(groups.values())


def score_group(g: Group) -> tuple[float, dict[str, object]]:
    n_values = len(g.values) or 1
    tag_counts: Counter[str] = Counter()
    attack_counts: Counter[str] = Counter()
    attack_values = 0
    benign_values = 0
    for val in g.values:
        hits = attack_indicators(val)
        if hits:
            attack_values += 1
            attack_counts.update(hits)
            continue
        tags = benign_tags(g.parameter, val)
        if tags:
            benign_values += 1
            tag_counts.update(tags)
    benign_share = benign_values / n_values if g.values else 0.0
    attack_share = attack_values / n_values if g.values else 0.0
    clients = len({r.client_ip for r in g.records if r.client_ip})
    count = len(g.records)

    score = 0.0
    score += 45 * benign_share
    score += 25 * min(clients, 20) / 20
    score += 15 * min(math.log10(count + 1) / 2, 1.0)
    if g.parameter:
        score += 10
    if g.values and not attack_values:
        score += 5
    score -= 100 * attack_share
    if not g.values:
        score -= 10  # no value to look at: lower confidence
    score = round(max(0.0, min(100.0, score)), 1)
    return score, {
        "benign_tags": dict(tag_counts),
        "attack_indicators": dict(attack_counts),
        "benign_share": round(benign_share, 2),
        "attack_share": round(attack_share, 2),
        "distinct_clients": clients,
    }


def verdict_for(score: float, info: dict[str, object]) -> str:
    attack_share = float(info["attack_share"])  # type: ignore[arg-type]
    if attack_share >= 0.2:
        return "likely_true_positive"
    if score >= LIKELY_FP_SCORE and attack_share == 0:
        return "likely_false_positive"
    return "needs_review"


def build_proposal(g: Group, finding_id: str, info: dict[str, object]) -> Proposal | None:
    url = template_to_wildcard(g.template)
    tags = info.get("benign_tags") or {}
    reason = "false positive candidate" + (f" ({', '.join(sorted(tags))})" if tags else "")  # type: ignore[arg-type]
    protocol = "https"
    if (
        g.parameter
        and "base64" in tags
        and "aspnet_viewstate" not in tags
        and g.violation
        in (
            "VIOL_ATTACK_SIGNATURE",
            "VIOL_PARAMETER_VALUE_METACHAR",
        )
    ):
        return parameter_base64(finding_id, g.parameter, url, g.method, protocol)
    if g.violation == "VIOL_ATTACK_SIGNATURE" and g.sig_id and g.sig_id.isdigit():
        if g.parameter:
            return parameter_signature_override(
                finding_id, g.parameter, url, g.method, protocol, [int(g.sig_id)], reason
            )
        return url_signature_override(finding_id, url, g.method, protocol, [int(g.sig_id)], reason)
    if g.violation == "VIOL_PARAMETER_VALUE_METACHAR" and g.parameter:
        chars = sorted(g.metachars) or sorted({c for v in g.values for c in _metachars_in(v)})
        if chars:
            return parameter_metachar_override(
                finding_id, g.parameter, url, g.method, protocol, chars, reason
            )
    if g.violation == "VIOL_PARAMETER_VALUE_LENGTH" and g.parameter and g.values:
        return parameter_max_length(
            finding_id, g.parameter, url, g.method, protocol, max(len(v) for v in g.values)
        )
    return None


def _sample_text(g: Group, r: RequestRecord) -> str:
    val = None
    for v in r.violations:
        if v.name == g.violation and v.parameter == g.parameter and v.parameter_value is not None:
            val = v.parameter_value
            break
    base = f"{r.method} {r.uri}" + (f"?{r.query_string}" if r.query_string else "")
    if g.parameter:
        return f"{base}  [{g.parameter}={val if val is not None else '?'}]"
    return base


def triage(
    records: list[RequestRecord],
    policy: Policy | None = None,
    options: TriageOptions | None = None,
    advisor: Advisor | None = None,
) -> list[Finding]:
    options = options or TriageOptions()
    advisor = advisor or NoopAdvisor()
    findings: list[Finding] = []
    for g in group_requests(records, options.include_alerted):
        if len(g.records) < options.min_count:
            continue
        score, info = score_group(g)
        verdict = verdict_for(score, info)
        fid = "FP-" + short_hash(*g.key)
        title = f"{g.violation}" + (f" sig {g.sig_id}" if g.sig_id else "")
        title += f" on {g.method} {g.template}" + (f" param '{g.parameter}'" if g.parameter else "")
        ev: Evidence = build_evidence(g.records, (_sample_text(g, r) for r in g.records))
        ev.notes.append(
            f"verdict={verdict}; benign_tags={info['benign_tags']}; attack={info['attack_indicators']}"
        )
        if g.sig_name:
            ev.notes.append(f"signature name: {g.sig_name}")
        if policy is not None:
            pu = policy.url_for(g.template.replace("{id}", "1"), g.method)
            ev.notes.append(
                "policy URL entry: " + (f"{pu.name} ({pu.type})" if pu else "none (falls to default)")
            )
            if g.parameter:
                pp = policy.parameter_for(g.parameter, g.template)
                ev.notes.append(
                    "policy parameter entry: " + (f"{pp.name} ({pp.type}, {pp.level})" if pp else "none")
                )
        proposal = None
        if verdict == "likely_false_positive":
            proposal = build_proposal(g, fid, info)
            if proposal is not None:
                validate_proposal(proposal)
        severity = {
            "likely_false_positive": Severity.MEDIUM,
            "needs_review": Severity.LOW,
            "likely_true_positive": Severity.INFO,
        }[verdict]
        finding = Finding(
            id=fid,
            category="triage",
            rule=f"triage/{verdict}",
            title=title,
            severity=severity,
            detail=_detail(verdict, info),
            evidence=ev,
            proposal=proposal,
            tags=[verdict, *sorted(info["benign_tags"])],  # type: ignore[call-overload]
            score=score,
        )
        if verdict == "needs_review":
            case = TriageCase.from_finding(finding)
            apply_opinion(finding, advisor.review(case))
        findings.append(finding)
    findings.sort(key=lambda f: (-(f.score or 0), f.id))
    if options.top:
        findings = findings[: options.top]
    return findings


def _detail(verdict: str, info: dict[str, object]) -> str:
    if verdict == "likely_false_positive":
        return (
            "Blocked values match known benign shapes and show no attack indicators; "
            f"{info['distinct_clients']} distinct clients affected."
        )
    if verdict == "likely_true_positive":
        return "Values carry strong attack indicators; keep blocking. Listed for completeness."
    return "Rules could not classify these values confidently; human (or optional advisor) review needed."


def summarize(findings: list[Finding]) -> dict[str, int]:
    out: dict[str, int] = defaultdict(int)
    for f in findings:
        out[f.rule.split("/", 1)[1]] += 1
    return dict(out)

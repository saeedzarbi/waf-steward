from __future__ import annotations

from waf_steward.audit import audit
from waf_steward.models import Severity
from waf_steward.policy import parse_policy


def test_fixture_audit(policy, records):
    findings = audit(policy, records)
    rules = {f.rule for f in findings}
    assert {
        "AUD001",
        "AUD002",
        "AUD003",
        "AUD004",
        "AUD005",
        "AUD006",
        "AUD007",
        "AUD008",
        "AUD009",
        "AUD011",
        "AUD012",
    } <= rules
    # sorted by severity
    ranks = [f.severity.rank for f in findings]
    assert ranks == sorted(ranks, reverse=True)
    unused = [f for f in findings if f.rule == "AUD006"]
    assert any("/legacy/report.asp" in f.title for f in unused)
    assert all(f.severity == Severity.MEDIUM for f in unused)  # logs include passed traffic


def test_audit_without_logs_skips_usage(policy):
    assert not any(f.rule == "AUD006" for f in audit(policy))


def test_usage_is_weak_signal_without_passed_traffic(policy, records):
    blocked_only = [r for r in records if r.is_blocked]
    unused = [f for f in audit(policy, blocked_only) if f.rule == "AUD006"]
    assert unused and all(f.severity == Severity.INFO for f in unused)
    assert "weak signal" in unused[0].evidence.notes[0]


def test_transparent_and_clean_policy():
    f = audit(parse_policy({"name": "t", "enforcementMode": "transparent"}))
    assert [x.rule for x in f] == ["AUD010"]
    assert audit(parse_policy({"name": "clean", "urls": [{"name": "/a"}]})) == []


def test_ids_are_stable(policy):
    assert [f.id for f in audit(policy)] == [f.id for f in audit(policy)]


def test_broad_vs_narrow_ip():
    pol = parse_policy(
        {
            "name": "x",
            "whitelist-ips": [
                {
                    "ipAddress": "10.0.0.0",
                    "ipMask": "255.0.0.0",
                    "blockRequests": "never",
                    "description": "d",
                },
                {
                    "ipAddress": "10.1.1.1",
                    "ipMask": "255.255.255.255",
                    "blockRequests": "never",
                    "description": "d",
                },
            ],
        }
    )
    sev = sorted(f.severity.value for f in audit(pol))
    assert sev == ["high", "low"]

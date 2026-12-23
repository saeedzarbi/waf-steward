"""Unsupported or ambiguous scopes cannot produce exclusion-review proposals."""

from __future__ import annotations

import json

import pytest

from waf_steward.adapters import get_adapter
from waf_steward.triage import TriageOptions


def scoped(**overrides):
    details = {
        "ruleId": "941150",
        "ver": "OWASP_CRS/4.25.3",
        "match": "Matched \"Operator `Rx' against variable `ARGS:comment' (Value: `hello' )",
    }
    req = {
        "method": "POST",
        "uri": "/feedback",
        "hostname": "lab.waf-steward.test",
        "headers": {"Host": "lab.waf-steward.test"},
    }
    details.update(overrides.pop("details", {}))
    req.update(overrides.pop("request", {}))
    tx = {
        "transaction": {
            "is_interrupted": False,
            "request": req,
            "response": {"http_code": 200},
            "producer": {"secrules_engine": "DetectionOnly", "components": ["OWASP_CRS/4.25.3"]},
            "messages": [{"message": "match", "details": details}],
        }
    }
    tx["transaction"].update(overrides)
    return tx


def load(tmp_path, item):
    path = tmp_path / "audit.json"
    path.write_text(json.dumps(item), encoding="utf-8")
    adapter = get_adapter("modsecurity")
    return adapter, adapter.load_events([path])


@pytest.mark.parametrize(
    "item",
    [
        scoped(details={"match": "Matched against variable `REQUEST_HEADERS:User-Agent' (Value: `x' )"}),
        scoped(details={"match": "Matched against variable `ARGS_NAMES:comment' (Value: `comment' )"}),
        scoped(details={"match": "Matched against variable `REQUEST_URI' (Value: `/feedback' )"}),
        scoped(details={"ruleId": "949110"}),
        scoped(details={"ruleId": "901001"}),
        scoped(request={"uri": "/api/*"}),
        scoped(request={"uri": "/a/../b"}),
        scoped(request={"method": "TRACE"}),
        scoped(request={"headers": {"Host": "*"}, "hostname": "*"}),
        scoped(details={"ver": "unknown"}),
        scoped(details={"match": "Matched against variable `ARGS:*' (Value: `x' )"}),
        scoped(request={"headers": {}, "hostname": ""}),
    ],
)
def test_unsupported_scopes_cannot_produce_review_proposals(tmp_path, item):
    adapter, records = load(tmp_path, item)
    findings = adapter.triage(records, None, TriageOptions())
    assert findings
    assert all(f.proposal is None for f in findings)
    with pytest.raises(ValueError, match="insufficient"):
        adapter.triage(records, None, TriageOptions(), frozenset({findings[0].id}))


def test_complete_scope_still_requires_analyst_acknowledgement(tmp_path):
    adapter, records = load(tmp_path, scoped())
    finding = adapter.triage(records, None, TriageOptions())[0]
    assert finding.proposal is None
    reviewed = adapter.triage(records, None, TriageOptions(), frozenset({finding.id}))[0]
    assert reviewed.proposal is not None
    assert reviewed.proposal.validated is False
    fragment = reviewed.proposal.policy_fragment
    assert fragment["review_only"] is True
    assert "SecRule" not in json.dumps(fragment)
    assert "ctl:ruleRemove" not in json.dumps(fragment)
    requires = fragment["requires"]
    assert "installed-policy verification" in requires
    assert "staging regression test" in requires

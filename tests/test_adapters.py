"""Adapter compatibility and conservative CRS audit behavior."""

from __future__ import annotations

import json

import pytest

from waf_steward.adapters import get_adapter
from waf_steward.adapters.base import PolicySnapshot
from waf_steward.audit import audit
from waf_steward.cli import main
from waf_steward.logs import load_requests
from waf_steward.policy import load_policy
from waf_steward.triage import TriageOptions, triage


def transaction(
    *,
    rule="941150",
    version="OWASP_CRS/4.0.0",
    parameter="comment",
    uri="/feedback?token=private-test-value",
    host="demo.example",
    method="POST",
):
    # Synthetic representation of the libModSecurity v3 audit JSON schema.
    return {
        "transaction": {
            "unique_id": "test-transaction",
            "request": {
                "method": method,
                "uri": uri,
                "headers": {"Host": host},
                "body": "private-test-value",
            },
            "response": {"http_code": 403},
            "messages": [
                {
                    "message": "synthetic match",
                    "details": {
                        "ruleId": rule,
                        "ver": version,
                        "match": f"Matched operator against variable `ARGS:{parameter}' (Value: private-test-value)",
                        "data": "private-test-value",
                    },
                }
            ],
        }
    }


def write(tmp_path, data):
    path = tmp_path / "audit.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    return path


def test_f5_adapter_preserves_results(examples):
    adapter = get_adapter("f5")
    p = examples / "policy.json"
    logs = [examples / "requests.jsonl"]
    snapshot = adapter.load_policy(p)
    records = adapter.load_events(logs)
    assert records == load_requests(logs)
    assert audit(snapshot.native, records) == audit(load_policy(p), records)
    assert adapter.triage(records, snapshot, TriageOptions()) == triage(
        records, load_policy(p), TriageOptions()
    )
    with pytest.raises(ValueError):
        adapter.triage(records, PolicySnapshot("other", None), TriageOptions())


def test_modsecurity_review_only(tmp_path):
    adapter = get_adapter("modsecurity")
    records = adapter.load_events([write(tmp_path, [transaction(), transaction()])])
    assert len(records) == 2 and records[0].status == "alerted"
    assert not records[0].is_blocked
    assert "private-test-value" not in repr(records)
    findings = adapter.triage(records, None, TriageOptions())
    assert len(findings) == 1
    finding = findings[0]
    assert finding.evidence.count == 2
    assert finding.score is None and finding.proposal is None
    reviewed = adapter.triage(records, None, TriageOptions(), frozenset({finding.id}))[0]
    assert reviewed.proposal is not None
    assert not reviewed.proposal.validated
    assert reviewed.proposal.policy_fragment["review_only"] is True
    assert reviewed.proposal.scope["parameter"] == "comment"
    assert reviewed.proposal.scope["path"] == "/feedback"
    assert reviewed.proposal.scope["rule"]["id"] == "941150"
    assert "private-test-value" not in repr(reviewed)


@pytest.mark.parametrize(
    "kwargs",
    [
        {"rule": "949110"},
        {"rule": "200003"},
        {"version": "unknown"},
        {"parameter": "*"},
        {"parameter": "a;b"},
        {"uri": "/api/*"},
        {"host": ""},
        {"method": "*"},
        {"uri": "/a/../b"},
    ],
)
def test_unsupported_scope_cannot_produce_review_proposal(tmp_path, kwargs):
    adapter = get_adapter("modsecurity")
    records = adapter.load_events([write(tmp_path, transaction(**kwargs))])
    finding = adapter.triage(records, None, TriageOptions())[0]
    assert finding.proposal is None
    with pytest.raises(ValueError, match="insufficient"):
        adapter.triage(records, None, TriageOptions(), frozenset({finding.id}))


def test_jsonl_cli(tmp_path, capsys):
    path = tmp_path / "audit.jsonl"
    path.write_text("\n".join(json.dumps(transaction()) for _ in range(2)), encoding="utf-8")
    args = ["triage", "--adapter", "modsecurity", "--logs", str(path), "--format", "json"]
    assert main(args) == 0
    report_text = capsys.readouterr().out
    report = json.loads(report_text)
    assert report["adapter"] == "modsecurity"
    assert report["records_analyzed"] == 2
    assert "private-test-value" not in report_text
    fid = report["findings"][0]["id"]
    assert main([*args, "--reviewed-case", fid]) == 0
    proposal = json.loads(capsys.readouterr().out)["findings"][0]["proposal"]
    assert proposal["policy_fragment"]["review_only"] is True
    assert main([*args, "--reviewed-case", "unknown"]) == 2
    assert main([*args, "--policy", str(path)]) == 2


@pytest.mark.parametrize("content", ["", "not-json", "{}", '{"transaction": {}}', "[null]", "[]"])
def test_invalid_input_fails(tmp_path, content):
    path = tmp_path / "bad.json"
    path.write_text(content, encoding="utf-8")
    with pytest.raises(ValueError):
        get_adapter("modsecurity").load_events([path])


def test_duplicate_messages_count_once_and_hosts_are_separate(tmp_path):
    adapter = get_adapter("modsecurity")
    first = transaction()
    first["transaction"]["messages"] *= 2
    records = adapter.load_events([write(tmp_path, [first, transaction(host="another.example")])])
    findings = adapter.triage(records, None, TriageOptions())
    assert len(findings) == 2
    assert all(f.evidence.count == 1 for f in findings)

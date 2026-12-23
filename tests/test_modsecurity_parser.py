"""Parser regression tests for ModSecurity v3 JSON audit logs."""

from __future__ import annotations

import json

import pytest

from waf_steward.adapters import get_adapter
from waf_steward.adapters.modsecurity import MAX_FILE_BYTES
from waf_steward.triage import TriageOptions


def real_tx(**overrides):
    tx = {
        "transaction": {
            "unique_id": "lab-1",
            "is_interrupted": True,
            "request": {
                "method": "GET",
                "http_version": "1.1",
                "hostname": "lab.waf-steward.test",
                "uri": "/search?q=invoice&ws_case=legit-search",
                "headers": {"host": "lab.waf-steward.test", "user-agent": "lab"},
                "body": "secret-body-value",
            },
            "response": {"http_code": 403, "body": "secret-response"},
            "producer": {
                "modsecurity": "ModSecurity v3.0.14 (Linux)",
                "connector": "ModSecurity-nginx v1.0.3",
                "secrules_engine": "Enabled",
                "components": ["OWASP_CRS/4.25.3"],
            },
            "messages": [
                {
                    "message": "XSS Attack Detected",
                    "details": {
                        "match": (
                            "Matched \"Operator `Rx' with parameter `(?i)<script' against variable "
                            "`ARGS:q' (Value: `<script>alert(1)</script>' )"
                        ),
                        "ruleId": "941100",
                        "data": "Matched Data: <script found within ARGS:q",
                        "severity": "2",
                        "ver": "OWASP_CRS/4.25.3",
                        "tags": ["OWASP_CRS", "attack-xss"],
                    },
                }
            ],
        }
    }
    tx["transaction"].update(overrides)
    return tx


def write(tmp_path, data, name="audit.json"):
    path = tmp_path / name
    path.write_text(json.dumps(data), encoding="utf-8")
    return path


def test_real_envelope_extracts_rule_parameter_and_interruption(tmp_path):
    adapter = get_adapter("modsecurity")
    records = adapter.load_events([write(tmp_path, real_tx())])
    rec = records[0]
    assert rec.method == "GET"
    assert rec.uri == "/search"
    assert rec.query_string == ""
    assert rec.host == "lab.waf-steward.test"
    assert rec.interrupted is True
    assert rec.status == "blocked"
    assert rec.response_code == "403"
    assert rec.engine_mode == "Enabled"
    assert rec.violations[0].sig_id == "941100"
    assert rec.violations[0].sig_name == "4.25.3"
    assert rec.violations[0].parameter == "q"
    assert rec.violations[0].context == "ARGS"
    blob = repr(records)
    assert "secret-body-value" not in blob
    assert "<script>alert(1)</script>" not in blob
    assert "secret-response" not in blob


def test_http_403_without_interruption_is_not_a_block(tmp_path):
    adapter = get_adapter("modsecurity")
    item = real_tx(is_interrupted=False, messages=[])
    item["transaction"]["response"] = {"http_code": 403}
    rec = adapter.load_events([write(tmp_path, item)])[0]
    assert rec.status == "passed"
    assert rec.is_blocked is False
    assert rec.response_code == "403"


def test_detection_only_match_is_alerted_not_blocked(tmp_path):
    adapter = get_adapter("modsecurity")
    item = real_tx(is_interrupted=False)
    item["transaction"]["producer"]["secrules_engine"] = "DetectionOnly"
    item["transaction"]["response"] = {"http_code": 200}
    rec = adapter.load_events([write(tmp_path, item)])[0]
    assert rec.status == "alerted"
    assert rec.engine_mode == "DetectionOnly"
    assert rec.interrupted is False


def test_producer_component_trailing_quote_from_real_crs_image(tmp_path):
    adapter = get_adapter("modsecurity")
    item = real_tx()
    item["transaction"]["messages"][0]["details"]["ver"] = ""
    item["transaction"]["producer"]["components"] = ['OWASP_CRS/4.25.3"']
    rec = adapter.load_events([write(tmp_path, item)])[0]
    assert rec.violations[0].sig_name == "4.25.3"


def test_producer_crs_version_used_when_rule_ver_missing(tmp_path):
    adapter = get_adapter("modsecurity")
    item = real_tx()
    item["transaction"]["messages"][0]["details"]["ver"] = ""
    rec = adapter.load_events([write(tmp_path, item)])[0]
    assert rec.violations[0].sig_name == "4.25.3"
    assert rec.violations[0].name == "CRS_RULE_MATCH"


def test_conflicting_crs_versions_are_not_invented(tmp_path):
    adapter = get_adapter("modsecurity")
    item = real_tx()
    item["transaction"]["producer"]["components"] = ["OWASP_CRS/4.25.3"]
    item["transaction"]["messages"][0]["details"]["ver"] = "OWASP_CRS/4.0.0"
    rec = adapter.load_events([write(tmp_path, item)])[0]
    assert rec.violations[0].sig_name is None
    finding = adapter.triage([rec], None, TriageOptions())[0]
    with pytest.raises(ValueError, match="insufficient"):
        adapter.triage([rec], None, TriageOptions(), frozenset({finding.id}))


def test_multiple_rule_matches_are_kept(tmp_path):
    adapter = get_adapter("modsecurity")
    item = real_tx()
    item["transaction"]["messages"].append(
        {
            "message": "Inbound Anomaly Score Exceeded",
            "details": {
                "match": (
                    "Matched \"Operator `Ge' with parameter `5' against variable "
                    "`TX:BLOCKING_INBOUND_ANOMALY_SCORE' (Value: `20' )"
                ),
                "ruleId": "949110",
                "ver": "OWASP_CRS/4.25.3",
            },
        }
    )
    rec = adapter.load_events([write(tmp_path, item)])[0]
    assert [v.sig_id for v in rec.violations] == ["941100", "949110"]
    findings = adapter.triage([rec], None, TriageOptions())
    assert len(findings) == 2


def test_ambiguous_match_targets_do_not_select_a_parameter(tmp_path):
    adapter = get_adapter("modsecurity")
    item = real_tx()
    item["transaction"]["messages"][0]["details"]["match"] = (
        "Matched against variable `ARGS:q' (Value: `a' ) and against variable `ARGS:note' (Value: `b' )"
    )
    rec = adapter.load_events([write(tmp_path, item)])[0]
    assert rec.violations[0].parameter is None
    finding = adapter.triage([rec], None, TriageOptions())[0]
    with pytest.raises(ValueError, match="insufficient"):
        adapter.triage([rec], None, TriageOptions(), frozenset({finding.id}))


def test_jsonl_and_duplicate_transactions(tmp_path):
    adapter = get_adapter("modsecurity")
    path = tmp_path / "audit.jsonl"
    line = json.dumps(real_tx())
    path.write_text(line + "\n" + line + "\n", encoding="utf-8")
    records = adapter.load_events([path], "jsonl")
    assert len(records) == 2
    findings = adapter.triage(records, None, TriageOptions())
    assert findings[0].evidence.count == 2


def test_hostname_header_mismatch_clears_host(tmp_path):
    adapter = get_adapter("modsecurity")
    item = real_tx()
    item["transaction"]["request"]["hostname"] = "other.example"
    rec = adapter.load_events([write(tmp_path, item)])[0]
    assert rec.host is None
    finding = adapter.triage([rec], None, TriageOptions())[0]
    with pytest.raises(ValueError, match="insufficient"):
        adapter.triage([rec], None, TriageOptions(), frozenset({finding.id}))


def test_oversized_file_is_rejected(tmp_path):
    path = tmp_path / "huge.jsonl"
    path.write_bytes(b"{" + b"a" * (MAX_FILE_BYTES + 10))
    with pytest.raises(ValueError, match="maximum"):
        get_adapter("modsecurity").load_events([path])


def test_binary_and_invalid_jsonl_fail_closed(tmp_path):
    binary = tmp_path / "bin.json"
    binary.write_bytes(b"\x00\x01")
    with pytest.raises(ValueError, match="binary"):
        get_adapter("modsecurity").load_events([binary])
    bad = tmp_path / "bad.jsonl"
    bad.write_text(json.dumps(real_tx()) + "\nnot-json\n", encoding="utf-8")
    with pytest.raises(ValueError, match="JSONL"):
        get_adapter("modsecurity").load_events([bad], "jsonl")


def test_missing_messages_are_not_silently_dropped(tmp_path):
    item = real_tx()
    del item["transaction"]["messages"]
    with pytest.raises(ValueError, match="messages"):
        get_adapter("modsecurity").load_events([write(tmp_path, item)])


def test_needs_review_without_false_positive_claim(tmp_path):
    adapter = get_adapter("modsecurity")
    recs = adapter.load_events([write(tmp_path, real_tx())])
    finding = adapter.triage(recs, None, TriageOptions())[0]
    assert finding.rule == "modsecurity/needs_review"
    assert finding.score is None
    assert finding.proposal is None
    joined = " ".join(finding.evidence.notes)
    assert "not an analyst-confirmed false positive" in joined
    assert "403 is not treated as a WAF block" in joined

"""Privacy boundaries for ModSecurity audit ingestion and reports."""

from __future__ import annotations

import json

from waf_steward.adapters import get_adapter
from waf_steward.cli import main
from waf_steward.triage import TriageOptions

SECRET = "lab-secret-token-value"
COOKIE = "sessionid=labcookieval"
AUTH = "Bearer lab-bearer-token"


def sensitive_tx():
    return {
        "transaction": {
            "client_ip": "203.0.113.10",
            "unique_id": "priv-1",
            "is_interrupted": False,
            "request": {
                "method": "POST",
                "uri": "/login?password=hunter2&token=abc",
                "hostname": "lab.waf-steward.test",
                "headers": {
                    "Host": "lab.waf-steward.test",
                    "Authorization": AUTH,
                    "Cookie": COOKIE,
                },
                "body": f"username=alice&password={SECRET}",
            },
            "response": {"http_code": 200, "body": "welcome alice"},
            "producer": {
                "secrules_engine": "DetectionOnly",
                "components": ["OWASP_CRS/4.25.3"],
            },
            "messages": [
                {
                    "message": "SQL Injection",
                    "details": {
                        "ruleId": "942100",
                        "ver": "OWASP_CRS/4.25.3",
                        "match": (
                            f"Matched \"Operator `Rx' against variable `ARGS:password' (Value: `{SECRET}' )"
                        ),
                        "data": SECRET,
                    },
                }
            ],
        }
    }


def test_normalized_records_drop_secrets(tmp_path):
    path = tmp_path / "audit.json"
    path.write_text(json.dumps(sensitive_tx()), encoding="utf-8")
    records = get_adapter("modsecurity").load_events([path])
    blob = repr(records)
    for secret in (SECRET, COOKIE, AUTH, "hunter2", "welcome alice", "203.0.113.10", "priv-1"):
        assert secret not in blob
    assert records[0].query_string == ""
    assert records[0].client_ip is None
    assert records[0].raw_request is None
    assert records[0].params == {}
    assert records[0].violations[0].parameter_value is None
    assert records[0].violations[0].parameter == "password"


def test_cli_report_does_not_echo_secrets(tmp_path, capsys):
    path = tmp_path / "audit.jsonl"
    path.write_text(json.dumps(sensitive_tx()) + "\n", encoding="utf-8")
    assert main(["triage", "--adapter", "modsecurity", "--logs", str(path), "--format", "json"]) == 0
    out = capsys.readouterr().out
    for secret in (SECRET, COOKIE, AUTH, "hunter2", "welcome alice"):
        assert secret not in out


def test_error_messages_do_not_include_raw_log_content(tmp_path):
    path = tmp_path / "bad.jsonl"
    path.write_text('{"transaction": {"request": {"uri": "/x?password=' + SECRET + '"}}}\n', encoding="utf-8")
    try:
        get_adapter("modsecurity").load_events([path])
    except ValueError as exc:
        assert SECRET not in str(exc)
    else:
        raise AssertionError("expected invalid audit record to fail")


def test_triage_notes_state_privacy_and_abstention(tmp_path):
    path = tmp_path / "audit.json"
    path.write_text(json.dumps(sensitive_tx()), encoding="utf-8")
    adapter = get_adapter("modsecurity")
    finding = adapter.triage(adapter.load_events([path]), None, TriageOptions())[0]
    notes = " ".join(finding.evidence.notes)
    assert "No raw request" in notes
    assert "abstained" in notes

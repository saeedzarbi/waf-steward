"""Regression tests against sanitized audit logs from the local CRS lab."""

from __future__ import annotations

from pathlib import Path

from waf_steward.adapters import get_adapter
from waf_steward.triage import TriageOptions

LAB = Path(__file__).resolve().parent.parent / "labs" / "modsecurity-crs" / "fixtures"


def test_sanitized_lab_logs_parse_without_secrets():
    adapter = get_adapter("modsecurity")
    blocking = adapter.load_events([LAB / "blocking.sanitized.jsonl"], "jsonl")
    detection = adapter.load_events([LAB / "detection.sanitized.jsonl"], "jsonl")
    assert len(blocking) >= 10
    assert len(detection) >= 1
    blob = repr(blocking) + repr(detection)
    assert "<script>" not in blob
    assert "/etc/passwd" not in blob
    assert "1' OR '1'='1" not in blob
    blocked = [r for r in blocking if r.interrupted is True]
    assert blocked
    assert all(r.status == "blocked" for r in blocked)
    app_403 = [r for r in blocking if r.uri == "/app/forbidden"]
    assert app_403
    assert app_403[0].response_code == "403"
    assert app_403[0].interrupted is False
    assert app_403[0].status != "blocked"
    xss = [r for r in blocking if any(v.sig_id == "941100" for v in r.violations)]
    assert xss
    assert any(v.sig_name == "4.25.3" for r in xss for v in r.violations)
    assert any(v.parameter == "q" and v.context == "ARGS" for r in xss for v in r.violations)
    detect = detection[0]
    assert detect.engine_mode == "DetectionOnly"
    assert detect.interrupted is False
    assert detect.status == "alerted"
    findings = adapter.triage(blocking, None, TriageOptions())
    assert findings
    assert all(f.rule == "modsecurity/needs_review" and f.proposal is None for f in findings)

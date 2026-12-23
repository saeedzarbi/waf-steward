"""Sanitizer used by the local lab keeps parser fields and drops secrets."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path

SANITIZER = (
    Path(__file__).resolve().parent.parent / "labs" / "modsecurity-crs" / "scripts" / "sanitize_audit.py"
)


def load_sanitizer():
    spec = importlib.util.spec_from_file_location("sanitize_audit", SANITIZER)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_sanitizer_strips_bodies_and_match_values():
    module = load_sanitizer()
    record = {
        "transaction": {
            "unique_id": "1",
            "is_interrupted": True,
            "request": {
                "method": "POST",
                "uri": "/login?password=hunter2&user=alice",
                "hostname": "lab.waf-steward.test",
                "headers": {
                    "Host": "lab.waf-steward.test",
                    "Authorization": "Bearer secret",
                    "Cookie": "sid=abc",
                    "Content-Type": "application/x-www-form-urlencoded",
                },
                "body": "password=hunter2",
            },
            "response": {"http_code": 403, "body": "denied"},
            "producer": {"secrules_engine": "Enabled", "components": ["OWASP_CRS/4.25.3"]},
            "messages": [
                {
                    "message": "SQLi",
                    "details": {
                        "ruleId": "942100",
                        "ver": "OWASP_CRS/4.25.3",
                        "match": "Matched against variable `ARGS:user' (Value: `alice' )",
                        "data": "alice",
                    },
                }
            ],
        }
    }
    clean = module.sanitize_record(record)
    blob = json.dumps(clean)
    assert "hunter2" not in blob
    assert "Bearer secret" not in blob
    assert "sid=abc" not in blob
    assert "password=hunter2" not in blob
    assert "denied" not in blob
    assert "alice" not in blob
    assert clean["transaction"]["request"]["uri"].startswith("/login?")
    assert "password=" in clean["transaction"]["request"]["uri"]
    assert "ARGS:user" in clean["transaction"]["messages"][0]["details"]["match"]
    assert "[REMOVED]" in clean["transaction"]["messages"][0]["details"]["match"]
    assert clean["transaction"]["messages"][0]["details"]["ruleId"] == "942100"

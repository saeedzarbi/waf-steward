"""Fail-closed handling of malformed or oversized ModSecurity audit input."""

from __future__ import annotations

import json

import pytest

from tests.test_modsecurity_parser import real_tx, write
from waf_steward.adapters import get_adapter
from waf_steward.adapters.modsecurity import MAX_LINE_BYTES, MAX_MESSAGES, MAX_TRANSACTIONS


def test_csv_format_is_rejected(tmp_path):
    path = write(tmp_path, real_tx())
    with pytest.raises(ValueError, match="JSON and JSONL"):
        get_adapter("modsecurity").load_events([path], "csv")


def test_invalid_utf8_and_non_object_headers(tmp_path):
    bad = tmp_path / "latin.json"
    bad.write_bytes(b"\xff\xfe")
    with pytest.raises(ValueError, match="UTF-8"):
        get_adapter("modsecurity").load_events([bad])
    item = real_tx()
    item["transaction"]["request"]["headers"] = ["Host"]
    with pytest.raises(ValueError, match="headers"):
        get_adapter("modsecurity").load_events([write(tmp_path, item, "headers.json")])


def test_invalid_header_values_and_status(tmp_path):
    item = real_tx()
    item["transaction"]["request"]["headers"] = {"Host": 12}
    with pytest.raises(ValueError, match="header"):
        get_adapter("modsecurity").load_events([write(tmp_path, item, "h.json")])
    item = real_tx()
    item["transaction"]["response"]["http_code"] = 999
    with pytest.raises(ValueError, match="status"):
        get_adapter("modsecurity").load_events([write(tmp_path, item, "s.json")])
    item = real_tx()
    item["transaction"]["is_interrupted"] = "yes"
    with pytest.raises(ValueError, match="interruption"):
        get_adapter("modsecurity").load_events([write(tmp_path, item, "i.json")])


def test_unsupported_uri_and_too_many_messages(tmp_path):
    item = real_tx()
    item["transaction"]["request"]["uri"] = "http://evil.example/"
    with pytest.raises(ValueError, match="request target"):
        get_adapter("modsecurity").load_events([write(tmp_path, item, "u.json")])
    item = real_tx()
    item["transaction"]["messages"] = item["transaction"]["messages"] * (MAX_MESSAGES + 1)
    with pytest.raises(ValueError, match="too many messages"):
        get_adapter("modsecurity").load_events([write(tmp_path, item, "m.json")])


def test_json_format_error_and_empty_array(tmp_path):
    path = tmp_path / "bad.json"
    path.write_text("{", encoding="utf-8")
    with pytest.raises(ValueError, match="JSON"):
        get_adapter("modsecurity").load_events([path], "json")
    empty = tmp_path / "empty.json"
    empty.write_text("[]", encoding="utf-8")
    with pytest.raises(ValueError, match="empty"):
        get_adapter("modsecurity").load_events([empty], "json")


def test_rule_id_integer_and_string_http_code(tmp_path):
    item = real_tx()
    item["transaction"]["messages"][0]["details"]["ruleId"] = 941100
    item["transaction"]["response"]["http_code"] = "200"
    rec = get_adapter("modsecurity").load_events([write(tmp_path, item)])[0]
    assert rec.violations[0].sig_id == "941100"
    assert rec.response_code == "200"


def test_multiple_host_headers_and_producer_absent(tmp_path):
    item = real_tx()
    item["transaction"]["request"]["headers"] = {"Host": "a.example", "host": "b.example"}
    rec = get_adapter("modsecurity").load_events([write(tmp_path, item, "hosts.json")])[0]
    assert rec.host is None
    item = real_tx()
    del item["transaction"]["producer"]
    rec = get_adapter("modsecurity").load_events([write(tmp_path, item, "noprod.json")])[0]
    assert rec.engine_mode is None
    assert rec.violations[0].sig_name == "4.25.3"


def test_oversized_jsonl_line(tmp_path):
    path = tmp_path / "line.jsonl"
    path.write_text("{" + ("a" * (MAX_LINE_BYTES + 5)) + "}\n", encoding="utf-8")
    with pytest.raises(ValueError, match="maximum"):
        get_adapter("modsecurity").load_events([path], "jsonl")


def test_duplicate_json_keys_are_rejected(tmp_path):
    path = tmp_path / "dup.json"
    path.write_text(
        '{"transaction":{"is_interrupted":true,"is_interrupted":false,"request":{"method":"GET","uri":"/"},"messages":[]}}',
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="duplicate JSON key"):
        get_adapter("modsecurity").load_events([path], "json")


def test_json_array_transaction_limit(tmp_path, monkeypatch):
    monkeypatch.setattr("waf_steward.adapters.modsecurity.MAX_TRANSACTIONS", 1)
    path = tmp_path / "many.json"
    path.write_text(json.dumps([real_tx(), real_tx()]), encoding="utf-8")
    with pytest.raises(ValueError, match="too many"):
        get_adapter("modsecurity").load_events([path], "json")
    assert MAX_TRANSACTIONS >= 1

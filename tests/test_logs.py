from __future__ import annotations

import base64
import json

from waf_steward.logs import (
    iter_records_from_text,
    load_requests,
    normalize_violation_name,
    parse_kv_line,
    parse_time,
    parse_violation_details,
)


def b64(s: str) -> str:
    return base64.b64encode(s.encode()).decode()


def test_jsonl_fixture(records):
    assert len(records) == 441
    blocked = [r for r in records if r.is_blocked]
    assert blocked and all(r.violations for r in blocked)
    vs = [r for r in blocked if r.uri == "/Transfer.aspx" and r.violations[0].sig_id == "200001088"]
    # parameter recovered from kw_data buffer + offset (no parameter_data in fixture)
    assert vs and all(r.violations[0].parameter == "__VIEWSTATE" for r in vs)
    assert all(r.violations[0].sig_name for r in vs)


def test_splunk_and_csv_fixtures(examples):
    kv = load_requests([examples / "requests.splunk.log"])
    csv_ = load_requests([examples / "requests.csv"])
    assert len(kv) == 25 and len(csv_) == 25
    assert all(r.status == "blocked" for r in kv + csv_)
    assert [r.support_id for r in kv] == [r.support_id for r in csv_]
    assert kv[0].violations[0].parameter is not None


def test_violation_details_parameter_data():
    xml = (
        "<?xml version='1.0' encoding='UTF-8'?><BAD_MSG><request-violations><violation>"
        "<viol_name>VIOL_PARAMETER_VALUE_METACHAR</viol_name><context>parameter</context>"
        f"<parameter_data><name>{b64('q')}</name><value>{b64('a(b)')}</value></parameter_data>"
        "<wrong_meta_char>40</wrong_meta_char></violation></request-violations></BAD_MSG>"
    )
    [v] = parse_violation_details(xml)
    assert (v.name, v.parameter, v.parameter_value, v.metachar) == (
        "VIOL_PARAMETER_VALUE_METACHAR",
        "q",
        "a(b)",
        "40",
    )


def test_violation_details_kw_offset_like_devcentral_example():
    # Shape of the example posted on DevCentral (buffer is the urlencoded query string).
    buf = "selectedProviderName=1122&selectedDateRange=2years&startDate=/..%255c..%255c"
    xml = (
        "<BAD_MSG><request-violations><violation><viol_index>42</viol_index>"
        "<viol_name>VIOL_ATTACK_SIGNATURE</viol_name><context>request</context>"
        f"<sig_data><sig_id>200007002</sig_id><blocking_mask>6</blocking_mask><kw_data><buffer>{b64(buf)}</buffer>"
        "<offset>61</offset><length>8</length></kw_data></sig_data></violation></request-violations></BAD_MSG>"
    )
    [v] = parse_violation_details(xml)
    assert v.sig_id == "200007002"
    assert v.parameter == "startDate"


def test_bad_xml_is_ignored():
    assert parse_violation_details("<BAD_MSG><unclosed>") == []
    assert parse_violation_details(None) == []


def test_kv_line_with_syslog_prefix():
    line = 'Dec  1 08:00:00 host ASM:f5_asm=Splunk-F5-ASM,ip_client="1.2.3.4",req_status="blocked",uri="/a",sig_ids="1,2"'
    d = parse_kv_line(line)
    assert d["ip_client"] == "1.2.3.4" and d["sig_ids"] == "1,2" and d["uri"] == "/a"


def test_flat_fields_without_details():
    line = json.dumps(
        {
            "uri": "/x?id=5",
            "request_status": "alerted",
            "violations": "Attack signature detected,Illegal meta character in value",
            "sig_ids": "200000001",
            "sig_names": "Sig A",
            "parameter": "id",
            "parameter_value": "5",
        }
    )
    [r] = list(iter_records_from_text(line))
    assert r.uri == "/x" and r.query_string == "id=5" and r.status == "alerted"
    names = sorted(v.name for v in r.violations)
    assert names == ["VIOL_ATTACK_SIGNATURE", "VIOL_PARAMETER_VALUE_METACHAR"]
    assert all(v.parameter == "id" for v in r.violations)


def test_icontrol_items_camelcase():
    doc = {
        "items": [
            {
                "clientIp": "10.1.1.1",
                "uri": "/a",
                "requestStatus": "blocked",
                "supportId": "9",
                "method": "post",
            }
        ]
    }
    [r] = list(iter_records_from_text(json.dumps(doc)))
    assert (r.client_ip, r.status, r.support_id, r.method) == ("10.1.1.1", "blocked", "9", "POST")


def test_json_body_params():
    raw = 'POST /api HTTP/1.1\r\nHost: h\r\nContent-Type: application/json\r\n\r\n{"a": "1", "b": {"c": 2}}'
    [r] = list(iter_records_from_text(json.dumps({"uri": "/api", "request": raw})))
    assert r.params == {"a": ["1"], "b": ['{"c": 2}']}
    assert r.host == "h" and r.content_type == "application/json"


def test_helpers():
    assert normalize_violation_name("Illegal meta character in value") == "VIOL_PARAMETER_VALUE_METACHAR"
    assert normalize_violation_name("viol_url") == "VIOL_URL"
    assert normalize_violation_name("Something new") == "Something new"
    assert parse_time("2026-12-01 08:00:00").day == 1
    assert parse_time("2026-12-01T08:00:00Z").tzinfo is not None
    assert parse_time(1764576000).year == 2025
    assert parse_time("garbage") is None


def test_dtd_and_entities_are_refused():
    evil = (
        '<?xml version="1.0"?><!DOCTYPE r [<!ENTITY a "aaaa"><!ENTITY b "&a;&a;&a;">]>'
        "<BAD_MSG><request-violations><violation><viol_name>&b;</viol_name></violation>"
        "</request-violations></BAD_MSG>"
    )
    assert parse_violation_details(evil) == []

"""Regression tests for formats seen in real, public F5 samples.

The inputs below are synthetic replicas that reproduce the *structure* of public samples
(field names, quoting, line wrapping, XML layout). They are not copies: most sources carry no
open license or a non-permissive one, so no sample text is redistributed here. Each test cites
the source whose structure it reproduces. Values (hosts, IDs, addresses) are placeholders.
"""

from __future__ import annotations

import json
import warnings

import pytest

from waf_steward.logs import (
    iter_records_from_text,
    join_kv_lines,
    load_requests,
    parse_violation_details,
)
from waf_steward.policy import load_policy
from waf_steward.triage import group_requests

# --------------------------------------------------------------------------------------------
# violation_details XML
# --------------------------------------------------------------------------------------------

# Structure: DevCentral "Investigation/identification of WAF Parameter violations from archived
# F5 ASM security logs", https://community.f5.com/t/55212 and https://community.f5.com/t/55228
VD_METACHAR_TWO_INDEXES = (
    "<?xml version='1.0' encoding='UTF-8'?><BAD_MSG><violation_masks>"
    "<block>3f2e5cb5c65bb-c003000000000000</block><alarm>403f2e5cb5c65bb-c003000000000000</alarm>"
    "<learn>403f0e5cb5c65bb-c000000000000000</learn><staging>0-0</staging></violation_masks>"
    "<request-violations><violation><viol_index>24</viol_index>"
    "<viol_name>VIOL_PARAMETER_VALUE_METACHAR</viol_name><parameter_data><value_error/>"
    "<enforcement_level>URL</enforcement_level><name>c2V0dGluZ3NQYW5lbDpvZmZpY2VTdHJlZXQ=</name>"
    "<value>TFREIChFTk9DKSBMTEM=</value></parameter_data><staging>0</staging>"
    "<language_type>4</language_type><metachar_index>40</metachar_index>"
    "<metachar_index>41</metachar_index></violation></request-violations></BAD_MSG>"
)

# Structure: DevCentral "ASM - violation_details - Any documentation?", https://community.f5.com/t/51053
VD_SIGNATURE_KW_DATA = (
    "<?xml version='1.0' encoding='UTF-8'?><BAD_MSG><request-violations><violation>"
    "<viol_index>42</viol_index><viol_name>VIOL_ATTACK_SIGNATURE</viol_name><context>request</context>"
    "<sig_data><sig_id>200007002</sig_id><blocking_mask>6</blocking_mask><kw_data>"
    "<buffer>c2VsZWN0ZWRQcm92aWRlck5hbWU9MTEyMiZzZWxlY3RlZERhdGVSYW5nZT0yeWVhcnMmc3RhcnREYXRlPS8uLiUyNTVj"
    "Li4lMjU1Yy4uJTI1NWMuLiUyNTVjLi4lMjU1Yy4uJTI1NWMuLiUyNTVjLi4lMjU1Yy4uJTI1NWMuLiU=</buffer>"
    "<offset>61</offset><length>8</length></kw_data></sig_data></violation></request-violations></BAD_MSG>"
)


def test_metachar_index_is_decimal_character_code():
    viols = parse_violation_details(VD_METACHAR_TWO_INDEXES)
    assert len(viols) == 1  # one violation, not one per metachar_index
    v = viols[0]
    assert v.name == "VIOL_PARAMETER_VALUE_METACHAR"
    assert v.parameter == "settingsPanel:officeStreet"
    assert v.parameter_value == "LTD (ENOC) LLC"
    assert v.metachar == "0x28,0x29"  # '(' and ')'


def test_metachar_indexes_all_reach_triage(tmp_path):
    rec = {
        "date_time": "2026-01-01 00:00:00",
        "method": "POST",
        "uri": "/settings.aspx",
        "request_status": "blocked",
        "violations": "Illegal meta character in value",
        "violation_details": VD_METACHAR_TWO_INDEXES,
    }
    p = tmp_path / "mc.jsonl"
    p.write_text(json.dumps(rec) + "\n", encoding="utf-8")
    groups = group_requests(load_requests([p]))
    assert len(groups) == 1
    assert len(groups[0].records) == 1
    assert dict(groups[0].metachars) == {"0x28": 1, "0x29": 1}


def test_signature_parameter_from_kw_data_query_buffer():
    (v,) = parse_violation_details(VD_SIGNATURE_KW_DATA)
    assert v.sig_id == "200007002"
    assert v.parameter == "startDate"
    assert v.context == "request"


# --------------------------------------------------------------------------------------------
# key=value remote logging
# --------------------------------------------------------------------------------------------

# Structure: F5 techdocs "Event Messages and Attack Types", Reporting Server format examples,
# wrapped across lines as printed on the page.
# https://techdocs.f5.com/en-us/bigip-16-0-0/external-monitoring-of-big-ip-systems-implementations/event-messages-and-attack-types.html
TECHDOCS_WRAPPED = """
            <131>Sep 19 13:52:30 bigip-1.example.test
ASM:unit_hostname="bigip-1.example.test",
management_ip_address="192.0.2.34",http_class_name="/Common/app1",
policy_name="app1",policy_apply_date="2012-09-19 13:49:25",
violations="Attack signature detected",support_id="10000000000000000001",
request_status="blocked",response_code="0",ip_client="192.0.2.101",
route_domain="0",method="GET",protocol="HTTP",query_string="",
x_forwarded_for_header_value="N/A",sig_ids="200021069",
sig_names="Automated client access %22wget%22",
date_time="2012-09-19 13:52:29",severity="Error",
attack_type="Non-browser Client",geo_location="N/A",
ip_address_intelligence="N/A",username="N/A",session_id="0000000000000000",
src_port="52974",dest_port="80",dest_ip="192.0.2.200",sub_violations="",
virus_name="N/A",uri="/",request="GET / HTTP/1.0\\r\\nUser-Agent: Wget/1.12
(linux-gnu)\\r\\nAccept: */*\\r\\nHost: 192.0.2.200\\r\\nConnection:
Keep-Alive\\r\\n\\r\\n"
            <134>Sep 19 13:40:27 bigip-1.example.test
ASM:unit_hostname="bigip-1.example.test",
policy_name="app1",violations="",support_id="10000000000000000002",request_status="passed",
response_code="200",ip_client="192.0.2.101",method="GET",query_string="",
sig_ids="",sig_names="",date_time="2012-09-19 13:40:26",attack_type="",
uri="/",request="GET / HTTP/1.0\\r\\nHost: 192.0.2.200\\r\\n\\r\\n"
"""

# Structure: DevCentral "F5 ASM remote logging format (Splunk KV pairs)",
# https://community.f5.com/t/f5-asm-remote-logging-format-splunk-kv-pairs/77337 (newer field set).
MODERN_PASSED = (
    '<134>Aug 17 11:18:15 host1 ASM:unit_hostname="host1.example.test",management_ip_address="192.0.2.1",'
    'management_ip_address_2="N/A",http_class_name="/Common/app_policy",web_application_name="/Common/app_policy",'
    'policy_name="/Common/sample_policy",policy_apply_date="2026-01-31 10:23:08",violations="N/A",'
    'support_id="18000000000000000000",request_status="passed",response_code="200",ip_client="192.0.2.10",'
    'route_domain="0",method="GET",protocol="HTTPS",query_string="N/A",x_forwarded_for_header_value="192.0.2.10",'
    'sig_ids="N/A",sig_names="N/A",date_time="2026-08-17 11:18:14",severity="Informational",attack_type="N/A",'
    'sub_violations="N/A",violation_rating="0",staged_sig_ids="N/A",staged_sig_names="N/A",'
    'blocking_exception_reason="N/A",vs_name="/Common/app_https_vs",uri="/login.php",fragment="N/A",'
    'request="GET /login.php HTTP/1.1\\r\\nHost: app.example.test\\r\\nAccept: */*\\r\\n\\r\\n",'
    'response="Logging rate limit reached"'
)

# Structure: IBM QRadar "F5 Networks BIG-IP ASM sample event messages", sample 2 (multiple
# violations, older wording "Illegal meta character in parameter value", YYYY-DD-MM date).
# https://www.ibm.com/docs/en/dsm?topic=fnbia-f5-networks-big-ip-asm-sample-event-messages
QRADAR_MULTI = (
    '"Aug 18 11:16:29 f5.example.test ASM:unit_hostname="3600.lab.example.test",'
    'management_ip_address="192.0.2.20",web_application_name="web_app",policy_name="web_app_default",'
    'policy_apply_date="2009-18-08 11:14:38",violations="Illegal URL length,Illegal request length,'
    "Illegal query string length,Illegal meta character in parameter value,Illegal file type,Illegal URL,"
    'Attack signature detected",support_id="5268275531735896872",request_status="blocked",response_code="0",'
    'ip_client="192.0.2.169",method="GET",protocol="HTTP",uri="/app/search.php",'
    'request="GET /app/search.php?=&q=%3Cscript%3E%3C%2Fscript%3E&=Go%21 HTTP/1.1\\r\\nHost: 192.0.2.30\\r\\n\\r\\n",'
    'query_string="=&q=%3Cscript%3E%3C%2Fscript%3E&=Go%21",x_forwarded_for_header_value="",'
    'sig_ids="200000098,200000092",sig_names="XSS script tag (Parameter),XSS script tag end (Parameter)",'
    'date_time="2009-18-08 11:16:28",severity="Critical",'
    'attack_type="Buffer Overflow,Information Leakage,Cross Site Scripting (XSS),Forceful Browsing"'
)

# Structure: same techdocs page, "Remote Server" (positional CSV) and ArcSight CEF examples.
REMOTE_SERVER_POSITIONAL = (
    '<134>Sep 19 13:42:41 bigip-1.example.test ASM:"",\n'
    '"2012-09-19 13:42:40","192.0.2.200","80","N/A","/Common/app1"\n'
    '"N/A","192.0.2.101","192.0.2.101%0","192.0.2.34","GET",\n'
    '"2012-09-19 11:38:36","app1","HTTP","",\n'
    '"GET / HTTP/1.0\\r\\nHost: 192.0.2.200\\r\\n\\r\\n","passed"'
)
CEF_LINE = (
    "<131>Sep 19 13:53:34 bigip-1.example.test ASM:CEF:0|F5|ASM|11.3.0|200021069|Automated client access"
    "|5|dvchost=bigip-1.example.test cs1=app1 cs1Label=policy_name act=blocked requestMethod=GET request=/"
)


def test_wrapped_techdocs_records_are_joined():
    recs = list(iter_records_from_text(TECHDOCS_WRAPPED))
    assert len(recs) == 2
    blocked, passed = recs
    assert blocked.status == "blocked"
    assert blocked.policy == "app1"
    assert blocked.support_id == "10000000000000000001"
    assert str(blocked.time) == "2012-09-19 13:52:29"
    assert blocked.host == "192.0.2.200"
    assert [(v.name, v.sig_id, v.sig_name) for v in blocked.violations] == [
        ("VIOL_ATTACK_SIGNATURE", "200021069", 'Automated client access "wget"')
    ]
    assert passed.status == "passed" and passed.violations == []


def test_join_keeps_one_record_per_line_for_normal_files():
    text = MODERN_PASSED + "\n" + MODERN_PASSED.replace("/login.php", "/other.php") + "\n"
    assert len(join_kv_lines(text)) == 2
    assert [r.uri for r in iter_records_from_text(text)] == ["/login.php", "/other.php"]


def test_modern_field_set_with_na_placeholders():
    (r,) = iter_records_from_text(MODERN_PASSED)
    assert r.status == "passed"
    assert r.query_string == ""
    assert r.violations == []
    assert r.attack_types == []
    assert r.policy == "/Common/sample_policy"


def test_na_is_case_insensitive():
    (r,) = iter_records_from_text(MODERN_PASSED.replace('sig_ids="N/A"', 'sig_ids="n/a"'))
    assert r.violations == []


def test_qradar_multi_violation_sample():
    (r,) = iter_records_from_text(QRADAR_MULTI)
    assert r.status == "blocked"
    assert str(r.time) == "2009-08-18 11:16:28"
    names = [v.name for v in r.violations]
    assert "VIOL_PARAMETER_VALUE_METACHAR" in names
    assert "Illegal meta character in parameter value" not in names
    assert [v.sig_id for v in r.violations if v.sig_id] == ["200000098", "200000092"]
    assert len(names) == 8


def test_unsupported_remote_formats_are_skipped_with_warning():
    for text, label in ((REMOTE_SERVER_POSITIONAL, "Remote Server"), (CEF_LINE, "CEF")):
        with pytest.warns(UserWarning, match=label):
            assert list(iter_records_from_text(text)) == []


def test_hostname_is_not_used_as_http_host():
    # Structure: Elastic f5_bigip integration pipeline test events (JSON objects, one per line).
    # https://github.com/elastic/integrations/tree/main/packages/f5_bigip
    line = json.dumps(
        {
            "hostname": "f5-asm",
            "policy_name": "/Common/p",
            "request_status": "blocked",
            "method": "GET",
            "date_time": "2026-07-14 09:12:05",
            "uri": "/a",
            "request": "GET /a HTTP/1.1\\r\\nAccept: */*\\r\\n\\r\\n",
        }
    )
    (r,) = iter_records_from_text(line)
    assert r.host is None


def test_iso_utc_date_time_and_short_splunk_names():
    line = json.dumps(
        {
            "date_time": "2024-08-06T10:03:36.000Z",
            "req_status": "passed",
            "method": "HEAD",
            "uri": "/x",
            "query_str": "",
            "violate_details": "N/A",
            "violations": "N/A",
        }
    )
    (r,) = iter_records_from_text(line)
    assert r.time is not None and r.time.year == 2024
    assert r.status == "passed" and r.violations == []


# --------------------------------------------------------------------------------------------
# policies
# --------------------------------------------------------------------------------------------


# Structure: F5Networks/f5-ansible-bigip test fixtures export_awaf_policy*.json, the state of an
# export-policy task with inline=true (policy JSON as a string inside result.file).
# https://github.com/F5Networks/f5-ansible-bigip
def _export_task(policy_doc: dict) -> dict:
    return {
        "isBase64": False,
        "minimal": False,
        "status": "COMPLETED",
        "kind": "tm:asm:tasks:export-policy:export-policy-taskstate",
        "inline": True,
        "filename": "foo.json",
        "format": "json",
        "result": {"fileSize": 123, "file": json.dumps(policy_doc, indent=3)},
    }


# Structure: f5devcentral/awaf-terraform appendix exports (BIG-IP 16.1).
# https://github.com/f5devcentral/awaf-terraform
TEMPLATE_POLICY = {
    "policy": {
        "applicationLanguage": "utf-8",
        "enforcementMode": "blocking",
        "fullPath": "/Common/scenario4",
        "name": "scenario4",
        "softwareVersion": "16.1.0",
        "urls": [
            {"name": "*", "method": "*", "protocol": "http", "type": "wildcard", "performStaging": True},
            {"name": "*", "method": "*", "protocol": "https", "type": "wildcard", "performStaging": True},
        ],
        "parameters": [
            {
                "name": "*",
                "type": "wildcard",
                "level": "global",
                "attackSignaturesCheck": True,
                "checkMetachars": False,
                "metacharsOnParameterValueCheck": False,
                "performStaging": True,
            }
        ],
        "headers": [{"name": "cookie", "type": "explicit", "checkSignatures": False}],
        "blocking-settings": {
            "violations": [
                {"description": "Attack signature detected", "name": "VIOL_ATTACK_SIGNATURE"},
                {
                    "alarm": False,
                    "block": False,
                    "description": "Illegal meta character in value",
                    "name": "VIOL_PARAMETER_VALUE_METACHAR",
                },
            ]
        },
    }
}


def test_export_policy_task_response_is_unwrapped(tmp_path):
    direct = tmp_path / "direct.json"
    direct.write_text(json.dumps(TEMPLATE_POLICY), encoding="utf-8")
    task = tmp_path / "task.json"
    task.write_text(json.dumps(_export_task(TEMPLATE_POLICY)), encoding="utf-8")
    a, b = load_policy(direct), load_policy(task)
    assert b.name == a.name == "scenario4"
    assert len(b.urls) == len(a.urls) == 2
    assert len(b.parameters) == 1
    assert b.parameters[0].check_metachars is False


def test_utf8_bom_is_accepted(tmp_path):
    p = tmp_path / "bom.json"
    p.write_bytes(b"\xef\xbb\xbf" + json.dumps(TEMPLATE_POLICY).encode())
    assert load_policy(p).name == "scenario4"


def test_xml_policy_export_gives_clear_error(tmp_path):
    # Structure: f5devcentral/f5-asm-policy-templates XML templates.
    p = tmp_path / "Fundamental_Policy.xml"
    p.write_text('<?xml version="1.0" encoding="utf-8"?>\n<policy is_dynamic="false">\n</policy>\n')
    with pytest.raises(ValueError, match="XML policy export"):
        load_policy(p)


def test_rest_policy_collection_gives_clear_error(tmp_path):
    p = tmp_path / "policies.json"
    p.write_text(json.dumps({"kind": "tm:asm:policies:policycollectionstate", "items": [{"name": "a"}]}))
    with pytest.raises(ValueError, match="collection"):
        load_policy(p)


def test_unrelated_json_is_rejected(tmp_path):
    p = tmp_path / "x.json"
    p.write_text(json.dumps({"hello": "world"}))
    with pytest.raises(ValueError, match="not an ASM"):
        load_policy(p)


def test_log_file_given_as_policy_is_rejected(tmp_path):
    p = tmp_path / "log.txt"
    p.write_text(MODERN_PASSED + "\n")
    with pytest.raises(ValueError, match="not valid JSON"):
        load_policy(p)


def test_no_warnings_for_supported_kv():
    with warnings.catch_warnings():
        warnings.simplefilter("error")
        assert len(list(iter_records_from_text(MODERN_PASSED))) == 1

from __future__ import annotations

from waf_steward.policy import parse_policy


def test_fixture_policy(policy):
    assert policy.name == "ebank_portal"
    assert policy.enforcement_mode == "blocking"
    assert len(policy.urls) == 9
    # signatures section + modifications section
    assert {s.signature_id for s in policy.signatures if not s.enabled} == {200004461, 200101609}
    assert any(s.name == "Low Accuracy Signatures" and not s.block for s in policy.signature_sets)
    assert policy.whitelist_ips[0].prefix_len == 8


def test_url_matching(policy):
    assert policy.url_for("/Transfer.aspx", "POST").name == "/Transfer.aspx"
    assert policy.url_for("/api/v1/accounts/42", "GET").name == "/api/v1/accounts/*"
    assert policy.url_for("/static/js/app.js", "GET").name == "/static/*"
    assert policy.url_for("/anything/else", "GET").name == "*"


def test_parameter_precedence(policy):
    assert policy.parameter_for("comment", "/support/ticket").level == "url"
    assert policy.parameter_for("__VIEWSTATE", "/Transfer.aspx").name == "__VIEWSTATE"
    assert policy.parameter_for("unknown", "/x").name == "*"


def test_bare_policy_and_missing_sections():
    p = parse_policy({"name": "bare", "urls": [{"name": "/a"}], "parameters": [{"name": "p", "url": "/a"}]})
    assert p.name == "bare"
    assert p.urls[0].method == "*"
    assert p.parameters[0].level == "url" and p.parameters[0].url == "/a"
    assert p.signatures == [] and p.whitelist_ips == []


def test_tolerates_garbage_entries():
    p = parse_policy({"policy": {"name": "x", "urls": ["bad", {"no": "name"}], "signatures": [None]}})
    assert p.urls == [] and p.signatures == []


def test_wildcard_without_slash():
    p = parse_policy(
        {"name": "x", "urls": [{"name": "/a/*", "type": "wildcard", "wildcardIncludesSlash": False}]}
    )
    assert p.url_for("/a/b") is not None
    assert p.url_for("/a/b/c") is None

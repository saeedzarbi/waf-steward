from __future__ import annotations

import json

import pytest

from tests.pii import find_leaks
from waf_steward.openapi import load_openapi, parse_openapi
from waf_steward.profile import diff_openapi, diff_profile_policy, infer_profile


def test_profile_types(records):
    prof = infer_profile(records).to_dict()
    eps = {(e["method"], e["url"]): e for e in prof["endpoints"]}
    pay = {p["name"]: p for p in eps[("POST", "/api/v1/payments")]["parameters"]}
    assert pay["cardNumber"]["dominant_type"] == "pan"
    assert pay["destinationIban"]["dominant_type"] == "iban"
    assert pay["metadata"]["dominant_type"] == "base64"
    assert ("GET", "/api/v1/accounts/{id}") in eps
    login = {p["name"]: p for p in eps[("POST", "/login.aspx")]["parameters"]}
    assert login["nationalCode"]["dominant_type"] == "national_id"
    assert find_leaks(json.dumps(prof, ensure_ascii=False)) == []


def test_profile_vs_policy(records, policy):
    findings = diff_profile_policy(infer_profile(records), policy)
    titles = [f.title for f in findings]
    assert any("/api/v1/internal/export is not modelled" in t for t in titles)
    assert any(f.rule == "PRF003" and "'metadata'" in f.title for f in findings)
    assert any(f.rule == "PRF004" and "/legacy/report.asp" in f.title for f in findings)


def test_openapi_diff(records, policy, examples):
    spec = load_openapi(examples / "openapi.json")
    assert {(e.method, e.path) for e in spec} == {
        ("POST", "/api/v1/payments"),
        ("GET", "/api/v1/accounts/{accountId}"),
        ("POST", "/api/v1/profile"),
    }
    findings = diff_openapi(spec, infer_profile(records), policy)
    shadow = [f.title for f in findings if f.rule == "OAS003"]
    assert any("/api/v1/internal/export" in t for t in shadow)
    assert not any("/api/v1/accounts" in t for t in shadow)  # {accountId} matches {id}
    assert any(f.rule == "OAS001" and "/api/v1/profile" in f.title for f in findings)


def test_swagger2_and_refs():
    doc = {
        "swagger": "2.0",
        "basePath": "/v2",
        "paths": {
            "/pets/{id}": {
                "parameters": [{"$ref": "#/parameters/Id"}],
                "post": {
                    "parameters": [{"in": "body", "name": "b", "schema": {"$ref": "#/definitions/Pet"}}]
                },
            }
        },
        "parameters": {"Id": {"name": "id", "in": "path", "type": "integer"}},
        "definitions": {"Pet": {"properties": {"name": {"type": "string", "maxLength": 20}}}},
    }
    [ep] = parse_openapi(doc)
    assert ep.path == "/v2/pets/{id}"
    assert {(p.name, p.location) for p in ep.params} == {("id", "path"), ("name", "body")}


def test_yaml_openapi(tmp_path):
    pytest.importorskip("yaml")
    p = tmp_path / "s.yaml"
    p.write_text(
        "openapi: 3.0.0\npaths:\n  /a:\n    get:\n      parameters:\n        - name: q\n          in: query\n"
    )
    [ep] = load_openapi(p)
    assert ep.params[0].name == "q"

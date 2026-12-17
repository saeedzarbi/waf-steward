from __future__ import annotations

import copy

import pytest

from waf_steward.models import Proposal
from waf_steward.proposals import (
    parameter_base64,
    parameter_max_length,
    parameter_metachar_override,
    parameter_signature_override,
    url_signature_override,
    validate_proposal,
)


@pytest.mark.parametrize(
    "prop",
    [
        parameter_signature_override("FP-1", "body", "/support/ticket", "POST", "https", [200000098], "fp"),
        url_signature_override("FP-2", "/api/v1/accounts/*", "GET", "https", [200000001], "fp"),
        parameter_base64("FP-3", "metadata", "/api/v1/payments", "POST", "https"),
        parameter_metachar_override("FP-4", "q", "/Search.aspx", "GET", "https", ["0x28", "0x29"], "fp"),
        parameter_max_length("FP-5", "description", "/Transfer.aspx", "POST", "https", 266),
    ],
)
def test_builders_are_valid(prop):
    assert validate_proposal(prop).validated, prop.validation_errors
    assert "review-by:" in str(prop.policy_fragment)


def test_max_length_headroom():
    p = parameter_max_length("FP", "d", "/a", "POST", "https", 200)
    assert p.policy_fragment["parameters"][0]["maximumLength"] == 250


def _param_prop(**changes):
    base = parameter_signature_override("FP", "body", "/a", "POST", "https", [1], "fp")
    frag = copy.deepcopy(base.policy_fragment)
    frag["parameters"][0].update(changes)
    return Proposal("x", "x", {}, frag)


@pytest.mark.parametrize(
    "changes, needle",
    [
        ({"name": "*"}, "explicit parameter"),
        ({"level": "global"}, "scoped to a URL"),
        ({"url": {"name": "*"}}, "catch-all"),
        ({"attackSignaturesCheck": False}, "not allowed"),
        ({"description": ""}, "no description"),
        ({"signatureOverrides": [{"signatureId": "abc", "enabled": False}]}, "numeric signatureId"),
        ({"signatureOverrides": [{"signatureId": i, "enabled": False} for i in range(6)]}, "more than 5"),
        ({"valueMetacharOverrides": [{"metachar": "<", "isAllowed": True}]}, "hex"),
    ],
)
def test_parameter_rejections(changes, needle):
    p = validate_proposal(_param_prop(**changes))
    assert not p.validated
    assert any(needle in e for e in p.validation_errors), p.validation_errors


@pytest.mark.parametrize(
    "frag, needle",
    [
        ({"signatures": [{"signatureId": 1, "enabled": False}]}, "policy-wide"),
        ({"blocking-settings": {}}, "policy-wide"),
        ({"whitelist-ips": []}, "policy-wide"),
        ({"cookies": []}, "unsupported"),
        ({}, "non-empty"),
        (
            {"urls": [{"name": "*", "signatureOverrides": [{"signatureId": 1}], "description": "d"}]},
            "too broad",
        ),
        ({"urls": [{"name": "/a", "description": "d"}]}, "specific signatureOverrides"),
    ],
)
def test_fragment_rejections(frag, needle):
    p = validate_proposal(Proposal("x", "x", {}, frag))
    assert not p.validated
    assert any(needle in e for e in p.validation_errors), p.validation_errors

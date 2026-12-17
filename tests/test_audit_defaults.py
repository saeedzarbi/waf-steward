"""Audit noise on F5 default templates.

The structures follow public F5 template exports (f5devcentral/awaf-terraform, Apache-2.0;
f5devcentral/waf-templates). Names and values are simplified.
"""

from __future__ import annotations

from waf_steward.audit import audit
from waf_steward.models import Severity
from waf_steward.policy import parse_policy


def _template_policy(**param_changes):
    wildcard_param = {
        "name": "*",
        "type": "wildcard",
        "level": "global",
        "attackSignaturesCheck": True,
        "checkMetachars": False,
        "metacharsOnParameterValueCheck": False,
        "performStaging": True,
    }
    wildcard_param.update(param_changes)
    return parse_policy(
        {
            "policy": {
                "name": "scenario4",
                "enforcementMode": "blocking",
                "template": {"name": "POLICY_TEMPLATE_FUNDAMENTAL"},
                "urls": [
                    {"name": "*", "protocol": "http", "type": "wildcard", "performStaging": True},
                    {"name": "*", "protocol": "https", "type": "wildcard", "performStaging": True},
                ],
                "parameters": [wildcard_param],
                "headers": [
                    {"name": "cookie", "type": "explicit", "checkSignatures": False},
                    {"name": "referer", "type": "explicit", "checkSignatures": True},
                ],
            }
        }
    )


def test_default_template_findings():
    findings = audit(_template_policy())
    titles = sorted((f.rule, f.severity, f.title) for f in findings)
    assert titles == sorted(
        [
            (
                "AUD003",
                Severity.LOW,
                "Global wildcard parameter '*' does not check meta characters (template default)",
            ),
            ("AUD012", Severity.LOW, "Parameter '*' (global) is in staging"),
            ("AUD012", Severity.LOW, "URL '*' (http/https) is in staging"),
        ]
    )
    assert not any(f.rule == "AUD005" for f in findings)


def test_protocol_twins_with_different_settings_stay_separate():
    pol = parse_policy(
        {
            "name": "p",
            "urls": [
                {"name": "*", "protocol": "http", "type": "wildcard", "performStaging": True},
                {"name": "*", "protocol": "https", "type": "wildcard", "performStaging": False},
            ],
        }
    )
    staging = [f.title for f in audit(pol) if f.rule == "AUD012"]
    assert staging == ["URL '*' is in staging"]


def test_wildcard_parameter_with_real_exception_stays_high():
    pol = _template_policy(signatureOverrides=[{"signatureId": 200000098, "enabled": False}])
    aud003 = [f for f in audit(pol) if f.rule == "AUD003"]
    assert len(aud003) == 1 and aud003[0].severity == Severity.HIGH
    assert any(f.rule == "AUD005" and "Parameter exception '*'" in f.title for f in audit(pol))


def test_wildcard_parameter_with_allowed_metachar_stays_high():
    pol = _template_policy(
        metacharsOnParameterValueCheck=True,
        checkMetachars=True,
        valueMetacharOverrides=[{"metachar": "0x27", "isAllowed": True}],
    )
    aud003 = [f for f in audit(pol) if f.rule == "AUD003"]
    assert len(aud003) == 1 and aud003[0].severity == Severity.HIGH


def test_wildcard_parameter_signature_checks_off_stays_high():
    pol = _template_policy(attackSignaturesCheck=False)
    aud003 = [f for f in audit(pol) if f.rule == "AUD003"]
    assert len(aud003) == 1 and aud003[0].severity == Severity.HIGH


def test_cookie_header_with_disabled_signature_is_still_reported():
    pol = parse_policy(
        {
            "name": "p",
            "headers": [
                {
                    "name": "cookie",
                    "checkSignatures": False,
                    "signatureOverrides": [{"signatureId": 200000098, "enabled": False}],
                }
            ],
        }
    )
    assert any(f.rule == "AUD005" and "cookie" in f.title for f in audit(pol))


def test_other_header_without_signature_checks_is_still_reported():
    pol = parse_policy({"name": "p", "headers": [{"name": "referer", "checkSignatures": False}]})
    assert any(f.rule == "AUD005" and "referer" in f.title for f in audit(pol))

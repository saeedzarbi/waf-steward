from __future__ import annotations

from waf_steward.replay import compare_results, gate_decision, gate_exit_code


def _case(case_id, intent, expected, observation, interrupted):
    return {
        "id": case_id,
        "intent": intent,
        "expected_waf": expected,
        "observation": observation,
        "interrupted": interrupted,
    }


def test_gate_rejects_newly_allowed_security_case():
    baseline = {
        "cases": [
            _case("legit-home", "legitimate", "allow", "allowed", False),
            _case("crs-xss-query", "crs_security_regression", "block", "confirmed_waf_block", True),
        ]
    }
    candidate = {
        "cases": [
            _case("legit-home", "legitimate", "allow", "allowed", False),
            _case("crs-xss-query", "crs_security_regression", "block", "allowed", False),
        ]
    }
    comparison = compare_results(baseline, candidate)
    gate = gate_decision(comparison)
    assert gate["decision"] == "FAIL"
    assert "crs-xss-query" in comparison["newly_allowed_security"]
    assert gate_exit_code(gate["decision"], True) == 1


def test_gate_rejects_newly_blocked_legitimate_case():
    baseline = {"cases": [_case("legit-json", "legitimate", "allow", "allowed", False)]}
    candidate = {"cases": [_case("legit-json", "legitimate", "allow", "confirmed_waf_block", True)]}
    gate = gate_decision(compare_results(baseline, candidate))
    assert gate["decision"] == "FAIL"


def test_missing_evidence_is_inconclusive_not_pass():
    baseline = {"cases": [_case("legit-home", "legitimate", "allow", "allowed", False)]}
    candidate = {"cases": [_case("legit-home", "legitimate", "allow", "uncertain", None)]}
    gate = gate_decision(compare_results(baseline, candidate))
    assert gate["decision"] == "INCONCLUSIVE"
    assert gate_exit_code(gate["decision"], True) == 3


def test_http_403_without_interruption_is_not_treated_as_new_block():
    baseline = {
        "cases": [_case("app-http-403", "application_error", "allow", "application_http_error", False)]
    }
    candidate = {
        "cases": [_case("app-http-403", "application_error", "allow", "application_http_error", False)]
    }
    gate = gate_decision(compare_results(baseline, candidate))
    assert gate["decision"] == "PASS"

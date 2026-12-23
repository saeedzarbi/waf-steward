from __future__ import annotations

import json

import pytest

from waf_steward.replay import compare_results, gate_decision, gate_exit_code, load_results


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


def _identity(**overrides):
    payload = {
        "corpus_hash": "corpus-aaa",
        "corpus_version": "phase2-cases.json",
        "engine_version": "ModSecurity v3.0.19 (Linux)",
        "crs_version": "4.25.3",
        "image": "owasp/modsecurity-crs@sha256:lab",
        "policy_hash": "policy-aaa",
    }
    payload.update(overrides)
    return payload


def test_http_403_without_interruption_is_not_treated_as_new_block():
    baseline = {
        **_identity(),
        "cases": [_case("app-http-403", "application_error", "allow", "application_http_error", False)],
    }
    candidate = {
        **_identity(policy_hash="policy-bbb"),
        "cases": [_case("app-http-403", "application_error", "allow", "application_http_error", False)],
    }
    gate = gate_decision(compare_results(baseline, candidate))
    assert gate["decision"] == "PASS"


def test_missing_identity_or_policy_hash_cannot_pass():
    case = _case("legit-home", "legitimate", "allow", "allowed", False)
    unlabeled_identity = compare_results({"cases": [case]}, {"cases": [dict(case)]})
    gate = gate_decision(unlabeled_identity)
    assert gate["decision"] == "INCONCLUSIVE"
    assert any("corpus_hash is missing" in gap for gap in unlabeled_identity["evidence_gaps"])
    assert any("policy_hash is missing" in gap for gap in unlabeled_identity["evidence_gaps"])
    missing_policy = compare_results(
        {**_identity(), "cases": [case]},
        {**_identity(policy_hash=""), "cases": [dict(case)]},
    )
    assert gate_decision(missing_policy)["decision"] == "INCONCLUSIVE"
    assert "candidate policy_hash is missing from replay evidence" in missing_policy["evidence_gaps"]


def test_unsupported_observation_is_invalid_input(tmp_path):
    path = tmp_path / "bad.json"
    path.write_text(
        json.dumps({"cases": [_case("a", "legitimate", "allow", "weird", False)]}),
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="unsupported"):
        load_results(path)


def test_missing_labels_or_interruption_cannot_pass():
    unlabeled = compare_results(
        {"cases": [{"id": "xss", "observation": "confirmed_waf_block", "interrupted": True}]},
        {"cases": [{"id": "xss", "observation": "allowed", "interrupted": False}]},
    )
    assert gate_decision(unlabeled)["decision"] == "INCONCLUSIVE"
    missing_interrupt = compare_results(
        {
            "cases": [
                {"id": "home", "intent": "legitimate", "expected_waf": "allow", "observation": "allowed"}
            ]
        },
        {
            "cases": [
                {"id": "home", "intent": "legitimate", "expected_waf": "allow", "observation": "allowed"}
            ]
        },
    )
    assert gate_decision(missing_interrupt)["decision"] == "INCONCLUSIVE"


def test_label_corpus_and_engine_mismatch_are_inconclusive():
    baseline = {
        "corpus_hash": "aaa",
        "engine_version": "3.0.19",
        "crs_version": "4.25.3",
        "cases": [_case("xss", "crs_security_regression", "block", "confirmed_waf_block", True)],
    }
    candidate = {
        "corpus_hash": "bbb",
        "engine_version": "3.0.12",
        "crs_version": "4.8.0",
        "cases": [_case("xss", "legitimate", "allow", "allowed", False)],
    }
    comparison = compare_results(baseline, candidate)
    gate = gate_decision(comparison)
    assert gate["decision"] != "PASS"
    assert comparison["evidence_gaps"]


def test_skipped_empty_and_duplicate_cases(tmp_path):
    skipped = compare_results(
        {
            "cases": [
                {
                    **_case("xss", "crs_security_regression", "block", "confirmed_waf_block", True),
                    "skipped": True,
                }
            ]
        },
        {
            "cases": [
                {
                    **_case("xss", "crs_security_regression", "block", "confirmed_waf_block", True),
                    "skipped": True,
                }
            ]
        },
    )
    assert gate_decision(skipped)["decision"] == "INCONCLUSIVE"
    empty = compare_results({"cases": []}, {"cases": []})
    assert gate_decision(empty)["decision"] == "INCONCLUSIVE"
    path = tmp_path / "dup.json"
    path.write_text(
        '{"cases":[{"id":"a","id":"b","intent":"legitimate","expected_waf":"allow","observation":"allowed","interrupted":false}]}',
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="duplicate JSON key"):
        load_results(path)


def test_duplicate_case_ids_are_rejected():
    payload = {
        "cases": [
            _case("home", "legitimate", "allow", "allowed", False),
            _case("home", "legitimate", "allow", "allowed", False),
        ]
    }
    with pytest.raises(ValueError, match="duplicate replay case id"):
        compare_results(payload, payload)


def test_security_case_without_expected_block_is_not_silent_pass():
    comparison = compare_results(
        {
            "cases": [
                {
                    "id": "xss",
                    "intent": "crs_security_regression",
                    "observation": "confirmed_waf_block",
                    "interrupted": True,
                }
            ]
        },
        {
            "cases": [
                {
                    "id": "xss",
                    "intent": "crs_security_regression",
                    "observation": "allowed",
                    "interrupted": False,
                }
            ]
        },
    )
    assert gate_decision(comparison)["decision"] == "INCONCLUSIVE"

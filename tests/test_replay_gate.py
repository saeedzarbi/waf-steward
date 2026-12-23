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


def test_http_403_without_interruption_is_not_treated_as_new_block():
    baseline = {
        "cases": [_case("app-http-403", "application_error", "allow", "application_http_error", False)]
    }
    candidate = {
        "cases": [_case("app-http-403", "application_error", "allow", "application_http_error", False)]
    }
    gate = gate_decision(compare_results(baseline, candidate))
    assert gate["decision"] == "PASS"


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

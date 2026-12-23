from __future__ import annotations

import json

from waf_steward.cli import main


def run(capsys, *args):
    code = main(list(args))
    out = capsys.readouterr()
    return code, out.out, out.err


def test_policy_inspect_and_diff(capsys, examples):
    code, out, err = run(
        capsys,
        "policy",
        "inspect",
        "--adapter",
        "modsecurity",
        "--policy",
        str(examples / "modsecurity" / "baseline"),
        "--format",
        "json",
    )
    assert code == 0, err
    payload = json.loads(out)
    assert payload["completeness"] == "complete"
    code, out, err = run(
        capsys,
        "policy",
        "diff",
        "--adapter",
        "modsecurity",
        "--before",
        str(examples / "modsecurity" / "baseline"),
        "--after",
        str(examples / "modsecurity" / "candidate-regression"),
        "--format",
        "json",
    )
    assert code == 0, err
    diff = json.loads(out)
    assert diff["added_exclusions"]
    assert diff["confirmed_security_regression"] is False


def test_exceptions_review_requires_as_of(capsys, examples):
    code, _, err = run(
        capsys,
        "exceptions",
        "review",
        "--adapter",
        "modsecurity",
        "--policy",
        str(examples / "modsecurity" / "candidate-regression"),
        "--as-of",
        "2026-12-23",
    )
    assert code == 0, err


def test_replay_gate_cli(capsys, tmp_path):
    baseline = tmp_path / "baseline.json"
    candidate = tmp_path / "candidate.json"
    baseline.write_text(
        json.dumps(
            {
                "cases": [
                    {
                        "id": "crs-xss-query",
                        "intent": "crs_security_regression",
                        "expected_waf": "block",
                        "observation": "confirmed_waf_block",
                        "interrupted": True,
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    candidate.write_text(
        json.dumps(
            {
                "cases": [
                    {
                        "id": "crs-xss-query",
                        "intent": "crs_security_regression",
                        "expected_waf": "block",
                        "observation": "allowed",
                        "interrupted": False,
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    code, out, err = run(
        capsys,
        "replay",
        "compare",
        "--baseline",
        str(baseline),
        "--candidate",
        str(candidate),
        "--format",
        "json",
        "--fail-on-regression",
    )
    assert code == 1, err
    assert json.loads(out)["gate"]["decision"] == "FAIL"


def test_policy_markdown_inventory_and_review_cli(capsys, examples, tmp_path):
    code, out, err = run(
        capsys,
        "policy",
        "inspect",
        "--adapter",
        "modsecurity",
        "--policy",
        str(examples / "modsecurity" / "baseline"),
        "--format",
        "markdown",
    )
    assert code == 0, err
    assert "Snapshot hash" in out
    code, out, err = run(
        capsys,
        "exceptions",
        "inventory",
        "--adapter",
        "modsecurity",
        "--policy",
        str(examples / "modsecurity" / "candidate-regression"),
    )
    assert code == 0, err
    assert "exception inventory" in out
    code, out, err = run(
        capsys,
        "review",
        "--adapter",
        "modsecurity",
        "--before",
        str(examples / "modsecurity" / "baseline"),
        "--after",
        str(examples / "modsecurity" / "candidate-regression"),
        "--as-of",
        "2026-12-23",
        "--format",
        "json",
    )
    assert code == 3, err
    assert json.loads(out)["gate"]["decision"] == "INCONCLUSIVE"


def test_replay_markdown_and_missing_candidate_case(capsys, tmp_path):
    baseline = tmp_path / "baseline.json"
    candidate = tmp_path / "candidate.json"
    baseline.write_text(
        json.dumps(
            {
                "cases": [
                    {
                        "id": "legit-home",
                        "intent": "legitimate",
                        "expected_waf": "allow",
                        "observation": "allowed",
                        "interrupted": False,
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    candidate.write_text(json.dumps({"cases": []}), encoding="utf-8")
    code, out, err = run(
        capsys,
        "replay",
        "compare",
        "--baseline",
        str(baseline),
        "--candidate",
        str(candidate),
    )
    assert code == 3, err
    assert "INCONCLUSIVE" in out


def test_existing_f5_triage_still_works(capsys, examples):
    code, out, err = run(
        capsys,
        "triage",
        "--policy",
        str(examples / "policy.json"),
        "--logs",
        str(examples / "requests.jsonl"),
        "--top",
        "1",
    )
    assert code == 0, err
    assert "False positive triage" in out

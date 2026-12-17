from __future__ import annotations

import json

import pytest

from tests.pii import find_leaks
from waf_steward.cli import main


def run(capsys, *args):
    code = main(list(args))
    out = capsys.readouterr()
    return code, out.out, out.err


def test_triage_markdown(capsys, examples):
    code, out, _ = run(
        capsys,
        "triage",
        "--policy",
        str(examples / "policy.json"),
        "--logs",
        str(examples / "requests.jsonl"),
    )
    assert code == 0
    assert out.startswith("# waf-steward: False positive triage")
    assert "read-only" in out
    assert find_leaks(out) == []


def test_analyze_json_and_fail_on(capsys, examples, tmp_path):
    out_file = tmp_path / "r.json"
    code, _, _ = run(
        capsys,
        "analyze",
        "--policy",
        str(examples / "policy.json"),
        "--logs",
        str(examples / "requests.jsonl"),
        "--openapi",
        str(examples / "openapi.json"),
        "--format",
        "json",
        "-o",
        str(out_file),
        "--fail-on",
        "high",
    )
    assert code == 1
    text = out_file.read_text(encoding="utf-8")
    report = json.loads(text)
    assert report["read_only"] is True
    assert report["records_analyzed"] == 441
    cats = {f["category"] for f in report["findings"]}
    assert cats == {"audit", "triage", "profile"}
    assert find_leaks(text) == []


@pytest.mark.parametrize("fail_on, expected", [("none", 0), ("high", 0), ("medium", 1)])
def test_triage_exit_codes(capsys, examples, fail_on, expected):
    code, _, _ = run(capsys, "triage", "--logs", str(examples / "requests.jsonl"), "--fail-on", fail_on)
    assert code == expected


def test_audit_and_profile(capsys, examples):
    code, out, _ = run(capsys, "audit", "--policy", str(examples / "policy.json"), "--format", "json")
    assert code == 0 and json.loads(out)["summary"]["by_severity"]["high"] >= 5
    code, out, _ = run(capsys, "profile", "--logs", str(examples / "requests.splunk.log"))
    assert code == 0 and "## Endpoints" in out


def test_input_errors(capsys, tmp_path):
    code, _, err = run(capsys, "audit", "--policy", str(tmp_path / "missing.json"))
    assert code == 2 and "error" in err
    bad = tmp_path / "bad.json"
    bad.write_text("{not json")
    code, _, _ = run(capsys, "audit", "--policy", str(bad))
    assert code == 2


def test_mask_command(capsys, tmp_path, monkeypatch):
    f = tmp_path / "x.txt"
    f.write_text("card 4111111111111111 tel 09121234567\n")
    code, out, err = run(capsys, "mask", str(f), "--stats")
    assert code == 0 and out == "card [PAN:..1111] tel [PHONE]\n" and "pan" in err


def test_version(capsys):
    with pytest.raises(SystemExit) as exc:
        main(["--version"])
    assert exc.value.code == 0
    assert "waf-steward 0.1.0" in capsys.readouterr().out

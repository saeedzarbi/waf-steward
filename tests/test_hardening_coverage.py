"""Security-critical branches for import, diff, exceptions and replay reports."""

from __future__ import annotations

from datetime import date

import pytest

from waf_steward.canonical import CanonicalExclusion, CanonicalPolicy, CanonicalRule, Provenance
from waf_steward.cli import main
from waf_steward.diff import compare_policies, diff_to_markdown
from waf_steward.exceptions import inventory_markdown, load_metadata, review
from waf_steward.inspect import load_canonical
from waf_steward.replay import (
    compare_results,
    comparison_markdown,
    gate_decision,
    gate_exit_code,
    load_results,
)
from waf_steward.review import build_review
from waf_steward.seclang import import_modsecurity_policy


def test_supported_exclusion_directives_and_settings(tmp_path):
    path = tmp_path / "exclusions.conf"
    path.write_text(
        "\n".join(
            [
                "SecRuleEngine DetectionOnly",
                "SecRequestBodyAccess On",
                "SecRuleRemoveByTag attack-xss",
                "SecRuleUpdateTargetById 941100 !ARGS:q",
                "SecRuleUpdateTargetByTag attack-sqli ARGS:comment",
                'SecRule ARGS "@rx a" "id:941100,phase:2,pass"',
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    snap = import_modsecurity_policy(path)
    kinds = {item.kind for item in snap.exclusions}
    assert kinds >= {"remove_by_tag", "update_target_by_id", "update_target_by_tag"}
    assert snap.mode == "DetectionOnly"
    assert ("SecRequestBodyAccess", "On") in snap.settings


def test_include_glob_loads_matching_conf_files(tmp_path):
    root = tmp_path / "policy"
    rules = root / "rules"
    rules.mkdir(parents=True)
    (rules / "a.conf").write_text('SecRule ARGS "@rx a" "id:11,phase:2,pass"\n', encoding="utf-8")
    (root / "main.conf").write_text("Include rules/*.conf\nSecRuleEngine On\n", encoding="utf-8")
    snap = import_modsecurity_policy(root / "main.conf")
    assert any(rule.id == "11" for rule in snap.rules)


def test_invalid_engine_and_unterminated_quote_fail(tmp_path):
    bad_engine = tmp_path / "engine.conf"
    bad_engine.write_text("SecRuleEngine Maybe\n", encoding="utf-8")
    with pytest.raises(ValueError, match="SecRuleEngine"):
        import_modsecurity_policy(bad_engine)
    quoted = tmp_path / "quote.conf"
    quoted.write_text('SecRule ARGS "@rx a" "id:1,phase:2,pass\n', encoding="utf-8")
    with pytest.raises(ValueError, match="unterminated"):
        import_modsecurity_policy(quoted)


def test_rule_scope_and_enabled_changes_are_reported(tmp_path):
    before = tmp_path / "before.conf"
    after = tmp_path / "after.conf"
    before.write_text('SecRule ARGS:q "@rx a" "id:7,phase:2,pass"\n', encoding="utf-8")
    after.write_text('SecRule ARGS:body "@rx a" "id:7,phase:1,pass"\n', encoding="utf-8")
    diff = compare_policies(load_canonical("modsecurity", before), load_canonical("modsecurity", after))
    assert "7" in diff["changed_rule_scope"]
    enabled_before = CanonicalPolicy(
        adapter="modsecurity",
        vendor="OWASP",
        engine="ModSecurity",
        policy_id="x",
        completeness="complete",
        rules=(CanonicalRule(id="9", enabled=False),),
    )
    enabled_after = CanonicalPolicy(
        adapter="modsecurity",
        vendor="OWASP",
        engine="ModSecurity",
        policy_id="x",
        completeness="complete",
        rules=(CanonicalRule(id="9", enabled=True),),
    )
    enabled_diff = compare_policies(enabled_before, enabled_after)
    assert enabled_diff["enabled_rules"] == ["9"]
    disabled_diff = compare_policies(enabled_after, enabled_before)
    assert disabled_diff["disabled_rules"] == ["9"]
    text = diff_to_markdown(diff)
    assert "policy diff" in text
    assert diff["confirmed_security_regression"] is False


def test_exception_metadata_validation_and_lifecycle_branches(tmp_path, examples):
    with pytest.raises(ValueError, match="schema"):
        bad = tmp_path / "bad.json"
        bad.write_text('{"schema":"nope","exceptions":[]}', encoding="utf-8")
        load_metadata(bad)
    snap = load_canonical("modsecurity", examples / "modsecurity" / "candidate-regression")
    excl = snap.exclusions[0]
    meta = {
        excl.id: {
            "id": excl.id,
            "owner": "",
            "justification": "",
            "evidence": [],
            "expires": "2027-01-10",
            "last_review": "2026-01-01",
            "ruleset_version": "4.24.0",
            "created": "2026-01-01",
        }
    }
    findings = review(snap, meta, date(2026, 12, 23))
    rules = {item.rule for item in findings}
    assert {"EXC002", "EXC003", "EXC004", "EXC006", "EXC010"} <= rules
    markdown = inventory_markdown(snap, [])
    assert "exception inventory" in markdown
    orphan = review(snap, {"missing-id": {"id": "missing-id"}}, date(2026, 12, 23))
    assert any(item.rule == "EXC012" for item in orphan)


def test_replay_markdown_and_one_sided_review(examples):
    comparison = compare_results(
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
        },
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
        },
    )
    text = comparison_markdown(comparison, gate_decision(comparison))
    assert "Gate decision" in text
    before = load_canonical("modsecurity", examples / "modsecurity" / "baseline")
    after = load_canonical("modsecurity", examples / "modsecurity" / "candidate-fixed")
    report = build_review(before, after, baseline_results={"cases": []})
    assert report["gate"]["decision"] == "INCONCLUSIVE"


def test_cli_json_inventory_and_markdown_diff(examples, capsys):
    assert (
        main(
            [
                "exceptions",
                "inventory",
                "--adapter",
                "modsecurity",
                "--policy",
                str(examples / "modsecurity" / "candidate-regression"),
                "--format",
                "json",
            ]
        )
        == 0
    )
    assert "exceptions" in capsys.readouterr().out
    assert (
        main(
            [
                "policy",
                "diff",
                "--adapter",
                "modsecurity",
                "--before",
                str(examples / "modsecurity" / "baseline"),
                "--after",
                str(examples / "modsecurity" / "candidate-regression"),
            ]
        )
        == 0
    )
    assert "policy diff" in capsys.readouterr().out


def test_replay_invalid_shapes_and_identity_gaps(tmp_path):
    bad = tmp_path / "bad.json"
    bad.write_text("[]", encoding="utf-8")
    with pytest.raises(ValueError, match="cases array"):
        load_results(bad)
    missing_id = tmp_path / "noid.json"
    missing_id.write_text('{"cases":[{"observation":"allowed"}]}', encoding="utf-8")
    with pytest.raises(ValueError, match="requires an id"):
        load_results(missing_id)
    bad_interrupt = tmp_path / "interrupt.json"
    bad_interrupt.write_text(
        '{"cases":[{"id":"a","intent":"legitimate","expected_waf":"allow","observation":"allowed","interrupted":"no"}]}',
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="boolean"):
        load_results(bad_interrupt)
    comparison = compare_results(
        {
            "corpus_hash": "aaa",
            "cases": [
                {
                    "id": "home",
                    "intent": "legitimate",
                    "expected_waf": "allow",
                    "observation": "infrastructure",
                    "interrupted": False,
                }
            ],
        },
        {
            "cases": [
                {
                    "id": "home",
                    "intent": "legitimate",
                    "expected_waf": "allow",
                    "observation": "allowed",
                    "interrupted": False,
                }
            ]
        },
    )
    gate = gate_decision(comparison, fail_on_regression=False)
    assert gate["decision"] == "INCONCLUSIVE"
    assert gate_exit_code("FAIL", False) == 0
    markdown = comparison_markdown(comparison, gate)
    assert "corpus_hash is missing" in markdown


def test_detection_only_change_is_not_a_silent_pass():
    comparison = compare_results(
        {
            "cases": [
                {
                    "id": "detect",
                    "intent": "crs_security_regression",
                    "expected_waf": "detect",
                    "observation": "detection_only_pass",
                    "interrupted": False,
                }
            ]
        },
        {
            "cases": [
                {
                    "id": "detect",
                    "intent": "crs_security_regression",
                    "expected_waf": "detect",
                    "observation": "allowed",
                    "interrupted": False,
                }
            ]
        },
    )
    assert comparison["detection_only_changes"] == ["detect"]
    assert gate_decision(comparison)["decision"] == "INCONCLUSIVE"


def test_broadened_and_narrowed_exclusions():
    narrow = CanonicalExclusion(
        id="n",
        kind="update_target_by_id",
        rule_id="941100",
        parameter="q",
        path="/search",
        provenance=Provenance("observed"),
    )
    broad = CanonicalExclusion(
        id="b",
        kind="update_target_by_id",
        rule_id="941100",
        broad=True,
        provenance=Provenance("observed"),
    )
    before = CanonicalPolicy(
        adapter="modsecurity",
        vendor="OWASP",
        engine="ModSecurity",
        policy_id="x",
        completeness="complete",
        exclusions=(narrow,),
        settings=(("SecRuleEngine", "On"),),
    )
    after = CanonicalPolicy(
        adapter="modsecurity",
        vendor="OWASP",
        engine="ModSecurity",
        policy_id="x",
        completeness="complete",
        exclusions=(broad,),
        settings=(("SecRuleEngine", "DetectionOnly"),),
    )
    widened = compare_policies(before, after)
    assert widened["broadened_exclusions"]
    assert widened["changed_settings"]
    narrowed = compare_policies(after, before)
    assert narrowed["narrowed_exclusions"]


def test_importer_rejects_json_utf8_and_unsupported_includes(tmp_path):
    jsonish = tmp_path / "json.conf"
    jsonish.write_text('{"not":"seclang"}', encoding="utf-8")
    with pytest.raises(ValueError, match="JSON"):
        import_modsecurity_policy(jsonish)
    latin = tmp_path / "latin.conf"
    latin.write_bytes(b"SecRuleEngine On\xff")
    with pytest.raises(ValueError, match="UTF-8"):
        import_modsecurity_policy(latin)
    root = tmp_path / "policy"
    root.mkdir()
    (root / "tilde.conf").write_text("Include ~/x.conf\n", encoding="utf-8")
    with pytest.raises(ValueError, match="unsupported"):
        import_modsecurity_policy(root / "tilde.conf")
    (root / "recurse.conf").write_text("Include rules/**/*.conf\n", encoding="utf-8")
    with pytest.raises(ValueError, match="recursive"):
        import_modsecurity_policy(root / "recurse.conf")
    empty = tmp_path / "empty"
    empty.mkdir()
    with pytest.raises(ValueError, match=r"no \.conf"):
        import_modsecurity_policy(empty)


def test_review_downgrades_pass_when_import_incomplete(tmp_path):
    before = tmp_path / "before.conf"
    after = tmp_path / "after.conf"
    before.write_text("SecRuleEngine On\nSecReadStateLimit 1\n", encoding="utf-8")
    after.write_text("SecRuleEngine On\nSecReadStateLimit 1\n", encoding="utf-8")
    results = {
        "cases": [
            {
                "id": "home",
                "intent": "legitimate",
                "expected_waf": "allow",
                "observation": "allowed",
                "interrupted": False,
            }
        ]
    }
    report = build_review(
        load_canonical("modsecurity", before),
        load_canonical("modsecurity", after),
        baseline_results=results,
        candidate_results=results,
    )
    assert report["gate"]["decision"] == "INCONCLUSIVE"
    with pytest.raises(ValueError, match="as-of"):
        review(load_canonical("modsecurity", before), {}, None)
    candidate = load_canonical("modsecurity", "examples/modsecurity/candidate-regression")
    bad_date = tmp_path / "dates.json"
    bad_date.write_text(
        f'{{"schema":"waf-steward-exception-metadata/v1","exceptions":[{{"id":"{candidate.exclusions[0].id}","expires":"soon"}}]}}',
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="YYYY-MM-DD"):
        review(candidate, load_metadata(bad_date), date(2026, 12, 23))

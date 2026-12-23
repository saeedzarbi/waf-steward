from __future__ import annotations

from waf_steward.diff import compare_policies
from waf_steward.inspect import load_canonical


def test_identical_policies_are_not_reported_as_changed(examples):
    before = load_canonical("modsecurity", examples / "modsecurity" / "baseline")
    after = load_canonical("modsecurity", examples / "modsecurity" / "candidate-fixed")
    diff = compare_policies(before, after)
    assert diff["identical"] is True
    assert diff["security_relevant"] is False
    assert diff["confirmed_security_regression"] is False


def test_regression_candidate_adds_broad_exclusion(examples):
    before = load_canonical("modsecurity", examples / "modsecurity" / "baseline")
    after = load_canonical("modsecurity", examples / "modsecurity" / "candidate-regression")
    diff = compare_policies(before, after)
    assert diff["identical"] is False
    assert diff["added_exclusions"]
    assert any(item["rule_id"] == "941110" for item in diff["added_exclusions"])
    assert diff["confirmed_security_regression"] is False


def test_duplicate_rule_ids_are_not_silently_collapsed(tmp_path):
    before = tmp_path / "before.conf"
    after = tmp_path / "after.conf"
    before.write_text('SecRule ARGS "@rx a" "id:1,phase:2,pass"\n', encoding="utf-8")
    after.write_text(
        'SecRule ARGS "@rx a" "id:1,phase:2,pass"\nSecRule ARGS "@rx b" "id:1,phase:2,deny"\n',
        encoding="utf-8",
    )
    diff = compare_policies(load_canonical("modsecurity", before), load_canonical("modsecurity", after))
    assert diff["duplicate_rule_ids"] == ["1"]
    assert diff["comparable"] is False
    assert diff["identical"] is False


def test_cross_adapter_compare_is_rejected(examples, policy):
    f5 = load_canonical("f5", examples / "policy.json")
    crs = load_canonical("modsecurity", examples / "modsecurity" / "baseline")
    try:
        compare_policies(f5, crs)
    except ValueError as exc:
        assert "same adapter" in str(exc)
    else:
        raise AssertionError("cross-adapter comparison must fail")

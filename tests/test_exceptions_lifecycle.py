from __future__ import annotations

from datetime import date

import pytest

from waf_steward.exceptions import inventory, load_metadata, parse_as_of, review
from waf_steward.inspect import load_canonical


def test_as_of_is_required_and_validated():
    with pytest.raises(ValueError, match="as-of"):
        parse_as_of(None)
    with pytest.raises(ValueError, match="YYYY-MM-DD"):
        parse_as_of("23-12-2026")
    assert parse_as_of("2026-12-23") == date(2026, 12, 23)


def test_broad_modsecurity_exclusion_requires_review(examples):
    snap = load_canonical("modsecurity", examples / "modsecurity" / "candidate-regression")
    rows = inventory(snap)
    assert rows
    findings = review(snap, {}, date(2026, 12, 23))
    rules = {f.rule for f in findings}
    assert "EXC001" in rules
    assert "EXC007" in rules


def test_expired_metadata_is_detected(examples, tmp_path):
    snap = load_canonical("modsecurity", examples / "modsecurity" / "candidate-regression")
    excl = snap.exclusions[0]
    meta = tmp_path / "meta.json"
    meta.write_text(
        '{"schema":"waf-steward-exception-metadata/v1","exceptions":[{'
        f'"id":"{excl.id}","owner":"lab","justification":"synthetic","evidence":["lab"],'
        '"expires":"2026-01-01"}]}',
        encoding="utf-8",
    )
    findings = review(snap, load_metadata(meta), date(2026, 12, 23))
    assert any(f.rule == "EXC005" for f in findings)


def test_unobserved_rule_is_not_treated_as_confirmed_absent(examples):
    snap = load_canonical("modsecurity", examples / "modsecurity" / "candidate-regression")
    findings = review(snap, {}, date(2026, 12, 23))
    assert any(f.rule == "EXC009" for f in findings)
    assert all(
        "absent from the installed" not in f.detail or "not confirmation" in f.detail for f in findings
    )


def test_incomplete_import_marks_rule_existence_unknown(tmp_path):
    policy = tmp_path / "partial.conf"
    policy.write_text("SecRuleRemoveById 941100\nSecReadStateLimit 5\n", encoding="utf-8")
    snap = load_canonical("modsecurity", policy)
    findings = review(snap, {}, date(2026, 12, 23))
    assert any(f.rule == "EXC013" for f in findings)
    assert not any(f.rule == "EXC009" for f in findings)


def test_f5_inventory_is_deterministic(examples):
    snap = load_canonical("f5", examples / "policy.json")
    assert inventory(snap) == inventory(snap)
    assert any(row["broad"] for row in inventory(snap))

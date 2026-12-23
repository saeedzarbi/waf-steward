from __future__ import annotations

from waf_steward.canonical import policy_from_dict
from waf_steward.f5_canonical import f5_to_canonical
from waf_steward.inspect import load_canonical
from waf_steward.seclang import import_modsecurity_policy


def test_f5_canonical_mapping_preserves_vendor_identity(policy):
    snap = f5_to_canonical(policy)
    assert snap.adapter == "f5"
    assert snap.vendor == "F5"
    assert snap.mode == "blocking"
    assert any(e.kind == "f5_url_signature_override" for e in snap.exclusions)
    assert any("not OWASP CRS" in note for note in snap.notes)
    again = policy_from_dict(snap.to_dict())
    assert again.snapshot_hash() == snap.snapshot_hash()


def test_modsecurity_directory_import(examples):
    snap = import_modsecurity_policy(examples / "modsecurity" / "baseline")
    assert snap.mode == "On"
    assert snap.ruleset_version == "4.25.3"
    assert {rule.id for rule in snap.rules} >= {"941110", "942100"}
    assert snap.completeness == "complete"


def test_include_resolution(examples):
    snap = load_canonical("modsecurity", examples / "modsecurity" / "includes" / "main.conf")
    assert snap.mode == "DetectionOnly"
    assert any(rule.id == "1001" for rule in snap.rules)


def test_unsupported_directive_marks_incomplete(examples):
    snap = import_modsecurity_policy(examples / "modsecurity" / "unsupported" / "legacy.conf")
    assert snap.completeness == "incomplete"
    assert any(item.directive == "SecReadStateLimit" for item in snap.unsupported)

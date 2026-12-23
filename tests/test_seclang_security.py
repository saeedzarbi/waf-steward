from __future__ import annotations

import pytest

from waf_steward.seclang import import_modsecurity_policy


def test_include_cannot_escape_policy_root(tmp_path):
    root = tmp_path / "policy"
    root.mkdir()
    outside = tmp_path / "secret.conf"
    outside.write_text("SecRuleEngine Off\n", encoding="utf-8")
    (root / "main.conf").write_text("Include ../secret.conf\n", encoding="utf-8")
    with pytest.raises(ValueError, match="escapes"):
        import_modsecurity_policy(root / "main.conf")


def test_include_loop_is_rejected(tmp_path):
    root = tmp_path / "policy"
    root.mkdir()
    (root / "a.conf").write_text("Include b.conf\n", encoding="utf-8")
    (root / "b.conf").write_text("Include a.conf\n", encoding="utf-8")
    with pytest.raises(ValueError, match="loop"):
        import_modsecurity_policy(root / "a.conf")


def test_binary_and_oversized_input_are_rejected(tmp_path):
    path = tmp_path / "bad.conf"
    path.write_bytes(b"SecRuleEngine On\x00")
    with pytest.raises(ValueError, match="binary"):
        import_modsecurity_policy(path)


def test_reordered_files_hash_the_same(tmp_path):
    a = tmp_path / "a"
    b = tmp_path / "b"
    a.mkdir()
    b.mkdir()
    (a / "one.conf").write_text('SecRule ARGS "@rx a" "id:1,phase:2,pass"\n', encoding="utf-8")
    (a / "two.conf").write_text("SecRuleEngine On\n", encoding="utf-8")
    (b / "two.conf").write_text("SecRuleEngine On\n", encoding="utf-8")
    (b / "one.conf").write_text('SecRule ARGS "@rx a" "id:1,phase:2,pass"\n', encoding="utf-8")
    assert import_modsecurity_policy(a).snapshot_hash() == import_modsecurity_policy(b).snapshot_hash()


def test_absolute_include_and_unexpected_suffix_are_rejected(tmp_path):
    root = tmp_path / "policy"
    root.mkdir()
    outside = tmp_path / "outside.conf"
    outside.write_text("SecRuleEngine Off\n", encoding="utf-8")
    (root / "abs.conf").write_text(f"Include {outside.resolve().as_posix()}\n", encoding="utf-8")
    with pytest.raises(ValueError, match="escapes"):
        import_modsecurity_policy(root / "abs.conf")
    unexpected = tmp_path / "notes.txt"
    unexpected.write_text("SecRuleEngine On\n", encoding="utf-8")
    with pytest.raises(ValueError, match="suffix"):
        import_modsecurity_policy(unexpected)


def test_duplicate_ids_and_ctl_actions_mark_incomplete(tmp_path):
    path = tmp_path / "dup.conf"
    path.write_text(
        'SecRule ARGS "@rx a" "id:1,phase:2,pass"\n'
        'SecRule ARGS "@rx b" "id:1,phase:2,deny,ctl:ruleRemoveById=2"\n',
        encoding="utf-8",
    )
    snap = import_modsecurity_policy(path)
    assert snap.completeness == "incomplete"
    assert any("duplicate" in item.detail for item in snap.unsupported)
    assert any("ctl" in item.detail for item in snap.unsupported)


def test_include_depth_and_glob_are_bounded(tmp_path):
    root = tmp_path / "policy"
    root.mkdir()
    previous = "end.conf"
    (root / previous).write_text("SecRuleEngine On\n", encoding="utf-8")
    for index in range(10):
        name = f"n{index}.conf"
        (root / name).write_text(f"Include {previous}\n", encoding="utf-8")
        previous = name
    with pytest.raises(ValueError, match="depth"):
        import_modsecurity_policy(root / previous)
    (root / "glob.conf").write_text("Include *.lua\n", encoding="utf-8")
    (root / "skip.lua").write_text("not a config\n", encoding="utf-8")
    snap = import_modsecurity_policy(root / "glob.conf")
    assert snap.completeness == "incomplete"

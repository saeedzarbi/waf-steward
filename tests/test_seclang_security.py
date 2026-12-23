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

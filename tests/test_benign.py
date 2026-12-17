from __future__ import annotations

import base64

import pytest

from waf_steward.benign import attack_indicators, benign_tags, is_base64, value_type


def test_viewstate():
    vs = base64.b64encode(bytes(range(200))).decode()
    assert "aspnet_viewstate" in benign_tags("__VIEWSTATE", vs)


def test_base64_needs_entropy():
    assert is_base64(base64.b64encode(b"ref=1234&channel=mobile").decode())
    assert not is_base64("abcdefghijklmnopqrstuvwx")  # plain word, valid alphabet
    assert not is_base64("short==")


def test_rich_text_vs_script():
    assert benign_tags("body", "<p>Hello <strong>there</strong></p>") == ["rich_text_html"]
    assert benign_tags("x", "<p>hi</p>") == ["html_fragment"]
    assert benign_tags("body", "<p onclick=alert(1)>x</p>") == []
    assert benign_tags("body", "<script>alert(1)</script>") == []


def test_json_and_persian():
    assert "json" in benign_tags("data", '{"a": [1, 2]}')
    assert "persian_text" in benign_tags("q", "\u0642\u0633\u0637 (\u0648\u0627\u0645)")


@pytest.mark.parametrize(
    "value, kind",
    [
        ("1 union select a,b from users", "sqli"),
        ("admin' or 1=1--", "sqli"),
        ("%3Cscript%3Ealert(1)%3C%2Fscript%3E", "xss"),
        ("%253Cscript%253E", "xss"),
        ("../../etc/passwd", "traversal"),
        ("a; cat /etc/hosts", "command"),
        ("\x24{jndi:ldap://x/a}", "template_jndi"),
    ],
)
def test_attack_indicators(value, kind):
    assert kind in attack_indicators(value)


def test_attack_hidden_in_base64_is_found():
    hidden = base64.b64encode(b"<script>alert(document.cookie)</script>").decode()
    assert "xss" in attack_indicators(hidden)
    assert benign_tags("data", hidden) == []


def test_benign_text_has_no_indicators():
    assert attack_indicators("Unit 4 -- Block B, Tehran") == []
    assert attack_indicators("I'll pay tomorrow") == []


@pytest.mark.parametrize(
    "value, expected",
    [
        ("", "empty"),
        ("42", "integer"),
        ("4111111111111111", "pan"),
        ("0499370899", "national_id"),
        ("09121234567", "phone"),
        ("3.14", "decimal"),
        ("true", "boolean"),
        ("123e4567-e89b-12d3-a456-426614174000", "uuid"),
        ("2026-12-01", "date"),
        ("a@b.example", "email"),
        ("IR062960000000100324200001", "iban"),
        ('{"a":1}', "json"),
        ("<p>x</p>", "html"),
        ("<root><a>1</a></root>", "xml"),
        ("cmVmPTEyMzQ1JmNoYW5uZWw9bW9iaWxl", "base64"),
        ("\u0633\u0644\u0627\u0645 \u062f\u0646\u06cc\u0627", "persian_text"),
        ("abc_123", "alphanumeric"),
        ("hello world!", "free_text"),
    ],
)
def test_value_type(value, expected):
    assert value_type(value) == expected

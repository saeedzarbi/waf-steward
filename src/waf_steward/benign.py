"""Deterministic value classifiers.

These rules decide whether a blocked parameter value looks like a known benign
shape (ASP.NET ViewState, base64 blob, JSON, rich-text HTML, Persian text, ...)
or carries a strong attack indicator. They are intentionally simple, explainable
and testable; anything they cannot decide is left as "needs review".
"""

from __future__ import annotations

import base64
import binascii
import json
import re
from urllib.parse import unquote_plus

from waf_steward.masking import iban_valid, iran_national_id_valid, luhn_valid

VIEWSTATE_NAMES = (
    "__viewstate",
    "__viewstategenerator",
    "__viewstateencrypted",
    "__eventvalidation",
    "__previouspage",
    "__eventtarget",
    "__eventargument",
    "__lastfocus",
    "__requestdigest",
)
RICH_TEXT_NAME_HINTS = (
    "body",
    "content",
    "description",
    "comment",
    "message",
    "html",
    "editor",
    "text",
    "note",
    "signature",
)
SAFE_HTML_TAGS = {
    "p",
    "br",
    "b",
    "i",
    "u",
    "em",
    "strong",
    "ul",
    "ol",
    "li",
    "span",
    "div",
    "a",
    "h1",
    "h2",
    "h3",
    "h4",
    "h5",
    "h6",
    "blockquote",
    "table",
    "thead",
    "tbody",
    "tr",
    "td",
    "th",
    "hr",
    "sub",
    "sup",
    "code",
    "pre",
    "img",
    "font",
    "s",
}

ATTACK_PATTERNS: dict[str, re.Pattern[str]] = {
    "sqli": re.compile(
        r"\bunion\b[\s/*+]+(?:all[\s/*+]+)?select\b|'\s*or\s+'?\d+'?\s*=\s*'?\d"
        r"|;\s*(?:drop|delete|insert|update|shutdown)\s|\bsleep\s*\(\s*\d|benchmark\s*\("
        r"|waitfor\s+delay|information_schema|xp_cmdshell|\bor\s+1\s*=\s*1\b|'\s*--",
        re.IGNORECASE,
    ),
    "xss": re.compile(
        r"<\s*script\b|javascript\s*:|\bon(?:error|load|mouseover|focus|click|toggle|begin)\s*="
        r"|<\s*(?:iframe|svg|object|embed|base|meta)\b|document\.cookie|\balert\s*\(|\bprompt\s*\(",
        re.IGNORECASE,
    ),
    "traversal": re.compile(r"\.\./|\.\.\\|/etc/(?:passwd|shadow)|win\.ini|boot\.ini", re.IGNORECASE),
    "command": re.compile(
        r"(?:;|\|\||&&|\|)\s*(?:cat|ls|id|whoami|wget|curl|nc|bash|sh|powershell|cmd)\b|\$\([^)]*\)",
        re.IGNORECASE,
    ),
    "template_jndi": re.compile(
        r"\$\{jndi:|\$\{\s*\d+\s*\*\s*\d+\s*\}|\{\{\s*\d+\s*\*\s*\d+\s*\}\}", re.IGNORECASE
    ),
}

_B64_STD = re.compile(r"^[A-Za-z0-9+/]+={0,2}$")
_B64_URL = re.compile(r"^[A-Za-z0-9_\-]+={0,2}$")
_TAG_RE = re.compile(r"</?\s*([a-zA-Z][a-zA-Z0-9]*)\b[^>]*>")
_UUID = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
_DATE = re.compile(r"^\d{4}[-/]\d{2}[-/]\d{2}(?:[T ]\d{2}:\d{2}(?::\d{2})?)?")
_EMAIL = re.compile(r"^[\w.+-]+@[\w-]+(?:\.[\w-]+)+$")
_ARABIC = re.compile(r"[\u0600-\u06FF\uFB50-\uFDFF\uFE70-\uFEFF]")


def decode_layers(value: str, passes: int = 2) -> list[str]:
    """Value plus its URL-decoded forms (deduplicated), for indicator matching."""
    out = [value]
    cur = value
    for _ in range(passes):
        nxt = unquote_plus(cur)
        if nxt == cur:
            break
        out.append(nxt)
        cur = nxt
    return out


def attack_indicators(value: str | None) -> list[str]:
    if not value:
        return []
    hits: set[str] = set()
    layers = decode_layers(value)
    decoded = decode_base64(value)
    if decoded:
        layers.append(decoded)
    for layer in layers:
        for name, pat in ATTACK_PATTERNS.items():
            if pat.search(layer):
                hits.add(name)
    return sorted(hits)


def decode_base64(value: str) -> str | None:
    v = value.strip()
    if len(v) < 16:
        return None
    if _B64_STD.match(v) and len(v) % 4 == 0:
        decoder = base64.b64decode
    elif _B64_URL.match(v):
        decoder = base64.urlsafe_b64decode
        v = v + "=" * (-len(v) % 4)
    else:
        return None
    # Plain words like "abcdefghijklmnopqrst" also match the alphabet: require
    # some entropy markers (digits, +, /, mixed case).
    if not (re.search(r"\d", v) or "+" in v or "/" in v) or (v.isalpha() and (v.islower() or v.isupper())):
        return None
    try:
        raw = decoder(v)
    except (binascii.Error, ValueError):
        return None
    return raw.decode("latin-1")


def is_base64(value: str) -> bool:
    return decode_base64(value) is not None and len(value.strip()) >= 20


def is_json(value: str) -> bool:
    v = value.strip()
    if not v or v[0] not in "[{":
        return False
    try:
        return isinstance(json.loads(v), dict | list)
    except ValueError:
        return False


def is_xml(value: str) -> bool:
    v = value.strip()
    return (
        v.startswith("<")
        and v.endswith(">")
        and bool(re.match(r"^<(\?xml|[A-Za-z][\w:.-]*)", v))
        and not is_rich_text(value)
    )


def html_tags(value: str) -> set[str]:
    return {m.group(1).lower() for m in _TAG_RE.finditer(value)}


def is_rich_text(value: str) -> bool:
    """HTML built only from a conservative set of formatting tags and no active content."""
    for layer in decode_layers(value):
        tags = html_tags(layer)
        if tags and tags <= SAFE_HTML_TAGS and not attack_indicators(layer):
            return True
    return False


def is_persian_text(value: str) -> bool:
    letters = [c for c in unquote_plus(value) if c.isalpha()]
    if len(letters) < 3:
        return False
    return sum(1 for c in letters if _ARABIC.match(c)) / len(letters) >= 0.5


def benign_tags(name: str | None, value: str | None) -> list[str]:
    """Known-benign shapes for a parameter value. Empty if any attack indicator is present."""
    if value is None:
        return []
    if attack_indicators(value):
        return []
    tags: list[str] = []
    lname = (name or "").lower()
    if lname.startswith(VIEWSTATE_NAMES) and (is_base64(value) or len(value) > 20):
        tags.append("aspnet_viewstate")
    if is_base64(value):
        tags.append("base64")
    if is_json(value):
        tags.append("json")
    if is_rich_text(value):
        tags.append("rich_text_html" if any(h in lname for h in RICH_TEXT_NAME_HINTS) else "html_fragment")
    elif is_xml(value):
        tags.append("xml")
    if is_persian_text(value):
        tags.append("persian_text")
    return tags


def value_type(value: str) -> str:
    """Coarse type for the inferred application profile (no raw values are kept)."""
    v = value.strip()
    if v == "":
        return "empty"
    if re.fullmatch(r"[+-]?\d+", v):
        digits = v.lstrip("+-")
        if luhn_valid(digits) and 13 <= len(digits) <= 19:
            return "pan"
        if len(digits) == 10 and iran_national_id_valid(digits):
            return "national_id"
        if re.fullmatch(r"09\d{9}", digits):
            return "phone"
        return "integer"
    if re.fullmatch(r"[+-]?\d+\.\d+", v):
        return "decimal"
    if v.lower() in ("true", "false", "on", "off", "yes", "no"):
        return "boolean"
    if _UUID.match(v):
        return "uuid"
    if _DATE.match(v):
        return "date"
    if _EMAIL.match(v):
        return "email"
    if iban_valid(v):
        return "iban"
    if is_json(v):
        return "json"
    if is_rich_text(v):
        return "html"
    if is_xml(v):
        return "xml"
    if is_base64(v):
        return "base64"
    if is_persian_text(v):
        return "persian_text"
    if re.fullmatch(r"[A-Za-z0-9_\-.]+", v):
        return "alphanumeric"
    return "free_text"

"""Helpers to assert that no raw sensitive value survived in an output."""

from __future__ import annotations

import re

from waf_steward.masking import iban_valid, iran_national_id_valid, luhn_valid


def find_leaks(text: str) -> list[str]:
    leaks = []
    for m in re.finditer(r"(?<!\d)\d{13,19}(?!\d)", text):
        if luhn_valid(m.group(0)) and not _is_support_id_context(text, m.start()):
            leaks.append("pan:" + m.group(0))
    for m in re.finditer(r"(?<!\d)\d{10}(?!\d)", text):
        if iran_national_id_valid(m.group(0)):
            leaks.append("nid:" + m.group(0))
    for m in re.finditer(r"IR\d{24}", text):
        if iban_valid(m.group(0)):
            leaks.append("iban:" + m.group(0))
    for m in re.finditer(r"(?<!\d)09\d{9}(?!\d)", text):
        leaks.append("phone:" + m.group(0))
    for m in re.finditer(r"[\w.+-]+@mail\.example\.test", text):
        leaks.append("email:" + m.group(0))
    if re.search(r"ASP\.NET_SessionId=(?!\[MASKED\])", text):
        leaks.append("session-cookie")
    return leaks


def _is_support_id_context(text: str, pos: int) -> bool:
    window = text[max(0, pos - 400) : pos]
    return "support_id" in window.lower() or "Support IDs" in window

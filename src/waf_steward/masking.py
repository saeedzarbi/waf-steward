"""Sensitive data masking.

Everything that leaves waf-steward (reports, stdout, the optional AI layer) goes
through :func:`mask` first. The rules are deterministic and conservative: when in
doubt we mask.

Covered:

* Payment card numbers (PAN), 13-19 digits, optional space/dash separators, Luhn-checked.
* Iranian national IDs (kod-e melli), 10 digits with the official check digit.
* IBAN, including Iranian Sheba (IR + 24 digits), mod-97 checked.
* Iranian mobile numbers (09xx..., +989xx..., 00989xx...) and generic E.164 numbers.
* Email addresses.
* JWTs, Authorization header values, and values of secret-looking keys
  (password, token, OTP, session cookies such as JSESSIONID / ASP.NET_SessionId, F5 TS cookies).

Persian (U+06F0..U+06F9) and Arabic-Indic (U+0660..U+0669) digits are normalised
to ASCII before detection so that Persian-digit card numbers are caught too.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass, field

_DIGIT_TRANS = str.maketrans(
    "\u06f0\u06f1\u06f2\u06f3\u06f4\u06f5\u06f6\u06f7\u06f8\u06f9"
    "\u0660\u0661\u0662\u0663\u0664\u0665\u0666\u0667\u0668\u0669",
    "01234567890123456789",
)

# Keys whose values are always secret. Long keys match as substrings
# ("user_password", "ASP.NET_SessionId", "JSESSIONID"); short keys only match as a
# whole key or after a separator ("card_pin", "otp") to avoid hits like "shipping".
LONG_SECRET_KEYS = (
    "password",
    "passwd",
    "secret",
    "token",
    "session",
    "sessid",
    "csrf",
    "xsrf",
    "api_key",
    "apikey",
    "api-key",
    "requestverificationtoken",
)
SHORT_SECRET_KEYS = ("pin", "pin2", "cvv", "cvv2", "otp", "pwd", "sid")


def _alt(keys: tuple[str, ...]) -> str:
    return "|".join(sorted((re.escape(k) for k in keys), key=len, reverse=True))


_KV_RE = re.compile(
    r"(?P<key>(?<![A-Za-z0-9])(?:[\w.\-]*(?:" + _alt(LONG_SECRET_KEYS) + r")[\w.\-]*"
    r"|(?:[\w.\-]*[_.\-])?(?:" + _alt(SHORT_SECRET_KEYS) + r")))"
    r"(?P<sep>\"?\s*[:=]\s*\"?)"
    r"(?P<val>[^\s&;,\"'<>]{1,4096})",
    re.IGNORECASE,
)
# F5 ASM's own session/tracking cookies: TS + 6-8 hex chars (e.g. TS01a2b3c4).
_F5_TS_COOKIE_RE = re.compile(r"(?P<key>\bTS[0-9a-fA-F]{6,10}(?:_\d+)?=)(?P<val>[^;\s&]+)")
_AUTH_HEADER_RE = re.compile(r"(?P<key>\b(?:Proxy-)?Authorization\s*:\s*)(?P<val>[^\r\n]+)", re.IGNORECASE)
_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_\-]{5,}\.[A-Za-z0-9_\-]{5,}\.[A-Za-z0-9_\-]{5,}")
_EMAIL_RE = re.compile(r"(?<![\w.+-])[\w.+-]{1,64}@[A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63})+")
_IBAN_RE = re.compile(r"(?<![A-Za-z0-9])[A-Za-z]{2}\d{2}(?:[ ]?[A-Za-z0-9]){11,30}(?![A-Za-z0-9])")
_PAN_RE = re.compile(r"(?<![\d])(?:\d[ -]?){12,18}\d(?![\d])")
_IR_MOBILE_RE = re.compile(r"(?<![\d+])(?:\+98|0098|0)9\d{9}(?!\d)")
_E164_RE = re.compile(r"(?<![\w+])\+\d{10,14}(?!\d)")
_NID_RE = re.compile(r"(?<!\d)\d{10}(?!\d)")


def normalize_digits(text: str) -> str:
    """Translate Persian and Arabic-Indic digits to ASCII digits (length preserving)."""
    return text.translate(_DIGIT_TRANS)


def luhn_valid(number: str) -> bool:
    digits = [int(c) for c in number if c.isdigit()]
    if not 13 <= len(digits) <= 19:
        return False
    total = 0
    for i, d in enumerate(reversed(digits)):
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def iran_national_id_valid(value: str) -> bool:
    """Check digit algorithm for the 10-digit Iranian national ID (kod-e melli)."""
    if not re.fullmatch(r"\d{10}", value):
        return False
    if len(set(value)) == 1:
        return False
    check = int(value[9])
    s = sum(int(value[i]) * (10 - i) for i in range(9)) % 11
    return check == s if s < 2 else check == 11 - s


def iban_valid(value: str) -> bool:
    compact = re.sub(r"\s", "", value).upper()
    if not re.fullmatch(r"[A-Z]{2}\d{2}[A-Z0-9]{11,30}", compact):
        return False
    if compact.startswith("IR") and len(compact) != 26:
        return False
    rearranged = compact[4:] + compact[:4]
    numeric = "".join(str(int(c, 36)) for c in rearranged)
    return int(numeric) % 97 == 1


@dataclass
class MaskResult:
    text: str
    counts: dict[str, int] = field(default_factory=dict)

    @property
    def changed(self) -> bool:
        return bool(self.counts)


def _sub(
    pattern: re.Pattern[str],
    text: str,
    kind: str,
    counts: dict[str, int],
    repl: Callable[[re.Match[str]], str | None],
) -> str:
    def _inner(m: re.Match[str]) -> str:
        out = repl(m)
        if out is None:
            return m.group(0)
        counts[kind] = counts.get(kind, 0) + 1
        return out

    return pattern.sub(_inner, text)


def _kv(m: re.Match[str]) -> str | None:
    val = m.group("val")
    if val.startswith("[") and val.endswith("]"):
        return None  # already a placeholder
    return m.group("key") + m.group("sep") + "[MASKED]"


def _iban(m: re.Match[str]) -> str | None:
    raw = m.group(0)
    if not iban_valid(raw):
        return None
    compact = re.sub(r"\s", "", raw).upper()
    return f"[IBAN:{compact[:2]}..{compact[-4:]}]"


def _pan(m: re.Match[str]) -> str | None:
    digits = re.sub(r"\D", "", m.group(0))
    if not luhn_valid(digits):
        return None
    return f"[PAN:..{digits[-4:]}]"


def mask_with_counts(text: str) -> MaskResult:
    """Mask sensitive values in text and report how many of each kind were masked."""
    if not text:
        return MaskResult(text or "")
    counts: dict[str, int] = {}
    out = normalize_digits(text)
    out = _sub(_AUTH_HEADER_RE, out, "auth_header", counts, lambda m: m.group("key") + "[MASKED]")
    out = _sub(_JWT_RE, out, "jwt", counts, lambda m: "[JWT]")
    out = _sub(_F5_TS_COOKIE_RE, out, "secret", counts, lambda m: m.group("key") + "[MASKED]")
    out = _sub(_KV_RE, out, "secret", counts, _kv)
    out = _sub(_EMAIL_RE, out, "email", counts, lambda m: "[EMAIL]")
    out = _sub(_IBAN_RE, out, "iban", counts, _iban)
    out = _sub(_PAN_RE, out, "pan", counts, _pan)
    out = _sub(_IR_MOBILE_RE, out, "phone", counts, lambda m: "[PHONE]")
    out = _sub(_E164_RE, out, "phone", counts, lambda m: "[PHONE]")
    out = _sub(
        _NID_RE,
        out,
        "national_id",
        counts,
        lambda m: "[NATIONAL_ID]" if iran_national_id_valid(m.group(0)) else None,
    )
    return MaskResult(out, counts)


def mask(text: str | None) -> str:
    """Return text with sensitive values replaced by placeholders."""
    if text is None:
        return ""
    return mask_with_counts(str(text)).text


# Keys whose values are identifiers generated by F5 or by waf-steward and must stay
# readable (an 18-digit ASM support ID can pass a Luhn check by chance).
UNMASKED_KEYS = frozenset({"support_ids"})


def mask_obj(obj: object) -> object:
    """Recursively mask every string inside a JSON-like structure (except UNMASKED_KEYS)."""
    if isinstance(obj, str):
        return mask(obj)
    if isinstance(obj, dict):
        return {k: (v if k in UNMASKED_KEYS else mask_obj(v)) for k, v in obj.items()}
    if isinstance(obj, list | tuple):
        return [mask_obj(v) for v in obj]
    return obj


def truncate(text: str, limit: int = 240) -> str:
    return text if len(text) <= limit else text[: limit - 3] + "..."


def safe_sample(text: str | None, limit: int = 240) -> str:
    """Mask first, then truncate: the canonical way to put request data in a report."""
    return truncate(mask(text), limit)

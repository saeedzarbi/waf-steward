from __future__ import annotations

import pytest

from waf_steward.masking import (
    iban_valid,
    iran_national_id_valid,
    luhn_valid,
    mask,
    mask_obj,
    mask_with_counts,
    normalize_digits,
    safe_sample,
)

VALID_PAN = "4111111111111111"
VALID_NID = "0499370899"  # synthetic, passes the kod-e melli check digit
VALID_SHEBA = "IR062960000000100324200001"  # widely published sample Sheba


def test_checksums():
    assert luhn_valid(VALID_PAN)
    assert not luhn_valid("4111111111111112")
    assert iran_national_id_valid(VALID_NID)
    assert not iran_national_id_valid("0499370898")
    assert not iran_national_id_valid("1111111111")
    assert iban_valid(VALID_SHEBA)
    assert iban_valid("IR06 2960 0000 0010 0324 2000 01")
    assert not iban_valid("IR062960000000100324200002")
    assert iban_valid("DE89370400440532013000")


@pytest.mark.parametrize(
    "raw",
    [VALID_PAN, "4111 1111 1111 1111", "4111-1111-1111-1111", "pan=4111111111111111&x=1"],
)
def test_pan_masked(raw):
    out = mask(raw)
    assert "4111111111111111" not in out.replace(" ", "").replace("-", "")
    assert "[PAN:..1111]" in out


def test_pan_in_persian_digits():
    persian = "\u06f4" + "\u06f1" * 15
    assert normalize_digits(persian) == VALID_PAN
    assert mask(f"card {persian}") == "card [PAN:..1111]"


def test_non_luhn_number_kept():
    assert mask("order 4111111111111112") == "order 4111111111111112"


def test_national_id_and_sheba():
    out = mask(f"nid={VALID_NID} sheba={VALID_SHEBA}")
    assert VALID_NID not in out
    assert VALID_SHEBA not in out
    assert "[NATIONAL_ID]" in out
    assert "[IBAN:IR..0001]" in out


def test_invalid_national_id_kept():
    assert mask("ref 0499370898") == "ref 0499370898"


@pytest.mark.parametrize("phone", ["09121234567", "+989121234567", "00989121234567"])
def test_iranian_mobile(phone):
    assert mask(f"tel {phone} end") == "tel [PHONE] end"


def test_email_jwt_auth_header():
    jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.c2lnbmF0dXJlLXZhbHVl"
    text = f"user a.b+c@bank.example.ir token {jwt}\r\nAuthorization: Bearer abc.def\r\n"
    out = mask(text)
    assert "[EMAIL]" in out and "bank.example.ir" not in out
    assert jwt not in out
    assert "Authorization: [MASKED]" in out
    assert "abc.def" not in out


@pytest.mark.parametrize(
    "raw, secret",
    [
        ("Cookie: ASP.NET_SessionId=abc123def; lang=fa", "abc123def"),
        ("JSESSIONID=XYZ789; Path=/", "XYZ789"),
        ("TS01a2b3c4=01deadbeef", "01deadbeef"),
        ("user=ali&password=S3cr3t!&next=/", "S3cr3t!"),
        ('{"otp": "123456", "name": "x"}', "123456"),
        ("card_pin=1234", "1234"),
        ("access_token=abcdef0123", "abcdef0123"),
    ],
)
def test_secrets(raw, secret):
    out = mask(raw)
    assert secret not in out
    assert "[MASKED]" in out


def test_no_overmasking_of_ordinary_keys():
    assert mask("shipping=express&spinner=on") == "shipping=express&spinner=on"


def test_idempotent_and_counts():
    text = f"{VALID_PAN} {VALID_NID} 09121234567 a@b.example"
    once = mask(text)
    assert mask(once) == once
    res = mask_with_counts(text)
    assert res.changed
    assert res.counts == {"pan": 1, "national_id": 1, "phone": 1, "email": 1}


def test_mask_obj_and_support_ids():
    obj = {"a": [f"x {VALID_PAN}"], "support_ids": ["700000000000052733"], "n": 3}
    out = mask_obj(obj)
    assert out == {"a": ["x [PAN:..1111]"], "support_ids": ["700000000000052733"], "n": 3}


def test_safe_sample_masks_before_truncating():
    long = "a" * 300 + VALID_PAN
    s = safe_sample(long, 40)
    assert len(s) == 40 and VALID_PAN not in s
    # A PAN cut in half by truncation would leak digits if we truncated first.
    s2 = safe_sample("x" * 30 + VALID_PAN, 40)
    assert "41111111" not in s2


def test_none_and_empty():
    assert mask(None) == ""
    assert mask("") == ""

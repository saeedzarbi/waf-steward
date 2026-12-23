"""JSON helpers for untrusted evidence files."""

from __future__ import annotations

import json
from typing import Any


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise ValueError(f"duplicate JSON key: {key}")
        out[key] = value
    return out


def loads(text: str) -> Any:
    """Parse JSON and reject duplicate object keys.

    The standard library keeps the last duplicate key. Evidence files must not
    silently discard an earlier value.
    """
    return json.loads(text, object_pairs_hook=_reject_duplicate_keys)

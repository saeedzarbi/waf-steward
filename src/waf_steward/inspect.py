"""Load canonical snapshots from F5 JSON or ModSecurity SecLang paths."""

from __future__ import annotations

from pathlib import Path

from waf_steward.canonical import CanonicalPolicy
from waf_steward.f5_canonical import f5_to_canonical
from waf_steward.policy import load_policy
from waf_steward.seclang import import_modsecurity_policy


def load_canonical(adapter: str, path: str | Path) -> CanonicalPolicy:
    if adapter == "f5":
        return f5_to_canonical(load_policy(path))
    if adapter == "modsecurity":
        return import_modsecurity_policy(path)
    raise ValueError(f"canonical policy import is not supported for adapter {adapter}")

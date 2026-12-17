from __future__ import annotations

from pathlib import Path

import pytest

from waf_steward.logs import load_requests
from waf_steward.policy import load_policy

EXAMPLES = Path(__file__).resolve().parent.parent / "examples"


@pytest.fixture(scope="session")
def examples() -> Path:
    return EXAMPLES


@pytest.fixture(scope="session")
def policy():
    return load_policy(EXAMPLES / "policy.json")


@pytest.fixture(scope="session")
def records():
    return load_requests([EXAMPLES / "requests.jsonl"])

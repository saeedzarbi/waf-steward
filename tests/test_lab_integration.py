"""Optional Docker lab tests. Skipped unless WAF_STEWARD_LAB=1."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

LAB = Path(__file__).resolve().parent.parent / "labs" / "modsecurity-crs"
ENABLED = os.environ.get("WAF_STEWARD_LAB") == "1" and shutil.which("docker") is not None


def test_lab_health_and_validation_suite():
    if not ENABLED:
        pytest.skip("set WAF_STEWARD_LAB=1 with Docker to run lab tests")
    up = subprocess.run(
        ["docker", "compose", "-f", str(LAB / "compose.yaml"), "up", "-d", "--build"],
        cwd=LAB,
        check=False,
        capture_output=True,
        text=True,
    )
    assert up.returncode == 0, up.stderr
    try:
        run = subprocess.run(
            [sys.executable, str(LAB / "scripts" / "validate.py")],
            cwd=LAB,
            check=False,
            capture_output=True,
            text=True,
        )
        report = LAB / "reports" / "phase2-validation.json"
        assert report.exists(), run.stdout + run.stderr
        payload = json.loads(report.read_text(encoding="utf-8"))
        assert payload["metrics"]["ingestion_success"] is True
        assert payload["metrics"]["transactions_sent"] >= 10
        # Parser and privacy must succeed even if a labeled WAF expectation differs.
        assert payload["metrics"]["parser_failures"] == 0
        blocking = next(c for c in payload["cases"] if c["id"] == "app-http-403")
        assert (
            blocking["observation"] != "confirmed_waf_block"
            or (blocking.get("audit") or {}).get("is_interrupted") is True
        )
    finally:
        subprocess.run(
            ["docker", "compose", "-f", str(LAB / "compose.yaml"), "down", "--volumes", "--remove-orphans"],
            cwd=LAB,
            check=False,
        )


def test_lab_targets_are_localhost_only():
    text = (LAB / "compose.yaml").read_text(encoding="utf-8")
    evolution = (LAB / "compose.evolution.yaml").read_text(encoding="utf-8")
    assert "127.0.0.1:18080:8080" in text
    assert "127.0.0.1:18081:8080" in text
    assert "127.0.0.1:18082:8080" in evolution
    assert "127.0.0.1:18083:8080" in evolution
    assert "127.0.0.1:18084:8080" in evolution
    assert "privileged:" not in text
    assert "privileged:" not in evolution
    workflow = (LAB.parent.parent / ".github" / "workflows" / "lab.yml").read_text(encoding="utf-8")
    assert "chmod 0777" not in workflow
    assert "chmod 0666" not in workflow
    assert "candidate-compat-regression" in workflow

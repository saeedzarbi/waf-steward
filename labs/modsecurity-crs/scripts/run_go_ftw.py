#!/usr/bin/env python3
"""Run a pinned go-ftw subset against the local DetectionOnly laboratory.

This is not a claim of full CRS regression coverage. The script records
selected, executed, passed, failed and skipped fixtures.
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import sys
import tarfile
import time
import urllib.error
import urllib.request
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

LAB = Path(__file__).resolve().parent.parent
RUNTIME = LAB / "runtime" / "ftw"
REPORTS = LAB / "reports"
LOG_DIR = LAB / "runtime" / "ftw-logs"
FTW_VERSION = "2.8.0"
FTW_ARCHIVE = f"ftw_{FTW_VERSION}_linux_amd64.tar.gz"
FTW_SHA256 = "05c764379ffe0d3ea9319b7123534720c101ced282696dfa1e385aedbe8782bd"
CRS_TAG = "v4.25.3"
CRS_COMMIT = "4e35c7cbd92487a2c98d5dda0ed8178965f24775"
DEST = "http://127.0.0.1:18084"
# Representative PL1 families observed or intended for this listener. Not full CRS coverage.
INCLUDE = r"9411(00|10|60)|942(100|190)|9301(00|10)|932160"
PROBE_MARKER = "waf-steward-ftw-probe"


def download_ftw(dest: Path) -> Path:
    binary = dest / "ftw"
    if binary.exists():
        return binary
    url = f"https://github.com/coreruleset/go-ftw/releases/download/v{FTW_VERSION}/{FTW_ARCHIVE}"
    archive = dest / "ftw.tgz"
    urllib.request.urlretrieve(url, archive)
    digest = hashlib.sha256(archive.read_bytes()).hexdigest()
    if digest != FTW_SHA256:
        raise SystemExit(f"go-ftw archive checksum mismatch: {digest}")
    with tarfile.open(archive, "r:gz") as tar:
        member = next(
            (item for item in tar.getmembers() if Path(item.name).name == "ftw" and item.isfile()), None
        )
        if member is None:
            raise SystemExit("go-ftw binary was not found in the release archive")
        member.name = "ftw"
        tar.extract(member, dest)
    extracted = dest / "ftw"
    extracted.chmod(0o755)
    return extracted


def prepare_log_dir() -> Path:
    LOG_DIR.mkdir(parents=True, exist_ok=True)
    log_file = LOG_DIR / "error.log"
    if not log_file.exists():
        log_file.touch()
    try:
        LOG_DIR.chmod(0o755)
        log_file.chmod(0o644)
    except OSError:
        pass
    return log_file


def probe_marker(log_file: Path) -> dict[str, Any]:
    # go-ftw sends marker requests to /status/200. /healthz is answered by nginx
    # with `return 200` and is not a reliable ModSecurity inspection path.
    request = urllib.request.Request(
        DEST + "/status/200",
        headers={
            "X-CRS-Test": PROBE_MARKER,
            "User-Agent": "go-ftw test agent",
            "Host": "localhost",
            "Accept": "*/*",
        },
        method="GET",
    )
    status = None
    error = None
    try:
        with urllib.request.urlopen(request, timeout=5) as response:
            status = response.status
            response.read(256)
    except urllib.error.HTTPError as exc:
        status = exc.code
        error = type(exc).__name__
    except Exception as exc:
        error = type(exc).__name__
    found = False
    readable = False
    size = 0
    modsec_mentions = 0
    for _ in range(20):
        if log_file.exists():
            size = log_file.stat().st_size
            readable = os.access(log_file, os.R_OK)
            if readable:
                text = log_file.read_text(encoding="utf-8", errors="replace")
                found = PROBE_MARKER in text
                modsec_mentions = text.count("ModSecurity")
                if found:
                    break
        time.sleep(0.25)
    return {
        "http_status": status,
        "error": error,
        "marker_found": found,
        "log_readable": readable,
        "log_bytes": size,
        "modsecurity_mentions": modsec_mentions,
        "probe_path": "/status/200",
    }


def summarize_ftw(stdout: str) -> dict[str, Any]:
    try:
        payload = json.loads(stdout)
    except json.JSONDecodeError:
        return {"parsed": False}
    success = payload.get("success") or []
    failed = payload.get("failed") or []
    skipped = payload.get("skipped") or []
    ignored = payload.get("ignored") or []
    skipped_families = Counter(str(item).split("-", 1)[0] for item in skipped)
    return {
        "parsed": True,
        "executed": len(success) + len(failed),
        "passed": len(success),
        "failed": len(failed),
        "skipped": len(skipped),
        "ignored": len(ignored),
        "passed_ids": success,
        "failed_ids": failed,
        "skipped_count": len(skipped),
        "skipped_families": dict(sorted(skipped_families.items())),
        "discovered_tests": len(success) + len(failed) + len(skipped) + len(ignored),
    }


def write_report(payload: dict[str, Any]) -> None:
    REPORTS.mkdir(parents=True, exist_ok=True)
    (REPORTS / "go-ftw-validation.json").write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")


def main() -> int:
    if sys.platform.startswith("win"):
        payload = {
            "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "status": "blocked",
            "reason": "go-ftw execution is implemented for the Linux GitHub Actions laboratory",
            "ftw_version": FTW_VERSION,
            "crs_tag": CRS_TAG,
            "crs_commit": CRS_COMMIT,
        }
        write_report(payload)
        print(json.dumps(payload))
        return 0
    RUNTIME.mkdir(parents=True, exist_ok=True)
    REPORTS.mkdir(parents=True, exist_ok=True)
    ftw = shutil.which("ftw")
    binary = Path(ftw) if ftw else download_ftw(RUNTIME)
    crs_dir = RUNTIME / "coreruleset"
    if not crs_dir.exists():
        subprocess.run(
            [
                "git",
                "clone",
                "--depth",
                "1",
                "--branch",
                CRS_TAG,
                "https://github.com/coreruleset/coreruleset.git",
                str(crs_dir),
            ],
            check=True,
        )
        head = subprocess.run(
            ["git", "-C", str(crs_dir), "rev-parse", "HEAD"],
            check=True,
            text=True,
            capture_output=True,
        ).stdout.strip()
        if head != CRS_COMMIT:
            raise SystemExit(f"CRS checkout {head} does not match pinned commit {CRS_COMMIT}")
    log_file = prepare_log_dir()
    probe = probe_marker(log_file)
    tests_dir = crs_dir / "tests" / "regression" / "tests"
    selected = sorted(str(p.relative_to(tests_dir)) for p in tests_dir.rglob("*.yaml"))
    base_payload = {
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "ftw_version": FTW_VERSION,
        "crs_tag": CRS_TAG,
        "crs_commit": CRS_COMMIT,
        "destination": DEST,
        "include": INCLUDE,
        "discovered_fixture_files": len(selected),
        "selected_fixture_files": len(selected),
        "include_note": "go-ftw --include filters individual tests, not fixture files",
        "ftw_sha256": FTW_SHA256,
        "log_file": str(log_file),
        "marker_probe": probe,
        "notes": [
            "Only fixtures matching the include expression were requested.",
            "This is not full CRS regression coverage.",
            "The runner targets localhost only.",
            "Raw WAF logs are not copied into the report.",
            "The go-ftw listener enables XML attribute inspection used by official CRS fixtures.",
        ],
    }
    if not probe["marker_found"]:
        payload = {
            **base_payload,
            "status": "infrastructure_failure",
            "reason": "CRS test marker was not observed in the live nginx error log",
        }
        write_report(payload)
        print(json.dumps({"status": payload["status"], "marker_probe": probe}))
        return 1
    config = RUNTIME / ".ftw.yaml"
    config.write_text(
        "\n".join(
            [
                f'logfile: "{log_file.as_posix()}"',
                'logmarkerheadername: "X-CRS-Test"',
                "testoverride:",
                "  input:",
                '    dest_addr: "127.0.0.1"',
                "    port: 18084",
                '    protocol: "http"',
                "",
            ]
        ),
        encoding="utf-8",
    )
    cmd = [
        str(binary),
        "run",
        "-d",
        str(tests_dir),
        "--config",
        str(config),
        "--include",
        INCLUDE,
        "-o",
        "json",
    ]
    env = os.environ.copy()
    run = subprocess.run(cmd, cwd=RUNTIME, text=True, capture_output=True, check=False, env=env)
    summary = summarize_ftw(run.stdout)
    payload = {
        **base_payload,
        "status": "executed",
        "command": cmd,
        "returncode": run.returncode,
        "summary": summary,
        "stdout": run.stdout[-8000:],
        "stderr": run.stderr[-4000:],
    }
    write_report(payload)
    print(
        json.dumps(
            {
                "returncode": run.returncode,
                "include": INCLUDE,
                "summary": {k: summary.get(k) for k in ("executed", "passed", "failed", "skipped")},
            }
        )
    )
    if run.stderr:
        print(run.stderr[-2000:], file=sys.stderr)
    return 0 if run.returncode == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())

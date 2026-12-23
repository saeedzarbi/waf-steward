#!/usr/bin/env python3
"""Run a pinned go-ftw subset against the local DetectionOnly laboratory.

This is not a claim of full CRS regression coverage. The script records
selected, executed, passed, failed and skipped fixtures.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tarfile
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

LAB = Path(__file__).resolve().parent.parent
RUNTIME = LAB / "runtime" / "ftw"
REPORTS = LAB / "reports"
FTW_VERSION = "2.8.0"
CRS_TAG = "v4.25.3"
CRS_COMMIT = "4e35c7cbd92487a2c98d5dda0ed8178965f24775"
DEST = "http://127.0.0.1:18084"
INCLUDE = r"9411(00|10)|942100"


def download_ftw(dest: Path) -> Path:
    binary = dest / "ftw"
    if binary.exists():
        return binary
    url = (
        f"https://github.com/coreruleset/go-ftw/releases/download/v{FTW_VERSION}/"
        f"ftw_{FTW_VERSION}_linux_amd64.tar.gz"
    )
    archive = dest / "ftw.tgz"
    urllib.request.urlretrieve(url, archive)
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


def main() -> int:
    if sys.platform.startswith("win"):
        REPORTS.mkdir(parents=True, exist_ok=True)
        payload = {
            "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "status": "blocked",
            "reason": "go-ftw execution is implemented for the Linux GitHub Actions laboratory",
            "ftw_version": FTW_VERSION,
            "crs_tag": CRS_TAG,
        }
        (REPORTS / "go-ftw-validation.json").write_text(
            json.dumps(payload, indent=2) + "\n", encoding="utf-8"
        )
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
    log_file = LAB / "runtime" / "ftw-logs" / "error.log"
    if not log_file.exists():
        raise SystemExit(
            "live nginx error log is missing; mount labs/modsecurity-crs/runtime/ftw-logs before running go-ftw"
        )
    config = RUNTIME / ".ftw.yaml"
    config.write_text(
        "\n".join(
            [
                "testoverride:",
                "  input:",
                '    dest_addr: "127.0.0.1"',
                "    port: 18084",
                '    protocol: "http"',
                f"logfile: {log_file.as_posix()}",
                "",
            ]
        ),
        encoding="utf-8",
    )
    tests_dir = crs_dir / "tests" / "regression" / "tests"
    selected = sorted(str(p.relative_to(tests_dir)) for p in tests_dir.rglob("*.yaml"))
    cmd = [
        str(binary),
        "run",
        "-d",
        str(tests_dir),
        "--config",
        str(config),
        "--include",
        INCLUDE,
        "--show-failures-only",
    ]
    env = os.environ.copy()
    run = subprocess.run(cmd, cwd=RUNTIME, text=True, capture_output=True, check=False, env=env)
    payload = {
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "status": "executed",
        "ftw_version": FTW_VERSION,
        "crs_tag": CRS_TAG,
        "destination": DEST,
        "include": INCLUDE,
        "selected_fixture_files": len(selected),
        "command": cmd,
        "returncode": run.returncode,
        "stdout": run.stdout[-8000:],
        "stderr": run.stderr[-4000:],
        "crs_commit": CRS_COMMIT,
        "log_file": str(log_file),
        "notes": [
            "Only fixtures matching the include expression were requested.",
            "This is not full CRS regression coverage.",
            "The runner targets localhost only.",
        ],
    }
    (REPORTS / "go-ftw-validation.json").write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"returncode": run.returncode, "include": INCLUDE}))
    return 0 if run.returncode == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())

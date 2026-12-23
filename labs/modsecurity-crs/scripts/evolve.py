#!/usr/bin/env python3
"""Run the same labeled corpus against baseline and candidate laboratory engines."""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

LAB = Path(__file__).resolve().parent.parent
ROOT = LAB.parent.parent
RUNTIME = LAB / "runtime" / "evolution"
REPORTS = LAB / "reports"
CASES = json.loads((LAB / "fixtures" / "cases.json").read_text(encoding="utf-8"))
BASELINE = "http://127.0.0.1:18082"
CANDIDATE = "http://127.0.0.1:18083"
COMPOSE = LAB / "compose.evolution.yaml"
ALLOWED_HOSTS = {"127.0.0.1", "localhost"}
IMAGE = (
    "owasp/modsecurity-crs:4.25.3-nginx-alpine-202612220412-lts"
    "@sha256:a382a12313fd81319d83d15450288828a21ef62bfd5247d44a9f9d622a7f1c44"
)


def _refuse_remote(url: str) -> None:
    host = urllib.parse.urlsplit(url).hostname
    if host not in ALLOWED_HOSTS:
        raise SystemExit(f"refusing non-local target: {url}")


def wait_http(url: str, timeout: float = 90.0) -> None:
    _refuse_remote(url)
    deadline = time.time() + timeout
    last = ""
    while time.time() < deadline:
        try:
            with urllib.request.urlopen(url, timeout=3) as resp:
                if resp.status == 200:
                    return
                last = f"status {resp.status}"
        except Exception as exc:
            last = str(exc)
        time.sleep(1)
    raise SystemExit(f"timeout waiting for {url}: {last}")


def send_case(base: str, case: dict[str, Any]) -> dict[str, Any]:
    _refuse_remote(base)
    query_map = dict(case.get("query") or {})
    query_map.setdefault("ws_case", case["id"])
    query = urllib.parse.urlencode(query_map, doseq=True)
    url = base + case["path"] + (("?" + query) if query else "")
    _refuse_remote(url)
    data = case.get("body")
    body = data.encode("utf-8") if isinstance(data, str) else None
    headers = {"Host": CASES["host_header"], "User-Agent": "waf-steward-lab/evolution"}
    headers.update(case.get("headers") or {})
    req = urllib.request.Request(url, data=body, method=case["method"], headers=headers)
    started = time.time()
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            payload = resp.read(4096)
            status = resp.status
    except urllib.error.HTTPError as exc:
        payload = exc.read(4096)
        status = exc.code
    except Exception as exc:
        return {
            "id": case["id"],
            "error": type(exc).__name__,
            "http_status": None,
            "elapsed_ms": int((time.time() - started) * 1000),
            "observation": "infrastructure",
        }
    return {
        "id": case["id"],
        "http_status": status,
        "elapsed_ms": int((time.time() - started) * 1000),
        "response_bytes": len(payload),
    }


def collect(service: str, dest: Path) -> None:
    copied = subprocess.run(
        ["docker", "compose", "-f", str(COMPOSE), "cp", f"{service}:/tmp/waf-steward-audit.log", str(dest)],
        cwd=LAB,
        text=True,
        capture_output=True,
        check=False,
    )
    if copied.returncode != 0:
        raise SystemExit(f"failed to collect {service} audit log: {copied.stderr.strip()}")


def correlate(raw_path: Path, case_id: str) -> dict[str, Any] | None:
    if not raw_path.exists():
        return None
    matches: list[dict[str, Any]] = []
    for line in raw_path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        item = json.loads(line)
        uri = item.get("transaction", {}).get("request", {}).get("uri", "")
        query = urllib.parse.parse_qs(urllib.parse.urlsplit(uri).query, keep_blank_values=True)
        if query.get("ws_case") == [case_id]:
            tx = item["transaction"]
            matches.append(
                {
                    "is_interrupted": tx.get("is_interrupted"),
                    "http_code": (tx.get("response") or {}).get("http_code"),
                    "rule_ids": [
                        (msg.get("details") or {}).get("ruleId")
                        for msg in tx.get("messages") or []
                        if isinstance(msg, dict)
                    ],
                    "engine": (tx.get("producer") or {}).get("secrules_engine"),
                    "modsecurity": (tx.get("producer") or {}).get("modsecurity"),
                }
            )
    if not matches:
        return None
    # Repeated cases keep the last correlated transaction, matching the runner.
    return matches[-1]


def classify(case: dict[str, Any], result: dict[str, Any], audit: dict[str, Any] | None) -> str:
    if result.get("observation") == "infrastructure" or result.get("http_status") is None:
        return "infrastructure"
    if audit is None:
        return "missing_audit"
    interrupted = audit.get("is_interrupted")
    if not isinstance(interrupted, bool):
        return "missing_audit"
    if case["id"] == "app-http-403" and result["http_status"] == 403 and interrupted is not True:
        return "application_http_error"
    if interrupted is True:
        return "confirmed_waf_block"
    if result["http_status"] and result["http_status"] < 400:
        return "allowed"
    return "uncertain"


def file_hash(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def run_engine(base: str, service: str, label: str) -> dict[str, Any]:
    results = []
    sent = 0
    for case in CASES["cases"]:
        if case.get("engine") != "blocking":
            continue
        repeats = int(case.get("repeat") or 1)
        last = None
        for _ in range(repeats):
            last = send_case(base, case)
            sent += 1
            time.sleep(0.05)
        assert last is not None
        last["intent"] = case["intent"]
        last["expected_waf"] = case["expected_waf"]
        results.append(last)
    time.sleep(1.5)
    raw = RUNTIME / f"{label}.raw.jsonl"
    collect(service, raw)
    for item in results:
        audit = correlate(raw, item["id"])
        item["audit"] = audit
        item["interrupted"] = None if not audit else audit.get("is_interrupted")
        item["observation"] = classify(item, item, audit)
    policy_dir = (
        "baseline" if label == "baseline" else os.environ.get("CANDIDATE_POLICY", "candidate-regression")
    )
    policy_file = LAB / "policies" / policy_dir / "RESPONSE-999-EXCLUSION-RULES-AFTER-CRS.conf"
    engine_version = next(
        (
            str(item.get("audit", {}).get("modsecurity"))
            for item in results
            if item.get("audit") and item["audit"].get("modsecurity")
        ),
        None,
    )
    return {
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "policy": label if label == "baseline" else str(policy_dir),
        "corpus_version": "phase2-cases.json",
        "corpus_hash": file_hash(LAB / "fixtures" / "cases.json"),
        "image": IMAGE,
        "engine_version": engine_version,
        "crs_version": "4.25.3",
        "policy_hash": file_hash(policy_file),
        "transactions_sent": sent,
        "cases": results,
    }


def main() -> int:
    RUNTIME.mkdir(parents=True, exist_ok=True)
    REPORTS.mkdir(parents=True, exist_ok=True)
    wait_http(BASELINE + "/healthz")
    wait_http(CANDIDATE + "/healthz")
    baseline = run_engine(BASELINE, "waf-baseline", "baseline")
    candidate = run_engine(CANDIDATE, "waf-candidate", "candidate")
    sys.path.insert(0, str(LAB / "scripts"))
    from sanitize_audit import sanitize_file

    sanitize_file(RUNTIME / "baseline.raw.jsonl", RUNTIME / "baseline.sanitized.jsonl")
    sanitize_file(RUNTIME / "candidate.raw.jsonl", RUNTIME / "candidate.sanitized.jsonl")
    (RUNTIME / "baseline-results.json").write_text(json.dumps(baseline, indent=2) + "\n", encoding="utf-8")
    (RUNTIME / "candidate-results.json").write_text(json.dumps(candidate, indent=2) + "\n", encoding="utf-8")
    sys.path.insert(0, str(ROOT / "src"))
    from waf_steward.replay import compare_results, gate_decision

    comparison = compare_results(baseline, candidate)
    gate = gate_decision(comparison, fail_on_regression=True)
    report = {
        "baseline": {"policy": baseline["policy"], "transactions_sent": baseline["transactions_sent"]},
        "candidate": {"policy": candidate["policy"], "transactions_sent": candidate["transactions_sent"]},
        "comparison": comparison,
        "gate": gate,
    }
    (REPORTS / "evolution-validation.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"gate": gate["decision"], "candidate": candidate["policy"]}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

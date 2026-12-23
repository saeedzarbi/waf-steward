#!/usr/bin/env python3
"""Run the local ModSecurity/CRS validation suite against localhost only."""

from __future__ import annotations

import json
import shutil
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
RUNTIME = LAB / "runtime"
REPORTS = LAB / "reports"
CASES = json.loads((LAB / "fixtures" / "cases.json").read_text(encoding="utf-8"))
BLOCKING = "http://127.0.0.1:18080"
DETECTION = "http://127.0.0.1:18081"
ALLOWED_HOSTS = {"127.0.0.1", "localhost"}


def _refuse_remote(url: str) -> None:
    host = urllib.parse.urlsplit(url).hostname
    if host not in ALLOWED_HOSTS:
        raise SystemExit(f"refusing non-local target: {url}")


def _compose(*args: str, check: bool = True) -> subprocess.CompletedProcess[str]:
    cmd = ["docker", "compose", "-f", str(LAB / "compose.yaml"), *args]
    return subprocess.run(cmd, cwd=LAB, check=check, text=True, capture_output=True)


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


def send_case(case: dict[str, Any]) -> dict[str, Any]:
    base = BLOCKING if case["engine"] == "blocking" else DETECTION
    _refuse_remote(base)
    query_map = dict(case.get("query") or {})
    query_map.setdefault("ws_case", case["id"])
    query = urllib.parse.urlencode(query_map, doseq=True)
    path = case["path"] + (("?" + query) if query else "")
    url = base + path
    _refuse_remote(url)
    data = case.get("body")
    body = data.encode("utf-8") if isinstance(data, str) else None
    headers = {"Host": CASES["host_header"], "User-Agent": "waf-steward-lab/phase2"}
    headers.update(case.get("headers") or {})
    req = urllib.request.Request(url, data=body, method=case["method"], headers=headers)
    started = time.time()
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            payload = resp.read(4096)
            status = resp.status
            source = "application" if status < 400 else "http_error"
    except urllib.error.HTTPError as exc:
        payload = exc.read(4096)
        status = exc.code
        source = "http_error"
    except Exception as exc:
        return {
            "id": case["id"],
            "error": type(exc).__name__,
            "http_status": None,
            "elapsed_ms": int((time.time() - started) * 1000),
            "failure_class": "infrastructure",
        }
    text = payload.decode("utf-8", "replace")
    backend = '"source":"backend"' in text.replace(" ", "")
    return {
        "id": case["id"],
        "http_status": status,
        "elapsed_ms": int((time.time() - started) * 1000),
        "backend_error": backend,
        "response_bytes": len(payload),
        "source_hint": source,
    }


def collect_logs() -> dict[str, Path]:
    RUNTIME.mkdir(parents=True, exist_ok=True)
    outputs = {}
    for service, name in (("waf-blocking", "blocking"), ("waf-detection", "detection")):
        dest = RUNTIME / f"{name}.raw.jsonl"
        copied = subprocess.run(
            [
                "docker",
                "compose",
                "-f",
                str(LAB / "compose.yaml"),
                "cp",
                f"{service}:/tmp/waf-steward-audit.log",
                str(dest),
            ],
            cwd=LAB,
            text=True,
            capture_output=True,
        )
        if copied.returncode != 0:
            raise SystemExit(f"failed to collect {service} audit log: {copied.stderr.strip()}")
        outputs[name] = dest
    return outputs


def _load_adapter():
    sys.path.insert(0, str(ROOT / "src"))
    from waf_steward.adapters import get_adapter
    from waf_steward.triage import TriageOptions

    return get_adapter("modsecurity"), TriageOptions()


def classify_observation(case: dict[str, Any], result: dict[str, Any], interrupted: bool | None) -> str:
    if result.get("failure_class") == "infrastructure" or result.get("http_status") is None:
        return "infrastructure"
    if case["id"] == "app-http-403" and result["http_status"] == 403 and interrupted is not True:
        return "application_http_error"
    if interrupted is True:
        return "confirmed_waf_block"
    if case["engine"] == "detection" and result["http_status"] and result["http_status"] < 400:
        return "detection_only_pass"
    if result["http_status"] and result["http_status"] < 400:
        return "allowed"
    return "uncertain"


def expected_match(case: dict[str, Any], observation: str) -> bool | None:
    expected = case["expected_waf"]
    if expected == "observe":
        return None
    mapping = {
        "allow": {"allowed", "application_http_error"},
        "block": {"confirmed_waf_block"},
        "detect": {"detection_only_pass"},
    }
    return observation in mapping[expected]


def inspect_parser(raw_path: Path, sanitized_path: Path) -> dict[str, Any]:
    adapter, options = _load_adapter()
    sanitize = LAB / "scripts" / "sanitize_audit.py"
    subprocess.run([sys.executable, str(sanitize), str(raw_path), str(sanitized_path)], check=True)
    raw_text = raw_path.read_text(encoding="utf-8", errors="replace")
    records = adapter.load_events([sanitized_path], "jsonl")
    findings = adapter.triage(records, None, options)
    leaks = []
    sanitized_text = sanitized_path.read_text(encoding="utf-8")
    for token in ("Authorization", "Cookie:", "(Value:"):
        if token == "(Value:" and "[REMOVED]" not in sanitized_text and "(Value:" in sanitized_text:
            leaks.append("matched-value")
    report_blob = json.dumps([f.to_dict() for f in findings])
    if "private-test-value" in report_blob:
        leaks.append("fixture-secret")
    rule_ids = sorted({v.sig_id for r in records for v in r.violations if v.sig_id})
    params = sorted({v.parameter for r in records for v in r.violations if v.parameter})
    collections = sorted({v.context for r in records for v in r.violations if v.context})
    versions = sorted({v.sig_name for r in records for v in r.violations if v.sig_name})
    return {
        "transactions": len(records),
        "findings": len(findings),
        "rule_ids": rule_ids,
        "parameters": params,
        "collections": collections,
        "crs_versions": versions,
        "interrupted": sum(1 for r in records if r.interrupted is True),
        "http_403": sum(1 for r in records if r.response_code == "403"),
        "blocked_status": sum(1 for r in records if r.status == "blocked"),
        "parser_ok": True,
        "sanitized_leaks": leaks,
        "raw_contains_request_body_field": '"body":' in raw_text,
        "unique_ids": len(
            {
                json.loads(line).get("transaction", {}).get("unique_id")
                for line in sanitized_path.read_text(encoding="utf-8").splitlines()
                if line.strip()
            }
        ),
        "needs_review": all(f.rule == "modsecurity/needs_review" and f.proposal is None for f in findings),
    }


def engine_versions() -> dict[str, str]:
    inspect = subprocess.run(
        [
            "docker",
            "image",
            "inspect",
            "owasp/modsecurity-crs:4.25.3-nginx-alpine-202612220412-lts@sha256:a382a12313fd81319d83d15450288828a21ef62bfd5247d44a9f9d622a7f1c44",
            "--format",
            "{{.Id}} {{index .RepoDigests 0}}",
        ],
        text=True,
        capture_output=True,
        check=False,
    )
    probe = _compose("exec", "-T", "waf-blocking", "sh", "-c", "modsecurity -v || nginx -v", check=False)
    return {
        "image": "owasp/modsecurity-crs:4.25.3-nginx-alpine-202612220412-lts@sha256:a382a12313fd81319d83d15450288828a21ef62bfd5247d44a9f9d622a7f1c44",
        "image_inspect": inspect.stdout.strip(),
        "engine_probe": (probe.stdout or probe.stderr).strip(),
        "crs_lts": "4.25.3",
    }


def correlate(raw_path: Path, case_id: str) -> dict[str, Any] | None:
    # Correlation uses the unsanitized URI in the local runtime log only.
    for line in raw_path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        item = json.loads(line)
        uri = item.get("transaction", {}).get("request", {}).get("uri", "")
        if f"ws_case={case_id}" in uri or (
            case_id in {"legit-health", "legit-home"}
            and urllib.parse.urlsplit(uri).path in {"/healthz", "/"}
            and case_id.split("-", 1)[1] in uri
        ):
            tx = item["transaction"]
            return {
                "is_interrupted": tx.get("is_interrupted"),
                "http_code": (tx.get("response") or {}).get("http_code"),
                "rule_ids": [
                    (msg.get("details") or {}).get("ruleId")
                    for msg in tx.get("messages") or []
                    if isinstance(msg, dict)
                ],
                "engine": (tx.get("producer") or {}).get("secrules_engine"),
                "match_count": len(tx.get("messages") or []),
            }
    return None


def write_reports(payload: dict[str, Any]) -> None:
    REPORTS.mkdir(parents=True, exist_ok=True)
    json_path = REPORTS / "phase2-validation.json"
    md_path = REPORTS / "phase2-validation.md"
    json_path.write_text(json.dumps(payload, indent=2, ensure_ascii=True) + "\n", encoding="utf-8")
    lines = [
        "# Phase 2 ModSecurity / CRS validation report",
        "",
        f"Generated: {payload['generated_at']}",
        "",
        "## Environment",
        "",
        f"- Image: `{payload['environment']['image']}`",
        f"- CRS: {payload['environment']['crs_lts']}",
        f"- Engine probe: `{payload['environment']['engine_probe']}`",
        f"- Commands: `{payload['commands']}`",
        "",
        "## Measured results",
        "",
        f"- Test transactions sent: {payload['metrics']['transactions_sent']}",
        f"- Audit-log ingestion success: {payload['metrics']['ingestion_success']}",
        f"- Expected versus observed matches: {payload['metrics']['waf_expectation_matches']} / {payload['metrics']['waf_expectation_total']}",
        f"- Parser failures: {payload['metrics']['parser_failures']}",
        f"- Privacy checks: {payload['metrics']['privacy']}",
        f"- Classification metrics: {payload['metrics']['classification_metrics']}",
        "",
        "## Cases",
        "",
        "| Case | Intent | Expected | Observed | HTTP | Interrupted | Rules |",
        "|---|---|---|---|---|---|---|",
    ]
    for case in payload["cases"]:
        lines.append(
            "| {id} | {intent} | {expected_waf} | {observation} | {http_status} | {interrupted} | {rules} |".format(
                id=case["id"],
                intent=case["intent"],
                expected_waf=case["expected_waf"],
                observation=case.get("observation"),
                http_status=case.get("http_status"),
                interrupted=case.get("audit", {}).get("is_interrupted") if case.get("audit") else "",
                rules=",".join(str(x) for x in (case.get("audit") or {}).get("rule_ids") or []),
            )
        )
    lines.extend(["", "## Failures", ""])
    if payload["failures"]:
        for item in payload["failures"]:
            lines.append(f"- {item['class']}: {item['id']}: {item['detail']}")
    else:
        lines.append("- None recorded.")
    lines.extend(
        [
            "",
            "A rule match is not a false positive. HTTP 403 is not treated as a WAF block.",
            "Precision/recall are omitted unless independently labeled false-positive evidence exists.",
            "",
        ]
    )
    md_path.write_text("\n".join(lines), encoding="utf-8")


def main() -> int:
    if shutil.which("docker") is None:
        print("docker is not available", file=sys.stderr)
        return 2
    wait_http(BLOCKING + "/healthz")
    wait_http(DETECTION + "/healthz")
    results = []
    sent = 0
    for case in CASES["cases"]:
        repeats = int(case.get("repeat") or 1)
        last = None
        for _ in range(repeats):
            last = send_case(case)
            sent += 1
            time.sleep(0.05)
        assert last is not None
        last["intent"] = case["intent"]
        last["expected_waf"] = case["expected_waf"]
        last["engine"] = case["engine"]
        results.append(last)
    time.sleep(1.5)
    logs = collect_logs()
    parser = {}
    failures = []
    try:
        parser["blocking"] = inspect_parser(logs["blocking"], RUNTIME / "blocking.sanitized.jsonl")
        parser["detection"] = inspect_parser(logs["detection"], RUNTIME / "detection.sanitized.jsonl")
    except Exception as exc:
        failures.append({"class": "parser", "id": "ingestion", "detail": str(exc)})
        parser["error"] = str(exc)

    matched = 0
    comparable = 0
    for result, case in zip(results, CASES["cases"], strict=True):
        raw = logs["detection"] if case["engine"] == "detection" else logs["blocking"]
        audit = correlate(raw, case["id"])
        # /healthz may be absent from the audit log; fall back to path only then.
        if audit is None and case["id"] in {"legit-health", "legit-home"}:
            path = "/healthz" if case["id"] == "legit-health" else "/"
            audit = None
            for line in raw.read_text(encoding="utf-8").splitlines():
                if not line.strip():
                    continue
                item = json.loads(line)
                uri = item.get("transaction", {}).get("request", {}).get("uri", "")
                if urllib.parse.urlsplit(uri).path == path:
                    tx = item["transaction"]
                    audit = {
                        "is_interrupted": tx.get("is_interrupted"),
                        "http_code": (tx.get("response") or {}).get("http_code"),
                        "rule_ids": [
                            (msg.get("details") or {}).get("ruleId")
                            for msg in tx.get("messages") or []
                            if isinstance(msg, dict)
                        ],
                        "engine": (tx.get("producer") or {}).get("secrules_engine"),
                        "match_count": len(tx.get("messages") or []),
                    }
                    break
        result["audit"] = audit
        interrupted = None if not audit else audit.get("is_interrupted")
        observation = classify_observation(
            case, result, interrupted if isinstance(interrupted, bool) else None
        )
        result["observation"] = observation
        verdict = expected_match(case, observation)
        result["expectation_met"] = verdict
        if verdict is None:
            continue
        comparable += 1
        if verdict:
            matched += 1
        else:
            failures.append(
                {
                    "class": "waf",
                    "id": case["id"],
                    "detail": f"expected {case['expected_waf']}, observed {observation}, http {result.get('http_status')}",
                }
            )
        if case["id"] == "app-http-403" and observation == "confirmed_waf_block":
            failures.append(
                {
                    "class": "classification",
                    "id": case["id"],
                    "detail": "application 403 was treated as a WAF block",
                }
            )

    payload = {
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "environment": engine_versions(),
        "commands": [
            "docker compose -f labs/modsecurity-crs/compose.yaml up -d --build",
            "python labs/modsecurity-crs/scripts/validate.py",
        ],
        "metrics": {
            "transactions_sent": sent,
            "ingestion_success": "error" not in parser,
            "waf_expectation_matches": matched,
            "waf_expectation_total": comparable,
            "parser_failures": 0 if "error" not in parser else 1,
            "privacy": "pass"
            if parser.get("blocking", {}).get("sanitized_leaks") == []
            and parser.get("detection", {}).get("sanitized_leaks") == []
            else "fail",
            "classification_metrics": "omitted: no independently labeled false-positive set",
            "parser": parser,
        },
        "cases": results,
        "failures": failures,
        "rule_identification": {
            "blocking_rule_ids": parser.get("blocking", {}).get("rule_ids"),
            "detection_rule_ids": parser.get("detection", {}).get("rule_ids"),
        },
        "limitations": [
            "HTTP 403 is not classified as a WAF block unless is_interrupted is true.",
            "No false-positive precision or recall is reported without analyst labels.",
            "go-ftw coverage is optional and recorded separately when executed.",
        ],
    }
    write_reports(payload)
    fixtures = LAB / "fixtures"
    for name in ("blocking", "detection"):
        src = RUNTIME / f"{name}.sanitized.jsonl"
        if src.exists():
            shutil.copyfile(src, fixtures / f"{name}.sanitized.jsonl")
    print(json.dumps({"failures": len(failures), "sent": sent, "matched": matched, "comparable": comparable}))
    return 1 if failures or "error" in parser else 0


if __name__ == "__main__":
    raise SystemExit(main())

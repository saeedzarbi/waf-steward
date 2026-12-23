#!/usr/bin/env python3
"""Strip bodies, credentials and matched values from lab audit logs.

The sanitizer keeps the ModSecurity JSON envelope needed by the parser.
It never writes query values, cookies, authorization headers or match payloads.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit, urlunsplit

KEEP_REQUEST_HEADERS = {"host", "content-type", "user-agent"}


def _scrub_headers(headers: Any) -> dict[str, str]:
    if not isinstance(headers, dict):
        return {}
    out: dict[str, str] = {}
    for key, value in headers.items():
        if not isinstance(key, str):
            continue
        lowered = key.lower()
        if lowered in KEEP_REQUEST_HEADERS and isinstance(value, str):
            out[key] = value
        elif lowered in {"cookie", "authorization", "proxy-authorization"}:
            out[key] = "[REMOVED]"
    return out


def _scrub_uri(uri: Any) -> str:
    if not isinstance(uri, str) or not uri.startswith("/"):
        return "/"
    parts = urlsplit(uri)
    # Keep query keys only; drop values except lab case markers.
    kept = []
    if parts.query:
        for item in parts.query.split("&"):
            name, _, value = item.partition("=")
            if not name:
                continue
            # Case markers are lab identifiers, not application secrets.
            kept.append(f"{name}={value}" if name == "ws_case" else f"{name}=")
    query = "&".join(kept)
    return urlunsplit(("", "", parts.path or "/", query, ""))


def _scrub_match(match: Any) -> str:
    if not isinstance(match, str):
        return ""
    marker = "against variable "
    idx = match.find(marker)
    if idx < 0:
        return "Matched [details removed]"
    rest = match[idx:]
    value_at = rest.find("(Value:")
    if value_at >= 0:
        rest = rest[:value_at] + "(Value: [REMOVED] )"
    return "Matched [details removed] " + rest


def sanitize_record(item: dict[str, Any]) -> dict[str, Any]:
    tx = item.get("transaction")
    if not isinstance(tx, dict):
        raise ValueError("invalid audit record")
    req = tx.get("request") if isinstance(tx.get("request"), dict) else {}
    resp = tx.get("response") if isinstance(tx.get("response"), dict) else {}
    messages_in = tx.get("messages") if isinstance(tx.get("messages"), list) else []
    messages = []
    for msg in messages_in:
        if not isinstance(msg, dict):
            continue
        details = msg.get("details") if isinstance(msg.get("details"), dict) else {}
        messages.append(
            {
                "message": msg.get("message") if isinstance(msg.get("message"), str) else "",
                "details": {
                    "match": _scrub_match(details.get("match")),
                    "ruleId": details.get("ruleId", details.get("id", "")),
                    "file": details.get("file", ""),
                    "lineNumber": details.get("lineNumber", ""),
                    "severity": details.get("severity", ""),
                    "ver": details.get("ver", ""),
                    "rev": details.get("rev", ""),
                    "tags": details.get("tags") if isinstance(details.get("tags"), list) else [],
                    "maturity": details.get("maturity", ""),
                    "accuracy": details.get("accuracy", ""),
                },
            }
        )
    producer = tx.get("producer") if isinstance(tx.get("producer"), dict) else {}
    return {
        "transaction": {
            "time_stamp": tx.get("time_stamp", ""),
            "unique_id": tx.get("unique_id", ""),
            "is_interrupted": tx.get("is_interrupted"),
            "request": {
                "method": req.get("method", ""),
                "http_version": req.get("http_version", ""),
                "hostname": req.get("hostname", ""),
                "uri": _scrub_uri(req.get("uri")),
                "headers": _scrub_headers(req.get("headers")),
            },
            "response": {
                "http_code": resp.get("http_code"),
                "headers": {},
            },
            "producer": {
                "modsecurity": producer.get("modsecurity", ""),
                "connector": producer.get("connector", ""),
                "secrules_engine": producer.get("secrules_engine", ""),
                "components": producer.get("components")
                if isinstance(producer.get("components"), list)
                else [],
            },
            "messages": messages,
        }
    }


def sanitize_file(src: Path, dest: Path) -> int:
    count = 0
    dest.parent.mkdir(parents=True, exist_ok=True)
    with src.open(encoding="utf-8") as incoming, dest.open("w", encoding="utf-8", newline="\n") as outgoing:
        for line in incoming:
            if not line.strip():
                continue
            outgoing.write(json.dumps(sanitize_record(json.loads(line)), ensure_ascii=True) + "\n")
            count += 1
    return count


def main(argv: list[str]) -> int:
    if len(argv) != 3:
        print("usage: sanitize_audit.py INPUT OUTPUT", file=sys.stderr)
        return 2
    written = sanitize_file(Path(argv[1]), Path(argv[2]))
    print(f"sanitized {written} transactions")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))

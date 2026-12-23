#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p runtime
docker compose -f compose.yaml cp waf-blocking:/tmp/waf-steward-audit.log runtime/blocking.raw.jsonl
docker compose -f compose.yaml cp waf-detection:/tmp/waf-steward-audit.log runtime/detection.raw.jsonl
python scripts/sanitize_audit.py runtime/blocking.raw.jsonl runtime/blocking.sanitized.jsonl
python scripts/sanitize_audit.py runtime/detection.raw.jsonl runtime/detection.sanitized.jsonl
echo "sanitized logs in runtime/"

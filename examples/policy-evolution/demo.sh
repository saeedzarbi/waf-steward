#!/usr/bin/env bash
# Offline demonstration. Docker is not required for these commands.
set -euo pipefail
cd "$(dirname "$0")/../.."

echo "== inspect baseline"
waf-steward policy inspect --adapter modsecurity --policy examples/modsecurity/baseline --format json >/dev/null

echo "== diff candidate regression"
waf-steward policy diff --adapter modsecurity \
  --before examples/modsecurity/baseline \
  --after examples/modsecurity/candidate-regression

echo "== exception lifecycle"
waf-steward exceptions review --adapter modsecurity \
  --policy examples/modsecurity/candidate-regression \
  --as-of 2026-12-23 --fail-on none

echo "== consolidated review without replay evidence"
set +e
waf-steward review --adapter modsecurity \
  --before examples/modsecurity/baseline \
  --after examples/modsecurity/candidate-regression \
  --as-of 2026-12-23 --change-id demo-1
code=$?
set -e
echo "review exit: $code (3 = INCONCLUSIVE without replay evidence)"
test "$code" -eq 3

echo "== recorded laboratory gate decisions from GitHub Actions"
python - <<'PY'
import json
from pathlib import Path
root = Path("examples/policy-evolution/output")
for name in ("gate-security-regression.json", "gate-compat-regression.json", "gate-corrected.json"):
    payload = json.loads((root / name).read_text(encoding="utf-8"))
    print(f"{name}: {payload['gate']['decision']}")
PY

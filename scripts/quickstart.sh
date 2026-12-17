#!/usr/bin/env bash
# Runs the README quickstart end to end on the synthetic fixtures.
# Used by CI; safe to run locally after "pip install -e .".
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p reports

echo "== audit"
waf-steward audit --policy examples/policy.json --logs examples/requests.jsonl -o reports/audit.md

echo "== triage"
waf-steward triage --policy examples/policy.json --logs examples/requests.jsonl --top 5 -o reports/triage.md

echo "== profile"
waf-steward profile --logs examples/requests.jsonl --policy examples/policy.json \
  --openapi examples/openapi.json -o reports/profile.md

echo "== other log formats"
waf-steward triage --logs examples/requests.splunk.log --format json -o reports/triage-splunk.json
waf-steward triage --logs examples/requests.csv --format json -o reports/triage-csv.json

echo "== analyze (CI gate)"
set +e
waf-steward analyze --policy examples/policy.json --logs examples/requests.jsonl \
  --openapi examples/openapi.json --format json -o reports/analyze.json --fail-on high
code=$?
set -e
echo "analyze exit code: $code (1 = high severity findings present, expected for the fixtures)"
test "$code" -eq 1

echo "== mask"
head -n 1 examples/requests.jsonl | waf-steward mask --stats > reports/masked-line.json
if grep -Eq 'ASP\.NET_SessionId=[a-z0-9]{24}' reports/masked-line.json; then
  echo "session cookie leaked" >&2
  exit 1
fi
echo "quickstart OK; reports in ./reports"

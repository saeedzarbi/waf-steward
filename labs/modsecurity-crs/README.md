# ModSecurity v3 and OWASP CRS validation lab

This lab is a local, disposable environment for validating WAF Steward against
real ModSecurity JSON audit logs. It does not require F5 hardware, commercial
licenses, cloud accounts, or production traffic.

All services bind to localhost. Test data is synthetic. The lab must not be
pointed at external or production systems.

## Components

| Service | Role | Host binding |
|---|---|---|
| `backend` | Deterministic Python application | internal only |
| `waf-blocking` | ModSecurity v3 + OWASP CRS, `SecRuleEngine On` | `127.0.0.1:18080` |
| `waf-detection` | Same image, `DetectionOnly` | `127.0.0.1:18081` |

Pinned images:

- `owasp/modsecurity-crs:4.25.3-nginx-alpine-202612220412-lts@sha256:a382a12313fd81319d83d15450288828a21ef62bfd5247d44a9f9d622a7f1c44`
- Backend base: `python:3.12.16-alpine@sha256:3ed2b2d6f92e4b4fce1ae0ea0e6759f05799626387ec288962e947565ab7d3dc`

The CRS image provides ModSecurity v3 on nginx. CRS 4.25.3 is the current LTS
line used by this lab. The recorded validation run observed ModSecurity
v3.0.19, ModSecurity-nginx v1.0.5, nginx 1.30.9 and CRS 4.25.3.

## Requirements

- Docker Engine with Compose
- Python 3.10+ with this repository installed (`pip install -e .`)

Docker is a development tool. Normal unit tests do not need it.

## Commands

From the repository root:

```bash
# Start
bash labs/modsecurity-crs/scripts/up.sh

# Validate (localhost only)
python labs/modsecurity-crs/scripts/validate.py

# Collect and sanitize audit logs
bash labs/modsecurity-crs/scripts/collect.sh

# Stop and remove containers
bash labs/modsecurity-crs/scripts/down.sh
```

On Windows PowerShell:

```powershell
labs/modsecurity-crs/scripts/up.ps1
python labs/modsecurity-crs/scripts/validate.py
labs/modsecurity-crs/scripts/down.ps1
```

Equivalent Compose commands:

```bash
docker compose -f labs/modsecurity-crs/compose.yaml up -d --build
docker compose -f labs/modsecurity-crs/compose.yaml down --volumes --remove-orphans
```

## What the validation suite checks

`fixtures/cases.json` contains independently labeled requests:

- ordinary legitimate traffic
- JSON, Unicode and rich-text input
- multiple parameters
- backend-generated HTTP 403
- malformed JSON
- representative CRS XSS, SQLi and traversal requests against this lab only
- detection-only versus blocking comparison
- duplicate requests

The runner refuses any target other than localhost. It records expected versus
observed outcomes without rewriting labels.

## Audit logs and privacy

ModSecurity writes JSON serial audit logs inside each WAF container. Collection
copies those files into `runtime/`, which is gitignored. `sanitize_audit.py`
then removes request bodies, response bodies, cookies, authorization headers,
query values and matched values.

Committed fixtures, when present, must come from this sanitizer and be reviewed
by hand. Never commit raw lab logs if they still contain payloads or secrets.

An HTTP 403 is not treated as a WAF block. Confirmed interruption requires
`transaction.is_interrupted`.

## Adding fixtures

1. Add a case to `fixtures/cases.json` with an independent label.
2. Re-run the lab and sanitizer.
3. Keep only synthetic data from this lab.
4. Do not change labels to hide a mismatch.

## Baseline and candidate evolution

```bash
docker compose -f labs/modsecurity-crs/compose.evolution.yaml up -d --build
python labs/modsecurity-crs/scripts/evolve.py
waf-steward replay compare \
  --baseline labs/modsecurity-crs/runtime/evolution/baseline-results.json \
  --candidate labs/modsecurity-crs/runtime/evolution/candidate-results.json \
  --fail-on-regression
```

The default candidate mounts a synthetic after-CRS file that removes selected XSS
rule IDs. Set `CANDIDATE_POLICY=candidate-fixed` for both Compose and
`evolve.py` when evaluating the corrected candidate. Both engines use the same
image digest, CRS version and request corpus.

## go-ftw

The laboratory can run go-ftw `2.8.0` against CRS `v4.25.3` fixtures on
localhost port `18084` in DetectionOnly mode with `CRS_ENABLE_TEST_MARKER=1`:

```bash
mkdir -p labs/modsecurity-crs/runtime/ftw-logs
touch labs/modsecurity-crs/runtime/ftw-logs/error.log
chmod 0755 labs/modsecurity-crs/runtime/ftw-logs
chmod 0644 labs/modsecurity-crs/runtime/ftw-logs/error.log
docker compose -f labs/modsecurity-crs/compose.evolution.yaml --profile ftw up -d --build
python labs/modsecurity-crs/scripts/run_go_ftw.py
```

The go-ftw listener bind-mounts the nginx log directory and runs as root only
for that disposable test container, matching the official CRS test setup. The
runner first confirms that a CRS test marker is written to the live error log
after a `/status/200` request, which is the path go-ftw uses for markers.


The include expression selects representative XSS, SQLi, LFI and RCE fixtures.
This is not full CRS regression coverage. The runner verifies the go-ftw 2.8.0
Linux amd64 archive checksum before execution. Results are written to
`reports/go-ftw-validation.json`.

The go-ftw listener enables `tx.crs_xml_attr_inspect` so the selected official
XML-attribute fixtures can run. Baseline and candidate evolution engines keep
the CRS 4.25.3 LTS default.

The recorded GitHub Actions run
[51425378797](https://github.com/saeedzarbi/waf-steward/actions/runs/51425378797)
executed 164 selected tests: 164 passed, 0 failed, 5007 skipped by the include
filter. See [`reports/go-ftw-subset.md`](reports/go-ftw-subset.md) and
[`reports/evolution-validation.md`](reports/evolution-validation.md).
Skipped tests did not pass. This is not full CRS coverage.

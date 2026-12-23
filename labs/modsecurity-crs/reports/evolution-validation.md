# Baseline and candidate evolution results

Generated from GitHub Actions run
[51425378797](https://github.com/saeedzarbi/waf-steward/actions/runs/51425378797)
on commit `8f65273`.

These numbers come from the isolated laboratory. They are not production
measurements. A configuration change is not described here as a confirmed
vulnerability.

## Environment

- Image: `owasp/modsecurity-crs:4.25.3-nginx-alpine-202612220412-lts@sha256:a382a12313fd81319d83d15450288828a21ef62bfd5247d44a9f9d622a7f1c44`
- Engine: ModSecurity v3.0.19 (Linux)
- CRS: 4.25.3
- Baseline listener: `127.0.0.1:18082`
- Candidate listener: `127.0.0.1:18083`
- Corpus: labeled Phase 2 cases, blocking engine only
- Corpus hash: `7d7a0b9b35f81af6defb5a8dbfe6a9c1b900c850aa7b958a5d0b52f15db9bc19`
- Evidence: ModSecurity interruption and exact `ws_case` correlation

## Scenario A — security regression

- Candidate policy: `candidate-regression`
- Gate: **FAIL**
- Exit code: 1
- Cases compared: 14
- Unchanged: 13
- Newly allowed security cases: 1 (`crs-xss-query`)
- Newly blocked legitimate cases: 0
- Inconclusive: 0

The labeled XSS case changed from `confirmed_waf_block` to `allowed`.

## Scenario B — application compatibility regression

- Candidate policy: `candidate-compat-regression`
- Gate: **FAIL**
- Exit code: 1
- Cases compared: 14
- Unchanged: 12
- Newly allowed security cases: 0
- Newly blocked legitimate cases: 2 (`legit-search`, `duplicate-legit-search`)
- Inconclusive: 0

Both newly blocked cases used the labeled legitimate query `invoice status`.

## Scenario C — corrected candidate

- Candidate policy: `candidate-fixed`
- Gate: **PASS**
- Exit code: 0
- Cases compared: 14
- Unchanged: 14
- Newly allowed security cases: 0
- Newly blocked legitimate cases: 0
- Inconclusive: 0

## Scenario D — incomplete evidence

Covered by deterministic tests. Missing labels, interruption evidence, identity
fields or replay files produce `INCONCLUSIVE` or invalid input, never `PASS`.

Machine-readable gate files from this run are copied to
[`examples/policy-evolution/output/`](../../../examples/policy-evolution/output/).

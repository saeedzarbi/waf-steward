# Phase 2 ModSecurity / CRS validation report

Generated: 2026-12-23T18:46:37+00:00

## Environment

- Image: `owasp/modsecurity-crs:4.25.3-nginx-alpine-202612220412-lts@sha256:a382a12313fd81319d83d15450288828a21ef62bfd5247d44a9f9d622a7f1c44`
- CRS: 4.25.3
- Engine probe: `sh: modsecurity: not found
nginx version: nginx/1.30.9`
- Commands: `['docker compose -f labs/modsecurity-crs/compose.yaml up -d --build', 'python labs/modsecurity-crs/scripts/validate.py']`

## Measured results

- Test transactions sent: 16
- Audit-log ingestion success: True
- Expected versus observed matches: 12 / 12
- Parser failures: 0
- Privacy checks: pass
- Classification metrics: omitted: no independently labeled false-positive set
- Unit tests on the development environment: 216 passed, 1 skipped (Docker lab test skipped without local Docker)
- Coverage: 94%
- GitHub Actions lab workflow: success on commit `b6088b2` before fixture commit

## Cases

| Case | Intent | Expected | Observed | HTTP | Interrupted | Rules |
|---|---|---|---|---|---|---|
| legit-health | legitimate | allow | allowed | 200 |  |  |
| legit-home | legitimate | allow | allowed | 200 | False |  |
| legit-search | legitimate | allow | allowed | 200 | False |  |
| legit-json | legitimate | allow | allowed | 200 | False |  |
| legit-unicode | legitimate | allow | allowed | 200 | False |  |
| legit-richtext | legitimate_rich_text | observe | allowed | 200 | False |  |
| legit-multiparam | legitimate | allow | allowed | 200 | False |  |
| app-http-403 | application_error | allow | application_http_error | 403 | False |  |
| malformed-json | malformed_input | observe | confirmed_waf_block | 400 | True | 200002 |
| crs-xss-query | crs_security_regression | block | confirmed_waf_block | 403 | True | 941100,941110,941160,941390,949110 |
| crs-sqli-query | crs_security_regression | block | confirmed_waf_block | 403 | True | 942100,949110 |
| crs-lfi-query | crs_security_regression | observe | confirmed_waf_block | 403 | True | 930100,930110,930110,930120,932160,949110 |
| crs-multi-match | crs_security_regression | block | confirmed_waf_block | 403 | True | 941100,941110,941160,941390,942100,949110 |
| detect-xss-query | crs_security_regression | detect | detection_only_pass | 200 | False | 941100,941110,941160,941390,949110 |
| duplicate-legit-search | legitimate | allow | allowed | 200 | False |  |

## Failures

- None recorded.

A rule match is not a false positive. HTTP 403 is not treated as a WAF block.
Precision/recall are omitted unless independently labeled false-positive evidence exists.

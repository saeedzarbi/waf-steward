# Baseline and candidate evolution results

Generated from GitHub Actions run
[51418083072](https://github.com/saeedzarbi/waf-steward/actions/runs/51418083072)
on commit `aafa884`.

These numbers come from the isolated laboratory. They are not production
measurements.

## Environment

- Image: `owasp/modsecurity-crs:4.25.3-nginx-alpine-202612220412-lts@sha256:a382a12313fd81319d83d15450288828a21ef62bfd5247d44a9f9d622a7f1c44`
- Baseline listener: `127.0.0.1:18082`
- Candidate listener: `127.0.0.1:18083`
- Corpus: labeled Phase 2 cases, blocking engine only
- Evidence: ModSecurity interruption and transaction correlation

## Synthetic regression candidate

- Candidate policy: `candidate-regression`
- Gate: **FAIL**
- Cases compared: 14
- Unchanged: 13
- Newly allowed security cases: 1 (`crs-xss-query`)
- Newly blocked legitimate cases: 0
- Inconclusive: 0

The labeled XSS case changed from `confirmed_waf_block` to `allowed`. The gate
rejected the candidate.

## Corrected candidate

- Candidate policy: `candidate-fixed`
- Gate: **PASS**
- Cases compared: 14
- Unchanged: 14
- Newly allowed security cases: 0
- Newly blocked legitimate cases: 0
- Inconclusive: 0

A configuration change is not described here as a confirmed vulnerability. The
gate result is limited to the labeled laboratory corpus.

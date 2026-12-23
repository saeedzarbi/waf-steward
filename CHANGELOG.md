# Changelog

## 0.2.0 (2026-12-23)

Alpha release. This version is not a production-readiness claim.

### Policy intelligence and safe policy evolution

- Add a canonical policy snapshot model that keeps F5 and ModSecurity semantics
  distinct and records import completeness.
- Add a read-only ModSecurity/CRS SecLang importer for a documented directive
  subset, with include confinement and explicit unsupported directives.
- Map existing F5 exports into the canonical model without changing F5 CLI
  behaviour.
- Add deterministic policy diff, exception inventory and lifecycle review, and a
  consolidated change-review report.
- Add baseline/candidate laboratory comparison and a CI regression gate that
  rejects labeled security and application-compatibility regressions.
- Document go-ftw 2.8.0 integration against a pinned CRS 4.25.3 fixture subset.

### Pre-release hardening

- Refuse a regression-gate `PASS` when labels, interruption evidence, corpus
  identity, policy hashes or observations are missing or inconsistent.
- Reject duplicate JSON keys in replay results, exception metadata and
  ModSecurity audit logs.
- Mark duplicate SecLang rule IDs and runtime `ctl` actions as incomplete imports.
- Distinguish unobserved rules from rules whose existence is unknown after a
  partial import.
- Correlate laboratory cases by exact `ws_case` values and stop treating missing
  `/healthz` audit evidence as an allow.
- Add a synthetic application-compatibility regression candidate for the lab.
- Pin GitHub Actions to commit SHAs, verify the go-ftw archive checksum, and
  stop uploading raw evolution audit logs.
- Expand the pinned go-ftw subset across XSS, SQLi, LFI and RCE families and
  record the skip breakdown. Skipped tests are not treated as passed.

### Documented limitations

- ModSecurity import is a documented subset, not a full effective-policy engine.
- F5 and CRS semantics are not interchangeable.
- go-ftw coverage is a pinned subset, not the full CRS suite.
- No live F5 device validation is claimed.
- Snapshot hashes identify inputs; they are not a tamper-proof audit chain.

### Included from earlier V2 development

- Add an offline adapter interface, shared policy/rule/exclusion scope types, and an F5
  compatibility adapter without changing the existing default CLI.
- Add experimental ModSecurity v3 / OWASP CRS JSON audit ingestion, grouped match review,
  and explicitly analyst-acknowledged, non-deployable parameter exclusion review records.
- Add a localhost-only Docker lab with ModSecurity v3, OWASP CRS 4.25.3 LTS, a
  synthetic backend, health checks and audit-log collection.
- Validate and update the ModSecurity JSON parser against the libModSecurity v3
  envelope, including `is_interrupted`, producer metadata and real match-variable
  strings.
- Distinguish rule matches, confirmed WAF interruption, detection-only events,
  application HTTP errors and unlabeled cases. HTTP 403 is not treated as a block.

## Earlier development notes — Phase 2 ModSecurity / CRS validation

- Add a localhost-only Docker lab with ModSecurity v3, OWASP CRS 4.25.3 LTS, a
  synthetic backend, health checks and audit-log collection.
- Validate and update the ModSecurity JSON parser against the libModSecurity v3
  envelope, including `is_interrupted`, producer metadata and real match-variable
  strings.
- Distinguish rule matches, confirmed WAF interruption, detection-only events,
  application HTTP errors and unlabeled cases. HTTP 403 is not treated as a block.
- Tighten parameter-level exclusion review so incomplete or ambiguous scopes
  cannot produce proposals, and keep the workflow review-only.
- Add parser, privacy, exclusion and optional lab integration tests, plus a
  separate GitHub Actions lab workflow.
- Document lab operation, supported formats, experimental limits and fixture
  hygiene.
- Record a successful GitHub Actions validation run against ModSecurity v3.0.19
  and OWASP CRS 4.25.3, including sanitized lab fixtures.

## 0.1.0 (2026-12-17)

First version.

- Parsers: ASM JSON policy export; request logs as JSON Lines, JSON, CSV and key=value remote
  logging lines, including violation_details XML.
- Masking: PAN (Luhn), Iranian national ID, IBAN/Sheba, phone numbers, email, JWT,
  Authorization headers, secrets and session cookies; Persian digit normalisation.
- `triage`: false positive scoring with deterministic benign-shape and attack-indicator rules,
  narrow proposals (parameter/URL signature override, isBase64, metachar override, max length),
  proposal validator.
- `audit`: exception debt rules AUD001-AUD012.
- `profile`: inferred application profile, diff with policy (PRF001-004) and OpenAPI (OAS001-004).
- `analyze`, `mask` commands; Markdown and JSON reports; CI exit codes.
- Optional advisor (AI) interface with a no-op implementation.
- Optional GET-only iControl REST client (library only).

### Fixed after checking public F5 samples

- Policy: unwrap export-policy task responses (`result.file`), accept a UTF-8 BOM, and reject XML
  exports, REST policy collections and unrelated JSON instead of reading them as an empty policy.
- Logs: join key=value records that span lines; skip CEF and positional "Remote Server" records
  with a warning; treat `N/A` in any case as empty; decode `%22` in signature names; map the older
  violation name "Illegal meta character in parameter value"; do not use `hostname` (the BIG-IP
  name) as the HTTP Host.
- violation_details: read `<metachar_index>` (decimal character code).
- Regression tests in `tests/test_public_formats.py`; sources listed in `docs/formats.md`.

### Audit noise on F5 default templates

- URL entries that differ only by protocol (the `*` URL for http and https) produce one finding
  instead of two when their settings are the same, e.g. "URL '*' (http/https) is in staging".
- The global wildcard parameter `*` with meta character checks off and nothing else relaxed, as
  F5's Rapid Deployment and Fundamental templates ship it, is one low AUD003 finding marked as
  the template default. If it also has signature overrides, allowed meta characters or signature
  checks off, it is still reported as high.
- The built-in `cookie` header, which has signature checks off in every F5 template because
  cookies are checked as cookie entities, no longer raises AUD005.

### Repository

- Polished README, contributing guide, code of conduct, issue/PR templates, CODEOWNERS,
  Dependabot, pre-commit hooks, and a release workflow for PyPI trusted publishing.

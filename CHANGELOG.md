# Changelog

## 0.1.0 (unreleased)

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

### Repository

- Polished README, contributing guide, code of conduct, issue/PR templates, CODEOWNERS,
  Dependabot, pre-commit hooks, and a release workflow for PyPI trusted publishing.

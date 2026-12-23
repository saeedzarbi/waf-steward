# Release-readiness checklist for a future v0.2.0

This document prepares a later release. The package version remains `0.1.0`
until a release is explicitly approved.

## Verified features

- Existing F5 triage, audit, profile, analyze and mask commands
- Canonical policy snapshots for F5 and a ModSecurity SecLang subset
- Deterministic policy diff
- Exception inventory and lifecycle review
- Laboratory baseline/candidate comparison and regression gate

## Test evidence

Record the latest local unit-test count, coverage and GitHub Actions URLs from
the development branch at release time. Do not copy historical numbers without
re-running the checks.

## Known limitations

- ModSecurity import is a documented subset, not a full effective-policy engine
- F5 and CRS semantics are not interchangeable
- go-ftw coverage is a pinned subset, not the full CRS suite
- Reviewer metadata is not authenticated approval
- Docker is required for live laboratory replay

## Documentation status

README, adapter, format, diff, exception, gate and laboratory documents describe
implemented behaviour and current limits.

## Packaging status

The project still builds a `0.1.0` wheel with no mandatory runtime dependencies.

## Compatibility status

Python 3.10+ remains required. Existing F5 exit codes are unchanged. New
evolution commands add exit code 3 for inconclusive gates.

## Demonstration readiness

Follow `examples/policy-evolution/README.md`. Live replay requires Docker.

## Outstanding release blockers

- Explicit approval to change the package version
- Re-run of all CI and laboratory workflows on the release commit
- Maintainer review of known limitations before any public readiness claim

# Release-readiness checklist for a future v0.2.0

This document prepares a later release. The package version remains `0.1.0`
until a release is explicitly approved.

## Blocking issues

- Package version change still requires explicit maintainer approval
- Laboratory workflows must be re-run on the hardening commit; earlier lab
  numbers are historical
- Public demonstration of scenarios A-C requires those new laboratory results

## Non-blocking limitations

- ModSecurity import is a documented subset, not a full effective-policy engine
- F5 and CRS semantics are not interchangeable
- go-ftw coverage is a pinned subset, not the full CRS suite
- Reviewer metadata is not authenticated approval
- Docker is required for live laboratory replay
- No live F5 device validation is claimed
- Snapshot hashes identify inputs; they are not a tamper-proof audit chain

## Future enhancements

These are not release blockers: Coraza/FortiWeb adapters, live read-only
collection, authenticated change approval, SARIF, full CRS regression coverage.

## Security-critical findings

See [`docs/security-audit.md`](security-audit.md). The gate, include
confinement, duplicate-rule handling and laboratory correlation defects found
in this review were corrected on `v2-development`.

## Verification status

Re-run these checks on the release commit. Do not copy earlier numbers forward
without verification.

Local hardening verification is recorded after the test run in the final
engineering report. Laboratory and go-ftw evidence must come from GitHub
Actions because Docker is unavailable on the Windows development machine.

## Packaging

The project still builds a `0.1.0` wheel with no mandatory runtime dependencies.

## Compatibility

Python 3.10+ remains required. Existing F5 commands keep their previous exit
codes. Policy-evolution commands use exit 3 for `INCONCLUSIVE`. Replay `FAIL`
returns 1 by default.

## Demonstration

Follow [`examples/policy-evolution/README.md`](../examples/policy-evolution/README.md).
Offline commands can run without Docker. Laboratory scenarios require Docker.

## Outstanding release blockers

- Explicit approval to change the package version
- Successful CI and laboratory workflows on the release commit
- Maintainer review of known limitations before any public readiness claim

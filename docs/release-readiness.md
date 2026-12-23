# Release-readiness checklist for a future v0.2.0

This document prepares a later release. The package version remains `0.1.0`
until a release is explicitly approved.

## Verdict

**READY WITH DOCUMENTED LIMITATIONS** for continued public evaluation of
`v2-development`. This is not a production-readiness claim and not approval to
publish `0.2.0`.

## Blocking issues for a tagged v0.2.0 release

- Package version change still requires explicit maintainer approval
- `main` has not been updated; this work remains on `v2-development`

## Non-blocking limitations

- ModSecurity import is a documented subset, not a full effective-policy engine
- F5 and CRS semantics are not interchangeable
- go-ftw coverage is a pinned subset, not the full CRS suite
- Reviewer metadata is not authenticated approval
- Docker is required for live laboratory replay
- No live F5 device validation is claimed
- Snapshot hashes identify inputs; they are not a tamper-proof audit chain
- The go-ftw listener still runs as root so bind-mounted nginx logs remain
  writable, matching the official CRS test setup

## Future enhancements

These are not release blockers: Coraza/FortiWeb adapters, live read-only
collection, authenticated change approval, SARIF, full CRS regression coverage.

## Security-critical findings

See [`docs/security-audit.md`](security-audit.md). Verified gate, import, diff,
exception, privacy and laboratory-correlation defects were corrected on
`v2-development`.

## Verification status

Checked on commit `8f65273` unless noted.

| Check | Result |
|---|---|
| Local pytest | 268 passed, 1 skipped, 94.07% coverage |
| GitHub Actions CI | [51425378918](https://github.com/saeedzarbi/waf-steward/actions/runs/51425378918) success; Python 3.10–3.13 |
| Laboratory workflow | [51425378797](https://github.com/saeedzarbi/waf-steward/actions/runs/51425378797) success |
| Phase 2 lab | 16 transactions, 12/12 labeled expectations, 0 parser failures |
| Evolution scenarios | A FAIL, B FAIL, C PASS |
| go-ftw subset | 164 executed, 164 passed, 0 failed, 5007 skipped by include filter |
| Packaging | `python -m build` and `twine check` succeeded; wheel installs |

Docker is unavailable on the Windows development machine. Laboratory numbers
come from GitHub Actions, not from local Docker.

## Packaging

The project still builds a `0.1.0` wheel with no mandatory runtime dependencies.

## Compatibility

Python 3.10+ remains required. Existing F5 commands keep their previous exit
codes. Policy-evolution commands use exit 3 for `INCONCLUSIVE`. Replay `FAIL`
returns 1 by default.

## Demonstration

Follow [`examples/policy-evolution/README.md`](../examples/policy-evolution/README.md).
Offline commands can run without Docker. Laboratory scenarios require Docker.
Recorded laboratory gate files from run 51425378797 are in
`examples/policy-evolution/output/`.

## Outstanding release blockers

- Explicit approval to change the package version
- Maintainer review of known limitations before any public readiness claim

# Release-readiness checklist for v0.2.0

The maintainer authorized the version change from `0.1.0` to `0.2.0`.
This remains alpha-stage software.

## Verdict

**READY WITH DOCUMENTED LIMITATIONS**

This is not a production-readiness claim.

## Blocking issues

None remaining for the tagged `v0.2.0` release after the authorized version
change, provided CI on the release commit stays green.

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
`v2-development` before this release.

## Verification status

Laboratory evidence reused from GitHub Actions on commit `6055912`:

| Check | Result |
|---|---|
| Local pytest before version bump | 268 passed, 1 skipped, 94.07% coverage |
| GitHub Actions CI | [51426213335](https://github.com/saeedzarbi/waf-steward/actions/runs/51426213335) success; Python 3.10–3.13 |
| Laboratory workflow | [51426213410](https://github.com/saeedzarbi/waf-steward/actions/runs/51426213410) success |
| Phase 2 lab | 16 transactions, 12/12 labeled expectations, 0 parser failures |
| Evolution scenarios | A FAIL, B FAIL, C PASS |
| go-ftw subset | 164 executed, 164 passed, 0 failed, 5007 skipped by include filter |

Docker is unavailable on the Windows development machine. Laboratory numbers
come from GitHub Actions, not from local Docker. Version-bump changes do not
alter laboratory configuration.

## Packaging

The project builds a `0.2.0` wheel with no mandatory runtime dependencies.

## Compatibility

Python 3.10+ remains required. Existing F5 commands keep their previous exit
codes. Policy-evolution commands use exit 3 for `INCONCLUSIVE`. Replay `FAIL`
returns 1 by default.

## Demonstration

Follow [`examples/policy-evolution/README.md`](../examples/policy-evolution/README.md).
Offline commands can run without Docker. Laboratory scenarios require Docker.
Recorded laboratory gate files remain in `examples/policy-evolution/output/`.

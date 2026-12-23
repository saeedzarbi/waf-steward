# Independent security audit notes

This note records verified findings from the pre-release review of
`v2-development`. Historical test counts were re-run locally before changes:
240 passed, 1 skipped, 90% coverage on commit `672832f`.

Findings were reproduced against the code. Speculative issues are omitted.

## Critical

### GATE-001 — Gate could PASS inconsistent or incomplete evidence

- Files: `src/waf_steward/replay.py` (`compare_results`, `gate_decision`)
- Reproduction: compare two result files whose observations are identical but
  unsupported, unlabeled, missing interruption evidence, skipped, or whose
  corpus/engine/CRS identity differs.
- Impact: a policy change could be reported as safe without sufficient evidence.
- Correction: PASS now requires labeled, comparable, unchanged observations with
  matching interruption evidence. Unsupported observations are invalid input.
- Tests: `tests/test_replay_gate.py`
- Status: fixed

### LAB-001 — `legit-health` could be correlated to another transaction

- Files: `labs/modsecurity-crs/scripts/evolve.py`, `validate.py`
- Reproduction: `/healthz` is answered by nginx and often absent from the audit
  log. The previous correlator accepted path `/` for `legit-health`.
- Impact: a case could inherit another case's interruption evidence.
- Correction: correlate only by exact `ws_case`; send the labeled health case to
  an inspected `/health` path; missing audit is `missing_audit`.
- Status: fixed; GitHub Actions run 51425378797 recorded `legit-health` as
  `allowed` with `is_interrupted: false`

## High

### GATE-002 — Security or compatibility regressions without labels were classified as `changed` and could PASS

- Status: fixed; missing labels are INCONCLUSIVE

### GATE-003 — Gate could PASS when corpus, engine or policy identity was absent from both files

- Files: `src/waf_steward/replay.py` (`_identity_gaps`)
- Reproduction: compare two labeled, unchanged result files that omit `corpus_hash`,
  `engine_version`, `crs_version`, `image` and `policy_hash`.
- Impact: a PASS could be issued without evidence that both sides used the same
  corpus and engine, or that each result belonged to a policy snapshot.
- Correction: PASS now requires matching corpus/engine/CRS/image identity and a
  policy hash on both files. Different baseline and candidate policy hashes remain
  allowed.
- Tests: `tests/test_replay_gate.py`
- Status: fixed after the first hardening push; laboratory files already record
  these identity fields.

### IMP-001 — Duplicate rule IDs were imported as complete and last-wins in diff

- Files: `seclang.py`, `diff.py`
- Status: fixed; duplicates mark the import incomplete and the diff incomparable

### IMP-002 — Runtime `ctl` actions were treated as fully imported SecRules

- Status: fixed; recorded as unsupported

### PRIV-001 — Evolution workflow uploaded raw audit logs

- Files: `.github/workflows/lab.yml`
- Impact: CI artifacts contained unsanitized laboratory request URIs
- Status: fixed; artifacts now keep results and sanitized logs

### SUP-001 — go-ftw archive downloaded without checksum verification

- Status: fixed against the published 2.8.0 Linux amd64 digest

## Medium

### EXC-001 — Missing imported rules could be read as absent from the engine

- Status: fixed with EXC009 / EXC013 wording and incomplete-import handling

### DIFF-001 — Diff notes said source order is ignored without stating order risk

- Status: documented; order-equivalent evaluation is not claimed

### LAB-002 — go-ftw log directory used `0777` / `0666`

- Status: replaced with `0755` / `0644` for the root laboratory listener

### CLI-001 — Replay FAIL returned exit 0 unless `--fail-on-regression` was set

- Status: FAIL now returns 1 by default; `--no-fail-on-regression` preserves a
  report-only mode

## Low / informational

- GitHub Actions were pinned to tags rather than commit SHAs. Status: pinned
- Completeness means the observed subset was interpreted, not that the full CRS
  install was imported. Status: documented
- Hashes identify local inputs and do not authenticate a producer. Status:
  documented
- go-ftw coverage remains a selected subset. Status: documented

## Residual limitations

- The SecLang importer is a documented subset, not a full ModSecurity engine
- F5 behaviour was compared offline against `main`; no live F5 device was used
- Laboratory evidence after hardening is taken from GitHub Actions run
  51425378797, not from earlier artifacts
- go-ftw still covers a selected subset; 5007 tests were skipped by the include
  filter and did not pass

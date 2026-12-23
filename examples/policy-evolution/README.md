# Policy evolution demonstration

This demonstration uses implemented CLI commands and synthetic laboratory
policies. It does not contact an operational WAF.

## Offline review (no Docker)

From the repository root, after `pip install -e .`:

```bash
bash examples/policy-evolution/demo.sh
```

Or run the commands individually:

```bash
waf-steward policy inspect --adapter modsecurity --policy examples/modsecurity/baseline --format json
waf-steward policy diff --adapter modsecurity --before examples/modsecurity/baseline --after examples/modsecurity/candidate-regression
waf-steward exceptions inventory --adapter modsecurity --policy examples/modsecurity/candidate-regression
waf-steward exceptions review --adapter modsecurity --policy examples/modsecurity/candidate-regression --as-of 2026-12-23
waf-steward review --adapter modsecurity --before examples/modsecurity/baseline --after examples/modsecurity/candidate-regression --as-of 2026-12-23 --change-id demo-1
```

The consolidated review without replay evidence returns `INCONCLUSIVE` and exit
code 3. Captured offline output is in [`output/`](output/).

## Laboratory comparison (Docker)

Scenario A, security regression:

```bash
docker compose -f labs/modsecurity-crs/compose.evolution.yaml up -d --build
python labs/modsecurity-crs/scripts/evolve.py
waf-steward replay compare \
  --baseline labs/modsecurity-crs/runtime/evolution/baseline-results.json \
  --candidate labs/modsecurity-crs/runtime/evolution/candidate-results.json
```

Expected gate result: `FAIL`. Exit code 1.

Scenario B, application compatibility regression:

```bash
docker compose -f labs/modsecurity-crs/compose.evolution.yaml down --volumes
CANDIDATE_POLICY=candidate-compat-regression docker compose -f labs/modsecurity-crs/compose.evolution.yaml up -d --build
CANDIDATE_POLICY=candidate-compat-regression python labs/modsecurity-crs/scripts/evolve.py
waf-steward replay compare \
  --baseline labs/modsecurity-crs/runtime/evolution/baseline-results.json \
  --candidate labs/modsecurity-crs/runtime/evolution/candidate-results.json
```

Expected gate result: `FAIL`. Exit code 1.

Scenario C, corrected candidate:

```bash
docker compose -f labs/modsecurity-crs/compose.evolution.yaml down --volumes
CANDIDATE_POLICY=candidate-fixed docker compose -f labs/modsecurity-crs/compose.evolution.yaml up -d --build
CANDIDATE_POLICY=candidate-fixed python labs/modsecurity-crs/scripts/evolve.py
waf-steward replay compare \
  --baseline labs/modsecurity-crs/runtime/evolution/baseline-results.json \
  --candidate labs/modsecurity-crs/runtime/evolution/candidate-results.json
```

Expected gate result: `PASS`. Exit code 0.

Scenario D, incomplete evidence, is covered by deterministic tests: missing
replay files or labels produce `INCONCLUSIVE` or invalid input, never `PASS`.

On Windows PowerShell, set `$env:CANDIDATE_POLICY` before starting Compose and
`evolve.py`.

Recorded laboratory results from GitHub Actions run
[51425378797](https://github.com/saeedzarbi/waf-steward/actions/runs/51425378797)
on commit `8f65273`:

| Scenario | Gate | Exit | Observed change |
|---|---|---|---|
| A security regression | FAIL | 1 | `crs-xss-query` newly allowed |
| B compatibility regression | FAIL | 1 | `legit-search` and `duplicate-legit-search` newly blocked |
| C corrected candidate | PASS | 0 | 14/14 unchanged |
| D incomplete evidence | INCONCLUSIVE | 3 | covered by deterministic tests |

Machine-readable files: [`output/gate-security-regression.json`](output/gate-security-regression.json),
[`output/gate-compat-regression.json`](output/gate-compat-regression.json),
[`output/gate-corrected.json`](output/gate-corrected.json).

Laboratory numbers in this directory are updated only from executed runs. Do
not treat expected results as observations.

CI: [51425378918](https://github.com/saeedzarbi/waf-steward/actions/runs/51425378918).

Shut down with:

```bash
docker compose -f labs/modsecurity-crs/compose.evolution.yaml down --volumes --remove-orphans
```

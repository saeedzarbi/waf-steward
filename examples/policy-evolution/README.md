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

Laboratory numbers in this directory are updated only from executed runs. Do
not treat expected results as observations.

Shut down with:

```bash
docker compose -f labs/modsecurity-crs/compose.evolution.yaml down --volumes --remove-orphans
```

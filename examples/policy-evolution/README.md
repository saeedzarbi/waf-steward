# Policy evolution demonstration

This demonstration uses implemented CLI commands and synthetic laboratory
policies. It does not contact an operational WAF.

## Offline review (no Docker)

From the repository root, after `pip install -e .`:

```bash
waf-steward policy inspect --adapter modsecurity --policy examples/modsecurity/baseline --format json
waf-steward policy diff --adapter modsecurity --before examples/modsecurity/baseline --after examples/modsecurity/candidate-regression
waf-steward exceptions inventory --adapter modsecurity --policy examples/modsecurity/candidate-regression
waf-steward exceptions review --adapter modsecurity --policy examples/modsecurity/candidate-regression --as-of 2026-12-23
waf-steward review --adapter modsecurity --before examples/modsecurity/baseline --after examples/modsecurity/candidate-regression --as-of 2026-12-23 --change-id demo-1
```

The consolidated review without replay evidence returns `INCONCLUSIVE`.

## Laboratory comparison (Docker)

```bash
docker compose -f labs/modsecurity-crs/compose.evolution.yaml up -d --build
python labs/modsecurity-crs/scripts/evolve.py
waf-steward replay compare \
  --baseline labs/modsecurity-crs/runtime/evolution/baseline-results.json \
  --candidate labs/modsecurity-crs/runtime/evolution/candidate-results.json \
  --fail-on-regression
```

The default candidate removes selected CRS XSS rule IDs. The gate must reject
that candidate when the labeled XSS case is no longer interrupted.

Corrected candidate:

```bash
docker compose -f labs/modsecurity-crs/compose.evolution.yaml down --volumes
CANDIDATE_POLICY=candidate-fixed docker compose -f labs/modsecurity-crs/compose.evolution.yaml up -d --build
CANDIDATE_POLICY=candidate-fixed python labs/modsecurity-crs/scripts/evolve.py
waf-steward replay compare \
  --baseline labs/modsecurity-crs/runtime/evolution/baseline-results.json \
  --candidate labs/modsecurity-crs/runtime/evolution/candidate-results.json \
  --fail-on-regression
waf-steward review \
  --adapter modsecurity \
  --before labs/modsecurity-crs/policies/baseline \
  --after labs/modsecurity-crs/policies/candidate-fixed \
  --baseline-results labs/modsecurity-crs/runtime/evolution/baseline-results.json \
  --candidate-results labs/modsecurity-crs/runtime/evolution/candidate-results.json \
  --as-of 2026-12-23 \
  --change-id demo-fixed \
  --fail-on-regression
```

On Windows PowerShell, set `$env:CANDIDATE_POLICY="candidate-fixed"` before
starting and evaluating the corrected candidate.

Shut down with:

```bash
docker compose -f labs/modsecurity-crs/compose.evolution.yaml down --volumes --remove-orphans
```

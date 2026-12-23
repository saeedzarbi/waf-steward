# Regression gate

`waf-steward replay compare` reads two laboratory result files and classifies
each case using recorded observations. Confirmed WAF blocking requires engine
interruption evidence when that evidence is available. HTTP status alone is not
treated as a block.

Default gate:

- `PASS` (exit 0): no labeled regression and evidence is sufficient
- `FAIL` (exit 1 with `--fail-on-regression`): a labeled legitimate request
  became newly blocked, or a labeled security case became newly allowed
- `INCONCLUSIVE` (exit 3): critical evidence is missing or incomplete

The gate never deploys a policy.

The recorded laboratory run
[51418083072](https://github.com/saeedzarbi/waf-steward/actions/runs/51418083072)
rejected the synthetic XSS exclusion candidate and passed the corrected
candidate. Details are in
[`labs/modsecurity-crs/reports/evolution-validation.md`](../labs/modsecurity-crs/reports/evolution-validation.md).

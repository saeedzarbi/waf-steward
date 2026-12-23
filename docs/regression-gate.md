# Regression gate

`waf-steward replay compare` reads two laboratory result files and classifies
each case using recorded observations. Confirmed WAF blocking requires engine
interruption evidence. HTTP status alone is not treated as a block.

## Outcomes

| Decision | Default exit | Meaning |
|---|---|---|
| `PASS` | 0 | Every labeled case is comparable, unchanged and supported by interruption evidence |
| `FAIL` | 1 | A labeled allow-case became newly blocked, or a labeled block-case became newly allowed |
| `INCONCLUSIVE` | 3 | Evidence is missing, skipped, inconsistent or otherwise insufficient |
| Invalid input | 2 | The result file is malformed, has duplicate keys or IDs, or contains an unsupported observation |

`--no-fail-on-regression` keeps a `FAIL` decision in the report and returns exit
0. `INCONCLUSIVE` still returns 3.

## PASS is refused when

- baseline or candidate evidence is missing
- the corpus is empty
- test identifiers are duplicated or do not match
- labels differ or required labels are absent
- a required case is skipped
- interruption evidence is missing or conflicts with the observation
- an observation is unsupported
- corpus, engine, CRS or image identity is missing from either result file or
  differs between them
- baseline or candidate policy hash is missing
- a behavioral change cannot be classified as a labeled regression

Missing evidence is not treated as unchanged behaviour.

Hashes identify local inputs. They do not authenticate the producer or make a
local file immutable.

The gate never deploys a policy.

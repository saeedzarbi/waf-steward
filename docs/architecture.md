# Architecture

WAF Steward remains an offline, read-only analysis tool.

1. Adapters ingest vendor files: F5 JSON exports and logs, ModSecurity JSON audit
   logs, and a ModSecurity SecLang subset.
2. Canonical snapshots record observed policy facts without forcing cross-vendor
   equivalence.
3. Diff, exception lifecycle and review reports operate on those snapshots.
4. Laboratory replay compares baseline and candidate outcomes using interruption
   evidence.
5. The regression gate returns pass, fail or inconclusive. It does not deploy
   policy.

Future work such as Coraza, FortiWeb, SARIF or an optional local advisor can add
adapters or report writers without changing this read-only boundary.

# Multi-WAF foundation (development milestone)

WAF Steward is moving toward an adapter architecture while preserving the original F5
commands and report schema. This branch is an experimental development milestone,
not a new published release. All adapters consume local files. There is no deployment
or device write interface.

## Compatibility matrix

| Capability | F5 ASM / Advanced WAF | ModSecurity v3 + OWASP CRS |
|---|---|---|
| Offline event ingestion | Existing JSON, JSONL, CSV, key=value | JSON object, array, JSONL audit transactions |
| Policy import | Existing declarative JSON | Not yet supported |
| Triage | Existing deterministic scoring | Rule matches requiring human review |
| Exclusion proposals | Existing F5 proposal workflow | Structured, review-only parameter scope after explicit analyst acknowledgement |
| Audit / profile / OpenAPI comparison | Existing commands | Not yet supported |
| Live engine validation | Not part of this milestone | Not part of this milestone |

## Quickstart (no WAF or credentials needed)

```sh
waf-steward triage --adapter modsecurity --logs examples/modsecurity-audit.jsonl
waf-steward triage --adapter modsecurity --logs examples/modsecurity-audit.jsonl --format json
```

The example is synthetic; it illustrates input structure rather than demonstrating a
genuine false positive. The default `--adapter f5` keeps existing CLI invocations
working. The ModSecurity adapter reports matches regardless of HTTP response status
or the F5-specific `--include-alerted` flag. The usual `--min-count`, `--top`,
`--format`, `--output` and `--fail-on` options remain available.

The report lists a stable case identifier and, if recognizable, the observed rule ID,
CRS version, host, HTTP method, exact path and single named argument. After independently
confirming a false positive with the application owner, an analyst may re-run triage with
`--reviewed-case CASE_ID` (repeatable), using the actual case ID returned by the first
run. The result is a structured review record, **not an executable SecLang rule**.
It remains unvalidated until a separate change process verifies the installed ruleset,
the exact application/virtual host, effective rule target, and regression results.
The flag records an operator assertion; it does not authenticate or verify the reviewer.

## Input boundaries

The initial parser targets libModSecurity v3's JSON audit envelope. In particular it uses
`transaction.request.method`, `uri`, the single Host header, and
`transaction.messages[].details.{ruleId,ver,match}`. It only recognizes a conservative,
named argument subset of the match-variable representation. The CRS version and rule ID
are observed claims, not a trusted inventory. Ambiguous targets, missing version/host,
non-concrete paths and unsupported rule classes cannot yield an exclusion review record.
Malformed nonempty files fail with an input error; native multipart audit logs and
v2-specific formats are not supported. An HTTP 403 alone proves neither a WAF block nor
an attack. No heuristic FP probability is assigned.

Request bodies, query values, matched values, client IPs, and transaction IDs are not
retained in normalized ModSecurity records. The existing reporting masker is still
applied. Endpoint and parameter names are potentially sensitive; review reports before
sharing. Input files are currently read in memory; do not ingest very large files without
resource limits.

References for the development implementation:
- [libModSecurity v3 JSON serialization](https://github.com/owasp-modsecurity/ModSecurity/blob/v3/master/src/transaction.cc)
- [OWASP CRS tuning and false positives](https://coreruleset.org/docs/2-how-crs-works/2-3-false-positives-and-tuning/)

## Adapter contract

- `adapters/base.py`: BaseWAFAdapter, PolicySnapshot, RuleRef, ExclusionScope.
  Common request, violation, finding and proposal types remain in `models.py`.
- `adapters/f5.py`: delegates to the existing parser and triage implementation.
  The original policy type stays native to the F5 adapter.
- `adapters/modsecurity.py`: normalizes JSON audit transactions and creates review
  findings without guessing whether a match was benign.
- `adapters/__init__.py`: explicit built-in registry.

To add a new engine, implement the interface, register it, define supported formats,
test malformed inputs and privacy boundaries, and add compatibility tests. Do not route
a new engine's events through F5-specific exception constructors.

## Next milestones

Validate against real, authorized ModSecurity+CRS staging logs across connectors and
versions; pin source fixtures where licenses permit; add policy/rule inventory and
effective target validation; strengthen the legacy F5 proposal validator; introduce
reproducible regression testing before any deployable rule generation; then evaluate
Coraza and FortiWeb. No deployment support or stable cross-vendor schema is claimed yet.

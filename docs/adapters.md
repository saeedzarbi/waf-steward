# Multi-WAF adapters

WAF Steward uses an adapter architecture while preserving the original F5
commands and report schema. All adapters consume local files. There is no
deployment or device write interface.

The ModSecurity adapter is experimental. Phase 2 validates it against a local
Docker lab running ModSecurity v3 and OWASP CRS. See
[`labs/modsecurity-crs/README.md`](../labs/modsecurity-crs/README.md).

## Compatibility matrix

| Capability | F5 ASM / Advanced WAF | ModSecurity v3 + OWASP CRS |
|---|---|---|
| Offline event ingestion | Existing JSON, JSONL, CSV, key=value | JSON object, array, JSONL audit transactions |
| Policy import | Existing declarative JSON | Documented SecLang subset, read-only |
| Triage | Existing deterministic scoring | Rule matches requiring human review |
| Exclusion proposals | Existing F5 proposal workflow | Structured, review-only parameter scope after explicit analyst acknowledgement |
| Audit / profile / OpenAPI comparison | Existing commands | Not supported |
| Live engine validation | Not part of this milestone | Local Docker lab only |

## Quickstart (no WAF or credentials needed)

```sh
waf-steward triage --adapter modsecurity --logs examples/modsecurity-audit.jsonl
waf-steward triage --adapter modsecurity --logs examples/modsecurity-audit.jsonl --format json
```

The example is synthetic. After the lab has been run, sanitized lab logs may
also be ingested if they are present under `labs/modsecurity-crs/fixtures/`.

The default `--adapter f5` keeps existing CLI invocations working. The
ModSecurity adapter reports matches regardless of HTTP response status or the
F5-specific `--include-alerted` flag. `--min-count`, `--top`, `--format`,
`--output` and `--fail-on` remain available.

The report lists a stable case identifier and, if recognizable, the observed
rule ID, CRS version, host, HTTP method, exact path and single named argument.
After independently confirming a false positive with the application owner, an
analyst may re-run triage with `--reviewed-case CASE_ID` (repeatable). The
result is a structured review record, **not an executable SecLang rule**.
The flag records an operator assertion; it does not authenticate the reviewer.

A review record is produced only when all of the following are present and
unambiguous:

- one CRS rule ID in the application range 910000-948999
- one identified CRS version
- one named parameter
- argument collection `ARGS`, `ARGS_GET` or `ARGS_POST`
- one concrete path, HTTP method and host

Wildcards, header/cookie/URI targets, setup rules and blocking-evaluation rules
are rejected.

## Observed outcomes

The adapter distinguishes:

| Observation | Meaning |
|---|---|
| Rule match | A message was present in the audit transaction |
| Confirmed WAF interruption | `transaction.is_interrupted` is true |
| Detection-only match | Engine is DetectionOnly and the request was not interrupted |
| Application HTTP error | Response status from the application, including 403, without interruption |
| Analyst-confirmed false positive | Not inferred; requires independent review |
| Uncertain | Missing interruption flag, host, version or target |

A rule match alone never establishes a false positive. Heuristic scores are not
reported. Cases remain `needs_review` unless an analyst acknowledges them.

## Input boundaries

The parser targets libModSecurity v3 JSON audit logs. It reads:

- `transaction.request.method`, `uri`, `hostname` and Host header
- `transaction.is_interrupted`
- `transaction.response.http_code` as an observation only
- `transaction.producer.secrules_engine` and `components`
- `transaction.messages[].details.{ruleId,ver,match}`

It recognizes a conservative named-argument subset of the match-variable
representation used by libModSecurity v3, including the backtick form
`` against variable `ARGS:name` ``.

CRS version and rule ID are observed claims, not a trusted inventory. If the
rule `ver` field is missing, a single producer component `OWASP_CRS/x.y.z` may
be used. Conflicting or unrecognized versions are not invented. The official
CRS image used by the lab emitted `OWASP_CRS/4.25.3"` with a trailing quote in
`producer.components`; the parser strips that quote.

Some libinjection messages, including rules 941100 and 942100, do not include
an `against variable` clause. Those matches keep the rule ID and CRS version,
but they do not yield a named parameter or an exclusion review record.

Malformed nonempty files fail with an input error. Native multipart audit logs
and ModSecurity v2 formats are not supported. Files larger than 8 MiB, JSONL
records larger than 1 MiB, and logs with more than 10,000 transactions are
rejected.

Request bodies, query values, matched values, client IPs, cookies,
authorization headers and transaction IDs are not retained in normalized
records. Reports still pass through the existing masker. Endpoint and
parameter names can be sensitive; review reports before sharing.

References:

- [libModSecurity v3 JSON serialization](https://github.com/owasp-modsecurity/ModSecurity/blob/v3/master/src/transaction.cc)
- [OWASP CRS tuning and false positives](https://coreruleset.org/docs/2-how-crs-works/2-3-false-positives-and-tuning/)
- [Official CRS container images](https://github.com/coreruleset/modsecurity-crs-docker)

## Adapter contract

- `adapters/base.py`: BaseWAFAdapter, PolicySnapshot, RuleRef, ExclusionScope.
- `adapters/f5.py`: delegates to the existing parser and triage implementation.
- `adapters/modsecurity.py`: normalizes JSON audit transactions and creates
  review findings without guessing whether a match was benign.
- `adapters/__init__.py`: explicit built-in registry.

To add a new engine, implement the interface, register it, define supported
formats, test malformed inputs and privacy boundaries, and add compatibility
tests. Do not route a new engine's events through F5-specific exception
constructors. Coraza and FortiWeb adapters are future work.

F5 signature IDs are not CRS rule IDs. Canonical snapshots keep vendor identity
and do not claim that an F5 signature override is equivalent to
`SecRuleRemoveById`.

## What remains experimental

- Full effective-policy evaluation of every ModSecurity directive
- Deployable exclusion generation
- Cross-vendor scoring
- Automatic false-positive classification

No deployment support or stable cross-vendor schema is claimed.

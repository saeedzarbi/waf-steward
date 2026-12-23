<div align="center">

# waf-steward

**Treat WAF Policy Like Code.**

WAF Steward helps security teams understand, review, and validate WAF policy
changes before they become operational risks. It is an offline analysis tool,
not a WAF engine.

[![CI](https://github.com/saeedzarbi/waf-steward/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/saeedzarbi/waf-steward/actions/workflows/ci.yml)
[![Python](https://img.shields.io/badge/python-3.10%20%7C%203.11%20%7C%203.12%20%7C%203.13-blue)](https://github.com/saeedzarbi/waf-steward/blob/main/pyproject.toml)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE)
[![Status](https://img.shields.io/badge/status-alpha-orange)](CHANGELOG.md)
[![Dependencies](https://img.shields.io/badge/runtime%20dependencies-0-brightgreen)](pyproject.toml)

</div>

---

WAF Steward is for application security engineers and DevSecOps teams who need
evidence before a WAF policy change. F5 ASM / Advanced WAF analysis is the
original workflow. ModSecurity v3 and OWASP CRS support was added after
community request and is experimentally validated in a local laboratory.

On the current development branch the tool can inspect a policy snapshot,
compare two snapshots, review exception metadata, and apply a regression gate
to labeled laboratory results. It never changes a WAF.

The original F5 workflow reads an exported ASM policy and request logs, then tells you:

- which blocked requests are probably **false positives**, with evidence and the **narrowest**
  exception that would fix each one;
- where the policy has accumulated **exception debt**: broad wildcards, globally disabled
  signatures, trusted IP ranges, exceptions nobody can explain or that no traffic uses;
- what each application **actually looks like** (endpoints, parameters, value types) when there
  is no OpenAPI spec, and where that differs from the policy and from any spec you do have.

It never changes the device. It proposes; people review, test on staging and apply.

> **Status:** alpha (package version remains 0.1.0). Offline analysis of exported
> files. Rules and report formats may still change between minor versions.

## Why

Running a WAF in front of legacy and modern applications in a regulated organisation (a bank, a
payment processor, a government service) tends to fail in three predictable ways:

1. **False positives.** The knowledge needed to tune the policy (which URLs exist, which
   parameter carries a ViewState, rich text, base64 or JSON) sits with development teams and
   reaches the WAF team manually, incompletely and late. Users get blocked; payments fail.
2. **Exception debt.** Each false positive gets "fixed" with an exception. After a few years the
   policy is full of wildcard URLs, disabled signatures and trusted ranges with no owner or
   reason. Every one of them is a quiet false negative.
3. **Risky changes.** One wrong block on a payment flow is an incident, so every change needs
   evidence, a test and an approval. That slows everything down.

waf-steward makes the first two visible and cheap to act on, and produces the evidence the third
needs.

## Capability matrix

| Capability | F5 | ModSecurity / CRS | Status |
|---|---|---|---|
| Offline log analysis | Yes | JSON audit ingestion | Implemented |
| Policy inspection | Declarative JSON export | Documented SecLang subset | Implemented; CRS import is partial by design |
| Policy diff | Canonical F5 snapshot | Canonical ModSecurity snapshot | Implemented |
| Exception lifecycle | Inventory and review | Inventory and review | Implemented |
| Laboratory replay | No live F5 device claim | Local Docker lab | Experimentally validated in CI |
| Regression gate | Uses supplied result files | Uses supplied result files | Implemented |
| Live read-only collection | Library only, not CLI | Not supported | Planned |
| Change approval / deploy | Out of scope | Out of scope | Planned |

F5 and ModSecurity do not have equivalent feature coverage.

## Features

| | Feature | What you get |
|---|---|---|
| 🔎 | **False positive triage** | Blocked requests grouped by violation, signature, URL and parameter; ranked by a deterministic score; verdicts `likely_false_positive`, `needs_review`, `likely_true_positive` |
| 🎯 | **Narrow proposals** | Declarative-policy fragments scoped to one signature on one parameter and one URL; base64 decoding instead of disabling checks; each proposal carries a reason, owner placeholder and review date |
| 🧾 | **Exception debt audit** | Rules AUD001-AUD012: global signature disables, wildcard exceptions, all checks off, undocumented or unused exceptions, broad trusted IPs, non-blocking critical violations, leftover staging |
| 🗺️ | **Inferred application profile** | Endpoints, parameters, value types and lengths learned from traffic, for legacy apps without OpenAPI; types and lengths only, never values |
| 🔀 | **Policy / OpenAPI diff** | Endpoints and parameters in traffic or spec but not modelled in the policy, undocumented endpoints, stale policy URLs |
| 🛡️ | **Masking** | Card numbers (Luhn), Iranian national IDs, IBAN/Sheba, phones, emails, JWTs, tokens and session cookies are masked before anything is written |
| 📄 | **Reports for people and CI** | Markdown and JSON reports; stable exit codes with `--fail-on` |
| 🤖 | **Optional AI layer** | A clean advisor interface, a no-op default; the tool is fully useful without a model |

## Sample output

From the synthetic fixtures in [`examples/`](examples/):

```text
$ waf-steward triage --policy examples/policy.json --logs examples/requests.jsonl --top 5

| # | Severity | Rule                         | Score | Title                                                                        |
|---|----------|------------------------------|-------|------------------------------------------------------------------------------|
| 1 | medium   | triage/likely_false_positive | 98    | VIOL_ATTACK_SIGNATURE sig 200001088 on POST /Transfer.aspx param '__VIEWSTATE' |
| 2 | medium   | triage/likely_false_positive | 97    | VIOL_ATTACK_SIGNATURE sig 200000098 on POST /support/ticket param 'body'       |
| 3 | medium   | triage/likely_false_positive | 97    | VIOL_ATTACK_SIGNATURE sig 200003041 on POST /api/v1/payments param 'metadata'  |
| 4 | medium   | triage/likely_false_positive | 96    | VIOL_PARAMETER_VALUE_METACHAR on GET /Search.aspx param 'q'                    |
| 5 | medium   | triage/likely_false_positive | 82    | VIOL_PARAMETER_VALUE_LENGTH on POST /Transfer.aspx param 'description'         |
```

<details>
<summary>One finding with its evidence and proposal</summary>

```markdown
### FP-1b9eac3f: VIOL_ATTACK_SIGNATURE sig 200003041 on POST /api/v1/payments param 'metadata'

- Severity: **medium**, rule: triage/likely_false_positive, score: 96.7
- Blocked values match known benign shapes and show no attack indicators; 32 distinct clients affected.
- Evidence: 35 requests, 32 clients, window 2026-12-01 09:55:19 .. 2026-12-08 04:47:28
- Support IDs: 700000000000057390, 700000000000066509, 700000000000064886, ...
- verdict=likely_false_positive; benign_tags={'base64': 35}; attack={}
- policy parameter entry: * (wildcard, global)
- Samples (masked):
  - POST /api/v1/payments  [metadata=cmVmPTc3NTQ3NjkzMSZjaGFubmVsPW1vYmlsZSZ2PTMuNw==]
- Proposal (parameter_base64_decoding, validated): Mark parameter 'metadata' on POST /api/v1/payments
  as base64 so ASM decodes it and keeps inspecting the decoded value (no check is disabled)
```

```json
{
  "parameters": [
    {
      "name": "metadata",
      "type": "explicit",
      "level": "url",
      "url": { "name": "/api/v1/payments", "method": "POST", "protocol": "https", "type": "explicit" },
      "isBase64": true,
      "description": "waf-steward FP-1b9eac3f: value is base64; decode before signature inspection instead of disabling checks. owner: TBD; review-by: 2027-03-17"
    }
  ]
}
```

</details>

The SQL injection, XSS and path traversal attempts in the same logs are classified as
`likely_true_positive` and get no proposal.

## Design principles

- **Deterministic code first.** Parsing, grouping, classification (ViewState, base64, JSON,
  rich-text HTML, Persian text, attack indicators), scoring, auditing and proposal building are
  plain, tested rules. The tool is fully useful with no model.
- **AI is optional and boxed in.** v0.1 ships only an interface (`waf_steward.ai.Advisor`) and a
  no-op implementation. An advisor only sees masked data, may only return a structured opinion
  from a fixed vocabulary, and anything it proposes goes through the same validator as rule-built
  proposals. It annotates findings; it never changes a verdict or the device.
- **Narrow proposals only.** A proposal targets one signature or violation, on one parameter, on
  one URL and method. Policy-wide changes (disabling a signature globally, signature sets,
  blocking settings, IP exceptions) are rejected by the validator.
- **Evidence everywhere.** Every finding carries counts, distinct clients, the time window,
  ASM support IDs and masked sample requests.
- **Read-only, on-prem, no telemetry.** No network calls at runtime. The optional iControl client
  is a library, GET-only, and not wired to the CLI in v0.1. Zero runtime dependencies.

## Architecture

See [docs/architecture.md](docs/architecture.md) for the implemented V2 path:
adapters, canonical snapshots, diff, exception lifecycle, laboratory replay and
the regression gate. The original F5 modules remain in place.

## Install

From PyPI (once v0.1.0 is published):

```bash
pip install waf-steward     # alpha release; add "waf-steward[yaml]" to read OpenAPI specs in YAML
waf-steward --version
```

From source:

```bash
git clone https://github.com/saeedzarbi/waf-steward.git
cd waf-steward
python -m venv .venv && . .venv/bin/activate
pip install -e .            # add ".[yaml]" to read OpenAPI specs in YAML
waf-steward --version
```

Python 3.10+. No runtime dependencies.

## Quickstart

A new user can inspect a synthetic ModSecurity snapshot without Docker:

```bash
pip install -e .
waf-steward policy inspect --adapter modsecurity --policy examples/modsecurity/baseline --format json
waf-steward policy diff --adapter modsecurity --before examples/modsecurity/baseline --after examples/modsecurity/candidate-regression
```

The original F5 fixtures remain in [`examples/`](examples/).

The `examples/` folder holds a synthetic policy, 441 synthetic requests in three log formats and a
partial OpenAPI spec for a fictional bank portal. Nothing in it is real data.

```bash
# 1. Exception debt in the policy (logs are optional and enable the "unused exception" check)
waf-steward audit --policy examples/policy.json --logs examples/requests.jsonl

# 2. False positive candidates, top 5, with narrow proposals
waf-steward triage --policy examples/policy.json --logs examples/requests.jsonl --top 5

# 3. Inferred application profile, diffed against the policy and the OpenAPI spec
waf-steward profile --logs examples/requests.jsonl --policy examples/policy.json \
  --openapi examples/openapi.json

# 4. Everything at once as JSON, failing the build on high-severity findings
waf-steward analyze --policy examples/policy.json --logs examples/requests.jsonl \
  --openapi examples/openapi.json --format json -o report.json --fail-on high
echo $?   # 1: the fixture policy has high-severity exception debt

# 5. Mask any file before sharing it
head -n 1 examples/requests.jsonl | waf-steward mask --stats
```

`scripts/quickstart.sh` runs the same commands and is executed in CI.

## Policy comparison and regression review (development branch)

Treat WAF policy like code: import a snapshot, compare it with a candidate, review
exception metadata, and require staging evidence before considering a change.

```bash
waf-steward policy inspect --adapter modsecurity --policy examples/modsecurity/baseline --format json
waf-steward policy diff --adapter modsecurity --before examples/modsecurity/baseline --after examples/modsecurity/candidate-regression
waf-steward exceptions review --adapter f5 --policy examples/policy.json --as-of 2026-12-23
```

A policy change alone is not a confirmed vulnerability. The regression gate fails
when a labeled legitimate request becomes newly blocked or a labeled security case
becomes newly allowed. Missing evidence is inconclusive. See
[`examples/policy-evolution/README.md`](examples/policy-evolution/README.md).
Live laboratory replay and the pinned go-ftw subset require Docker and are
validated in GitHub Actions.

## Experimental multi-WAF support (development branch)

The V2 foundation adds a built-in adapter interface while retaining the existing F5
CLI. A ModSecurity v3 / OWASP CRS JSON audit-log reader is available:

```bash
waf-steward triage --adapter modsecurity --logs examples/modsecurity-audit.jsonl
```

It reports rule matches for analyst review, not confirmed false positives. A confirmed
case can be marked for a structured parameter-level exclusion review; no executable
configuration is emitted or applied. See [adapter guide](docs/adapters.md) for limits,
the review workflow and supported formats.

### Local ModSecurity / CRS validation lab

Phase 2 adds a reproducible Docker lab for real audit-log validation:

```bash
bash labs/modsecurity-crs/scripts/up.sh
python labs/modsecurity-crs/scripts/validate.py
bash labs/modsecurity-crs/scripts/down.sh
```

The lab binds to localhost, uses synthetic data, and does not need F5 hardware or
cloud services. Details: [`labs/modsecurity-crs/README.md`](labs/modsecurity-crs/README.md).
Docker is optional for unit tests.

## Commands

| Command | Input | What it does |
|---|---|---|
| `audit` | `--policy` [`--logs`] | Exception debt rules AUD001-AUD012 |
| `triage` | `--logs` [`--policy`] | Groups blocked requests, scores false positive likelihood, proposes narrow fixes |
| `profile` | `--logs` [`--policy`] [`--openapi`] | Inferred endpoints/parameters/types; PRF and OAS diff rules |
| `analyze` | `--policy --logs` [`--openapi`] | All of the above in one report |
| `mask` | file or stdin | Masks sensitive data |
| `policy inspect` | `--adapter --policy` | Import a canonical policy snapshot |
| `policy diff` | `--adapter --before --after` | Deterministic policy comparison |
| `exceptions inventory` | `--adapter --policy` | List native exceptions |
| `exceptions review` | `--adapter --policy --as-of` | Lifecycle findings from sidecar metadata |
| `replay compare` | `--baseline --candidate` | Compare laboratory outcomes and apply the regression gate |
| `review` | `--adapter --before --after` | Consolidated policy-change review |

Common options: `--format markdown|json`, `-o FILE`, `--fail-on none|info|low|medium|high`,
`--log-format auto|jsonl|json|csv|kv`. Triage: `--include-alerted`, `--min-count`, `--top`.

Exit codes: `0` OK, `1` a finding at or above `--fail-on` or a regression-gate
`FAIL`, `2` usage or input error, `3` regression-gate `INCONCLUSIVE` on the
policy-evolution commands. Existing F5 commands keep their previous exit codes.
Replay `FAIL` returns 1 by default; `--no-fail-on-regression` reports the
decision without failing the process.

### Rules

| ID | Meaning |
|---|---|
| AUD001 | Signature disabled for the whole policy |
| AUD002 | Wildcard URL with signature exceptions or checks off |
| AUD003 | Wildcard parameter with exceptions |
| AUD004 | All signature checks off on a URL / parameter / header |
| AUD005 | Exception without a description (no reason/owner) |
| AUD006 | Exception that saw no traffic in the supplied logs |
| AUD007 | IP exception (never block / trusted / ignore anomalies), graded by prefix size |
| AUD008 | Critical violation not blocking in a blocking policy |
| AUD009 | Signature set not blocking |
| AUD010 | Policy in transparent mode |
| AUD011 | Dangerous meta characters allowed on a parameter |
| AUD012 | Entity left in staging |
| PRF001-004 | Traffic vs policy: unmodelled endpoints/parameters, risky value shapes, stale URLs |
| OAS001-004 | OpenAPI vs policy/traffic: missing entries, undocumented (shadow) endpoints, stale URLs |

Triage verdicts: `likely_false_positive` (benign shapes, no attack indicators, broad client base),
`needs_review` (rules undecided; offered to the optional advisor), `likely_true_positive`
(attack indicators found, including inside URL- or base64-encoded values).

## Inputs and supported formats

See [docs/formats.md](docs/formats.md) for details and assumptions.

| Input | Supported |
|---|---|
| Policy | JSON policy export (declarative format, BIG-IP 15.1+); not the XML or `.plc` export |
| Logs | ASM remote-logging fields as JSON lines, JSON arrays, CSV, or key=value lines (e.g. Splunk storage format); `violation_details` XML |
| Spec | OpenAPI 3.x / Swagger 2.0 in JSON (YAML with `waf-steward[yaml]`) |

For the profile and the "unused exception" check, logs should include passed requests (a logging
profile set to log all requests, or a transparent policy). With violation-only logs the tool says
so and downgrades those findings.

## Security posture

- **Masking before output.** Card numbers (Luhn-checked), Iranian national IDs (check digit),
  IBAN / Sheba (mod-97), Iranian mobile and E.164 numbers, emails, JWTs, Authorization headers,
  passwords / OTPs / tokens and session cookies (JSESSIONID, ASP.NET_SessionId, PHPSESSID, F5
  TS cookies) are masked before anything is printed, written or passed to an advisor. Persian
  and Arabic-Indic digits are normalised first. Reports are masked a second time as a whole.
- **No raw values in profiles.** The inferred profile stores types and lengths, never values.
- **Untrusted input.** Log XML with DTDs or entities is refused; parsers ignore malformed
  entries instead of crashing.
- **Read-only.** No write operations toward any device exist in the codebase.
- Raw values exist only in memory while the rules classify them.

Found a security issue? Please use [private vulnerability reporting](SECURITY.md) instead of a
public issue.

## Current limits and roadmap

Implemented on the development branch: canonical snapshots, a ModSecurity
SecLang subset importer, policy diff, exception lifecycle review, laboratory
baseline/candidate comparison, and a regression gate.

Still planned, and not claimed as complete:

- **Optional LLM triage layer:** a local-model advisor (no cloud) for `needs_review` cases,
  behind the existing interface and validator.
- **Change requests with an audit log:** turn validated proposals into change requests with
  approver, evidence bundle, rollback plan and a tamper-evident history.
- **Live read-only collection:** policy and event retrieval over iControl REST.
- **More adapters:** BIG-IP Next / NGINX App Protect, Coraza and FortiWeb.
- Policy Health Score and SARIF reporting.
- Full CRS regression coverage and production change approval.

## Contributing

Contributions are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md) for the development setup and
guidelines, and please follow the [Code of Conduct](CODE_OF_CONDUCT.md). **Never attach real logs
or policies to issues**; mask them first with `waf-steward mask` and review by hand.

## Development

```bash
pip install -e ".[dev]"
pre-commit install                    # optional
ruff check src tests examples && ruff format --check src tests examples
pytest --cov=waf_steward
python examples/generate_fixtures.py  # regenerate fixtures (deterministic)
```

## License

Apache-2.0. See [LICENSE](LICENSE).

F5, BIG-IP and Advanced WAF are trademarks of F5, Inc. This project is not affiliated with F5.

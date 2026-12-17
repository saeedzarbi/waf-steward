# waf-steward

Deterministic-first, read-only analysis for **F5 BIG-IP ASM / Advanced WAF** in sensitive
organisations (banks, payment providers, government services).

waf-steward reads an exported ASM policy and request logs, then tells you:

- which blocked requests are probably **false positives**, with evidence and the **narrowest**
  exception that would fix each one;
- where the policy has accumulated **exception debt**: broad wildcards, globally disabled
  signatures, trusted IP ranges, exceptions nobody can explain or that no traffic uses;
- what the application **actually looks like** (endpoints, parameters, value types) when there
  is no OpenAPI, and where that differs from the policy and from any spec you do have.

It never changes the device. It proposes; people review, test on staging and apply.

> Status: v0.1 (alpha). Offline analysis of exported files. See the [roadmap](#roadmap).

## Why

Running a WAF in front of legacy and modern apps in a regulated organisation tends to fail in
three predictable ways:

1. **False positives.** The knowledge needed to tune the policy (which URLs exist, which
   parameter carries a ViewState, rich text, base64 or JSON) sits with development teams and
   reaches the WAF team manually, incompletely and late. Users get blocked; payments fail.
2. **Exception debt.** Each false positive gets "fixed" with an exception. After a few years
   the policy is full of wildcard URLs, disabled signatures and trusted ranges with no owner or
   reason. Every one of them is a quiet false negative.
3. **Risky changes.** One wrong block on a payment flow is an incident, so every change needs
   evidence, a test and an approval, and that slows everything down.

waf-steward makes the first two visible and cheap to act on, and produces the evidence the third
needs.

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
  blocking settings, IP exceptions) are rejected by the validator. Every proposal carries a
  description with the finding ID, reason, owner placeholder and review date, so it does not
  become tomorrow's exception debt.
- **Evidence everywhere.** Every finding carries counts, distinct clients, the time window,
  ASM support IDs and masked sample requests.
- **Read-only, on-prem, no telemetry.** No network calls (the optional iControl client is a
  library, GET-only, and not wired to the CLI in v0.1). Zero runtime dependencies.

## Security posture

- **Masking before output.** Card numbers (Luhn-checked), Iranian national IDs (check digit),
  IBAN / Sheba (mod-97), Iranian mobile and E.164 numbers, emails, JWTs, Authorization headers,
  passwords / OTPs / tokens and session cookies (JSESSIONID, ASP.NET_SessionId, PHPSESSID, F5
  TS cookies) are masked before anything is printed, written or passed to an advisor. Persian
  and Arabic-Indic digits are normalised first. Reports are masked a second time as a whole.
- **No raw values in profiles.** The inferred profile stores types and lengths, never values.
- **Untrusted input.** Log XML with DTDs or entities is refused; parsers ignore malformed
  entries instead of crashing.
- Raw values exist only in memory while the rules classify them.

## Install

```bash
python -m venv .venv && . .venv/bin/activate
pip install -e .            # from a checkout (PyPI package: waf-steward, once published)
pip install -e ".[yaml]"    # optional: read OpenAPI specs in YAML
```

Python 3.10+. No runtime dependencies.

## Quickstart (synthetic fixtures)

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

Excerpt of the triage output:

```text
| # | Severity | Rule                         | Score | Title                                                                        |
| 1 | medium   | triage/likely_false_positive | 98    | VIOL_ATTACK_SIGNATURE sig 200001088 on POST /Transfer.aspx param '__VIEWSTATE' |
| 2 | medium   | triage/likely_false_positive | 97    | VIOL_ATTACK_SIGNATURE sig 200000098 on POST /support/ticket param 'body'       |
| 3 | medium   | triage/likely_false_positive | 97    | VIOL_ATTACK_SIGNATURE sig 200003041 on POST /api/v1/payments param 'metadata'  |
| 4 | medium   | triage/likely_false_positive | 96    | VIOL_PARAMETER_VALUE_METACHAR on GET /Search.aspx param 'q'                    |
| 5 | medium   | triage/likely_false_positive | 82    | VIOL_PARAMETER_VALUE_LENGTH on POST /Transfer.aspx param 'description'         |
```

Each finding then lists evidence and a proposal in F5's declarative policy format, for example
for the base64 field (decode instead of disabling anything):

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

The SQL injection, XSS and path traversal attempts in the same logs are classified as
`likely_true_positive` and get no proposal.

## Commands

| Command | Input | What it does |
|---|---|---|
| `audit` | `--policy` [`--logs`] | Exception debt rules AUD001-AUD012 |
| `triage` | `--logs` [`--policy`] | Groups blocked requests, scores false positive likelihood, proposes narrow fixes |
| `profile` | `--logs` [`--policy`] [`--openapi`] | Inferred endpoints/parameters/types; PRF and OAS diff rules |
| `analyze` | `--policy --logs` [`--openapi`] | All of the above in one report |
| `mask` | file or stdin | Masks sensitive data |

Common options: `--format markdown|json`, `-o FILE`, `--fail-on none|info|low|medium|high`,
`--log-format auto|jsonl|json|csv|kv`. Triage: `--include-alerted`, `--min-count`, `--top`.

Exit codes: `0` OK, `1` a finding at or above `--fail-on`, `2` usage or input error.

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

## Inputs and assumptions

See [docs/formats.md](docs/formats.md) for details. In short:

- **Policy:** the JSON policy export (declarative format, BIG-IP 15.1+): a top-level `policy`
  object with `urls`, `parameters`, `signatures`, `signature-sets`, `blocking-settings`,
  `whitelist-ips`, `cookies`, `headers`, plus optional `modifications`. Field names follow
  F5's declarative schema. Unknown fields are ignored.
- **Logs:** ASM remote-logging fields (`ip_client`, `uri`, `request_status`, `sig_ids`,
  `violations`, `violation_details`, ...) as JSON lines, CSV, or key=value lines such as the
  Splunk storage format. `violation_details` XML is parsed for parameter names and values.
- For the profile and the "unused exception" check, logs should include passed requests
  (a logging profile set to log all requests, or a transparent policy). With violation-only logs
  the tool says so and downgrades those findings.

## Architecture

```text
 policy.json ──> policy.py ─┐
                            ├─> audit.py ───────────────┐
 logs ───────> logs.py ─────┤                           │
   (jsonl/csv/kv/XML)       ├─> triage.py ─> proposals.py (build + validate)
                            │      │  └─> ai.py (optional advisor, masked input, validated output)
                            │      └─> benign.py (deterministic classifiers)
 openapi ────> openapi.py ──┴─> profile.py (infer + diff)│
                                                         v
                     masking.py ──> report.py (Markdown / JSON, masked twice) ──> cli.py (exit codes)

 icontrol.py: optional GET-only iControl REST client (library only in v0.1)
```

## Roadmap

- **Staging replay regression tests:** replay benign samples and attack payloads against a staging
  virtual server before and after a proposed change; fail CI on new false positives or new misses.
- **Optional LLM triage layer:** a local-model advisor (no cloud) for `needs_review` cases,
  behind the existing interface and validator.
- **Change requests with an audit log:** turn validated proposals into change requests with
  approver, evidence bundle, rollback plan and a tamper-evident history.
- **Live read-only collection:** policy and event retrieval over iControl REST.
- **More adapters:** BIG-IP Next / NGINX App Protect policy formats, then other WAFs.
- Policy diff between two exports, and expiry tracking for exceptions with a review date.

## Development

```bash
pip install -e ".[dev]"
ruff check src tests examples && ruff format --check src tests examples
pytest --cov=waf_steward
python examples/generate_fixtures.py   # regenerate fixtures (deterministic)
```

## License

Apache-2.0. See [LICENSE](LICENSE).

F5, BIG-IP and Advanced WAF are trademarks of F5, Inc. This project is not affiliated with F5.

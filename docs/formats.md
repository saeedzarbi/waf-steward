# Input formats and assumptions

waf-steward v0.1 works on exported files. This page lists what the parsers expect, what was
checked against F5 documentation, and what is an assumption. Parsers are tolerant: unknown
fields are ignored, malformed entries are skipped, and missing sections count as empty.

## ASM policy (JSON export)

Source: BIG-IP declarative WAF policy schema (clouddocs.f5.com, "BIG-IP Declarative WAF v17.1
Schema Description") and "Declarative Policy Entity Examples" (techdocs.f5.com, BIG-IP ASM 16.0).

| Section | Fields read | Used by |
|---|---|---|
| `policy.name`, `fullPath`, `enforcementMode` (or `general.enforcementMode`) | | all |
| `urls[]` | `name`, `method`, `protocol`, `type` (explicit/wildcard), `wildcardOrder`, `wildcardIncludesSlash`, `attackSignaturesCheck`, `signatureOverrides[]` (`signatureId`, `enabled`), `performStaging`, `isAllowed`, `description` | audit, triage context, profile diff |
| `parameters[]` | `name`, `type`, `level` (global/url/flow), `url` (object with `name`/`method`/`protocol`/`type`, or string), `attackSignaturesCheck`, `signatureOverrides[]`, `valueMetacharOverrides[]` (`metachar`, `isAllowed`), `metacharsOnParameterValueCheck`, `isBase64`, `valueType`, `dataType`, `performStaging`, `sensitiveParameter`, `description` | audit, triage, profile diff |
| `signatures[]` | `signatureId`, `enabled`, `performStaging` | AUD001 |
| `signature-sets[]` | `name`, `block`, `alarm`, `learn` | AUD009 |
| `blocking-settings.violations[]` | `name` (VIOL_*), `block`, `alarm`, `learn` | AUD008 |
| `whitelist-ips[]` | `ipAddress`, `ipMask`, `blockRequests` (policy-default/never/always), `trustedByPolicyBuilder`, `ignoreAnomalies`, `neverLogRequests`, `neverLearnRequests`, `description` | AUD007 |
| `cookies[]` / `headers[]` | `name`, `type`, `attackSignaturesCheck` / `checkSignatures`, `signatureOverrides[]`, `description` | AUD003/004/005 |
| `modifications[]` | `entityType: signature` + `entityChanges.enabled` | AUD001 |

Assumptions:

- The document is either `{"policy": {...}}` (export format) or the bare policy object.
- A `description` field may be absent on some entity types in older exports; waf-steward then
  reports the exception as undocumented (AUD005). If your process records reasons elsewhere,
  filter AUD005 out.
- The XML policy export and the binary `.plc` format are not supported. An XML export is
  rejected with a clear error.
- A UTF-8 BOM at the start of the file is accepted.
- The response of an iControl REST export-policy task with `inline: true`
  (`GET /mgmt/tm/asm/tasks/export-policy/<id>`) is accepted: the policy is stored as a JSON
  string in `result.file`, and waf-steward unwraps it.
- Files that are not a policy export (for example the policy list
  `GET /mgmt/tm/asm/policies`, which is an `{"items": [...]}` collection, or an unrelated JSON
  document) are rejected instead of being read as an empty policy.
- `modifications` in an export made with learning suggestions (for example
  `exportSuggestions: true`) are *suggestions*, not applied settings. v0.1 applies only
  signature enable/disable entries from `modifications`; suggestion entries for violations,
  evasions and HTTP protocol checks are not applied.
- Only signature enable/disable is read from `modifications`; other modification types are not
  merged in v0.1.

## Request logs

### Remote logging fields

Source: F5 remote logging profile field names, as documented in the Splunk Add-on for F5 BIG-IP
storage format reference (which maps F5 message names to Splunk field names), and the DevCentral
thread "ASM - violation_details - Any documentation?".

Accepted names (first match wins; Splunk short names in brackets):

`date_time`, `ip_client`, `method`, `uri`, `query_string` [`query_str`], `request` [`req`],
`request_status` [`req_status`], `response_code` [`resp_code`], `policy_name`, `sig_ids`,
`sig_names`, `support_id`, `violations`, `violation_details` [`violate_details`],
`attack_type`.

- `request_status`: `blocked`, `alerted`, `passed` (as documented). Triage uses `blocked`, or
  `alerted` with `--include-alerted`.
- `violations`: comma separated human-readable names ("Attack signature detected", "Illegal
  meta character in value", ...). waf-steward maps the common ones to VIOL_* codes; unknown names
  are kept as they are. The older wording "Illegal meta character in parameter value" is mapped
  to `VIOL_PARAMETER_VALUE_METACHAR`.
- `N/A` (any case) means "does not apply" and is treated as empty, for every field.
- `sig_names`: F5 percent-encodes quotes inside signature names (`%22`); they are decoded.
- `sig_ids` / `sig_names`: comma separated, aligned by position. Signature names that contain a
  comma would break the alignment; the name is only used for display.

### violation_details XML

Read paths (from the BAD_MSG document):

- `request-violations/violation/viol_name`, `context`
- `parameter_data/name`, `parameter_data/value` (base64; clear text is also accepted)
- `sig_data/sig_id`, `sig_data/kw_data/buffer` (base64), `kw_data/offset`
- meta characters: real logs write `<metachar_index>40</metachar_index>`, a decimal character
  code, repeated once for each offending character (40 and 41 are `(` and `)`). They are
  converted to `0xNN`. Elements whose tag contains `meta_char` (e.g. `wrong_meta_char`) are also
  accepted. Several meta characters of one violation are kept together, comma separated, so the
  request is counted once.

Assumptions:

- When a signature match has no `parameter_data`, the parameter is recovered from `kw_data`: if
  the decoded buffer looks like `name=value&...`, the pair containing `offset` is taken. This
  matches the DevCentral example; for header or JSON buffers the parameter stays unknown and the
  proposal is URL-scoped or omitted.
- Documents containing `<!` (DTD / entity declarations) are rejected.

### Formats

- **JSON Lines** (`.jsonl`): one object per line with the field names above. Typical output of
  syslog -> Logstash/Fluentd pipelines.
- **JSON array**, or an iControl REST collection `{"items": [...]}`. For
  `/mgmt/tm/asm/events/requests` the camelCase names (`clientIp`, `requestStatus`,
  `queryString`, `supportId`, `uri`, `method`) are accepted, but this response format varies by
  version and has only been tested with synthetic data.
- **CSV** with a header row using any of the names above.
- **key=value lines** (Splunk storage format or any custom storage format using `key="value"`
  pairs separated by commas). Text before the first `key=` (syslog header) is ignored.
  Records split across physical lines are joined: a line break inside a quoted value, a syslog
  header on its own line, or a line that ends with a comma followed by a `key=` line.
- **Not supported:** ArcSight CEF (`ASM:CEF:...`) and the positional "Remote Server" CSV format
  (`ASM:"","..."`). Records in these formats are skipped and a warning is written to stderr.
  Configure the remote logging profile with a key=value storage format.

Field notes checked against public samples:

- `hostname` in JSON events produced by SIEM pipelines is the BIG-IP system name
  (`unit_hostname`), not the HTTP Host header. The Host is taken from the `request` field.
- `date_time` is `YYYY-MM-DD HH:MM:SS`, or ISO 8601 in pipeline output
  (`2024-08-06T10:03:36.000Z`). One public sample (IBM QRadar) shows `YYYY-DD-MM`; when the
  middle number is greater than 12 and the last is 12 or less, they are swapped.

Optional enrichment columns: `parameter`, `parameter_value`, `host`, `content_type`.

### Parameters and bodies

Parameters are read from `query_string` and, when `request` contains the raw HTTP request, from
an `application/x-www-form-urlencoded` or JSON body (top-level keys). Multipart bodies are not
parsed in v0.1.

## ModSecurity v3 JSON audit logs

The experimental ModSecurity adapter accepts:

- a single JSON object with a `transaction` envelope
- a JSON array of those objects
- JSON Lines, one transaction per line

This is the serial JSON audit format produced by libModSecurity v3 when
`SecAuditLogFormat` is `JSON`. Native audit logs and ModSecurity 2.x formats
are not supported.

Fields used:

| Field | Use |
|---|---|
| `transaction.request.method` / `uri` | Method and path; query values are discarded |
| `transaction.request.headers` / `hostname` | Host, only when unambiguous |
| `transaction.messages[].details.ruleId` | Observed rule ID |
| `transaction.messages[].details.ver` | Observed CRS version |
| `transaction.messages[].details.match` | Conservative extraction of collection and parameter name |
| `transaction.producer.components` | Fallback CRS version when `ver` is absent |
| `transaction.producer.secrules_engine` | Observed engine mode |
| `transaction.is_interrupted` | Confirmed engine interruption |
| `transaction.response.http_code` | Recorded observation; not a block verdict |

Assumptions and limits:

- HTTP 403 is not treated as a WAF block.
- A missing `messages` array is an input error, not an empty event.
- Duplicate transactions are retained and counted; they are not silently dropped.
- Unsupported match targets remain visible as rule matches with incomplete scope.
- Input is untrusted. Binary data, invalid UTF-8 and oversized files are rejected.

See [`docs/adapters.md`](adapters.md) and the lab README for validation details.

## ModSecurity / CRS configuration (SecLang subset)

`waf-steward policy inspect --adapter modsecurity` reads a `.conf` or `.config`
file, or a directory of those files. Supported directives:

- `SecRuleEngine`
- `SecRule`
- `SecAction` and `SecDefaultAction` (recorded; `ctl` actions mark the import incomplete)
- `SecRuleRemoveById`
- `SecRuleRemoveByTag`
- `SecRuleUpdateTargetById`
- `SecRuleUpdateTargetByTag`
- `Include` (relative or in-root paths, single-level globs of `.conf`/`.config`)
- selected engine settings such as audit-log format

Unsupported directives are recorded and mark the snapshot incomplete. Duplicate
rule identifiers also mark the snapshot incomplete. Includes cannot leave the
policy root, follow an escaping path, loop, exceed depth or file limits, or use
recursive `**` globs. Directory import reads matching files in sorted order;
that listing is not a ModSecurity Include graph.

Completeness means every observed directive was in this subset. It is not proof
of the installed effective policy. The importer does not execute configuration.

## Exception metadata sidecar

Governance fields that are not present in the native policy use JSON schema
`waf-steward-exception-metadata/v1`. Native configuration remains authoritative
for what the WAF would apply.

## OpenAPI

OpenAPI 3.x and Swagger 2.0, JSON (YAML with PyYAML). Paths, methods, path/query/header
parameters, and top-level properties of JSON or form request bodies. Only local `$ref`s are
resolved. Path templates (`{accountId}`) match any single segment.

## What waf-steward does not verify

- That a proposal is valid for your exact BIG-IP version. Fragments use declarative policy field
  names; review them and apply through your normal process (GUI, REST, or AS3/declarative policy).
- Signature names and IDs in the example data are placeholders, not real F5 signature data.

## Checked against public samples

Parsers were run on these public samples. The regression tests in
`tests/test_public_formats.py` use synthetic replicas of their structure, because most of the
sources have no open license.

| Sample | Format | Source | License |
|---|---|---|---|
| AWAF policy exports, BIG-IP 16.1 | policy JSON, one with `modifications` | https://github.com/f5devcentral/awaf-terraform (`0.Appendix/`, `4.multiple/lab/`) | Apache-2.0 |
| Rapid Deployment policy template, BIG-IP 17.0 | policy JSON | https://github.com/f5devcentral/waf-templates and https://github.com/f5devcentral/f5-asm-policy-templates | none stated |
| Baseline policy | policy JSON | https://github.com/f5devcentral/waf-baseline-policy | none stated |
| AWAF policy fixtures and export-policy task responses, BIG-IP 16.1 | policy JSON, task JSON | https://github.com/F5Networks/f5-ansible-bigip | GPL-3.0 |
| ASM policy templates v13 | policy XML | https://github.com/f5devcentral/f5-asm-policy-templates | none stated |
| Reporting Server format examples | key=value, wrapped lines | https://techdocs.f5.com/en-us/bigip-16-0-0/external-monitoring-of-big-ip-systems-implementations/event-messages-and-attack-types.html | F5 documentation |
| Remote Server and CEF examples | positional CSV, CEF | same page | F5 documentation |
| ASM log line, current field set | key=value | https://community.f5.com/t/f5-asm-remote-logging-format-splunk-kv-pairs/77337 | DevCentral post |
| ASM sample event, multiple violations | key=value | https://www.ibm.com/docs/en/dsm?topic=fnbia-f5-networks-big-ip-asm-sample-event-messages | IBM documentation |
| Pipeline test events | JSON Lines | https://github.com/elastic/integrations/tree/main/packages/f5_bigip | Elastic License 2.0 |
| violation_details: parameter metacharacter | XML | https://community.f5.com/t/55212 and https://community.f5.com/t/55228 | DevCentral posts |
| violation_details: attack signature with kw_data | XML | https://community.f5.com/t/51053 | DevCentral post |

Not yet checked against a public sample: CSV exports of ASM request logs, iControl REST
`/mgmt/tm/asm/events/requests` responses, policies that contain `signatureOverrides`,
`valueMetacharOverrides` or `whitelist-ips`, the Splunk short field names in a real Splunk
export, and BIG-IP 17.x exports with exceptions.

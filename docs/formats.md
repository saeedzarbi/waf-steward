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
- The XML policy export and the binary `.plc` format are not supported.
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
  are kept as they are.
- `sig_ids` / `sig_names`: comma separated, aligned by position. Signature names that contain a
  comma would break the alignment; the name is only used for display.

### violation_details XML

Read paths (from the BAD_MSG document):

- `request-violations/violation/viol_name`, `context`
- `parameter_data/name`, `parameter_data/value` (base64; clear text is also accepted)
- `sig_data/sig_id`, `sig_data/kw_data/buffer` (base64), `kw_data/offset`
- any element whose tag contains `meta_char` (e.g. `wrong_meta_char`), decimal or hex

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

Optional enrichment columns: `parameter`, `parameter_value`, `host`, `content_type`.

### Parameters and bodies

Parameters are read from `query_string` and, when `request` contains the raw HTTP request, from
an `application/x-www-form-urlencoded` or JSON body (top-level keys). Multipart bodies are not
parsed in v0.1.

## OpenAPI

OpenAPI 3.x and Swagger 2.0, JSON (YAML with PyYAML). Paths, methods, path/query/header
parameters, and top-level properties of JSON or form request bodies. Only local `$ref`s are
resolved. Path templates (`{accountId}`) match any single segment.

## What waf-steward does not verify

- That a proposal is valid for your exact BIG-IP version. Fragments use declarative policy field
  names; review them and apply through your normal process (GUI, REST, or AS3/declarative policy).
- Signature names and IDs in the example data are placeholders, not real F5 signature data.

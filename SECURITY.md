# Security policy

waf-steward handles WAF logs, which in banks and payment companies contain card numbers,
national IDs and session tokens. The project treats that seriously:

- No network access at runtime and no telemetry. The optional iControl client is GET-only and is
  not used by the CLI in v0.1.
- The ModSecurity adapter drops request bodies, query values, matched values, cookies and
  authorization headers. The validation lab binds to localhost and uses synthetic traffic only.
- Policy import is read-only. Include paths cannot escape the policy root, and imported
  configuration is never executed.
- All report output is masked; see [`src/waf_steward/masking.py`](src/waf_steward/masking.py) for
  exactly what is covered.
- Never commit real logs or policies to this repository, including in issues. Use
  `waf-steward mask` and still review the result by hand: masking is pattern-based and cannot
  catch every kind of sensitive data.

## Supported versions

| Version | Supported |
|---|---|
| 0.2.x (alpha) | Yes |
| 0.1.x (alpha) | Security fixes only |

## Reporting a vulnerability

Please **do not open a public issue** for security problems, and do not include real log data in a
report.

Report privately through GitHub's private vulnerability reporting:

1. Open the [Security tab](https://github.com/saeedzarbi/waf-steward/security) of this repository.
2. Click **Report a vulnerability** ([direct link](https://github.com/saeedzarbi/waf-steward/security/advisories/new)).

Please include:

- the affected version or commit;
- a description of the issue and its impact (for example, sensitive data that is not masked, or
  untrusted input that crashes or misleads a parser);
- a minimal reproduction using **synthetic or masked** data.

You can expect an acknowledgement within a few days. Please allow time for a fix before any public
disclosure.

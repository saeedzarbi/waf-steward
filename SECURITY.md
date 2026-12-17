# Security policy

waf-steward handles WAF logs, which in banks and payment companies contain card numbers,
national IDs and session tokens. The project treats that seriously:

- No network access at runtime and no telemetry. The optional iControl client is GET-only and is
  not used by the CLI in v0.1.
- All report output is masked; see `src/waf_steward/masking.py` for exactly what is covered.
- Never commit real logs or policies to this repository, including in issues. Use
  `waf-steward mask` and still review the result by hand: masking is pattern-based and cannot
  catch every kind of sensitive data.

## Reporting a vulnerability

Please do not open a public issue for security problems. Use GitHub's private vulnerability
reporting on this repository (Security tab, "Report a vulnerability").

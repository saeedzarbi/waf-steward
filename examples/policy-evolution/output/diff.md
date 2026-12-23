# waf-steward: policy diff

- Adapter: `modsecurity`
- Comparable: **True**
- Identical snapshots: **False**
- Security-relevant change: **True**
- Confirmed security regression: **false** (a policy change alone is not a confirmed vulnerability)

- Added rules: none
- Removed rules: none
- Disabled rules: none
- Enabled rules: none
- Added exclusions: 4
- Removed exclusions: 0
- Broadened exclusions: 0
- Narrowed exclusions: 0

- A configuration change is not a confirmed vulnerability.
- Formatting is ignored. Directive order is preserved only as provenance; ModSecurity evaluation order can be security-relevant.
- Exclusion or duplicate-rule order can change ModSecurity behaviour. This diff does not prove order-equivalent evaluation.

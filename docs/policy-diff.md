# Policy diff

`waf-steward policy diff` compares two canonical snapshots from the same adapter.

The comparison ignores insignificant formatting. It reports added or removed
rules, enabled or disabled rules, exclusion changes, mode changes and ruleset
version changes when those fields were observed.

Directive order can change ModSecurity behaviour, especially for
`SecRuleRemoveById` and related runtime exclusions. The snapshot keeps
provenance, and the diff reports that order-equivalent evaluation is not proven.

Duplicate rule identifiers make the snapshots incomparable. Later duplicates
are not treated as a silent replacement.

A configuration change is classified as potentially security-relevant. It is not
described as a confirmed vulnerability. If either snapshot is incomplete,
semantic equivalence is not claimed.

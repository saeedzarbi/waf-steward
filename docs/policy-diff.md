# Policy diff

`waf-steward policy diff` compares two canonical snapshots from the same adapter.

The comparison ignores source-file order. It reports added or removed rules,
enabled or disabled rules, exclusion changes, mode changes and ruleset version
changes when those fields were observed.

A configuration change is classified as potentially security-relevant. It is not
described as a confirmed vulnerability. If either snapshot is incomplete,
semantic equivalence is not claimed.

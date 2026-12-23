# Exception lifecycle

`waf-steward exceptions inventory` lists native exclusions observed in an
imported policy.

`waf-steward exceptions review --as-of YYYY-MM-DD` evaluates lifecycle findings
using an explicit date. Optional sidecar metadata supplies owner, justification,
evidence references and review dates.

The review reports expired exceptions, missing ownership, missing justification,
broad or uncertain scope, possible duplicates and orphaned metadata. It does
not remove exceptions, and it does not treat a limited log sample as proof that
an exception is unused.

## Rule references

| Finding | Meaning |
|---|---|
| EXC009 | The rule ID was not observed in a complete imported subset |
| EXC013 | Rule existence is unknown because the import is incomplete or no rules were observed |

EXC009 is not confirmation that the rule is absent from the installed engine.
Incomplete imports must not be read as a full effective policy.

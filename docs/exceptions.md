# Exception lifecycle

`waf-steward exceptions inventory` lists native exclusions observed in an
imported policy.

`waf-steward exceptions review --as-of YYYY-MM-DD` evaluates lifecycle findings
using an explicit date. Optional sidecar metadata supplies owner, justification,
evidence references and review dates.

The review reports expired exceptions, missing ownership, missing justification,
broad or uncertain scope, references to rules that were not imported, and
possible duplicates. It does not remove exceptions, and it does not treat a
limited log sample as proof that an exception is unused.

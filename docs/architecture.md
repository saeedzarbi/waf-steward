# Architecture

WAF Steward is an offline, read-only analysis tool. It does not deploy policy
and it does not treat F5 and ModSecurity as equivalent engines.

```mermaid
flowchart TB
    subgraph inputs [Implemented inputs]
        F5P[F5 JSON policy export]
        F5L[F5 request logs]
        MSJ[ModSecurity v3 JSON audit]
        MSC[ModSecurity SecLang subset]
        META[Exception sidecar metadata]
        LABR[Laboratory replay results]
    end

    subgraph adapters [Vendor adapters]
        F5A[F5 adapter]
        MSA[ModSecurity adapter]
        IMP[SecLang importer]
    end

    CAN[Canonical policy snapshot]
    DIFF[Policy diff]
    EXC[Exception inventory and lifecycle]
    REPLAY[Replay comparison]
    GATE[Regression gate]
    REV[Consolidated review report]

    F5P --> F5A --> CAN
    MSC --> IMP --> CAN
    F5L --> F5A
    MSJ --> MSA
    CAN --> DIFF
    CAN --> EXC
    META --> EXC
    LABR --> REPLAY --> GATE
    DIFF --> REV
    EXC --> REV
    GATE --> REV
```

## Implemented path

1. Adapters ingest local vendor files.
2. Canonical snapshots record observed facts, import completeness and provenance.
3. Diff, exception lifecycle and review operate on those snapshots.
4. Laboratory replay compares baseline and candidate outcomes using interruption
   evidence.
5. The regression gate returns `PASS`, `FAIL` or `INCONCLUSIVE`. Invalid input is
   a separate CLI error.

## Extension points

A future adapter implements `BaseWAFAdapter`, maps vendor policy into
`CanonicalPolicy` without forcing cross-vendor rule equivalence, and registers
itself in `waf_steward.adapters`. Report writers consume the same snapshot, diff
and gate documents.

## Not implemented

Coraza, FortiWeb, live collection from production devices, authenticated
approval, automatic exception deployment, SARIF export and a policy health
score are roadmap items. They are not part of this architecture.

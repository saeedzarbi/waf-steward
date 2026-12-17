"""Optional advisor (AI) interface.

v0.1 ships only the interface and a no-op implementation. The contract:

* The advisor only sees a TriageCase, built exclusively from masked strings
  (finding title, masked evidence samples, counts, rule notes).
* It returns an AdvisorOpinion: a verdict from a fixed set, a confidence in
  [0, 1], a short rationale and optionally a proposal fragment.
* The opinion is validated by code (validate_opinion); an invalid opinion is
  dropped. A proposal from the advisor goes through the same
  validate_proposal() as rule-built ones.
* Opinions only annotate a finding. They never change severity on their own and
  are never applied to a device.

To plug a local model later, implement the Advisor protocol and pass it to
triage(). No network calls are made by anything in this module.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Protocol

from waf_steward.masking import mask
from waf_steward.models import Finding, Proposal
from waf_steward.proposals import validate_proposal

VERDICTS = ("likely_false_positive", "likely_true_positive", "unknown")
MAX_RATIONALE = 600


@dataclass(frozen=True)
class TriageCase:
    finding_id: str
    title: str
    samples: tuple[str, ...]
    notes: tuple[str, ...]
    count: int
    distinct_clients: int

    @classmethod
    def from_finding(cls, f: Finding) -> TriageCase:
        # Mask again: defense in depth, the evidence should already be masked.
        return cls(
            finding_id=f.id,
            title=mask(f.title),
            samples=tuple(mask(s) for s in f.evidence.samples),
            notes=tuple(mask(n) for n in f.evidence.notes),
            count=f.evidence.count,
            distinct_clients=f.evidence.distinct_clients,
        )


@dataclass
class AdvisorOpinion:
    verdict: str
    confidence: float
    rationale: str
    proposal_fragment: dict[str, Any] | None = None
    source: str = "advisor"
    errors: list[str] = field(default_factory=list)


class Advisor(Protocol):
    name: str

    def review(self, case: TriageCase) -> AdvisorOpinion | None: ...


class NoopAdvisor:
    """Default advisor: offers no opinion. waf-steward is fully useful without a model."""

    name = "none"

    def review(self, case: TriageCase) -> AdvisorOpinion | None:
        return None


def validate_opinion(op: Any) -> AdvisorOpinion | None:
    if not isinstance(op, AdvisorOpinion):
        return None
    errors = []
    if op.verdict not in VERDICTS:
        errors.append(f"verdict must be one of {VERDICTS}")
    if not isinstance(op.confidence, int | float) or not 0.0 <= float(op.confidence) <= 1.0:
        errors.append("confidence must be within [0, 1]")
    if not isinstance(op.rationale, str) or not op.rationale.strip():
        errors.append("rationale is required")
    if errors:
        return None
    op.rationale = mask(op.rationale)[:MAX_RATIONALE]
    return op


def apply_opinion(finding: Finding, opinion: AdvisorOpinion | None) -> None:
    op = validate_opinion(opinion)
    if op is None:
        return
    finding.evidence.notes.append(
        f"advisor ({op.source}): {op.verdict} (confidence {op.confidence:.2f}) - {op.rationale}"
    )
    finding.tags.append(f"advisor:{op.verdict}")
    if op.proposal_fragment and finding.proposal is None:
        prop = Proposal(
            kind="advisor_suggestion",
            summary="Suggested by advisor; validated by rules",
            scope={},
            policy_fragment=op.proposal_fragment,
        )
        validate_proposal(prop)
        if prop.validated:
            finding.proposal = prop
        else:
            finding.evidence.notes.append("advisor proposal rejected: " + "; ".join(prop.validation_errors))

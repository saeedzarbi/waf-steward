from __future__ import annotations

import json

from tests.pii import find_leaks
from waf_steward.ai import AdvisorOpinion, NoopAdvisor, TriageCase
from waf_steward.models import RequestRecord, Violation
from waf_steward.report import build_report, to_json, to_markdown
from waf_steward.triage import TriageOptions, triage


def _by_title(findings, needle):
    return next(f for f in findings if needle in f.title)


def test_fixture_ranking(records, policy):
    findings = triage(records, policy)
    top5 = findings[:5]
    assert all(f.rule == "triage/likely_false_positive" for f in top5)
    kinds = {f.title.split(" on ")[1]: f.proposal.kind for f in top5}
    assert kinds == {
        "POST /Transfer.aspx param '__VIEWSTATE'": "parameter_signature_override",
        "POST /support/ticket param 'body'": "parameter_signature_override",
        "POST /api/v1/payments param 'metadata'": "parameter_base64_decoding",
        "GET /Search.aspx param 'q'": "parameter_metachar_override",
        "POST /Transfer.aspx param 'description'": "parameter_max_length",
    }
    assert all(f.proposal.validated for f in top5)


def test_attacks_are_not_proposed(records, policy):
    findings = triage(records, policy)
    for needle in ("param 'sort'", "param 'username'", "param 'subject'", "param 'file'"):
        f = _by_title(findings, needle)
        assert f.rule == "triage/likely_true_positive"
        assert f.proposal is None


def test_ambiguous_needs_review(records):
    f = _by_title(triage(records), "param 'address'")
    assert f.rule == "triage/needs_review" and f.proposal is None


def test_evidence(records):
    f = _by_title(triage(records), "param 'metadata'")
    ev = f.evidence
    assert ev.count == 35 and ev.distinct_clients > 20
    assert ev.first_seen and ev.last_seen and ev.first_seen <= ev.last_seen
    assert ev.samples and ev.support_ids


def test_reports_have_no_pii(records, policy):
    findings = triage(records, policy)
    report = build_report("triage", findings, {})
    assert find_leaks(to_json(report)) == []
    assert find_leaks(to_markdown(report)) == []


def test_options(records):
    assert len(triage(records, options=TriageOptions(top=3))) == 3
    assert all(f.evidence.count >= 30 for f in triage(records, options=TriageOptions(min_count=30)))
    alerted_only = [
        RequestRecord(
            None,
            "1.1.1.1",
            "GET",
            "/a",
            "p=<p>x</p>",
            "alerted",
            None,
            "1",
            [Violation("VIOL_ATTACK_SIGNATURE", sig_id="1", parameter="p", parameter_value="<p>x</p>")],
        )
    ]
    assert triage(alerted_only) == []
    assert len(triage(alerted_only, options=TriageOptions(include_alerted=True))) == 1


class FakeAdvisor:
    name = "fake"

    def __init__(self, opinion):
        self.opinion = opinion
        self.cases: list[TriageCase] = []

    def review(self, case):
        self.cases.append(case)
        return self.opinion


def test_advisor_sees_only_masked_data_and_is_validated(records):
    adv = FakeAdvisor(AdvisorOpinion("likely_false_positive", 0.7, "address text with -- separators"))
    findings = triage(records, advisor=adv)
    assert adv.cases, "needs_review cases must be offered to the advisor"
    assert find_leaks(json.dumps([c.__dict__ for c in adv.cases], default=str)) == []
    f = _by_title(findings, "param 'address'")
    assert "advisor:likely_false_positive" in f.tags
    assert f.rule == "triage/needs_review"  # advisor never changes the verdict


def test_invalid_advisor_output_is_dropped(records):
    for bad in (AdvisorOpinion("approve!", 0.9, "x"), AdvisorOpinion("unknown", 7, "x"), "free text"):
        f = _by_title(triage(records, advisor=FakeAdvisor(bad)), "param 'address'")
        assert not any(t.startswith("advisor:") for t in f.tags)


def test_advisor_proposal_goes_through_validation(records):
    broad = {"signatures": [{"signatureId": 200002333, "enabled": False}]}
    f = _by_title(
        triage(records, advisor=FakeAdvisor(AdvisorOpinion("likely_false_positive", 0.9, "r", broad))),
        "param 'address'",
    )
    assert f.proposal is None
    assert any("advisor proposal rejected" in n for n in f.evidence.notes)


def test_noop_advisor():
    assert NoopAdvisor().review(TriageCase("x", "t", (), (), 0, 0)) is None

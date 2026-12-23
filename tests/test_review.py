from __future__ import annotations

from datetime import date

from waf_steward.inspect import load_canonical
from waf_steward.review import build_review, review_markdown


def test_review_without_replay_is_inconclusive(examples):
    before = load_canonical("modsecurity", examples / "modsecurity" / "baseline")
    after = load_canonical("modsecurity", examples / "modsecurity" / "candidate-regression")
    report = build_review(before, after, as_of=date(2026, 12, 23), change_id="lab-1", reviewer="analyst")
    assert report["gate"]["decision"] == "INCONCLUSIVE"
    assert report["reviewer_authenticated"] is False
    text = review_markdown(report)
    assert "POLICY CHANGE REVIEW" in text
    assert "Gate decision: INCONCLUSIVE" in text

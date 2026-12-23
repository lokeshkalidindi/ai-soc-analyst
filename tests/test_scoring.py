"""Tests for the scoring rules and the ground-truth file.

Run with:  uv run pytest -v
"""

from datetime import datetime, timezone
from pathlib import Path

import pytest

from ai_soc_analyst.report import CaseReport, EvidenceItem, MitreItem
from ai_soc_analyst.scoring import Truth, load_ground_truth, score_alert, summarise

ATTACK = Truth("ALT-a", "dev", "malicious", ("medium",), ("T1110",), "brute force")
BENIGN = Truth("ALT-b", "dev", "benign", ("low",), (), "edge")


def report(verdict="malicious", severity="medium", mitre=("T1110.001",), status="ready_for_review"):
    return CaseReport(
        alert_id="ALT-x", det_id="DET-002", detection_name="x", host="h",
        alert_time=datetime(2026, 12, 18, tzinfo=timezone.utc), alert_detail="d",
        verdict=verdict, severity=severity, confidence="high", summary="s",
        benign_explanation="b", hostile_explanation="h",
        evidence=[EvidenceItem(fact="f", quote="q" * 25)] * 2,
        mitre_techniques=[MitreItem(id=m, name="n") for m in mitre],
        recommended_actions=[], unknowns=[], status=status, model="m", think=False,
        duration_seconds=40.0, created_at=datetime.now(timezone.utc))


def test_correct_attack_verdict_severity_and_mitre_family():
    s = score_alert(ATTACK, report())
    assert s.verdict_correct and s.severity_ok and s.mitre_hit  # T1110.001 counts for T1110
    assert s.extra_mitre == 0


def test_suspicious_on_benign_is_wrong():
    s = score_alert(BENIGN, report(verdict="suspicious", severity="low", mitre=()))
    assert not s.verdict_correct


def test_extra_techniques_are_counted():
    s = score_alert(ATTACK, report(mitre=("T1110", "T1053", "T1021")))
    assert s.mitre_hit and s.extra_mitre == 2


def test_severity_outside_the_acceptable_list():
    assert score_alert(ATTACK, report(severity="critical")).severity_ok is False


def test_benign_alerts_are_not_scored_on_severity_or_mitre():
    s = score_alert(BENIGN, report(verdict="benign", severity="low", mitre=()))
    assert s.verdict_correct and s.severity_ok is None and s.mitre_hit is None


def test_summary_rates():
    scores = [
        score_alert(ATTACK, report()),                                      # detected
        score_alert(ATTACK, report(verdict="suspicious")),                  # escalated, not called malicious
        score_alert(BENIGN, report(verdict="malicious", mitre=())),         # false alarm
        score_alert(BENIGN, report(verdict="benign", severity="low", mitre=())),  # closed correctly
    ]
    summary = summarise(scores)
    assert summary["Detection rate (attacks called malicious)"] == "1/2 (50%)"
    assert summary["Escalation rate (attacks malicious or suspicious)"] == "2/2 (100%)"
    assert summary["False-alarm rate (benign escalated)"] == "1/2 (50%)"
    assert summary["Verdict accuracy (exact)"] == "2/4 (50%)"


def test_the_real_ground_truth_file_is_valid():
    truths = load_ground_truth(Path(__file__).parent.parent / "eval" / "ground_truth.csv")
    verdicts = [t.expected_verdict for t in truths.values()]
    assert verdicts.count("malicious") == 10 and verdicts.count("benign") == 10
    for t in truths.values():
        assert t.set in ("dev", "test")
        if t.expected_verdict == "malicious":
            assert t.expected_mitre and t.acceptable_severities


def test_bad_verdict_in_ground_truth_is_refused(tmp_path):
    bad = tmp_path / "gt.csv"
    bad.write_text("alert_id,set,expected_verdict,acceptable_severities,expected_mitre,description\n"
                   "ALT-1,dev,suspicious,low,,x\n", encoding="utf-8")
    with pytest.raises(ValueError):
        load_ground_truth(bad)

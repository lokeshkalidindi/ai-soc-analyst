"""Phase 7: scoring the AI's verdicts against the ground truth (eval/ground_truth.csv).

All scoring rules live in this one file so they are easy to read and to change.

Rules
- Verdict: must match exactly. "suspicious" counts as WRONG for a benign alert (a human
  still has to look at it, so it is still a false alarm) and as NOT "malicious" for an attack.
- Escalated = malicious or suspicious (the case goes to a human).
- Detection rate    = attacks the AI called malicious / all attacks
- Escalation rate   = attacks the AI escalated (malicious or suspicious) / all attacks
- False-alarm rate  = benign alerts the AI escalated / all benign alerts
- Severity match    = attacks whose severity is in the acceptable list
- MITRE match       = attacks where at least one expected technique was given
                      (a parent and its sub-technique count as the same, e.g. T1110 ~ T1110.001)
"""

from __future__ import annotations

import csv
from dataclasses import dataclass
from pathlib import Path

from .report import CaseReport

ESCALATED = {"malicious", "suspicious"}


@dataclass(frozen=True)
class Truth:
    alert_id: str
    set: str                        # dev or test
    expected_verdict: str           # malicious or benign
    acceptable_severities: tuple[str, ...]
    expected_mitre: tuple[str, ...]
    description: str


def load_ground_truth(path: Path | str) -> dict[str, Truth]:
    with open(path, newline="", encoding="utf-8") as f:
        rows = list(csv.DictReader(f))
    truths = {}
    for row in rows:
        verdict = row["expected_verdict"].strip().lower()
        if verdict not in ("malicious", "benign"):
            raise ValueError(f"{row['alert_id']}: expected_verdict must be malicious or benign")
        truths[row["alert_id"].strip()] = Truth(
            alert_id=row["alert_id"].strip(),
            set=row["set"].strip().lower(),
            expected_verdict=verdict,
            acceptable_severities=tuple(s for s in row["acceptable_severities"].lower().split("|") if s),
            expected_mitre=tuple(t.upper() for t in row["expected_mitre"].split("|") if t),
            description=row["description"],
        )
    return truths


def _related(a: str, b: str) -> bool:
    """T1110 and T1110.001 are the same technique family."""
    return a.split(".")[0] == b.split(".")[0]


@dataclass
class AlertScore:
    alert_id: str
    expected: str
    verdict: str
    verdict_correct: bool
    severity: str
    severity_ok: bool | None        # None for benign alerts (not scored)
    mitre_given: tuple[str, ...]
    mitre_hit: bool | None          # None for benign alerts
    extra_mitre: int                # techniques that match none of the expected ones
    status: str
    seconds: float


def score_alert(truth: Truth, report: CaseReport) -> AlertScore:
    given = tuple(m.id for m in report.mitre_techniques)
    is_attack = truth.expected_verdict == "malicious"
    hit = any(_related(g, e) for g in given for e in truth.expected_mitre) if is_attack else None
    extra = sum(1 for g in given if not any(_related(g, e) for e in truth.expected_mitre))
    return AlertScore(
        alert_id=truth.alert_id,
        expected=truth.expected_verdict,
        verdict=report.verdict,
        verdict_correct=report.verdict == truth.expected_verdict,
        severity=report.severity,
        severity_ok=(report.severity in truth.acceptable_severities) if is_attack else None,
        mitre_given=given,
        mitre_hit=hit,
        extra_mitre=extra,
        status=report.status,
        seconds=report.duration_seconds,
    )


def _rate(part: int, whole: int) -> str:
    return f"{part}/{whole} ({100 * part / whole:.0f}%)" if whole else "n/a"


def summarise(scores: list[AlertScore], failed: int = 0) -> dict[str, str]:
    attacks = [s for s in scores if s.expected == "malicious"]
    benign = [s for s in scores if s.expected == "benign"]
    summary = {
        "Alerts scored": str(len(scores)) + (f" ({failed} failed, not scored)" if failed else ""),
        "Verdict accuracy (exact)": _rate(sum(s.verdict_correct for s in scores), len(scores)),
        "Detection rate (attacks called malicious)": _rate(sum(s.verdict == "malicious" for s in attacks), len(attacks)),
        "Escalation rate (attacks malicious or suspicious)": _rate(sum(s.verdict in ESCALATED for s in attacks), len(attacks)),
        "Missed attacks (called benign)": str(sum(s.verdict == "benign" for s in attacks)),
        "False-alarm rate (benign escalated)": _rate(sum(s.verdict in ESCALATED for s in benign), len(benign)),
        "Benign correctly closed": _rate(sum(s.verdict == "benign" for s in benign), len(benign)),
        "Severity match (attacks)": _rate(sum(bool(s.severity_ok) for s in attacks), len(attacks)),
        "MITRE match (attacks)": _rate(sum(bool(s.mitre_hit) for s in attacks), len(attacks)),
        "Extra MITRE techniques per alert": f"{sum(s.extra_mitre for s in scores) / len(scores):.1f}" if scores else "n/a",
        "Sent to manual review": _rate(sum(s.status == "needs_manual_review" for s in scores), len(scores)),
        "Average seconds per alert": f"{sum(s.seconds for s in scores) / len(scores):.0f}" if scores else "n/a",
    }
    return summary

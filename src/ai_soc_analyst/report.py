"""The case report: what the AI must produce, and the checks Python runs on it.

Two models:
  ReportDraft - what the model writes (Ollama forces it to follow this exact JSON shape)
  CaseReport  - the final, checked report that is saved and shown to the analyst

The grounding check: every piece of evidence must include a quote copied from what the
tools actually returned. Quotes that can't be found there are treated as made up and
removed from the report.
"""

from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Literal

from pydantic import BaseModel, Field

from .knowledge import MITRE_TECHNIQUES
from .models import Alert

Verdict = Literal["malicious", "suspicious", "benign"]
Severity = Literal["low", "medium", "high", "critical"]
Confidence = Literal["low", "medium", "high"]

class EvidenceItem(BaseModel):
    fact: str = Field(description="One finding, in your own words")
    quote: str = Field(description="Text copied EXACTLY from a tool result or the alert that proves the finding")


class MitreItem(BaseModel):
    id: str = Field(description="MITRE ATT&CK technique ID, e.g. T1110 or T1547.001")
    name: str = Field(description="Technique name, e.g. Brute Force")


class ReportDraft(BaseModel):
    """Filled in by the model, in THIS order: evidence first, then both explanations,
    and only then the verdict. Writing the harmless and the hostile explanation before
    deciding stops the model from jumping from the alert's category to a verdict."""

    evidence: list[EvidenceItem]
    benign_explanation: str = Field(
        description="The best HARMLESS explanation for what happened, and which evidence supports or contradicts it"
    )
    hostile_explanation: str = Field(
        description="The best HOSTILE explanation for what happened, and which evidence supports or contradicts it"
    )
    verdict: Verdict
    severity: Severity
    confidence: Confidence
    summary: str = Field(description="2-3 sentences: what happened and why this verdict")
    mitre_techniques: list[MitreItem]
    recommended_actions: list[str] = Field(description="Up to 5 next steps for the human analyst")
    unknowns: list[str] = Field(description="What could not be verified")


class CaseReport(BaseModel):
    """The checked report that is saved and shown to the analyst."""

    alert_id: str
    det_id: str
    detection_name: str
    host: str
    alert_time: datetime
    alert_detail: str

    verdict: Verdict
    severity: Severity
    confidence: Confidence
    summary: str
    benign_explanation: str
    hostile_explanation: str
    evidence: list[EvidenceItem]                 # only evidence that passed the check
    rejected_evidence: list[EvidenceItem] = []   # quotes not found in any tool result
    mitre_techniques: list[MitreItem]
    recommended_actions: list[str]
    unknowns: list[str]

    status: Literal["ready_for_review", "needs_manual_review"]
    review_reasons: list[str] = []
    tools_used: list[str] = []
    model: str
    think: bool
    duration_seconds: float
    created_at: datetime


# ---------------------------------------------------------------------------
# Grounding check
# ---------------------------------------------------------------------------
MIN_QUOTE_CHARS = 20
_WORD = re.compile(r"[a-z0-9_.$\\/:-]+")
_IMPORTANT = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b|\b\d{3,}\b")  # IPs and numbers like 4625


def _normalise(text: str) -> str:
    return " ".join(text.lower().replace("\\\\", "\\").replace("'", '"').split())


def _words(text: str) -> list[str]:
    return [w.strip(".,:;()[]\"") for w in _WORD.findall(text)]


_ELLIPSIS = re.compile(r"\.\.\.|\u2026")
MIN_PART_CHARS = 8


def is_grounded(quote: str, observed: str) -> bool:
    """Does this quote really come from what the tools returned?

    A quote may leave text out with "..." (e.g. "line A ... line B"). Then EVERY part must
    be found in the tool output, and at least one part must be a real quote on its own
    (20+ characters). Without "...", the whole quote is checked as one piece.
    """
    parts = [p.strip() for p in _ELLIPSIS.split(quote) if p.strip()]
    if len(parts) > 1:
        parts = [p for p in parts if len(p) >= MIN_PART_CHARS]
        return (bool(parts)
                and any(len(p) >= MIN_QUOTE_CHARS for p in parts)
                and all(_grounded_piece(p, observed, MIN_PART_CHARS) for p in parts))
    return _grounded_piece(quote.strip(" ."), observed, MIN_QUOTE_CHARS)


def _grounded_piece(quote: str, observed: str, min_chars: int) -> bool:
    """Accepted if the piece appears word for word anywhere (line breaks count as spaces).
    Otherwise a near-match is accepted only if ONE line of the tool output contains every
    IP address / number in it and at least 90% of its words, so a piece can't be stitched
    together from different places (e.g. event ID 4722 with the text of the 4732 line)."""
    q, corpus = _normalise(quote), _normalise(observed)
    if len(q) < min_chars:
        return False
    if q in corpus:
        return True
    words = [w for w in _words(q) if len(w) >= 3]
    if len(words) < 3:
        return False
    important = _IMPORTANT.findall(q)
    lines = [_normalise(line) for line in observed.splitlines() if line.strip()]
    for line in lines:
        if not all(item in line for item in important):
            continue
        line_words = set(_words(line))
        if sum(1 for w in words if w in line_words) / len(words) >= 0.9:
            return True
    return False


MIN_EVIDENCE = 2


def finalize_report(
    draft: ReportDraft,
    alert: Alert,
    observed: str,
    tools_used: list[str],
    model: str,
    think: bool,
    duration_seconds: float,
) -> CaseReport:
    """Run Python's checks on the model's draft and build the final report."""
    grounded, rejected = [], []
    for item in draft.evidence:
        (grounded if is_grounded(item.quote, observed) else rejected).append(item)

    mitre, unknown_ids = [], []
    for m in draft.mitre_techniques:
        technique_id = m.id.strip().upper()
        if technique_id in MITRE_TECHNIQUES:
            if technique_id not in {x.id for x in mitre}:
                mitre.append(MitreItem(id=technique_id, name=MITRE_TECHNIQUES[technique_id]))
        else:
            unknown_ids.append(m.id)
    reasons = []
    if not grounded:
        reasons.append("no evidence quote could be found in the tool results")
    elif len(grounded) < MIN_EVIDENCE:
        reasons.append(f"only {len(grounded)} piece of evidence survived the check (at least {MIN_EVIDENCE} needed)")
    elif len(rejected) > len(grounded):
        reasons.append(f"{len(rejected)} of {len(draft.evidence)} evidence quotes were not found in the tool results")
    if unknown_ids:
        reasons.append(f"unknown MITRE technique IDs were removed: {', '.join(unknown_ids)}")
    if draft.verdict != "benign" and not mitre:
        reasons.append("verdict is not benign but no MITRE technique was given")

    serious = [r for r in reasons if not r.startswith("unknown MITRE")]
    return CaseReport(
        alert_id=alert.alert_id,
        det_id=alert.det_id,
        detection_name=alert.detection_name,
        host=alert.host,
        alert_time=alert.time,
        alert_detail=alert.detail,
        verdict=draft.verdict,
        severity=draft.severity,
        confidence=draft.confidence,
        summary=draft.summary.strip(),
        benign_explanation=draft.benign_explanation.strip(),
        hostile_explanation=draft.hostile_explanation.strip(),
        evidence=grounded,
        rejected_evidence=rejected,
        mitre_techniques=mitre,
        recommended_actions=[a.strip() for a in draft.recommended_actions if a.strip()][:5],
        unknowns=[u.strip() for u in draft.unknowns if u.strip()],
        status="needs_manual_review" if serious else "ready_for_review",
        review_reasons=reasons,
        tools_used=tools_used,
        model=model,
        think=think,
        duration_seconds=round(duration_seconds, 1),
        created_at=datetime.now(timezone.utc),
    )

"""Phase 5: sends finished case reports into Splunk.

Kept separate from splunk_client.py on purpose: the search client stays read-only, and
this writer can ONLY add events to the ai_triage index. It cannot search, change or
delete anything.

It uses Splunk's "simple receiver" endpoint on the management port:
  POST https://localhost:8089/services/receivers/simple?index=ai_triage&sourcetype=...
The request body is the event itself (one line of JSON).
"""

from __future__ import annotations

import json

import httpx

from .config import settings
from .report import CaseReport

INDEX = "ai_triage"                 # the only index this writer may write to
SOURCETYPE = "ai_soc:report"
SOURCE = "ai-soc-analyst"
MAX_EVENT_CHARS = 9000              # Splunk cuts events at 10,000 characters by default


class SplunkWriteError(RuntimeError):
    """The report could not be sent to Splunk."""


def report_to_event(report: CaseReport) -> str:
    """One line of JSON for Splunk.

    created_at comes FIRST so Splunk uses it as the event time (Splunk looks for a
    timestamp at the start of an event). A few flat helper fields (mitre_ids, counts)
    make the dashboard searches simpler.
    """
    data = report.model_dump(mode="json")
    event = {"created_at": data.pop("created_at")}
    event.update(data)
    event["mitre_ids"] = ", ".join(m["id"] for m in data["mitre_techniques"]) or "none"
    event["evidence_count"] = len(data["evidence"])
    event["rejected_count"] = len(data["rejected_evidence"])
    event["review_notes"] = "; ".join(data["review_reasons"]) or "none"

    text = json.dumps(event, ensure_ascii=False)
    # Keep the event under Splunk's size limit, or the JSON would be cut and break.
    for limit in (300, 150, 80):
        if len(text) <= MAX_EVENT_CHARS:
            break
        for item in event["evidence"] + event["rejected_evidence"]:
            item["quote"] = item["quote"][:limit]
            item["fact"] = item["fact"][:limit]
        for key in ("summary", "benign_explanation", "hostile_explanation", "alert_detail"):
            event[key] = event[key][: limit * 3]
        text = json.dumps(event, ensure_ascii=False)
    return text


class SplunkReportWriter:
    def __init__(
        self,
        base_url: str | None = None,
        token: str | None = None,
        verify_tls: bool | None = None,
        transport: httpx.BaseTransport | None = None,  # lets tests use a fake Splunk
    ) -> None:
        headers = {"Content-Type": "application/json"}
        token = token if token is not None else settings.splunk_token
        if token:
            headers["Authorization"] = f"Bearer {token}"
        self._http = httpx.Client(
            base_url=(base_url or settings.splunk_url).rstrip("/"),
            headers=headers,
            verify=settings.splunk_verify_tls if verify_tls is None else verify_tls,
            timeout=30,
            transport=transport,
        )

    def __enter__(self) -> "SplunkReportWriter":
        return self

    def __exit__(self, *exc) -> None:
        self._http.close()

    def send(self, report: CaseReport) -> None:
        params = {"index": INDEX, "sourcetype": SOURCETYPE, "source": SOURCE, "host": report.host}
        try:
            response = self._http.post("/services/receivers/simple", params=params,
                                       content=report_to_event(report).encode("utf-8"))
        except httpx.HTTPError as exc:
            raise SplunkWriteError(f"Cannot reach Splunk: {exc}") from exc
        if response.status_code >= 400:
            raise SplunkWriteError(f"Splunk returned HTTP {response.status_code}: {response.text[:300]}")

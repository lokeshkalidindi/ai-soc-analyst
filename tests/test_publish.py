"""Tests for sending reports to Splunk (fake Splunk, nothing is really sent).

Run with:  uv run pytest -v
"""

import json
from datetime import datetime, timezone

import httpx
import pytest

from ai_soc_analyst.alert_store import AlertStore
from ai_soc_analyst.publish import publish_folder, publish_report
from ai_soc_analyst.report import CaseReport, EvidenceItem, MitreItem
from ai_soc_analyst.splunk_writer import (
    INDEX,
    MAX_EVENT_CHARS,
    SplunkReportWriter,
    SplunkWriteError,
    report_to_event,
)


def make_report(alert_id="ALT-1", created=datetime(2026, 12, 22, 13, 0, tzinfo=timezone.utc), **changes):
    data = dict(
        alert_id=alert_id, det_id="DET-002", detection_name="Brute-force logon", host="WIN10-VICTIM",
        alert_time=datetime(2026, 12, 18, 12, 35, tzinfo=timezone.utc),
        alert_detail="15 failed logons for socadmin from 192.168.50.20",
        verdict="malicious", severity="medium", confidence="high",
        summary="Password guessing from an unknown device.",
        benign_explanation="Mistyped password - contradicted.", hostile_explanation="Brute force - supported.",
        evidence=[EvidenceItem(fact="10 failures", quote="FAILED x10 from 192.168.50.20")],
        mitre_techniques=[MitreItem(id="T1110", name="Brute Force")],
        recommended_actions=["Block the IP"], unknowns=[],
        status="ready_for_review", model="qwen3:8b", think=False, duration_seconds=40.0, created_at=created,
    )
    data.update(changes)
    return CaseReport(**data)


class FakeSplunk:
    """Records every request; answers with the given HTTP status."""

    def __init__(self, status=200):
        self.status = status
        self.requests = []

    def writer(self):
        def handler(request):
            self.requests.append(request)
            return httpx.Response(self.status, text="ok")
        return SplunkReportWriter(base_url="https://fake:8089", transport=httpx.MockTransport(handler))


@pytest.fixture
def store():
    s = AlertStore(":memory:")
    yield s
    s.close()


# ---------- the event sent to Splunk -------------------------------------------------
def test_event_is_one_line_of_json_with_created_at_first():
    text = report_to_event(make_report())
    assert "\n" not in text
    event = json.loads(text)
    assert list(event)[0] == "created_at"       # Splunk takes the event time from the start
    assert event["verdict"] == "malicious"
    assert event["mitre_ids"] == "T1110"
    assert event["evidence_count"] == 1


def test_very_long_reports_are_shortened_to_stay_valid_json():
    long_evidence = [EvidenceItem(fact="f" * 2000, quote="q" * 2000) for _ in range(6)]
    text = report_to_event(make_report(evidence=long_evidence, summary="s" * 5000))
    assert len(text) <= MAX_EVENT_CHARS
    json.loads(text)  # still valid JSON


# ---------- the writer --------------------------------------------------------------------
def test_writer_only_writes_to_the_ai_triage_index():
    fake = FakeSplunk()
    with fake.writer() as writer:
        writer.send(make_report())
    request = fake.requests[0]
    assert request.method == "POST"
    assert request.url.path == "/services/receivers/simple"
    assert request.url.params["index"] == INDEX == "ai_triage"
    assert json.loads(request.content)["alert_id"] == "ALT-1"


def test_writer_raises_a_clear_error_when_splunk_refuses():
    with FakeSplunk(status=503).writer() as writer:
        with pytest.raises(SplunkWriteError, match="HTTP 503"):
            writer.send(make_report())


# ---------- publishing: each report is sent exactly once --------------------------------
def test_a_report_is_sent_only_once(store):
    fake = FakeSplunk()
    report = make_report()
    with fake.writer() as writer:
        assert publish_report(report, writer, store) is True
        assert publish_report(report, writer, store) is False
    assert len(fake.requests) == 1


def test_a_re_investigation_is_sent_again(store):
    fake = FakeSplunk()
    with fake.writer() as writer:
        publish_report(make_report(), writer, store)
        publish_report(make_report(created=datetime(2026, 12, 23, 9, 0, tzinfo=timezone.utc)), writer, store)
    assert len(fake.requests) == 2


def test_failed_send_is_not_marked_as_sent(store):
    report = make_report()
    with FakeSplunk(status=500).writer() as writer:
        with pytest.raises(SplunkWriteError):
            publish_report(report, writer, store)
    fake = FakeSplunk()
    with fake.writer() as writer:
        assert publish_report(report, writer, store) is True  # retried later


def test_publish_folder_sends_every_saved_report_once(store, tmp_path):
    for alert_id in ("ALT-1", "ALT-2"):
        (tmp_path / f"{alert_id}.json").write_text(make_report(alert_id).model_dump_json(), encoding="utf-8")
    fake = FakeSplunk()
    with fake.writer() as writer:
        assert publish_folder(tmp_path, writer, store) == (2, 0)
        assert publish_folder(tmp_path, writer, store) == (0, 2)
    assert len(fake.requests) == 2

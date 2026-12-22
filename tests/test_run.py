"""Tests for the runner with fake parts (no Splunk, no Ollama).

Run with:  uv run pytest -v
"""

from datetime import datetime, timezone

import httpx
import pytest

from ai_soc_analyst.agent import Investigation
from ai_soc_analyst.alert_store import AlertStore
from ai_soc_analyst.models import Alert
from ai_soc_analyst.report import CaseReport, EvidenceItem, MitreItem
from ai_soc_analyst.run import Runner
from ai_soc_analyst.splunk_client import SplunkError
from ai_soc_analyst.splunk_writer import SplunkReportWriter


def make_alert(alert_id, hour):
    return Alert(alert_id=alert_id, det_id="DET-002", detection_name="Brute-force logon", mitre="T1110",
                 tactic="Credential Access", severity="Medium", host="WIN10-VICTIM",
                 time=datetime(2026, 12, 18, hour, tzinfo=timezone.utc), detail=f"alert {alert_id}")


def make_report(alert):
    return CaseReport(
        alert_id=alert.alert_id, det_id=alert.det_id, detection_name=alert.detection_name, host=alert.host,
        alert_time=alert.time, alert_detail=alert.detail, verdict="malicious", severity="medium",
        confidence="high", summary="s", benign_explanation="b", hostile_explanation="h",
        evidence=[EvidenceItem(fact="f", quote="q" * 25)] * 2,
        mitre_techniques=[MitreItem(id="T1110", name="Brute Force")], recommended_actions=[], unknowns=[],
        status="ready_for_review", model="fake", think=False, duration_seconds=1.0,
        created_at=datetime.now(timezone.utc))


class FakeCollector:
    def __init__(self, store, alerts=(), error=False):
        self.store, self.alerts, self.error = store, list(alerts), error

    def run_once(self):
        if self.error:
            raise SplunkError("Splunk is down")
        new = [a for a in self.alerts if self.store.add_if_new(a)]
        return new, 0


class FakeAgent:
    def __init__(self, fail_ids=(), crash_ids=()):
        self.seen, self.fail_ids, self.crash_ids = [], set(fail_ids), set(crash_ids)

    def investigate(self, alert):
        self.seen.append(alert.alert_id)
        if alert.alert_id in self.crash_ids:
            raise ConnectionError("Ollama is not running")
        if alert.alert_id in self.fail_ids:
            return Investigation(error="no valid report")
        return Investigation(report=make_report(alert))


class FakeSplunkWriter:
    def __init__(self, status=200):
        self.status, self.sent = status, []

    def __call__(self):
        def handler(request):
            self.sent.append(request)
            return httpx.Response(self.status)
        return SplunkReportWriter(base_url="https://fake:8089", transport=httpx.MockTransport(handler))


@pytest.fixture
def store():
    s = AlertStore(":memory:")
    yield s
    s.close()


def runner(store, tmp_path, collector=None, agent=None, writer=None, max_per_round=3):
    return Runner(collector or FakeCollector(store), agent or FakeAgent(), store,
                  writer or FakeSplunkWriter(), tmp_path, max_per_round=max_per_round, log=lambda text: None)


def test_one_round_collects_investigates_and_publishes(store, tmp_path):
    writer = FakeSplunkWriter()
    r = runner(store, tmp_path, collector=FakeCollector(store, [make_alert("ALT-1", 10)]), writer=writer)
    stats = r.round()
    assert stats == {"collected": 1, "investigated": 1, "failed": 0, "sent": 1}
    assert store.counts() == {"done": 1}
    assert (tmp_path / "ALT-1.json").exists()
    assert len(writer.sent) == 1


def test_backlog_is_worked_through_newest_first_a_few_per_round(store, tmp_path):
    alerts = [make_alert(f"ALT-{h}", h) for h in range(1, 6)]   # 5 alerts, hours 1..5
    agent = FakeAgent()
    r = runner(store, tmp_path, collector=FakeCollector(store, alerts), agent=agent, max_per_round=2)
    r.round()
    assert agent.seen == ["ALT-5", "ALT-4"]       # newest first, only 2
    r.round()
    assert agent.seen[2:] == ["ALT-3", "ALT-2"]
    assert store.counts() == {"done": 4, "new": 1}


def test_failures_are_marked_and_do_not_stop_the_round(store, tmp_path):
    alerts = [make_alert("ALT-a", 3), make_alert("ALT-b", 2), make_alert("ALT-c", 1)]
    agent = FakeAgent(fail_ids={"ALT-a"}, crash_ids={"ALT-b"})
    stats = runner(store, tmp_path, collector=FakeCollector(store, alerts), agent=agent).round()
    assert stats["investigated"] == 1 and stats["failed"] == 2
    assert store.counts() == {"failed": 2, "done": 1}


def test_splunk_down_during_collection_still_works_the_queue(store, tmp_path):
    store.add_if_new(make_alert("ALT-old", 1))
    stats = runner(store, tmp_path, collector=FakeCollector(store, error=True)).round()
    assert stats["collected"] == 0 and stats["investigated"] == 1


def test_reports_not_sent_are_retried_next_round(store, tmp_path):
    collector = FakeCollector(store, [make_alert("ALT-1", 10)])
    r = runner(store, tmp_path, collector=collector, writer=FakeSplunkWriter(status=503))
    assert r.round()["sent"] == 0                 # Splunk refused: report kept locally
    r.writer_factory = FakeSplunkWriter()
    assert r.round()["sent"] == 1                 # sent on the next round


def test_interrupted_investigations_are_resumed(store, tmp_path):
    store.add_if_new(make_alert("ALT-1", 1))
    store.set_status("ALT-1", "investigating")    # runner was stopped mid-investigation
    r = runner(store, tmp_path)
    r.recover()
    assert store.counts() == {"new": 1}


def test_failed_alerts_are_only_retried_when_asked(store, tmp_path):
    store.add_if_new(make_alert("ALT-1", 1))
    store.set_status("ALT-1", "failed")
    r = runner(store, tmp_path)
    r.recover()
    assert store.counts() == {"failed": 1}
    r.recover(retry_failed=True)
    assert store.counts() == {"new": 1}

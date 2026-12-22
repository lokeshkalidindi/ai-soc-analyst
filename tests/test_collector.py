"""Tests for the alert collector and the alert database, using a fake Splunk.

Run with:  uv run pytest -v
"""

import pytest

from ai_soc_analyst.alert_store import AlertStore
from ai_soc_analyst.collector import Collector, make_alert_id, row_to_alert

NOW = 1_800_000_000.0  # a fixed "current time" so the tests are repeatable


def hit(det_id, seconds_ago, detail="something happened", host="WIN10-VICTIM"):
    """A row shaped like the real Splunk results."""
    return {
        "det_id": det_id,
        "mitre": "T0000",
        "host": host,
        "detail": detail,
        "detection_name": f"name of {det_id}",
        "tactic": "Persistence",
        "severity": "High",
        "time_epoch": f"{NOW - seconds_ago:.3f}",
    }


class FakeSplunk:
    """Answers every search with the same rows, and remembers what it was asked."""

    def __init__(self, rows):
        self.rows = rows
        self.calls = []

    def search(self, query, earliest, latest, max_results):
        self.calls.append({"query": query, "earliest": earliest})
        return self.rows


@pytest.fixture
def store():
    s = AlertStore(":memory:")  # in-memory database: nothing written to disk
    yield s
    s.close()


def collector(rows, store):
    return Collector(FakeSplunk(rows), store, settle_seconds=120, overlap_seconds=900,
                     first_lookback_seconds=86400, clock=lambda: NOW)


# ---------- turning rows into alerts ----------------------------------------
def test_row_to_alert_reads_all_fields():
    alert = row_to_alert(hit("DET-007", 600, detail="Run key set to C:\\Users\\Public\\updater.exe"))
    assert alert.det_id == "DET-007"
    assert alert.severity == "High"
    assert alert.detail.endswith("updater.exe")
    assert alert.time.timestamp() == pytest.approx(NOW - 600)
    assert alert.alert_id.startswith("ALT-")


def test_multivalue_fields_take_first_value():
    row = hit("DET-002", 900)
    row["host"] = ["WIN10-VICTIM", "OTHER"]
    assert row_to_alert(row).host == "WIN10-VICTIM"


def test_alert_id_is_stable_and_unique():
    a = make_alert_id("DET-007", "WIN10-VICTIM", 123.0, "x")
    assert a == make_alert_id("DET-007", "WIN10-VICTIM", 123.0, "x")
    assert a != make_alert_id("DET-007", "WIN10-VICTIM", 123.0, "y")


# ---------- collecting ----------------------------------------------------------
def test_new_hits_are_stored(store):
    new, waiting = collector([hit("DET-007", 600), hit("DET-009", 700)], store).run_once()
    assert len(new) == 2 and waiting == 0
    assert store.counts() == {"new": 2}


def test_same_hits_are_not_stored_twice(store):
    rows = [hit("DET-007", 600), hit("DET-009", 700)]
    collector(rows, store).run_once()
    new, _ = collector(rows, store).run_once()
    assert new == []
    assert store.counts() == {"new": 2}


def test_recent_hits_wait_until_settled(store):
    # 60 s old: too fresh (settle time is 120 s)
    new, waiting = collector([hit("DET-007", 60)], store).run_once()
    assert new == [] and waiting == 1


def test_bucketed_detections_wait_for_the_bucket_to_close(store):
    # DET-002 at 300 s old: settled for a normal hit, but its 5-min bucket + settle time
    # (300 + 120 = 420 s) is not over yet.
    new, waiting = collector([hit("DET-002", 300), hit("DET-007", 300)], store).run_once()
    assert [a.det_id for a in new] == ["DET-007"]
    assert waiting == 1


def test_first_run_looks_back_24h_and_aligns_to_5_minutes(store):
    c = collector([], store)
    start = c.search_start()
    assert start % 300 == 0
    assert NOW - 86400 - 300 < start <= NOW - 86400


def test_later_runs_start_before_the_last_checkpoint(store):
    c = collector([], store)
    c.run_once()  # sets checkpoint = NOW
    start = c.search_start()
    assert start % 300 == 0
    assert NOW - 900 - 300 < start <= NOW - 900


def test_all_time_starts_at_zero(store):
    fake = FakeSplunk([])
    Collector(fake, store, clock=lambda: NOW).run_once(all_time=True)
    assert fake.calls[0]["earliest"] == "0"


# ---------- alert database -----------------------------------------------------
def test_status_changes(store):
    new, _ = collector([hit("DET-007", 600)], store).run_once()
    store.set_status(new[0].alert_id, "done")
    assert store.counts() == {"done": 1}
    assert store.list("new") == []


def test_unknown_status_is_refused(store):
    with pytest.raises(ValueError):
        store.set_status("ALT-x", "finished")

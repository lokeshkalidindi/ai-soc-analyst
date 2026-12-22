"""Phase 2: the alert collector.

Runs your `soc_detection_hits` macro (all 9 detections), turns each hit into an Alert,
and saves only the hits it has never seen before.

Run with:
  uv run python -m ai_soc_analyst.collector              # normal run (since last run)
  uv run python -m ai_soc_analyst.collector --all-time   # also load all old hits
  uv run python -m ai_soc_analyst.collector --list       # show stored alerts
"""

from __future__ import annotations

import argparse
import hashlib
import time
from datetime import datetime, timezone
from typing import Callable

from rich.console import Console
from rich.table import Table

from .alert_store import AlertStore
from .config import settings
from .models import Alert
from .splunk_client import SplunkClient, SplunkError

# Your 9 detections + the catalog details. time_epoch = the hit's time as a plain number.
ALERT_QUERY = (
    "`soc_detection_hits`"
    " | lookup detection_catalog.csv det_id OUTPUT detection_name, tactic, severity"
    " | eval time_epoch=_time"
)

# DET-001 and DET-002 count events in 5-minute buckets. A bucket is only complete once
# its 5 minutes are over, so these hits must wait until the bucket has closed.
BUCKET_SECONDS = 300
BUCKETED_DETECTIONS = {"DET-001", "DET-002"}


def _first(value) -> str:
    """Splunk returns a list when a field has several values; take the first one."""
    if isinstance(value, list):
        return str(value[0]) if value else ""
    return "" if value is None else str(value)


def make_alert_id(det_id: str, host: str, epoch: float, detail: str) -> str:
    """Same hit -> same ID, on every run. That's how duplicates are recognised."""
    fingerprint = f"{det_id}|{host}|{epoch:.3f}|{detail}"
    return "ALT-" + hashlib.sha1(fingerprint.encode()).hexdigest()[:10]


def row_to_alert(row: dict) -> Alert:
    """Convert one row of Splunk results into an Alert."""
    epoch = float(_first(row.get("time_epoch")))
    det_id = _first(row.get("det_id"))
    host = _first(row.get("host")) or "unknown"
    detail = _first(row.get("detail")) or "(no detail)"
    return Alert(
        alert_id=make_alert_id(det_id, host, epoch, detail),
        det_id=det_id,
        detection_name=_first(row.get("detection_name")) or det_id,
        mitre=_first(row.get("mitre")),
        tactic=_first(row.get("tactic")) or "Unknown",
        severity=_first(row.get("severity")) or "Unknown",
        host=host,
        time=datetime.fromtimestamp(epoch, tz=timezone.utc),
        detail=detail,
    )


def is_ready(alert: Alert, now: float, settle_seconds: int) -> bool:
    """Is this hit old enough that its data is complete?"""
    ready_at = alert.time.timestamp() + settle_seconds
    if alert.det_id in BUCKETED_DETECTIONS:
        ready_at += BUCKET_SECONDS  # wait for the 5-minute bucket to close
    return now >= ready_at


class Collector:
    def __init__(
        self,
        splunk: SplunkClient,
        store: AlertStore,
        settle_seconds: int = settings.collector_settle_seconds,
        overlap_seconds: int = settings.collector_overlap_seconds,
        first_lookback_seconds: int = settings.collector_first_lookback_seconds,
        clock: Callable[[], float] = time.time,  # tests replace the clock
    ) -> None:
        self.splunk = splunk
        self.store = store
        self.settle_seconds = settle_seconds
        self.overlap_seconds = overlap_seconds
        self.first_lookback_seconds = first_lookback_seconds
        self.clock = clock

    def search_start(self, all_time: bool = False) -> int:
        """Where this run's search should start (epoch seconds)."""
        if all_time:
            return 0
        checkpoint = self.store.get_checkpoint()
        now = self.clock()
        start = (checkpoint - self.overlap_seconds) if checkpoint else (now - self.first_lookback_seconds)
        # Round down to a 5-minute boundary so DET-001/002 buckets are never cut in half
        # (half a bucket would give a smaller count and look like a different hit).
        return max(0, int(start // BUCKET_SECONDS * BUCKET_SECONDS))

    def run_once(self, all_time: bool = False) -> tuple[list[Alert], int]:
        """One collection pass. Returns (new alerts, number of hits still settling)."""
        now = self.clock()
        start = self.search_start(all_time)
        rows = self.splunk.search(ALERT_QUERY, earliest=str(start), latest="now", max_results=5000)

        new_alerts: list[Alert] = []
        waiting = 0
        for row in rows:
            alert = row_to_alert(row)
            if not is_ready(alert, now, self.settle_seconds):
                waiting += 1  # picked up by a later run (the overlap covers it)
                continue
            if self.store.add_if_new(alert):
                new_alerts.append(alert)

        self.store.set_checkpoint(now)
        return sorted(new_alerts, key=lambda a: a.time), waiting


# ---------------------------------------------------------------------------
console = Console()


def _alert_table(title: str, alerts: list[Alert], with_status: dict[str, str] | None = None) -> Table:
    table = Table(title=title)
    for column in ("alert_id", "time (local)", "det_id", "detection", "severity", "host", "detail"):
        table.add_column(column)
    if with_status is not None:
        table.add_column("status")
    for a in alerts:
        cells = [
            a.alert_id,
            a.time.astimezone().strftime("%Y-%m-%d %H:%M:%S"),
            a.det_id,
            a.detection_name,
            a.severity,
            a.host,
            a.detail,
        ]
        if with_status is not None:
            cells.append(with_status.get(a.alert_id, ""))
        table.add_row(*cells)
    return table


def main() -> int:
    parser = argparse.ArgumentParser(description="Collect new detection hits from Splunk.")
    parser.add_argument("--all-time", action="store_true", help="search all history, not just since the last run")
    parser.add_argument("--list", action="store_true", help="only show the stored alerts")
    args = parser.parse_args()

    store = AlertStore(settings.db_path)
    try:
        if args.list:
            statuses: dict[str, str] = {}
            alerts = []
            for status in ("new", "investigating", "done", "failed"):
                for a in store.list(status):
                    alerts.append(a)
                    statuses[a.alert_id] = status
            alerts.sort(key=lambda a: a.time)
            console.print(_alert_table(f"Stored alerts ({len(alerts)})", alerts, statuses))
            return 0

        with SplunkClient() as splunk:
            new_alerts, waiting = Collector(splunk, store).run_once(all_time=args.all_time)

        if new_alerts:
            console.print(_alert_table(f"{len(new_alerts)} new alert(s)", new_alerts))
        else:
            console.print("[green]No new alerts.[/green]")
        if waiting:
            console.print(f"[yellow]{waiting} hit(s) are still settling; a later run will pick them up.[/yellow]")
        console.print(f"Alert database: {settings.db_path}  ->  {store.counts()}")
        return 0
    except SplunkError as exc:
        console.print(f"[red]Splunk error:[/red] {exc}")
        console.print("Is Splunk running?  Check with:  Get-Service splunkd")
        return 1
    finally:
        store.close()


if __name__ == "__main__":
    raise SystemExit(main())

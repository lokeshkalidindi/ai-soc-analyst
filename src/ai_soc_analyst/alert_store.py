"""Local alert database (SQLite).

Keeps track of:
  * every alert the collector has seen, so the same hit is never investigated twice
  * each alert's status: new -> investigating -> done (or failed)
  * the checkpoint: when the collector last ran, so it can catch up after a break
  * which case reports were already sent to Splunk (Phase 5)

SQLite is built into Python: the whole database is one file (data/alerts.db).
"""

from __future__ import annotations

import sqlite3
from pathlib import Path

from .models import Alert

STATUSES = ("new", "investigating", "done", "failed")

_SCHEMA = """
CREATE TABLE IF NOT EXISTS alerts (
    alert_id       TEXT PRIMARY KEY,
    det_id         TEXT NOT NULL,
    detection_name TEXT NOT NULL,
    mitre          TEXT NOT NULL,
    tactic         TEXT NOT NULL,
    severity       TEXT NOT NULL,
    host           TEXT NOT NULL,
    time           TEXT NOT NULL,
    detail         TEXT NOT NULL,
    status         TEXT NOT NULL DEFAULT 'new',
    collected_at   TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE TABLE IF NOT EXISTS meta (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS published_reports (
    report_key   TEXT PRIMARY KEY,
    published_at TEXT NOT NULL DEFAULT (datetime('now'))
);
"""

_ALERT_FIELDS = list(Alert.model_fields)


class AlertStore:
    def __init__(self, path: Path | str) -> None:
        path = Path(path)
        if str(path) != ":memory:":
            path.parent.mkdir(parents=True, exist_ok=True)
        self._db = sqlite3.connect(path)
        self._db.row_factory = sqlite3.Row
        self._db.executescript(_SCHEMA)

    def close(self) -> None:
        self._db.close()

    # ---- checkpoint -----------------------------------------------------------
    def get_checkpoint(self) -> float | None:
        row = self._db.execute("SELECT value FROM meta WHERE key='checkpoint'").fetchone()
        return float(row["value"]) if row else None

    def set_checkpoint(self, epoch: float) -> None:
        with self._db:
            self._db.execute(
                "INSERT INTO meta(key, value) VALUES('checkpoint', ?) "
                "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                (str(epoch),),
            )

    # ---- alerts -------------------------------------------------------------
    def add_if_new(self, alert: Alert) -> bool:
        """Save the alert. Returns True if it was new, False if already known."""
        data = alert.model_dump()
        data["time"] = alert.time.isoformat()
        columns = ", ".join(_ALERT_FIELDS)
        placeholders = ", ".join(f":{name}" for name in _ALERT_FIELDS)
        with self._db:
            cursor = self._db.execute(
                f"INSERT OR IGNORE INTO alerts ({columns}) VALUES ({placeholders})", data
            )
        return cursor.rowcount == 1

    def list(self, status: str | None = None) -> list[Alert]:
        query = "SELECT * FROM alerts"
        params: tuple = ()
        if status:
            query += " WHERE status = ?"
            params = (status,)
        query += " ORDER BY time"
        rows = self._db.execute(query, params).fetchall()
        return [Alert(**{name: row[name] for name in _ALERT_FIELDS}) for row in rows]

    def set_status(self, alert_id: str, status: str) -> None:
        if status not in STATUSES:
            raise ValueError(f"Unknown status {status!r}, expected one of {STATUSES}")
        with self._db:
            self._db.execute("UPDATE alerts SET status=? WHERE alert_id=?", (status, alert_id))

    # ---- reports sent to Splunk (Phase 5) --------------------------------------
    def is_published(self, report_key: str) -> bool:
        row = self._db.execute("SELECT 1 FROM published_reports WHERE report_key=?", (report_key,)).fetchone()
        return row is not None

    def mark_published(self, report_key: str) -> None:
        with self._db:
            self._db.execute("INSERT OR IGNORE INTO published_reports(report_key) VALUES(?)", (report_key,))

    def reset_status(self, from_status: str, to_status: str) -> int:
        """Move every alert with one status to another. Returns how many changed.
        Used by the runner, e.g. to put interrupted investigations back in the queue."""
        if from_status not in STATUSES or to_status not in STATUSES:
            raise ValueError("unknown status")
        with self._db:
            cursor = self._db.execute("UPDATE alerts SET status=? WHERE status=?", (to_status, from_status))
        return cursor.rowcount

    def counts(self) -> dict[str, int]:
        rows = self._db.execute("SELECT status, COUNT(*) AS n FROM alerts GROUP BY status")
        return {row["status"]: row["n"] for row in rows}

"""Phase 5: publishes saved case reports (data/reports/*.json) to Splunk.

Each report is sent once. The alert database remembers what was already sent, so
running this again only sends new or re-investigated reports.

Run with:
  uv run python -m ai_soc_analyst.publish
"""

from __future__ import annotations

from pathlib import Path

from rich.console import Console

from .alert_store import AlertStore
from .config import settings
from .report import CaseReport
from .splunk_writer import SplunkReportWriter, SplunkWriteError

console = Console()


def report_key(report: CaseReport) -> str:
    """A re-investigation of the same alert has a new created_at, so it is sent again."""
    return f"{report.alert_id}|{report.created_at.isoformat()}"


def publish_report(report: CaseReport, writer: SplunkReportWriter, store: AlertStore) -> bool:
    """Send one report if it wasn't sent before. Returns True if it was sent now."""
    key = report_key(report)
    if store.is_published(key):
        return False
    writer.send(report)
    store.mark_published(key)
    return True


def publish_folder(folder: Path, writer: SplunkReportWriter, store: AlertStore) -> tuple[int, int]:
    """Send every unsent report in the folder. Returns (sent, already_sent)."""
    sent = skipped = 0
    for path in sorted(folder.glob("ALT-*.json")):
        report = CaseReport.model_validate_json(path.read_text(encoding="utf-8"))
        if publish_report(report, writer, store):
            sent += 1
            console.print(f"  sent {report.alert_id}  {report.verdict:<10} {report.det_id} {report.detection_name}")
        else:
            skipped += 1
    return sent, skipped


def main() -> int:
    store = AlertStore(settings.db_path)
    try:
        with SplunkReportWriter() as writer:
            sent, skipped = publish_folder(settings.reports_dir, writer, store)
    except SplunkWriteError as exc:
        console.print(f"[red]Could not send to Splunk:[/red] {exc}")
        console.print("Is Splunk running?  Check with:  Get-Service splunkd")
        return 1
    finally:
        store.close()
    console.print(f"[green]Done.[/green] {sent} report(s) sent, {skipped} already in Splunk.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

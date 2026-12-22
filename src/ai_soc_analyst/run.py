"""Phase 6: the runner - the whole pipeline in one loop.

Every round (default every 60 seconds):
  1. collect   new detection hits from Splunk           (collector.py)
  2. investigate up to N new alerts, newest first       (agent.py)
  3. publish   every report not yet in Splunk           (publish.py -> dashboard)

Start it once, then attack whenever you like: reports appear on the dashboard by themselves.
Stop it with Ctrl+C. An investigation that was interrupted is put back in the queue on
the next start, so nothing is lost.

Run with:
  uv run python -m ai_soc_analyst.run                 # keep running
  uv run python -m ai_soc_analyst.run --once          # one round, then stop (for testing)
  uv run python -m ai_soc_analyst.run --retry-failed  # also retry alerts that failed before
"""

from __future__ import annotations

import argparse
import time
from datetime import datetime
from pathlib import Path
from typing import Callable

from rich.console import Console

from .agent import Agent, save_report
from .alert_store import AlertStore
from .collector import Collector
from .config import settings
from .inventory import Inventory
from .publish import publish_folder
from .splunk_client import SplunkClient, SplunkError
from .splunk_writer import SplunkReportWriter, SplunkWriteError

console = Console()


def log(text: str) -> None:
    """Print a timestamped line and keep a copy in data/runner.log."""
    line = f"{datetime.now():%Y-%m-%d %H:%M:%S}  {text}"
    console.print(line, markup=False, highlight=False)
    settings.data_dir.mkdir(parents=True, exist_ok=True)
    with open(settings.data_dir / "runner.log", "a", encoding="utf-8") as f:
        f.write(line + "\n")


class Runner:
    def __init__(
        self,
        collector,
        agent,
        store: AlertStore,
        writer_factory: Callable[[], SplunkReportWriter],
        reports_dir: Path,
        max_per_round: int = settings.runner_max_per_round,
        log: Callable[[str], None] = log,
    ) -> None:
        self.collector = collector
        self.agent = agent
        self.store = store
        self.writer_factory = writer_factory
        self.reports_dir = reports_dir
        self.max_per_round = max_per_round
        self.log = log

    def recover(self, retry_failed: bool = False) -> None:
        """Put alerts that were being investigated when the runner stopped back in the queue."""
        resumed = self.store.reset_status("investigating", "new")
        if resumed:
            self.log(f"recovered {resumed} interrupted investigation(s)")
        if retry_failed:
            retried = self.store.reset_status("failed", "new")
            if retried:
                self.log(f"retrying {retried} failed investigation(s)")

    def round(self) -> dict:
        """One collect -> investigate -> publish round. Never raises: problems are logged."""
        stats = {"collected": 0, "investigated": 0, "failed": 0, "sent": 0}

        # 1. Collect
        try:
            new_alerts, waiting = self.collector.run_once()
            stats["collected"] = len(new_alerts)
            for alert in new_alerts:
                self.log(f"NEW ALERT {alert.alert_id} {alert.det_id} {alert.detail[:80]}")
            if waiting:
                self.log(f"{waiting} hit(s) still settling, next round will pick them up")
        except SplunkError as exc:
            self.log(f"collector: Splunk error, will retry next round: {exc}")

        # 2. Investigate (newest first, so a live attack is not stuck behind old alerts)
        queue = sorted(self.store.list("new"), key=lambda a: a.time, reverse=True)
        for alert in queue[: self.max_per_round]:
            self.store.set_status(alert.alert_id, "investigating")
            self.log(f"investigating {alert.alert_id} {alert.det_id} ...")
            try:
                result = self.agent.investigate(alert)
            except Exception as exc:  # Ollama or Splunk problem: keep going with the next round
                self.store.set_status(alert.alert_id, "failed")
                stats["failed"] += 1
                self.log(f"  FAILED {alert.alert_id}: {exc}")
                continue
            if result.report is None:
                self.store.set_status(alert.alert_id, "failed")
                stats["failed"] += 1
                self.log(f"  FAILED {alert.alert_id}: {result.error}")
                continue
            save_report(result.report, self.reports_dir)
            self.store.set_status(alert.alert_id, "done")
            stats["investigated"] += 1
            r = result.report
            self.log(f"  {r.verdict.upper()} severity={r.severity} status={r.status} "
                     f"({r.duration_seconds}s)")
        if len(queue) > self.max_per_round:
            self.log(f"{len(queue) - self.max_per_round} alert(s) waiting for the next round")

        # 3. Publish everything not yet in Splunk (also retries earlier failed sends)
        try:
            with self.writer_factory() as writer:
                stats["sent"], _ = publish_folder(self.reports_dir, writer, self.store)
        except SplunkWriteError as exc:
            self.log(f"publish: could not send to Splunk, will retry next round: {exc}")
        return stats


# ---------------------------------------------------------------------------
def preflight(splunk: SplunkClient, llm, model: str) -> bool:
    """Check Splunk and Ollama before starting, with a clear message if something is off."""
    ok = True
    try:
        info = splunk.server_info()
        log(f"Splunk OK: version {info['version']}, license {info['activeLicenseGroup']}")
    except SplunkError as exc:
        log(f"Splunk NOT reachable: {exc}\n    Start it with:  Start-Service splunkd")
        ok = False
    try:
        names = [m.model for m in llm.list().models]
        if any(name == model or name.startswith(model + ":") for name in names):
            log(f"Ollama OK: model {model} is available")
        else:
            log(f"Ollama is running but model {model} is missing. Pull it with:  ollama pull {model}")
            ok = False
    except Exception as exc:
        log(f"Ollama NOT reachable: {exc}\n    Open the Ollama app, then check with:  ollama list")
        ok = False
    return ok


def main() -> int:
    parser = argparse.ArgumentParser(description="Collect, investigate and publish alerts in a loop.")
    parser.add_argument("--once", action="store_true", help="run one round and stop")
    parser.add_argument("--interval", type=int, default=settings.runner_interval_seconds,
                        help="seconds between rounds (default 60)")
    parser.add_argument("--max-per-round", type=int, default=settings.runner_max_per_round,
                        help="investigations per round (default 3)")
    parser.add_argument("--retry-failed", action="store_true", help="retry alerts that failed before")
    parser.add_argument("--model", default=settings.ollama_model)
    parser.add_argument("--think", action="store_true")
    args = parser.parse_args()

    from ollama import Client

    llm = Client(host=settings.ollama_host, timeout=settings.ollama_timeout)
    store = AlertStore(settings.db_path)
    try:
        with SplunkClient() as splunk:
            log(f"AI SOC analyst runner starting (model {args.model}, think={args.think}, "
                f"every {args.interval}s, up to {args.max_per_round} investigations per round)")
            if not preflight(splunk, llm, args.model):
                return 1
            runner = Runner(
                collector=Collector(splunk, store),
                agent=Agent(llm, splunk, Inventory.load(), model=args.model, think=args.think),
                store=store,
                writer_factory=SplunkReportWriter,
                reports_dir=settings.reports_dir,
                max_per_round=args.max_per_round,
            )
            runner.recover(retry_failed=args.retry_failed)
            while True:
                stats = runner.round()
                log(f"round done: {stats}  queue={store.counts()}")
                if args.once:
                    return 0
                time.sleep(args.interval)
    except KeyboardInterrupt:
        log("stopped by user (Ctrl+C). Interrupted work will resume on the next start.")
        return 0
    finally:
        store.close()


if __name__ == "__main__":
    raise SystemExit(main())

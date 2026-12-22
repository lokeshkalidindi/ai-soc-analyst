"""Phase 3 check: run every investigation tool for one stored alert and show the output.

Run with:
  uv run python -m ai_soc_analyst.check_tools                  # list alert IDs
  uv run python -m ai_soc_analyst.check_tools ALT-291cde0480   # run all tools for that alert
"""

import sys

from rich.console import Console
from rich.panel import Panel

from .alert_store import AlertStore
from .config import settings
from .inventory import Inventory
from .splunk_client import SplunkClient, SplunkError
from .tools import InvestigationTools, alert_entities

console = Console()


def show(title: str, text: str) -> None:
    console.print(Panel(text, title=title, subtitle=f"{len(text)} chars ~ {len(text) // 4} tokens"))


def main() -> int:
    store = AlertStore(settings.db_path)
    alerts = {a.alert_id: a for status in ("new", "investigating", "done", "failed")
              for a in store.list(status)}
    store.close()

    if len(sys.argv) < 2 or sys.argv[1] not in alerts:
        console.print("Usage: uv run python -m ai_soc_analyst.check_tools <alert_id>\n")
        for a in sorted(alerts.values(), key=lambda a: a.time):
            console.print(f"  {a.alert_id}  {a.det_id}  {a.detail[:70]}")
        return 1

    alert = alerts[sys.argv[1]]
    entities = alert_entities(alert)
    console.print(f"[bold]{alert.alert_id}[/bold] {alert.det_id} {alert.detection_name}: {alert.detail}")
    console.print(f"Entities found in the alert: {entities}\n")

    try:
        with SplunkClient() as splunk:
            tools = InvestigationTools(splunk, alert, Inventory.load())
            show("host_timeline", tools.run("host_timeline", {}))
            for user in entities["users"][:2]:
                show(f"user_activity({user})", tools.run("user_activity", {"user": user}))
            for ip in entities["ips"][:2]:
                show(f"ip_activity({ip})", tools.run("ip_activity", {"ip": ip}))
            for keyword in entities["keywords"][:2]:
                show(f"process_activity({keyword})", tools.run("process_activity", {"keyword": keyword}))
    except SplunkError as exc:
        console.print(f"[red]Splunk error:[/red] {exc}")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

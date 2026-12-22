"""Phase 1 check: can Python talk to Splunk?

Run with:  uv run python -m ai_soc_analyst.check_splunk
"""

from rich.console import Console
from rich.table import Table

from .splunk_client import SplunkClient, SplunkError

console = Console()


def main() -> int:
    try:
        with SplunkClient() as splunk:
            # 1. Is Splunk reachable?
            info = splunk.server_info()
            console.print(
                f"[green]1. Connected[/green] to Splunk {info['version']} "
                f"(license: {info['activeLicenseGroup']}, health: {info.get('health_info', '?')})"
            )

            # 2. Can we run a simple search?
            rows = splunk.search('| makeresults | eval message="hello from python"')
            console.print(f"[green]2. Test search OK:[/green] {rows[0]['message']}")

            # 3. Can we run the real alert source (your 9 detections)?
            hits = splunk.search(
                "`soc_detection_hits` | stats count by det_id | sort det_id",
                earliest="0",  # all time
            )
            table = Table(title="3. soc_detection_hits (all time)")
            table.add_column("det_id")
            table.add_column("hits", justify="right")
            for row in hits:
                table.add_row(row["det_id"], row["count"])
            console.print(table)

            # 4. The safety guard refuses commands that change data.
            try:
                splunk.search("index=ai_triage | delete")
                console.print("[red]4. Safety guard FAILED: delete was allowed[/red]")
                return 1
            except ValueError:
                console.print("[green]4. Safety guard OK:[/green] '| delete' was refused")

    except SplunkError as exc:
        console.print(f"[red]Splunk error:[/red] {exc}")
        console.print("Is Splunk running?  Check with:  Get-Service splunkd")
        return 1

    console.print("[bold green]Phase 1 check passed.[/bold green]")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

"""Phase 7: run the AI on every labelled alert and score it against the ground truth.

Each run is saved separately, so different models/settings can be compared:
  data/eval/<run name>/<alert_id>.json   full reports (local, not in Git)
  eval/runs/<run name>.csv              one line per alert (in Git)
  eval/results.md                       one summary block per run (in Git)

An interrupted run continues where it stopped if you start it again with the same --name.
Evaluation runs do NOT change alert statuses and do NOT send anything to Splunk/the dashboard.

Run with:
  uv run python -m ai_soc_analyst.evaluate --name qwen3-8b-baseline
  uv run python -m ai_soc_analyst.evaluate --name qwen35-9b --model qwen3.5:9b
  uv run python -m ai_soc_analyst.evaluate --name qwen3-8b-think --think
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import re
import subprocess
from datetime import datetime
from pathlib import Path

from rich.console import Console
from rich.table import Table

from .agent import Agent
from .alert_store import AlertStore
from .config import settings
from .inventory import Inventory
from .prompts import REPORT_INSTRUCTIONS, SYSTEM_PROMPT
from .report import CaseReport
from .scoring import AlertScore, load_ground_truth, score_alert, summarise
from .splunk_client import SplunkClient, SplunkError

console = Console()
GROUND_TRUTH = Path("eval") / "ground_truth.csv"
RUNS_DIR = Path("eval") / "runs"
RESULTS_MD = Path("eval") / "results.md"


def code_version() -> str:
    """Git commit + a short fingerprint of the prompts, so every result can be traced back."""
    try:
        commit = subprocess.run(["git", "rev-parse", "--short", "HEAD"], capture_output=True,
                                text=True, timeout=5).stdout.strip() or "unknown"
    except (OSError, subprocess.SubprocessError):
        commit = "unknown"
    prompt_hash = hashlib.sha1((SYSTEM_PROMPT + REPORT_INSTRUCTIONS).encode()).hexdigest()[:8]
    return f"commit {commit}, prompts {prompt_hash}"


def write_run_csv(path: Path, scores: list[AlertScore]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(["alert_id", "expected", "verdict", "verdict_correct", "severity", "severity_ok",
                         "mitre_given", "mitre_hit", "extra_mitre", "status", "seconds"])
        for s in scores:
            writer.writerow([s.alert_id, s.expected, s.verdict, s.verdict_correct, s.severity, s.severity_ok,
                             " ".join(s.mitre_given), s.mitre_hit, s.extra_mitre, s.status, s.seconds])


def append_results_md(name: str, settings_text: str, summary: dict[str, str]) -> None:
    RESULTS_MD.parent.mkdir(parents=True, exist_ok=True)
    if not RESULTS_MD.exists():
        RESULTS_MD.write_text("# Evaluation results\n\nOne block per evaluation run. "
                              "Scoring rules: see src/ai_soc_analyst/scoring.py.\n", encoding="utf-8")
    lines = [f"\n## {name}\n", f"{settings_text}\n", "| Metric | Result |", "|---|---|"]
    lines += [f"| {k} | {v} |" for k, v in summary.items()]
    with open(RESULTS_MD, "a", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")


def main() -> int:
    parser = argparse.ArgumentParser(description="Evaluate the AI analyst against the ground truth.")
    parser.add_argument("--name", required=True, help="a name for this run, e.g. qwen3-8b-baseline")
    parser.add_argument("--set", default="dev", choices=["dev", "test", "all"])
    parser.add_argument("--model", default=settings.ollama_model)
    parser.add_argument("--think", action="store_true")
    args = parser.parse_args()
    if not re.fullmatch(r"[A-Za-z0-9._-]{1,60}", args.name):
        console.print("--name may only contain letters, digits, '.', '_' and '-'")
        return 1

    truths = {k: t for k, t in load_ground_truth(GROUND_TRUTH).items() if args.set in ("all", t.set)}
    store = AlertStore(settings.db_path)
    alerts = {a.alert_id: a for s in ("new", "investigating", "done", "failed") for a in store.list(s)}
    store.close()
    missing = [a for a in truths if a not in alerts]
    if missing:
        console.print(f"[yellow]Not in the alert database, skipped:[/yellow] {', '.join(missing)}")

    run_dir = settings.data_dir / "eval" / args.name
    run_dir.mkdir(parents=True, exist_ok=True)
    version = code_version()
    settings_text = (f"Model `{args.model}`, think={args.think}, num_ctx={settings.ollama_num_ctx}, "
                     f"set={args.set}, {version}, run {datetime.now():%Y-%m-%d %H:%M}")
    console.print(f"[bold]Evaluation run '{args.name}'[/bold]: {settings_text}\n")

    from ollama import Client

    scores: list[AlertScore] = []
    failed = 0
    todo = [a for a in truths if a in alerts]
    try:
        with SplunkClient() as splunk:
            agent = Agent(Client(host=settings.ollama_host, timeout=settings.ollama_timeout),
                          splunk, Inventory.load(), model=args.model, think=args.think)
            for number, alert_id in enumerate(todo, 1):
                saved = run_dir / f"{alert_id}.json"
                if saved.exists():  # resume an interrupted run
                    report = CaseReport.model_validate_json(saved.read_text(encoding="utf-8"))
                    note = "(saved earlier)"
                else:
                    result = agent.investigate(alerts[alert_id])
                    if result.report is None:
                        failed += 1
                        console.print(f"[{number}/{len(todo)}] {alert_id} [red]FAILED[/red]: {result.error}")
                        continue
                    report = result.report
                    saved.write_text(report.model_dump_json(indent=2), encoding="utf-8")
                    note = f"({report.duration_seconds}s)"
                score = score_alert(truths[alert_id], report)
                scores.append(score)
                mark = "[green]OK[/green]  " if score.verdict_correct else "[red]WRONG[/red]"
                console.print(f"[{number}/{len(todo)}] {mark} {alert_id} expected {score.expected:<9} "
                              f"got {score.verdict:<10} sev={score.severity:<8} {note}")
    except SplunkError as exc:
        console.print(f"[red]Splunk error:[/red] {exc}\nFinished alerts are saved; run again with the same --name.")
        return 1
    except KeyboardInterrupt:
        console.print("\nStopped. Finished alerts are saved; run again with the same --name to continue.")
        return 1

    summary = summarise(scores, failed)
    table = Table(title=f"Results: {args.name}")
    table.add_column("Metric")
    table.add_column("Result", justify="right")
    for key, value in summary.items():
        table.add_row(key, value)
    console.print()
    console.print(table)

    write_run_csv(RUNS_DIR / f"{args.name}.csv", scores)
    append_results_md(args.name, settings_text, summary)
    console.print(f"Saved: {RUNS_DIR / (args.name + '.csv')} and {RESULTS_MD}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

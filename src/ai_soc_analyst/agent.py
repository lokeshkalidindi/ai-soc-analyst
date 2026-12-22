"""Phase 4: the AI investigation agent.

For one alert:
  1. Give the model the alert + a host timeline (so it never starts blind).
  2. Loop: the model asks for tools, Python runs them, results go back to the model.
     Stops when the model says DONE, after agent_max_rounds rounds, or when the
     conversation gets close to the context limit.
  3. Ask for the report as JSON. Ollama forces the exact ReportDraft shape.
  4. Python checks the draft (grounding, MITRE IDs) and builds the final CaseReport.

Run with:
  uv run python -m ai_soc_analyst.agent                       # list alerts
  uv run python -m ai_soc_analyst.agent ALT-d9acebad7e        # investigate one alert
  uv run python -m ai_soc_analyst.agent ALT-d9acebad7e --model qwen3.5:9b --think
"""

from __future__ import annotations

import argparse
import json
import time
from dataclasses import dataclass, field
from typing import Callable

from pydantic import ValidationError
from rich.console import Console
from rich.panel import Panel

from .alert_store import AlertStore
from .config import settings
from .inventory import Inventory
from .models import Alert
from .prompts import FORCE_STOP, REPORT_INSTRUCTIONS, SYSTEM_PROMPT, TOOL_SCHEMAS
from .report import CaseReport, ReportDraft, finalize_report
from .publish import publish_report
from .splunk_client import SplunkClient, SplunkError
from .splunk_writer import SplunkReportWriter, SplunkWriteError
from .tools import InvestigationTools, alert_entities

# The whole conversation must fit in the 8K-token context with room left for the report.
# ~4 characters per token: 22,000 chars is about 5,500 tokens.
MAX_CONVERSATION_CHARS = 22_000
MAX_TOOL_CALLS_PER_ROUND = 3


def wrap_tool_result(name: str, text: str) -> str:
    """Mark tool output clearly as data, so instructions hidden in logs are not obeyed."""
    return f'<tool_result tool="{name}">\n{text}\n</tool_result>'


def alert_message(alert: Alert, timeline: str) -> str:
    entities = alert_entities(alert)
    local_time = alert.time.astimezone().strftime("%Y-%m-%d %H:%M:%S")
    return (
        f"ALERT {alert.alert_id}\n"
        f"Detection: {alert.det_id} {alert.detection_name} "
        f"(MITRE {alert.mitre}, tactic {alert.tactic}, default severity {alert.severity})\n"
        f"Host: {alert.host}\n"
        f"Time: {local_time}\n"
        f"Detail: {alert.detail}\n"
        f"Mentioned in the alert: users={entities['users'] or 'none'}, "
        f"IPs={entities['ips'] or 'none'}, programs/tasks={entities['keywords'] or 'none'}\n\n"
        f"{wrap_tool_result('host_timeline', timeline)}\n\n"
        "Investigate with the tools, then reply DONE."
    )


def _content(message) -> str:
    return (getattr(message, "content", None) or "") if not isinstance(message, dict) else message.get("content", "")


def _conversation_size(messages: list) -> int:
    return sum(len(_content(m)) for m in messages)


def _arguments(raw) -> dict:
    if isinstance(raw, str):
        try:
            raw = json.loads(raw)
        except json.JSONDecodeError:
            return {}
    return dict(raw or {})


@dataclass
class Investigation:
    """Everything that happened during one investigation (for display and debugging)."""

    report: CaseReport | None = None
    steps: list[str] = field(default_factory=list)
    error: str | None = None


class Agent:
    def __init__(
        self,
        llm,                               # ollama.Client (or a fake one in tests)
        splunk,
        inventory: Inventory,
        model: str = settings.ollama_model,
        think: bool = settings.ollama_think,
        num_ctx: int = settings.ollama_num_ctx,
        max_rounds: int = settings.agent_max_rounds,
        on_step: Callable[[str], None] | None = None,   # called with progress messages
    ) -> None:
        self.llm = llm
        self.splunk = splunk
        self.inventory = inventory
        self.model = model
        self.think = think
        self.num_ctx = num_ctx
        self.max_rounds = max_rounds
        self.on_step = on_step or (lambda text: None)

    def _chat(self, messages, **kwargs):
        return self.llm.chat(
            model=self.model,
            messages=messages,
            options={"num_ctx": self.num_ctx, "temperature": 0},
            **kwargs,
        )

    def investigate(self, alert: Alert) -> Investigation:
        started = time.monotonic()
        result = Investigation()

        def step(text: str) -> None:
            result.steps.append(text)
            self.on_step(text)

        tools = InvestigationTools(self.splunk, alert, self.inventory)
        timeline = tools.host_timeline()
        observed = [alert.detail, timeline]      # everything the model has seen (for grounding)
        tools_used = ["host_timeline()"]
        step(f"host_timeline() -> {len(timeline)} chars (given to the model up front)")

        messages: list = [
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": alert_message(alert, timeline)},
        ]
        already_run: dict[str, str] = {}

        # ---- 1. Investigation loop ------------------------------------------
        for round_number in range(1, self.max_rounds + 1):
            response = self._chat(messages, tools=TOOL_SCHEMAS, think=self.think)
            message = response.message
            messages.append(message)
            calls = list(getattr(message, "tool_calls", None) or [])
            if not calls:
                step(f"round {round_number}: model finished investigating")
                break

            for call in calls[:MAX_TOOL_CALLS_PER_ROUND]:
                name = call.function.name
                args = _arguments(call.function.arguments)
                label = f"{name}({', '.join(f'{k}={v}' for k, v in args.items())})"
                if label in already_run:
                    output = "You already ran this exact call. Use the earlier result."
                else:
                    output = tools.run(name, args)
                    already_run[label] = output
                    observed.append(output)
                    tools_used.append(label)
                step(f"round {round_number}: {label} -> {len(output)} chars")
                messages.append({"role": "tool", "tool_name": name, "content": wrap_tool_result(name, output)})

            if _conversation_size(messages) > MAX_CONVERSATION_CHARS:
                step("context nearly full: stopping the investigation")
                break
        else:
            step(f"reached the limit of {self.max_rounds} rounds")

        # ---- 2. The report (forced JSON shape) -----------------------------------
        messages.append({"role": "user", "content": REPORT_INSTRUCTIONS})
        draft = None
        for attempt in (1, 2):
            response = self._chat(messages, format=ReportDraft.model_json_schema(), think=False)
            raw = _content(response.message)
            try:
                draft = ReportDraft.model_validate_json(raw)
                break
            except ValidationError as exc:
                step(f"report attempt {attempt}: invalid JSON ({exc.error_count()} errors)")
                messages.append({"role": "assistant", "content": raw})
                messages.append({"role": "user", "content": f"That JSON was invalid:\n{exc}\nReturn the corrected JSON only."})

        if draft is None:
            result.error = "the model did not produce a valid report after 2 attempts"
            return result

        # ---- 3. Python's checks -----------------------------------------------
        result.report = finalize_report(
            draft, alert, "\n".join(observed), tools_used,
            model=self.model, think=self.think, duration_seconds=time.monotonic() - started,
        )
        step(f"report checked: {len(result.report.evidence)} evidence kept, "
             f"{len(result.report.rejected_evidence)} rejected, status={result.report.status}")
        return result


# ---------------------------------------------------------------------------
console = Console()


def save_report(report: CaseReport, folder=None) -> str:
    folder = folder or settings.reports_dir
    folder.mkdir(parents=True, exist_ok=True)
    path = folder / f"{report.alert_id}.json"
    path.write_text(report.model_dump_json(indent=2), encoding="utf-8")
    return str(path)


def show_report(report: CaseReport) -> None:
    colour = {"malicious": "red", "suspicious": "yellow", "benign": "green"}[report.verdict]
    lines = [
        f"[bold {colour}]{report.verdict.upper()}[/bold {colour}]  severity={report.severity}  "
        f"confidence={report.confidence}  status={report.status}",
        "",
        report.summary,
        "",
        f"[bold]Harmless explanation:[/bold] {report.benign_explanation}",
        f"[bold]Hostile explanation:[/bold] {report.hostile_explanation}",
        "",
        "[bold]Evidence[/bold]",
    ]
    lines += [f"  - {e.fact}\n      quote: {e.quote!r}" for e in report.evidence] or ["  (none)"]
    if report.rejected_evidence:
        lines.append("[bold red]Rejected evidence (quote not found in tool results)[/bold red]")
        lines += [f"  - {e.fact}\n      quote: {e.quote!r}" for e in report.rejected_evidence]
    lines.append("[bold]MITRE ATT&CK[/bold]")
    lines += [f"  - {m.id} {m.name}" for m in report.mitre_techniques] or ["  (none)"]
    lines.append("[bold]Recommended actions (for the analyst)[/bold]")
    lines += [f"  - {a}" for a in report.recommended_actions] or ["  (none)"]
    if report.unknowns:
        lines.append("[bold]Unknowns[/bold]")
        lines += [f"  - {u}" for u in report.unknowns]
    if report.review_reasons:
        lines.append("[bold]Review notes[/bold]")
        lines += [f"  - {r}" for r in report.review_reasons]
    lines.append(f"\nTools used: {', '.join(report.tools_used)}")
    lines.append(f"Model: {report.model} (think={report.think}), took {report.duration_seconds}s")
    console.print(Panel("\n".join(lines), title=f"{report.alert_id}  {report.det_id} {report.detection_name}"))


def main() -> int:
    parser = argparse.ArgumentParser(description="Investigate one alert with the AI agent.")
    parser.add_argument("alert_id", nargs="?")
    parser.add_argument("--model", default=settings.ollama_model)
    parser.add_argument("--think", action="store_true", help="let the model reason before answering (slower)")
    args = parser.parse_args()

    store = AlertStore(settings.db_path)
    alerts = {a.alert_id: a for s in ("new", "investigating", "done", "failed") for a in store.list(s)}
    if args.alert_id not in alerts:
        console.print("Usage: uv run python -m ai_soc_analyst.agent <alert_id> [--model M] [--think]\n")
        for a in sorted(alerts.values(), key=lambda a: a.time):
            console.print(f"  {a.alert_id}  {a.det_id}  {a.detail[:70]}")
        store.close()
        return 1

    from ollama import Client  # imported here so the tests don't need Ollama running

    alert = alerts[args.alert_id]
    console.print(f"[bold]Investigating {alert.alert_id}[/bold] {alert.det_id} {alert.detail}")
    console.print(f"Model: {args.model}, think={args.think}\n")
    store.set_status(alert.alert_id, "investigating")
    try:
        with SplunkClient() as splunk:
            agent = Agent(
                Client(host=settings.ollama_host, timeout=settings.ollama_timeout),
                splunk, Inventory.load(), model=args.model, think=args.think,
                on_step=lambda text: console.print(f"  [dim]{text}[/dim]"),
            )
            result = agent.investigate(alert)
        if result.report is None:
            store.set_status(alert.alert_id, "failed")
            console.print(f"[red]Investigation failed:[/red] {result.error}")
            return 1
        store.set_status(alert.alert_id, "done")
    except SplunkError as exc:
        store.set_status(alert.alert_id, "failed")
        console.print(f"[red]Splunk error:[/red] {exc}")
        return 1
    except Exception as exc:  # e.g. Ollama not running
        store.set_status(alert.alert_id, "failed")
        console.print(f"[red]Error:[/red] {exc}\nIs Ollama running?  Check with:  ollama list")
        return 1
    finally:
        store.close()

    console.print()
    show_report(result.report)
    console.print(f"Saved to {save_report(result.report)}")

    # Phase 5: send the report to Splunk (index=ai_triage) for the dashboard.
    store = AlertStore(settings.db_path)
    try:
        with SplunkReportWriter() as writer:
            publish_report(result.report, writer, store)
        console.print("Sent to Splunk: index=ai_triage")
    except SplunkWriteError as exc:
        console.print(f"[yellow]Report saved locally but not sent to Splunk:[/yellow] {exc}\n"
                      "Send it later with:  uv run python -m ai_soc_analyst.publish")
    finally:
        store.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

"""redteam CLI - thin HTTP client over the FastAPI backend (src/api/main.py).

No pipeline logic lives here: every command just calls the API and renders
the response. The point of this CLI is to make the agent pipeline's work
visible as it happens, not to reimplement it.
"""

from __future__ import annotations

import json
import os

import httpx
import typer
from rich.panel import Panel
from rich.table import Table

from src.cli.theme import SEVERITY_STYLE, console

app = typer.Typer(
    name="redteam",
    help="Autonomous Red-Team Testing Fleet - CLI for a running redteam-fleet server.",
    no_args_is_help=True,
)
reports_app = typer.Typer(help="Browse past scan reports.", no_args_is_help=True)
allowlist_app = typer.Typer(help="Manage authorized scan targets.", no_args_is_help=True)
app.add_typer(reports_app, name="reports")
app.add_typer(allowlist_app, name="allowlist")

DEFAULT_API_URL = os.environ.get("REDTEAM_API_URL", "http://localhost:8000")

STAGE_LABELS = {
    "recon": "Researcher - recon",
    "plan": "Planner - building test plan",
    "execute": "Executor - running tests",
    "review": "Reviewer - analyzing results",
    "done": "Done",
}


def _print_stage(stage: str, state: dict) -> None:
    label = STAGE_LABELS.get(stage, stage)
    console.print(f"\n[stage]> {label}[/stage]")

    if stage == "recon" and state.get("recon_findings"):
        for f in state["recon_findings"]:
            console.print(f"  [dim]-[/dim] {f['kind']}: {f['detail']}")
    elif stage == "plan" and state.get("planned_tests"):
        for t in state["planned_tests"]:
            console.print(f"  [accent]->[/accent] {t['test_type']} [dim]({t['target']})[/dim]")
    elif stage == "execute" and state.get("scan_results"):
        for r in state["scan_results"]:
            mark = "[success][OK][/success]" if r["tool_used"] != "none" else "[dim]--[/dim]"
            console.print(f"  {mark} {r['test_type']} [dim]({r['tool_used']})[/dim]")
    elif stage == "review":
        count = len(state.get("report", []))
        console.print(f"  [dim]{count} finding(s) so far[/dim]")


def _render_final_report(state: dict) -> None:
    report = state.get("report", [])
    chains = state.get("attack_chains", [])

    console.print()
    console.print(Panel(f"[brand]Scan complete: {state['target']}[/brand]", expand=False))

    if not report:
        console.print("[dim]No findings.[/dim]")
    else:
        table = Table(show_lines=True)
        table.add_column("Severity")
        table.add_column("Finding")
        table.add_column("Target")
        table.add_column("Remediation")
        for finding in report:
            style = SEVERITY_STYLE.get(finding["severity"], "")
            table.add_row(
                f"[{style}]{finding['severity'].upper()}[/{style}]",
                finding["title"],
                finding["target"],
                finding["remediation"],
            )
        console.print(table)

    if chains:
        console.print("\n[brand]Attack chains:[/brand]")
        for chain in chains:
            console.print(f"  [dim]>[/dim] {chain}")


@app.command()
def scan(
    target: str = typer.Argument(..., help="Target host/IP - must already be in the allowlist."),
    api_url: str = typer.Option(DEFAULT_API_URL, "--api-url", help="Base URL of a running redteam-fleet server."),
) -> None:
    """Run a scan and watch the agents work in real time."""
    console.print(Panel(f"[brand]redteam[/brand] scanning [accent]{target}[/accent]", expand=False))

    final_state = None
    try:
        with httpx.stream("GET", f"{api_url}/scan/stream", params={"target": target}, timeout=None) as response:
            if response.status_code != 200:
                console.print(f"[error]Server returned {response.status_code} before the scan could start.[/error]")
                raise typer.Exit(code=2)
            for line in response.iter_lines():
                if not line.startswith("data: "):
                    continue
                event = json.loads(line[len("data: ") :])
                if event["stage"] == "persisted":
                    console.print(f"\n[dim]Saved as report #{event['report_id']}[/dim]")
                    break
                _print_stage(event["stage"], event["state"])
                final_state = event["state"]
    except httpx.ConnectError:
        console.print(
            f"[error]Can't reach {api_url}.[/error] Is the server running? "
            f"Start it with: [accent]uvicorn src.api.main:app[/accent]"
        )
        raise typer.Exit(code=2)
    except httpx.HTTPError as exc:
        console.print(f"[error]Scan failed:[/error] {exc}")
        raise typer.Exit(code=2)

    if final_state is None:
        console.print("[error]Scan ended with no data - target may not be authorized. Check the allowlist.[/error]")
        raise typer.Exit(code=2)

    _render_final_report(final_state)

    severities = {f["severity"] for f in final_state.get("report", [])}
    if severities & {"high", "critical"}:
        raise typer.Exit(code=1)


@reports_app.command("list")
def reports_list(api_url: str = typer.Option(DEFAULT_API_URL, "--api-url")) -> None:
    """List past scans."""
    response = httpx.get(f"{api_url}/reports")
    response.raise_for_status()
    reports = response.json()

    if not reports:
        console.print("[dim]No reports yet.[/dim]")
        return

    table = Table()
    table.add_column("ID")
    table.add_column("Target")
    table.add_column("Findings")
    table.add_column("Created")
    for r in reports:
        table.add_row(str(r["id"]), r["target"], str(r["finding_count"]), r["created_at"])
    console.print(table)


@reports_app.command("show")
def reports_show(report_id: int, api_url: str = typer.Option(DEFAULT_API_URL, "--api-url")) -> None:
    """Show a specific report's findings."""
    response = httpx.get(f"{api_url}/reports/{report_id}")
    if response.status_code == 404:
        console.print(f"[error]No report with id {report_id}.[/error]")
        raise typer.Exit(code=1)
    response.raise_for_status()
    _render_final_report(response.json())


@allowlist_app.command("list")
def allowlist_list(api_url: str = typer.Option(DEFAULT_API_URL, "--api-url")) -> None:
    """List authorized targets."""
    response = httpx.get(f"{api_url}/allowlist")
    response.raise_for_status()
    entries = response.json()

    table = Table()
    table.add_column("Host")
    table.add_column("Note")
    table.add_column("Expires")
    for e in entries:
        table.add_row(e["host"], e["note"] or "", e["expires"] or "never")
    console.print(table)


@allowlist_app.command("add")
def allowlist_add(
    host: str,
    note: str = typer.Option(None, "--note"),
    expires: str = typer.Option(None, "--expires", help="YYYY-MM-DD"),
    api_url: str = typer.Option(DEFAULT_API_URL, "--api-url"),
) -> None:
    """Authorize a new target."""
    response = httpx.post(f"{api_url}/allowlist", json={"host": host, "note": note, "expires": expires})
    response.raise_for_status()
    console.print(f"[success]Added {host} to the allowlist.[/success]")


@allowlist_app.command("remove")
def allowlist_remove(host: str, api_url: str = typer.Option(DEFAULT_API_URL, "--api-url")) -> None:
    """Revoke a target's authorization."""
    response = httpx.request("DELETE", f"{api_url}/allowlist/{host}")
    if response.status_code == 404:
        console.print(f"[error]{host} isn't in the allowlist.[/error]")
        raise typer.Exit(code=1)
    response.raise_for_status()
    console.print(f"[success]Removed {host} from the allowlist.[/success]")


if __name__ == "__main__":
    app()

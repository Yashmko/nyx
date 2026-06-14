#!/usr/bin/env python3
"""Nyx CLI.

A small Click-based command-line interface that talks to the running FastAPI
backend. Provides scan control, reporting, audit verification, and a health
check with colorful, tabular output.

Usage:
    python cli/nyx.py scan
    python cli/nyx.py scan --interface eth0
    python cli/nyx.py scan --demo
    python cli/nyx.py report
    python cli/nyx.py report --export json
    python cli/nyx.py verify
    python cli/nyx.py status
"""

from __future__ import annotations

import json as _json
import os
from typing import Any, Dict, List, Optional

import click

try:
    import requests  # type: ignore
except Exception:  # pragma: no cover - fallback to urllib
    requests = None
    import urllib.request
    import urllib.error


DEFAULT_BASE = os.getenv("NYX_API", "http://localhost:8000")


# --------------------------------------------------------------------------- #
# HTTP helpers (requests if available, else urllib)
# --------------------------------------------------------------------------- #
def _get(base: str, path: str) -> Optional[Any]:
    url = f"{base}{path}"
    if requests is not None:
        try:
            resp = requests.get(url, timeout=5)
            resp.raise_for_status()
            return resp.json()
        except Exception as exc:
            raise click.ClickException(f"GET {path} failed: {exc}")
    # urllib fallback
    try:
        with urllib.request.urlopen(url, timeout=5) as r:  # type: ignore
            return _json.loads(r.read().decode("utf-8"))
    except Exception as exc:  # pragma: no cover
        raise click.ClickException(f"GET {path} failed: {exc}")


def _post(base: str, path: str, params: Optional[Dict[str, Any]] = None) -> Optional[Any]:
    url = f"{base}{path}"
    if requests is not None:
        try:
            resp = requests.post(url, params=params or {}, timeout=10)
            resp.raise_for_status()
            return resp.json()
        except Exception as exc:
            raise click.ClickException(f"POST {path} failed: {exc}")
    # urllib fallback
    try:
        if params:
            from urllib.parse import urlencode
            url = f"{url}?{urlencode(params)}"
        req = urllib.request.Request(url, method="POST")  # type: ignore
        with urllib.request.urlopen(req, timeout=10) as r:  # type: ignore
            return _json.loads(r.read().decode("utf-8"))
    except Exception as exc:  # pragma: no cover
        raise click.ClickException(f"POST {path} failed: {exc}")


def _risk_color(risk: float) -> str:
    if risk >= 70:
        return "red"
    if risk >= 40:
        return "yellow"
    return "green"


def _fmt_table(rows: List[List[str]], headers: List[str]) -> str:
    """Render a simple fixed-width table."""
    cols = len(headers)
    widths = [len(h) for h in headers]
    for row in rows:
        for i in range(cols):
            widths[i] = max(widths[i], len(str(row[i])))
    sep = "  "
    line = sep.join(h.ljust(widths[i]) for i, h in enumerate(headers))
    out = [line, sep.join("-" * widths[i] for i in range(cols))]
    for row in rows:
        out.append(sep.join(str(row[i]).ljust(widths[i]) for i in range(cols)))
    return "\n".join(out)


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #
@click.group()
@click.option("--base", default=DEFAULT_BASE, help="Backend base URL.")
@click.pass_context
def cli(ctx: click.Context, base: str) -> None:
    """Nyx — explainable live anomaly detector."""
    ctx.ensure_object(dict)
    ctx.obj["base"] = base.rstrip("/")


@cli.command()
@click.option("--interface", default=None, help="Capture interface for live mode (e.g. eth0).")
@click.option("--demo", is_flag=True, default=False, help="Force demo mode.")
@click.pass_context
def scan(ctx: click.Context, interface: Optional[str], demo: bool) -> None:
    """Start scanning. Demo mode is the default.

    The backend chooses its traffic source at startup via NYX_DEMO/NYX_INTERFACE.
    This command triggers activity and confirms the active mode; for live
    capture, start the backend with NYX_DEMO=0 and the desired interface.
    """
    base = ctx.obj["base"]
    health = _get(base, "/health")
    mode = health.get("mode", "unknown")

    if interface and not demo:
        click.secho(f"Requested live capture on {interface}.", fg="cyan")
        click.secho(
            "Note: live capture is selected at backend startup "
            "(NYX_DEMO=0, NYX_INTERFACE=" + interface + ").",
            fg="yellow",
        )
    else:
        click.secho("Demo mode.", fg="cyan")

    click.secho(f"Backend mode: {mode}", fg="green" if mode == "demo" else "cyan")

    # Nudge a demo event so the operator sees the pipeline react.
    if demo or not interface:
        result = _post(base, "/api/demo/trigger")
        click.secho(f"Triggered demo attack: {result.get('triggered')}", fg="magenta")

    click.secho("Scanning. View the dashboard at http://localhost:5173", fg="green")


@cli.command()
@click.option("--export", "export_fmt", type=click.Choice(["json"]), default=None,
              help="Export raw events as JSON.")
@click.option("--limit", default=20, help="Number of recent events to show.")
@click.pass_context
def report(ctx: click.Context, export_fmt: Optional[str], limit: int) -> None:
    """Show recent events as a table, or export as JSON."""
    base = ctx.obj["base"]
    data = _get(base, f"/api/events?limit={limit}")
    events = data.get("events", [])

    if export_fmt == "json":
        click.echo(_json.dumps(events, indent=2, default=str))
        return

    if not events:
        click.secho("No events recorded yet.", fg="yellow")
        return

    rows: List[List[str]] = []
    for e in events:
        risk = e.get("risk", 0)
        shap = e.get("shap") or []
        top = shap[0]["feature"] if shap else "-"
        rows.append([
            str(e.get("event_id", ""))[:8],
            str(round(risk)),
            "FLAG" if e.get("flagged") else "ok",
            (e.get("mitre") or {}).get("technique", "-"),
            top,
            str(e.get("curr_hash", ""))[:8],
        ])

    headers = ["event", "risk", "state", "technique", "top reason", "hash"]
    table = _fmt_table(rows, headers)

    # Print header/table, coloring risk per row afterwards is complex in a
    # fixed-width table, so colorize the FLAG state inline via a legend.
    click.echo(table)
    click.secho(f"\n{len(events)} event(s). Red = risk>=70, yellow = 40-69, green = <40.",
                fg="white")


@cli.command()
@click.pass_context
def verify(ctx: click.Context) -> None:
    """Verify the audit hash chain."""
    base = ctx.obj["base"]
    data = _get(base, "/api/audit")
    v = data.get("verification", {})
    intact = v.get("intact", False)
    count = v.get("count", 0)

    if intact:
        click.secho(f"✓ Chain intact · {count} events", fg="green", bold=True)
    else:
        click.secho(f"✗ Chain broken at {v.get('broken_at')}", fg="red", bold=True)
        if v.get("reason"):
            click.secho(f"  reason: {v['reason']}", fg="yellow")


@cli.command()
@click.pass_context
def status(ctx: click.Context) -> None:
    """Backend health check."""
    base = ctx.obj["base"]
    health = _get(base, "/health")
    stats = _get(base, "/api/stats")

    click.secho("Nyx status", fg="magenta", bold=True)
    click.echo(f"  status:    {health.get('status')}")
    click.echo(f"  mode:      {health.get('mode')}")
    click.echo(f"  agent:     {'on' if health.get('agent') else 'off'}")
    click.echo(f"  uptime:    {health.get('uptime')}s")
    click.echo(f"  processed: {stats.get('total_processed')}")
    click.echo(f"  flagged:   {stats.get('total_flagged')}")
    click.echo(f"  clients:   {stats.get('connected_clients')}")


if __name__ == "__main__":
    cli()

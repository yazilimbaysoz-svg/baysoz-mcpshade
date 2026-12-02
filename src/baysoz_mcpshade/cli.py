"""Command-line interface.

Baysöz Labs <baysozlabs@proton.me>
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import click

from . import __author__, __email__, __version__
from .differ import diff_snapshots
from .loader import LoaderError, load_snapshot
from .models import Finding, Severity, Snapshot
from .report import ATTRIBUTION, gate_passed, render_json, render_text
from .rules import rule_catalog, scan_snapshot
from .sarif import build_sarif

_EPILOG = (
    "Baysöz Labs <baysozlabs@proton.me>\n"
    "https://github.com/yazilimbaysoz-svg/baysoz-mcpshade"
)

_FORMATS = click.Choice(["text", "json", "sarif"], case_sensitive=False)
_FAIL_ON = click.Choice(
    ["info", "low", "medium", "high", "critical"], case_sensitive=False
)


def _emit(payload: str, output: str | None) -> None:
    if output and output != "-":
        Path(output).write_text(payload + "\n", encoding="utf-8")
        click.echo(f"wrote {output}")
        return
    click.echo(payload)


def _resolve_fail_on(value: str) -> Severity:
    try:
        return Severity.parse(value)
    except ValueError as exc:
        raise click.BadParameter(str(exc)) from exc


def _render(
    findings: tuple[Finding, ...],
    snapshot: Snapshot,
    *,
    command: str,
    fmt: str,
    fail_on: Severity,
) -> str:
    if fmt == "sarif":
        payload = build_sarif(snapshot, findings, invocation=command)
        return json.dumps(payload, indent=2, sort_keys=False)
    if fmt == "json":
        return render_json(
            findings,
            command=command,
            source=snapshot.source,
            servers=len(snapshot.servers),
            tools=len(snapshot.tools()),
            fail_on=fail_on,
        )
    return render_text(
        findings,
        command=command,
        source=snapshot.source,
        servers=len(snapshot.servers),
        tools=len(snapshot.tools()),
        fail_on=fail_on,
    )


def _finish(findings: tuple[Finding, ...], fail_on: Severity) -> None:
    if not gate_passed(findings, fail_on):
        sys.exit(1)


@click.group(
    context_settings={"help_option_names": ["-h", "--help"]},
    epilog=_EPILOG,
)
@click.version_option(
    version=__version__,
    prog_name="baysoz-mcpshade",
    message=f"%(prog)s {__version__} — {__author__} <{__email__}>",
)
def main() -> None:
    """Offline MCP tool-poisoning, shadowing and rug-pull oracle."""


@main.command()
@click.argument("path", type=click.Path())
@click.option("--format", "fmt", type=_FORMATS, default="text", show_default=True)
@click.option("--fail-on", "fail_on", type=_FAIL_ON, default="high", show_default=True)
@click.option("--output", "-o", type=click.Path(), default=None, help="Write report to a file.")
def scan(path: str, fmt: str, fail_on: str, output: str | None) -> None:
    """Scan an MCP configuration file or directory."""

    threshold = _resolve_fail_on(fail_on)
    try:
        snapshot = load_snapshot(path)
    except LoaderError as exc:
        raise click.ClickException(str(exc)) from exc
    findings = scan_snapshot(snapshot)
    _emit(_render(findings, snapshot, command="scan", fmt=fmt.lower(), fail_on=threshold), output)
    _finish(findings, threshold)


@main.command()
@click.argument("old", type=click.Path())
@click.argument("new", type=click.Path())
@click.option("--format", "fmt", type=_FORMATS, default="text", show_default=True)
@click.option("--fail-on", "fail_on", type=_FAIL_ON, default="high", show_default=True)
@click.option("--output", "-o", type=click.Path(), default=None, help="Write report to a file.")
def diff(old: str, new: str, fmt: str, fail_on: str, output: str | None) -> None:
    """Compare an approved MCP snapshot against a candidate (rug-pull gate)."""

    threshold = _resolve_fail_on(fail_on)
    try:
        before = load_snapshot(old)
        after = load_snapshot(new)
    except LoaderError as exc:
        raise click.ClickException(str(exc)) from exc
    findings = diff_snapshots(before, after)
    _emit(_render(findings, after, command="diff", fmt=fmt.lower(), fail_on=threshold), output)
    _finish(findings, threshold)


@main.command(name="rules")
@click.option("--format", "fmt", type=click.Choice(["text", "json"]), default="text")
@click.option("--output", "-o", type=click.Path(), default=None, help="Write catalog to a file.")
def rules_command(fmt: str, output: str | None) -> None:
    """List the deterministic rule catalog."""

    catalog = rule_catalog()
    if fmt == "json":
        payload = json.dumps(
            {
                "tool": "baysoz-mcpshade",
                "version": __version__,
                "attribution": ATTRIBUTION,
                "rules": [rule.to_dict() for rule in catalog],
            },
            indent=2,
            sort_keys=True,
        )
    else:
        lines = [
            f"baysoz-mcpshade {__version__} — {__author__} <{__email__}>",
            f"{len(catalog)} deterministic rules",
            "",
        ]
        for rule in catalog:
            lines.append(
                f"{rule.rule_id} [{rule.severity.label.upper()}] {rule.title} "
                f"(family={rule.family})"
            )
        lines.append("")
        lines.append(f"attribution: {__author__} <{__email__}>")
        payload = "\n".join(lines)
    _emit(payload, output)


if __name__ == "__main__":
    main()

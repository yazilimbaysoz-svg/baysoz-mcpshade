"""Human and machine report rendering.

Baysöz Labs <baysozlabs@proton.me>
"""

from __future__ import annotations

import json
from typing import Any

from . import __author__, __email__, __version__
from .models import Finding, Severity

ATTRIBUTION = {
    "name": __author__,
    "email": __email__,
    "project": "baysoz-mcpshade",
}

_SEVERITY_TAG = {
    Severity.CRITICAL: "CRIT",
    Severity.HIGH: "HIGH",
    Severity.MEDIUM: "MED ",
    Severity.LOW: "LOW ",
    Severity.INFO: "INFO",
}


def severity_counts(findings: tuple[Finding, ...]) -> dict[str, int]:
    counts = {severity.label: 0 for severity in Severity}
    for finding in findings:
        counts[finding.severity.label] += 1
    return counts


def gate_passed(findings: tuple[Finding, ...], fail_on: Severity) -> bool:
    return not any(finding.severity >= fail_on for finding in findings)


def summary_payload(
    findings: tuple[Finding, ...],
    *,
    servers: int,
    tools: int,
    fail_on: Severity,
) -> dict[str, Any]:
    return {
        "servers": servers,
        "tools": tools,
        "findings": len(findings),
        "severity": severity_counts(findings),
        "gate": {
            "fail_on": fail_on.label,
            "passed": gate_passed(findings, fail_on),
        },
    }


def render_text(
    findings: tuple[Finding, ...],
    *,
    command: str,
    source: str,
    servers: int,
    tools: int,
    fail_on: Severity,
) -> str:
    lines: list[str] = []
    lines.append(f"baysoz-mcpshade {__version__} — {__author__} <{__email__}>")
    lines.append(f"command: {command}  source: {source}")
    lines.append(f"inventory: {servers} server(s), {tools} tool(s)")
    lines.append("")
    if not findings:
        lines.append("PASS: no findings.")
    else:
        for finding in findings:
            target = finding.server or "-"
            if finding.tool:
                target = f"{finding.server}/{finding.tool}"
            lines.append(
                f"[{_SEVERITY_TAG[finding.severity]}] {finding.rule_id} "
                f"{finding.title} — {target}"
            )
            lines.append(f"       {finding.message}")
            for evidence in finding.evidence[:2]:
                detail = f" ({evidence.detail})" if evidence.detail else ""
                lines.append(f"       evidence[{evidence.field}]{detail}: {evidence.excerpt}")
            if finding.path:
                lines.append(f"       path: {' -> '.join(finding.path)}")
            lines.append(f"       fix: {finding.remediation}")
        counts = severity_counts(findings)
        lines.append("")
        lines.append(
            "summary: "
            + ", ".join(f"{name}={count}" for name, count in counts.items() if count)
        )
    passed = gate_passed(findings, fail_on)
    lines.append(
        f"gate: fail-on={fail_on.label} -> {'PASS' if passed else 'FAIL'}"
    )
    lines.append(f"attribution: {__author__} <{__email__}>")
    return "\n".join(lines)


def render_json(
    findings: tuple[Finding, ...],
    *,
    command: str,
    source: str,
    servers: int,
    tools: int,
    fail_on: Severity,
) -> str:
    payload = {
        "tool": "baysoz-mcpshade",
        "version": __version__,
        "attribution": ATTRIBUTION,
        "command": command,
        "source": source,
        "summary": summary_payload(
            findings, servers=servers, tools=tools, fail_on=fail_on
        ),
        "findings": [finding.to_dict() for finding in findings],
    }
    return json.dumps(payload, indent=2, sort_keys=True)

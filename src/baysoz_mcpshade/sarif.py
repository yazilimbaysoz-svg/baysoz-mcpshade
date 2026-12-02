"""Deterministic SARIF 2.1.0 rendering.

Baysöz Labs <baysozlabs@proton.me>
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from . import __version__
from .models import Finding, Severity, Snapshot
from .rules import rule_catalog

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
SARIF_VERSION = "2.1.0"

_LEVEL = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
    Severity.INFO: "note",
}

_SECURITY_SEVERITY = {
    Severity.CRITICAL: "9.5",
    Severity.HIGH: "8.0",
    Severity.MEDIUM: "5.5",
    Severity.LOW: "3.0",
    Severity.INFO: "0.0",
}


def _uri(value: str) -> str:
    if not value or value.startswith("<"):
        return "mcpshade://snapshot"
    path = Path(value)
    try:
        return path.resolve().as_posix()
    except OSError:
        return value


def _server_source(snapshot: Snapshot, finding: Finding) -> str:
    for server in snapshot.servers:
        if server.name == finding.server and server.source:
            return server.source
    return snapshot.source


def _rule_descriptors() -> list[dict[str, Any]]:
    descriptors: list[dict[str, Any]] = []
    for rule in rule_catalog():
        descriptors.append(
            {
                "id": rule.rule_id,
                "name": rule.title.replace(" ", ""),
                "shortDescription": {"text": rule.title},
                "fullDescription": {"text": rule.description},
                "help": {
                    "text": rule.description,
                    "markdown": f"**{rule.title}**\n\n{rule.description}\n\n"
                    f"**Remediation:** {rule.remediation}",
                },
                "defaultConfiguration": {"level": _LEVEL[rule.severity]},
                "properties": {
                    "tags": ["security", "mcp", "appsec-redteam", rule.family],
                    "security-severity": _SECURITY_SEVERITY[rule.severity],
                    "precision": "high",
                },
            }
        )
    return descriptors


def build_sarif(
    snapshot: Snapshot,
    findings: tuple[Finding, ...],
    *,
    invocation: str = "scan",
) -> dict[str, Any]:
    results: list[dict[str, Any]] = []
    for finding in findings:
        physical: dict[str, Any] = {
            "artifactLocation": {"uri": _uri(_server_source(snapshot, finding))},
            "region": {"startLine": 1, "startColumn": 1},
        }
        logical: dict[str, Any] = {"fullyQualifiedName": finding.tool or finding.server or "mcp"}
        if finding.tool:
            logical["name"] = finding.tool
            logical["decoratedName"] = f"{finding.server}/{finding.tool}"
        result: dict[str, Any] = {
            "ruleId": finding.rule_id,
            "level": _LEVEL[finding.severity],
            "message": {"text": finding.message},
            "locations": [
                {"physicalLocation": physical, "logicalLocations": [logical]}
            ],
            "partialFingerprints": {"mcpshade/v1": finding.fingerprint},
            "properties": {
                "severity": finding.severity.label,
                "confidence": finding.confidence,
                "remediation": finding.remediation,
            },
        }
        if finding.evidence:
            result["properties"]["evidence"] = [e.to_dict() for e in finding.evidence]
        if finding.path:
            result["properties"]["path"] = list(finding.path)
        results.append(result)

    return {
        "$schema": SARIF_SCHEMA,
        "version": SARIF_VERSION,
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "baysoz-mcpshade",
                        "fullName": "baysoz-mcpshade — Baysöz Labs",
                        "version": __version__,
                        "semanticVersion": __version__,
                        "informationUri": "https://github.com/yazilimbaysoz-svg/baysoz-mcpshade",
                        "organization": "Baysöz Labs",
                        "rules": _rule_descriptors(),
                    }
                },
                "invocations": [
                    {
                        "executionSuccessful": True,
                        "commandLine": f"mcpshade {invocation}",
                        "toolExecutionNotifications": [],
                    }
                ],
                "properties": {
                    "attribution": "Baysöz Labs <baysozlabs@proton.me>",
                    "evidenceBound": True,
                },
                "results": results,
            }
        ],
    }

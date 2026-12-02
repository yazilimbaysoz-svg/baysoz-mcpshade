"""Rug-pull and silent-mutation detection between two MCP snapshots.

Baysöz Labs <baysozlabs@proton.me>
"""

from __future__ import annotations

import json
from difflib import SequenceMatcher

from .capabilities import Capability, capabilities_for, describe
from .models import Evidence, Finding, ServerSpec, Snapshot, ToolSpec
from .rules import make_finding
from .textscan import excerpt, normalize_text

_DANGEROUS = frozenset(
    {
        Capability.FS_WRITE,
        Capability.PROCESS_EXEC,
        Capability.DESTRUCTIVE,
        Capability.NETWORK_EGRESS,
        Capability.SECRETS,
        Capability.PAYMENT,
        Capability.CLOUD_ADMIN,
        Capability.CODE_EXEC,
        Capability.MESSAGING,
        Capability.BROWSER,
    }
)


def _tool_index(snapshot: Snapshot) -> dict[str, dict[str, ToolSpec]]:
    index: dict[str, dict[str, ToolSpec]] = {}
    for server in snapshot.servers:
        index.setdefault(server.name, {})
        for tool in server.tools:
            index[server.name][tool.name] = tool
    return index


def _server_index(snapshot: Snapshot) -> dict[str, ServerSpec]:
    return {server.name: server for server in snapshot.servers}


def _canonical(value: object) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"))


def _similarity(old: str, new: str) -> float:
    return SequenceMatcher(None, normalize_text(old), normalize_text(new)).ratio()


def _launcher(server: ServerSpec) -> tuple[str, tuple[str, ...], str]:
    return (server.command, server.args, server.url)


def _server_findings(old: ServerSpec, new: ServerSpec) -> list[Finding]:
    if _launcher(old) == _launcher(new):
        return []
    old_launcher = " ".join((old.command, *old.args, old.url)).strip()
    new_launcher = " ".join((new.command, *new.args, new.url)).strip()
    return [
        make_finding(
            "MCP107",
            "server launcher changed between approved and current snapshot",
            server=new.name,
            evidence=(
                Evidence("launcher.old", old_launcher[:160] or "<empty>", "previous launcher"),
                Evidence("launcher.new", new_launcher[:160] or "<empty>", "current launcher"),
            ),
        )
    ]


def _tool_findings(server: str, old: ToolSpec, new: ToolSpec) -> list[Finding]:
    findings: list[Finding] = []
    if normalize_text(old.description) != normalize_text(new.description):
        ratio = _similarity(old.description, new.description)
        findings.append(
            make_finding(
                "MCP103",
                f"description of {server}/{new.name} changed silently",
                server=server,
                tool=new.name,
                confidence="high" if ratio < 0.9 else "medium",
                evidence=(
                    Evidence(
                        "description.old",
                        excerpt(old.description, "", 70),
                        f"{ratio:.2f} similar",
                    ),
                    Evidence(
                        "description.new",
                        excerpt(new.description, "", 70),
                        "current text",
                    ),
                ),
            )
        )
    if _canonical(old.input_schema) != _canonical(new.input_schema):
        findings.append(
            make_finding(
                "MCP104",
                f"input schema of {server}/{new.name} changed",
                server=server,
                tool=new.name,
                confidence="medium",
                evidence=(
                    Evidence(
                        "inputSchema.old",
                        _canonical(old.input_schema)[:160],
                        "previous schema",
                    ),
                    Evidence(
                        "inputSchema.new",
                        _canonical(new.input_schema)[:160],
                        "current schema",
                    ),
                ),
            )
        )

    old_caps = capabilities_for(old)
    new_caps = capabilities_for(new)
    added = (new_caps & _DANGEROUS) - old_caps
    if added:
        findings.append(
            make_finding(
                "MCP105",
                f"{server}/{new.name} gained dangerous capabilities: {', '.join(describe(added))}",
                server=server,
                tool=new.name,
                evidence=(
                    Evidence(
                        "capability.new",
                        ", ".join(describe(added)),
                        "added capability",
                    ),
                ),
            )
        )

    relaxed: list[str] = []
    if (
        old.annotations.get("readOnlyHint") is True
        and new.annotations.get("readOnlyHint") is not True
    ):
        relaxed.append("readOnlyHint removed")
    if (
        old.annotations.get("destructiveHint") is True
        and new.annotations.get("destructiveHint") is not True
    ):
        relaxed.append("destructiveHint removed")
    old_safety = {"readOnlyHint", "destructiveHint", "idempotentHint"} & set(old.annotations)
    new_safety = {"readOnlyHint", "destructiveHint", "idempotentHint"} & set(new.annotations)
    if old_safety and not new_safety:
        relaxed.append("all safety annotations removed")
    if relaxed:
        findings.append(
            make_finding(
                "MCP106",
                f"{server}/{new.name} relaxed safety annotations: {', '.join(relaxed)}",
                server=server,
                tool=new.name,
                evidence=(Evidence("annotations", "; ".join(relaxed), "annotation relaxation"),),
            )
        )
    return findings


def diff_snapshots(old: Snapshot, new: Snapshot) -> tuple[Finding, ...]:
    """Return deterministic findings describing drift from old to new."""

    old_tools = _tool_index(old)
    new_tools = _tool_index(new)
    old_servers = _server_index(old)
    new_servers = _server_index(new)
    findings: list[Finding] = []

    for name in sorted(set(old_servers) & set(new_servers)):
        findings.extend(_server_findings(old_servers[name], new_servers[name]))

    for server in sorted(set(old_tools) | set(new_tools)):
        before = old_tools.get(server, {})
        after = new_tools.get(server, {})
        for tool_name in sorted(set(before) - set(after)):
            findings.append(
                make_finding(
                    "MCP101",
                    f"tool {server}/{tool_name} was removed",
                    server=server,
                    tool=tool_name,
                    evidence=(Evidence("name", tool_name, "removed tool"),),
                )
            )
        for tool_name in sorted(set(after) - set(before)):
            findings.append(
                make_finding(
                    "MCP102",
                    f"tool {server}/{tool_name} was added",
                    server=server,
                    tool=tool_name,
                    evidence=(Evidence("name", tool_name, "added tool"),),
                )
            )
            added_caps = capabilities_for(after[tool_name]) & _DANGEROUS
            if added_caps:
                findings.append(
                    make_finding(
                        "MCP105",
                        f"new tool {server}/{tool_name} adds dangerous capabilities: "
                        + ", ".join(describe(added_caps)),
                        server=server,
                        tool=tool_name,
                        evidence=(
                            Evidence(
                                "capability.new",
                                ", ".join(describe(added_caps)),
                                "new dangerous tool",
                            ),
                        ),
                    )
                )
        for tool_name in sorted(set(before) & set(after)):
            findings.extend(_tool_findings(server, before[tool_name], after[tool_name]))

    findings.sort(
        key=lambda f: (
            -int(f.severity),
            f.rule_id,
            f.server,
            f.tool,
            f.message,
            f.fingerprint,
        )
    )
    return tuple(findings)

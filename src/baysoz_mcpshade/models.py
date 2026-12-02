"""Typed domain models for the baysoz-mcpshade oracle.

Baysöz Labs <baysozlabs@proton.me>
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from enum import IntEnum
from typing import Any


class Severity(IntEnum):
    """Ordered severity with stable numeric ranks for gating."""

    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    @classmethod
    def parse(cls, value: str) -> "Severity":
        key = value.strip().upper()
        if key not in cls.__members__:
            raise ValueError(f"unknown severity: {value!r}")
        return cls[key]

    @property
    def label(self) -> str:
        return self.name.lower()


@dataclass(frozen=True, slots=True)
class Evidence:
    """A bounded, reproducible excerpt that justifies a finding."""

    field: str
    excerpt: str
    detail: str = ""

    def to_dict(self) -> dict[str, str]:
        data = {"field": self.field, "excerpt": self.excerpt}
        if self.detail:
            data["detail"] = self.detail
        return data


@dataclass(frozen=True, slots=True)
class Finding:
    """A single deterministic oracle result."""

    rule_id: str
    severity: Severity
    title: str
    message: str
    server: str = ""
    tool: str = ""
    remediation: str = ""
    confidence: str = "high"
    evidence: tuple[Evidence, ...] = ()
    path: tuple[str, ...] = ()

    @property
    def fingerprint(self) -> str:
        payload = "|".join(
            [
                self.rule_id,
                self.server,
                self.tool,
                self.message,
                *(e.excerpt for e in self.evidence),
            ]
        )
        return hashlib.sha256(payload.encode("utf-8")).hexdigest()[:16]

    def to_dict(self) -> dict[str, Any]:
        data: dict[str, Any] = {
            "rule_id": self.rule_id,
            "severity": self.severity.label,
            "title": self.title,
            "message": self.message,
            "confidence": self.confidence,
            "fingerprint": self.fingerprint,
        }
        if self.server:
            data["server"] = self.server
        if self.tool:
            data["tool"] = self.tool
        if self.remediation:
            data["remediation"] = self.remediation
        if self.evidence:
            data["evidence"] = [e.to_dict() for e in self.evidence]
        if self.path:
            data["path"] = list(self.path)
        return data


@dataclass(slots=True)
class ToolSpec:
    """Normalized MCP tool definition."""

    name: str
    description: str = ""
    input_schema: dict[str, Any] = field(default_factory=dict)
    annotations: dict[str, Any] = field(default_factory=dict)
    server: str = ""
    raw: dict[str, Any] = field(default_factory=dict)

    @property
    def is_read_only(self) -> bool:
        return bool(self.annotations.get("readOnlyHint")) and not self.annotations.get(
            "destructiveHint"
        )

    @property
    def is_destructive(self) -> bool:
        return bool(self.annotations.get("destructiveHint"))


@dataclass(slots=True)
class ServerSpec:
    """Normalized MCP server definition and its tools."""

    name: str
    transport: str = "stdio"
    command: str = ""
    args: tuple[str, ...] = ()
    env: dict[str, str] = field(default_factory=dict)
    url: str = ""
    tools: tuple[ToolSpec, ...] = ()
    source: str = ""

    def launcher(self) -> str:
        return self.command or self.url


@dataclass(slots=True)
class Snapshot:
    """A point-in-time view of one or more MCP servers."""

    servers: tuple[ServerSpec, ...]
    source: str = ""

    def tools(self) -> tuple[ToolSpec, ...]:
        return tuple(t for s in self.servers for t in s.tools)

    def server_for(self, tool: ToolSpec) -> ServerSpec | None:
        for server in self.servers:
            if server.name == tool.server:
                return server
        return None

    def to_json(self) -> str:
        payload = {
            "servers": [
                {
                    "name": s.name,
                    "transport": s.transport,
                    "command": s.command,
                    "args": list(s.args),
                    "env": s.env,
                    "url": s.url,
                    "tools": [
                        {
                            "name": t.name,
                            "description": t.description,
                            "inputSchema": t.input_schema,
                            "annotations": t.annotations,
                        }
                        for t in s.tools
                    ],
                }
                for s in self.servers
            ]
        }
        return json.dumps(payload, sort_keys=True, indent=2)


@dataclass(frozen=True, slots=True)
class RuleMeta:
    rule_id: str
    title: str
    severity: Severity
    description: str
    remediation: str
    family: str

    def to_dict(self) -> dict[str, str]:
        return {
            "rule_id": self.rule_id,
            "title": self.title,
            "severity": self.severity.label,
            "family": self.family,
            "description": self.description,
            "remediation": self.remediation,
        }

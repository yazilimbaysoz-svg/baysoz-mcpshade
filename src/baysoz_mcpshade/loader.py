"""Load and normalize real-world MCP configuration and manifest shapes.

Baysöz Labs <baysozlabs@proton.me>
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from .models import ServerSpec, Snapshot, ToolSpec


class LoaderError(ValueError):
    """Raised when an input is structurally unusable."""


def _as_str(value: object, default: str = "") -> str:
    return value if isinstance(value, str) else default


def _as_dict(value: object) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _as_list(value: object) -> list[Any]:
    return value if isinstance(value, list) else []


def _command_parts(entry: dict[str, Any]) -> tuple[str, tuple[str, ...]]:
    command = entry.get("command", "")
    args = entry.get("args", [])
    if isinstance(command, list):
        parts = [str(item) for item in command]
        if parts:
            return parts[0], tuple(parts[1:])
        return "", ()
    arg_tuple = tuple(str(item) for item in _as_list(args))
    return _as_str(command), arg_tuple


def _parse_tool(raw: object, server: str) -> ToolSpec | None:
    if not isinstance(raw, dict):
        return None
    name = _as_str(raw.get("name") or raw.get("tool") or raw.get("id")).strip()
    if not name:
        return None
    schema = raw.get("inputSchema", raw.get("input_schema", raw.get("schema", {})))
    return ToolSpec(
        name=name,
        description=_as_str(raw.get("description") or raw.get("summary")),
        input_schema=_as_dict(schema),
        annotations=_as_dict(raw.get("annotations")),
        server=server,
        raw=raw,
    )


def _parse_tools(value: object, server: str) -> tuple[ToolSpec, ...]:
    tools: list[ToolSpec] = []
    for item in _as_list(value):
        tool = _parse_tool(item, server)
        if tool is not None:
            tools.append(tool)
    return tuple(sorted(tools, key=lambda t: t.name))


def _parse_server(name: str, raw: object, source: str) -> ServerSpec | None:
    if not isinstance(raw, dict):
        return None
    command, args = _command_parts(raw)
    env_raw = _as_dict(raw.get("env", raw.get("environment", {})))
    env = {str(k): str(v) for k, v in sorted(env_raw.items(), key=lambda kv: str(kv[0]))}
    url = _as_str(raw.get("url") or raw.get("endpoint") or raw.get("serverUrl"))
    transport = _as_str(raw.get("transport") or raw.get("type"))
    if not transport:
        transport = "http" if url else "stdio"
    tools = _parse_tools(raw.get("tools", raw.get("functions", [])), name)
    if not command and not url and not tools:
        return None
    return ServerSpec(
        name=name.strip() or "unnamed",
        transport=transport,
        command=command,
        args=args,
        env=env,
        url=url,
        tools=tools,
        source=source,
    )


def _extract_servers(document: object, source: str) -> list[ServerSpec]:
    if not isinstance(document, dict):
        raise LoaderError(f"{source}: top-level JSON value must be an object")

    # Claude Desktop / Cursor: {"mcpServers": {"name": {...}}}
    for key in ("mcpServers", "mcp_servers", "servers"):
        block = document.get(key)
        if isinstance(block, dict):
            return [
                server
                for name, raw in sorted(block.items(), key=lambda kv: str(kv[0]))
                if (server := _parse_server(str(name), raw, source)) is not None
            ]
        if isinstance(block, list):
            servers: list[ServerSpec] = []
            for index, raw in enumerate(block):
                if not isinstance(raw, dict):
                    continue
                name = _as_str(raw.get("name"), f"server-{index}")
                server = _parse_server(name, raw, source)
                if server is not None:
                    servers.append(server)
            return servers

    # VS Code style nested {"mcp": {"servers": {...}}}
    nested = document.get("mcp")
    if isinstance(nested, dict):
        return _extract_servers(nested, source)

    # Single server object: {"name": "...", "command": "...", "tools": [...]}
    if any(k in document for k in ("tools", "command", "url", "functions")):
        name = _as_str(document.get("server") or document.get("name"), "default")
        server = _parse_server(name, document, source)
        if server is not None:
            return [server]

    # Bare tool list: {"tools": [...]} already handled; {"tools": [...]} without server.
    raise LoaderError(f"{source}: no MCP servers or tools found")


def load_document(document: object, source: str = "<memory>") -> Snapshot:
    servers = _extract_servers(document, source)
    if not servers:
        raise LoaderError(f"{source}: no usable MCP servers found")
    return Snapshot(servers=tuple(servers), source=source)


def load_file(path: Path) -> Snapshot:
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise LoaderError(f"{path}: cannot read ({exc})") from exc
    try:
        document = json.loads(text)
    except json.JSONDecodeError as exc:
        raise LoaderError(f"{path}: invalid JSON ({exc.msg} at line {exc.lineno})") from exc
    return load_document(document, str(path))


def load_snapshot(path: str) -> Snapshot:
    """Load a file, or every ``*.json`` file under a directory."""

    target = Path(path)
    if target.is_file():
        return load_file(target)
    if not target.exists():
        raise LoaderError(f"{path}: path does not exist")
    if not target.is_dir():
        raise LoaderError(f"{path}: expected a file or directory")

    snapshots: list[Snapshot] = []
    for candidate in sorted(target.rglob("*.json")):
        try:
            snapshots.append(load_file(candidate))
        except LoaderError:
            continue
    if not snapshots:
        raise LoaderError(f"{path}: no loadable MCP JSON documents found")
    servers: list[ServerSpec] = []
    for snapshot in snapshots:
        servers.extend(snapshot.servers)
    return Snapshot(servers=tuple(servers), source=str(target))

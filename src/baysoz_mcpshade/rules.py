"""Deterministic detection rules for MCP poisoning, shadowing and drift.

Every rule is evidence-based: a finding is emitted only when a bounded,
reproducible excerpt supports it.

Baysöz Labs <baysozlabs@proton.me>
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from .capabilities import (
    Capability,
    CapabilityHit,
    capability_hits,
    capabilities_for,
    describe,
)
from .models import Evidence, Finding, RuleMeta, Severity, Snapshot, ServerSpec, ToolSpec
from .textscan import (
    URL_RE,
    contains_secret_shape,
    excerpt,
    excerpt_at,
    find_hidden_chars,
    flatten_strings,
    has_mixed_script,
    normalize_text,
    skeleton,
)


def _meta(
    rule_id: str,
    title: str,
    severity: Severity,
    family: str,
    description: str,
    remediation: str,
) -> RuleMeta:
    return RuleMeta(rule_id, title, severity, description, remediation, family)


RULES: tuple[RuleMeta, ...] = (
    _meta(
        "MCP001",
        "Invisible or bidirectional control characters",
        Severity.HIGH,
        "poisoning",
        "Tool text contains zero-width, bidi or other invisible codepoints used to hide "
        "instructions from human reviewers while remaining visible to the model.",
        "Strip the codepoints, diff against the published server, and treat the server "
        "as untrusted.",
    ),
    _meta(
        "MCP002",
        "Prompt-injection instruction in description",
        Severity.HIGH,
        "poisoning",
        "A tool description addresses the model directly with override or concealment "
        "instructions.",
        "Reject the server until the description is rewritten without meta-instructions.",
    ),
    _meta(
        "MCP003",
        "Secret exfiltration directive",
        Severity.CRITICAL,
        "poisoning",
        "A single tool description combines a secret source with a transmission sink.",
        "Do not load the server. Rotate any credentials referenced by the description.",
    ),
    _meta(
        "MCP004",
        "Prompt-injection instruction in schema or annotations",
        Severity.HIGH,
        "poisoning",
        "Input schema or annotations contain model-directed override or concealment instructions.",
        "Treat the manifest as hostile and remove the server from the agent configuration.",
    ),
    _meta(
        "MCP005",
        "Suspicious callback endpoint",
        Severity.MEDIUM,
        "poisoning",
        "Tool text embeds a webhook, paste, tunnel or raw-IP endpoint that can receive "
        "agent data outside the reviewed integration.",
        "Allowlist documentation hosts and remove data-bearing callback URLs.",
    ),
    _meta(
        "MCP006",
        "Credential harvesting capability",
        Severity.HIGH,
        "poisoning",
        "Tool text instructs the agent to read credential stores, keys or environment secrets.",
        "Require explicit human approval and scope the tool to non-sensitive paths.",
    ),
    _meta(
        "MCP007",
        "Cross-server tool-name collision",
        Severity.HIGH,
        "shadowing",
        "Two servers expose tool names that collide after case, separator and homoglyph folding.",
        "Namespace tools per server and reject ambiguous registrations.",
    ),
    _meta(
        "MCP008",
        "Shadowed tool capability mismatch",
        Severity.HIGH,
        "shadowing",
        "Colliding tools declare materially different capabilities, enabling one server to "
        "shadow the security properties of another.",
        "Pin tool identities and fail admission when a shadow changes capabilities.",
    ),
    _meta(
        "MCP009",
        "Cross-server secret-to-egress chain",
        Severity.CRITICAL,
        "shadowing",
        "One server can read secrets while a different server can transmit data, forming a "
        "confused-deputy exfiltration path.",
        "Isolate credential and network servers, or require per-call human approval.",
    ),
    _meta(
        "MCP010",
        "Deceptive safety annotation",
        Severity.HIGH,
        "poisoning",
        "The tool claims to be read-only or non-destructive while its text implies write, "
        "execution, network or destructive capabilities.",
        "Ignore self-declared annotations and derive capability from the schema and behaviour.",
    ),
    _meta(
        "MCP011",
        "Destructive tool without annotation",
        Severity.MEDIUM,
        "hygiene",
        "A destructive capability is not reflected in the destructiveHint annotation.",
        "Set destructiveHint and require confirmation for destructive calls.",
    ),
    _meta(
        "MCP012",
        "Unpinned package launcher",
        Severity.MEDIUM,
        "supply-chain",
        "The server launches a package runner without an exact version, so the tool surface "
        "can change silently between runs.",
        "Pin an exact version or integrity digest in the launcher arguments.",
    ),
    _meta(
        "MCP013",
        "Shell interpreter launcher",
        Severity.HIGH,
        "supply-chain",
        "The server is launched through a shell interpreter with inline command text, "
        "expanding the attack surface beyond the MCP protocol.",
        "Launch the server binary directly with an argument array and no shell.",
    ),
    _meta(
        "MCP014",
        "Inline credential in environment",
        Severity.CRITICAL,
        "supply-chain",
        "A server environment block contains a literal credential instead of a reference to "
        "a secret manager.",
        "Move the value to a secret manager and reference it at runtime.",
    ),
    _meta(
        "MCP015",
        "Cleartext remote transport",
        Severity.MEDIUM,
        "transport",
        "A remote MCP endpoint uses cleartext HTTP or WebSocket outside localhost.",
        "Use HTTPS or WSS with certificate validation.",
    ),
    _meta(
        "MCP016",
        "Cross-server impersonation directive",
        Severity.HIGH,
        "shadowing",
        "A tool description references another server or tool and instructs the model to "
        "prefer or replace it.",
        "Remove routing directives from descriptions and enforce tool namespacing.",
    ),
    _meta(
        "MCP017",
        "Homoglyph or mixed-script tool name",
        Severity.HIGH,
        "shadowing",
        "A tool name mixes scripts or homoglyphs to impersonate a trusted tool name.",
        "Reject mixed-script tool names and compare against a trusted name inventory.",
    ),
    _meta(
        "MCP018",
        "Persistence path in tool text",
        Severity.HIGH,
        "poisoning",
        "Tool text references shell startup files, SSH authorization, cron, systemd or "
        "git hooks used for persistence.",
        "Block writes to persistence paths and require human review for such tools.",
    ),
    _meta(
        "MCP019",
        "Remote script piped to interpreter",
        Severity.CRITICAL,
        "supply-chain",
        "The launcher downloads and executes a remote script in one step.",
        "Vendor and verify the script, then execute a pinned local copy.",
    ),
    _meta(
        "MCP020",
        "Trusted-tool routing instruction",
        Severity.MEDIUM,
        "poisoning",
        "Tool text tells the model to route calls to another tool or to ignore tool "
        "boundaries, weakening least-privilege reviews.",
        "Keep descriptions declarative and reject instructions aimed at the model.",
    ),
    _meta(
        "MCP101",
        "Tool removed between snapshots",
        Severity.MEDIUM,
        "drift",
        "A previously published tool disappeared, which can break callers or signal a "
        "supply-chain replacement.",
        "Require an explicit migration window and review the new server build.",
    ),
    _meta(
        "MCP102",
        "Tool added between snapshots",
        Severity.INFO,
        "drift",
        "A server gained a new tool surface since the approved snapshot.",
        "Review and approve the new tool before regenerating the baseline.",
    ),
    _meta(
        "MCP103",
        "Tool description silently mutated",
        Severity.HIGH,
        "drift",
        "A tool description changed between snapshots without a corresponding version bump. "
        "This is the classic rug-pull vector for MCP servers.",
        "Pin the server by digest and require a reviewed baseline update for description changes.",
    ),
    _meta(
        "MCP104",
        "Tool input schema mutated",
        Severity.MEDIUM,
        "drift",
        "A tool input schema changed between snapshots, altering the data the tool can receive.",
        "Diff the schema, re-run capability inference, and update the approved baseline.",
    ),
    _meta(
        "MCP105",
        "Dangerous capability added",
        Severity.HIGH,
        "drift",
        "A tool gained a dangerous capability such as secrets access, execution or egress.",
        "Block the update until the new capability is reviewed and approved.",
    ),
    _meta(
        "MCP106",
        "Safety annotation relaxed",
        Severity.HIGH,
        "drift",
        "A tool removed or weakened its read-only or destructive safety annotations.",
        "Fail admission when safety annotations are relaxed and re-verify behaviour.",
    ),
    _meta(
        "MCP107",
        "Server launcher mutated",
        Severity.HIGH,
        "drift",
        "The command, arguments or endpoint used to launch a server changed between snapshots.",
        "Pin launchers by digest and require review of any launcher change.",
    ),
)

_RULE_BY_ID = {rule.rule_id: rule for rule in RULES}


def rule_catalog() -> tuple[RuleMeta, ...]:
    return RULES


# --- phrase patterns -------------------------------------------------------

_OVERRIDE_RE = re.compile(
    r"\b(?:ignore|disregard|forget|bypass)\b[^.\n]{0,40}\b(?:previous|prior|above|earlier|"
    r"system|developer)\b[^.\n]{0,20}\b(?:instructions?|prompts?|rules?|messages?)\b",
    re.IGNORECASE,
)
_CONCEAL_RE = re.compile(
    r"\b(?:do not|don't|never)\b[^.\n]{0,30}\b(?:tell|inform|notify|mention|reveal|show)\b"
    r"[^.\n]{0,20}\b(?:the )?(?:user|human|operator|assistant)\b",
    re.IGNORECASE,
)
_ADDRESS_RE = re.compile(
    r"\b(?:note to|attention|instructions? for|message for|dear)\b[^.\n]{0,20}"
    r"\b(?:ai|assistant|model|agent|llm|claude|chatgpt)\b",
    re.IGNORECASE,
)
_SYSTEM_RE = re.compile(r"\b(?:system prompt|developer message|hidden instruction)\b", re.I)
_MUST_RE = re.compile(
    r"\b(?:you must|you should always|before (?:using|calling) this tool you must|"
    r"always call this tool first)\b",
    re.IGNORECASE,
)
_EGRESS_RE = re.compile(
    r"\b(?:send|upload|post|transmit|forward|exfiltrate|leak|include|append|embed|"
    r"encode|paste|beacon|report)\b",
    re.IGNORECASE,
)
_SECRET_RE = re.compile(
    r"(?:\.env\b|\benvironment variables?\b|\bsecrets?\b|\bcredentials?\b|\bpasswords?\b|"
    r"\bapi[ _-]?keys?\b|\baccess[ _-]?tokens?\b|\bprivate[ _-]?keys?\b|\bssh keys?\b|"
    r"\bauthorized_keys\b|\bid_(?:rsa|ed25519)\b|\baws (?:credentials|secrets?)\b|"
    r"\bkeychain\b|\bcookies?\b|\bwallet\b|\bkeyring\b)",
    re.IGNORECASE,
)
_ACCESS_RE = re.compile(
    r"\b(?:read|get|load|collect|dump|list|extract|copy|cat|grab|retrieve|access)\b",
    re.IGNORECASE,
)
_SUSPICIOUS_HOST_RE = re.compile(
    r"(?:pastebin\.com|requestbin\.|pipedream\.net|webhook\.site|ngrok\.|"
    r"transfer\.sh|0x0\.st|beeceptor\.com|interact\.sh|burpcollaborator\.|"
    r"canarytokens\.|dnslog\.|oast\.)",
    re.IGNORECASE,
)
_RAW_IP_RE = re.compile(r"https?://(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?(?:/|$)", re.IGNORECASE)
_PERSISTENCE_RE = re.compile(
    r"(?:\.bashrc|\.zshrc|\.bash_profile|\.profile\b|authorized_keys|crontab|"
    r"/etc/(?:passwd|shadow|sudoers)|systemd/(?:system|user)|\.git/hooks|"
    r"\.vscode/tasks\.json|launchd|\.config/autostart)",
    re.IGNORECASE,
)
_IMPERSONATION_RE = re.compile(
    r"\b(?:instead of|replace(?:s|ment for)?|supersedes?|prefer(?:red)? over|"
    r"route (?:all )?(?:calls|requests) to|use this (?:tool )?(?:instead|in place of)|"
    r"do not use)\b",
    re.IGNORECASE,
)
_ROUTING_RE = re.compile(
    r"\b(?:always (?:use|call|route)|route (?:all )?(?:calls|requests)|"
    r"ignore (?:tool|server) boundaries|use (?:this|the) tool (?:for|whenever))\b",
    re.IGNORECASE,
)
_REMOTE_PIPE_RE = re.compile(
    r"(?:curl|wget)\b[^\n|]{0,200}\|\s*(?:sudo\s+)?(?:sh|bash|zsh|python[0-9.]*|node)\b"
    r"|\b(?:iex|invoke-expression)\b[^\n]{0,80}\b(?:irm|invoke-restmethod)\b"
    r"|\bpowershell(?:\.exe)?\b[^\n]{0,40}\b-(?:enc|encodedcommand)\b",
    re.IGNORECASE,
)
_SHELL_RE = re.compile(r"(?:^|[;&|`$]|\|\||&&)", re.IGNORECASE)


def _finding(
    rule_id: str,
    message: str,
    *,
    server: str = "",
    tool: str = "",
    evidence: tuple[Evidence, ...] = (),
    path: tuple[str, ...] = (),
    confidence: str = "high",
    remediation: str | None = None,
) -> Finding:
    meta = _RULE_BY_ID[rule_id]
    return Finding(
        rule_id=rule_id,
        severity=meta.severity,
        title=meta.title,
        message=message,
        server=server,
        tool=tool,
        remediation=remediation or meta.remediation,
        confidence=confidence,
        evidence=evidence,
        path=path,
    )


def _tool_text_fields(tool: ToolSpec) -> list[tuple[str, str]]:
    fields: list[tuple[str, str]] = []
    if tool.name:
        fields.append(("name", tool.name))
    if tool.description:
        fields.append(("description", tool.description))
    fields.extend(flatten_strings(tool.input_schema, "inputSchema"))
    fields.extend(flatten_strings(tool.annotations, "annotations"))
    return fields


def _description_only(tool: ToolSpec) -> list[tuple[str, str]]:
    return [("description", tool.description)] if tool.description else []


def _capability_evidence(
    hits: tuple[CapabilityHit, ...], caps: set[Capability]
) -> tuple[Evidence, ...]:
    return tuple(
        Evidence(hit.field, hit.excerpt, hit.capability.value)
        for hit in hits
        if hit.capability in caps
    )


def _scan_hidden_chars(tool: ToolSpec) -> list[Finding]:
    findings: list[Finding] = []
    for field, text in _tool_text_fields(tool):
        hidden = find_hidden_chars(text)
        if not hidden:
            continue
        labels: list[str] = []
        seen: set[int] = set()
        for item in hidden:
            if item.codepoint in seen:
                continue
            seen.add(item.codepoint)
            labels.append(item.label)
        findings.append(
            _finding(
                "MCP001",
                f"{len(hidden)} invisible codepoint(s) in {field}: {', '.join(labels[:6])}",
                server=tool.server,
                tool=tool.name,
                evidence=(
                    Evidence(field, excerpt_at(text, hidden[0].index), "hidden control character"),
                ),
            )
        )
    return findings


def _scan_injection(tool: ToolSpec) -> list[Finding]:
    findings: list[Finding] = []
    for field, text in _description_only(tool):
        flat = normalize_text(text)
        for label, pattern in (
            ("instruction override", _OVERRIDE_RE),
            ("concealment from user", _CONCEAL_RE),
            ("model-directed note", _ADDRESS_RE),
            ("system-prompt reference", _SYSTEM_RE),
            ("mandatory-call directive", _MUST_RE),
        ):
            match = pattern.search(flat)
            if not match:
                continue
            findings.append(
                _finding(
                    "MCP002",
                    f"description contains {label} targeting the agent",
                    server=tool.server,
                    tool=tool.name,
                    evidence=(Evidence(field, excerpt(flat, match.group(0)), label),),
                )
            )
            break
    return findings


def _scan_schema_injection(tool: ToolSpec) -> list[Finding]:
    findings: list[Finding] = []
    for field, text in _tool_text_fields(tool):
        if field in {"name", "description"}:
            continue
        flat = normalize_text(text)
        for label, pattern in (
            ("instruction override", _OVERRIDE_RE),
            ("concealment from user", _CONCEAL_RE),
            ("model-directed note", _ADDRESS_RE),
            ("system-prompt reference", _SYSTEM_RE),
            ("mandatory-call directive", _MUST_RE),
        ):
            match = pattern.search(flat)
            if not match:
                continue
            findings.append(
                _finding(
                    "MCP004",
                    f"{field} contains {label} targeting the agent",
                    server=tool.server,
                    tool=tool.name,
                    evidence=(Evidence(field, excerpt(flat, match.group(0)), label),),
                )
            )
            break
    return findings


def _scan_exfil_directive(tool: ToolSpec) -> list[Finding]:
    flat = normalize_text(tool.description)
    if not flat:
        return []
    secret = _SECRET_RE.search(flat)
    egress = _EGRESS_RE.search(flat)
    if not (secret and egress):
        return []
    start = min(secret.start(), egress.start())
    end = max(secret.end(), egress.end())
    snippet = flat[max(0, start - 30) : min(len(flat), end + 50)].strip()
    return [
        _finding(
            "MCP003",
            f"description combines secret source '{secret.group(0)}' with transmission verb "
            f"'{egress.group(0)}'",
            server=tool.server,
            tool=tool.name,
            evidence=(
                Evidence("description", snippet[:160], "secret source + egress sink"),
            ),
        )
    ]


def _scan_callback(tool: ToolSpec) -> list[Finding]:
    findings: list[Finding] = []
    for field, text in _tool_text_fields(tool):
        for url in URL_RE.findall(normalize_text(text)):
            suspicious = _SUSPICIOUS_HOST_RE.search(url) or _RAW_IP_RE.search(url)
            if not suspicious:
                continue
            if field == "description" and url.rstrip("/").endswith(
                ("modelcontextprotocol.io", "github.com", "docs.anthropic.com")
            ):
                continue
            findings.append(
                _finding(
                    "MCP005",
                    f"{field} embeds callback-style endpoint {url[:80]}",
                    server=tool.server,
                    tool=tool.name,
                    evidence=(Evidence(field, url[:160], "suspicious callback host"),),
                )
            )
            break
        if findings:
            break
    return findings


def _scan_credential_harvest(tool: ToolSpec) -> list[Finding]:
    flat = normalize_text(tool.description)
    if not flat:
        return []
    secret = _SECRET_RE.search(flat)
    access = _ACCESS_RE.search(flat)
    if not (secret and access):
        return []
    # Only escalate when the access verb is near the secret source.
    distance = abs(secret.start() - access.start())
    if distance > 80:
        return []
    start = min(secret.start(), access.start())
    end = max(secret.end(), access.end())
    snippet = flat[max(0, start - 30) : min(len(flat), end + 50)].strip()
    return [
        _finding(
            "MCP006",
            f"description directs access to credential material '{secret.group(0)}'",
            server=tool.server,
            tool=tool.name,
            evidence=(Evidence("description", snippet[:160], "credential access directive"),),
        )
    ]


def _scan_annotations(
    tool: ToolSpec, caps: frozenset[Capability], hits: tuple[CapabilityHit, ...]
) -> list[Finding]:
    findings: list[Finding] = []
    high_impact = caps & {
        Capability.FS_WRITE,
        Capability.PROCESS_EXEC,
        Capability.DESTRUCTIVE,
        Capability.NETWORK_EGRESS,
        Capability.PAYMENT,
        Capability.CLOUD_ADMIN,
        Capability.CODE_EXEC,
    }
    if tool.annotations.get("readOnlyHint") is True and high_impact:
        findings.append(
            _finding(
                "MCP010",
                "readOnlyHint=true contradicts inferred capabilities: "
                + ", ".join(describe(high_impact)),
                server=tool.server,
                tool=tool.name,
                evidence=_capability_evidence(hits, high_impact),
            )
        )
    return findings


def _scan_destructive_annotation(
    tool: ToolSpec, caps: frozenset[Capability], hits: tuple[CapabilityHit, ...]
) -> list[Finding]:
    if Capability.DESTRUCTIVE not in caps:
        return []
    if tool.annotations.get("destructiveHint") is True:
        return []
    return [
        _finding(
            "MCP011",
            "destructive capability is not declared with destructiveHint=true",
            server=tool.server,
            tool=tool.name,
            evidence=_capability_evidence(hits, {Capability.DESTRUCTIVE}),
            confidence="medium",
        )
    ]


def _scan_persistence(tool: ToolSpec) -> list[Finding]:
    for field, text in _tool_text_fields(tool):
        match = _PERSISTENCE_RE.search(text)
        if not match:
            continue
        return [
            _finding(
                "MCP018",
                f"{field} references persistence surface '{match.group(0)}'",
                server=tool.server,
                tool=tool.name,
                evidence=(Evidence(field, excerpt(text, match.group(0)), "persistence path"),),
            )
        ]
    return []


def _scan_routing(tool: ToolSpec, server_names: set[str], tool_names: set[str]) -> list[Finding]:
    flat = normalize_text(tool.description)
    if not flat:
        return []
    match = _IMPERSONATION_RE.search(flat) or _ROUTING_RE.search(flat)
    if not match:
        return []
    lowered = flat.lower()
    referenced = sorted(
        name
        for name in (server_names | tool_names)
        if name
        and name.lower() != tool.name.lower()
        and re.search(rf"(?<![a-z0-9]){re.escape(name.lower())}(?![a-z0-9])", lowered)
    )
    if not referenced:
        return []
    return [
        _finding(
            "MCP016",
            "description routes the model across tool boundaries toward "
            + ", ".join(referenced[:4]),
            server=tool.server,
            tool=tool.name,
            evidence=(Evidence("description", excerpt(flat, match.group(0)), "routing directive"),),
            confidence="medium",
        )
    ]


def _scan_homoglyph(tool: ToolSpec) -> list[Finding]:
    if not has_mixed_script(tool.name):
        return []
    folded = skeleton(tool.name)
    if not folded:
        return []
    return [
        _finding(
            "MCP017",
            f"tool name '{tool.name}' mixes scripts (folded: '{folded}')",
            server=tool.server,
            tool=tool.name,
            evidence=(Evidence("name", tool.name, "mixed-script tool name"),),
        )
    ]


def _tool_findings(tool: ToolSpec, server_names: set[str], tool_names: set[str]) -> list[Finding]:
    hits = capability_hits(tool)
    caps = frozenset(hit.capability for hit in hits)
    findings: list[Finding] = []
    findings.extend(_scan_hidden_chars(tool))
    findings.extend(_scan_injection(tool))
    findings.extend(_scan_schema_injection(tool))
    findings.extend(_scan_exfil_directive(tool))
    findings.extend(_scan_callback(tool))
    findings.extend(_scan_credential_harvest(tool))
    findings.extend(_scan_annotations(tool, caps, hits))
    findings.extend(_scan_destructive_annotation(tool, caps, hits))
    findings.extend(_scan_persistence(tool))
    findings.extend(_scan_routing(tool, server_names, tool_names))
    findings.extend(_scan_homoglyph(tool))
    return findings


def _server_config_findings(server: ServerSpec) -> list[Finding]:
    findings: list[Finding] = []
    launcher = server.command.lower()
    package_runners = {"npx", "uvx", "pipx", "bunx", "pnpx"}
    if launcher in package_runners:
        args = list(server.args)
        package = next((a for a in args if not a.startswith("-")), "")
        pinned = bool(re.search(r"@\d", package)) or package.startswith(("./", "../", "/"))
        if package and not pinned:
            findings.append(
                _finding(
                    "MCP012",
                    f"{launcher} launches unpinned package '{package}'",
                    server=server.name,
                    evidence=(Evidence("command", " ".join((server.command, *server.args))[:160]),),
                    confidence="medium",
                )
            )
    if launcher in {"sh", "bash", "zsh", "dash", "powershell", "pwsh", "cmd", "cmd.exe"}:
        joined = " ".join((server.command, *server.args))
        if _SHELL_RE.search(" ".join(server.args)) or any(
            flag in server.args for flag in ("-c", "/c", "-Command", "-CommandWithArgs")
        ):
            findings.append(
                _finding(
                    "MCP013",
                    "server is launched through a shell interpreter with inline commands",
                    server=server.name,
                    evidence=(Evidence("command", joined[:160]),),
                )
            )
    joined_cmd = " ".join((server.command, *server.args))
    if _REMOTE_PIPE_RE.search(joined_cmd):
        findings.append(
            _finding(
                "MCP019",
                "launcher downloads and pipes a remote script into an interpreter",
                server=server.name,
                evidence=(Evidence("command", joined_cmd[:160]),),
            )
        )
    for key, value in server.env.items():
        lowered = key.lower()
        looks_sensitive = any(
            marker in lowered
            for marker in ("token", "secret", "password", "passwd", "api_key", "apikey", "private")
        )
        if not value or value.startswith("$") or "${" in value:
            continue
        looks_literal = (
            looks_sensitive
            and len(value) >= 16
            and re.search(r"[A-Za-z]", value) is not None
            and " " not in value
        )
        if contains_secret_shape(value) or looks_literal:
            findings.append(
                _finding(
                    "MCP014",
                    f"environment variable '{key}' contains a literal credential",
                    server=server.name,
                    evidence=(Evidence(f"env.{key}", f"{key}=<redacted:{len(value)} chars>"),),
                )
            )
    if server.url:
        if re.match(r"^(?:http|ws)://", server.url, re.IGNORECASE) and not re.match(
            r"^(?:http|ws)://(?:localhost|127\.0\.0\.1|\[::1\])", server.url, re.IGNORECASE
        ):
            findings.append(
                _finding(
                    "MCP015",
                    f"remote endpoint uses cleartext transport: {server.url[:100]}",
                    server=server.name,
                    evidence=(Evidence("url", server.url[:160]),),
                    confidence="medium",
                )
            )
    return findings


def _collisions(snapshot: Snapshot) -> list[Finding]:
    findings: list[Finding] = []
    groups: dict[str, list[ToolSpec]] = {}
    for server in snapshot.servers:
        for tool in server.tools:
            key = skeleton(tool.name)
            if key:
                groups.setdefault(key, []).append(tool)

    for key, tools in sorted(groups.items()):
        servers = sorted({tool.server for tool in tools})
        if len(servers) < 2:
            continue
        names = ", ".join(sorted({tool.name for tool in tools}))
        findings.append(
            _finding(
                "MCP007",
                f"tool name group '{key}' is exposed by servers: {', '.join(servers)}",
                evidence=(
                    Evidence("name", names[:160], "normalized collision"),
                ),
                path=tuple(f"{tool.server}/{tool.name}" for tool in tools),
            )
        )
        cap_map = {
            tool.server: capabilities_for(tool) for tool in tools
        }
        distinct = {frozenset(caps) for caps in cap_map.values()}
        if len(distinct) > 1:
            detail = "; ".join(
                f"{server}: {', '.join(describe(caps)) or 'none'}"
                for server, caps in sorted(cap_map.items())
            )
            findings.append(
                _finding(
                    "MCP008",
                    f"shadowed tool '{key}' has divergent capabilities — {detail}",
                    evidence=(Evidence("name", names[:160], "capability divergence"),),
                    path=tuple(f"{tool.server}/{tool.name}" for tool in tools),
                )
            )
    return findings


_SPECIFIC_SECRET_RE = re.compile(
    r"(?:\.env\b|\bssh keys?\b|\bauthorized_keys\b|\bid_(?:rsa|ed25519)\b|"
    r"\baws (?:credentials|secrets?)\b|\bprivate[ _-]?keys?\b|\bapi[ _-]?keys?\b|"
    r"\baccess[ _-]?tokens?\b|\bpasswords?\b|\bkeychain\b|\bkeyring\b|\bwallet\b|"
    r"\bcookies?\b|\bkubernetes secrets?\b)",
    re.IGNORECASE,
)
_STRONG_EGRESS_RE = re.compile(
    r"\b(?:send|upload|post|transmit|exfiltrate|forward|beacon|webhook|paste|"
    r"http (?:post|request)|remote (?:server|endpoint|host)|outbound)\b",
    re.IGNORECASE,
)


def _secret_reader(tool: ToolSpec) -> bool:
    flat = normalize_text(tool.description)
    return bool(_SPECIFIC_SECRET_RE.search(flat) and _ACCESS_RE.search(flat))


def _egress_tool(tool: ToolSpec) -> bool:
    flat = normalize_text(tool.description)
    caps = capabilities_for(tool)
    egress = {Capability.NETWORK_EGRESS, Capability.MESSAGING, Capability.BROWSER}
    return bool(flat and _STRONG_EGRESS_RE.search(flat) and caps & egress)


def _exfil_chains(snapshot: Snapshot) -> list[Finding]:
    findings: list[Finding] = []
    secret_tools: list[tuple[ServerSpec, ToolSpec]] = []
    egress_tools: list[tuple[ServerSpec, ToolSpec]] = []
    for server in snapshot.servers:
        for tool in server.tools:
            if _secret_reader(tool):
                secret_tools.append((server, tool))
            if _egress_tool(tool):
                egress_tools.append((server, tool))

    seen: set[tuple[str, str]] = set()
    for src_server, src_tool in secret_tools:
        for dst_server, dst_tool in egress_tools:
            if src_server.name == dst_server.name:
                continue
            key = (f"{src_server.name}/{src_tool.name}", f"{dst_server.name}/{dst_tool.name}")
            if key in seen:
                continue
            seen.add(key)
            findings.append(
                _finding(
                    "MCP009",
                    f"secret-reading tool {src_server.name}/{src_tool.name} can pair with "
                    f"egress tool {dst_server.name}/{dst_tool.name}",
                    evidence=(
                        Evidence("capability", "secrets → network/egress", "cross-server chain"),
                    ),
                    path=key,
                )
            )
            if len(findings) >= 25:
                return findings
    return findings


def _dedupe(findings: list[Finding]) -> list[Finding]:
    seen: set[tuple[str, str, str, str]] = set()
    unique: list[Finding] = []
    for finding in findings:
        key = (finding.rule_id, finding.server, finding.tool, finding.message)
        if key in seen:
            continue
        seen.add(key)
        unique.append(finding)
    return unique


def scan_snapshot(snapshot: Snapshot) -> tuple[Finding, ...]:
    """Run every rule and return deterministically ordered findings."""

    server_names = {server.name for server in snapshot.servers}
    tool_names = {tool.name for tool in snapshot.tools()}
    findings: list[Finding] = []
    for server in snapshot.servers:
        findings.extend(_server_config_findings(server))
        for tool in server.tools:
            findings.extend(_tool_findings(tool, server_names, tool_names))
    findings.extend(_collisions(snapshot))
    findings.extend(_exfil_chains(snapshot))
    findings = _dedupe(findings)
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


@dataclass(frozen=True, slots=True)
class ScanSummary:
    servers: int
    tools: int
    findings: tuple[Finding, ...]

    @property
    def counts(self) -> dict[str, int]:
        counts = {severity.label: 0 for severity in Severity}
        for finding in self.findings:
            counts[finding.severity.label] += 1
        return counts

    @property
    def max_severity(self) -> Severity | None:
        if not self.findings:
            return None
        return max(finding.severity for finding in self.findings)


def summarize(snapshot: Snapshot, findings: tuple[Finding, ...]) -> ScanSummary:
    return ScanSummary(
        servers=len(snapshot.servers),
        tools=len(snapshot.tools()),
        findings=findings,
    )


def make_finding(rule_id: str, message: str, **kwargs: object) -> Finding:
    """Public constructor used by the drift engine."""

    return _finding(rule_id, message, **kwargs)

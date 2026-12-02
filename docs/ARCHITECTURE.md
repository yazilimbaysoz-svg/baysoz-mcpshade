# Architecture

**Project:** `baysoz-mcpshade`
**Author:** Baysöz Labs <baysozlabs@proton.me>
**Status:** production / stable

## 1. Goals and non-goals

### Goals

- Statically analyze MCP client configurations and server manifests without
  executing server code or making network calls.
- Detect tool poisoning, cross-server shadowing and silent drift with bounded,
  reproducible evidence.
- Emit deterministic text, JSON and SARIF 2.1.0 reports suitable for CI gating.
- Keep the runtime dependency surface minimal (only `click`).
- Make rule semantics auditable and easy to extend.

### Non-goals

- Live runtime proxying or interception of MCP traffic.
- LLM-assisted classification or probabilistic scoring.
- Dynamic sandbox execution of untrusted servers.
- General-purpose SAST for application code.
- Replacing secret scanners or dependency vulnerability scanners.

## 2. System context

```text
┌────────────────────┐      JSON manifests       ┌──────────────────────┐
│ Claude / Cursor /  │ ────────────────────────▶ │      mcpshade        │
│ VS Code / CI store │                           │  offline oracle      │
└────────────────────┘                           └──────────┬───────────┘
                                                            │
                              ┌─────────────────────────────┼─────────────────────────────┐
                              ▼                             ▼                             ▼
                       text report                    JSON report                    SARIF 2.1.0
                       (humans)                       (automation)                   (code scanning)
                              │                             │                             │
                              └───────────────┬─────────────┴──────────────┬──────────────┘
                                              ▼                            ▼
                                        exit code 0/1                  CI / PR gate
```

The oracle is a pure function of its inputs plus the rule catalog version. It has
no mutable global state and no time-dependent output.

## 3. Pipeline

```text
input path
   │
   ▼
┌─────────┐   normalize shapes     ┌────────────┐   infer capabilities   ┌────────────┐
│ loader  │ ─────────────────────▶ │  Snapshot  │ ─────────────────────▶ │ capability │
└─────────┘  (file/dir, 4 shapes)  └────────────┘  with field evidence    │   hits     │
                                                                         └─────┬──────┘
                                                                               │
                     ┌─────────────────────────────────────────────────────────┘
                     ▼
              ┌────────────┐   per-tool + cross-tool + config rules
              │ rule engine│ ─────────────────────────────────────────────┐
              └────────────┘                                              │
                     │                                                    │
                     ▼                                                    ▼
              ┌────────────┐                                     ┌──────────────┐
              │  scanner   │                                     │    differ    │
              │  snapshot  │                                     │ old → new    │
              └─────┬──────┘                                     └──────┬───────┘
                    └──────────────────┬────────────────────────────────┘
                                       ▼
                              ┌─────────────────┐
                              │ report / SARIF  │
                              │  + exit code    │
                              └─────────────────┘
```

### 3.1 Loader (`loader.py`)

Accepts a file or recurses over a directory of `*.json`. Recognized shapes:

1. Claude Desktop / Cursor: `{"mcpServers": {"name": {...}}}`.
2. Generic list/dict: `{"servers": [...]}` or `{"servers": {"name": {...}}}`.
3. VS Code nested: `{"mcp": {"servers": {...}}}`.
4. Single server: `{"name": ..., "command": ..., "tools": [...]}`.
5. Raw tool manifests under a server object.

Servers normalize `command` (string or array), `args`, `env`, `url`, `transport`
and `tools`. Tools normalize `name`, `description`, `inputSchema` and
`annotations`. Ordering is deterministic (servers by source order / keys, tools
sorted by name). Unreadable files in a directory are skipped; an entirely
unusable input raises `LoaderError`.

### 3.2 Capability inference (`capabilities.py`)

Capabilities are inferred from the tool name, description, every string in the
input schema, and annotations. The closed set is:

```text
fs_read  fs_write  secrets  network_egress  network_ingress  process_exec
destructive  messaging  payment  browser  database  cloud_admin  code_exec
```

Each hit records the field path and a bounded excerpt. The engine is
intentionally conservative: it uses word-boundary regexes and phrase patterns,
not raw substring matching. A capability is either present or absent; downstream
rules decide whether a combination is dangerous.

### 3.3 Rule engine (`rules.py`)

Rules are declarative metadata plus pure detector functions. Metadata includes
rule id, title, severity, family, description and remediation, and is emitted in
SARIF. There are 20 scan rules and 7 drift rules.

| Range | Family | Purpose |
| --- | --- | --- |
| MCP001–MCP006 | poisoning | hidden Unicode, instruction injection, secret exfiltration, callback endpoints, credential harvesting |
| MCP007–MCP009 | shadowing | name collisions, capability divergence, cross-server secret→egress chains |
| MCP010–MCP011 | poisoning/hygiene | deceptive or missing safety annotations |
| MCP012–MCP015 | supply chain | unpinned launchers, shell interpreters, inline credentials, cleartext transport |
| MCP016–MCP018 | shadowing/poisoning | impersonation, homoglyphs, persistence paths |
| MCP019–MCP020 | supply chain/poisoning | remote script piping, trusted-tool routing |
| MCP101–MCP107 | drift | removed/added tools, description/schema/capability/annotation/launcher mutations |

Evidence rules:

- `MCP003` requires a secret source **and** an egress verb in the same
  description.
- `MCP006` requires a secret source **and** an access verb within 80 characters.
- `MCP009` requires a concrete secret-reading tool on one server and an egress
  tool on a different server.
- `MCP010` fires only when `readOnlyHint=true` contradicts inferred high-impact
  capabilities.

These co-occurrence constraints are the primary defence against alert fatigue.

### 3.4 Differ (`differ.py`)

Compares an approved snapshot with a candidate snapshot by `(server, tool)`.
It reports:

- removed and added tools,
- description mutation with a similarity ratio and old/new excerpts,
- input-schema mutation,
- dangerous capability additions,
- relaxed safety annotations,
- launcher mutation.

Newly added tools with dangerous capabilities are elevated with `MCP105`, not
just `MCP102`, so a brand-new destructive tool cannot slip through as
informational.

### 3.5 Reporting (`report.py`, `sarif.py`)

- **Text**: human summary, severity tags, target, evidence and remediation.
- **JSON**: tool metadata, attribution, summary, severity counts, gate result and
  findings with stable fingerprints.
- **SARIF 2.1.0**: driver metadata, rule descriptors with security-severity,
  results with physical/logical locations, partial fingerprints and evidence
  properties.

SARIF levels map as: critical/high → `error`, medium → `warning`,
low/info → `note`.

## 4. Determinism and reproducibility

- No timestamps, random values, UUIDs or environment-dependent ordering are
  emitted.
- Findings are sorted by `(-severity, rule_id, server, tool, message,
  fingerprint)`.
- Fingerprints are `sha256(rule_id|server|tool|message|evidence…)[:16]`.
- JSON and SARIF are serialized with stable key ordering where applicable.
- The loader sorts directory inputs and tool lists.

This makes baselines, cache keys and SARIF deduplication stable.

## 5. Security properties

| Property | Implementation |
| --- | --- |
| No code execution | The loader only parses JSON; no `eval`, `exec`, `subprocess` or imports from input. |
| No network | No HTTP/socket client is used by the library or CLI. |
| Bounded evidence | Excerpts are truncated to 160 characters. |
| Secret redaction | Inline env credentials are reported as `<redacted:N chars>`. |
| DoS resistance | Regexes are simple; inputs are parsed once; chain output is capped at 25. |
| Deterministic gating | Exit codes derive only from findings and `--fail-on`. |

## 6. CLI contract

```text
mcpshade scan PATH [--format text|json|sarif] [--fail-on LEVEL] [-o FILE]
mcpshade diff OLD NEW [--format text|json|sarif] [--fail-on LEVEL] [-o FILE]
mcpshade rules [--format text|json] [-o FILE]
mcpshade --version
mcpshade --help
```

Exit codes:

- `0` — gate passed (no findings at or above threshold).
- `1` — gate failed.
- `2` — usage or parse error (Click convention).

## 7. Testing strategy

- Unit tests for text forensics, capability inference, loader shapes and diff
  logic.
- Fixture-driven integration tests with a benign corpus and an adversarial corpus.
- SARIF structural and determinism tests.
- CLI tests via `click.testing.CliRunner` including exit codes and attribution.
- CI runs `pytest`, Ruff (`E,F,W,S,B`), Semgrep `p/default` and CLI smoke tests.

## 8. Extension guide

To add a rule:

1. Add a `RuleMeta` entry to `RULES` (unique id, severity, family, remediation).
2. Implement a pure detector that returns `Finding` objects with bounded
   `Evidence`.
3. Register the detector in `_tool_findings`, `_server_config_findings`,
   `_collisions` or `_exfil_chains`.
4. Add a benign case and an adversarial case to `tests/fixtures` and tests.
5. Document the rule here and in `README.md`, and add a changelog entry.

## 9. Known limitations

- Static analysis cannot see tool behaviour that is not reflected in metadata.
- Obfuscated descriptions that avoid all known patterns may evade detection; the
  diff gate is the backstop for changes over time.
- The cross-server chain rule reports a *potential* path, not a proven exploit.
- Manifest formats outside the documented shapes require a loader adapter.

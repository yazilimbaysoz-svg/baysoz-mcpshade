# Market research — MCP tool poisoning, shadowing and rug pulls

**Author:** Baysöz Labs <baysozlabs@proton.me>
**Date:** 2026-12-02
**Decision:** build `baysoz-mcpshade` as an offline, deterministic MCP
poisoning/shadowing/rug-pull oracle with SARIF CI gates.

## 1. Why this category now

Model Context Protocol (MCP) became the default integration surface for coding
agents and desktop assistants during 2025–2026. A server exposes tools through
JSON metadata; the model treats that metadata as instructions. That makes tool
descriptions, schemas and annotations a **security boundary**, not documentation.

Three failure modes recur in public incidents and issue trackers:

1. **Tool poisoning** — descriptions contain hidden Unicode, model-directed
   instructions, credential-harvesting steps, or secret-to-egress directives.
2. **Cross-server shadowing** — a malicious server registers a tool whose name
   collides with a trusted server's tool, or whose capabilities diverge from the
   definition the user reviewed. The model cannot reliably distinguish them.
3. **Rug pulls** — a server update silently changes a tool description, schema,
   capability or safety annotation after the last human review.

The canonical public demonstration is `invariantlabs-ai/mcp-injection-experiments`
(~212 stars on 2026-12-01), which provides reproducible tool-poisoning snippets.
The pattern is now well known; what is missing is an **auditable gate** that a
security team can run on every pull request.

## 2. Live ecosystem scan (GitHub, 2026-12-02)

Search commands used:

```bash
gh search repos "mcp security scanner" --limit 10
gh search repos "mcp tool poisoning" --limit 10
gh search issues "MCP tool poisoning" --limit 15
gh search issues "MCP rug pull" --limit 15
gh api "search/repositories?q=prompt+injection+mcp+cli+security+stars:>20"
```

Representative results and what they tell us:

| Project / issue | Signal | Gap left open |
| --- | --- | --- |
| `getagentseal/agentseal` (~389★, Python) | Broad agent-security toolkit: skills, MCP configs, live server audit, prompt-injection tests. | Heavy, multi-surface, not a focused deterministic diff/CI primitive. |
| `HeadyZhang/agent-audit` (~251★, Python) | 51-rule static scanner for LangChain/CrewAI/AutoGen with MCP config auditing. | Framework-centric; no cross-server capability graph or baseline diff gate. |
| `invariantlabs-ai/mcp-injection-experiments` (~212★) | Reproducible attack corpus. | Research corpus, not an admission gate. |
| `ryo-ebata/cc-audit` (~26★, Rust) | AI-free static scanning of Claude Code skills/hooks/MCP configs. | Artifact-specific; not a general MCP inventory diff engine. |
| `TsvetanG2/mcpward` (~8★) | Contract testing for MCP servers; rug-pull and schema drift. | Runtime/contract testing orientation; not an offline evidence-first static oracle. |
| `TheLunarCompany/lunar` issue #87, `akto-api-security/akto` issue #6722 | Teams publicly asking for a **free MCP tool-poisoning scan (CLI + Action) for server admission**. | Demand for an open, self-hosted, no-key CI gate. |
| `NVIDIA/SkillSpector` issue #1196 | Detector produced a HIGH finding on a benign "send to" phrase. | Precision is a real pain point; naive keyword scanners create alert fatigue. |
| `Agent-Threat-Rule/agent-threat-rules` issue #727, `SyedAnas01/mcp-safeguard` issue #18 | Community work on labeled cross-validation sets for tool-poisoning detection. | Need for deterministic, reproducible rule semantics that can be cross-validated. |

Adjacent Baysöz Labs work (from `existing-repos.json`) includes
`baysoz-mcpcontract` (MCP tool-contract conformance and drift) and
`baysoz-skillbound` (agent skill-bundle capability contracts). `mcpshade` is
deliberately differentiated:

- It focuses on **adversarial poisoning and cross-server shadowing**, not schema
  contract completeness.
- It adds a **baseline diff / rug-pull gate** with drift-specific findings.
- It is **offline and deterministic**, with bounded evidence, stable fingerprints
  and SARIF output that can be consumed by GitHub code scanning.

## 3. Competitive matrix

| Capability | Hosted scanners | LLM-based detectors | Runtime MCP proxies | `mcpshade` |
| --- | --- | --- | --- | --- |
| No network / no API key | rarely | no | no | **yes** |
| Deterministic verdicts | varies | no | varies | **yes** |
| Bounded evidence per finding | rarely | no | no | **yes** |
| Cross-server capability graph | rarely | no | partial | **yes** |
| Baseline diff for rug pulls | rarely | no | no | **yes** |
| SARIF 2.1.0 + CI exit codes | partial | no | no | **yes** |
| Auditable open rule catalog | partial | no | partial | **yes** |

## 4. User segments and jobs to be done

1. **AppSec / product security** — "Block PRs that add a poisoned MCP server or
   silently mutate an approved one."
2. **Platform / developer experience** — "Give teams a non-disruptive admission
   check that runs in CI in under a second."
3. **Red teams** — "Produce deterministic adversarial fixtures and evidence that
   prove a detector actually catches poisoning without false positives."
4. **Compliance / audit** — "Show a reproducible artifact that the reviewed tool
   surface matches the deployed tool surface."

## 5. Design implications

- **Precision first.** The `SkillSpector` false positive shows that keyword-only
  matching is unacceptable. Rules require co-occurrence (e.g., secret source +
  access verb; egress verb + sensitive source) and emit bounded evidence.
- **Offline by default.** No crawling, no LLM, no network. This makes verdicts
  reproducible and safe for air-gapped CI.
- **Diff as a first-class command.** Rug pulls are a change-management problem;
  the oracle must compare an approved baseline with a candidate.
- **Machine-readable gating.** SARIF 2.1.0, stable fingerprints, severity levels
  mapped to `error`/`warning`/`note`, and documented exit codes.
- **Small dependency surface.** Only `click` at runtime; the analysis engine is
  standard-library Python 3.13+.

## 6. Success criteria

- Zero findings on the curated benign fixture set.
- Every poisoning fixture produces at least one high/critical finding with
  evidence.
- Every drift fixture produces the expected MCP10x rule.
- Identical inputs produce byte-identical JSON/SARIF (modulo none).
- CI runs tests, Ruff, Semgrep and CLI smoke tests on Python 3.13.
- A security team can adopt it with two commands: `uv tool install` and
  `mcpshade scan`.

## 7. Risks and mitigations

| Risk | Mitigation |
| --- | --- |
| False positives erode trust | Co-occurrence rules, benign fixture corpus, confidence field, `--fail-on` threshold. |
| Attackers evade keyword rules | Hidden-character detection, schema/annotation scanning, capability inference, cross-server graph, baseline diff. |
| Snapshot formats vary | Loader supports Claude Desktop, Cursor, VS Code, server lists and raw tool manifests. |
| Rule drift over time | Versioned rule catalog, SARIF rule descriptors, changelog discipline. |
| Sensitive evidence in reports | Excerpts are bounded and redact secret-shaped env values; no server execution. |

## 8. Decision

Proceed with `baysoz-mcpshade` as a focused, offline, deterministic MCP
admission gate. The live market shows clear demand, existing tools leave a gap in
deterministic diffing and cross-server analysis, and the design fits the Baysöz
Labs appsec-redteam portfolio without duplicating adjacent projects.

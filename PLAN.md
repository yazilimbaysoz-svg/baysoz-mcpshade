# Plan

**Project:** `baysoz-mcpshade`
**Owner:** Baysöz Labs <baysozlabs@proton.me>
**Horizon:** 2026 Q4 → 2027 Q2

## Mission

Give security teams a deterministic, offline admission gate for MCP servers that
catches poisoning, cross-server shadowing and rug pulls before an agent loads a
tool surface.

## Phase 1 — Foundation (complete)

- [x] Market scan of live GitHub repos and issues (2026-12-02).
- [x] Define normal form for MCP servers, tools, schemas and annotations.
- [x] Implement Claude/Cursor/VS Code/raw loader shapes.
- [x] Implement evidence-backed capability inference.
- [x] Implement 20 scan rules and 7 drift rules.
- [x] Implement text, JSON and SARIF 2.1.0 reporters.
- [x] Implement `scan`, `diff`, `rules`, `--version`, `--help`.
- [x] Benign and adversarial fixture corpora.
- [x] Unit, integration, CLI and SARIF tests.
- [x] CI with pytest, Ruff, Semgrep and CLI smoke tests.

**Acceptance criteria**

- `uv run pytest -q` passes with zero failures.
- `ruff check --select E,F,W,S,B .` reports zero findings.
- `semgrep --config p/default --error .` reports zero findings.
- Benign fixture produces no findings.
- Poisoned fixture produces critical and high findings with bounded evidence.
- Baseline/candidate fixture produces all MCP10x drift rules.
- SARIF validates as JSON and carries stable fingerprints.

## Phase 2 — Adoption (2027 Q1)

- [ ] Publish to PyPI as `baysoz-mcpshade`.
- [ ] Add a reusable GitHub Action wrapper with `sarif_file` and `fail_on` inputs.
- [ ] Add `--baseline` support to `scan` for one-command drift checks.
- [ ] Add a `--json-schema` command for machine-readable output contracts.
- [ ] Publish a labeled cross-validation corpus (benign, poisoned, shadowed,
      rug-pull) with expected rule ids.
- [ ] Add GitLab CI and pre-commit examples.
- [ ] Reach sub-second scans on 500-tool inventories.

**Acceptance criteria**

- Action runs in a sample repository and uploads SARIF to code scanning.
- Baseline mode produces identical findings to `diff` on the same inputs.
- Corpus has at least 50 labeled cases with zero known false positives on the
  benign split.

## Phase 3 — Depth (2027 Q2)

- [ ] Add MCP resource and prompt metadata analysis (not just tools).
- [ ] Add a remote-manifest signature/digest verification companion mode.
- [ ] Add a capability-path query command (`paths --from secrets --to egress`).
- [ ] Add policy profiles (`strict`, `balanced`, `observation`) mapping rules to
      severities without changing rule ids.
- [ ] Add a machine-readable rule deprecation/sunset policy.
- [ ] Integrate with SBOM and provenance attestations as optional inputs.

**Acceptance criteria**

- Profiles are covered by tests and documented in `docs/ARCHITECTURE.md`.
- Resource/prompt findings use new rule ids and do not change existing ids.
- Backwards compatibility is verified with a golden report.

## Phase 4 — Ecosystem (2027 Q2+)

- [ ] Cross-validate rules with the community labeled-set exchanges tracked in
      `Agent-Threat-Rule/agent-threat-rules` and `mcp-safeguard`.
- [ ] Publish a monthly "MCP poisoning patterns" note with anonymized patterns.
- [ ] Add adapters for additional agent hosts when their config shapes stabilize.
- [ ] Maintain a public rule changelog and deprecation calendar.

## Quality gates (every change)

```bash
uv venv
uv pip install -e .
uv pip install pytest ruff semgrep
uv run pytest -q
uv run ruff check --select E,F,W,S,B .
uv run semgrep --config p/default --error .
uv run mcpshade scan tests/fixtures/benign.json --fail-on low
```

A change is not mergeable unless all gates pass and the benign corpus remains
clean.

## Risks

| Risk | Owner | Mitigation |
| --- | --- | --- |
| False positives reduce adoption | AppSec | Co-occurrence rules, benign corpus, confidence field, `--fail-on`. |
| Rule evasion | Red team | Hidden-character checks, schema scanning, diff gate, adversarial fixtures. |
| Format churn in agent hosts | Platform | Loader adapters and regression fixtures per host. |
| Evidence leakage | Security | Bounded excerpts and redaction of credential-shaped values. |
| Scope creep into general SAST | Product | Keep the oracle focused on MCP metadata and drift. |

## Definition of done for 2.0.0

All Phase 1 items complete, all quality gates green, documentation present, and
the CLI verified live against benign, poisoned and rug-pull inputs with zero
stubs or placeholder logic.

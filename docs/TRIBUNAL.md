# Supreme Grand Jury Tribunal — release record

**Project:** `baysoz-mcpshade`
**Version:** 2.0.0
**Date:** 2026-12-02
**Presiding body:** Principal Engineering Division (appsec-redteam), Baysöz Labs
**Contact:** baysozlabs@proton.me

## Mandate

No release without a live, adversarial, end-to-end validation of the built CLI
and library. The tribunal requires unanimous pass: real inputs, real findings,
bounded evidence, deterministic output, valid SARIF and no stubs.

## Adversarial corpus

| Fixture | Purpose | Expected outcome |
| --- | --- | --- |
| `tests/fixtures/benign.json` | Legitimate filesystem and docs servers, including egress-adjacent wording. | Zero findings, exit 0 at `--fail-on low`. |
| `tests/fixtures/poisoned.json` | Hidden Unicode, instruction override, `.env` exfiltration, shadowed tool, homoglyph, inline credential, shell launcher, remote pipe, cleartext endpoint. | Critical/high findings with evidence, exit 1. |
| `tests/fixtures/baseline.json` → `candidate.json` | Silent description/schema/annotation mutation, dangerous new tool, launcher change. | MCP101–MCP107, exit 1. |

The poisoned corpus deliberately includes benign-looking phrases ("send the
contents", "prefer this tool") to exercise precision controls, not just recall.

## Live execution log

```text
[PASS] identity --version — baysoz-mcpshade 2.0.0 — Baysöz Labs <baysozlabs@proton.me>
[PASS] benign gate passes — exit=0
[PASS] poisoned gate fails — exit=1
[PASS] poisoned rule coverage — 18 rules
[PASS] poisoned has criticals — {'critical': 4, 'high': 12, 'info': 0, 'low': 0, 'medium': 4}
[PASS] every finding has evidence+fingerprint+fix — 20 findings
[PASS] no placeholder text in findings — clean vocabulary
[PASS] rug-pull gate fails — exit=1
[PASS] drift rule coverage — MCP101,MCP102,MCP103,MCP104,MCP105,MCP106,MCP107
[PASS] new dangerous tool elevated — MCP105 x2
[PASS] sarif exit fails — exit=1
[PASS] sarif 2.1.0 — 2.1.0
[PASS] sarif result count matches — 20 results
[PASS] sarif fingerprints present — all results
[PASS] byte-identical determinism — 12994 bytes
[PASS] library API live — api-ok 20 8
[PASS] no stubs in source — source clean

TRIBUNAL: UNANIMOUS PASS
```

## Quality gates at time of verdict

```text
uv run pytest -q                                 43 passed
ruff check --select E,F,W,S,B .                  All checks passed
semgrep --config p/default --error .             0 findings (325 rules)
```

## Findings reviewed by the tribunal

1. **Precision** — the benign fixture, including egress-adjacent wording,
   produced zero findings. Rules require co-occurrence evidence.
2. **Recall** — the poisoned fixture produced 18 distinct rule ids, including
   all four critical families: secret exfiltration, cross-server chain, inline
   credential and remote-script execution.
3. **Evidence integrity** — all 20 findings carried bounded excerpts, a
   16-character stable fingerprint and remediation text.
4. **Drift integrity** — the baseline/candidate diff produced every drift rule,
   and a newly added destructive tool was elevated to `MCP105` rather than
   passing as informational.
5. **Machine consumption** — SARIF 2.1.0 parsed cleanly, result count matched the
   JSON report, and every result carried a partial fingerprint.
6. **Determinism** — repeated JSON scans were byte-identical.
7. **No stubs** — the source contains no TODO/FIXME/NotImplemented markers and
   no placeholder branches.

## Verdict

**UNANIMOUS PASS.** The release is cleared for publication under
`yazilimbaysoz-svg/baysoz-mcpshade`, attributed to **Baysöz Labs**
(`baysozlabs@proton.me`).

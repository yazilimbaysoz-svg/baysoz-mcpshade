# Security policy

**Project:** `baysoz-mcpshade`
**Maintainer:** Baysöz Labs <baysozlabs@proton.me>

## Supported versions

| Version | Supported |
| --- | --- |
| 2.x | yes |
| < 2.0 | no |

## Reporting a vulnerability

Email **baysozlabs@proton.me** with:

- a description of the issue and its impact,
- the affected version and platform,
- a minimal reproduction (input manifest and command),
- any suggested fix or disclosure constraints.

Please do **not** open a public GitHub issue for an exploitable vulnerability.
We aim to acknowledge reports within 72 hours and to provide a remediation plan
within 10 business days. Coordinated disclosure is preferred.

## Scope

In scope:

- Parser crashes, unbounded resource use or code execution caused by a crafted
  MCP manifest.
- Incorrect severity or a missed detection in a documented rule, especially when
  it allows a poisoned or shadowed tool to pass the gate.
- Secret leakage in text, JSON or SARIF reports.
- Dependency or supply-chain issues in the published package.

Out of scope:

- Vulnerabilities in third-party MCP servers themselves.
- Findings that require the user to deliberately disable the gate.
- Model behaviour after a malicious tool has already been approved by a human.
- Denial of service through extremely large but valid JSON beyond documented
  limits (report it anyway; we will triage).

## Security design

- The oracle never executes server code, imports server modules, or makes network
  requests.
- Inputs are parsed as JSON data only.
- Evidence excerpts are bounded to 160 characters.
- Credential-shaped environment values are redacted in reports.
- Output is deterministic; no timestamps or machine-specific paths are required
  for fingerprints.
- Runtime dependency surface is limited to `click`.

## Safe usage guidance

- Treat any finding as a prompt to review the server, not as proof of intent.
- Do not commit real secrets to fixtures or baselines. Use synthetic values.
- Run the gate before approving a new MCP server or a version change.
- Keep the approved baseline in version control and review changes to it.
- Combine this static gate with runtime isolation and least-privilege credentials.

## Supply chain

- Releases are built from tagged commits with CI passing all quality gates.
- The package has no post-install hooks.
- Dependencies are pinned by range and reviewed before upgrades.

## Attribution

Security research and tooling by **Baysöz Labs** — baysozlabs@proton.me.

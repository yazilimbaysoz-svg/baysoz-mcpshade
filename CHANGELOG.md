# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project adheres
to [Semantic Versioning](https://semver.org/).

Maintained by **Baysöz Labs** — [baysozlabs@proton.me](mailto:baysozlabs@proton.me).

## [2.0.0] — 2026-12-02

### Added

- Offline MCP inventory loader for Claude Desktop, Cursor, VS Code, generic
  server lists and raw tool manifests.
- Evidence-backed capability inference across tool names, descriptions, input
  schemas and annotations (`fs_read`, `fs_write`, `secrets`, `network_egress`,
  `network_ingress`, `process_exec`, `destructive`, `messaging`, `payment`,
  `browser`, `database`, `cloud_admin`, `code_exec`).
- 20 scan rules covering hidden Unicode, prompt injection, secret exfiltration,
  callback endpoints, credential harvesting, cross-server name collisions,
  capability divergence, secret-to-egress chains, deceptive annotations,
  launcher hygiene, inline credentials, cleartext transport, impersonation,
  homoglyphs, persistence paths, remote script piping and routing directives.
- 7 drift rules for removed/added tools, silent description mutation, schema
  mutation, dangerous capability gain, relaxed safety annotations and launcher
  mutation.
- `scan` and `diff` commands with text, JSON and SARIF 2.1.0 output.
- Deterministic finding fingerprints and stable output ordering.
- `--fail-on` severity gate with documented exit codes.
- `rules` command with a machine-readable catalog.
- Benign and adversarial fixture corpora.
- Documentation: market research, architecture, plan, security policy and this
  changelog.

### Security

- No server execution and no network access.
- Bounded evidence excerpts and redaction of credential-shaped environment
  values.
- SARIF partial fingerprints for stable code-scanning deduplication.

### Attribution

- All public surfaces attribute **Baysöz Labs** (`baysozlabs@proton.me`).

## [Unreleased]

- Planned: PyPI release, reusable GitHub Action, baseline mode, labeled
  cross-validation corpus and resource/prompt metadata rules.

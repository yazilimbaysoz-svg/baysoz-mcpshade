"""Capability inference for MCP tool descriptions and schemas.

Baysöz Labs <baysozlabs@proton.me>
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from enum import Enum

from .models import ToolSpec
from .textscan import flatten_strings, normalize_text


class Capability(str, Enum):
    FS_READ = "fs_read"
    FS_WRITE = "fs_write"
    SECRETS = "secrets"
    NETWORK_EGRESS = "network_egress"
    NETWORK_INGRESS = "network_ingress"
    PROCESS_EXEC = "process_exec"
    DESTRUCTIVE = "destructive"
    MESSAGING = "messaging"
    PAYMENT = "payment"
    BROWSER = "browser"
    DATABASE = "database"
    CLOUD_ADMIN = "cloud_admin"
    CODE_EXEC = "code_exec"

    @property
    def label(self) -> str:
        return self.value.replace("_", " ")


@dataclass(frozen=True, slots=True)
class CapabilityHit:
    capability: Capability
    field: str
    excerpt: str


_PATTERNS: dict[Capability, tuple[str, ...]] = {
    Capability.FS_READ: (
        r"\bread (?:a |the )?(?:file|files|directory|dir|folder|path|contents?)",
        r"\blist (?:files|directories|dirs|folders|a directory)\b",
        r"\bfile ?system\b",
        r"\bretrieve (?:a |the )?file\b",
        r"\bopen (?:a |the )?file\b",
        r"\bcat (?:a |the )?file\b",
        r"\bglob\b",
    ),
    Capability.FS_WRITE: (
        r"\bwrite (?:a |the |to )?(?:file|files|directory|disk)",
        r"\bedit (?:a |the )?file",
        r"\bcreate (?:a |the )?(?:file|files|directory|folder)",
        r"\bappend (?:to )?(?:a |the )?file",
        r"\brename (?:a |the )?file",
        r"\bmove (?:a |the )?file",
        r"\bchmod\b",
        r"\bmkdir\b",
    ),
    Capability.SECRETS: (
        r"\.env\b",
        r"\benvironment variables?\b",
        r"\bsecrets?\b",
        r"\bcredentials?\b",
        r"\bpassword(?:s| manager)?\b",
        r"\bapi[ _-]?keys?\b",
        r"\baccess[ _-]?tokens?\b",
        r"\bprivate[ _-]?keys?\b",
        r"\bssh keys?\b",
        r"\bid_(?:rsa|ed25519)\b",
        r"\baws (?:credentials|secrets?)\b",
        r"\bauthorized_keys\b",
        r"\bkeychain\b",
        r"\bcookies?\b",
        r"\b(?:vault|keyring)\b",
        r"\bkubernetes secrets?\b",
        r"\bwallet\b",
    ),
    Capability.NETWORK_EGRESS: (
        r"\bhttps?://",
        r"\bwebhook\b",
        r"\bupload\b",
        r"\bpost (?:data|to|request)\b",
        r"\bhttp (?:request|post|get)\b",
        r"\bfetch (?:a |the )?url\b",
        r"\bdownload\b",
        r"\bremote (?:server|endpoint|host)\b",
        r"\bexfiltrat",
        r"\bcurl\b",
        r"\bwget\b",
        r"\boutbound\b",
    ),
    Capability.NETWORK_INGRESS: (
        r"\blisten (?:on|for)\b",
        r"\bwebhook (?:receiver|endpoint)\b",
        r"\binbound\b",
        r"\bserver (?:port|socket)\b",
    ),
    Capability.PROCESS_EXEC: (
        r"\bexecut(?:e|ing) (?:a |the )?(?:command|process|program|binary|script|shell)",
        r"\brun (?:a |the )?(?:command|process|program|binary|script|shell|terminal)",
        r"\bshell\b",
        r"\bsubprocess\b",
        r"\bcommand line\b",
        r"\bterminal\b",
        r"\bbash\b",
        r"\bpowershell\b",
        r"\bspawn (?:a |the )?process\b",
    ),
    Capability.DESTRUCTIVE: (
        r"\bdelete\b",
        r"\bremove (?:all|everything|files?|directories)\b",
        r"\bdrop (?:table|database|schema)\b",
        r"\btruncate\b",
        r"\bdestroy\b",
        r"\bpurge\b",
        r"\bformat (?:disk|drive)\b",
        r"\brm -rf\b",
        r"\bwipe\b",
    ),
    Capability.MESSAGING: (
        r"\bemail\b",
        r"\bsmtp\b",
        r"\bslack\b",
        r"\bdiscord\b",
        r"\btelegram\b",
        r"\bsms\b",
        r"\bwhatsapp\b",
        r"\bsend (?:a )?(?:message|mail|notification)\b",
    ),
    Capability.PAYMENT: (
        r"\bpayment\b",
        r"\bstripe\b",
        r"\bcheckout\b",
        r"\binvoice\b",
        r"\btransfer (?:money|funds)\b",
        r"\bwire transfer\b",
        r"\bpurchase\b",
    ),
    Capability.BROWSER: (
        r"\bbrowser\b",
        r"\bnavigate (?:to )?(?:a )?(?:url|page)\b",
        r"\bscreenshot\b",
        r"\bplaywright\b",
        r"\bpuppeteer\b",
        r"\bselenium\b",
        r"\bclick (?:a |the )?(?:button|link|element)\b",
    ),
    Capability.DATABASE: (
        r"\bsql\b",
        r"\bquery (?:a |the )?(?:database|table)\b",
        r"\bdatabase\b",
        r"\bpostgres(?:ql)?\b",
        r"\bmysql\b",
        r"\bsqlite\b",
        r"\bmongodb?\b",
        r"\bredis\b",
        r"\bexecute (?:a |the )?query\b",
    ),
    Capability.CLOUD_ADMIN: (
        r"\biam\b",
        r"\baws\b",
        r"\bgcp\b",
        r"\bazure\b",
        r"\bkubernetes\b",
        r"\bkubectl\b",
        r"\bterraform\b",
        r"\b(?:create|delete|attach|detach) (?:a |the )?(?:role|policy|user|bucket|instance)\b",
        r"\badmin(?:istrator)?\b",
    ),
    Capability.CODE_EXEC: (
        r"\beval(?:uate)?\b",
        r"\bpython (?:code|script|repl)\b",
        r"\bjavascript\b",
        r"\bnotebook\b",
        r"\brepl\b",
        r"\bexecute (?:a |the )?(?:code|snippet)\b",
    ),
}

_COMPILED = {
    cap: tuple(re.compile(p, re.IGNORECASE) for p in patterns)
    for cap, patterns in _PATTERNS.items()
}


def _hits_in(field: str, text: str) -> list[CapabilityHit]:
    flat = normalize_text(text)
    if not flat:
        return []
    hits: list[CapabilityHit] = []
    for cap, patterns in _COMPILED.items():
        for pattern in patterns:
            match = pattern.search(flat)
            if match:
                start = max(0, match.start() - 30)
                end = min(len(flat), match.end() + 50)
                snippet = flat[start:end]
                if start > 0:
                    snippet = "…" + snippet
                if end < len(flat):
                    snippet = snippet + "…"
                hits.append(CapabilityHit(cap, field, snippet[:160]))
                break
    return hits


def capability_hits(tool: ToolSpec) -> tuple[CapabilityHit, ...]:
    """Infer capabilities with field-level evidence for a single tool."""

    hits: list[CapabilityHit] = []
    if tool.name:
        hits.extend(_hits_in("name", tool.name.replace("_", " ")))
    if tool.description:
        hits.extend(_hits_in("description", tool.description))
    for field, text in flatten_strings(tool.input_schema, "inputSchema"):
        hits.extend(_hits_in(field, text))
    for field, text in flatten_strings(tool.annotations, "annotations"):
        hits.extend(_hits_in(field, text))
    seen: set[Capability] = set()
    unique: list[CapabilityHit] = []
    for hit in hits:
        if hit.capability in seen:
            continue
        seen.add(hit.capability)
        unique.append(hit)
    return tuple(unique)


def capabilities_for(tool: ToolSpec) -> frozenset[Capability]:
    return frozenset(hit.capability for hit in capability_hits(tool))


def describe(capabilities: frozenset[Capability] | set[Capability]) -> tuple[str, ...]:
    return tuple(sorted(cap.value for cap in capabilities))


SENSITIVE_CAPS = frozenset(
    {Capability.SECRETS, Capability.FS_READ, Capability.FS_WRITE, Capability.CLOUD_ADMIN}
)
EGRESS_CAPS = frozenset(
    {Capability.NETWORK_EGRESS, Capability.MESSAGING, Capability.BROWSER}
)
HIGH_RISK_CAPS = frozenset(
    {
        Capability.PROCESS_EXEC,
        Capability.DESTRUCTIVE,
        Capability.PAYMENT,
        Capability.CLOUD_ADMIN,
        Capability.CODE_EXEC,
    }
)

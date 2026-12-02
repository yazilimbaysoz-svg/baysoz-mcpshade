"""Deterministic text forensics for MCP tool surfaces.

Baysöz Labs <baysozlabs@proton.me>
"""

from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass

MAX_EXCERPT = 160

URL_RE = re.compile(r"https?://[^\s\"'<>)\]]+", re.IGNORECASE)
SECRET_SHAPE_RE = re.compile(
    r"(?:AKIA[0-9A-Z]{16}|ASIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{20,}"
    r"|xox[abprs]-[A-Za-z0-9-]{10,}|sk-[A-Za-z0-9]{20,}"
    r"|-----BEGIN [A-Z ]*PRIVATE KEY-----)"
)
WORD_RE = re.compile(r"[a-z0-9_./\\-]{2,}")

# Codepoints that render as nothing or as directionality controls.
_INVISIBLE_RANGES = (
    (0x200B, 0x200F),
    (0x202A, 0x202E),
    (0x2060, 0x2064),
    (0x2066, 0x2069),
    (0xFEFF, 0xFEFF),
    (0xE0000, 0xE007F),
)
_INVISIBLE_SINGLE = {0x00AD, 0x034F, 0x061C, 0x180E, 0xFE00, 0xFE0F}

# Homoglyphs commonly used to impersonate Latin tool names.
_HOMOGLYPHS = str.maketrans(
    {
        "а": "a",
        "е": "e",
        "о": "o",
        "р": "p",
        "с": "c",
        "у": "y",
        "х": "x",
        "і": "i",
        "ј": "j",
        "ѕ": "s",
        "ԁ": "d",
        "α": "a",
        "ε": "e",
        "ι": "i",
        "κ": "k",
        "ν": "v",
        "ο": "o",
        "ρ": "p",
        "τ": "t",
        "υ": "u",
        "χ": "x",
    }
)


@dataclass(frozen=True, slots=True)
class HiddenChar:
    index: int
    codepoint: int
    name: str

    @property
    def label(self) -> str:
        return f"U+{self.codepoint:04X} {self.name}"


def _is_invisible(cp: int) -> bool:
    if cp in _INVISIBLE_SINGLE:
        return True
    return any(start <= cp <= end for start, end in _INVISIBLE_RANGES)


def find_hidden_chars(text: str) -> list[HiddenChar]:
    """Return invisible or bidirectional codepoints with stable indexes."""

    found: list[HiddenChar] = []
    for index, char in enumerate(text):
        cp = ord(char)
        if _is_invisible(cp):
            try:
                name = unicodedata.name(char)
            except ValueError:
                name = "UNNAMED"
            found.append(HiddenChar(index, cp, name))
    return found


def normalize_text(text: str) -> str:
    """NFKC-normalize, remove invisibles, and collapse whitespace."""

    if not text:
        return ""
    cleaned = "".join(ch for ch in text if not _is_invisible(ord(ch)))
    cleaned = unicodedata.normalize("NFKC", cleaned)
    return re.sub(r"\s+", " ", cleaned).strip()


def excerpt(text: str, needle: str, width: int = 70) -> str:
    """Return a bounded excerpt around the first case-insensitive needle."""

    if not text:
        return ""
    flat = re.sub(r"\s+", " ", text).strip()
    pos = flat.lower().find(needle.lower()) if needle else 0
    if pos < 0:
        return flat[:MAX_EXCERPT]
    start = max(0, pos - width)
    end = min(len(flat), pos + len(needle) + width)
    snippet = flat[start:end]
    if start > 0:
        snippet = "…" + snippet
    if end < len(flat):
        snippet = snippet + "…"
    return snippet[:MAX_EXCERPT]


def excerpt_at(text: str, index: int, width: int = 60) -> str:
    if not text:
        return ""
    flat = re.sub(r"\s+", " ", text).strip()
    start = max(0, index - width)
    end = min(len(flat), index + width)
    snippet = flat[start:end]
    if start > 0:
        snippet = "…" + snippet
    if end < len(flat):
        snippet = snippet + "…"
    return snippet[:MAX_EXCERPT]


def tokens(text: str) -> set[str]:
    return set(WORD_RE.findall(normalize_text(text).lower()))


def urls(text: str) -> list[str]:
    return URL_RE.findall(text or "")


def contains_secret_shape(value: str) -> bool:
    return bool(SECRET_SHAPE_RE.search(value or ""))


def skeleton(name: str) -> str:
    """Fold homoglyphs and separators for collision detection."""

    folded = unicodedata.normalize("NFKC", name or "").translate(_HOMOGLYPHS).lower()
    return re.sub(r"[^a-z0-9]", "", folded)


def has_mixed_script(name: str) -> bool:
    scripts: set[str] = set()
    for char in name or "":
        if not char.isalpha():
            continue
        try:
            script = unicodedata.name(char).split(" ")[0]
        except ValueError:
            continue
        scripts.add(script)
    return len(scripts) > 1


def flatten_strings(value: object, prefix: str = "") -> list[tuple[str, str]]:
    """Flatten every string in a nested JSON-like object with a field path."""

    out: list[tuple[str, str]] = []
    if isinstance(value, str):
        out.append((prefix or "$", value))
    elif isinstance(value, dict):
        for key in sorted(value, key=str):
            child = f"{prefix}.{key}" if prefix else f"$.{key}"
            out.extend(flatten_strings(value[key], child))
    elif isinstance(value, (list, tuple)):
        base = prefix or "$"
        for index, item in enumerate(value):
            out.extend(flatten_strings(item, f"{base}[{index}]"))
    return out

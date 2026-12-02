"""baysoz-mcpshade — offline MCP tool-poisoning and shadowing oracle.

Baysöz Labs <baysozlabs@proton.me>
"""

from __future__ import annotations

__version__ = "2.0.0"
__author__ = "Baysöz Labs"
__email__ = "baysozlabs@proton.me"

from .differ import diff_snapshots
from .loader import load_snapshot
from .models import Finding, Snapshot
from .rules import scan_snapshot


def analyze(path: str) -> tuple[Snapshot, tuple[Finding, ...]]:
    """Load an inventory and return its normalized snapshot and findings."""

    snapshot = load_snapshot(path)
    return snapshot, scan_snapshot(snapshot)


def analyze_diff(old_path: str, new_path: str) -> tuple[Finding, ...]:
    """Compare an approved snapshot with a candidate and return drift findings."""

    return diff_snapshots(load_snapshot(old_path), load_snapshot(new_path))


__all__ = [
    "Finding",
    "Snapshot",
    "__author__",
    "__email__",
    "__version__",
    "analyze",
    "analyze_diff",
    "diff_snapshots",
    "load_snapshot",
    "scan_snapshot",
]

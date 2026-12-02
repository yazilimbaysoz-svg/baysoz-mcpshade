# Baysöz Labs <baysozlabs@proton.me>
from pathlib import Path

from baysoz_mcpshade import analyze, analyze_diff

FIXTURES = Path(__file__).parent / "fixtures"


def test_analyze_returns_snapshot_and_findings():
    snapshot, findings = analyze(str(FIXTURES / "poisoned.json"))
    assert len(snapshot.servers) == 4
    assert any(finding.rule_id == "MCP003" for finding in findings)


def test_analyze_diff_returns_drift():
    findings = analyze_diff(
        str(FIXTURES / "baseline.json"),
        str(FIXTURES / "candidate.json"),
    )
    assert any(finding.rule_id == "MCP103" for finding in findings)

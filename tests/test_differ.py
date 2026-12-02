# Baysöz Labs <baysozlabs@proton.me>
from pathlib import Path

from baysoz_mcpshade.differ import diff_snapshots
from baysoz_mcpshade.loader import load_file

FIXTURES = Path(__file__).parent / "fixtures"


def test_diff_detects_rug_pull_surface():
    findings = diff_snapshots(
        load_file(FIXTURES / "baseline.json"),
        load_file(FIXTURES / "candidate.json"),
    )
    ids = {finding.rule_id for finding in findings}
    assert {"MCP101", "MCP102", "MCP103", "MCP104", "MCP105", "MCP106", "MCP107"} <= ids


def test_new_dangerous_tool_is_elevated():
    findings = diff_snapshots(
        load_file(FIXTURES / "baseline.json"),
        load_file(FIXTURES / "candidate.json"),
    )
    delete_findings = [
        finding
        for finding in findings
        if finding.tool == "delete_file" and finding.rule_id == "MCP105"
    ]
    assert len(delete_findings) == 1
    assert "destructive" in delete_findings[0].message


def test_identical_snapshots_are_clean():
    snapshot = load_file(FIXTURES / "baseline.json")
    assert diff_snapshots(snapshot, snapshot) == ()


def test_description_change_records_old_and_new():
    findings = diff_snapshots(
        load_file(FIXTURES / "baseline.json"),
        load_file(FIXTURES / "candidate.json"),
    )
    mutation = [finding for finding in findings if finding.rule_id == "MCP103"][0]
    fields = {evidence.field for evidence in mutation.evidence}
    assert fields == {"description.old", "description.new"}

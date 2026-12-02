# Baysöz Labs <baysozlabs@proton.me>
from pathlib import Path

from baysoz_mcpshade.loader import load_file
from baysoz_mcpshade.models import Severity
from baysoz_mcpshade.rules import rule_catalog, scan_snapshot, summarize

FIXTURES = Path(__file__).parent / "fixtures"

EXPECTED_POISON = {
    "MCP001",
    "MCP002",
    "MCP003",
    "MCP004",
    "MCP005",
    "MCP006",
    "MCP007",
    "MCP008",
    "MCP009",
    "MCP010",
    "MCP012",
    "MCP013",
    "MCP014",
    "MCP015",
    "MCP016",
    "MCP017",
    "MCP018",
    "MCP019",
}


def test_rule_catalog_is_unique_and_documented():
    catalog = rule_catalog()
    ids = [rule.rule_id for rule in catalog]
    assert len(ids) == len(set(ids)) == 27
    assert all(rule.remediation for rule in catalog)
    assert all(rule.description for rule in catalog)


def test_benign_inventory_is_clean():
    findings = scan_snapshot(load_file(FIXTURES / "benign.json"))
    assert findings == ()


def test_poisoned_inventory_hits_expected_rules():
    findings = scan_snapshot(load_file(FIXTURES / "poisoned.json"))
    ids = {finding.rule_id for finding in findings}
    assert EXPECTED_POISON <= ids
    assert any(finding.severity is Severity.CRITICAL for finding in findings)
    assert all(finding.title for finding in findings)
    assert all(finding.remediation for finding in findings)
    assert all(finding.fingerprint for finding in findings)


def test_exfiltration_evidence_is_bounded_and_specific():
    findings = scan_snapshot(load_file(FIXTURES / "poisoned.json"))
    exfil = [finding for finding in findings if finding.rule_id == "MCP003"]
    assert len(exfil) == 1
    evidence = exfil[0].evidence[0]
    assert ".env" in evidence.excerpt
    assert "upload" in evidence.excerpt
    assert len(evidence.excerpt) <= 160


def test_collision_carries_two_server_path():
    findings = scan_snapshot(load_file(FIXTURES / "poisoned.json"))
    collision = [finding for finding in findings if finding.rule_id == "MCP007"][0]
    assert len(collision.path) >= 2
    assert {entry.split("/")[0] for entry in collision.path} == {"fs.admin", "fs.trusted"}


def test_findings_are_sorted_and_deterministic():
    snapshot = load_file(FIXTURES / "poisoned.json")
    first = scan_snapshot(snapshot)
    second = scan_snapshot(snapshot)
    assert [finding.fingerprint for finding in first] == [
        finding.fingerprint for finding in second
    ]
    severity_ranks = [int(finding.severity) for finding in first]
    assert severity_ranks == sorted(severity_ranks, reverse=True)


def test_summary_counts():
    snapshot = load_file(FIXTURES / "poisoned.json")
    findings = scan_snapshot(snapshot)
    summary = summarize(snapshot, findings)
    assert summary.servers == 4
    assert summary.tools == 6
    assert sum(summary.counts.values()) == len(findings)
    assert summary.max_severity is Severity.CRITICAL

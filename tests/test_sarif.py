import json
from pathlib import Path

from baysoz_mcpshade.loader import load_file
from baysoz_mcpshade.rules import rule_catalog, scan_snapshot
from baysoz_mcpshade.sarif import build_sarif

FIXTURES = Path(__file__).parent / "fixtures"


def test_sarif_structure_and_stability():
    snapshot = load_file(FIXTURES / "poisoned.json")
    findings = scan_snapshot(snapshot)
    first = build_sarif(snapshot, findings)
    second = build_sarif(snapshot, findings)

    assert first["version"] == "2.1.0"
    assert first["$schema"].endswith("sarif-2.1.0.json")
    run = first["runs"][0]
    assert run["tool"]["driver"]["name"] == "baysoz-mcpshade"
    assert run["tool"]["driver"]["organization"] == "Baysöz Labs"
    assert len(run["tool"]["driver"]["rules"]) == len(rule_catalog())
    assert len(run["results"]) == len(findings)
    assert run["properties"]["attribution"].startswith("Baysöz Labs")
    assert json.dumps(first, sort_keys=True) == json.dumps(second, sort_keys=True)


def test_sarif_results_have_fingerprints_and_locations():
    snapshot = load_file(FIXTURES / "poisoned.json")
    findings = scan_snapshot(snapshot)
    sarif = build_sarif(snapshot, findings)
    rule_ids = {rule["id"] for rule in sarif["runs"][0]["tool"]["driver"]["rules"]}
    for result in sarif["runs"][0]["results"]:
        assert result["ruleId"] in rule_ids
        assert result["partialFingerprints"]["mcpshade/v1"]
        assert result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
        assert result["level"] in {"error", "warning", "note"}

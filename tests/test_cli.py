import json
from pathlib import Path

from click.testing import CliRunner

from baysoz_mcpshade.cli import main
from baysoz_mcpshade.rules import rule_catalog

FIXTURES = Path(__file__).parent / "fixtures"


def _run(*args: str):
    return CliRunner().invoke(main, list(args))


def test_version_attributes_baysoz_labs():
    result = _run("--version")
    assert result.exit_code == 0
    assert "2.0.0" in result.output
    assert "Baysöz Labs" in result.output
    assert "baysozlabs@proton.me" in result.output


def test_help_attributes_baysoz_labs():
    result = _run("--help")
    assert result.exit_code == 0
    assert "Baysöz Labs" in result.output
    assert "baysozlabs@proton.me" in result.output


def test_scan_benign_passes():
    result = _run("scan", str(FIXTURES / "benign.json"))
    assert result.exit_code == 0
    assert "PASS: no findings." in result.output


def test_scan_poisoned_fails_gate():
    result = _run("scan", str(FIXTURES / "poisoned.json"), "--fail-on", "critical")
    assert result.exit_code == 1
    assert "MCP003" in result.output
    assert "gate: fail-on=critical -> FAIL" in result.output


def test_scan_json_contains_attribution():
    result = _run("scan", str(FIXTURES / "poisoned.json"), "--format", "json")
    payload = json.loads(result.output)
    assert payload["tool"] == "baysoz-mcpshade"
    assert payload["attribution"]["email"] == "baysozlabs@proton.me"
    assert payload["summary"]["findings"] == len(payload["findings"]) > 0


def test_scan_sarif_is_valid_json():
    result = _run("scan", str(FIXTURES / "poisoned.json"), "--format", "sarif")
    payload = json.loads(result.output)
    assert payload["version"] == "2.1.0"
    assert payload["runs"][0]["results"]


def test_scan_output_file(tmp_path):
    target = tmp_path / "report.json"
    result = _run(
        "scan",
        str(FIXTURES / "benign.json"),
        "--format",
        "json",
        "--output",
        str(target),
    )
    assert result.exit_code == 0
    assert target.exists()
    assert json.loads(target.read_text(encoding="utf-8"))["summary"]["findings"] == 0


def test_diff_command():
    result = _run(
        "diff",
        str(FIXTURES / "baseline.json"),
        str(FIXTURES / "candidate.json"),
    )
    assert result.exit_code == 1
    assert "MCP103" in result.output


def test_rules_command_text_and_json():
    text = _run("rules")
    assert text.exit_code == 0
    assert "MCP001" in text.output
    assert "Baysöz Labs" in text.output
    payload = json.loads(_run("rules", "--format", "json").output)
    assert len(payload["rules"]) == len(rule_catalog())
    assert payload["attribution"]["email"] == "baysozlabs@proton.me"


def test_bad_path_is_reported():
    result = _run("scan", "does-not-exist.json")
    assert result.exit_code != 0
    assert "does not exist" in result.output

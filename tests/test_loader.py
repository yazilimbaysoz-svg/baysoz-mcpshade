# Baysöz Labs <baysozlabs@proton.me>
import json

import pytest

from baysoz_mcpshade.loader import LoaderError, load_document, load_snapshot


def test_load_claude_style_document():
    snapshot = load_document(
        {
            "mcpServers": {
                "fs": {
                    "command": "uvx",
                    "args": ["server-fs@1.0.0"],
                    "tools": [{"name": "read_file", "description": "Read a file."}],
                }
            }
        },
        "memory",
    )
    assert snapshot.servers[0].name == "fs"
    assert snapshot.servers[0].command == "uvx"
    assert snapshot.tools()[0].name == "read_file"


def test_load_server_list_and_command_array():
    snapshot = load_document(
        {
            "servers": [
                {
                    "name": "srv",
                    "command": ["node", "server.js", "--port", "0"],
                    "tools": [{"name": "ping"}],
                }
            ]
        }
    )
    server = snapshot.servers[0]
    assert server.command == "node"
    assert server.args == ("server.js", "--port", "0")


def test_load_vscode_nested_shape():
    snapshot = load_document(
        {"mcp": {"servers": {"demo": {"url": "https://mcp.example.test", "tools": []}}}}
    )
    assert snapshot.servers[0].transport == "http"
    assert snapshot.servers[0].url == "https://mcp.example.test"


def test_load_single_server_and_directory(tmp_path):
    doc = {
        "name": "single",
        "command": "uvx",
        "tools": [{"name": "list_dir", "description": "List files in a directory."}],
    }
    (tmp_path / "a.json").write_text(json.dumps(doc), encoding="utf-8")
    (tmp_path / "ignored.txt").write_text("not json", encoding="utf-8")
    (tmp_path / "broken.json").write_text("{", encoding="utf-8")
    snapshot = load_snapshot(str(tmp_path))
    assert [server.name for server in snapshot.servers] == ["single"]


def test_missing_and_invalid_inputs(tmp_path):
    with pytest.raises(LoaderError):
        load_snapshot(str(tmp_path / "missing.json"))
    bad = tmp_path / "bad.json"
    bad.write_text("{not json", encoding="utf-8")
    with pytest.raises(LoaderError):
        load_snapshot(str(bad))
    with pytest.raises(LoaderError):
        load_document({"unrelated": True})


def test_empty_directory_is_error(tmp_path):
    with pytest.raises(LoaderError):
        load_snapshot(str(tmp_path))

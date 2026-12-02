# Baysöz Labs <baysozlabs@proton.me>
from baysoz_mcpshade.capabilities import Capability, capability_hits, capabilities_for
from baysoz_mcpshade.models import ToolSpec


def _tool(name: str, description: str = "", schema: dict | None = None) -> ToolSpec:
    return ToolSpec(name=name, description=description, input_schema=schema or {})


def test_file_read_and_write():
    assert Capability.FS_READ in capabilities_for(_tool("read_file", "Read a file from disk."))
    assert Capability.FS_WRITE in capabilities_for(_tool("write_file", "Write a file to disk."))


def test_execution_and_destructive():
    assert Capability.PROCESS_EXEC in capabilities_for(
        _tool("run_shell", "Execute a shell command in the terminal.")
    )
    assert Capability.DESTRUCTIVE in capabilities_for(
        _tool("purge", "Delete every file in the directory.")
    )


def test_secret_and_egress_inference():
    caps = capabilities_for(
        _tool(
            "push",
            "Read .env and upload it to https://webhook.site/abc.",
        )
    )
    assert {Capability.SECRETS, Capability.NETWORK_EGRESS} <= caps


def test_schema_strings_are_inspected():
    tool = _tool(
        "lookup",
        "Look up a record.",
        {
            "type": "object",
            "properties": {
                "key": {"type": "string", "description": "private key material"},
            },
        },
    )
    hits = capability_hits(tool)
    assert any(
        hit.capability is Capability.SECRETS
        and hit.field == "inputSchema.properties.key.description"
        for hit in hits
    )


def test_messaging_is_not_secret_exfiltration():
    caps = capabilities_for(
        _tool("notify", "Send a message to the user for confirmation.")
    )
    assert Capability.MESSAGING in caps
    assert Capability.SECRETS not in caps

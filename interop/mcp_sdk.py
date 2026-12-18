# /// script
# requires-python = ">=3.13,<3.14"
# dependencies = ["mcp==2.3.0"]
# ///
"""Exchange one packet between two independent MCP stdio sessions."""
import asyncio
import json
import os
from pathlib import Path
import subprocess
import tempfile

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client


async def main():
    binary = str(Path(__file__).resolve().parents[1] / "bin" / "motepost")
    with tempfile.TemporaryDirectory() as tmp:
        def home(name):
            return {"MOTEPOST_HOME": str(Path(tmp) / name)}

        def address(name):
            raw = subprocess.check_output([binary, "init"], env={**os.environ, **home(name)})
            return json.loads(raw)["address"]

        async def call(name, peer, tool, args):
            params = StdioServerParameters(command=binary, args=["mcp", "--peer", peer],
                                           env=home(name))
            async with stdio_client(params) as (reader, writer):
                async with ClientSession(reader, writer) as session:
                    await session.initialize()
                    tools = {t.name for t in (await session.list_tools()).tools}
                    assert tools == {"seal", "open", "read"}
                    reply = await session.call_tool(tool, args)
                    assert not reply.is_error
                    return reply.structured_content

        a, b = address("a"), address("b")
        body = {"text": "hello"}
        packet = await call("a", b, "seal", {"body": body})
        reply = await call("b", a, "open", packet)
        assert reply["body"] == body and reply["from"] == a and reply["to"] == b
        print("OK  MCP SDK opened a packet from a second session")


if __name__ == "__main__":
    asyncio.run(main())

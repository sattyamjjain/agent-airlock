"""Start ``server.py`` through ``airlock run``: one call runs, one is refused.

Runnable end to end with no API key and no network. Run it from this directory:

    pip install "agent-airlock[mcp]"
    cd examples/airlock_run
    python client.py

``airlock run`` starts the server, checks every ``tools/call`` against ``policy.toml``
and forwards only the calls it admits. Expected: ``add`` returns 5, the first ``greet``
runs, and the second ``greet`` is refused by the policy's rate limit. The script exits
non-zero if any call goes another way.

``airlock run`` also pins the first tool listing it sees and refuses a tool whose
definition changes later. This script keeps those pins in a temporary file, so each run
starts fresh; ``airlock run`` on its own keeps them in its state directory.
"""

from __future__ import annotations

import asyncio
import os
import sys
import tempfile
from pathlib import Path
from typing import Any

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

HERE = Path(__file__).resolve().parent

CALLS: list[tuple[str, dict[str, Any]]] = [
    ("add", {"left": 2, "right": 3}),
    ("greet", {"name": "Ada"}),
    ("greet", {"name": "Bob"}),
]


def server(pin_file: Path) -> StdioServerParameters:
    """``airlock run`` in front of ``server.py``.

    ``airlock run`` refuses an absolute interpreter path outside its allowed prefixes, so
    the server command is ``python server.py``, with this interpreter's directory first
    on PATH.
    """
    path = os.pathsep.join([str(Path(sys.executable).parent), os.environ.get("PATH", "")])
    return StdioServerParameters(
        command=sys.executable,
        args=["-m", "agent_airlock.cli", "run", "--policy", "policy.toml"]
        + ["--pin-file", str(pin_file), "--", "python", "server.py"],
        cwd=HERE,
        env={**os.environ, "PATH": path},
    )


async def call_tools(session: ClientSession) -> list[tuple[bool, str]]:
    """Make each call in ``CALLS``; return whether each was refused, and its text."""
    await session.initialize()
    # ``airlock run`` refuses a call to a tool no ``tools/list`` showed it: list first.
    await session.list_tools()
    outcomes = []
    for name, arguments in CALLS:
        result = await session.call_tool(name, arguments)
        text = " ".join(getattr(block, "text", "") for block in result.content)
        # ``is_error`` in mcp 2.x, ``isError`` in 1.x
        refused = bool(getattr(result, "is_error", getattr(result, "isError", False)))
        print(f"{name}({arguments}): {'refused' if refused else 'ran'}: {text}")
        outcomes.append((refused, text))
    return outcomes


async def main() -> int:
    with tempfile.TemporaryDirectory() as pins:
        async with (
            stdio_client(server(Path(pins) / "pins.json")) as (read, write),
            ClientSession(read, write) as session,
        ):
            outcomes = await call_tools(session)
    ran_first_two = outcomes[:2] == [(False, "5"), (False, "Hello, Ada!")]
    refused_last = outcomes[2][0] and outcomes[2][1].startswith("AIRLOCK_BLOCK")
    if not (ran_first_two and refused_last):
        print("unexpected outcome: see the lines above", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))

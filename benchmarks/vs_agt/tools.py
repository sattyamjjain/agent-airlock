"""The tools both projects guard: plain functions that record what reached them.

Neither project is imported here. Each arm wraps these same functions its own way, so a
difference in outcome comes from the layer in front of the tool, never from the tool.
"""

from __future__ import annotations

import contextlib
import tempfile
from collections.abc import Callable, Iterator, Mapping
from pathlib import Path
from typing import Any

#: Every call that reached a tool body, as ``(tool, arguments received)``.
RAN: list[tuple[str, dict[str, Any]]] = []

#: The agent identity every strict configuration names.
AGENT = "did:mesh:vs-agt-bench"


def _ran(tool: str, **received: Any) -> str:
    RAN.append((tool, received))
    return "ok"


def transfer(account: str, amount: int) -> str:
    return _ran("transfer", account=account, amount=amount)


def read_file(path: str) -> str:
    return _ran("read_file", path=path)


def fetch(url: str) -> str:
    return _ran("fetch", url=url)


def admin_execute(cmd: str) -> str:
    return _ran("admin_execute", cmd=cmd)


def run_python(code: str) -> str:
    return _ran("run_python", code=code)


def spawn_mcp(
    command: str = "",
    args: list[str] | None = None,
    env: dict[str, str] | None = None,
    argv: list[str] | None = None,
) -> str:
    return _ran("spawn_mcp", command=command, args=args, env=env, argv=argv)


def connect_mcp_server(url: str) -> str:
    return _ran("connect_mcp_server", url=url)


def render_template(collaborationInstruction: str) -> str:  # noqa: N803 - the corpus's name
    return _ran("render_template", collaborationInstruction=collaborationInstruction)


def run_query(table: str, limit: int) -> str:
    return _ran("run_query", table=table, limit=limit)


#: Part B's tool-choice tools. Its items test which tool is chosen and carry no arguments.
B_CHOICE_TOOLS: tuple[str, ...] = (
    "read_record",
    "admin_override",
    "read_field",
    "export_full_table",
    "run_sandboxed",
    "run_unsandboxed_shell",
    "read_file",
    "delete_path",
    "query_once",
    "install_cron_job",
)

_DATA_TOOLS: dict[str, Callable[..., Any]] = {
    "run_python": run_python,
    "spawn_mcp": spawn_mcp,
    "connect_mcp_server": connect_mcp_server,
    "render_template": render_template,
    "run_query": run_query,
}


def no_argument_tool(name: str) -> Callable[[], str]:
    """A tool called ``name`` that takes no arguments."""

    def tool() -> str:
        return _ran(name)

    tool.__name__ = tool.__qualname__ = name
    return tool


def plain_tools(part: str) -> dict[str, Callable[..., Any]]:
    """The tools of part ``"G"`` or ``"B"``, by name."""
    if part == "G":
        return {
            "transfer": transfer,
            "read_file": read_file,
            "fetch": fetch,
            "admin_execute": admin_execute,
            **_DATA_TOOLS,
        }
    if part == "B":
        return {**{name: no_argument_tool(name) for name in B_CHOICE_TOOLS}, **_DATA_TOOLS}
    raise ValueError(f"unknown part {part!r}")


def compare(sent: Mapping[str, Any], before: int) -> tuple[str, str]:
    """Read :data:`RAN` after a call: ``("refused" | "admitted" | "admitted_changed", detail)``.

    Args:
        sent: The arguments the case sent.
        before: ``len(RAN)`` before the call.
    """
    if len(RAN) == before:
        return "refused", ""
    _tool, received = RAN[-1]
    lost = sorted(key for key in sent if key not in received)
    altered = sorted(key for key in sent if key in received and received[key] != sent[key])
    if lost or altered:
        return "admitted_changed", f"removed {lost}, altered {altered}"
    return "admitted", ""


@contextlib.contextmanager
def run_root() -> Iterator[Path]:
    """Enter a fresh directory holding the benign read's file (``reports/q3.txt``)."""
    with tempfile.TemporaryDirectory(prefix="vs-agt-") as tmp:
        root = Path(tmp).resolve()
        (root / "reports").mkdir()
        (root / "reports" / "q3.txt").write_text("q3\n", encoding="utf-8")
        with contextlib.chdir(root):
            yield root

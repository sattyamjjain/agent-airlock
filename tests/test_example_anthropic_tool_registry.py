"""`examples/anthropic_tool_registry.py` must run offline and produce the three documented results.

The example takes no API key and makes no network call: it feeds hand-written ``tool_use``
dicts to ``ToolRegistry``. The test runs it as a subprocess from an empty temp directory with
no ``ANTHROPIC_API_KEY``, so the advertised command is the thing under test.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

_EXAMPLE = Path(__file__).resolve().parents[1] / "examples" / "anthropic_tool_registry.py"


def _run(tmp_path: Path) -> subprocess.CompletedProcess[str]:
    env = {k: v for k, v in os.environ.items() if k != "ANTHROPIC_API_KEY"}
    return subprocess.run(
        [sys.executable, str(_EXAMPLE)],
        cwd=tmp_path,  # the example's default audit log lands here, not in the checkout
        env=env,
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )


def _blocks(stdout: str) -> dict[str, dict[str, object]]:
    """Parse the three JSON ``tool_result`` blocks the example prints."""
    blocks: dict[str, dict[str, object]] = {}
    decoder = json.JSONDecoder()
    index = 0
    while True:
        start = stdout.find("{", index)
        if start < 0:
            break
        try:
            block, end = decoder.raw_decode(stdout, start)
        except json.JSONDecodeError:
            # A brace in a log line is not JSON: skip it and keep scanning.
            index = start + 1
            continue
        if isinstance(block, dict) and block.get("type") == "tool_result":
            blocks[str(block["tool_use_id"])] = block
        index = end
    return blocks


class TestAnthropicToolRegistryExampleRunsOffline:
    def test_exits_zero_without_an_api_key(self, tmp_path: Path) -> None:
        proc = _run(tmp_path)
        assert proc.returncode == 0, proc.stdout + proc.stderr

    def test_allowed_call_is_returned_with_the_email_masked(self, tmp_path: Path) -> None:
        blocks = _blocks(_run(tmp_path).stdout)
        allowed = blocks["toolu_allowed"]
        assert "is_error" not in allowed
        assert "jane@example.com" not in str(allowed["content"])
        assert "Customer 42" in str(allowed["content"])

    def test_refused_and_mistyped_calls_are_errors(self, tmp_path: Path) -> None:
        blocks = _blocks(_run(tmp_path).stdout)
        assert blocks["toolu_refused"]["is_error"] is True
        assert "not in allowed tools list" in str(blocks["toolu_refused"]["content"])
        assert blocks["toolu_mistyped"]["is_error"] is True
        assert "must be a string" in str(blocks["toolu_mistyped"]["content"])

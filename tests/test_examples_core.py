"""Run the core examples in the test suite.

The examples are the first thing a new user runs, so a broken one is a
broken first impression. Each core example needs no network access or
API keys, so it can run end to end here in a subprocess: a non-zero
exit or empty output fails the test, with the captured streams in the
failure message.

Examples that need credentials or optional extras (for example
``e2b_sandbox.py``) are deliberately not listed.
"""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import pytest

_REPO_ROOT = Path(__file__).resolve().parents[1]
_EXAMPLES_DIR = _REPO_ROOT / "examples"

CORE_EXAMPLES = (
    "basic_usage.py",
    "policy_example.py",
    "async_tools.py",
    "streaming.py",
    "conversation_tracking.py",
    "workspace_pii.py",
    "error_hooks.py",
    "handle_capability.py",
)


@pytest.mark.parametrize("example_name", CORE_EXAMPLES)
def test_core_example_runs_cleanly(example_name: str) -> None:
    example_path = _EXAMPLES_DIR / example_name
    assert example_path.is_file(), f"core example is missing: {example_name}"

    # Force UTF-8 stdio so examples printing non-ASCII markers do not
    # fail on Windows consoles with a legacy code page.
    env = {**os.environ, "PYTHONIOENCODING": "utf-8"}
    result = subprocess.run(
        [sys.executable, str(example_path)],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        stdin=subprocess.DEVNULL,
        cwd=_REPO_ROOT,
        env=env,
        timeout=60,
        check=False,
    )

    assert result.returncode == 0, (
        f"{example_name} exited with status {result.returncode}\n"
        f"--- stdout ---\n{result.stdout}\n"
        f"--- stderr ---\n{result.stderr}"
    )
    assert result.stdout.strip(), f"{example_name} produced no output on stdout"

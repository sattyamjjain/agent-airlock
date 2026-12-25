"""``examples/basic_usage.py`` must run from any working directory.

Section 2 shows ghost argument stripping. It used to call the raw function
and read ``README.md`` from the current directory, so the example only worked
from the checkout root and never showed Airlock stripping anything. Running
the file as a subprocess from an empty directory proves both halves: no file
is read, and the decorated call with ``force=True`` still returns its result.
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

_EXAMPLE = Path(__file__).resolve().parents[1] / "examples" / "basic_usage.py"


def test_basic_usage_example_runs_from_another_directory(tmp_path: Path) -> None:
    proc = subprocess.run(
        [sys.executable, str(_EXAMPLE)],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "2. Ghost argument stripping" in proc.stdout
    assert "'result': 15" in proc.stdout
    assert "force was stripped before calculate ran" in proc.stdout
    assert "Examples complete!" in proc.stdout

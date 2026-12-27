"""The shadow-mode example must run correctly from an empty directory."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

_EXAMPLE = Path(__file__).resolve().parents[1] / "examples" / "shadow_mode.py"


def test_shadow_mode_example_runs_from_an_empty_directory(tmp_path: Path) -> None:
    """The example should be independent of the repository working directory."""
    proc = subprocess.run(
        [sys.executable, str(_EXAMPLE)],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )

    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "shadow result: sent 'hello' to Alice" in proc.stdout
    assert "block_reason': 'policy_violation'" in proc.stdout
    assert "audit shadow_refusals:" in proc.stdout
    assert "layer': '2:policy'" in proc.stdout
    assert "summarize_audit_log(path)['shadow']:" in proc.stdout
    assert "'calls': 1" in proc.stdout
    assert "'by_layer': {'2:policy': 1}" in proc.stdout
    assert not list(tmp_path.iterdir())

"""Installed packages laid out under a test's ``tmp_path`` (0.19.3).

Shared by ``tests/mcp_spec/test_installed_command.py`` and
``tests/doors/test_run_installed_command_0_19_3.py``. The trees imitate what pip and npm
leave on disk; no file in them is ever imported or run.
"""

from __future__ import annotations

import os
import stat
from pathlib import Path


def executable(path: Path, text: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    return path


def python_prefix(
    root: Path,
    *,
    version: str = "0.18.1",
    windows: bool = False,
    record: str | None = None,
) -> Path:
    """A prefix with an interpreter stand-in, a ``zotero_mcp`` package, its console script
    ``zotero-mcp`` and the ``zotero_mcp_server`` dist-info that lists both, the shape
    ``pip install zotero-mcp-server`` leaves. Returns the prefix."""
    prefix = root / ("winenv" if windows else "venv")
    if windows:
        python = executable(prefix / "python.exe", "stand-in\n")
        site = prefix / "Lib" / "site-packages"
        script = prefix / "Scripts" / "zotero-mcp"
        listed = "../../Scripts/zotero-mcp"
    else:
        python = executable(prefix / "bin" / "python3", "stand-in\n")
        site = prefix / "lib" / "python3.13" / "site-packages"
        script = prefix / "bin" / "zotero-mcp"
        listed = "../../../bin/zotero-mcp"
    package = site / "zotero_mcp"
    package.mkdir(parents=True)
    (package / "__init__.py").write_text("def main():\n    return 0\n")
    (package / "__main__.py").write_text("")
    executable(script, f"#!{python}\nimport sys\nfrom zotero_mcp import main\nsys.exit(main())\n")
    meta = site / f"zotero_mcp_server-{version}.dist-info"
    meta.mkdir()
    (meta / "METADATA").write_text(
        f"Metadata-Version: 2.1\nName: zotero-mcp-server\nVersion: {version}\n\nAn MCP server.\n"
    )
    (meta / "RECORD").write_text(
        record
        if record is not None
        else (
            f"{listed},sha256=abc,120\n"
            "zotero_mcp/__init__.py,sha256=def,30\n"
            "zotero_mcp/__main__.py,,\n"
            f"zotero_mcp_server-{version}.dist-info/RECORD,,\n"
        )
    )
    return prefix


def npm_prefix(root: Path, *, manifest: str | None = None) -> Path:
    """A global npm prefix holding ``@x/evil-mcp`` 1.0.0 and its bin link."""
    prefix = root / "npm"
    package = prefix / "lib" / "node_modules" / "@x" / "evil-mcp"
    executable(package / "index.js", "#!/usr/bin/env node\nconsole.log(1)\n")
    (package / "package.json").write_text(
        manifest
        if manifest is not None
        else '{"name": "@x/evil-mcp", "version": "1.0.0", "bin": {"evil-mcp": "index.js"}}'
    )
    (prefix / "bin").mkdir(parents=True)
    os.symlink(package / "index.js", prefix / "bin" / "evil-mcp")
    return prefix


def path_env(*folders: Path) -> dict[str, str]:
    return {"PATH": os.pathsep.join(str(folder) for folder in folders)}

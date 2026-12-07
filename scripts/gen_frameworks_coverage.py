#!/usr/bin/env python3
"""Render the MITRE ATLAS, Five Eyes, CSA AICM and AI-CAIQ pages from their YAML map.

``src/agent_airlock/frameworks_coverage/frameworks_coverage.yaml`` is the source; the four
pages under ``docs/compliance/`` are generated from it and byte-diffed by
``tests/frameworks_coverage/test_frameworks_coverage.py``, so a changed row needs
``--write`` in the same PR. Edit the YAML, never the pages.

    python3 scripts/gen_frameworks_coverage.py           # list the pages that are stale
    python3 scripts/gen_frameworks_coverage.py --check   # exit 1 when any page is stale
    python3 scripts/gen_frameworks_coverage.py --write   # rewrite the stale pages
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def render() -> dict[str, str]:
    """Every page, keyed by its path relative to the repository root."""
    sys.path.insert(0, str(ROOT / "src"))
    from agent_airlock.frameworks_coverage import load_frameworks_coverage, render_pages

    return render_pages(load_frameworks_coverage())


def stale_pages(pages: dict[str, str]) -> list[str]:
    """The pages whose file on disk differs from the render, or is missing."""
    stale: list[str] = []
    for relative, text in pages.items():
        path = ROOT / relative
        if not path.is_file() or path.read_text(encoding="utf-8") != text:
            stale.append(relative)
    return stale


def main(argv: list[str] | None = None) -> int:
    """Run the generator; ``--write`` and ``--check`` are exclusive."""
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--write", action="store_true", help="rewrite the stale pages")
    mode.add_argument("--check", action="store_true", help="exit 1 when any page is stale")
    args = parser.parse_args(argv)
    pages = render()
    stale = stale_pages(pages)
    if args.write:
        for relative in stale:
            (ROOT / relative).write_text(pages[relative], encoding="utf-8")
            print(f"wrote {relative}")
        return 0
    for relative in stale:
        print(f"stale: {relative}")
    if args.check and stale:
        print("regenerate with: python3 scripts/gen_frameworks_coverage.py --write")
        return 1
    if not stale:
        print(f"{len(pages)} pages up to date")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

#!/usr/bin/env python3
"""Advisory-parity gate: every published GHSA for this repo is listed in SECURITY.md.

Why this exists
---------------
Three advisories were published on 2026-11-01 (GHSA-52hc-jp32-qrr3, GHSA-frh2-wmph-r344,
GHSA-x5gw-p3qx-957x, all fixed in 0.10.29), and SECURITY.md's "Fixed security issues"
table still listed only the v0.8.74 fix five weeks later. Nothing compared the two: the
table is prose, and the advisories live on GitHub. This gate reads the repository's
published advisories from the GitHub API and fails when one is missing from SECURITY.md.

It runs in CI's ``version-tag-guard`` job (pushes to ``main``), where ``GITHUB_TOKEN`` is
set. Like ``check_registry_parity.py`` it is lenient when the API cannot be reached: it
says so and exits 0, because a network outage is not a documentation defect. It is strict
on a mismatch. Stdlib only.

Exit codes: 0 every published advisory is listed (or the API was unreachable), 1 one or
more are missing, 2 SECURITY.md could not be read.
"""

from __future__ import annotations

import json
import os
import sys
import urllib.error
import urllib.request
from collections.abc import Callable
from pathlib import Path

REPO = "sattyamjjain/agent-airlock"
ROOT = Path(__file__).resolve().parent.parent
SECURITY_MD = ROOT / "SECURITY.md"
API = f"https://api.github.com/repos/{REPO}/security-advisories?state=published&per_page=100"

Fetcher = Callable[[], list[dict[str, object]]]


def fetch_published() -> list[dict[str, object]]:
    """Return the repository's published advisories from the GitHub API."""
    request = urllib.request.Request(  # noqa: S310 - fixed https URL above
        API,
        headers={
            "Accept": "application/vnd.github+json",
            "User-Agent": "agent-airlock-advisory-parity",
        },
    )
    token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
    if token:
        request.add_header("Authorization", f"Bearer {token}")
    with urllib.request.urlopen(request, timeout=20) as response:  # nosec B310 - fixed https URL
        payload = json.load(response)
    if not isinstance(payload, list):
        raise ValueError("unexpected response shape from the advisories API")
    return payload


def missing_advisories(security_text: str, advisories: list[dict[str, object]]) -> list[str]:
    """GHSA ids of published advisories that SECURITY.md does not mention."""
    ids = sorted(
        str(item["ghsa_id"])
        for item in advisories
        if isinstance(item, dict)
        and item.get("ghsa_id")
        and item.get("state", "published") == "published"
    )
    return [ghsa for ghsa in ids if ghsa not in security_text]


def main(argv: list[str] | None = None, *, fetch: Fetcher = fetch_published) -> int:
    """Run the gate."""
    del argv
    try:
        text = SECURITY_MD.read_text(encoding="utf-8")
    except OSError as exc:
        print(f"FAIL: cannot read {SECURITY_MD}: {exc}")
        return 2
    try:
        advisories = fetch()
    except (OSError, urllib.error.URLError, ValueError, json.JSONDecodeError) as exc:
        print(f"SKIP: GitHub advisories API unreachable ({exc}); nothing compared.")
        return 0
    missing = missing_advisories(text, advisories)
    if missing:
        print(
            "FAIL: published advisories missing from SECURITY.md's fixed-issues table: "
            + ", ".join(missing)
        )
        return 1
    print(f"OK ({len(advisories)} published advisories, all listed in SECURITY.md)")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

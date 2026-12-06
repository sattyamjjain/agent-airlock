#!/usr/bin/env python3
"""Advisory-parity gate: every published GHSA for this repo is listed in SECURITY.md.

Why this exists
---------------
Three advisories were published on 2026-11-01 (GHSA-52hc-jp32-qrr3, GHSA-frh2-wmph-r344,
GHSA-x5gw-p3qx-957x, all fixed in 0.10.29), and SECURITY.md's "Fixed security issues"
table still listed only the v0.8.74 fix five weeks later. Nothing compared the two: the
table is prose, and the advisories live on GitHub. This gate reads the repository's
published advisories from the GitHub API, every page, and fails when one is missing from
SECURITY.md.

It runs in CI's ``version-tag-guard`` job (pushes to ``main``). It is lenient only when
GitHub cannot be reached at all (a connection error, a timeout, a 5xx): it says so and
exits 0, because an outage is not a documentation defect. Everything else fails: a 4xx
(retried once without the token, since published advisories are public), a response it
cannot read, an advisory without a ``ghsa_id``, and an empty list while SECURITY.md
already names GHSA ids, which would mean the gate is reading the wrong thing. Stdlib only.

Exit codes: 0 every published advisory is listed (or GitHub was unreachable), 1 one or
more are missing or the answer could not be trusted, 2 SECURITY.md could not be read.
"""

from __future__ import annotations

import json
import os
import re
import sys
import urllib.error
import urllib.request
from collections.abc import Callable
from pathlib import Path

REPO = "sattyamjjain/agent-airlock"
ROOT = Path(__file__).resolve().parent.parent
SECURITY_MD = ROOT / "SECURITY.md"
API = f"https://api.github.com/repos/{REPO}/security-advisories?state=published&per_page=100"
_API_PREFIX = "https://api.github.com/"
_GHSA = re.compile(
    r"GHSA-[23456789cfghjmpqrvwx]{4}-[23456789cfghjmpqrvwx]{4}-[23456789cfghjmpqrvwx]{4}"
)
_NEXT = re.compile(r'<([^>]+)>;\s*rel="next"')
_MAX_PAGES = 50

Fetcher = Callable[[], list[dict[str, object]]]


class Unreachable(Exception):
    """GitHub could not be reached (connection error, timeout or 5xx): nothing compared."""


class Untrusted(Exception):
    """GitHub answered, but not with something this gate can rely on."""


def _get(url: str, token: str | None) -> tuple[object, str | None]:
    request = urllib.request.Request(  # noqa: S310 - only api.github.com URLs reach here
        url,
        headers={
            "Accept": "application/vnd.github+json",
            "User-Agent": "agent-airlock-advisory-parity",
        },
    )
    if token:
        request.add_header("Authorization", f"Bearer {token}")
    with urllib.request.urlopen(request, timeout=20) as response:  # nosec B310 - fixed host
        return json.load(response), response.headers.get("Link")


def _get_page(url: str, token: str | None) -> tuple[object, str | None]:
    try:
        return _get(url, token)
    except urllib.error.HTTPError as exc:
        if exc.code >= 500:
            raise Unreachable(f"HTTP {exc.code}") from exc
        if token and exc.code in (401, 403, 404):
            # Published advisories are public: a token without the right permission should
            # not hide them, so ask again without it before failing.
            try:
                return _get(url, None)
            except urllib.error.HTTPError as retry:
                raise Untrusted(f"HTTP {retry.code} from the advisories API") from retry
        raise Untrusted(f"HTTP {exc.code} from the advisories API") from exc
    except (urllib.error.URLError, TimeoutError, ConnectionError) as exc:
        raise Unreachable(str(exc)) from exc
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise Untrusted(f"unreadable response: {exc}") from exc


def fetch_published() -> list[dict[str, object]]:
    """Every published advisory for the repository, following ``rel="next"`` pages."""
    token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
    advisories: list[dict[str, object]] = []
    url: str | None = API
    for _ in range(_MAX_PAGES):
        if url is None:
            return advisories
        payload, link = _get_page(url, token)
        if not isinstance(payload, list) or not all(isinstance(i, dict) for i in payload):
            raise Untrusted("the advisories API did not return a list of objects")
        advisories.extend(payload)
        match = _NEXT.search(link or "")
        url = match.group(1) if match else None
        if url is not None and not url.startswith(_API_PREFIX):
            raise Untrusted(f"pagination pointed outside the GitHub API: {url}")
    raise Untrusted(f"more than {_MAX_PAGES} pages of advisories")


def missing_advisories(security_text: str, advisories: list[dict[str, object]]) -> list[str]:
    """GHSA ids of published advisories that SECURITY.md does not mention.

    Raises:
        Untrusted: an advisory has no ``ghsa_id``, or none is published while SECURITY.md
            already names GHSA ids.
    """
    ids: list[str] = []
    for item in advisories:
        ghsa = item.get("ghsa_id")
        if not isinstance(ghsa, str) or not _GHSA.fullmatch(ghsa):
            raise Untrusted(f"an advisory has no readable ghsa_id: {sorted(item)[:8]}")
        if item.get("state", "published") == "published":
            ids.append(ghsa)
    if not ids and _GHSA.search(security_text):
        raise Untrusted("GitHub lists no published advisory, yet SECURITY.md names GHSA ids")
    return [ghsa for ghsa in sorted(set(ids)) if ghsa not in security_text]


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
        missing = missing_advisories(text, advisories)
    except Unreachable as exc:
        print(f"SKIP: GitHub unreachable ({exc}); nothing compared.")
        return 0
    except Untrusted as exc:
        print(f"FAIL: cannot trust the advisories answer: {exc}")
        return 1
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

#!/usr/bin/env python3
"""Keep vex/ in step with SECURITY.md's table of fixed advisories (0.18.0).

Why this exists
---------------
SECURITY.md's "Fixed security issues" table is the project's record of its published
GitHub security advisories (``scripts/check_security_advisories.py`` holds it to GitHub's
list). A VEX consumer cannot read a Markdown table, so ``vex/`` carries one OpenVEX
document per advisory in that table: a ``fixed`` statement naming the release that fixed
it. This script writes those documents from the table and fails when they drift apart, so
an advisory added to SECURITY.md without its VEX document, or a fixed version changed in
one place only, fails the test suite (``tests/test_trust_files_0_18_0.py``).

What it writes
--------------
``vex/<GHSA id>.openvex.json`` for each table row that names a GHSA advisory. The
vulnerability is named by the GHSA id exactly as SECURITY.md writes it (no CVE id is added:
none is listed there), the product is the PyPI package URL of the fixed release, and the
status is ``fixed``. Rows without a GHSA id (an issue fixed before advisories were
published) get no document.

OpenVEX v0.2.0 (https://github.com/openvex/spec/blob/v0.2.0/OPENVEX-SPEC.md) asks for a
``timestamp`` (when the document was issued) and a ``version`` that is incremented whenever
any content changes. Neither can be read from SECURITY.md, so ``--write`` keeps both from
the existing document while its content is unchanged, bumps ``version`` and sets
``last_updated`` when the content changes, and stamps a new document with the current UTC
time and version 1. ``--check`` compares content and formatting, never the timestamps.

Usage::

    python3 scripts/gen_vex.py            # list what is stale (exit 1 when anything is)
    python3 scripts/gen_vex.py --check    # the same, for CI
    python3 scripts/gen_vex.py --write    # rewrite vex/ from SECURITY.md

A document in ``vex/`` whose advisory is no longer in the table is reported, never deleted:
removing a published VEX statement is a decision, so it is done by hand.

Stdlib only.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
SECURITY_MD = ROOT / "SECURITY.md"
VEX_DIR = ROOT / "vex"
REPO_URL = "https://github.com/sattyamjjain/agent-airlock"
RAW_URL = "https://raw.githubusercontent.com/sattyamjjain/agent-airlock/main"
PACKAGE = "agent-airlock"

#: The OpenVEX v0.2.0 context locator, as go-vex's ``ContextLocator()`` builds it.
CONTEXT = "https://openvex.dev/ns/v0.2.0"
AUTHOR = f"agent-airlock maintainers ({REPO_URL}/blob/main/MAINTAINERS.md)"
ROLE = "Project maintainer"
TOOLING = "scripts/gen_vex.py, from the fixed-advisory table in SECURITY.md"
SUFFIX = ".openvex.json"

#: Fields --write manages itself; --check ignores their values.
_ISSUANCE = ("timestamp", "last_updated", "version")

_ALPHABET = "[23456789cfghjmpqrvwx]"
_GHSA = rf"GHSA-{_ALPHABET}{{4}}-{_ALPHABET}{{4}}-{_ALPHABET}{{4}}"
_SECTION = re.compile(r"^### Fixed security issues\s*$(?P<body>.*?)(?=^#{1,3} )", re.M | re.S)
_ROW = re.compile(
    r"^\|\s*v(?P<version>\d+\.\d+\.\d+)\s*\|\s*"
    rf"\[(?P<ghsa>{_GHSA})\]\((?P<url>[^)\s]+)\):\s*(?P<summary>.+?)\s*\|\s*$"
)
_SEVERITY = re.compile(r"^(?P<text>.*?)\s*(?P<severity>Low|Medium|High|Critical)\.?$")


@dataclass(frozen=True)
class Advisory:
    """One row of SECURITY.md's fixed-advisory table that names a GHSA advisory."""

    ghsa: str
    url: str
    fixed_in: str
    description: str
    severity: str | None


def parse_advisories(security_text: str) -> list[Advisory]:
    """The GHSA rows of the "Fixed security issues" table, in table order.

    Raises:
        ValueError: the section is missing, a row's link does not point at its own advisory
            on this repository, or one GHSA id appears twice.
    """
    section = _SECTION.search(security_text + "\n# end\n")
    if section is None:
        raise ValueError("SECURITY.md has no '### Fixed security issues' section")
    advisories: list[Advisory] = []
    for line in section.group("body").splitlines():
        if not re.search(_GHSA, line):
            # 0.18.0 review: a GHSA id outside GitHub's alphabet was skipped with no VEX
            # file and no error; a row that names "GHSA-" at all must be one we can read.
            if re.search(r"GHSA-", line, re.I):
                raise ValueError(f"cannot read the GHSA id in this row: {line.strip()!r}")
            continue
        row = _ROW.match(line.strip())
        if row is None:
            raise ValueError(f"cannot read this advisory row of SECURITY.md: {line.strip()!r}")
        ghsa, url = row.group("ghsa"), row.group("url")
        if url != f"{REPO_URL}/security/advisories/{ghsa}":
            raise ValueError(f"{ghsa} links to {url}, not to its advisory on {REPO_URL}")
        summary = row.group("summary").replace("`", "")
        severity = _SEVERITY.match(summary)
        advisories.append(
            Advisory(
                ghsa=ghsa,
                url=url,
                fixed_in=row.group("version"),
                description=severity.group("text") if severity else summary,
                severity=severity.group("severity").lower() if severity else None,
            )
        )
    ids = [a.ghsa for a in advisories]
    duplicates = sorted({i for i in ids if ids.count(i) > 1})
    if duplicates:
        raise ValueError(f"SECURITY.md lists these advisories twice: {duplicates}")
    return advisories


def purl(version: str) -> str:
    """The package URL of one agent-airlock release on PyPI."""
    return f"pkg:pypi/{PACKAGE}@{version}"


def content(advisory: Advisory) -> dict[str, Any]:
    """The document for ``advisory`` without its issuance fields (timestamp, version)."""
    severity = f" (severity {advisory.severity})" if advisory.severity else ""
    product = purl(advisory.fixed_in)
    return {
        "@context": CONTEXT,
        "@id": f"{RAW_URL}/vex/{advisory.ghsa}{SUFFIX}",
        "author": AUTHOR,
        "role": ROLE,
        "tooling": TOOLING,
        "statements": [
            {
                "vulnerability": {
                    "@id": advisory.url,
                    "name": advisory.ghsa,
                    "description": advisory.description,
                },
                "products": [{"@id": product, "identifiers": {"purl": product}}],
                "status": "fixed",
                "status_notes": (
                    f"SECURITY.md lists {advisory.ghsa}{severity} as fixed in "
                    f"v{advisory.fixed_in}. Upgrade to the newest release on a supported "
                    "minor line (SECURITY.md, Supported Versions)."
                ),
            }
        ],
    }


def _ordered(document: dict[str, Any]) -> dict[str, Any]:
    """Document fields in the order the OpenVEX spec's field table lists them."""
    order = ("@context", "@id", "author", "role", "timestamp", "last_updated", "version")
    head = {key: document[key] for key in order if key in document}
    return {**head, **{k: v for k, v in document.items() if k not in head}}


def serialize(document: dict[str, Any]) -> str:
    """The exact bytes a document is written as: two-space JSON and a final newline."""
    return json.dumps(_ordered(document), indent=2, ensure_ascii=False) + "\n"


def _stamp(now: datetime) -> str:
    return now.astimezone(UTC).replace(microsecond=0).strftime("%Y-%m-%dT%H:%M:%SZ")


def _without_issuance(document: dict[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in document.items() if k not in _ISSUANCE}


def render(advisory: Advisory, existing: dict[str, Any] | None, now: datetime) -> str:
    """The document text for ``advisory``, keeping ``existing``'s issuance when it can."""
    body = content(advisory)
    if existing is None:
        return serialize({**body, "timestamp": _stamp(now), "version": 1})
    if _without_issuance(existing) == body:
        return serialize(existing)
    version = existing.get("version")
    return serialize(
        {
            **body,
            "timestamp": existing.get("timestamp") or _stamp(now),
            "last_updated": _stamp(now),
            "version": (version + 1) if isinstance(version, int) else 1,
        }
    )


def _read(path: Path) -> dict[str, Any] | None:
    try:
        loaded = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return loaded if isinstance(loaded, dict) else None


def problems(security_text: str, vex_dir: Path) -> list[str]:
    """Every way ``vex_dir`` differs from the table; empty when they agree."""
    found: list[str] = []
    wanted = {a.ghsa: a for a in parse_advisories(security_text)}
    for ghsa, advisory in wanted.items():
        path = vex_dir / f"{ghsa}{SUFFIX}"
        if not path.is_file():
            found.append(f"missing: {path.name}")
            continue
        existing = _read(path)
        if existing is None:
            found.append(f"not a JSON object: {path.name}")
        elif _without_issuance(existing) != content(advisory):
            found.append(f"stale: {path.name} does not match SECURITY.md")
        elif path.read_text(encoding="utf-8") != serialize(existing):
            found.append(f"formatting: {path.name} is not in the generator's format")
        elif not isinstance(existing.get("version"), int) or not existing.get("timestamp"):
            found.append(f"no timestamp or integer version: {path.name}")
    for path in sorted(vex_dir.glob(f"*{SUFFIX}")):
        if path.name.removesuffix(SUFFIX) not in wanted:
            found.append(f"orphan: {path.name} names no advisory in SECURITY.md")
    return found


def write(security_text: str, vex_dir: Path, now: datetime) -> list[str]:
    """Write every document the table asks for; return the names that changed."""
    vex_dir.mkdir(parents=True, exist_ok=True)
    changed: list[str] = []
    for advisory in parse_advisories(security_text):
        path = vex_dir / f"{advisory.ghsa}{SUFFIX}"
        old = path.read_text(encoding="utf-8") if path.is_file() else None
        new = render(advisory, _read(path) if old is not None else None, now)
        if new != old:
            path.write_text(new, encoding="utf-8")
            changed.append(path.name)
    return changed


def main(argv: list[str] | None = None) -> int:
    """Run the generator. Exit 0 when vex/ matches SECURITY.md (or was rewritten)."""
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--check", action="store_true", help="fail when vex/ is stale")
    mode.add_argument("--write", action="store_true", help="rewrite vex/ from SECURITY.md")
    args = parser.parse_args(argv)
    text = SECURITY_MD.read_text(encoding="utf-8")
    if args.write:
        changed = write(text, VEX_DIR, datetime.now(tz=UTC))
        print("wrote: " + ", ".join(changed) if changed else "vex/ already matches SECURITY.md")
        leftover = problems(text, VEX_DIR)
        for line in leftover:
            print(line)
        return 1 if leftover else 0
    found = problems(text, VEX_DIR)
    for line in found:
        print(line)
    if found:
        print("Run: python3 scripts/gen_vex.py --write")
        return 1
    print(f"OK: vex/ matches SECURITY.md ({len(parse_advisories(text))} advisories)")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

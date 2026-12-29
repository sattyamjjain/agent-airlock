#!/usr/bin/env python3
"""Fill in the release SBOM: who wrote it, who supplied each component, and its hash.

``cyclonedx-py environment`` lists the installed packages but gives no component hash and no
supplier, and it lists the ``pip`` that made the environment. ``publish.yml`` runs this on its
output, with the report pip wrote when it installed the wheel::

    pip install --report pip-report.json dist/*.whl
    python3 scripts/complete_sbom.py sbom.cdx.json pip-report.json

A component's hash is the SHA-256 pip recorded for the file it installed. A component from an
index is supplied by that index; the wheel itself is supplied by the project. Any other
mismatch between the two files stops the job, so a component is never listed without a hash.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

PROJECT = "agent-airlock"
AUTHOR = "Sattyam Jain"
#: The environment's installer, which the wheel does not depend on.
INSTALLER = "pip"
_INDEX_HOSTS = frozenset({"files.pythonhosted.org", "pypi.org"})
_INDEX = {"name": "Python Package Index (PyPI)", "url": ["https://pypi.org/"]}
_OWN = {"name": AUTHOR, "url": ["https://github.com/sattyamjjain/agent-airlock"]}
SCOPE = (
    "The core install: the wheel and the packages it depends on. "
    "Packages that only an optional extra installs are not listed."
)


class SbomError(ValueError):
    """The SBOM and pip's report do not describe the same install."""


def _key(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def _installed(report: dict[str, Any]) -> dict[tuple[str, str], tuple[str, str]]:
    """``(name, version)`` to ``(sha256, download URL)`` for each package pip installed."""
    found: dict[tuple[str, str], tuple[str, str]] = {}
    for item in report["install"]:
        meta, download = item["metadata"], item["download_info"]
        digest = download.get("archive_info", {}).get("hashes", {}).get("sha256", "")
        if not re.fullmatch(r"[0-9a-f]{64}", digest):
            raise SbomError(f"pip recorded no SHA-256 for {meta['name']} {meta['version']}")
        found[(_key(meta["name"]), meta["version"])] = (digest, download["url"])
    return found


def complete(sbom: dict[str, Any], report: dict[str, Any]) -> dict[str, Any]:
    """Return ``sbom`` with authors, suppliers, hashes and scope, and without the installer."""
    installed = _installed(report)
    components, dropped, listed = [], set(), set()
    for component in sbom["components"]:
        key = (_key(component["name"]), component["version"])
        if key not in installed:
            if key[0] != INSTALLER:
                raise SbomError(f"{key[0]} {key[1]} is in the SBOM but pip did not install it")
            dropped.add(component["bom-ref"])
            continue
        listed.add(key)
        digest, url = installed[key]
        own = key[0] == PROJECT
        if not own and urlsplit(url).hostname not in _INDEX_HOSTS:
            raise SbomError(f"{key[0]} {key[1]} did not come from PyPI")
        filled = {
            **component,
            "supplier": _OWN if own else _INDEX,
            "hashes": [{"alg": "SHA-256", "content": digest}],
        }
        filled.setdefault("purl", f"pkg:pypi/{key[0]}@{key[1]}")
        components.append(filled)
    if missing := sorted(set(installed) - listed):
        raise SbomError(f"installed but not in the SBOM: {missing}")
    metadata = {
        **sbom["metadata"],
        "authors": [{"name": AUTHOR}],
        "supplier": _OWN,
        "properties": [
            *sbom["metadata"].get("properties", []),
            {"name": f"{PROJECT}:scope", "value": SCOPE},
        ],
    }
    dependencies = [
        {**entry, "dependsOn": [ref for ref in entry["dependsOn"] if ref not in dropped]}
        if "dependsOn" in entry
        else entry
        for entry in sbom.get("dependencies", [])
        if entry["ref"] not in dropped
    ]
    return {**sbom, "metadata": metadata, "components": components, "dependencies": dependencies}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    parser.add_argument("sbom", type=Path, help="the CycloneDX JSON to complete in place")
    parser.add_argument("report", type=Path, help="the file `pip install --report` wrote")
    args = parser.parse_args(argv)
    sbom = json.loads(args.sbom.read_text(encoding="utf-8"))
    report = json.loads(args.report.read_text(encoding="utf-8"))
    try:
        done = complete(sbom, report)
    except SbomError as exc:
        print(f"complete_sbom: {exc}", file=sys.stderr)
        return 1
    args.sbom.write_text(json.dumps(done, indent=2) + "\n", encoding="utf-8")
    print(f"complete_sbom: {len(done['components'])} components, each with a hash and supplier")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

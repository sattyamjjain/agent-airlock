"""``airlock scan-skills``: static checks on Agent Skills before an agent loads them (0.17.0).

Reads every ``SKILL.md`` at or under a path, its frontmatter, its body and the files bundled
beside it, and grades each skill (``agent_airlock.scan.skills``). Nothing is executed.

Exit codes: 0 every skill passed, 1 warnings only, 2 a skill failed (a script or an
executable the scan could not read fails it), the path could not be read, or it holds more
skills than ``--max-skills``.
"""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="airlock scan-skills",
        description="Check Agent Skills (SKILL.md bundles) for hidden instructions, risky "
        "scripts and broad pre-approved tools.",
    )
    parser.add_argument("path", help="a SKILL.md, a skill directory, or a tree of skills")
    parser.add_argument("--output", choices=("text", "json", "sarif"), default="text")
    parser.add_argument(
        "--max-skills",
        type=int,
        default=2000,
        help="refuse to grade a tree holding more skills than this (default 2000)",
    )
    return parser


def _print_text(report: object, skills: list[object]) -> None:
    from ..scan.contract import ScanReport

    assert isinstance(report, ScanReport)  # nosec B101 - narrowing for mypy only
    for result in report.results:
        print(f"{result.grade.value.upper():<5} {result.tool_name}")
        for violation in result.violations:
            print(f"    {violation.code} {violation.grade.value}: {violation.message}")
    for skill in skills:
        for warning in getattr(skill, "warnings", []):
            print(f"  note: {getattr(skill, 'name', '?')}: {warning}")
    worst = {0: "PASSED", 1: "WARNINGS", 2: "FAILED"}[report.exit_code]
    print(f"{len(report.results)} skill(s) scanned: {worst}")


def main(argv: Sequence[str] | None = None) -> int:
    args = _parser().parse_args(argv)

    from .. import __version__
    from ..scan.sarif import to_sarif
    from ..scan.skills import TooManySkills, load_skills, scan_skills, skills_report_json
    from .scan_tools import _quiet_stdout_logging

    _quiet_stdout_logging()
    try:
        skills = load_skills(args.path, limit=args.max_skills)
    except (FileNotFoundError, TooManySkills) as exc:
        print(f"airlock scan-skills: {exc}", file=sys.stderr)
        return 2
    if not skills:
        print(f"airlock scan-skills: no SKILL.md found under {args.path}", file=sys.stderr)
        return 2
    report = scan_skills(skills)
    if args.output == "json":
        print(json.dumps(skills_report_json(report, list(skills)), indent=2))
    elif args.output == "sarif":
        sources = [str(s.root / "SKILL.md") for s in skills]
        sarif = to_sarif(report, version=__version__, sources=sources, result_uris=sources)
        print(json.dumps(sarif, indent=2))
    else:
        _print_text(report, list(skills))
    return report.exit_code


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())

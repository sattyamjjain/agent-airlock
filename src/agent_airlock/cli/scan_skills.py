"""``airlock scan-skills``: static checks on Agent Skills before an agent loads them (0.17.0).

Reads every ``SKILL.md`` at or under a path, its frontmatter, its body and the files bundled
beside it, and grades each skill (``agent_airlock.scan.skills``). Nothing is executed.

Exit codes: 0 every skill passed, 1 warnings only, 2 a skill failed (a script or an
executable the scan could not read fails it, and so does an error while grading it), the
path could not be read, it holds more skills than ``--max-skills`` (a second path to a skill
counts), the scan read or looked up more than its budget (1.3.11, second review:
``MAX_SCAN_BYTES``, ``MAX_SCAN_PATHS``), or an error stopped the
scan (1.3.11: each error's traceback and one line naming what was being read go to stderr;
until then the traceback exited 1, the warnings code). A character stdout's encoding lacks
is printed as a backslash escape (1.3.11).
"""

from __future__ import annotations

import argparse
import json
import sys
import traceback
from collections.abc import Callable, Sequence
from typing import Any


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
        for alias in getattr(skill, "aliases", []):  # 1.3.11, second review
            print(
                f"  note: {getattr(skill, 'name', '?')}: also at {alias}, the same folder as "
                f"{getattr(skill, 'root', '?')}, graded once"
            )
    worst = {0: "PASSED", 1: "WARNINGS", 2: "FAILED"}[report.exit_code]
    print(f"{len(report.results)} skill(s) scanned: {worst}")


def _stopped(subject: str, exc: Exception) -> int:
    """Exit 2 for an error that stopped the scan (1.3.11), never 0 or 1, which say every
    skill was graded: the traceback, then one line naming what was being read, on stderr."""
    traceback.print_exception(exc, file=sys.stderr)
    line = f"airlock scan-skills: could not {subject}: {type(exc).__name__}: {exc}"
    print(" ".join(line.splitlines()), file=sys.stderr)
    return 2


def main(argv: Sequence[str] | None = None) -> int:
    args = _parser().parse_args(argv)

    from .. import __version__
    from ..scan.sarif import to_sarif
    from ..scan.skills import (
        FolderNotListed,
        ScanBudgetSpent,
        TooManySkills,
        _graded,
        _report,
        _scan_budget,
        load_skills,
        skills_report_json,
    )
    from .scan_tools import _quiet_stdout_logging

    _quiet_stdout_logging()
    errors: list[tuple[Any, Exception]] = []
    with _scan_budget():  # one budget for the search and every skill
        try:
            skills = load_skills(args.path, limit=args.max_skills)
            if not skills:
                print(f"airlock scan-skills: no SKILL.md found under {args.path}", file=sys.stderr)
                return 2
            report = _report([_graded(skill, errors) for skill in skills])  # an error fails it
        except (FileNotFoundError, TooManySkills, FolderNotListed, ScanBudgetSpent) as exc:
            print(f"airlock scan-skills: {exc}", file=sys.stderr)
            return 2
        except Exception as exc:  # any other error exits 2, never 0 or 1
            return _stopped(f"scan {args.path}", exc)
    for skill, error in errors:
        _stopped(f"scan skill {skill.name!r} at {skill.root}", error)
    restore = _escape_unencodable(sys.stdout)
    try:  # printing is guarded too: a report that cannot be printed exits 2, never 1
        if args.output == "json":
            print(json.dumps(skills_report_json(report, list(skills)), indent=2))
        elif args.output == "sarif":
            sources = [str(s.root / s.manifest) for s in skills]
            sarif = to_sarif(report, version=__version__, sources=sources, result_uris=sources)
            print(json.dumps(sarif, indent=2))
        else:
            _print_text(report, list(skills))
    except Exception as exc:
        return _stopped("print the report", exc)
    finally:
        restore()
    return report.exit_code


def _escape_unencodable(stream: object) -> Callable[[], None]:
    """Make ``stream`` write a character its encoding lacks as a backslash escape (1.3.11),
    and return what puts its old setting back: a skill or file name a cp1252 terminal cannot
    show raised while the report was printed, and the command exited 1 for a FAIL."""
    reconfigure = getattr(stream, "reconfigure", None)
    previous = getattr(stream, "errors", None)
    if not callable(reconfigure) or not isinstance(previous, str):
        return lambda: None
    reconfigure(errors="backslashreplace")
    return lambda: reconfigure(errors=previous)


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())

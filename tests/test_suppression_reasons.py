"""Every ``# noqa`` and ``# nosec`` in the Python trees says why.

A suppression switches a lint or security check off for one line, and a bare one leaves the
next reader to guess whether the finding was wrong or merely inconvenient. The repository's
form puts the reason after the codes: ``# noqa: E402 - after the importorskip`` and
``# nosec B101 - narrowing for mypy``. ruff 0.17 reads the codes and stops at the reason;
bandit 1.9 reads every word up to the next ``#`` as a test id or name and ignores the ones it
does not know, so a reason must not name a test id the codes do not (``B310``): that widens
the suppression to the test, or narrows a blanket ``# nosec`` to it.

The scan reads comment tokens only, so the text of a string or docstring is never a
suppression. A ``# noqa`` directly followed by a ``# nosec`` on the same line (ruff's
``S`` twin of a bandit test) shares the ``# nosec``'s reason. A ``# noqa`` for a rule ruff
selects that no longer fires there (``ruff check --extend-select RUF100`` calls it "unused"),
or a ``# nosec`` that ``bandit --ignore-nosec`` finds nothing under, is removed rather than
given a reason. A ``# noqa`` naming a rule ruff does not select (``BLE001``, ``S603``) is a
marker of intent and stays, with its reason.
"""

from __future__ import annotations

import io
import re
import tokenize
from dataclasses import dataclass
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
TREES = ("src", "tests", "scripts", "benchmarks", "examples", "fuzz")
_DIRECTIVE = re.compile(r"\s*(?P<kind>noqa|nosec)\b(?P<after>.*)", re.IGNORECASE | re.DOTALL)
_NOQA_CODES = re.compile(r"\s*:?\s*(?:[A-Z]+[0-9]+(?:\s*,\s*|\s+|(?=\W)|$))*")
_NOSEC_CODES = re.compile(r"\s*:?\s*(?:B\d{3}(?:\s*,\s*|\s+|(?=\W)|$))*", re.IGNORECASE)
_SEPARATORS = " \t-\u2014\u2013:"
_WORD = re.compile(r"[A-Za-z]{2,}")
_TEST_ID = re.compile(r"\bB\d+\b", re.IGNORECASE)


@dataclass(frozen=True)
class Finding:
    """A suppression without a usable reason."""

    path: str
    line: int
    comment: str
    problem: str

    def __str__(self) -> str:
        return f"{self.path}:{self.line}: {self.problem}: {self.comment.strip()}"


def _split(kind: str, after: str) -> tuple[str, str]:
    """The code list after a directive and the reason that follows it."""
    codes = (_NOQA_CODES if kind == "noqa" else _NOSEC_CODES).match(after)
    end = codes.end() if codes else 0
    return after[:end], after[end:].strip(_SEPARATORS).strip()


def check_comment(comment: str) -> list[str]:
    """The problems with the suppressions in one comment token (empty when it has none)."""
    segments = comment.split("#")[1:]
    problems: list[str] = []
    for index, segment in enumerate(segments):
        match = _DIRECTIVE.match(segment)
        if match is None:
            continue
        kind = match.group("kind").lower()
        codes, reason = _split(kind, match.group("after"))
        named = {code.upper() for code in _TEST_ID.findall(codes)}
        if kind == "nosec" and {code.upper() for code in _TEST_ID.findall(reason)} - named:
            problems.append("a nosec reason names a test id its codes do not")
        if _WORD.search(reason):
            continue
        if kind == "noqa" and index + 1 < len(segments):
            twin = _DIRECTIVE.match(segments[index + 1])
            if twin and twin.group("kind").lower() == "nosec":
                if _WORD.search(_split("nosec", twin.group("after"))[1]):
                    continue
        problems.append(f"bare {kind}: add ' - <why>' after the codes, or remove it if dead")
    return problems


def check_source(source: str, path: str) -> list[Finding]:
    """Every suppression problem in one Python source text."""
    findings: list[Finding] = []
    for token in tokenize.generate_tokens(io.StringIO(source).readline):
        if token.type != tokenize.COMMENT:
            continue
        findings.extend(
            Finding(path, token.start[0], token.string, problem)
            for problem in check_comment(token.string)
        )
    return findings


def _python_files() -> list[Path]:
    files: list[Path] = []
    for tree in TREES:
        for path in sorted((ROOT / tree).rglob("*.py")):
            parts = path.relative_to(ROOT).parts
            if any(part.startswith(".") or part == "__pycache__" for part in parts):
                continue
            files.append(path)
    return files


def _suppressions_in(source: str) -> dict[str, int]:
    """How many ``noqa`` and ``nosec`` directives the comments of ``source`` hold."""
    kinds = {"noqa": 0, "nosec": 0}
    for token in tokenize.generate_tokens(io.StringIO(source).readline):
        if token.type != tokenize.COMMENT:
            continue
        for segment in token.string.split("#")[1:]:
            match = _DIRECTIVE.match(segment)
            if match:
                kinds[match.group("kind").lower()] += 1
    return kinds


class TestTheRepository:
    def test_every_suppression_carries_a_reason(self) -> None:
        findings: list[Finding] = []
        for path in _python_files():
            source = path.read_text(encoding="utf-8")
            lowered = source.lower()
            if "noqa" not in lowered and "nosec" not in lowered:
                continue
            findings.extend(check_source(source, str(path.relative_to(ROOT))))
        assert not findings, "suppressions without a reason:\n" + "\n".join(map(str, findings))

    def test_the_scan_reaches_suppressions_in_src(self) -> None:
        """A walker that found nothing would pass the test above vacuously."""
        kinds = {"noqa": 0, "nosec": 0}
        for path in (ROOT / "src").rglob("*.py"):
            for kind, count in _suppressions_in(path.read_text(encoding="utf-8")).items():
                kinds[kind] += count
        assert kinds["noqa"] > 0 and kinds["nosec"] > 0, kinds


class TestTheCheck:
    @pytest.mark.parametrize(
        "line",
        [
            "import os  # noqa: E402\n",
            "import os  # noqa\n",
            "import os  # NOQA: E402, F401\n",
            "x = '0.0.0.0'  # nosec B104\n",
            "x = '0.0.0.0'  # nosec\n",
            "x = 1  # nosec: B105, B106\n",
            "import os  # noqa: E402 -\n",
            "import os  # type: ignore[import-not-found]  # noqa: F401\n",
            "import os  # noqa: F401  # type: ignore[import-not-found]\n",
        ],
    )
    def test_a_bare_suppression_is_found(self, line: str) -> None:
        findings = check_source(line, "example.py")
        assert len(findings) == 1 and "bare" in findings[0].problem, findings

    @pytest.mark.parametrize(
        "line",
        [
            "import os  # noqa: E402 - after the sys.path insert above\n",
            "import os  # noqa: E402, F401 - re-exported for the CLI\n",
            "x = '0.0.0.0'  # nosec B104 - a blocklist entry, never bound\n",
            "x = 1  # nosec B603 B607 - fixed argv, no shell\n",
            "x = 1  # nosec - the whole line is a fixture\n",
            "x = 1  # noqa: S101  # nosec B101 - narrowing for mypy\n",
            "import os  # type: ignore[import-not-found]  # noqa: F401 - probes the extra\n",
            "import os  # noqa: F401 \u2014 probes the extra\n",
        ],
    )
    def test_a_reasoned_suppression_passes(self, line: str) -> None:
        assert check_source(line, "example.py") == []

    @pytest.mark.parametrize(
        "line",
        [
            "x = 1  # nosec B104 - like b310, not bound\n",
            "x = 1  # nosec - a fixture, see B105\n",
        ],
    )
    def test_a_nosec_reason_may_not_name_another_test_id(self, line: str) -> None:
        findings = check_source(line, "example.py")
        assert [finding.problem for finding in findings] == [
            "a nosec reason names a test id its codes do not"
        ]

    def test_a_nosec_reason_may_repeat_its_own_test_id(self) -> None:
        line = "x = ''  # nosec B105 - an empty start value (the name trips B105)\n"
        assert check_source(line, "example.py") == []

    def test_text_in_a_string_is_not_a_suppression(self) -> None:
        source = 'TEXT = "import os  # noqa: E402"\nDOC = """x = 1  # nosec B104"""\n'
        assert check_source(source, "example.py") == []
        assert _suppressions_in(source) == {"noqa": 0, "nosec": 0}

    def test_a_bare_suppression_in_a_file_fails_the_repository_scan(self, tmp_path: Path) -> None:
        module = tmp_path / "module.py"
        module.write_text("import os  # noqa: F401 - probes the import\n", encoding="utf-8")
        assert check_source(module.read_text(encoding="utf-8"), "module.py") == []
        module.write_text("import os  # noqa: F401\n", encoding="utf-8")
        findings = check_source(module.read_text(encoding="utf-8"), "module.py")
        assert [(finding.path, finding.line) for finding in findings] == [("module.py", 1)]

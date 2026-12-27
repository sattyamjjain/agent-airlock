"""1.4.0 (review round 2): shadow mode's read-on reads a line as bash reads it.

After a refusal shadow mode reads on, only to find a part the policy could not read
(``tests/test_shadow_unreadable_shell_1_4_0.py``). Its scan places a heredoc only where
bash places one: no heredoc stands inside ``((...))`` where a command starts, ``$((...))``,
``$[...]``, ``${...}`` or a ``name[...]`` subscript, and the delimiter is the word as bash
takes it (quotes removed, ``$'...'`` decoded, ``$"..."`` read as ``"..."``, a substitution's
text kept as written, a carriage return part of it). A ``<<`` with no word after it places
nothing. Where the scan is unsure of a heredoc (a delimiter that holds ``$``, a backtick or a
carriage return, or a body that runs to the end of the text), the text after the ``<<`` is
read as commands too, and either reading's finding counts.
"""

from __future__ import annotations

import json
import tempfile
import tracemalloc
from pathlib import Path
from typing import Any, Literal

import pytest

from agent_airlock import Airlock, AirlockConfig, SecurityPolicy
from agent_airlock import shell_command_policy as scp
from agent_airlock.audit_summary import iter_audit_records
from agent_airlock.doors.engine import DecisionEngine
from agent_airlock.shell_command_policy import ShellCommandPolicy

MARKER = "shell_command:uninspectable_argument"
#: A line shadow mode records and runs: a substitution it cannot follow.
S = "echo $(id)"
#: A URL whose host no reading can decide, and wrappers that nest too deep.
H = "curl 'http://127.0.0.[1-2]/x'"
DEEP = "env " * 20 + "sh -c id"
_SUBSTITUTION = "the command cannot be checked: it uses command or process substitution"


def _policy(mode: Literal["enforce", "shadow"]) -> SecurityPolicy:
    return SecurityPolicy(
        allowed_tools=["*"],
        shell_command_policy=ShellCommandPolicy(default="allow"),
        enforcement=mode,
    )


def _call(tmp_path: Path, command: str) -> tuple[Any, list[dict[str, Any]], list[str]]:
    """The tool's answer, its audit records and what its body saw, under shadow mode."""
    log = Path(tempfile.mkdtemp(prefix="shadow-", dir=tmp_path)) / "audit.jsonl"
    ran: list[str] = []

    @Airlock(policy=_policy("shadow"), config=AirlockConfig(audit_log_path=log))
    def run_shell(command: str) -> str:
        ran.append("ran")
        return "ran"

    answer = run_shell(command)
    return answer, list(iter_audit_records(log)), ran


def _door(tmp_path: Path, command: str) -> str:
    """A shadow-mode door's decision on a ``run_shell`` call."""
    state = Path(tempfile.mkdtemp(prefix="door-", dir=tmp_path))
    engine = DecisionEngine(
        _policy("shadow"),
        config=AirlockConfig(audit_log_path=state / "audit.jsonl"),
        state_dir=state / "s",
    )
    request = {
        "schema": "airlock.check/v1",
        "tool": {
            "name": "run_shell",
            "input_schema": {
                "type": "object",
                "properties": {"command": {"type": "string"}},
            },
        },
        "arguments": {"command": command},
    }
    verdict: dict[str, Any] = json.loads(engine.check(request).to_json())
    return str(verdict["decision"])


def _refused(tmp_path: Path, command: str, detail: str = _SUBSTITUTION) -> None:
    """Shadow mode refuses ``command``: its first refusal, marked, in process and at a door."""
    decision = ShellCommandPolicy(default="allow").decide(command, shadow=True)
    assert (decision.verdict, decision.detail, decision.unreadable) == ("deny", detail, True)
    answer, records, ran = _call(tmp_path, command)
    assert ran == [] and answer["success"] is False
    assert records[0]["rule_id"] == MARKER
    assert _door(tmp_path, command) == "deny"


def _runs(tmp_path: Path, command: str, detail: str = _SUBSTITUTION) -> None:
    """Shadow mode records ``command``'s refusal and runs it."""
    decision = ShellCommandPolicy(default="allow").decide(command, shadow=True)
    assert (decision.verdict, decision.detail, decision.unreadable) == ("deny", detail, False)
    answer, records, ran = _call(tmp_path, command)
    assert answer == "ran" and ran == ["ran"]
    assert records[0]["shadow_refusals"]


#: Lines bash runs after a ``<<`` that places no heredoc: inside arithmetic, an expansion or
#: a subscript where an assignment may stand.
NO_HEREDOC = [
    pytest.param(f"{S}\n(( x = 1 << 2 ))\n{H}", id="arithmetic-command"),
    pytest.param(f"{S}\n(( x = 1 <<\n2 ))\n{H}", id="arithmetic-command-over-lines"),
    pytest.param(f"{S}\nfor (( i = 1 << 1; i < 2; i++ )); do :; done\n{H}", id="arithmetic-for"),
    pytest.param(f"{S}\nif (( 1 << 2 )); then :; fi\n{H}", id="arithmetic-after-if"),
    pytest.param(f"{S}\necho $((1 << 2))\n{H}", id="arithmetic-expansion"),
    pytest.param(f"{S}\necho $[1<<2]\n{H}", id="old-arithmetic-expansion"),
    pytest.param(f"{S}\necho ${{a[1<<2]}}\n{H}", id="subscript-in-an-expansion"),
    pytest.param(f"{S}\nx=abc; echo ${{x/<</y}}\n{H}", id="pattern-in-an-expansion"),
    pytest.param(f"{S}\necho ${{x:-a <<b}}\n{H}", id="default-in-an-expansion"),
    pytest.param(f"{S}\ny[1<<2]=3\n{H}", id="subscript-assignment"),
    pytest.param(f"{S}\ny[1 << 2]=3\n{H}", id="spaced-subscript-assignment"),
    pytest.param(f"{S}\na[1<<2]=5\n{DEEP}", id="subscript-then-wrappers"),
    pytest.param(f"{S}\nb=1 a[1<<2]=5\n{H}", id="subscript-after-an-assignment"),
    pytest.param(f"{S}; {DEEP}; (( 1 << ))", id="unfinished-shift-after-wrappers"),
]

#: Heredocs whose delimiter is the word as bash takes it, so a line after the body runs.
DELIMITERS = [
    pytest.param(f"{S}\ncat <<'EOF'\r\nx\r\nEOF\r\n{H}", id="crlf-quoted"),
    pytest.param(f"{S} <<E\r\nb\nE\r\n{DEEP}", id="crlf-plain"),
    pytest.param(f"{S}\ncat <<$'EOF'\nbody\nEOF\n{H}", id="ansi-c-quoted"),
    pytest.param(f"{S}\ncat <<$'E\\x4fF'\nbody\nEOF\n{H}", id="ansi-c-escape"),
    pytest.param(f'{S}\ncat <<$"E"\nbody\nE\n{H}', id="locale-quoted"),
    pytest.param(f"{S}\ncat <<$(x)\nbody\n$(x)\n{H}", id="substitution"),
    pytest.param(f"{S}\ncat <<`x`\nbody\n`x`\n{H}", id="backticks"),
    pytest.param(f'{S}\ncat <<"$(x)"\nbody\n$(x)\n{H}', id="quoted-substitution"),
    pytest.param(f"{S}\ncat <<E\\OF\nbody\nEOF\n{H}", id="escaped-letter"),
    pytest.param(f"{S}\ncat <<\"E\"'O'F\nbody\nEOF\n{H}", id="quoted-parts"),
    pytest.param(f"{S}\ncat <<-\tEOF\n\tbody\n\t\tEOF\n{H}", id="dash-tabs"),
    pytest.param(f"{S}\ncat <<E; cat <<F\ne\nE\nf\nF\n{H}", id="two-on-a-line"),
    pytest.param(f"{S}\n# a comment\r cat <<E\n{H}\nE", id="comment-to-the-line-break"),
]

#: Heredocs the scan is unsure of: the text after the ``<<`` is read as commands too.
UNSURE = [
    pytest.param(f"{S}\ncat <<$X\nbody\n{H}\n$X", id="dollar-delimiter"),
    pytest.param(f"{S}\ncat <<EOF\n{H}", id="body-to-the-end"),
    pytest.param(f"{S}\ncat <<EOF\r\n{H}\nEOF", id="crlf-delimiter-not-written"),
    pytest.param(f"{S}; cat <<\n{H}", id="no-delimiter-word"),
    pytest.param(f"{S}; cat << ;\n{H}", id="operator-after-the-heredoc"),
]

#: Ordinary lines the read-on reads to the end and finds nothing unreadable in.
ORDINARY = [
    pytest.param(f"{S}\ncat <<EOF\nhello\nEOF\nls", id="heredoc"),
    pytest.param(f"{S}; echo $[1<<2] $((3 << 1))", id="shift-expansions"),
    pytest.param(f"{S}; a[1+2]=5; echo ${{a[3]}}", id="subscript"),
    pytest.param(f"{S}\r\ncat <<'EOF'\r\nhello\r\nEOF\r\nls\r\n", id="crlf-script"),
    pytest.param(f"{S}; cat <<-\tEOF\n\thi\n\tEOF\nls", id="dash-tabs"),
    pytest.param(f"{S}; cat <<E; cat <<F\ne\nE\nf\nF\nls", id="two-on-a-line"),
    pytest.param(f"{S}; cat <<$'EOF'\n$(date)\nEOF\nls", id="ansi-c-delimiter"),
    pytest.param(f"{S}; cat <<EOF\n{DEEP}\nEOF\nls", id="wrappers-in-a-body"),
    pytest.param(f"{S}; cat <<'EOF'\n{H}\nEOF", id="host-in-a-quoted-body"),
    pytest.param(f"{S}; echo x[1<<2]\nEOF", id="glob-word-places-a-heredoc"),
]


class TestNoHeredocWhereBashPlacesNone:
    """(round 2, group 1) A ``<<`` bash reads as a shift or as text places no heredoc."""

    @pytest.mark.parametrize("command", NO_HEREDOC)
    def test_the_line_after_is_read(self, tmp_path: Path, command: str) -> None:
        _refused(tmp_path, command)


class TestTheDelimiterAsBashTakesIt:
    """(round 2, group 1) A heredoc's body ends at the line bash ends it at."""

    @pytest.mark.parametrize("command", DELIMITERS)
    def test_the_line_after_the_body_is_read(self, tmp_path: Path, command: str) -> None:
        _refused(tmp_path, command)

    @pytest.mark.parametrize(
        ("text", "word"),
        [
            ("EOF", ("EOF", 3, False, False)),
            (" 'E O'F x", ("E OF", 7, True, False)),
            ('"a\\$b"c', ("a$bc", 7, True, True)),
            # dash reads `$'...'` and `$"..."` as a `$` and a quoted word, so its body ends
            # elsewhere: unsure
            ("$'E\\tF'", ("E\tF", 7, True, True)),
            ('$"E"', ("E", 4, True, True)),
            ("$(x)y", ("$(x)y", 5, False, True)),
            ("`x`", ("`x`", 3, False, True)),
            ("EOF\r\n", ("EOF\r", 4, False, True)),
            ("E\\\nOF", ("EOF", 5, False, False)),
            ("E\\", ("E", 2, False, False)),
            ("E;x", ("E", 1, False, False)),
        ],
    )
    def test_the_word(self, text: str, word: tuple[str, int, bool, bool]) -> None:
        assert scp._heredoc_word(text, 0, len(text)) == word

    @pytest.mark.parametrize("text", ["", " ", "\nx", ";", "|x", "#x", ")"])
    def test_no_word(self, text: str) -> None:
        assert scp._heredoc_word(text, 0, len(text)) is None


#: Texts the first reading alone reads as bash does, with the line after them read as a
#: command: (text, whether the scan is unsure of a heredoc in it).
FIRST_READING = [
    pytest.param("for (( x = 1 <<\n2; ; )); do :; done\nls", False, id="arithmetic-over-lines"),
    pytest.param("echo $[1<<2]\nls", False, id="old-arithmetic-expansion"),
    pytest.param("echo ${a[1<<2]}\nls", False, id="subscript-in-an-expansion"),
    pytest.param("x=abc; echo ${x/<</y}\nls", False, id="pattern-in-an-expansion"),
    pytest.param("cat <<'EOF'\r\nbody\r\nEOF\r\nls", True, id="crlf-quoted"),
    pytest.param("cat <<$'EOF'\nbody\nEOF\nls", True, id="ansi-c-quoted"),
    pytest.param('cat <<$"E"\nbody\nE\nls', True, id="locale-quoted"),
    pytest.param("cat <<$(x)\nbody\n$(x)\nls", True, id="substitution"),
    pytest.param("cat <<`x`\nbody\n`x`\nls", True, id="backticks"),
    pytest.param('cat <<"$(x)"\nbody\n$(x)\nls', True, id="quoted-substitution"),
    pytest.param("# a comment\r cat <<E\nls", False, id="comment-to-the-line-break"),
]


class TestTheFirstReading:
    """(round 2, group 1) The first reading places each heredoc as bash does, without the
    second reading's help."""

    @pytest.mark.parametrize(("text", "unsure"), FIRST_READING)
    def test_the_line_after_is_a_command(self, text: str, unsure: bool) -> None:
        scanned = scp._Line.scan(text, read_past=True)
        words = [token for token, operator in scanned.tokens if not operator]
        assert words[-1] == "ls" and "body" not in words
        assert scanned.unsure is unsure

    def test_an_arithmetic_command_is_unreadable(self) -> None:
        # dash reads `((...))` as two subshells and runs its text: `x = 1` reads a heredoc
        with pytest.raises(scp._Unreadable):
            scp._Line.scan("(( x = 1 << 2 ))\nls", read_past=True)


class TestAnUnsureHeredocIsReadAsCommandsToo:
    """(round 2, group 1) Where the scan cannot be sure a heredoc stands as it reads it,
    the text after the ``<<`` is read as commands too."""

    @pytest.mark.parametrize("command", UNSURE)
    def test_its_lines_are_read(self, tmp_path: Path, command: str) -> None:
        _refused(tmp_path, command)

    def test_what_was_read_before_counts(self, tmp_path: Path) -> None:
        # the wrappers before the unfinished `<<` ran; nothing after it hides them
        _refused(tmp_path, f"{S}; {DEEP}; cat <<")

    def test_an_unclosed_quote_in_the_second_reading_only_stops(self, tmp_path: Path) -> None:
        # read as commands, the body holds an unclosed quote: no shell runs that reading
        _runs(tmp_path, f"{S}; cat <<$X\nit's\n$X")

    @pytest.mark.parametrize(
        ("text", "read"),
        [
            pytest.param("echo a\necho b\n))\necho c\n'", "echo a\necho b", id="before-a-bad-line"),
            pytest.param("echo a |\necho b\n))\n'", "echo a |\necho b", id="a-pipe-goes-on"),
            pytest.param("echo a\necho b |\n))\n'", "echo a", id="a-pipe-left-open"),
            pytest.param("cat <<E\nx\nE\necho b\n))\n'", "cat <<E\nx\nE\necho b", id="a-body"),
        ],
    )
    def test_the_lines_read_before_a_stop(self, text: str, read: str) -> None:
        # a shell runs each whole line before it reads the next, a bad one included
        assert scp._scanned_lines(text, 0, True, unsure=True)[1] == read

    def test_no_line_is_read_inside_an_open_command(self) -> None:
        with pytest.raises(scp._Unanalyzable):
            scp._scanned_lines("if :; then\necho a\n))\n'", 0, True, unsure=True)


class TestOrdinaryLinesStillRun:
    """(round 2, group 1) The readings above find nothing unreadable in an ordinary line."""

    @pytest.mark.parametrize("command", ORDINARY)
    def test_it_runs(self, tmp_path: Path, command: str) -> None:
        _runs(tmp_path, command)

    def test_an_arithmetic_command_is_refused(self, tmp_path: Path) -> None:
        # dash reads `((...))` as two subshells and runs its text as commands
        _refused(tmp_path, f"{S}; (( x = 1 << 2 )); ls")

    def test_an_enforcing_policy_answers_as_before(self) -> None:
        policy = ShellCommandPolicy(default="allow")
        texts = [param.values[0] for param in NO_HEREDOC + DELIMITERS + UNSURE + ORDINARY]
        for text in [*texts, f"{S}; (( x = 1 << 2 )); ls"]:
            decision = policy.decide(text)
            assert (decision.verdict, decision.unreadable) == ("deny", False)
            assert decision.detail == _SUBSTITUTION


#: Commands bash runs inside a substitution that an early end of the span hid: a ``case``
#: after a reserved word, a function substitution's ``}`` read where a command starts, and a
#: heredoc body holding a ``)``.
IN_SPANS = [
    *[
        pytest.param(f'echo "$({before}case x in x) {H};; esac{after})"', id=f"case-after-{name}")
        for name, before, after in (
            ("then", "if :; then ", "; fi"),
            ("do", "for i in 1; do ", "; done"),
            ("else", "if false; then :; else ", "; fi"),
            ("brace", "{ ", "; }"),
            ("bang", "! ", ""),
            ("time", "time ", ""),
            ("time-p", "time -p ", ""),
            ("while", "while ", "; do :; done"),
            ("pattern", "case y in y) ", ";; esac"),
            ("function", "f() { ", "; }; f"),
        )
    ],
    pytest.param(f'echo "${{ echo }}; {H}; }}"', id="function-substitution-argument"),
    pytest.param(f'echo "${{ echo # }}\n{H}; }}"', id="function-substitution-comment"),
    pytest.param(f"echo ${{| echo }}; {H}; }}", id="value-substitution"),
    pytest.param(f"echo ${{ {{ echo }}; }}; {H}; }}", id="group-in-a-function-substitution"),
    pytest.param(f'echo "$(echo # )\n{H})"', id="comment-holding-a-paren"),
    pytest.param(
        f'echo "$(echo ${{ cat <<E\n}}\n)\nE\n}}; {H})"', id="function-substitution-in-a-span"
    ),
    pytest.param(f'echo "$(cat <<EOF\n)\nEOF\n{H})"', id="paren-in-a-body"),
    pytest.param(f"echo $(cat <<EOF\n)'\nEOF\n{H}\n#'\n)", id="paren-and-quote-in-a-body"),
    pytest.param(f"echo $(cat <<-EOF\n\t)\n\tEOF\n{H})", id="paren-in-a-tab-body"),
    pytest.param(f"echo $(cat <<A; cat <<B\n)\nA\n)\nB\n{H})", id="two-bodies"),
    # bash 3.2 ends the substitution at the body's `)`, and runs the line after it
    pytest.param(f"echo $(cat <<EOF\n)\n{H}\nEOF\n)", id="body-line-bash-3-runs"),
    # bash 3.2 ends a substitution in double quotes at a `)` in its comment
    pytest.param(f'echo "$(echo # )\necho "$(echo a)\n{H}\n")"', id="comment-bash-3-reads"),
    # bash 3.2 runs the line, then stops at the `))` after it
    pytest.param(f'echo "$(cat <<E\n)"\n{H}\n))\n\'\nE\n)"', id="line-before-one-bash-3-stops-at"),
    # bash 3.2 ends a substitution in double quotes at a case pattern's `)`
    pytest.param(f'echo "$(case x in x) echo "$(echo a)\n{H}\n";; esac)"', id="case-bash-3-reads"),
]

#: Ordinary heredocs in a substitution: the read-on reads them to the end, as main did.
ORDINARY_IN_SPANS = [
    pytest.param(
        "gh pr create --title t --body \"$(cat <<'EOF'\n## Summary\n- it's fixed\nEOF\n)\"",
        id="pr-body",
    ),
    pytest.param(
        "git commit -m \"$(cat <<'EOF'\nfix: handle a backtick ` here\nEOF\n)\"", id="backtick"
    ),
    pytest.param(
        "git commit -m \"$(cat <<'EOF'\nFix the user's login bug\nEOF\n)\"", id="apostrophe"
    ),
    pytest.param('x="$(if :; then case $1 in -v) echo "it\'s";; esac; fi)"', id="case-in-if"),
    pytest.param("git commit -m \"$(cat <<'EOF'\nit's Bob's\nEOF\n)\"", id="even-apostrophes"),
    pytest.param(
        "git commit -m \"$(cat <<'EOF'\nuse `make` and `make test`\nEOF\n)\"", id="backticks"
    ),
    pytest.param(
        "gh pr create --body \"$(cat <<'EOF'\n1) it's read\n2) done)\nEOF\n)\"", id="parens"
    ),
    pytest.param("git commit -m \"$(cat <<-'EOF'\n\tit's\n\tEOF\n)\"", id="dash-tabs"),
    pytest.param("x=\"$(cat <<'A'; cat <<'B'\nit's\nA\nB's)\nB\n)\"", id="two-heredocs-on-a-line"),
    pytest.param("x=$(cat <<EOF\nit's $HOME\nEOF\n)", id="unquoted-body"),
    pytest.param("echo ${ echo a; } ${| REPLY=b; }", id="function-substitutions"),
    pytest.param("x=\"$(echo ${ cat <<'E'\nit's\nE\n})\"", id="function-substitution-in-a-span"),
    pytest.param('echo "$(case $1 in (-v) echo "it\'s";; esac)"', id="parenthesised-pattern"),
]


class TestTheSpanEndsWhereBashEndsIt:
    """(round 2, group 2) A substitution ends where bash ends it: reserved words read where
    a command starts, a function substitution at its ``}``, heredoc bodies stepped over."""

    @pytest.mark.parametrize("command", IN_SPANS)
    def test_what_runs_inside_is_read(self, tmp_path: Path, command: str) -> None:
        _refused(tmp_path, command)

    @pytest.mark.parametrize("command", ORDINARY_IN_SPANS)
    def test_an_ordinary_heredoc_runs(self, tmp_path: Path, command: str) -> None:
        _runs(tmp_path, command)

    @pytest.mark.parametrize(
        ("text", "close", "end", "unaware"),
        [
            pytest.param("if :; then case x in x) a;; esac; fi) b", ")", 37, 23, id="then-case"),
            pytest.param(" echo }; a; }x", "}c", 13, 13, id="function-substitution"),
            pytest.param("cat <<E\n)\nE\n) x", ")", 13, 9, id="paren-in-a-body"),
            pytest.param("cat <<'E'\nit's\nE\n) x", ")", 18, None, id="quote-in-a-body"),
            pytest.param("(a) ) x", ")", 5, 5, id="subshell"),
            pytest.param("case x in x) esac) b", ")", 18, 12, id="last-arm-without-a-break"),
            pytest.param("echo $((1 + 2) + (3)) x) y", ")", 24, 24, id="not-arithmetic"),
            pytest.param("echo $(( (1 + 2) + 3 )) x) y", ")", 26, 26, id="arithmetic"),
        ],
    )
    def test_the_end(self, text: str, close: str, end: int, unaware: int | None) -> None:
        assert scp._span_end(text, 0, close, len(text)) == end
        assert scp._span_end(text, 0, close, len(text), aware=False) == unaware


def _works(monkeypatch: pytest.MonkeyPatch) -> list[tuple[int, int, bool]]:
    """(the decision's work when the read-on starts, all the work, whether it ran out) of
    each shadow-mode decision made after the call."""
    seen: list[tuple[int, int, bool]] = []
    read_on = ShellCommandPolicy._read_on

    def counting(self: ShellCommandPolicy, *args: Any) -> bool:
        work = scp._WORK.get()
        assert work is not None
        before = work.spent
        try:
            return read_on(self, *args)
        finally:
            seen.append((before, work.spent, work.exhausted))

    monkeypatch.setattr(ShellCommandPolicy, "_read_on", counting)
    return seen


def _spent(monkeypatch: pytest.MonkeyPatch, line: str) -> tuple[int, int, bool, bool]:
    """:func:`_works` of ``line``'s decision, and whether it is marked unreadable."""
    seen = _works(monkeypatch)
    unreadable = ShellCommandPolicy(default="allow").decide(line, shadow=True).unreadable
    ((before, spent, ran_out),) = seen
    return before, spent, ran_out, unreadable


#: Lines whose read-on reads a long text: a command with many words after a word that names
#: a shell, a command of assignments, many commands, many lines, many heredocs in a span.
GROWING = {
    "shell-named-later": lambda n: f"{S}; echo sh" + " a" * n,
    "time-runs-a-shell": lambda n: f"{S}; time sh -c :" + " a" * n,
    "spelled-shell-later": lambda n: f"{S}; /bin//echo $'\\x41' $\"x\" sh" + " a" * n,
    "assignments": lambda n: f"{S}; " + " ".join(f"A{i}=$B{i}" for i in range(n)) + " ls",
    "commands": lambda n: f"{S}; " + ":;" * n,
    "lines": lambda n: "echo $(date)\n" + "".join(f"mkdir -p out/d{i}\n" for i in range(n)),
    "heredocs-in-a-span": lambda n: 'echo "$(' + "cat <<'E'\nit's\nE\n" * n + ')"',
}


class _Counted(list):  # type: ignore[type-arg]
    """An argv that counts the words its slices copy."""

    copied = 0

    def __getitem__(self, item: Any) -> Any:
        found = super().__getitem__(item)
        if isinstance(item, slice):
            _Counted.copied += len(found)
        return found


class _Iterated(dict):  # type: ignore[type-arg]
    """A mapping of values that counts the names iterating it yields."""

    yielded = 0

    def __iter__(self) -> Any:
        for key in super().__iter__():
            _Iterated.yielded += 1
            yield key


class TestTheReadOnCostsWhatItReads:
    """(round 2, group 3) The read-on's budget counts the work done: characters a scan or a
    span reader steps over and the words of each command walked, so its time grows with the
    line, and the decision's own work is what it read."""

    @pytest.mark.parametrize("name", sorted(GROWING))
    def test_the_work_grows_with_the_line(self, monkeypatch: pytest.MonkeyPatch, name: str) -> None:
        _, small, out_small, _ = _spent(monkeypatch, GROWING[name](1000))
        _, large, out_large, _ = _spent(monkeypatch, GROWING[name](2000))
        assert not (out_small or out_large)  # read whole: an ordinary line is not cut short
        assert large <= 2.2 * small

    def test_a_scan_that_stops_early_costs_what_it_read(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # the decision stops at the substitution: the text after it is not its work
        short, _, _, _ = _spent(monkeypatch, f"{S}; " + ":;" * 1000)
        long, _, _, _ = _spent(monkeypatch, f"{S}; " + ":;" * 8000)
        assert long == short

    def test_a_scan_costs_its_characters(self, monkeypatch: pytest.MonkeyPatch) -> None:
        _, spent, _, _ = _spent(monkeypatch, f"{S}; echo '" + "x" * 64_000 + "'")
        assert spent >= 64_000 // 64  # a step per 64 characters

    def test_twelve_thousand_lines_are_read_whole(self, monkeypatch: pytest.MonkeyPatch) -> None:
        _, _, ran_out, unreadable = _spent(monkeypatch, GROWING["lines"](12_000))
        assert not (ran_out or unreadable)

    def test_a_value_looked_up_costs_no_more_than_its_word(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # `$ff` (two names are its prefixes) and `$ffxyz` (longer than the names are many)
        # read among a few names cost what a plain word does: charging each lookup a step
        # ran 3,000 copies like these out of the budget, marking an ordinary line
        def copies(source: str, target: str, n: int = 300) -> str:
            commands = "".join(f'cp "{source}" "{target}.{i}"; ' for i in range(n))
            return f"f=a; ff=a; d=b; {S}; " + commands

        _, valued, _, _ = _spent(monkeypatch, copies("$ff", "$d/$ffxyz"))
        _, plain, _, _ = _spent(monkeypatch, copies("a", "b/abcde"))
        assert valued <= 1.2 * plain
        _, _, ran_out, unreadable = _spent(monkeypatch, copies("$ff", "$d/$ffxyz", 3000))
        assert not (ran_out or unreadable)

    def test_a_command_costs_its_words(self, monkeypatch: pytest.MonkeyPatch) -> None:
        _, words, _, _ = _spent(monkeypatch, f"{S}; ls" + " a" * 4000)
        _, word, _, _ = _spent(monkeypatch, f"{S}; ls " + "a" * 8000)
        assert words - word >= 4000 // 8  # a step per eight words

    @pytest.mark.parametrize(
        "line",
        [
            pytest.param(f"{S}; echo " + "$((" * 1000, id="arithmetic-expansions"),
            pytest.param(f"{S}; " + "echo a@(" * 1000, id="glob-groups"),
            pytest.param(f"{S}; " + "(( " * 1000, id="arithmetic-commands"),
        ],
    )
    def test_a_span_reader_counts_its_steps(
        self, monkeypatch: pytest.MonkeyPatch, line: str
    ) -> None:
        # read again from each opener, these texts cost more than their length: the budget
        # runs out, and the refusal is marked
        before, spent, ran_out, unreadable = _spent(monkeypatch, line)
        assert ran_out and unreadable
        # and it is stopped as it reads, not after: past the limit by one count of the
        # reader, and the scan's characters counted on the way out
        limit = before + max(2 * before, len(line) // 16) + 8192
        assert spent <= limit + 64 + len(line) // 64 + 1

    def test_a_shell_named_later_is_compared_once_per_run(self) -> None:
        def copied(n: int) -> int:
            argv = _Counted(["echo", "sh", *["a"] * n])
            _Counted.copied = 0
            scp._reads_its_shell(argv, [list(argv[1:])])
            return _Counted.copied

        assert copied(2000) <= 2.2 * copied(1000)

    def test_a_variable_is_looked_up_by_its_name(self) -> None:
        values = _Iterated({f"B{i}": ["x"] for i in range(1000)})
        _Iterated.yielded = 0
        assert scp._with_values("$B7", values) == ["$B7", "x"]
        assert _Iterated.yielded == 0

    def test_names_a_word_starts_with_keep_their_order(self) -> None:
        values = {"B0": ["late"], "B": ["early"]}
        assert scp._with_values("$B0", values) == ["$B0", "late", "early0"]

    @pytest.mark.parametrize("shadow", [False, True])
    def test_a_long_name_costs_its_length(self, shadow: bool) -> None:
        # (round 3) a bare word's prefixes cost the square of its length: a long word is
        # read by the names the line gives instead, in an enforcing decision too
        def allocated(n: int) -> int:
            line = "a=1; ab=2; echo $" + "a" * n
            tracemalloc.start()
            try:
                decision = ShellCommandPolicy(default="allow").decide(line, shadow=shadow)
                assert decision.verdict == "allow"
                return tracemalloc.get_traced_memory()[1]
            finally:
                tracemalloc.stop()

        allocated(4_000)  # what a first decision caches is no part of either
        assert allocated(16_000) <= 6 * allocated(4_000)

    def test_assignments_before_a_subscript_are_read_back_once(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # (round 3) whether `a[1]` may be an assignment reads back over the assignments
        # before it: once each, not from the end for each subscript
        def matched(n: int) -> int:
            calls = [0]
            pattern = scp._ASSIGNMENT_WORD

            class _Counting:
                def match(self, text: str) -> Any:
                    calls[0] += 1
                    return pattern.match(text)

            monkeypatch.setattr(scp, "_ASSIGNMENT_WORD", _Counting())
            ShellCommandPolicy(default="allow").decide(
                f"{S}; " + "a[1]=1 " * n + "true", shadow=True
            )
            monkeypatch.setattr(scp, "_ASSIGNMENT_WORD", pattern)
            return calls[0]

        assert matched(2000) <= 2.2 * matched(1000)

    def test_a_long_name_is_read_by_the_names_given(self) -> None:
        word = "$" + "a" * 40
        values = _Iterated({"aa": ["2"], "ab": ["3"], "a": ["1"]})
        _Iterated.yielded = 0
        assert scp._with_values(word, values) == [word, "2" + "a" * 38, "1" + "a" * 39]
        assert _Iterated.yielded == 3
        # as a short word is read: an array it may start with decides it, an excluded name
        # gives nothing
        assert scp._with_values(word, values, frozenset({"aaa"})) is None
        assert scp._with_values(word, values, excluded=frozenset({"aa"})) == [word, "1" + "a" * 39]
        excluded = frozenset({"aaa"})
        assert scp._with_values(word, values, excluded, excluded=excluded) == [
            word,
            "2" + "a" * 38,
            "1" + "a" * 39,
        ]

    def test_the_budget_scales_with_the_command(self, monkeypatch: pytest.MonkeyPatch) -> None:
        # the decision stops at once; the read-on may spend a step per 16 characters, and
        # 8192 steps more
        _, spent, ran_out, unreadable = _spent(monkeypatch, f"{S}; " + ":;" * 100_000)
        assert ran_out and unreadable
        assert spent <= (len(S) + 2 + 200_000) // 16 + 8192 + 64


class TestASubscriptStandsWhereAnAssignmentMay:
    """(round 3) A ``name[...]`` subscript is one word only where an assignment may stand,
    as bash reads it; the scan works that out from the tokens added since it last asked."""

    @pytest.mark.parametrize(
        ("line", "words"),
        [
            ("echo a[1]=2 c[x y]", ["echo", "a[1]=2", "c[x", "y]"]),
            ("a[1]=2 c[x y]=1 true", ["a[1]=2", "c[x y]=1", "true"]),
            ("a[1]=2 echo c[x y]", ["a[1]=2", "echo", "c[x", "y]"]),
            ("echo a[1]=2 ; c[x y]=1", ["echo", "a[1]=2", ";", "c[x y]=1"]),
            ("x=1 b[1 2]=3 echo", ["x=1", "b[1 2]=3", "echo"]),
        ],
    )
    def test_the_words(self, line: str, words: list[str]) -> None:
        assert [text for text, _ in scp._Line.scan(line, read_past=True).tokens] == words

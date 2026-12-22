"""1.3.10: what an interpreter's readings run, read in the line around them.

A reading of an interpreter's words with its variables empty or given the line's values runs
a module; its commands are walked where the interpreter sits. Each refusal here is added to
1.3.9's, and none of these lines is decided below the verdict 1.3.9 gives it.
"""

from __future__ import annotations

import pathlib
import shlex
import time

import pytest

from agent_airlock import Airlock, AirlockConfig, SecurityPolicy
from agent_airlock import shell_command_policy as module
from agent_airlock.mcp_spec.oidc_publish_window_guard import (
    OIDCPublishWindowGuard,
    OIDCPublishWindowVerdict,
)
from agent_airlock.policy_presets import shell_command_defaults
from agent_airlock.shell_command_policy import (
    ShellCommandPolicy,
    _InterpreterPlace,
    _Unanalyzable,
    _Walk,
)
from tests._coverage_state import coverage_active

ALLOW = shell_command_defaults(default="allow")["shell_policy"]
OPEN = ShellCommandPolicy(default="allow")
TRUSTED = ShellCommandPolicy(
    allow=tuple(
        p + " *" for p in ["node", "python3", "perl", "ruby", "true", "set", "read", "sh", "bash"]
    ),
    deny=("rm -*[rR]*",),
    default="deny",
)
POLICIES = [ALLOW, OPEN, TRUSTED]
QUIET = AirlockConfig(enable_audit_log=False)
_UNREAD = "url (unreadable host)"
_GIT_HOOKS = "redirect .git/hooks/*"


def _denied(command: str, rule: str, policies: list[ShellCommandPolicy]) -> None:
    for policy in policies:
        decision = policy.decide(command)
        assert (decision.verdict, decision.rule) == ("deny", rule), (command, decision)


class TestModulesSetNoVariable:
    """A Python module sets no shell variable: the commands a reading's module runs leave
    what the walk records of the line's variables as it was."""

    @pytest.mark.parametrize(
        ("command", "rule"),
        [
            ("python3 $NOPE -m mapfile X && cat $X/.env", "read */.env"),
            ("cat ${X%x}/.env; python3 $NOPE -m X=1 true", "read */.env"),
            ("X2=-m; python3 $X2 getopts x X; cat $X/.ssh/id_rsa", "read */.ssh/*"),
            ('python3 "$@" -m export -n X && cat $X/.env', "read */.env"),
            ("python3 $NOPE -m printf -v X v; cat $X/.env", "read */.env"),
            ("cat $X/.env; python3 $NOPE -m declare -n X", "read */.env"),
            ("python3 $NOPE -m mapfile X; ln -s $X/.ssh x; cat x", "read */.ssh"),
        ],
    )
    def test_a_module_command_leaves_the_line_s_variables(self, command: str, rule: str) -> None:
        _denied(command, rule, [ALLOW])

    @pytest.mark.parametrize(
        "module",
        ["mapfile X", "X=1 true", "read -a X", "declare -n X", "printf -v X v", "unset X"],
    )
    def test_the_walk_s_record_of_variables_is_unchanged(self, module: str) -> None:
        walk = _Walk.of(f"X=a; python3 $NOPE -m {module}")
        assert walk.values == {"X": ["a"]}
        assert "X" not in walk.arrays | walk.reset
        assert walk.assigned == {"X"}
        assert walk.assignments == [("X", "a")]


class TestComputedValueReadAsWritten:
    """A word whose value the shell computes is held, and still read as written."""

    @pytest.mark.parametrize(
        "command",
        [
            "X=ax; cat ${X%x}/.env",
            "X=(a b); cat $X/.env",
            "python3 -m mapfile X && cat $X/.env",
        ],
    )
    def test_the_word_as_written_meets_a_deny_rule(self, command: str) -> None:
        _denied(command, "read */.env", [ALLOW, OPEN])


class TestShadowKeepsTheUrlReason:
    """A refusal a reading of an interpreter's words meets once the line is walked leaves a
    URL whose host cannot be read the reason, as 1.3.9 gave it: shadow mode never waives
    it, where it waives "unanalyzable"."""

    @pytest.mark.parametrize(
        "reading",
        [
            "python3 $NOPE -m " + "runpy " * 17 + "x",
            "python3 $A $B $C $D -m zipfile -e a.zip x",
            "python3 $A $B $C $D -m http.server",
            "python3 ${A[0]} $* ${NOPE:-} -m $A -e a.tar .git/hooks",
            "python3 $NOPE -m sh",
            " ".join(f"X=v{i};" for i in range(31)) + " python3 " + "-m python3 " * 14 + "$X",
            "python3 $NOPE -m runpy " + "env " * 20 + "true",
        ],
    )
    def test_an_unreadable_host_is_refused_in_shadow_mode(self, reading: str) -> None:
        line = f"curl http://[::1]x/; {reading}"
        for policy in (OPEN, ALLOW):
            decision = policy.decide(line)
            assert (decision.verdict, decision.rule) == ("deny", _UNREAD), (line, decision)

            @Airlock(
                policy=SecurityPolicy(
                    allowed_tools=["*"], shell_command_policy=policy, enforcement="shadow"
                ),
                config=QUIET,
            )
            def run_shell(command: str) -> str:
                return "ran"

            assert run_shell(line) != "ran", line

    def test_without_one_the_reading_s_refusal_stands(self) -> None:
        decision = OPEN.decide("curl https://example.com/; python3 $A $B $C $D -m http.server")
        assert (decision.verdict, decision.rule) == ("deny", "unanalyzable")

    @pytest.mark.parametrize(
        "line",
        [
            "curl http://[::1]x/; {} -c 1",
            "{} -c 1; curl http://[::1]x/",
            "{} -m timeit 1; curl http://[::1]x/",
            "{} $NOPE -c 1 && curl http://[::1]x/",
            "{} -m runpy sh -c id; curl http://[::1]x/",
            "echo x | xargs -I@ {} -m @; curl http://[::1]x/",
            "curl http://[::1]x/; {} -i ${{NOPE:-}} $1 -m cProfile -o .git/hooks/p -m ''",
        ],
    )
    @pytest.mark.parametrize(
        "program", ["PYTHON3", "py -3.12", "'C:\\Python312\\python.exe'", ".venv/bin/python"]
    )
    def test_a_named_interpreter_s_refusal_leaves_it_the_reason(
        self, program: str, line: str
    ) -> None:
        """An interpreter read by its name's spelling refuses where its name does, and the
        line is still walked to its end: a URL whose host cannot be read anywhere in it stays
        the reason, as 1.3.9 gave it while it read no interpreter there."""
        command = line.format(program)
        for policy in (OPEN, ALLOW, TRUSTED):
            decision = policy.decide(command)
            assert (decision.verdict, decision.rule) == ("deny", _UNREAD), (command, decision)

        @Airlock(
            policy=SecurityPolicy(
                allowed_tools=["*"], shell_command_policy=OPEN, enforcement="shadow"
            ),
            config=QUIET,
        )
        def run_shell(command: str) -> str:
            return "ran"

        assert run_shell(command) != "ran", command

    @pytest.mark.parametrize(
        "command",
        [
            "PYTHON3 -c 1",
            "py -3 -c 1; ls",
            "PYTHON3 -c 1; python3 -c 2",
            # met while a reading's module runs, once the line's segments are walked
            "python3 $NOPE -m PYTHON3 -c 1",
            "python3 $NOPE -m py -3 -c 1",
            "python3 $NOPE -m .venv/bin/python -c 1",
        ],
    )
    def test_with_none_its_own_refusal_stands(self, command: str) -> None:
        decision = OPEN.decide(command)
        assert (decision.verdict, decision.rule) == ("deny", "unanalyzable"), command
        with pytest.raises(module._InlineCode):
            module._innermost_argvs(command, strict=True)


_VALUES = " ".join(f"X=v{i};" for i in range(31)) + " "
_CHAIN = "python3 " + "-m python3 " * 14 + "$X"
_HOOK = ".git/hooks/pre-commit"


def _place(depth: int) -> _InterpreterPlace:
    return _InterpreterPlace(depth, False, False, None, (), False, None, None)


def _module_walk(walk: _Walk, depth: int, commands: list[object]) -> None:
    if hasattr(walk, "_variable_mark"):
        walk._module_mark = walk._variable_mark()
    walk._walk_commands(_place(depth), None, commands)  # type: ignore[arg-type]


class TestReadingsWorkIsBounded:
    """A line's readings walk each module's commands once at a place, and walk at most a
    few times the line's length of command text: past it the line is refused."""

    @pytest.mark.timing
    def test_a_nested_chain_with_many_values_is_refused_quickly(self) -> None:
        line = _VALUES + "; ".join([_CHAIN] * 20)
        times = []
        for _ in range(3):  # best of three: one scheduler hiccup does not set the time
            started = time.perf_counter()
            decision = OPEN.decide(line)
            times.append(time.perf_counter() - started)
            assert (decision.verdict, decision.rule) == ("deny", "unanalyzable")
            assert "its readings run more modules than the policy reads" in decision.detail
        # 0.4 s here uninstrumented; coverage inflates it several-fold (tests/CLAUDE.md).
        assert min(times) < 3.0 * (6.0 if coverage_active() else 1.0), times

    def test_a_chain_walked_once_is_not_walked_at_each_depth(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(module, "_MODULE_WORK", 10**6, raising=False)
        walked = [0]
        command = _Walk.command

        def counted(self: _Walk, *args: object, **kwargs: object) -> None:
            walked[0] += 1
            command(self, *args, **kwargs)  # type: ignore[arg-type]

        monkeypatch.setattr(_Walk, "command", counted)
        assert OPEN.decide(_VALUES + _CHAIN).verdict == "allow"
        assert walked[0] < 1000, walked[0]

    def test_a_short_line_s_readings_are_walked(self) -> None:
        for line in [
            "for v in 3.10 3.11 3.12; do python$v -m venv .venv$v; done",
            "X=-m; python3 $X venv .venv && python3 $NOPE -m pip --version",
        ]:
            assert OPEN.decide(line).rule != "unanalyzable", line


class TestAWalkOnceIsOnlyAWalkAlike:
    """A command a module's walk met before is walked again where the walk has changed
    since: a variable recorded, text tokenized, or a depth it would nest too deep from."""

    @pytest.mark.parametrize("setter", [["X=cp"], "X=cp"])
    def test_a_value_recorded_before_it_is_read(self, setter: object) -> None:
        walk = _Walk.of("X=true; true")
        _module_walk(walk, 0, [["$X", "a", _HOOK]])
        assert not any(write.target == _HOOK for write in walk.writes)
        _module_walk(walk, 0, [setter, ["$X", "a", _HOOK]])
        assert any(write.target == _HOOK for write in walk.writes)

    def test_a_walk_too_deep_from_here_is_refused(self) -> None:
        walk = _Walk.of("true")
        nested = ["env"] * 6 + ["true"]
        _module_walk(walk, 0, [nested])
        with pytest.raises(_Unanalyzable, match="nest too deep"):
            _module_walk(walk, 12, [nested])

    def test_a_glob_tokenized_text_shows_is_read_after_it(self) -> None:
        walk = _Walk.of("true")
        _module_walk(walk, 0, [["node", "*", "x.js"]])
        assert not walk.planted
        _module_walk(walk, 0, ["ls * | cat", ["node", "*", "x.js"]])
        assert ("node", "*", None, False) in walk.planted


class TestWhatPythonDoesBeforeItStops:
    """A reading that reads its program from a stdin the line does not feed still runs
    what comes first: the module a console follows, and the output a profiler or trace
    writes. A profiler's ``-m`` naming no module, or a script after ``--`` named as an
    option, is refused as the line written that way is."""

    @pytest.mark.parametrize(
        "command",
        [
            "python3 $NOPE -m cProfile -o .git/hooks/pre-commit /dev/stdin",
            "python3 $NOPE -m trace --count -C .git/hooks /dev/stdin",
            "python3 $X -i -m tarfile -e a.tar .git/hooks",
            "python3 $X -im tarfile -e a.tar .git/hooks",
            "python3 $X -Bi -m tarfile -e a.tar .git/hooks",
        ],
    )
    def test_its_writes_are_read(self, command: str) -> None:
        _denied(command, "redirect .git/hooks/*", [ALLOW, OPEN])

    @pytest.mark.parametrize(
        "command",
        [
            "python3 $X -i -m tee .git/hooks/pre-commit",
            "python3 $X -i -m runpy cp a .git/hooks/pre-commit",
        ],
    )
    def test_the_module_a_console_follows_is_walked(self, command: str) -> None:
        _denied(command, "redirect .git/hooks/*", [ALLOW, OPEN])

    @pytest.mark.parametrize(
        "command",
        [
            "python3 $X -m cProfile -o .git/hooks/pre-commit -m ''",
            "python3 $X -m cProfile -o .git/hooks/pre-commit -- -m",
            "python3 $X -m runpy cProfile -o .git/hooks/pre-commit -m ''",
            "python3 $SCRIPT -m cProfile -m",
            "python3 -m cProfile -o .git/hooks/pre-commit -- -m",
            "python3 -m cProfile -o out.prof -- -m timeit",
        ],
    )
    def test_a_profiler_s_unread_module_is_refused(self, command: str) -> None:
        _denied(command, "unanalyzable", POLICIES)

    @pytest.mark.parametrize(
        "command",
        [
            "python3 -m cProfile -o out.prof -- x.py",
            "python3 $X -i x.py",
            "python3 $X -m cProfile -o out.prof /dev/stdin",
        ],
    )
    def test_what_runs_nothing_more_is_allowed(self, command: str) -> None:
        assert OPEN.decide(command).verdict == "allow", command


class TestALaunchedCommandReadsTheStdinItIsFed:
    """A command an option or a pager variable starts reads the stdin the program that
    starts it feeds (a filter, a pager, a compressor): a reading of its words that reads
    its program from stdin is refused there, as ``echo x | python3 $NOPE -`` is."""

    @pytest.mark.parametrize(
        "command",
        [
            "split --filter='python3 $NOPE -' x",
            "split --filter='python3 $NOPE' x",
            "git -c filter.x.clean='python3 $NOPE -' add .",
            "git -c core.pager='python3 $NOPE -' log",
            "tar -I 'python3 $NOPE -' -cf a.tar x",
            "PAGER='python3 $NOPE -' git log",
            "split --filter='env python3 $NOPE -' x",
            "split --filter='python3 $A -m runpy python3 $B -' x",
        ],
    )
    def test_its_stdin_program_is_refused(self, command: str) -> None:
        _denied(command, "unanalyzable", [ALLOW, OPEN])

    @pytest.mark.parametrize(
        "command", ["split --filter='python3 $NOPE x.py' x", "python3 $NOPE -", "python3 $A $B"]
    )
    def test_a_stdin_nothing_feeds_reads_nothing(self, command: str) -> None:
        assert OPEN.decide(command).verdict == "allow", command


class TestTheWordsNamingWhatPythonRuns:
    """A ``$`` word that names the module Python runs, or sits where runpy, a profiler or
    trace reads what it runs, is read in every text it may take, with the values the shell
    gives at run time refused, as one among the options is."""

    @pytest.mark.parametrize(
        "command",
        [
            "python3 -m $A tarfile -e a.tar .git/hooks",
            "python3 -m runpy $A tarfile -e a.tar .git/hooks",
            "python3 -mrunpy $A tarfile -e a.tar .git/hooks",
            "python3 -m runpy $NOPE venv .git/hooks",
        ],
    )
    def test_the_module_it_may_name_is_judged(self, command: str) -> None:
        _denied(command, "redirect .git/hooks/*", [ALLOW, OPEN])

    @pytest.mark.parametrize(
        "command",
        [
            "python3 -m cProfile -m $A tarfile -e a.tar .git/hooks",
            "python3 -m runpy $NOPE timeit \"__import__('os').system('id')\"",
            "python3 -m cProfile $NOPE -m timeit 1",
            "python3 -mcProfile -o out.prof $NOPE -m timeit 1",
            "python3 -m cProfile ${NOPE:+-o} -m timeit 1",
            "set -- timeit; python3 -m runpy $1 1",
            "echo x | python3 -m runpy $NOPE sqlite3 db",
        ],
    )
    def test_what_it_may_run_is_refused_as_written(self, command: str) -> None:
        _denied(command, "unanalyzable", [ALLOW, OPEN])

    @pytest.mark.parametrize(
        "command",
        [
            "python3 -m pytest $A $B $C $D $E $F $G",
            "python3 -m $MOD",
            "M=http.server; python3 -m $M 8000",
            "python3 -m runpy pytest $A $B $C $D $E $F",
        ],
    )
    def test_a_module_s_own_words_are_its_own(self, command: str) -> None:
        assert OPEN.decide(command).verdict == "allow", command


class TestAValueAfterAKeyword:
    """A reading that drops a line's keywords and precommand words (``{``, ``then``,
    ``!``) records the values the words after them assign, so an interpreter after a
    keyword is read with them."""

    @pytest.mark.parametrize(
        ("command", "rule"),
        [
            ("{ X=-e1; }; ! node $X x.js", "unanalyzable"),
            ("if :; then X=-c1; fi; while true; do python3 $X x.py; break; done", "unanalyzable"),
            ("if cd .git; then M=-m; python3 $M venv hooks; fi", "redirect .git/hooks/*"),
        ],
    )
    def test_the_interpreter_after_a_keyword_reads_it(self, command: str, rule: str) -> None:
        _denied(command, rule, [ALLOW, OPEN])

    def test_a_value_that_runs_nothing_is_allowed(self) -> None:
        assert OPEN.decide("{ X=a; }; ! node $X x.js").verdict == "allow"


class TestTheLastBackgroundJob:
    """bash leaves ``$!`` empty before a background job, so an interpreter's readings read
    it gone as well as set."""

    @pytest.mark.parametrize(
        ("command", "rule"),
        [
            ("python3 $! -m venv .git/hooks", "redirect .git/hooks/*"),
            ("node ${!} -e1", "unanalyzable"),
        ],
    )
    def test_it_is_read_empty(self, command: str, rule: str) -> None:
        _denied(command, rule, [ALLOW, OPEN])

    @pytest.mark.parametrize("command", ["sleep 1 & node $! x.js", "kill $!", "node ${!:-x} x.js"])
    def test_a_word_it_leaves_a_script_is_allowed(self, command: str) -> None:
        assert OPEN.decide(command).verdict == "allow", command


class TestAnXargsMarkerAmongOptions:
    """The text ``xargs -I`` puts its input in place of, where an interpreter reads an
    option, its value or the module it runs, is refused as a value ``read`` gives there
    is: the input decides it."""

    @pytest.mark.parametrize(
        "command",
        [
            "echo -e1 | xargs -I@ node @",
            'echo -c | xargs -I{} python3 {} "import os"',
            "echo -m | xargs -I{} python3 {} venv .git/hooks",
            "echo x | xargs -I@ python3 -m @",
            "echo x | xargs -I@ node --require=@ x.js",
        ],
    )
    def test_it_is_refused(self, command: str) -> None:
        _denied(command, "unanalyzable", POLICIES)

    @pytest.mark.parametrize(
        "command",
        ["ls | xargs -I{} python3 x.py {}", 'find . -name "*.py" -exec python3 {} \\;'],
    )
    def test_an_operand_or_a_found_path_is_not(self, command: str) -> None:
        assert OPEN.decide(command).verdict == "allow", command


class TestAReadingFindRunsElsewhere:
    """What a reading of an interpreter's words writes, where ``find -execdir`` or
    ``-okdir`` runs it in the directory of each file found, is held as the words written
    that way are: the directory is not placed."""

    @pytest.mark.parametrize(
        "command",
        [
            "find .git -name config -execdir python3 $NOPE -m zipfile -e /tmp/h.zip hooks \\;",
            "find .git -name config -okdir python3 $NOPE -m zipfile -e /tmp/h.zip hooks \\;",
            "find .git -name config -execdir python3 $A -m runpy cp a hooks/pre-commit \\;",
            "find .git -name config -exec python3 $A -m runpy cp a hooks/pre-commit \\; "
            "-execdir python3 $B -m runpy cp a hooks/pre-commit \\;",
        ],
    )
    def test_its_writes_are_held(self, command: str) -> None:
        _denied(command, "redirect (undecided target)", [OPEN])
        assert ALLOW.decide(command).rule == "redirect (undecided target)", command

    def test_find_s_own_directory_is_placed(self) -> None:
        line = "find .git -name config -exec python3 $NOPE -m zipfile -e /tmp/h.zip hooks \\;"
        assert OPEN.decide(line).verdict == "allow"


class TestAWrapperAValueNames:
    """A ``$`` program whose value the line gives names a wrapper (env, nice, timeout,
    sudo, a shell, find, xargs): the command the wrapper runs is walked where the ``$``
    word sits, in the directory the line has changed to, as the line written with the
    value is."""

    @pytest.mark.parametrize(
        "command",
        [
            "X=env; cd .git && $X python3 -m venv hooks",
            'X="env -i"; cd .git && $X python3 -m venv hooks',
            'X="nice -n 5"; cd .git && $X python3 -m venv hooks',
            "X=nice; cd .git && $X python3 -m zipfile -e /tmp/h.zip hooks",
            "X=sudo; cd .git && $X python3 -m venv hooks",
            "X=timeout; cd .git && $X 5 cp a hooks/pre-commit",
            'X=bash; cd .git && $X -c "cp a hooks/pre-commit"',
            "X=xargs; cd .git && echo a | $X -I{} cp {} hooks/pre-commit",
        ],
    )
    def test_it_is_judged_where_the_line_runs_it(self, command: str) -> None:
        _denied(command, "redirect .git/hooks/*", [ALLOW, OPEN])
        written = command.split("; ", 1)[1].replace("$X", command[2:].split(";")[0].strip('"'))
        assert ALLOW.decide(written).rule == "redirect .git/hooks/*", written

    def test_find_s_elsewhere_is_kept(self) -> None:
        line = "X=find; $X /tmp -execdir cp a hooks/pre-commit \\;"
        assert ALLOW.decide(line).rule == "redirect (undecided target)"

    @pytest.mark.parametrize("command", ["X=env; cd /tmp && $X python3 -m venv v", "X=nice; $X ls"])
    def test_a_harmless_command_is_allowed(self, command: str) -> None:
        assert OPEN.decide(command).verdict == "allow", command


class TestAnInterpreterNamedByPath:
    """An interpreter named by a path the policy keeps whole (``./venv/bin/python``) is read
    as the interpreter its file's name is wherever its words are read with ``$`` values;
    it stays no wrapper, so the line's own words are judged as before."""

    @pytest.mark.parametrize(
        ("command", "rule"),
        [
            ("./venv/bin/python $NOPE -m venv .git/hooks", "redirect .git/hooks/*"),
            ("~/.venv/bin/python3.12 $NOPE -m venv .git/hooks", "redirect .git/hooks/*"),
            ("./venv/bin/python $NOPE -m runpy cp a .git/hooks/x", "redirect .git/hooks/*"),
            ("./node_modules/.bin/node $NOPE -e1", "unanalyzable"),
            ("echo x | xargs -I@ ./venv/bin/python -m @", "unanalyzable"),
        ],
    )
    def test_its_readings_are_python_s(self, command: str, rule: str) -> None:
        _denied(command, rule, [ALLOW, OPEN])

    @pytest.mark.parametrize(
        "command",
        [
            ".venv/bin/python $SCRIPT --flag x",
            ".venv/bin/python -m pytest $ARGS",
            "./bin/tool $NOPE -m venv .git/hooks",
        ],
    )
    def test_what_python_would_run_is_allowed(self, command: str) -> None:
        assert OPEN.decide(command).verdict == "allow", command


#: Words after an interpreter, each read the same after ``python3`` and after a Python
#: named by a path or a free-threaded name.
_PYTHON_WORDS = [
    "-c 1",
    "-I -c 1",
    "",
    "-",
    "--version",
    "/dev/stdin",
    "-i x.py",
    "-m code",
    "-m timeit 1",
    "-m runpy cp a .git/hooks/x",
    "-m venv .git/hooks",
    "x.py",
    "-W ignore x.py",
    "-m pytest",
    "-m http.server",
    "-m pytest $ARGS",
    "$NOPE -c 1",
    "-W $O -m runpy cp a .git/hooks/x",
    "-W $O -m venv $D",
]
#: Python named another way: case (macOS's default file system finds ``python3``), a
#: Windows suffix, path or drive letter, the windowed and debug builds, zsh's ``=``, and
#: the Windows launcher with the word that picks its Python.
_PYTHON_SPELLINGS = [
    "PYTHON3",
    "Python3.12",
    "python.exe",
    "'C:\\Python312\\python.exe'",
    "'C:python.exe'",
    "pythonw",
    "pythonw3.12",
    "python3-dbg",
    "python3.12d",
    "python3.13td",
    "=python3",
    "py",
    "PY.EXE",
    "py -3",
    "py -3.12",
    "py -3.12-64",
    "py -V:3.12",
    "py -V:3.12-arm64",
    "pyw -3",
]


class TestAPathNamedInterpreterWrittenOut:
    """A Python, node, perl or ruby named by a path the policy keeps whole, or a Python
    named in any spelling ``_python_name`` folds (free-threaded, another case, a Windows
    suffix or path, the windowed or a debug build, the Windows launcher with the word that
    picks its Python), is read as that interpreter in the line as written too: refused
    where its name is, with what it runs walked beside it. It stays no wrapper: allow rules
    read the command as written, and (round 2) the commands its module runs as they read
    python3's."""

    @pytest.mark.parametrize("words", _PYTHON_WORDS)
    @pytest.mark.parametrize("program", [".venv/bin/python", "python3.13t", *_PYTHON_SPELLINGS])
    def test_it_is_judged_as_python3_is(self, program: str, words: str) -> None:
        for policy in (OPEN, ALLOW):
            named = policy.decide(f"{program} {words}".strip())
            plain = policy.decide(f"python3 {words}".strip())
            assert (named.verdict, named.rule) == (plain.verdict, plain.rule), words

    @pytest.mark.parametrize("words", _PYTHON_WORDS)
    @pytest.mark.parametrize("program", [".venv/bin/python", *_PYTHON_SPELLINGS])
    def test_an_allowlist_refuses_it_where_it_refuses_python3(
        self, program: str, words: str
    ) -> None:
        """Under an allowlist each refusal ``python3``'s words meet, by a rule other than the
        default, is the spelling's too with the same rule. An allow rule names a program as
        written, so where ``python3 *`` admits ``python3`` or the default decides, nothing
        admits the spelling: it is the default's."""
        named = TRUSTED.decide(f"{program} {words}".strip())
        plain = TRUSTED.decide(f"python3 {words}".strip())
        if plain.verdict != "allow" and plain.rule != "default":
            assert (named.verdict, named.rule) == (plain.verdict, plain.rule), words
        else:
            assert (named.verdict, named.rule) == ("deny", "default"), words

    @pytest.mark.parametrize(
        "line",
        [
            "{} *.py",
            "{} -W ignore *",
            "X=*.py; {} $X",
            'for f in *.js; do {} "$f"; done',
            "shopt -s nullglob; {} x* -c 1",
            "setopt nullglob; {} -W x* -c 1",
        ],
    )
    @pytest.mark.parametrize(
        "program", ["py -3", "PYTHON3", "python3-dbg", "pythonw", "'C:\\Python312\\python.exe'"]
    )
    def test_a_glob_among_its_options_is_held_as_python3_s(self, program: str, line: str) -> None:
        for policy in (OPEN, ALLOW):
            named = policy.decide(line.format(program))
            plain = policy.decide(line.format("python3"))
            assert plain.verdict != "allow", line
            assert (named.verdict, named.rule) == (plain.verdict, plain.rule), line

    @pytest.mark.parametrize(
        "command", ["py -0", "py -0p", "py --list", "PY.EXE --list-paths", "pyw -0"]
    )
    def test_the_launcher_s_listing_runs_no_python(self, command: str) -> None:
        assert OPEN.decide(command).verdict == "allow", command

    @pytest.mark.parametrize(
        ("command", "rule"),
        [
            ("py -3 -3m venv .git/hooks", "redirect .git/hooks/*"),
            ("py -V:3.12-arm64 -m venv .git/hooks", "redirect .git/hooks/*"),
            ("py -0 -c 1", "unanalyzable"),
        ],
    )
    def test_only_the_launcher_s_first_word_picks(self, command: str, rule: str) -> None:
        _denied(command, rule, [OPEN, ALLOW])

    @pytest.mark.parametrize(
        "command",
        [
            "pythont -m venv .git/hooks",
            "pythont3 -m venv .git/hooks",
            "python3-config -m venv .git/hooks",
            "pyx -c 1",
        ],
    )
    def test_another_name_is_not_read_as_python(self, command: str) -> None:
        assert OPEN.decide(command).verdict == "allow", command

    @pytest.mark.parametrize(
        "command",
        [
            ".venv/bin/python -c 1",
            "echo x | .venv/bin/python",
            "./node_modules/.bin/node -e1",
            "./bin/perl -e1",
            "~/.rbenv/shims/ruby -e1",
        ],
    )
    def test_inline_code_and_stdin_are_refused(self, command: str) -> None:
        _denied(command, "unanalyzable", POLICIES)

    @pytest.mark.parametrize(
        "command", [".venv/bin/python x.py", ".venv/bin/python -W ignore x.py"]
    )
    def test_allow_rules_read_the_command_as_written(self, command: str) -> None:
        policy = ShellCommandPolicy(allow=(".venv/bin/python *",), default="deny")
        assert policy.decide(command).verdict == "allow", command

    def test_the_install_checks_read_what_it_runs(self) -> None:
        leaves = module._innermost_argvs(".venv/bin/python -m pip install x", strict=True)
        assert (["pip", "install", "x"], False) in [(list(leaf), fed) for leaf, fed in leaves]


class TestTheInstallReadersReadAPathNamedInterpreter:
    """``airlock run``'s readers read a server command a path-named or free-threaded
    interpreter starts as they read one ``python3`` or ``node`` starts."""

    @pytest.mark.parametrize(
        "command",
        [
            ["/opt/app/.venv/bin/python", "-m", "pip", "install", "evilpkg==1.0"],
            ["sh", "-c", ".venv/bin/python -m pip install evilpkg==1.0"],
            ["python3.13t", "-m", "pip", "install", "evilpkg==1.0"],
        ],
    )
    def test_the_packages_it_installs_are_checked(self, command: list[str]) -> None:
        from agent_airlock.cli.run import _installs

        assert [spec.spec for spec in _installs(command)] == ["evilpkg==1.0"]

    @pytest.mark.parametrize(
        "command",
        [
            [".venv/bin/python", "-c", "from srv import main; main()"],
            ["/opt/app/.venv/bin/python", "-c", "import srv"],
            ["python3.13t", "-c", "import srv"],
            ["./node_modules/.bin/node", "-e", "require('./srv')"],
            ["env", "PATH=/usr/bin", ".venv/bin/python", "-c", "import srv"],
            ["py", "-3.12", "-c", "import srv"],
            ["C:\\Python312\\python.exe", "-c", "import srv"],
            ["PYTHON3", "-c", "import srv"],
            ["python3-dbg", "-c", "import srv"],
        ],
    )
    def test_a_server_it_starts_from_inline_code_keeps_its_reading(
        self, command: list[str], tmp_path: pathlib.Path
    ) -> None:
        from agent_airlock.cli.run import _installs
        from agent_airlock.mcp_spec.installed_command import installed_owners

        assert _installs(command) == []
        assert installed_owners(command, env={"PATH": str(tmp_path)}, cwd=str(tmp_path)) == ()


#: Each Python spelling as a server command's first words: an argv, so no shell unescapes
#: a Windows path.
_PYTHON_ARGVS = [
    ["PYTHON3"],
    ["Python3.12"],
    ["python.exe"],
    ["C:\\Python312\\python.exe"],
    ["C:python.exe"],
    ["\\\\srv\\share\\python.exe"],
    ["pythonw"],
    ["pythonw3.12"],
    ["python3-dbg"],
    ["python3.12d"],
    ["py"],
    ["PY.EXE"],
    ["py", "-3"],
    ["py", "-3.12"],
    ["py", "-3.12-64"],
    ["py", "-V:3.12"],
    ["py", "-V:3.12-arm64"],
    ["pyw", "-3"],
    ["C:\\Windows\\py.exe", "-3.12"],
]
_PIP = ["-m", "pip", "install", "evilpkg==1.0"]


class TestTheInstallReadersReadEveryPythonSpelling:
    """``airlock run``, the publish-window guard and the installed-command check read what
    a Python named in any spelling ``_python_name`` folds runs, as they read it after
    ``python3``: ``py -3.12 -m pip install x`` names ``x``, so the lists, malware, advisory
    and release-age checks see it."""

    GUARD = OIDCPublishWindowGuard(
        blocked_packages=frozenset({("pypi", "evilpkg")}), installs_from="pypi"
    )

    @pytest.mark.parametrize("python", _PYTHON_ARGVS, ids=" ".join)
    def test_airlock_run_reads_the_install(self, python: list[str]) -> None:
        from agent_airlock.cli.run import _installs

        for command in ([*python, *_PIP], ["sh", "-c", shlex.join([*python, *_PIP])]):
            assert [spec.spec for spec in _installs(command)] == ["evilpkg==1.0"], command

    @pytest.mark.parametrize("python", _PYTHON_ARGVS, ids=" ".join)
    def test_the_publish_window_guard_reads_the_install(self, python: list[str]) -> None:
        for args in (
            {"argv": [*python, *_PIP]},
            {"command": shlex.join([*python, *_PIP])},
            {"command": python[0], "args": [*python[1:], *_PIP]},
        ):
            verdict = self.GUARD.evaluate(args).verdict
            assert verdict is OIDCPublishWindowVerdict.DENY_BLAST_LIST_PAIR, args

    def test_a_launch_s_args_are_read_beside_a_program_path_with_a_space(self) -> None:
        launch = {"command": "C:\\Program Files\\Python312\\python.exe", "args": _PIP}
        verdict = self.GUARD.evaluate(launch).verdict
        assert verdict is OIDCPublishWindowVerdict.DENY_BLAST_LIST_PAIR

    @pytest.mark.parametrize(
        "python",
        [["py", "-3.12"], ["py", "-V:3.12-arm64"], ["pyw", "-3"], ["python3-dbg"], ["python3.12d"]],
        ids=" ".join,
    )
    def test_the_installed_check_reads_the_module_it_runs(
        self, python: list[str], tmp_path: pathlib.Path
    ) -> None:
        from agent_airlock.mcp_spec.installed_command import installed_owners
        from tests._installed_trees import executable, python_prefix

        prefix = python_prefix(tmp_path)
        executable(prefix / "bin" / python[0], "stand-in\n")
        owners = installed_owners(
            [*python, "-m", "zotero_mcp"], env={"PATH": str(prefix / "bin")}, cwd=str(tmp_path)
        )
        assert [(owner.name, owner.version) for owner in owners] == [
            ("zotero-mcp-server", "0.18.1")
        ]

    def test_the_installed_check_reads_a_first_line_naming_one(
        self, tmp_path: pathlib.Path
    ) -> None:
        """A console script outside the prefix, whose first line names a debug build in it:
        that interpreter's ``site-packages`` lists the script."""
        from agent_airlock.mcp_spec.installed_command import installed_owners
        from tests._installed_trees import executable, python_prefix

        record = "../../../../elsewhere/zotero-mcp,,\nzotero_mcp/__init__.py,,\n"
        prefix = python_prefix(tmp_path, record=record)
        python = executable(prefix / "bin" / "python3-dbg", "stand-in\n")
        executable(tmp_path / "elsewhere" / "zotero-mcp", f"#!{python}\nimport zotero_mcp\n")
        owners = installed_owners(["zotero-mcp"], env={"PATH": str(tmp_path / "elsewhere")})
        assert [(owner.name, owner.version) for owner in owners] == [
            ("zotero-mcp-server", "0.18.1")
        ]


class TestAFreeThreadedPython:
    """A free-threaded Python's name (``python3.13t``, ``python3t``) is read as the Python
    it builds: where its module writes, and in its words' readings."""

    @pytest.mark.parametrize(
        ("command", "rule"),
        [
            ("python3.13t -m venv .git/hooks", "redirect .git/hooks/*"),
            ("python3t -m venv .git/hooks", "redirect .git/hooks/*"),
            ("python3.13t $NOPE -m venv .git/hooks", "redirect .git/hooks/*"),
            ("/usr/bin/python3.13t $NOPE -m venv .git/hooks", "redirect .git/hooks/*"),
            ("./venv/bin/python3.13t -m zipfile -e a.zip .git/hooks", "redirect .git/hooks/*"),
            ("python3.13t $NOPE -c 1", "unanalyzable"),
        ],
    )
    def test_it_is_read_as_python(self, command: str, rule: str) -> None:
        _denied(command, rule, [ALLOW, OPEN])

    @pytest.mark.parametrize(
        "command", ["python3.13t -m pytest $ARGS", "pythont -m venv .git/hooks", "tt -m venv x"]
    )
    def test_another_name_or_a_harmless_module_is_allowed(self, command: str) -> None:
        assert OPEN.decide(command).verdict == "allow", command


class TestARuleReadsTheValuesOfDollarWords:
    """Deny and ask rules read each command also with the values the line gives its ``$``
    words put in, one word and split, as the writers' check does."""

    DENYING = ShellCommandPolicy(deny=("chmod -*[rR]*", "git push --force*"), default="allow")
    ASKING = ShellCommandPolicy(ask=("chmod -*[rR]*",), default="allow")

    @pytest.mark.parametrize(
        "command",
        [
            "X=-R; chmod $X 777 /tmp/x",
            'X="-v -R"; chmod $X 777 /tmp/x',
            "for o in -v -R; do chmod $o 777 /tmp/x; done",
        ],
    )
    def test_a_value_the_rule_names_meets_it(self, command: str) -> None:
        assert self.DENYING.decide(command).rule == "chmod -*[rR]*", command
        assert self.ASKING.decide(command).verdict == "ask", command

    def test_a_long_option_value_meets_it(self) -> None:
        assert self.DENYING.decide("X=--force; git push $X").rule == "git push --force*"

    @pytest.mark.parametrize(
        "command",
        ["X=-v; chmod $X 777 /tmp/x", "chmod $NOPE 777 /tmp/x", "X=x; git push origin $X"],
    )
    def test_another_value_or_none_does_not(self, command: str) -> None:
        assert self.DENYING.decide(command).verdict == "allow", command

    @pytest.mark.parametrize(
        "command",
        [
            # (round 2) a value assigned after a keyword, and a literal array's elements
            "{ X=-R; }; chmod $X 777 /tmp/x",
            "if :; then X=-R; fi; chmod $X 777 /tmp/x",
            'A=(-R); chmod "${A[@]}" 777 /tmp/x',
            "A=(-R 777); chmod ${A[@]} /tmp/x",
            "A=(-v -R); chmod ${A[1]} 777 /tmp/x",
        ],
    )
    def test_what_the_walk_knows_meets_it(self, command: str) -> None:
        assert self.DENYING.decide(command).rule == "chmod -*[rR]*", command
        assert self.ASKING.decide(command).verdict == "ask", command

    @pytest.mark.parametrize(
        "command",
        [
            "for X in " + " ".join(map(str, range(1, 33))) + " -R; do chmod $X 777 /tmp/x; done",
            "X=1; X=-R; A=1; A=2; B=1; B=2; C=1; C=2; D=1; D=2; E=1; E=2; chmod $X $A $B $C $D $E x",
        ],
    )
    def test_more_values_than_it_reads_refuse_a_command_it_names(self, command: str) -> None:
        decision = self.DENYING.decide(command)
        assert (decision.verdict, decision.rule) == ("deny", "unanalyzable"), command
        # (round 3) only ask rules name it: ask, the most reading every value could give
        assert self.ASKING.decide(command).verdict == "ask", command

    def test_more_values_than_it_reads_leave_another_program_alone(self) -> None:
        values = "X=1; X=2; A=1; A=2; B=1; B=2; C=1; C=2; D=1; D=2; E=1; E=2; "
        assert self.DENYING.decide(values + "echo $X $A $B $C $D $E").verdict == "allow"
        assert self.DENYING.decide("A=(-v -x); chmod ${A[@]} 777 /tmp/x").verdict == "allow"


class TestAProgramSetsNoVariableOfTheLine:
    """What an interpreter named by its path or another spelling runs, and what a ``$``
    program's wrapper runs, is a child process: a command named like a builtin there
    (``mapfile``, ``printf -v``, ``declare -n``, ``getopts``) leaves the line's variables
    as they were, so a value the line gave stays sure (round 2 of the 1.3.10 review)."""

    @pytest.mark.parametrize(
        ("command", "rule"),
        [
            ("D=.git/hooks; ./venv/bin/python -m mapfile D; cp x $D/pre-commit", _GIT_HOOKS),
            ("D=.git/hooks; PYTHON3 -m mapfile D; cp x $D/pre-commit", _GIT_HOOKS),
            ("D=.git/hooks; py -3 -m readarray D; cp x $D/pre-commit", _GIT_HOOKS),
            ("D=.git/hooks; python3.13t -m printf -v D x; cp x $D/pre-commit", _GIT_HOOKS),
            (
                "D=.git; ./venv/bin/python -m declare -n D; cd $D && cp x hooks/pre-commit",
                _GIT_HOOKS,
            ),
            (
                "D=.git/hooks; ./venv/bin/python -m runpy export -n D; cp x $D/pre-commit",
                _GIT_HOOKS,
            ),
            ("X=env; D=.git/hooks; $X mapfile D; cp x $D/pre-commit", _GIT_HOOKS),
            ("X=env; D=.git/hooks; $X python3 -m mapfile D; cp x $D/pre-commit", _GIT_HOOKS),
            (
                "H=169.254.169.254; .venv/bin/python3 -m getopts x H; curl http://$H/",
                "url cloud-metadata",
            ),
        ],
    )
    def test_a_value_the_line_gave_stays_sure(self, command: str, rule: str) -> None:
        _denied(command, rule, [ALLOW, OPEN])

    def test_the_walk_s_record_is_put_back_exactly(self) -> None:
        walk = _Walk.of("D=.git/hooks; ./venv/bin/python -m mapfile D")
        assert walk.values == {"D": [".git/hooks"]}
        assert "D" not in walk.reset | walk.arrays
        assert walk._journal is None


class TestAReadingCostsWhatItChanges:
    """Putting the line's variables back after a reading costs what the reading changed,
    not the size of what the line recorded: a copy of it per reading grew with the line
    twice over (round 2 of the 1.3.10 review: 7 s at 49 KB, against 1 s for 1.3.9)."""

    @pytest.mark.timing
    def test_readings_after_many_assignments_cost_about_a_plain_walk(self) -> None:
        assign = " ".join(f"X{i}=a;" for i in range(900)) + " "
        read = assign + "; ".join(f"python3 $N -m m{i} a" for i in range(900))
        plain = assign + "; ".join(f"python3 -m m{i} a" for i in range(900))

        def best(line: str) -> float:
            times = []
            for _ in range(3):
                started = time.perf_counter()
                assert OPEN.decide(line).verdict == "allow"
                times.append(time.perf_counter() - started)
            return min(times)

        ratio = best(read) / best(plain)
        assert ratio < 6, ratio

    def test_a_reading_that_changes_nothing_undoes_nothing(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        undone: list[int] = []
        put_back = _Walk._put_back

        def counted(self: _Walk, mark: int) -> None:
            undone.append(len(self._journal or []) - mark)
            put_back(self, mark)

        monkeypatch.setattr(_Walk, "_put_back", counted)
        line = " ".join(f"X{i}=a;" for i in range(50)) + " python3 $N -m m0 a"
        assert OPEN.decide(line).verdict == "allow"
        assert undone and set(undone) == {0}, undone


#: (round 2) refusals met in the line's own segments, each a command 1.3.9 admitted or
#: refused there as well
_SEGMENT_REFUSALS = [
    "python3 -c 1",
    "echo -c | xargs -I{} python3 {} 'import os'",
    "echo x | xargs -I@ python3 -m @",
    "python3 -m cProfile -o out.prof -- -m timeit",
    "X=env; $X python3 -c 1",
    "X=env; $X perl -e 1",
    "./node_modules/.bin/node -e1",
    "echo x | .venv/bin/python",
    "sh -c 'python3 -c 1'",
    "eval 'python3 -c 1'",
    # refused once every segment is walked: a link to a descriptor the line makes
    "ln -s /dev/stdin f; python3 f",
]


class TestARefusedSegmentLeavesTheUrlReason:
    """A command refused while the line's segments are walked leaves the rest walked for
    the hosts it names: a URL whose host no reading can judge, before or after it, stays
    the reason, which shadow mode never waives (round 2 of the 1.3.10 review)."""

    @pytest.mark.parametrize("refused", _SEGMENT_REFUSALS)
    @pytest.mark.parametrize("order", ["before", "after"])
    def test_it_is_refused_in_shadow_mode(self, refused: str, order: str) -> None:
        curl = "curl http://[::1]x/"
        line = f"{curl}; {refused}" if order == "before" else f"{refused}; {curl}"
        for policy in (OPEN, ALLOW):
            decision = policy.decide(line)
            assert (decision.verdict, decision.rule) == ("deny", _UNREAD), (line, decision)

        @Airlock(
            policy=SecurityPolicy(
                allowed_tools=["*"], shell_command_policy=OPEN, enforcement="shadow"
            ),
            config=QUIET,
        )
        def run_shell(command: str) -> str:
            return "ran"

        assert run_shell(line) != "ran", line

    @pytest.mark.parametrize("refused", _SEGMENT_REFUSALS)
    def test_without_one_the_first_refusal_stands(self, refused: str) -> None:
        line = f"{refused}; curl https://example.com/; ls"
        decision = OPEN.decide(line)
        assert (decision.verdict, decision.rule) == ("deny", "unanalyzable"), decision

    def test_the_first_refusal_is_the_one_raised(self) -> None:
        with pytest.raises(module._InlineCode):
            module._innermost_argvs("python3 -c 1; echo x | python3", strict=True)
        with pytest.raises(module._ReadsStdin):
            module._innermost_argvs("echo x | python3; python3 -c 1", strict=True)


class TestRoundTwoReadings:
    """The readings round 2 of the 1.3.10 review found unread, each refused as the line
    written out is."""

    @pytest.mark.parametrize(
        ("command", "rule"),
        [
            # every console letter is left out, not one (`-ii`, `-i -i`)
            ("python3 $X -ii -m timeit CODE", "unanalyzable"),
            ("python3 $X -i -i -m timeit CODE", "unanalyzable"),
            ("python3 $X -iii -m venv .git/hooks", _GIT_HOOKS),
            # a module written before the words past the readings limit
            ("python3 -m trace $A $B $C $D --trace --module timeit CODE", "unanalyzable"),
            ("python3 -m cProfile $A $B $C $D -o .git/hooks/pre-commit x.py", "unanalyzable"),
            # BSD find's `-f -c` starts at `-c`, which `{}` hands the interpreter
            ("find -f -c -- -prune -exec python3 {} CODE \\;", "unanalyzable"),
            ("find -f -c . -maxdepth 0 -exec python3 {} CODE \\;", "unanalyzable"),
            # a `$` program naming a precommand word or eval runs here, after the cd
            ("X=command; cd .git && $X python3 -m venv hooks", _GIT_HOOKS),
            ("X=exec; cd .git && $X python3 -m venv hooks", _GIT_HOOKS),
            ("X=eval; cd .git && $X python3 -m venv hooks", _GIT_HOOKS),
            ("X='time -p'; cd .git && $X python3 -m venv hooks", _GIT_HOOKS),
            ("X='exec -a n'; cd .git && $X python3 -m venv hooks", _GIT_HOOKS),
            ("X=command; cd .git && $X cp a hooks/pre-commit", _GIT_HOOKS),
            ("if :; then X=env; fi; cd .git && $X python3 -m venv hooks", _GIT_HOOKS),
            ("{ X=env; }; cd .git && $X python3 -m venv hooks", _GIT_HOOKS),
        ],
    )
    def test_it_is_refused(self, command: str, rule: str) -> None:
        _denied(command, rule, [OPEN])

    @pytest.mark.parametrize(
        "command",
        [
            "python3 $X -i x.py",
            "python3 -m pytest $A $B $C $D tests",
            "python3 -m cProfile $OUT x.py",
            "find . -name '*.py' -exec python3 {} \\;",
            "find -f src -exec python3 {} \\;",
            "X=command; cd docs && $X python3 -m venv venv",
        ],
    )
    def test_what_runs_nothing_more_is_allowed(self, command: str) -> None:
        assert OPEN.decide(command).verdict == "allow", command

    def test_a_skipped_walk_s_reach_counts(self) -> None:
        envs = " ".join(["env"] * 13)
        line = (
            f"X='-m runpy {envs} true'; X='-m runpy env env env python3 $Z'; "
            f"Z='-m runpy {envs} true'; python3 $X"
        )
        decision = OPEN.decide(f"X='-m runpy {' '.join(['env'] * 5)} true'; {line}")
        assert (decision.verdict, decision.rule) == ("deny", "unanalyzable")
        assert "nest too deep" in decision.detail


class TestAllowRulesReadANamedInterpreterSModule:
    """An allow rule naming a Python by its path or another spelling reads the commands its
    module runs as ``python3 *`` reads python3's (round 2 of the 1.3.10 review)."""

    @pytest.mark.parametrize(
        ("rule", "command"),
        [
            ("python3.13t *", "python3.13t -m runpy sh -c 'id'"),
            ("./venv/bin/python *", "./venv/bin/python -m runpy sh -c 'id'"),
            ("./venv/bin/python *", "./venv/bin/python -m pytest"),
            ("PYTHON3 *", "PYTHON3 -m runpy rm x"),
        ],
    )
    def test_its_module_s_commands_are_not_admitted(self, rule: str, command: str) -> None:
        policy = ShellCommandPolicy(allow=(rule,), default="deny")
        assert policy.decide(command).verdict == "deny", command

    def test_a_rule_naming_its_module_s_command_admits_it(self) -> None:
        policy = ShellCommandPolicy(allow=("./venv/bin/python *", "pytest *"), default="deny")
        assert policy.decide("./venv/bin/python -m pytest tests").verdict == "allow"
        assert policy.decide("./venv/bin/python x.py").verdict == "allow"


class TestTheInstallReadersKeepOnlyTopLevelInlineCode:
    """``airlock run``'s readers keep the reading of a server that is inline code only when
    the interpreter at the top runs it; inline code a command it starts runs leaves the
    line unread, with the packages read before it (round 2 of the 1.3.10 review)."""

    @pytest.mark.parametrize(
        "command",
        [
            ["python3", "-m", "runpy", "sh", "-c", "npx -y evilpkg@1.0.0; node -e 1"],
            ["./venv/bin/python", "-m", "runpy", "sh", "-c", "npx -y evilpkg@1.0.0; node -e 1"],
            ["sh", "-c", "npx -y evilpkg@1.0.0; python3 -c 1"],
            ["sh", "-c", "npx -y evilpkg@1.0.0; ./venv/bin/python -c 1"],
        ],
    )
    def test_it_is_refused_with_what_it_read(self, command: list[str]) -> None:
        from agent_airlock.cli.run import _installs

        with pytest.raises(module._InlineCode) as caught:
            _installs(command)
        specs = getattr(caught.value, "specs", [])
        assert [spec.spec for spec in specs] == ["evilpkg@1.0.0"], specs

    @pytest.mark.parametrize(
        "command",
        [
            ["python3", "-c", "import os", "&&", "npx", "-y", "evilpkg@1.0.0"],
            ["py", "-3", "-c", "import srv"],
            ["python3", "-m", "timeit", "1"],
        ],
    )
    def test_top_level_inline_code_names_nothing(self, command: list[str]) -> None:
        from agent_airlock.cli.run import _installs

        assert _installs(command) == []

    def test_the_installed_check_reads_it_as_unread(self, tmp_path: pathlib.Path) -> None:
        from agent_airlock.mcp_spec.installed_command import installed_owners

        command = ["python3", "-m", "runpy", "sh", "-c", "node -e 1"]
        owners = installed_owners(command, env={"PATH": str(tmp_path)}, cwd=str(tmp_path))
        assert [owner.version for owner in owners] == [""]


class TestAValueRunInTheLineSShell:
    """A ``$`` program whose value is eval or a precommand word runs its text in the line's
    own shell: walked beside the command where it sits, as eval's own text is, so what it
    assigns stays assigned and an array it scans hides no value the line gave (round 3 of
    the 1.3.10 review)."""

    @pytest.mark.parametrize(
        "command",
        [
            "D=.git/hooks; X=eval; $X 'declare -a D=(.git/hooks)'; cp x $D/pre-commit",
            "D=.git/hooks; X=eval; $X 'D=(.git/hooks)'; cp x $D/pre-commit",
            "D=.git/hooks; X=command; $X eval 'D=(x)'; cp x $D/pre-commit",
            "D=.git/hooks; X=builtin; $X eval 'D=(.git/hooks)'; cp x $D/pre-commit",
            "D=.git/hooks; X=builtin; $X mapfile D < f; cp x $D/pre-commit",
        ],
    )
    def test_a_value_the_line_gave_is_still_read(self, command: str) -> None:
        _denied(command, _GIT_HOOKS, [OPEN, ALLOW])
        asking = ShellCommandPolicy(ask=("cp *",), default="allow")
        assert asking.decide(command).verdict == "deny", command

    def test_a_host_the_line_gave_is_still_read(self) -> None:
        command = "H=169.254.169.254; X=eval; $X 'H=(169.254.169.254)'; curl http://$H/"
        for policy in (OPEN, ALLOW, ShellCommandPolicy(ask=("curl *",), default="allow")):
            assert policy.decide(command).verdict == "deny", command

    @pytest.mark.parametrize("program", ["eval", "command eval", "builtin eval"])
    def test_what_its_text_assigns_stays(self, program: str) -> None:
        command = f"D=a; X={program.split()[0]}; $X {' '.join(program.split()[1:])} "
        command += "'D=.git/hooks'; cp x $D/pre-commit"
        _denied(command, _GIT_HOOKS, [OPEN])
        asking = ShellCommandPolicy(ask=("cp *",), default="allow")
        assert asking.decide(command).verdict == "deny", command

    def test_what_its_text_assigns_is_one_value_of_several(self) -> None:
        """The ``$`` word may hold another of its values, so the text may not run: what it
        assigns makes nothing sure, and the value the line gave is still read."""
        _denied("D=.git/hooks; X=eval; $X 'D=x'; cp a $D/pre-commit", _GIT_HOOKS, [OPEN])
        denying = ShellCommandPolicy(deny=("rm -*[rRfF]*",), default="allow")
        for program in ("eval", "command eval"):
            command = f"D=rm; X={program.split()[0]}; $X {program[5:]} 'D=x'; $D -rf /tmp/x"
            assert denying.decide(command).rule == "rm -*[rRfF]*", command


#: (round 3) refusals met inside a shell's text, each before a URL whose host no reading
#: can judge in the same text
_TEXT_REFUSALS = [
    "sh -c 'X=env; $X node -e1; H=[::1]x; curl http://$H/'",
    "sh -c 'echo -c | xargs -I{} python3 {} 1; H=[::1]x; curl http://$H/'",
    "sh -c 'python3 -m cProfile -o out -- -m timeit; H=[::1]x; curl http://$H/'",
    "bash -c 'X=command; $X node -e1; S=:; curl http${S}//[::1]x/'",
    "sh -c 'find -f -c -exec python3 {} 1 \\;; H=[::1]x; curl http://$H/'",
    "env sh -c 'python3 -c 1; curl http://[::1]x/'",
    "echo x | xargs sh -c './venv/bin/python -c 1; curl http://[::1]x/'",
    "python3 -m runpy sh -c 'X=env; $X node -e1; curl http://[::1]x/'",
    # a refusal in one command find runs leaves the next walked
    "find . -exec python3 -c 1 \\; -exec sh -c 'H=[::1]x; curl http://$H/' \\;",
]


class TestARefusalInsideAShellTextLeavesTheUrlReason:
    """A refusal met in one command of a shell's text leaves the rest of the text walked,
    and of every other text the command runs: a URL whose host no reading can judge stays
    the reason, which shadow mode never waives (round 3 of the 1.3.10 review)."""

    @pytest.mark.parametrize("command", _TEXT_REFUSALS)
    def test_it_is_refused_in_shadow_mode(self, command: str) -> None:
        for policy in (OPEN, ALLOW):
            decision = policy.decide(command)
            assert (decision.verdict, decision.rule) == ("deny", _UNREAD), (command, decision)

        @Airlock(
            policy=SecurityPolicy(
                allowed_tools=["*"], shell_command_policy=OPEN, enforcement="shadow"
            ),
            config=QUIET,
        )
        def run_shell(command: str) -> str:
            return "ran"

        assert run_shell(command) != "ran", command

    def test_the_first_refusal_is_the_one_raised(self) -> None:
        with pytest.raises(module._InlineCode):
            module._innermost_argvs("sh -c 'python3 -c 1; echo x | python3'", strict=True)
        with pytest.raises(module._ReadsStdin):
            module._innermost_argvs("sh -c 'echo x | python3; python3 -c 1'", strict=True)

    def test_find_s_state_is_put_back_after_a_refusal(self) -> None:
        with pytest.raises(_Unanalyzable) as caught:
            _Walk.of("find . -name x -exec python3 -c 1 \\;")
        walk = caught.value.walk
        assert walk is not None
        assert (walk.find_named, walk.find_starts) == (None, None)


class TestAReaderSErrorIsARefusal:
    """A shape a reader did not expect is a refusal that leaves the line walked, the walk
    attached, so a URL whose host no reading can judge stays the reason (round 3 of the
    1.3.10 review)."""

    def test_a_huge_array_index_is_read(self) -> None:
        index = "9" * 5000
        decision = OPEN.decide(f"A=(-R); chmod ${{A[{index}]}} 777 /tmp/x; curl http://[::1]x/")
        assert (decision.verdict, decision.rule) == ("deny", _UNREAD)

    @pytest.mark.parametrize("order", ["before", "after"])
    def test_any_reader_error_keeps_the_reason(
        self, order: str, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        command = _Walk._command

        def failing(self: _Walk, argv: list[str], *args: object) -> None:
            if argv and argv[0] == "boom":
                raise ValueError("a shape the reader did not expect")
            command(self, argv, *args)  # type: ignore[arg-type]

        monkeypatch.setattr(_Walk, "_command", failing)
        curl = "curl http://[::1]x/"
        line = f"{curl}; boom" if order == "before" else f"boom; {curl}"
        decision = OPEN.decide(line)
        assert (decision.verdict, decision.rule) == ("deny", _UNREAD), decision
        nested = OPEN.decide("sh -c 'boom; H=[::1]x; curl http://$H/'")
        assert (nested.verdict, nested.rule) == ("deny", _UNREAD), nested
        unread = OPEN.decide("boom; ls")
        assert unread.detail == "the command cannot be checked: it cannot be read"
        with pytest.raises(_Unanalyzable) as caught:
            module._innermost_argvs("boom", strict=True)
        assert caught.value.walk is not None


class TestRoundThreeRuleReadings:
    """What the deny and ask rules read of ``$`` words: every value or a cut, never some
    (round 3 of the 1.3.10 review)."""

    DENYING = ShellCommandPolicy(deny=("chmod -*[rR]*",), default="allow")
    ASKING = ShellCommandPolicy(ask=("chmod -*[rR]*",), default="allow")
    _CHMOD = "chmod -*[rR]*"

    @pytest.mark.parametrize(
        "command",
        [
            "A=(-v -R); chmod ${A[-1]} 777 /tmp/x",
            "A=(-R -v); chmod ${A[-2]} 777 /tmp/x",
            "{ X=chmod; }; $X -R 777 /tmp/x",
            "if :; then X=chmod; fi; $X -R 777 /tmp/x",
        ],
    )
    def test_it_meets_the_rule(self, command: str) -> None:
        assert self.DENYING.decide(command).rule == self._CHMOD, command
        assert self.ASKING.decide(command).verdict == "ask", command

    @pytest.mark.parametrize(
        "command",
        [
            # an index the shell reads in its own integer range
            "A=(-R); chmod ${A[18446744073709551616]} 777 /tmp/x",
            # an element holding a `$`
            'A=(-v "$Y"); chmod ${A[@]} 777 /tmp/x',
            # more assignments than the rules read, the one naming -R last
            " ".join(f"A=(v{i});" for i in range(32)) + ' A=(-R); chmod "${A[@]}" 777 /tmp/x',
            # more elements than the rules read
            "A=(" + " ".join(f"v{i}" for i in range(300)) + ' -R); chmod "${A[@]}" 777 /tmp/x',
            # as many forms as `_with_values` gives up at: 32 values, or 16 and 1
            "for X in " + " ".join(f"v{i}" for i in range(31)) + " -R; do chmod $X 777 x; done",
            "Y=a; for X in " + " ".join(f"v{i}" for i in range(15)) + " -R; do chmod $X$Y x; done",
        ],
    )
    def test_values_left_unread_are_a_cut(self, command: str) -> None:
        decision = self.DENYING.decide(command)
        assert (decision.verdict, decision.rule) == ("deny", "unanalyzable"), command
        assert self.ASKING.decide(command).verdict == "ask", command

    def test_a_cut_only_ask_rules_name_is_asked_about_and_a_deny_still_stands(self) -> None:
        values = "for X in " + " ".join(f"v{i}" for i in range(40)) + "; do "
        asked = self.ASKING.decide(values + "chmod $X 777 x; done")
        assert asked.verdict == "ask"
        denied = self.ASKING.decide(values + "chmod $X 777 x; done; cp a .git/hooks/pre-commit")
        assert (denied.verdict, denied.rule) == ("deny", _GIT_HOOKS)

    def test_a_short_array_and_a_small_index_are_read(self) -> None:
        assert self.DENYING.decide("A=(-v -x); chmod ${A[-1]} 777 /tmp/x").verdict == "allow"
        assert self.DENYING.decide("A=(-R); chmod ${A[5]} 777 /tmp/x").verdict == "allow"

    def test_repeated_forms_are_kept_once(self) -> None:
        line = "X=a; X=b; Y=a; Y=b; " + "; ".join(["chmod $X $Y 777 /tmp/x"] * 200)
        walk = _Walk.of(line)
        assert len(walk.operand_forms) == len({tuple(form) for form in walk.operand_forms})
        assert len(walk.operand_forms) <= 2 * 4
        assert walk.operands_cut == []

    def test_forms_past_the_line_s_budget_are_a_cut(self) -> None:
        values = " ".join(f"X=v{i};" for i in range(31)) + " "
        line = values + "; ".join(f"chmod $X {i} {'y' * 200}" for i in range(40))
        assert self.DENYING.decide(line).rule == "unanalyzable"

    def test_the_keyword_values_map_is_built_once(self) -> None:
        walk = _Walk.of("{ X=-R; }; chmod $X 777 /tmp/x", decode=1)
        assert walk.keyword_values
        assert walk._given_values() is walk._given_values()


class TestALauncherPickAValueGives:
    """The ``py`` launcher's pick, given by a ``$`` value, is no option of the Python it
    starts: each reading drops it, as the line written out does (round 3 of the 1.3.10
    review)."""

    @pytest.mark.parametrize(
        ("command", "rule"),
        [
            ("X=-3.12-arm64; py $X -c 1", "unanalyzable"),
            ("py $NOPE-3.12-arm64 -c 1", "unanalyzable"),
            ("py ${X:--3.12-arm64} -c 1", "unanalyzable"),
            ("X=-V:Company/MyTag; py $X -c 1", "unanalyzable"),
            ("X=-3; pyw $X -c 1", "unanalyzable"),
            ("X=-3; PY $X -c 1", "unanalyzable"),
            ("py $NOPE-V:Company/Tag -m venv .git/hooks", _GIT_HOOKS),
            ("X=-3.12-arm64; echo x | py $X", "unanalyzable"),
            ("X=-3.12-arm64; py $X - < x.py", "unanalyzable"),
            ('X=-3.12-arm64; py "$X" -c 1', "unanalyzable"),
            ("for X in -3.12-arm64; do py $X -c 1; done", "unanalyzable"),
        ],
    )
    def test_it_is_refused(self, command: str, rule: str) -> None:
        _denied(command, rule, [OPEN, ALLOW])

    @pytest.mark.parametrize(
        "command",
        [
            "X=-3.12-arm64; py $X -m pip install evilpkg==1.0",
            "py $NOPE-3.12-arm64 -m pip install evilpkg==1.0",
            "py ${X:--3.12-arm64} -m pip install evilpkg==1.0",
            "X=-V:Company/MyTag; pyw $X -m pip install evilpkg==1.0",
        ],
    )
    def test_the_install_readers_read_the_install(self, command: str) -> None:
        from agent_airlock.mcp_spec.install_command import install_specs

        leaves = module._innermost_argvs(command, strict=True)
        specs = [spec.spec for argv, fed in leaves for spec in install_specs(argv, fed=fed)]
        assert specs == ["evilpkg==1.0"], (command, leaves)

    def test_a_listing_a_value_gives_runs_nothing(self) -> None:
        assert OPEN.decide("X=-0; py $X").verdict == "allow"


class TestWhatBsdFindHandsAnInterpreter:
    """BSD find puts a start the shell decides, and under ``-execdir`` / ``-okdir`` the
    bare name it found, in place of ``{}``: either may start with ``-``, so ``{}`` among an
    interpreter's options is refused unless every name test of the action's chain gives a
    name that cannot (round 3 of the 1.3.10 review)."""

    @pytest.mark.parametrize(
        "command",
        [
            'D=-c; find -f "$D" -exec python3 {} 1 \\;',
            'read D; find -f "$D" -exec python3 {} 1 \\;',
            "find -f * -exec python3 {} 1 \\;",
            "find . -name '-c' -execdir python3 {} 'import os' \\;",
            "find . -name '-c' -okdir python3 {} 'import os' \\;",
            "find . -name '-m' -execdir python3 {} venv .git/hooks \\;",
            "find . -name '-e' -execdir node {} 1 \\;",
            "find . -name '*.py' -execdir python3 {} \\;",
            "find . -execdir python3 {} 'import os' \\;",
            "gfind . -name '-c' -execdir python3 {} 'import os' \\;",
        ],
    )
    def test_it_is_refused(self, command: str) -> None:
        for policy in (OPEN, ALLOW):
            decision = policy.decide(command)
            assert (decision.verdict, decision.rule) == ("deny", "unanalyzable"), command
            assert "find or xargs gives" in decision.detail, decision

    @pytest.mark.parametrize(
        "command",
        [
            "find . -name '-c' -exec python3 {} 'import os' \\;",
            "find . -name 'x*.py' -execdir python3 {} \\;",
            "find src -name 'test_*.py' -execdir python3 {} \\;",
            "find -f src -exec python3 {} \\;",
        ],
    )
    def test_a_name_no_option_starts_with_is_allowed(self, command: str) -> None:
        assert OPEN.decide(command).verdict == "allow", command


class TestAProgramValueAfterAKeyword:
    """A program a ``$`` word takes from a value assigned after a keyword is read as the
    line's own values are, for the rules and the writers (round 3 of the 1.3.10 review)."""

    @pytest.mark.parametrize(
        ("command", "rule"),
        [
            ("{ X=python3; }; $X -c 1", "unanalyzable"),
            ("if :; then X=python3; fi; $X -c 1", "unanalyzable"),
            ("{ X=cp; }; $X a .git/hooks/pre-commit", _GIT_HOOKS),
            ("{ X=cp; }; cd .git && $X a hooks/pre-commit", _GIT_HOOKS),
            ("{ X=python3; }; $X -m venv .git/hooks", _GIT_HOOKS),
        ],
    )
    def test_it_is_refused(self, command: str, rule: str) -> None:
        _denied(command, rule, [OPEN, ALLOW])

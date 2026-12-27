"""1.4.0: shadow mode never waives a shell command the policy could not read.

Under ``SecurityPolicy(enforcement="shadow")`` a refusal from step 2 on is recorded and the
call runs, except input a gate could not read. The shell policy answers every command it
cannot check with rule ``unanalyzable``. Since 1.4.0 the ones it could not read at all are
marked (``ShellCommandDecision.unreadable``): a NUL character, a value that is neither text
nor an argv, bytes that are not UTF-8, a reader failure, a URL host no reading can decide,
and the nesting limits (separately judged commands, wrappers, Python modules, expansions and
subscripts). Step 2.77 gives their refusal the rule id ``shell_command:uninspectable_argument``
(``shell_command:unreadable_host`` for a host), which shadow mode never waives.

A line the policy reads but cannot follow (command substitution, inline code, an unclosed
quote, an empty line, more values or ``file:`` text than it reads) is still recorded and runs,
ordinary loops included. After any refusal (a deny rule, a read or write it keeps from
commands, a reason it cannot follow) the policy still reads on, past each command it cannot
follow and through the URL hosts of a reading it stopped judging, only to find a part it could
not read, and the first refusal keeps its words. Where a line of text cannot be split into
commands, that first reason decides for the line and the lines after it; whole commands on the
lines before the scanner's stop are read, and a heredoc line is read past nothing.
Enforcing mode answers as before: the same block reason, error, fix hints and metadata.
"""

from __future__ import annotations

import contextlib
import json
import shlex
import tempfile
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Literal

import pytest

from agent_airlock import Airlock, AirlockConfig, SecurityPolicy
from agent_airlock import shell_command_policy as scp
from agent_airlock.audit_summary import iter_audit_records
from agent_airlock.doors.engine import DecisionEngine
from agent_airlock.guards import GuardBinding
from agent_airlock.shell_command_policy import ShellCommandPolicy

MARKER = "shell_command:uninspectable_argument"
HINTS = [
    "Write the command as plain words: no command substitution, inline code (-c, -e) or "
    "program read from a pipe; a command that cannot be checked is refused",
    "Continue without it, or tell the user",
]

TOO_MANY = "; ".join(f"su -c 'ls {i}'" for i in range(65))
EXPANSIONS = "X=1; echo " + "${X:" * 200 + "1" + "}" * 200
MODULES = "python3 -m " + " ".join(["runpy"] * 20) + " x"
SUBSCRIPTS = "(( a" + "[a" * 300 + "]" * 300 + " = 1 ))"
WRAPPERS = "nice " * 20 + "ls"
#: One word naming many ``file:`` URLs, each of whose paths runs to the end of the word.
FILE_URLS = "cat " + ",".join(f"file:///srv/data/part-{i:04d}.csv" for i in range(80))
#: A URL whose host no reading can decide.
HOST = "curl http://[::1]x/"
#: A loop whose interpreter words take more values than the policy reads, once the walk
#: reads them again for a compound command (``_interpreter_values_again``).
LOOP = "for f in a b c d; do python3 b.py --in $f --out o/$f --map m/$f; done"
READ_DENIED = (
    "`cat` reads a path the policy keeps from shell commands (credentials, keys, agent "
    "configuration, a process environment, or a home or root directory above them)"
)

#: Commands the policy could not read at all, and the reason its refusal gives.
UNREADABLE = [
    pytest.param("ls\x00 -la", "it holds a NUL character", id="nul-line"),
    pytest.param(["ls", "a\x00b"], "it holds a NUL character", id="nul-argv"),
    pytest.param(b"\xff\xfe ls", "it is not UTF-8 text", id="not-utf8"),
    pytest.param({"a": 1}, "it is a dict, not text or an argv list", id="dict"),
    pytest.param(["ls", 1], "it is a list, not text or an argv list", id="argv-with-a-number"),
    pytest.param(TOO_MANY, "it nests too many commands to check", id="too-many-commands"),
    pytest.param(WRAPPERS, "its wrappers nest too deep", id="wrappers"),
    pytest.param(EXPANSIONS, "its expansions nest too deep to read", id="expansions"),
    pytest.param(MODULES, "its modules nest too deep", id="python-modules"),
    pytest.param(SUBSCRIPTS, "its subscripts nest too deep to read", id="subscripts"),
]

#: (1.4.0 round 1) A command whose first reason it cannot follow, but which shadow mode reads
#: as unreadable: a quote not closed, so no reading can tell where its text ends.
UNREAD_IN_SHADOW_MODE = [
    pytest.param("echo 'abc", "it has an unclosed quote", id="unclosed-quote"),
    pytest.param('echo "abc', "it has an unclosed quote", id="unclosed-double-quote"),
    pytest.param("echo $'abc", "it has an unclosed quote", id="unclosed-ansi-c-quote"),
    pytest.param(
        "echo $(id", "it uses command or process substitution", id="unclosed-substitution"
    ),
]

#: Commands the policy reads but cannot follow: shadow mode records them and they run.
CANNOT_FOLLOW = [
    pytest.param("echo $(whoami)", "it uses command or process substitution", id="substitution"),
    pytest.param("python3 -c 'print(1)'", "it runs inline code (-c)", id="inline-code"),
    pytest.param("", "it is empty", id="empty"),
    # (review round 1) budgets an ordinary line can reach stay waivable
    pytest.param(
        "for f in a b c d; do python3 b.py --in $f --out o/$f --map m/$f; done",
        "its words take more values than the policy reads",
        id="python-loop",
    ),
    pytest.param(
        "for f in a b c d; do node build.js --in $f --out dist/$f --map dist/$f.map; done",
        "its words take more values than the policy reads",
        id="node-loop",
    ),
    pytest.param(
        "for env in dev staging prod; do for r in us eu; do python3 deploy.py --env $env "
        "--region $r --tag $env-$r; done; done",
        "its words take more values than the policy reads",
        id="python-deploy-loop",
    ),
    pytest.param(
        "for env in dev staging prod; do for r in us eu; do node deploy.js --env $env "
        "--region $r --tag $env-$r; done; done",
        "its words take more values than the policy reads",
        id="node-deploy-loop",
    ),
    pytest.param(
        "X=a; X=b; node $X $X $X $X $X $X",
        "its words take more values than the policy reads",
        id="word-values",
    ),
    pytest.param(
        "X=a; X=b; X=c; X=d; node $X$X$X$X",
        "a word takes a value the shell computes",
        id="word-texts",
    ),
    pytest.param(FILE_URLS, "it names more file: URL text than the check reads", id="file-urls"),
]


def _policy(mode: Literal["enforce", "shadow"], **fields: Any) -> SecurityPolicy:
    return SecurityPolicy(
        allowed_tools=["*"],
        shell_command_policy=ShellCommandPolicy(default="allow", **fields),
        enforcement=mode,
    )


def _call(
    tmp_path: Path, mode: Literal["enforce", "shadow"], command: Any, **fields: Any
) -> tuple[Any, list[dict[str, Any]], list[str]]:
    """The tool's answer, its audit records and what its body saw, under ``mode``."""
    log = Path(tempfile.mkdtemp(prefix=f"{mode}-", dir=tmp_path)) / "audit.jsonl"
    ran: list[str] = []

    @Airlock(policy=_policy(mode, **fields), config=AirlockConfig(audit_log_path=log))
    def run_shell(command: Any) -> str:
        ran.append("ran")
        return "ran"

    answer = run_shell(command)
    return answer, list(iter_audit_records(log)), ran


def _refusal(why: str) -> dict[str, Any]:
    """The enforcing refusal of a command that cannot be checked, as 1.3.9 gave it."""
    reason = f"the command cannot be checked: {why} (argument 'command')"
    return {
        "success": False,
        "status": "blocked",
        "error": f"AIRLOCK_BLOCK: Policy violation for 'run_shell'. {reason}",
        "block_reason": "policy_violation",
        "fix_hints": HINTS,
        "metadata": {
            "function": "run_shell",
            "policy": "ShellCommandPolicy",
            "violation_reason": reason,
            "violation_type": "shell_command_unanalyzable",
        },
    }


class TestTheDecision:
    """The policy marks a command it could not read, and only that."""

    @pytest.mark.parametrize(("command", "why"), UNREADABLE)
    def test_an_unreadable_command_is_marked(self, command: Any, why: str) -> None:
        decision = ShellCommandPolicy(default="allow").decide(command, shadow=True)
        assert (decision.verdict, decision.rule) == ("deny", "unanalyzable")
        assert decision.detail == f"the command cannot be checked: {why}"
        assert decision.unreadable is True

    @pytest.mark.parametrize(("command", "why"), CANNOT_FOLLOW)
    def test_a_command_it_cannot_follow_is_not_marked(self, command: Any, why: str) -> None:
        decision = ShellCommandPolicy(default="allow").decide(command, shadow=True)
        assert (decision.verdict, decision.rule) == ("deny", "unanalyzable")
        assert decision.detail == f"the command cannot be checked: {why}"
        assert decision.unreadable is False

    @pytest.mark.parametrize(("command", "why"), UNREAD_IN_SHADOW_MODE)
    def test_an_unclosed_quote_is_marked_only_under_shadow_mode(
        self, command: str, why: str
    ) -> None:
        policy = ShellCommandPolicy(default="allow")
        for shadow, marked in ((True, True), (False, False)):
            decision = policy.decide(command, shadow=shadow)
            assert (decision.verdict, decision.rule) == ("deny", "unanalyzable")
            assert decision.detail == f"the command cannot be checked: {why}"
            assert decision.unreadable is marked

    def test_other_verdicts_are_not_marked(self) -> None:
        policy = ShellCommandPolicy(default="allow", deny=("rm *",), ask=("git push *",))
        for line in ("ls -la", "rm -f x", "git push origin main"):
            assert policy.decide(line, shadow=True).unreadable is False

    @pytest.mark.parametrize("error", [ValueError, KeyError, IndexError, AttributeError])
    def test_a_reader_failure_is_marked(
        self, monkeypatch: pytest.MonkeyPatch, error: type[Exception]
    ) -> None:
        # (review round 1) any reader failure, not only the five it caught before
        def fail(*args: Any, **kwargs: Any) -> Any:
            raise error("a shape the reader did not expect")

        monkeypatch.setattr(scp._Walk, "of", fail)
        decision = ShellCommandPolicy(default="allow").decide("ls", shadow=True)
        assert decision.detail == "the command cannot be checked: it cannot be read"
        assert decision.unreadable is True

    def test_a_nested_unreadable_command_marks_the_line(self) -> None:
        # su's own command is judged as a decision of its own; its budget is the line's
        decision = ShellCommandPolicy(default="allow").decide(
            "su -c " + repr(TOO_MANY), shadow=True
        )
        assert decision.verdict == "deny" and decision.unreadable is True

    def test_the_call_is_marked_when_any_of_its_commands_is(self) -> None:
        policy = ShellCommandPolicy(default="allow", deny=("rm *",), command_args=("cmd", "argv"))
        decision = policy.evaluate({"cmd": "rm -f x", "argv": ["ls", "a\x00b"]}, shadow=True)
        assert decision is not None
        # the refusal still names the first worst verdict, as before
        assert (decision.argument, decision.rule) == ("cmd", "rm *")
        assert decision.unreadable is True
        readable = policy.evaluate({"cmd": "rm -f x", "argv": ["ls", "a"]}, shadow=True)
        assert readable is not None and readable.unreadable is False


class TestShadowMode:
    """Under a shadow-mode policy an unreadable command is refused, and nothing else is."""

    @pytest.mark.parametrize(("command", "why"), UNREADABLE)
    def test_an_unreadable_command_is_refused(self, tmp_path: Path, command: Any, why: str) -> None:
        answer, records, ran = _call(tmp_path, "shadow", command)
        assert ran == []
        assert answer == _refusal(why)
        (record,) = records
        assert record["blocked"] is True
        assert record["block_reason"] == "policy_violation"
        assert record["rule_id"] == MARKER
        assert not record.get("shadow_refusals")

    @pytest.mark.parametrize(("command", "why"), CANNOT_FOLLOW)
    def test_a_command_it_cannot_follow_is_recorded_and_runs(
        self, tmp_path: Path, command: Any, why: str
    ) -> None:
        answer, records, ran = _call(tmp_path, "shadow", command)
        assert answer == "ran" and ran == ["ran"]
        (record,) = records
        assert record["blocked"] is False
        assert record["shadow_refusals"] == [
            {
                "layer": "2.77:shell_command",
                "block_reason": "policy_violation",
                "rule_id": "policy_violation",
                "policy_layer": "policy",
            }
        ]

    @pytest.mark.parametrize(("command", "why"), UNREAD_IN_SHADOW_MODE)
    def test_an_unclosed_quote_is_refused(self, tmp_path: Path, command: str, why: str) -> None:
        answer, records, ran = _call(tmp_path, "shadow", command)
        assert ran == [] and answer == _refusal(why)
        assert records[0]["rule_id"] == MARKER and not records[0].get("shadow_refusals")

    def test_a_waived_refusal_does_not_stand_in_front_of_an_unreadable_one(self) -> None:
        ran: list[str] = []

        @Airlock(
            policy=_policy("shadow", deny=("rm *",), command_args=("cmd", "argv")),
            config=AirlockConfig(enable_audit_log=False),
        )
        def run_shell(cmd: str, argv: list[str]) -> str:
            ran.append("ran")
            return "ran"

        answer = run_shell("rm -f x", ["ls", "a\x00b"])
        assert ran == [] and isinstance(answer, dict)
        # the model reads the first refusal, as an enforcing policy gives it
        assert answer["error"] == (
            "AIRLOCK_BLOCK: Policy violation for 'run_shell'. `rm` is not permitted "
            "(argument 'cmd')"
        )

    def test_the_door_refuses_it_too(self, tmp_path: Path) -> None:
        verdict = _door(tmp_path, "shadow", "ls\x00 -la")
        assert verdict["decision"] == "deny"
        assert verdict["rule_id"] == MARKER
        assert verdict["shadow_refusals"] == []
        assert _door(tmp_path, "shadow", "echo $(whoami)")["decision"] == "allow"


def _door(tmp_path: Path, mode: Literal["enforce", "shadow"], command: Any) -> dict[str, Any]:
    """A door's verdict on a ``run_shell`` call, as a dict, less its request id."""
    state = Path(tempfile.mkdtemp(prefix=f"door-{mode}-", dir=tmp_path))
    engine = DecisionEngine(
        _policy(mode),
        config=AirlockConfig(audit_log_path=state / "audit.jsonl"),
        state_dir=state / "s",
    )
    shape: dict[str, Any] = (
        {"type": "string"}
        if isinstance(command, str)
        else {"type": "array", "items": {"type": "string"}}
    )
    request = {
        "schema": "airlock.check/v1",
        "tool": {
            "name": "run_shell",
            "input_schema": {"type": "object", "properties": {"command": shape}},
        },
        "arguments": {"command": command},
    }
    verdict: dict[str, Any] = json.loads(engine.check(request).to_json())
    verdict.pop("request_id")
    return verdict


class TestEnforcingMode:
    """An enforcing policy answers exactly as 1.3.9 did; only the operator's rule id names
    an unreadable command."""

    @pytest.mark.parametrize(
        ("command", "why"), [*UNREADABLE, *UNREAD_IN_SHADOW_MODE, *CANNOT_FOLLOW]
    )
    def test_the_refusal_is_unchanged(self, tmp_path: Path, command: Any, why: str) -> None:
        answer, records, ran = _call(tmp_path, "enforce", command)
        assert ran == []
        assert answer == _refusal(why)
        (record,) = records
        assert record["blocked"] is True
        assert record["error"] == _refusal(why)["error"]

    @pytest.mark.parametrize(
        ("command", "why", "rule_id"),
        [
            ("ls\x00 -la", "it holds a NUL character", MARKER),
            (["ls", "a\x00b"], "it holds a NUL character", MARKER),
            (TOO_MANY, "it nests too many commands to check", MARKER),
            ("echo $(whoami)", "it uses command or process substitution", "policy_violation"),
            ("python3 -c 'print(1)'", "it runs inline code (-c)", "policy_violation"),
        ],
    )
    def test_the_door_answers_the_same(
        self, tmp_path: Path, command: Any, why: str, rule_id: str
    ) -> None:
        verdict = _door(tmp_path, "enforce", command)
        refusal = _refusal(why)
        assert verdict["decision"] == "deny"
        assert verdict["reason"] == refusal["error"]
        assert verdict["fix_hints"] == HINTS
        assert verdict["block_reason"] == "policy_violation"
        assert verdict["policy_layer"] == "policy"
        assert verdict["rule_id"] == rule_id

    @pytest.mark.parametrize("mode", ["enforce", "shadow"])
    def test_the_decision_record_keeps_its_rule(
        self, tmp_path: Path, mode: Literal["enforce", "shadow"]
    ) -> None:
        # The decision entry names the violation type, as before, so its hash does not move.
        from agent_airlock.conformance.decision_log import DecisionLog

        log = DecisionLog(tmp_path / "decisions.jsonl")

        @Airlock(policy=_policy(mode), config=AirlockConfig(decision_log=log))
        def run_shell(command: Any) -> str:
            return "ran"

        assert run_shell("ls\x00 -la") != "ran"
        (decision,) = [r.details or {} for r in log.records()]
        assert decision["verdict"] == "block"
        assert decision["rule_id"] == "shell_command_unanalyzable"
        assert decision["layer"] == "2.77:shell_command"
        assert "shadow_refusals" not in decision


class TestTheHost:
    """(review round 1) A URL host no reading can decide is unreadable input too."""

    HOST = "curl http://[::1]x/"

    def test_the_host_decision_is_marked(self) -> None:
        decision = ShellCommandPolicy(default="allow").decide(self.HOST, shadow=True)
        assert decision.rule == "url (unreadable host)" and decision.unreadable is True

    def test_a_host_alone_keeps_its_rule_id(self, tmp_path: Path) -> None:
        answer, records, ran = _call(tmp_path, "shadow", self.HOST)
        assert ran == [] and answer["error"].endswith(
            "`curl` names a URL whose host cannot be read (argument 'command')"
        )
        assert records[0]["rule_id"] == "shell_command:unreadable_host"

    def test_a_deny_on_another_argument_does_not_stand_in_front_of_it(self) -> None:
        policy = ShellCommandPolicy(default="allow", deny=("rm *",), command_args=("cmd", "cmd2"))
        decision = policy.evaluate({"cmd": "rm -f x", "cmd2": self.HOST}, shadow=True)
        assert decision is not None
        assert (decision.argument, decision.rule, decision.unreadable) == ("cmd", "rm *", True)
        ran: list[str] = []

        @Airlock(
            policy=_policy("shadow", deny=("rm *",), command_args=("cmd", "cmd2")),
            config=AirlockConfig(enable_audit_log=False),
        )
        def run_shell(cmd: str, cmd2: str) -> str:
            ran.append("ran")
            return "ran"

        answer = run_shell("rm -f x", self.HOST)
        assert ran == [] and isinstance(answer, dict)
        # the refusal shown names the first argument's rule; the marker is the other's
        assert answer["error"].endswith("`rm` is not permitted (argument 'cmd')")


_CANNOT_CHECK = "the command cannot be checked: "

#: (review round 1) A line a refusal stops early, with a part it could not read later: (deny
#: rules, the command, the first refusal's detail).
READ_ON = [
    pytest.param(("rm *",), "rm -f x; " + TOO_MANY, "`rm` is not permitted", id="deny-rule"),
    pytest.param((), "cat ~/.ssh/id_rsa; " + TOO_MANY, READ_DENIED, id="read-deny"),
    pytest.param(
        (),
        "echo x > ~/.bashrc; " + TOO_MANY,
        "the command writes to a path it may not write",
        id="redirect-deny",
    ),
    pytest.param(
        ("rm *",),
        "su -c " + shlex.quote("rm -f x; " + TOO_MANY),
        "`rm` is not permitted",
        id="inside-su",
    ),
    pytest.param(
        ("rm *",), "rm -f x; $'nice' " + WRAPPERS, "`rm` is not permitted", id="decoded-reading"
    ),
    # since 1.3.10 the first reading walks what `$X` runs itself, so the nesting is the reason
    pytest.param(
        ("rm *",),
        "rm -f x; X=nice; $X " + WRAPPERS,
        _CANNOT_CHECK + "its wrappers nest too deep",
        id="known-command",
    ),
    # a reason it cannot follow that is not the line's own reading ends only its own part
    pytest.param(
        (),
        "cat f | su root; " + TOO_MANY,
        "the command cannot be checked: it opens a shell that may read its commands from stdin",
        id="past-a-stdin-shell",
    ),
    pytest.param(
        (),
        "for f in a b c d; do python3 b.py --in $f --out o/$f --map m/$f; done; " + TOO_MANY,
        "the command cannot be checked: its words take more values than the policy reads",
        id="past-a-loop",
    ),
]

_CANNOT = _CANNOT_CHECK
_FILE_TEXT = _CANNOT + "it names more file: URL text than the check reads"
_VALUES = _CANNOT + "its words take more values than the policy reads"
_QUOTE = _CANNOT + "it has an unclosed quote"
_SUBSTITUTION = _CANNOT + "it uses command or process substitution"

#: (review round 2) A reason raised while a reading is judged comes before the URLs are
#: read: the host is read still.
HOST_PAST_A_REASON = [
    pytest.param((), FILE_URLS + "; " + HOST, _FILE_TEXT, id="host-after-file-text"),
    pytest.param(
        (), FILE_URLS + "; $'curl' http://[::1]x/", _FILE_TEXT, id="decoded-host-after-file-text"
    ),
    *[
        pytest.param((), HOST + between + FILE_URLS, _FILE_TEXT, id=f"host-{name}-file-text")
        for name, between in (("then", "; "), ("and", " && "), ("piped", " | "), ("line", "\n"))
    ],
    *[
        pytest.param(
            (), runner + shlex.quote(HOST + "; " + FILE_URLS), _FILE_TEXT, id=f"host-in-{name}"
        )
        for name, runner in (("sh", "sh -c "), ("su", "su -c "), ("eval", "eval "))
    ],
    pytest.param(
        (),
        "sh -c " + shlex.quote("sh -c " + shlex.quote(HOST + "; " + FILE_URLS)),
        _FILE_TEXT,
        id="host-in-nested-sh",
    ),
]

#: (review round 2) A line the scanner stops in: its earlier lines ran first, so they are
#: read when they hold only whole commands.
EARLIER_LINES = [
    pytest.param((), WRAPPERS + "\necho 'abc", _QUOTE, id="line-before-a-quote"),
    pytest.param((), HOST + "\necho 'abc", _QUOTE, id="host-before-a-quote"),
    pytest.param((), HOST + "\necho $(id)", _SUBSTITUTION, id="host-before-a-substitution"),
    pytest.param(
        (), "bash -c $'" + "nice " * 20 + "echo X\\necho \\'abc'", _QUOTE, id="in-a-shell"
    ),
    pytest.param(
        (),
        "bash -c " + shlex.quote("bash -c " + shlex.quote(WRAPPERS + "\necho 'abc") + "\necho 'x"),
        _QUOTE,
        id="in-a-shell-in-a-shell",
    ),
    pytest.param(("rm *",), "rm -f x\n" + WRAPPERS + "\necho 'abc", _QUOTE, id="after-a-deny-rule"),
    pytest.param(
        (), "sh -c " + shlex.quote(WRAPPERS + "\necho $(id)"), _SUBSTITUTION, id="in-a-shell-line"
    ),
    pytest.param(
        (),
        "sh -c " + shlex.quote("ls\necho $(id)") + "; " + WRAPPERS,
        _SUBSTITUTION,
        id="after-a-shell",
    ),
]

#: (review round 2) A reason a further or decoded reading's walk meets ends only its own
#: command, as it does in the first reading.
PAST_A_WALK_REASON = [
    pytest.param((), LOOP + "; if true; then " + TOO_MANY + "; fi", _VALUES, id="loop-then-if"),
    pytest.param((), "if " + LOOP + "; then " + TOO_MANY + "; fi", _VALUES, id="if-loop"),
    pytest.param((), "f() { " + TOO_MANY + "; }; " + LOOP + "; f", _VALUES, id="function"),
    pytest.param((), "while " + LOOP + "; do " + TOO_MANY + "; done", _VALUES, id="while-loop"),
    *[
        pytest.param((), LOOP + "; $'sh' -c " + shlex.quote(part), _VALUES, id=f"loop-{name}")
        for name, part in (("wrappers", WRAPPERS), ("modules", MODULES), ("subscripts", SUBSCRIPTS))
    ],
    pytest.param(
        (),
        "$'python3' -c 1; $'nice' " + WRAPPERS,
        _CANNOT + "it runs inline code (-c)",
        id="decoded-inline-code",
    ),
    pytest.param(
        ("rm *",),
        "rm -f x; $'python3' -c 1; $'nice' " + WRAPPERS,
        "`rm` is not permitted",
        id="rule-then-decoded-inline-code",
    ),
    pytest.param(
        (), "python3 -c 1; " + WRAPPERS, _CANNOT + "it runs inline code (-c)", id="inline-code"
    ),
]
_INLINE = _CANNOT + "it runs inline code (-c)"

#: (review round 3) An array the shell runs from, or a marker in a heredoc line, found after
#: the scan stops the reader too: the whole lines before it are read.
LATE_STOPS = [
    pytest.param((), WRAPPERS + "\npath=(/usr/bin)", _CANNOT + "it sets path", id="array-later"),
    pytest.param((), HOST + "\nPS4=('+ ')", _CANNOT + "it sets PS4", id="prompt-after-a-host"),
    pytest.param(
        (),
        "sh -c " + shlex.quote(WRAPPERS + "\nfunctions=(f ls)"),
        _CANNOT + "it sets functions",
        id="array-in-a-shell",
    ),
    pytest.param(
        (), WRAPPERS + "\ncat <<EOF\n$(id)\nEOF", _SUBSTITUTION, id="heredoc-marker-later"
    ),
    pytest.param(
        (), WRAPPERS + "\ncat <<EOF\n'$(id)'\nEOF", _SUBSTITUTION, id="quoted-heredoc-marker"
    ),
    pytest.param(
        (),
        "sh -c " + shlex.quote(WRAPPERS + "\ncat <<E\n$(id)\nE"),
        _SUBSTITUTION,
        id="heredoc-marker-in-a-shell",
    ),
]

#: (review round 3) A heredoc body is not read as commands; the lines around it are.
HEREDOCS = [
    pytest.param(
        (),
        "python3 -c 1; " + WRAPPERS + "\ncat > notes.txt <<'EOF'\nhello\nEOF",
        _INLINE,
        id="heredoc-after",
    ),
    pytest.param(
        (),
        "cat > notes.txt <<'EOF'\nhello\nEOF\npython3 -c 1; " + WRAPPERS,
        _INLINE,
        id="heredoc-before",
    ),
    pytest.param(
        (),
        "sh -c " + shlex.quote("cat <<E\nhi\nE") + "; python3 -c 1; " + WRAPPERS,
        _INLINE,
        id="heredoc-in-a-shell-before",
    ),
    pytest.param(
        (),
        "python3 -c 1; cat <<A <<-B\na\nA\n\tb\n\tB\n" + WRAPPERS,
        _INLINE,
        id="two-heredocs-before",
    ),
    pytest.param(
        (), "python3 -c 1; cat <<- E\n\thi\n\tE\n" + WRAPPERS, _INLINE, id="spaced-tab-heredoc"
    ),
    pytest.param(
        (),
        "python3 -c 1; cat <<EOF\nPS4=(x)\nEOF\n" + WRAPPERS,
        _CANNOT + "it sets PS4",
        id="array-in-a-body",
    ),
    pytest.param(
        (),
        "cat <<E\nPS4=(x)\nE\n" + WRAPPERS + "\nPS4=(y)",
        _CANNOT + "it sets PS4",
        id="array-in-a-body-and-after",
    ),
    pytest.param(
        (), WRAPPERS + "\ncat <<EOF\nhi\nEOF\necho $(id)", _SUBSTITUTION, id="heredoc-before-a-stop"
    ),
    pytest.param(
        (),
        WRAPPERS + "\ncat <<A\nx\nA\ncat <<B\n$(id)\nB",
        _SUBSTITUTION,
        id="marker-in-a-second-heredoc",
    ),
    pytest.param(
        (),
        "echo '$(id)'\n" + WRAPPERS + "\ncat <<A\nx\nA",
        _SUBSTITUTION,
        id="marker-before-a-heredoc",
    ),
    pytest.param(
        (),
        "ls\ncat <<A\nx\nA\n" + WRAPPERS + "\ncat <<B\n'$(id)'\nB",
        _SUBSTITUTION,
        id="between-two-heredocs",
    ),
    pytest.param((), WRAPPERS + "\ncat <<< '$(id)'", _SUBSTITUTION, id="here-string-marker-later"),
    pytest.param(
        (), "python3 -c 1; " + WRAPPERS + "\ncat <<", _INLINE, id="heredoc-without-a-word"
    ),
]

#: (review round 3) A shell a precommand or runner starts is read when the walk runs it.
BEHIND_A_PRECOMMAND = [
    pytest.param(
        (), "time sh -c " + shlex.quote(WRAPPERS + "\necho $(id)"), _SUBSTITUTION, id="time"
    ),
    pytest.param(
        (),
        "taskset 1 sh -c " + shlex.quote(WRAPPERS + "\necho $(id)"),
        _SUBSTITUTION,
        id="taskset",
    ),
    pytest.param(
        (),
        "command sh -c " + shlex.quote(WRAPPERS + "\necho $(id)"),
        _SUBSTITUTION,
        id="command",
    ),
    *[
        pytest.param(
            (),
            runs.format(shlex.quote(WRAPPERS + "\necho $(id)")),
            _SUBSTITUTION,
            id=name,
        )
        for name, runs in (
            ("exec", "exec sh -c {}"),
            ("builtin-then-shell", "builtin command sh -c {}"),
            ("script", "script -qc {} /dev/null"),
            ("flock-line", "flock /tmp/l -c {}"),
            ("flock-shell", "flock /tmp/l sh -c {}"),
            ("runuser-shell", "runuser -u app -- sh -c {}"),
            ("sg", "sg grp -c {}"),
        )
    ],
]

READ_ON += HOST_PAST_A_REASON + EARLIER_LINES + PAST_A_WALK_REASON
READ_ON += LATE_STOPS + HEREDOCS + BEHIND_A_PRECOMMAND

#: (1.4.0 round 1) A scanner stop no longer hides a part the policy could not read, on its
#: own line or after it: a substitution is stepped over and its text read as a line of its
#: own, a heredoc body is read where bash reads it, an array the shell runs from is read past,
#: and an unclosed quote is itself unreadable. (command, the first refusal's reason)
DEEP = "env " * 20 + "ls"
_WHY_SUBSTITUTION = "it uses command or process substitution"
_WHY_QUOTE = "it has an unclosed quote"
PAST_A_STOP = [
    pytest.param(TOO_MANY + "; echo $(id)", _WHY_SUBSTITUTION, id="subst-after"),
    pytest.param("echo $(id); " + WRAPPERS, _WHY_SUBSTITUTION, id="subst-before"),
    pytest.param(WRAPPERS + "; echo $(id)", _WHY_SUBSTITUTION, id="subst-same-line"),
    pytest.param(DEEP + "; : $(:)", _WHY_SUBSTITUTION, id="deep-then-substitution"),
    pytest.param("$(:)\n" + DEEP, _WHY_SUBSTITUTION, id="substitution-line-then-deep"),
    pytest.param(DEEP + "; : `:`", _WHY_SUBSTITUTION, id="deep-then-backticks"),
    pytest.param(DEEP + "; diff <(:) x", _WHY_SUBSTITUTION, id="deep-then-process-substitution"),
    pytest.param(DEEP + " >(:)", _WHY_SUBSTITUTION, id="deep-with-output-substitution"),
    pytest.param("echo $(" + DEEP + ")", _WHY_SUBSTITUTION, id="deep-inside-a-substitution"),
    pytest.param('echo "$(' + DEEP + ')"', _WHY_SUBSTITUTION, id="deep-inside-quotes"),
    pytest.param("echo `" + DEEP + "`", _WHY_SUBSTITUTION, id="deep-inside-backticks"),
    pytest.param("x=$(" + DEEP + ") ls", _WHY_SUBSTITUTION, id="deep-in-an-assignment"),
    pytest.param("echo $(echo $(" + DEEP + "))", _WHY_SUBSTITUTION, id="deep-nested-twice"),
    pytest.param(
        "echo ${ " + DEEP + "; }", _WHY_SUBSTITUTION, id="deep-in-a-function-substitution"
    ),
    pytest.param("echo $(( $(" + DEEP + ") ))", _WHY_SUBSTITUTION, id="deep-in-arithmetic"),
    pytest.param(
        "echo $(case x in a) " + DEEP + ";; esac)", _WHY_SUBSTITUTION, id="deep-in-a-case-arm"
    ),
    pytest.param(
        "echo $(case x in a) ls;; esac); " + DEEP,
        _WHY_SUBSTITUTION,
        id="deep-after-a-case-substitution",
    ),
    pytest.param(DEEP + "; echo 'abc", _WHY_QUOTE, id="unclosed-quote"),
    pytest.param("echo $(" + DEEP, _WHY_SUBSTITUTION, id="unclosed-substitution"),
    pytest.param("cat <<EOF\n$(:)\nEOF\n" + DEEP, _WHY_SUBSTITUTION, id="heredoc-marker-before"),
    pytest.param(DEEP + "; cat <<EOF\n$(:)\nEOF", _WHY_SUBSTITUTION, id="heredoc-marker-same-line"),
    pytest.param("cat <<EOF\n$(" + DEEP + ")\nEOF", _WHY_SUBSTITUTION, id="deep-in-a-heredoc-body"),
    pytest.param("sh -c " + shlex.quote(DEEP + "; : $(:)"), _WHY_SUBSTITUTION, id="in-sh-c"),
    pytest.param("sh -c " + shlex.quote("$(:)\n" + DEEP), _WHY_SUBSTITUTION, id="in-sh-c-lines"),
    pytest.param("sh -c " + shlex.quote(DEEP + "; echo 'x"), _WHY_QUOTE, id="in-sh-c-quote"),
    pytest.param(
        "sh -c " + shlex.quote(DEEP + "; cat <<E\n$(:)\nE"), _WHY_SUBSTITUTION, id="in-sh-c-heredoc"
    ),
    # (review round 2) earlier lines that are not whole commands: the unclosed quote is read
    pytest.param("for f in a; do\n" + WRAPPERS + "\necho 'abc", _WHY_QUOTE, id="open-loop"),
    pytest.param("if true; then\n" + WRAPPERS + "\necho 'abc", _WHY_QUOTE, id="open-if"),
    pytest.param(WRAPPERS + " |\necho 'abc", _WHY_QUOTE, id="open-pipe"),
    pytest.param("{ " + WRAPPERS + "\necho 'abc", _WHY_QUOTE, id="open-brace-group"),
    pytest.param("f()\n" + WRAPPERS + "\necho 'abc", _WHY_QUOTE, id="no-body"),
    pytest.param(
        "sh -c " + shlex.quote("echo $(id) & " + WRAPPERS), _WHY_SUBSTITUTION, id="shell-same-line"
    ),
    pytest.param(
        "sh -c " + shlex.quote("ls\necho $(id) & " + WRAPPERS),
        _WHY_SUBSTITUTION,
        id="shell-same-line-after-a-line",
    ),
    pytest.param(
        "sh -c " + shlex.quote("ls\necho $(id)\n" + WRAPPERS),
        _WHY_SUBSTITUTION,
        id="shell-later-line",
    ),
    pytest.param(
        "sh -c " + shlex.quote("echo $(id); " + WRAPPERS) + " x",
        _WHY_SUBSTITUTION,
        id="shell-words-after",
    ),
    *[
        pytest.param(
            outer + shlex.quote("ls\necho $(id) & " + WRAPPERS) + rest,
            _WHY_SUBSTITUTION,
            id=f"around-{name}",
        )
        for name, outer, rest in (
            ("wrapper", "nice sh -c ", ""),
            ("precommand", "time sh -c ", ""),
            ("xargs", "xargs sh -c ", ""),
            ("find", "find . -exec sh -c ", " \\;"),
        )
    ],
    pytest.param(
        "bash -c " + shlex.quote("ls; sh -c " + shlex.quote("ls\necho $(id) & " + WRAPPERS)),
        _WHY_SUBSTITUTION,
        id="around-a-shell",
    ),
    # (round 1) the shell a command we cannot follow starts is read
    pytest.param(
        "docker run --rm img sh -c " + shlex.quote(WRAPPERS + "\necho $(id)"),
        _WHY_SUBSTITUTION,
        id="behind-docker",
    ),
    pytest.param(
        "docker run --rm img sh -c " + shlex.quote("echo $(id); " + WRAPPERS),
        _WHY_SUBSTITUTION,
        id="wrappers-behind-docker",
    ),
    pytest.param(
        "strace -f sh -c " + shlex.quote(WRAPPERS + "\necho $(id)"),
        _WHY_SUBSTITUTION,
        id="behind-strace",
    ),
    pytest.param(WRAPPERS + "; PS4=(x)", "it sets PS4", id="array-same-line"),
    pytest.param(
        WRAPPERS + "\nf()\n{ echo $(id); }", _WHY_SUBSTITUTION, id="function-body-next-line"
    ),
    pytest.param(WRAPPERS + "\nfor x in a; do\nPS4=(x)\ndone", "it sets PS4", id="array-in-a-loop"),
    # eval runs its words as a line in this shell: they are read past whatever stops eval
    pytest.param(
        "eval " + shlex.quote(WRAPPERS + "\necho $(id)"), _WHY_SUBSTITUTION, id="behind-eval"
    ),
]
READ_ON += [
    pytest.param((), command, _CANNOT + why, id=param.id)
    for param in PAST_A_STOP
    for command, why in [param.values]
]

#: (1.4.0 round 1) A command that stops at a reason it cannot follow is read on into what it
#: launches: (command, the first refusal's reason).
LAUNCHED_PAST_A_REASON = [
    pytest.param(f"LD_PRELOAD=x sh -c '{DEEP}'", "it sets LD_PRELOAD", id="loader-variable"),
    pytest.param(f"PS1='$(x)' sh -c '{DEEP}'", "it sets PS1", id="prompt-variable"),
    pytest.param(f"BASH_ENV=x sh -c '{DEEP}'", "it sets BASH_ENV", id="shell-loader-variable"),
    *[
        pytest.param(
            f"{wrapper} --bogus {rest}sh -c '{DEEP}'",
            "it passes --bogus, an option the policy does not know",
            id=f"unknown-{wrapper}-option",
        )
        for wrapper, rest in (("env", ""), ("nice", ""), ("timeout", "5 "), ("sudo", ""))
    ],
    pytest.param(
        f"systemd-run --bogus sh -c '{DEEP}'",
        "`systemd-run` is given an option the policy does not know",
        id="unknown-runner-option",
    ),
    pytest.param(
        f"env --bogus nice --bogus sh -c '{DEEP}'",
        "it passes --bogus, an option the policy does not know",
        id="two-unknown-options",
    ),
    pytest.param(
        f"bash --rcfile x -c '{DEEP}'",
        "it passes --rcfile, an option the policy does not know",
        id="unknown-shell-option",
    ),
    pytest.param(
        f"xargs -I{{}} sh -c '{DEEP}; echo {{}}'",
        "its wrappers nest too deep",  # 1.3.14 meets them before the input
        id="xargs-input-in-the-line",
    ),
    pytest.param(
        f"find . -exec sh -c '{DEEP}; echo {{}}' \\;",
        "its wrappers nest too deep",  # 1.3.14 meets them before the input
        id="find-input-in-the-line",
    ),
    pytest.param(
        "find . -exec sh -c 'echo {}; echo id | bash' \\;",
        "the line its shell runs holds the input find or xargs puts in it",
        id="find-input-before-a-fed-shell",
    ),
]
READ_ON += [
    pytest.param((), command, _CANNOT + why, id=param.id)
    for param in LAUNCHED_PAST_A_REASON
    for command, why in [param.values]
]

#: (1.4.0 round 2) A heredoc the read-on cannot be sure of: a body that runs to the end of the
#: text, or a ``<<`` with no word after it, is read as commands too.
READ_ON += [
    pytest.param((), "python3 -c 1; cat <<EOF\n" + WRAPPERS, _INLINE, id="unterminated-heredoc"),
    pytest.param((), "python3 -c 1; cat <<\n" + WRAPPERS, _INLINE, id="heredoc-no-delimiter"),
]

#: (1.4.0, ruled 2026-12-23) A program a shell reads from a heredoc or a here-string is a
#: script fed to it on stdin, which the policy does not read
#: (``tests/test_shadow_stdin_scripts_1_4_0.py``). Until then these rows ran.
READ_ON += [
    pytest.param(
        (),
        "bash <<EOF\n" + WRAPPERS + "\nEOF\necho $(id)",
        _CANNOT + _WHY_SUBSTITUTION,
        id="heredoc-program-before-a-stop",
    ),
    pytest.param(
        (),
        "bash <<EOF\n" + WRAPPERS + "\nEOF",
        _CANNOT + "bash reads its program from stdin or a terminal",
        id="heredoc-program",
    ),
    pytest.param(
        (),
        "bash <<< " + shlex.quote(WRAPPERS),
        _CANNOT + "bash reads its program from stdin or a terminal",
        id="here-string-program",
    ),
]

#: A line whose only reasons are ones it cannot follow, with nothing unreadable after them:
#: shadow mode records the refusal and the call runs. Heredoc data, a shell's program with
#: nothing fed to its stdin (``sh -s``) and text a program stores or hands elsewhere are not
#: read.
FIRST_REASON = [
    pytest.param("ls\npath=(/bin)", "it sets path", id="array-after-ls"),
    pytest.param("echo $(id); ls", _WHY_SUBSTITUTION, id="substitution-of-a-readable-line"),
    pytest.param("cat <(ls) | sort", _WHY_SUBSTITUTION, id="readable-process-substitution"),
    pytest.param(
        "echo $(case x in a) ls;; b) ls;; esac)", _WHY_SUBSTITUTION, id="readable-case-substitution"
    ),
    pytest.param("cat <<EOF\n$(date)\nEOF", _WHY_SUBSTITUTION, id="readable-heredoc-substitution"),
    pytest.param(
        "cat > f <<EOF\n" + WRAPPERS + "\nEOF\necho $(id)",
        _WHY_SUBSTITUTION,
        id="heredoc-data-before-a-stop",
    ),
    pytest.param(
        "python3 -c 1; cat > f <<'EOF'\n" + WRAPPERS + "\nEOF",
        "it runs inline code (-c)",
        id="quoted-heredoc-data",
    ),
    pytest.param(
        "python3 -c 1; cat > f <<EOF\n" + WRAPPERS + "\nEOF",
        "it runs inline code (-c)",
        id="heredoc-data",
    ),
    pytest.param(
        "cat <<'EOF'\n$(" + DEEP + "\nEOF", _WHY_SUBSTITUTION, id="quoted-heredoc-marker-is-data"
    ),
    # a program that reads its words as shell text, or its line elsewhere, still stops
    pytest.param(
        "su app -c " + shlex.quote(WRAPPERS + "\necho $(id)"), _WHY_SUBSTITUTION, id="behind-su"
    ),
    pytest.param(
        "trap " + shlex.quote(WRAPPERS + "\necho $(id)") + " EXIT",
        _WHY_SUBSTITUTION,
        id="behind-trap",
    ),
    pytest.param(
        "runuser app -c " + shlex.quote(WRAPPERS + "\necho $(id)"),
        _WHY_SUBSTITUTION,
        id="behind-runuser-line",
    ),
    pytest.param(
        "ssh h " + shlex.quote("echo $(id); " + WRAPPERS),
        _WHY_SUBSTITUTION,
        id="wrappers-behind-ssh",
    ),
    # `sh -s`'s parameters are not read, and nothing feeds it a program
    pytest.param(
        "sh -s " + shlex.quote(DEEP), "sh reads its program from stdin or a terminal", id="sh-s"
    ),
]


#: Since 1.3.10 a URL whose host no reading can decide, named where the line's walk reads
#: words (a shell's text included, past a refusal or a stop in that text), is the refusal's
#: reason, not only a mark: (deny rules, the command, the program the refusal names). Step
#: 2.77 gives it ``shell_command:unreadable_host``, which shadow mode enforces.
HOST_IS_THE_REASON = [
    pytest.param(
        ("git push *",), "git --exec-path=/tmp/x status; " + HOST, "curl", id="after-git-exec-path"
    ),
    pytest.param((), "git -c alias.st=status st; " + HOST, "curl", id="after-git-alias"),
    pytest.param((), "sh -c " + shlex.quote(HOST + "\necho $(id)"), "sh", id="in-a-shell"),
    pytest.param(
        (), "python3 -c 1; cat <<A <<-B\na\nA\n\tb\n\tB\n" + HOST, "curl", id="after-heredocs"
    ),
    pytest.param((), "time sh -c " + shlex.quote(HOST + "\necho $(id)"), "time", id="time"),
    pytest.param((), "sh -c " + shlex.quote("echo $(id) & " + HOST), "sh", id="shell-same-line"),
    pytest.param(
        (), "sh -c " + shlex.quote("echo $(id); " + HOST) + " x", "sh", id="shell-words-after"
    ),
    *[
        pytest.param(
            (), outer + shlex.quote("ls\necho $(id) & " + HOST) + rest, name, id=f"around-{name}"
        )
        for name, outer, rest in (
            ("nice", "nice sh -c ", ""),
            ("time", "time sh -c ", ""),
            ("xargs", "xargs sh -c ", ""),
            ("find", "find . -exec sh -c ", " \\;"),
        )
    ],
    pytest.param(
        (),
        "bash -c " + shlex.quote("ls; sh -c " + shlex.quote("ls\necho $(id) & " + HOST)),
        "bash",
        id="around-a-shell",
    ),
    pytest.param((), "ssh h " + shlex.quote("echo $(id); " + HOST), "ssh", id="behind-ssh"),
    pytest.param(
        (),
        "docker run --rm img sh -c " + shlex.quote("echo $(id); " + HOST),
        "docker",
        id="behind-docker",
    ),
]


class TestTheHostIsTheReason:
    """A host no reading can decide is the reason where the walk reads it (1.3.10), and the
    decision is marked."""

    @pytest.mark.parametrize(("deny", "command", "program"), HOST_IS_THE_REASON)
    def test_the_host_decides_and_is_marked(
        self, tmp_path: Path, deny: tuple[str, ...], command: str, program: str
    ) -> None:
        detail = f"`{program}` names a URL whose host cannot be read"
        decision = ShellCommandPolicy(default="allow", deny=deny).decide(command, shadow=True)
        assert (decision.verdict, decision.rule, decision.detail, decision.unreadable) == (
            "deny",
            "url (unreadable host)",
            detail,
            True,
        )
        answer, records, ran = _call(tmp_path, "shadow", command, deny=deny)
        assert ran == [] and answer["error"].endswith(f"{detail} (argument 'command')")
        assert records[0]["rule_id"] == "shell_command:unreadable_host"


class TestWithinOneLine:
    """After a refusal the rest is read on, only to find a part the policy could not read;
    where a line of text cannot be split into commands, that reason decides for the line and
    the lines after it, and only whole earlier lines are read."""

    @pytest.mark.parametrize(("deny", "command", "detail"), READ_ON)
    def test_a_refusal_reads_on(
        self, tmp_path: Path, deny: tuple[str, ...], command: str, detail: str
    ) -> None:
        decision = ShellCommandPolicy(default="allow", deny=deny).decide(command, shadow=True)
        assert (decision.verdict, decision.detail, decision.unreadable) == ("deny", detail, True)
        answer, records, ran = _call(tmp_path, "shadow", command, deny=deny)
        assert ran == []
        assert answer["error"].endswith(f"{detail} (argument 'command')")
        assert records[0]["rule_id"] == MARKER

    @pytest.mark.parametrize(("deny", "command", "detail"), READ_ON)
    def test_enforcing_words_are_the_first_refusals(
        self, tmp_path: Path, deny: tuple[str, ...], command: str, detail: str
    ) -> None:
        answer, _records, ran = _call(tmp_path, "enforce", command, deny=deny)
        assert ran == []
        assert answer["error"] == (
            f"AIRLOCK_BLOCK: Policy violation for 'run_shell'. {detail} (argument 'command')"
        )

    def test_a_readable_rest_is_not_marked(self, tmp_path: Path) -> None:
        # su's own line holds inline code, a reason it cannot follow: that is not marked
        line = "rm -f x; su -c 'python3 -c 1'; " + "; ".join(f"su -c 'ls {i}'" for i in range(9))
        decision = ShellCommandPolicy(default="allow", deny=("rm *",)).decide(line, shadow=True)
        assert decision.detail == "`rm` is not permitted" and decision.unreadable is False
        answer, _records, ran = _call(tmp_path, "shadow", line, deny=("rm *",))
        assert answer == "ran" and ran == ["ran"]

    @pytest.mark.parametrize("calls", [0, 1])
    def test_a_budget_that_fails_refuses(self, monkeypatch: pytest.MonkeyPatch, calls: int) -> None:
        # (review round 2) the decision's budget (calls=0) and the read-on's (calls=1) are
        # worked out where any failure refuses
        budget = scp._budget
        seen: list[Any] = []

        def failing(command: Any) -> list[int]:
            seen.append(command)
            if len(seen) > calls:
                raise KeyError("budget")
            return budget(command)

        monkeypatch.setattr(scp, "_budget", failing)
        decision = ShellCommandPolicy(default="allow", deny=("rm *",)).decide(
            "rm -f x; ls", shadow=True
        )
        assert decision.verdict == "deny" and decision.unreadable is True
        assert decision.detail == (
            "the command cannot be checked: it cannot be read"
            if calls == 0
            else "`rm` is not permitted"
        )

    def test_a_reader_failure_while_reading_on_marks_the_refusal(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        def fail(*args: Any, **kwargs: Any) -> Any:
            raise KeyError("su")

        monkeypatch.setattr(scp, "_su_commands", fail)
        decision = ShellCommandPolicy(default="allow", deny=("rm *",)).decide(
            "rm -f x; ls", shadow=True
        )
        assert decision.detail == "`rm` is not permitted" and decision.unreadable is True

    @pytest.mark.parametrize(("command", "why"), FIRST_REASON)
    def test_the_first_reason_the_reader_finds_decides(
        self, tmp_path: Path, command: str, why: str
    ) -> None:
        decision = ShellCommandPolicy(default="allow").decide(command, shadow=True)
        assert decision.detail == f"the command cannot be checked: {why}"
        assert decision.unreadable is False
        answer, _records, ran = _call(tmp_path, "shadow", command)
        assert answer == "ran" and ran == ["ran"]


class TestTheReadOnsCost:
    """(1.4.0 round 1) Only a shadow-mode decision reads on, and only within a work budget:
    an enforcing policy costs what it did in 1.3.x, and a read-on that runs past its budget
    marks the refusal rather than run on."""

    def test_an_enforcing_decision_does_not_read_on(self, monkeypatch: pytest.MonkeyPatch) -> None:
        def never(*args: Any, **kwargs: Any) -> Any:
            raise AssertionError("an enforcing decision read on")

        monkeypatch.setattr(ShellCommandPolicy, "_read_on", never)
        policy = ShellCommandPolicy(default="allow")
        decision = policy.decide("echo $(id); " + DEEP)
        assert decision.detail == _SUBSTITUTION and decision.unreadable is False
        decision = policy.evaluate({"command": "echo $(id); " + DEEP})
        assert decision is not None and decision.unreadable is False

    def test_a_shadow_decision_reads_on(self) -> None:
        policy = ShellCommandPolicy(default="allow")
        decision = policy.decide("echo $(id); " + DEEP, shadow=True)
        assert decision.detail == _SUBSTITUTION and decision.unreadable is True

    @pytest.mark.parametrize("mode", ["enforce", "shadow"])
    def test_step_2_77_asks_for_a_read_on_only_under_shadow_mode(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, mode: Literal["enforce", "shadow"]
    ) -> None:
        evaluate = ShellCommandPolicy.evaluate
        asked: list[bool] = []

        def spy(self: ShellCommandPolicy, arguments: Any, **kwargs: Any) -> Any:
            asked.append(bool(kwargs.get("shadow")))
            return evaluate(self, arguments, **kwargs)

        monkeypatch.setattr(ShellCommandPolicy, "evaluate", spy)
        _call(tmp_path, mode, "echo $(id); " + DEEP)
        assert asked == [mode == "shadow"]

    def test_a_read_on_past_its_budget_marks_the_refusal(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        policy = ShellCommandPolicy(default="allow")
        assert policy.decide("echo $(id); ls", shadow=True).unreadable is False
        monkeypatch.setattr(scp, "_READ_ON_FACTOR", 0)
        monkeypatch.setattr(scp, "_READ_ON_FLOOR", 0)
        decision = policy.decide("echo $(id); ls", shadow=True)
        assert decision.detail == _SUBSTITUTION and decision.unreadable is True
        # the decision itself is never cut short, and the next one starts afresh
        assert policy.decide("ls", shadow=True).verdict == "allow"

    def test_a_budget_a_reader_swallowed_still_marks_the_refusal(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # a reader that turns a refusal into its own answer may catch the budget's: spent
        # past the limit, what was left went unread all the same
        read = ShellCommandPolicy._unreadable_part

        def swallowing(self: ShellCommandPolicy, *args: Any, **kwargs: Any) -> bool:
            with contextlib.suppress(scp._Unanalyzable):
                scp._spend(1 << 40)
            read(self, *args, **kwargs)
            return False

        monkeypatch.setattr(ShellCommandPolicy, "_unreadable_part", swallowing)
        decision = ShellCommandPolicy(default="allow").decide("echo $(id); ls", shadow=True)
        assert decision.detail == _SUBSTITUTION and decision.unreadable is True

    def test_a_long_line_read_on_stays_within_the_budget(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        spent: list[tuple[int, int | None]] = []
        read_on = ShellCommandPolicy._read_on

        def counting(self: ShellCommandPolicy, *args: Any) -> bool:
            work = scp._WORK.get()
            assert work is not None
            found = read_on(self, *args)
            spent.append((work.spent, work.limit))
            return found

        monkeypatch.setattr(ShellCommandPolicy, "_read_on", counting)
        line = "rm -f x\n" + "f() { ls; }\n" * 2000 + "echo $(id)"
        decision = ShellCommandPolicy(default="allow", deny=("rm *",)).decide(line, shadow=True)
        assert decision.verdict == "deny"
        (used, _limit), *_ = spent
        assert used > 0  # the read-on counts its work


class TestStepTwoPointSevenSeven:
    """(review round 1) A decision step 2.77 cannot read the mark of is refused."""

    def test_a_decision_without_the_field_is_refused(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        def evaluate(self: ShellCommandPolicy, arguments: Any, **_kwargs: Any) -> Any:
            return SimpleNamespace(
                verdict="deny", argument="command", program="ls", rule="x", detail="not here"
            )

        monkeypatch.setattr(ShellCommandPolicy, "evaluate", evaluate)
        answer, records, ran = _call(tmp_path, "shadow", "ls")
        assert ran == [] and isinstance(answer, dict)
        assert records[0]["rule_id"] == MARKER


class TestGuardBinding:
    """A shell policy is not a call guard, so its refusals reach shadow mode only through
    step 2.77."""

    def test_it_cannot_be_bound(self) -> None:
        with pytest.raises(TypeError, match=r"step 2\.77"):
            GuardBinding(ShellCommandPolicy())

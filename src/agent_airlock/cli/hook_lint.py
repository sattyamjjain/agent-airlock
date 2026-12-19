"""``airlock hook-lint``: check that coding-agent hook files run Airlock fail-closed (0.18.0).

Reads hook configuration files (Claude Code ``settings.json`` and plugin ``hooks.json``,
Codex ``hooks.json``, Copilot ``.github/hooks/*.json``, Cursor ``hooks.json``, Gemini CLI
``settings.json`` and extension ``hooks.json``, Factory Droid and Devin ``hooks.json``
files keyed straight by event, Augment ``settings.json`` and Kiro V3 hook files), finds
every hook that runs Airlock (``airlock-hook``, ``airlock hook`` or the bundled
``airlock-pre-tool-use.sh`` launcher) and reports each one that a failure or a timeout
would let a tool call run past. Nothing is executed.

Each rule follows the host contract ``docs/doors/hooks.md`` and
``docs/doors/managed-settings.md`` record and the adapters in
``agent_airlock/doors/hosts/`` cite, re-read for this module on 8 December 2026:

* Claude Code (https://code.claude.com/docs/en/hooks): a ``PreToolUse`` hook that fails,
  fails to start or times out lets the call run unless the handler sets
  ``"onFailure": "block"`` (Claude Code 2.1.295 or later); ``async`` and ``asyncRewake``
  handlers run in the background, where ``onFailure`` has no effect.
* Codex (https://learn.chatgpt.com/docs/hooks), Gemini CLI
  (https://geminicli.com/docs/hooks/reference/), Augment and Devin: only exit status 2
  blocks, so the command must end in ``|| exit 2`` straight after the Airlock command.
* Cursor (https://docs.grok.com/build/agents-window/hooks): a hook that crashes or times
  out runs the call unless the entry sets ``"failClosed": true``.
* Copilot (https://docs.github.com/en/copilot/reference/hooks-reference): any non-zero exit
  denies, but a timeout runs the call (``timeoutSec``, default 30), so the host's timeout
  must be longer than Airlock's own deadline (``--timeout``, ``AIRLOCK_HOOK_TIMEOUT``, at
  most :data:`airlock_hook_client.MAX_TIMEOUT` seconds).
* Factory Droid (https://docs.factory.com/reference/hooks-reference): as Claude Code, with
  ``onFailure: "block"``; a standalone ``hooks.json`` is keyed by event with no ``hooks``
  wrapper, and ``hooksDisabled: true`` turns its hooks off.
* Devin (https://docs.devin.ai/cli/extensibility/hooks/overview): ``.devin/hooks.v1.json``
  is the hooks object itself, with no ``hooks`` wrapper.
* Kiro (https://kiro.dev/docs/hooks/ and https://kiro.dev/docs/hooks/actions/): a V3 hook
  file holds a ``hooks`` list of ``trigger`` and ``action`` entries; a non-zero exit blocks
  a Pre Tool Use hook, ``enabled: false`` skips the hook, and what a timeout does is not
  documented, so the timeout (seconds, default 60, 0 for none) must outlast Airlock's.

Switches that turn hooks off are findings too: ``disableAllHooks`` (Claude Code,
https://code.claude.com/docs/en/settings-reference, and Copilot's hooks reference),
Gemini CLI's ``hooksConfig.enabled`` and ``hooksConfig.disabled``
(https://geminicli.com/docs/reference/configuration/), Droid's ``hooksDisabled`` and
Kiro's per-hook ``enabled``.

Each command is read as POSIX ``sh`` reads it and walked for the exit status it ends
with (:class:`_Eval`): when Airlock refuses, the hook must exit 2, and when Airlock cannot
run it must exit non-zero (exactly 2 on the hosts above that block only on 2). A pipe, a
``&``, a command after it, ``|| true``, ``exit 0``, an ``if`` with no ``else`` or an
``exec`` (whose failure no ``|| exit 2`` catches) can each end the hook in another status.
A command this lint cannot walk (a loop, a here-document, Airlock inside a command
substitution) is a finding, never a pass.

A hook on an event that is not its host's pre-tool event, or one that names no host this
lint knows, is a finding too, and so is a file that runs no Airlock hook (unless
``--allow-none``). A handler whose ``type`` is not ``command`` (``http``, ``prompt``) runs
no command and is not read. The timeout of a Codex, Gemini CLI, Augment or Devin hook is
not checked: Codex's and Gemini's pages do not say what a timeout does, and the lint has
no verified default for Augment's or Devin's. Files are read with the doors' strict JSON reader: more than 1 MiB, a
repeated key, a malformed hooks section or a file with no hooks section this lint knows is
a file that could not be read.

Exit codes: 0 every file was read and every Airlock hook fails closed, 1 at least one
finding, 2 a file could not be read.
"""

from __future__ import annotations

import argparse
import json
import math
import re
import shlex
import sys
from collections.abc import Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

__all__ = [
    "COPILOT_DEFAULT_TIMEOUT_SEC",
    "KIRO_DEFAULT_TIMEOUT_SEC",
    "PRE_TOOL_EVENTS",
    "Finding",
    "HookConfigError",
    "LintResult",
    "lint_config",
    "lint_file",
    "main",
]

#: Each host's pre-tool-use events, as its adapter in ``doors/hosts/`` reads them. Copilot
#: also accepts the Claude-compatible ``PreToolUse`` (``doors/hosts/copilot.py``). Kiro's
#: are triggers in a V3 hook file: ``PreToolUse`` in a standalone file, ``preToolUse`` in
#: an agent profile (https://kiro.dev/docs/cli/v3/hooks-migration/).
PRE_TOOL_EVENTS: dict[str, frozenset[str]] = {
    "claude-code": frozenset({"PreToolUse"}),
    "codex": frozenset({"PreToolUse"}),
    "copilot": frozenset({"preToolUse", "PreToolUse"}),
    "cursor": frozenset({"preToolUse", "beforeShellExecution", "beforeMCPExecution"}),
    "gemini": frozenset({"BeforeTool"}),
    # 0.18.0: the Claude-shaped hosts of doors/hosts/droid.py, augment.py and devin.py.
    "droid": frozenset({"PreToolUse"}),
    "augment": frozenset({"PreToolUse"}),
    "devin": frozenset({"PreToolUse"}),
    "kiro": frozenset({"PreToolUse", "preToolUse"}),
}

#: Copilot's ``timeoutSec`` when an entry sets none (its hooks reference: "Default: 30").
COPILOT_DEFAULT_TIMEOUT_SEC = 30.0
#: Kiro's ``timeout`` when an entry sets none (https://kiro.dev/docs/hooks/: "default: 60").
KIRO_DEFAULT_TIMEOUT_SEC = 60.0
#: The longest delay a JavaScript timer holds (2^31 - 1 ms); Node fires a timer set past it
#: at once, so a host that arms one with a longer hook timeout times the hook out at once.
LONGEST_TIMER_SEC = 2_147_483.647

#: Hosts that block only on exit status 2 (and run the call on any other exit or a crash),
#: by the name a finding uses: their docs pages under docs/doors/ say so.
_EXIT_2_HOSTS = {
    "codex": "Codex",
    "gemini": "Gemini CLI",
    "augment": "Augment (Auggie)",
    "devin": "Devin",
}

_LAUNCHER = "airlock-pre-tool-use.sh"
_KNOWN_EVENTS = frozenset().union(*PRE_TOOL_EVENTS.values())
#: Handler keys that hold a command: Claude Code, Codex, Gemini and Cursor use ``command``
#: (Claude Code's exec form adds ``args``); Copilot uses ``bash``, ``powershell``,
#: ``command`` or ``exec`` with ``args``.
_SHELL_KEYS = ("command", "bash", "powershell")
#: Top-level keys that switch hooks off, so a settings file holding one and no hooks is a
#: known format: Claude Code's and Copilot's ``disableAllHooks``, Gemini CLI's
#: ``hooksConfig`` and Droid's ``hooksDisabled``.
_SWITCH_KEYS = ("disableAllHooks", "hooksConfig", "hooksDisabled")

_RULE_TEXT = {
    "claude-code-on-failure": (
        "Claude Code runs the call when this hook fails, cannot start or times out; set "
        '"onFailure": "block" on the handler (Claude Code 2.1.295 or later).'
    ),
    "droid-on-failure": (
        "Factory Droid runs the call when this hook times out, cannot start or exits other "
        'than 2; set "onFailure": "block" on the handler (docs/doors/droid.md).'
    ),
    "claude-code-async": (
        "an async hook runs in the background: it cannot block the call and onFailure has "
        "no effect; remove async and asyncRewake."
    ),
    "exit-2-on-failure": (
        "{host} blocks only on exit status 2, so the hook must exit 2 whenever Airlock "
        "refuses the call or cannot run; end the command with '|| exit 2' straight after the "
        "Airlock command or the bundled airlock-pre-tool-use.sh launcher, with no pipe, '&' "
        "or later command that can exit 0 ('; true', '|| true', 'exit 0') and no 'exec', "
        "whose failure '|| exit 2' never sees."
    ),
    "exit-status-masked": (
        "the hook does not always exit with the Airlock command's status, so a refusal or a "
        "failure can end in exit status 0 and the call runs (a pipe, '&', a command after it, "
        "'|| true', 'exit 0', an 'if' without an 'else' that runs Airlock, or Airlock not "
        "being the command that runs); end the command with the Airlock command, optionally "
        "followed by '|| exit 2'."
    ),
    "cursor-fail-closed": (
        'Cursor runs the call when this hook crashes or times out; set "failClosed": true '
        "on the entry."
    ),
    "copilot-timeout": (
        "Copilot runs the call when a hook times out; the timeout here ({timeout:g} s) must "
        "be longer than Airlock's own deadline ({deadline:g} s{why}), so Airlock refuses "
        "first, and at most {longest:.3f} s, past which a JavaScript timer fires at once."
    ),
    "kiro-timeout": (
        "Kiro's documentation does not say what a hook that times out does to the call; the "
        "timeout here ({timeout:g} s) must be 0 (none) or longer than Airlock's own deadline "
        "({deadline:g} s{why}), so Airlock answers first, and at most {longest:.3f} s, past "
        "which a JavaScript timer fires at once."
    ),
    "hooks-disabled": "{why}",
    "not-pre-tool-event": (
        "{event} is not a pre-tool event of {host} ({events}), so this hook cannot refuse the call."
    ),
    "unknown-host": "{named}, so this lint cannot show that the hook fails closed.",
    "unreadable-command": (
        "the command runs airlock but this lint cannot read it ({why}), so it cannot show "
        "that the hook fails closed."
    ),
    "no-airlock-hook": (
        "the file runs no Airlock hook (airlock-hook, airlock hook or the "
        "airlock-pre-tool-use.sh launcher); pass --allow-none to accept a hook file without "
        "one."
    ),
}

_DISABLED_TEXT = {
    "disableAllHooks": (
        "disableAllHooks is true: Claude Code then runs no hook from user, project, local or "
        "plugin settings (from managed settings, no hook at all), and Copilot none from this "
        "file (from its settings.json, none at all), so the Airlock hook does not run."
    ),
    "hooksConfig.enabled": (
        "hooksConfig.enabled is false: Gemini CLI runs no hook, so the Airlock hook does not run."
    ),
    "hooksConfig.disabled": (
        "hooksConfig.disabled names this hook ({name!r}): Gemini CLI skips it, so the call "
        "runs unchecked."
    ),
    "hooksDisabled": (
        "hooksDisabled is true: Factory Droid runs no hook from this level, so the Airlock "
        "hook does not run."
    ),
    "enabled": "enabled is false: Kiro skips this hook, so the call runs unchecked.",
}


class HookConfigError(ValueError):
    """A hook file this lint cannot read; the message says why."""


@dataclass(frozen=True)
class Finding:
    """One Airlock hook that would not fail closed."""

    rule: str
    location: str
    message: str
    host: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule": self.rule,
            "host": self.host,
            "location": self.location,
            "message": self.message,
        }


@dataclass
class LintResult:
    """What one file holds: its Airlock hooks, its findings, or why it could not be read."""

    path: str
    airlock_hooks: int = 0
    findings: list[Finding] = field(default_factory=list)
    error: str | None = None

    @property
    def exit_code(self) -> int:
        if self.error is not None:
            return 2
        return 1 if self.findings else 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "path": self.path,
            "airlock_hooks": self.airlock_hooks,
            "findings": [finding.to_dict() for finding in self.findings],
            "error": self.error,
        }


@dataclass
class _Invocation:
    """The hosts a command's Airlock invocations name, and the deadline one states."""

    hosts: list[str | None] = field(default_factory=list)
    deadline: float | None = None


# ---------------------------------------------------------------------------- reading


class _Op(str):
    """A shell operator, as opposed to a word that spells one (a quoted ``'||'``)."""

    __slots__ = ()


class _Unreadable(ValueError):
    """A command this lint cannot read or walk; the message names what stopped it."""


_OP_CHARS = "();<>|&"
#: The operators in a run of operator characters, longest first, read left to right as a
#: POSIX shell reads them. ``&>`` is ``&`` then ``>``, as ``sh`` (dash) reads it: bash's
#: redirection of both streams is a background job there.
_OP_TABLE = (
    *("&&", "||", ";;", "|&", "<<", ">>", "<&", ">&", "<>", ">|"),
    *("(", ")", ";", "&", "|", "<", ">"),
)
#: Shells whose ``-c SCRIPT`` the lint reads inside (0.18.0 review: ``bash -c "airlock-hook
#: --host codex"`` read as one word, so the hook went unrecognised and unchecked).
_C_SHELLS = frozenset({"sh", "bash", "zsh", "dash", "ksh"})
_PYTHON = re.compile(r"(python|pypy)[0-9.]*t?|py")
#: Words a shell runs another command through, its exit status passed on.
_PASS_THROUGH = frozenset({"command", "nohup", "builtin"})
_AIRLOCK_NAMES = ("airlock-hook", "airlock_hook_client", "agent_airlock", _LAUNCHER)
#: Nesting (subshells, groups, ``if``, ``sh -c`` scripts) deeper than this is not walked.
_MAX_DEPTH = 32
#: Commands that can change what a later word runs or the status the shell exits with,
#: where this lint cannot see it: `trap 'exit 0' EXIT` turns a refusal's exit 2 into 0.
_UNWALKED_COMMANDS = {
    "trap": "a trap",
    "alias": "an alias",
    "eval": "eval",
    ".": "a sourced file",
    "source": "a sourced file",
    "enable": "enable",
}
#: Reserved words this lint does not walk.
_UNSUPPORTED = {
    "case": "a case statement",
    "esac": "a case statement",
    "while": "a loop",
    "until": "a loop",
    "for": "a loop",
    "select": "a loop",
    "do": "a loop",
    "done": "a loop",
    "function": "a function definition",
    "coproc": "a coprocess",
}


def _is_op(lexeme: str | None, *names: str) -> bool:
    return isinstance(lexeme, _Op) and (not names or lexeme in names)


def _split_run(run: str) -> list[str]:
    """``run`` (operator characters only) as the operators a shell reads in it."""
    out: list[str] = []
    index = 0
    while index < len(run):
        operator = next(o for o in _OP_TABLE if run.startswith(o, index))
        out.append(_Op(operator))
        index += len(operator)
    return out


def _mentions_airlock(text: str) -> bool:
    lowered = text.lower()
    return any(name in lowered for name in _AIRLOCK_NAMES) or bool(
        re.search(r"\bairlock(\.exe)?\s+hook\b", lowered)
    )


class _Scanner:
    """A command split into words and operators as POSIX ``sh`` reads its quoting.

    :mod:`shlex` returns a quoted ``'||'`` and the operator ``||`` alike, and reads a
    newline as a space, so ``airlock-hook --host codex '||' exit 2`` passed as if it ended
    in ``|| exit 2`` and ``airlock-hook ...`` then ``exit 0`` on the next line read as one
    command. Here an operator is an :class:`_Op`, a newline is the operator ``"\\n"``, a
    ``#`` at the start of a word starts a comment, and a command substitution, ``${...}``
    or backtick text stays inside its word; one that runs Airlock is unreadable, since its
    exit status never reaches the hook's. So is an unquoted glob (``*``, ``?``, ``[...]``):
    zsh ends the whole command with status 1 when one matches nothing, before any
    ``|| exit 2`` runs.
    """

    def __init__(self, text: str) -> None:
        self.text = text
        self.tokens: list[str] = []
        self.word: list[str] = []
        self.started = False
        self.globs = ""  # the current word's unquoted *, ?, [ and ]

    def run(self) -> list[str]:
        index = 0
        while index < len(self.text):
            index = self._step(index)
        self._flush()
        return self.tokens

    def _flush(self) -> None:
        if self.started:
            if "*" in self.globs or "?" in self.globs or re.search(r"\[.*\]", self.globs):
                raise _Unreadable("an unquoted glob, which zsh fails on when nothing matches")
            self.tokens.append("".join(self.word))
        self.word, self.started, self.globs = [], False, ""

    def _step(self, index: int) -> int:
        char = self.text[index]
        if char in " \t\r":
            self._flush()
            return index + 1
        if char == "\n":
            self._flush()
            self.tokens.append(_Op("\n"))
            return index + 1
        if char == "#" and not self.started:
            end = self.text.find("\n", index)
            return len(self.text) if end == -1 else end
        if char in _OP_CHARS:
            if self.started and "".join(self.word).isdigit() and char in "<>":
                self.word, self.started = [], False  # the descriptor of `2>err`
            self._flush()
            end = index
            while end < len(self.text) and self.text[end] in _OP_CHARS:
                end += 1
            self.tokens += _split_run(self.text[index:end])
            return end
        self.started = True
        return self._word_part(index)

    def _word_part(self, index: int) -> int:
        char, text = self.text[index], self.text
        if char == "\\":
            if index + 1 >= len(text):
                raise _Unreadable("it ends in a backslash")
            if text[index + 1] != "\n":
                self.word.append(text[index + 1])
            return index + 2
        if char == "'":
            end = text.find("'", index + 1)
            if end == -1:
                raise _Unreadable("an unbalanced quote")
            self.word.append(text[index + 1 : end])
            return end + 1
        if char == '"':
            return self._double_quoted(index + 1)
        if char == "`" or text.startswith(("$(", "${"), index):
            return self._expansion(index)
        if char == "$" and text[index + 1 : index + 2] in tuple("?*@#$!-0123456789"):
            self.word.append(text[index : index + 2])  # `$?`, `$*`: parameters, not globs
            return index + 2
        if char in "*?[]":
            self.globs += char
        self.word.append(char)
        return index + 1

    def _double_quoted(self, index: int) -> int:
        text = self.text
        while index < len(text):
            char = text[index]
            if char == '"':
                return index + 1
            if char == "\\" and index + 1 < len(text) and text[index + 1] in '$`"\\\n':
                if text[index + 1] != "\n":
                    self.word.append(text[index + 1])
                index += 2
            elif char == "`" or text.startswith(("$(", "${"), index):
                index = self._expansion(index)
            else:
                self.word.append(char)
                index += 1
        raise _Unreadable("an unbalanced quote")

    def _expansion(self, index: int) -> int:
        """Keep ``$(...)``, ``${...}`` or backtick text in the word, as written."""
        text = self.text
        if text[index] == "`":
            end = index + 1
            while end < len(text) and text[end] != "`":
                end += 2 if text[end] == "\\" else 1
            closed = end < len(text)
        else:
            opening, closing = text[index + 1], ")" if text[index + 1] == "(" else "}"
            depth, end = 1, index + 2
            while end < len(text):
                depth += (text[end] == opening) - (text[end] == closing)
                if not depth:
                    break
                end += 2 if text[end] == "\\" else 1
            closed = not depth
        if not closed:
            raise _Unreadable("an unclosed substitution")
        piece = text[index : end + 1]
        if _mentions_airlock(piece):  # `${X:-$(airlock-hook ...)}` substitutes too
            raise _Unreadable("Airlock runs inside a command substitution")
        self.word.append(piece)
        return end + 1


def _scan(command: str, *, posix: bool, powershell: bool = False) -> list[str]:
    """``command`` as words and :class:`_Op` operators.

    The POSIX reading is :class:`_Scanner`'s. The other keeps backslashes, so a Windows path
    (a ``powershell`` command) keeps its separators; a word in matching quotes loses them,
    and PowerShell's call operator ``&`` before a command is a word, not a background job.
    """
    if posix:
        tokens = _Scanner(command).run()
    else:
        lexer = shlex.shlex(command, posix=False, punctuation_chars=_OP_CHARS + "\n")
        lexer.whitespace_split = True
        lexer.whitespace = " \t\r"
        try:
            raw = list(lexer)
        except ValueError as exc:
            raise _Unreadable("an unbalanced quote") from exc
        tokens = []
        for word in raw:
            if word and all(ch in _OP_CHARS + "\n" for ch in word):
                for part in re.split(r"(\n)", word):
                    tokens += [_Op("\n")] if part == "\n" else _split_run(part)
            elif len(word) > 1 and word[0] == word[-1] and word[0] in "\"'":
                tokens.append(word[1:-1])
            else:
                tokens.append(word)
    if powershell:
        for index, lexeme in enumerate(tokens):
            at_start = index == 0 or _is_op(tokens[index - 1], ";", "\n", "|", "||", "&&", "(")
            if _is_op(lexeme, "&") and at_start:
                tokens[index] = "&"
    return tokens


def _basename(lexeme: str) -> str:
    return lexeme.replace("\\", "/").rsplit("/", 1)[-1]


def _stem(lexeme: str) -> str:
    base = _basename(lexeme).lower()
    return base[:-4] if base.endswith(".exe") else base


def _option(tokens: Sequence[str], start: int, name: str) -> str | None:
    """The value of ``name`` (``--host x`` or ``--host=x``) in the command at ``start``."""
    for index in range(start, len(tokens)):
        lexeme = tokens[index]
        if isinstance(lexeme, _Op):
            return None
        if lexeme == name and index + 1 < len(tokens):
            value = tokens[index + 1]
            return None if isinstance(value, _Op) else value
        if lexeme.startswith(name + "="):
            return lexeme[len(name) + 1 :]
    return None


def _airlock_start(tokens: Sequence[str], index: int) -> int | None:
    """Where the arguments of an Airlock hook start, if one starts at ``tokens[index]``."""
    word, rest = tokens[index], list(tokens[index + 1 :])
    if isinstance(word, _Op):
        return None
    base = _stem(word)
    if base == "airlock-hook":
        return index + 1
    if base == "airlock" and rest[:1] == ["hook"] and rest[1:2] != ["pins"]:
        return index + 2
    if word == "-m" and rest[:1] in (["airlock_hook_client"], ["agent_airlock.cli.hook"]):
        return index + 2
    if word == "-m" and rest[:2] == ["agent_airlock.cli", "hook"]:
        return index + 3
    return None


def _deadline(value: str | None) -> float | None:
    if value is None:
        return None
    try:
        seconds = float(value)
    except ValueError:
        return None
    return seconds if seconds > 0 else None


def _looked_up(tokens: Sequence[str], index: int) -> bool:
    """Whether ``tokens[index]`` is a name looked up, not run (``command -v airlock-hook``)."""
    previous = tokens[index - 1] if index else None
    if previous is None or isinstance(previous, _Op):
        return False
    if previous in ("which", "type", "hash"):
        return True
    return previous in ("-v", "-V") and index >= 2 and tokens[index - 2] == "command"


def _invocation(tokens: Sequence[str]) -> _Invocation:
    """Every Airlock invocation in ``tokens``, wherever it sits, by the host it names."""
    found = _Invocation()
    for index, lexeme in enumerate(tokens):
        if isinstance(lexeme, _Op) or _looked_up(tokens, index):
            continue
        if lexeme.lower().endswith(_LAUNCHER):
            after = tokens[index + 1] if index + 1 < len(tokens) else None
            found.hosts.append(None if after is None or isinstance(after, _Op) else after)
            continue
        start = _airlock_start(tokens, index)
        if start is not None:
            found.hosts.append(_option(tokens, start, "--host"))
            explicit = _deadline(_option(tokens, start, "--timeout"))
            if explicit is not None:
                found.deadline = explicit
    return found


def _shell_options(words: Sequence[str], start: int) -> tuple[bool, int]:
    """Whether a shell's options from ``start`` include ``-c``, and where its operands start."""
    index, script = start, False
    while index < len(words) and not isinstance(words[index], _Op):
        word = words[index]
        if word == "--":
            return script, index + 1
        if word in ("-o", "+o"):
            index += 2
        elif len(word) > 1 and word[0] in "-+":
            script = script or (word[0] == "-" and not word.startswith("--") and "c" in word)
            index += 1
        else:
            break
    return script, index


def _c_scripts(tokens: Sequence[str]) -> Iterator[str]:
    """The ``SCRIPT`` of each ``<shell> -c SCRIPT`` in ``tokens`` that mentions airlock."""
    for index, lexeme in enumerate(tokens):
        if isinstance(lexeme, _Op) or _stem(lexeme) not in _C_SHELLS:
            continue
        script, at = _shell_options(tokens, index + 1)
        if script and at < len(tokens) and not isinstance(tokens[at], _Op):
            if "airlock" in tokens[at].lower():
                yield tokens[at]


def _discover(tokens: Sequence[str], depth: int = 0) -> _Invocation:
    """:func:`_invocation` over ``tokens`` and the shell scripts they run, nested ones too."""
    found = _invocation(tokens)
    for script in _c_scripts(tokens):
        if depth >= _MAX_DEPTH:
            raise _Unreadable("shell scripts nested too deep")
        inner = _discover(_scan(script, posix=True), depth + 1)
        found.hosts += inner.hosts
        found.deadline = found.deadline if found.deadline is not None else inner.deadline
    return found


@dataclass
class _Reading:
    """One command a handler runs: its words and operators, and the hosts they name."""

    tokens: list[str]
    shell: bool  # read by a shell; an exec-form command is one argv and no shell
    invocation: _Invocation


@dataclass(frozen=True)
class _Unread:
    """A command that mentions airlock but cannot be read."""

    why: str


def _shell_reading(value: str, *, powershell: bool) -> _Reading | _Unread | None:
    """``value`` read the POSIX way first and the Windows way second (``powershell`` the
    other way round): the first reading that finds an Airlock invocation wins.

    The second reading is only for a command the first reads whole but finds no Airlock in
    (a Windows path whose backslashes POSIX quoting drops). When the first refuses the
    command (an unquoted glob, Airlock in a substitution), the second cannot overrule it.
    """
    failures: list[str] = []
    for second, posix in enumerate((False, True) if powershell else (True, False)):
        try:
            tokens = _scan(value, posix=posix, powershell=powershell)
            invocation = _discover(tokens)
        except _Unreadable as exc:
            if not second:
                return _Unread(str(exc))
            failures.append(str(exc))
            continue
        if invocation.hosts:
            return _Reading(tokens, True, invocation)
    return _Unread(failures[0]) if failures else None


def _readings(handler: Mapping[str, Any], location: str) -> list[_Reading | _Unread]:
    """Each command ``handler`` runs that starts Airlock, or why it cannot be read.

    An exec-form command (``exec``, or ``command`` with ``args``) is its words already,
    run with no shell, so an ``"||"`` among them is an argument, not an operator.
    """
    readings: list[_Reading | _Unread] = []
    args = handler.get("args")
    if args is not None and (
        not isinstance(args, list) or not all(isinstance(a, str) for a in args)
    ):
        raise HookConfigError(f"{location}.args is not a list of strings")
    for key in (*_SHELL_KEYS, "exec"):
        value = handler.get(key)
        if value is None:
            continue
        if not isinstance(value, str):
            raise HookConfigError(f"{location}.{key} is not a string")
        if key == "exec" or (key == "command" and args is not None):
            argv = [value, *(args or [])]
            try:
                invocation = _discover(argv)
            except _Unreadable as exc:
                readings.append(_Unread(str(exc)))
                continue
            if invocation.hosts:
                readings.append(_Reading(argv, False, invocation))
            continue
        if "airlock" not in value.lower():
            continue
        reading = _shell_reading(value, powershell=key == "powershell")
        if reading is not None:
            readings.append(reading)
    return readings


# ------------------------------------------------------------------------ the walk


@dataclass(frozen=True)
class _Simple:
    """A simple command, by what it does to the exit status."""

    kind: str  # "airlock", "shell" (sh -c SCRIPT), "true", "false", "exit" or "other"
    exec_: bool = False
    script: _Seq | None = None
    exit_arg: str | None = None


@dataclass(frozen=True)
class _Pipeline:
    commands: tuple[_Node, ...]
    negated: bool


@dataclass(frozen=True)
class _AndOr:
    first: _Pipeline
    rest: tuple[tuple[str, _Pipeline], ...]


@dataclass(frozen=True)
class _Seq:
    items: tuple[tuple[_AndOr, bool], ...]  # (and-or list, run in the background)


@dataclass(frozen=True)
class _Subshell:
    body: _Seq


@dataclass(frozen=True)
class _Group:
    body: _Seq


@dataclass(frozen=True)
class _If:
    arms: tuple[tuple[_Seq, _Seq], ...]  # (condition, body)
    otherwise: _Seq | None


_Node = _Simple | _Subshell | _Group | _If


def _is_assignment(word: str) -> bool:
    name, eq, _ = word.partition("=")
    return bool(eq) and name.isidentifier()


def _skip_options(words: Sequence[str], index: int, with_value: frozenset[str]) -> int:
    """Past the options at ``index`` (``--`` included), each of ``with_value`` with its value."""
    while index < len(words) and words[index].startswith("-") and words[index] != "-":
        word = words[index]
        index += 2 if word in with_value else 1
        if word == "--":
            break
    return index


def _command_word(words: Sequence[str]) -> tuple[int, bool] | None:
    """The index of the program ``words`` run, past assignments and the wrappers that pass
    its exit status on, and whether ``exec`` replaces the shell with it."""
    index, exec_ = 0, False
    while index < len(words):
        word = words[index]
        if _is_assignment(word) or word in _PASS_THROUGH or word == "&":
            index += 1
        elif word == "exec":
            exec_, index = True, index + 1
        elif word == "env":
            index = _skip_options(words, index + 1, frozenset({"-u", "--unset"}))
            while index < len(words) and _is_assignment(words[index]):
                index += 1
        elif word == "nice":
            index = _skip_options(words, index + 1, frozenset({"-n", "--adjustment"}))
        elif word == "time":
            index = _skip_options(words, index + 1, frozenset())
        elif word == "timeout":
            options = frozenset({"-s", "--signal", "-k", "--kill-after"})
            index = _skip_options(words, index + 1, options) + 1  # and the duration
        else:
            return index, exec_
    return None


def _python_runs_airlock(words: Sequence[str], index: int) -> bool:
    while index < len(words):
        word = words[index]
        if word == "-m":
            return _airlock_start(words, index) is not None
        if word.startswith("-c") or not word.startswith("-") or word == "-":
            return False
        index += 2 if word in ("-X", "-W") else 1
    return False


def _classify(words: Sequence[str], depth: int) -> _Simple:
    found = _command_word(words)
    if found is None:
        return _Simple("true")  # assignments or redirections only
    index, exec_ = found
    word, stem = words[index], _stem(words[index])
    if word.lower().endswith(_LAUNCHER) or _airlock_start(words, index) is not None:
        return _Simple("airlock", exec_)
    if _PYTHON.fullmatch(stem):
        return _Simple("airlock" if _python_runs_airlock(words, index + 1) else "other", exec_)
    if stem in _C_SHELLS:
        script, at = _shell_options(words, index + 1)
        if at >= len(words):
            return _Simple("other", exec_)
        if script:
            return _Simple("shell", exec_, script=_parse(_scan(words[at], posix=True), depth + 1))
        return _Simple("airlock" if words[at].lower().endswith(_LAUNCHER) else "other", exec_)
    if word in ("true", ":", "false"):
        return _Simple("false" if word == "false" else "true", exec_)
    if word in _UNWALKED_COMMANDS or (word == "hash" and "-p" in words[index:]):
        raise _Unreadable(_UNWALKED_COMMANDS.get(word, "hash -p"))
    if word == "exit":  # `return` outside a function: bash goes on, dash exits
        return _Simple("exit", exec_, exit_arg=words[index + 1] if index + 1 < len(words) else None)
    return _Simple("other", exec_)


class _Parser:
    """A command line as lists, and-or lists, pipelines, subshells, groups and ``if``.

    What it does not take (loops, ``case``, functions, here-documents) is
    :class:`_Unreadable`.
    """

    def __init__(self, tokens: Sequence[str], depth: int) -> None:
        self.tokens = tokens
        self.pos = 0
        self.depth = depth

    def _peek(self) -> str | None:
        return self.tokens[self.pos] if self.pos < len(self.tokens) else None

    def _word(self, *names: str) -> bool:
        lexeme = self._peek()
        return lexeme is not None and not isinstance(lexeme, _Op) and lexeme in names

    def _expect_word(self, name: str) -> None:
        if not self._word(name):
            raise _Unreadable(f"'{name}' is missing")
        self.pos += 1

    def _skip_newlines(self) -> None:
        while _is_op(self._peek(), "\n"):
            self.pos += 1

    def parse(self) -> _Seq:
        seq = self.seq(frozenset(), empty_ok=True)
        if self.pos < len(self.tokens):
            raise _Unreadable(f"an unexpected {self.tokens[self.pos]!r}")
        return seq

    def _at_end(self, stop: frozenset[str]) -> bool:
        lexeme = self._peek()
        return lexeme is None or _is_op(lexeme, ")") or self._word(*stop)

    def seq(self, stop: frozenset[str], *, empty_ok: bool = False) -> _Seq:
        """A list, as POSIX's grammar has it: each and-or list ends in one ``;`` or ``&``,
        newlines, or the end. ``a ; ; b``, a leading ``;`` and an empty body are syntax
        errors, which zsh exits 1 on (sh and dash exit 2), so they are not read."""
        items: list[tuple[_AndOr, bool]] = []
        self._skip_newlines()
        while not self._at_end(stop):
            and_or = self._and_or()
            background = _is_op(self._peek(), "&")
            if background or _is_op(self._peek(), ";"):
                self.pos += 1
            elif not _is_op(self._peek(), "\n") and not self._at_end(stop):
                raise _Unreadable(f"an unexpected {self._peek()!r}")
            self._skip_newlines()
            items.append((and_or, background))
        if not items and not empty_ok:
            raise _Unreadable("an empty list of commands")
        return _Seq(tuple(items))

    def _and_or(self) -> _AndOr:
        first = self._pipeline()
        rest: list[tuple[str, _Pipeline]] = []
        while _is_op(self._peek(), "&&", "||"):
            operator = str(self.tokens[self.pos])
            self.pos += 1
            self._skip_newlines()
            rest.append((operator, self._pipeline()))
        return _AndOr(first, tuple(rest))

    def _pipeline(self) -> _Pipeline:
        negated = self._word("!")
        self.pos += negated
        if negated and self._word("!"):
            raise _Unreadable("'! !', which shells parse differently")
        commands = [self._command()]
        while _is_op(self._peek(), "|", "|&"):
            self.pos += 1
            self._skip_newlines()
            commands.append(self._command())
        return _Pipeline(tuple(commands), negated)

    def _command(self) -> _Node:
        lexeme = self._peek()
        if isinstance(lexeme, _Op) and ("<" in lexeme or ">" in lexeme):
            return self._simple()  # `>/dev/null`: a command of redirections only
        if lexeme is None or (isinstance(lexeme, _Op) and lexeme != "("):
            raise _Unreadable("a command is missing")
        if self.depth >= _MAX_DEPTH:
            raise _Unreadable("commands nested too deep")
        if lexeme in _UNSUPPORTED and not isinstance(lexeme, _Op):
            raise _Unreadable(_UNSUPPORTED[lexeme])
        if lexeme in ("then", "elif", "else", "fi", "}", "!") and not isinstance(lexeme, _Op):
            raise _Unreadable(f"an unexpected {lexeme!r}")
        if _is_op(lexeme) or lexeme in ("{", "if"):
            self.depth += 1
            try:
                return self._compound(lexeme)
            finally:
                self.depth -= 1
        return self._simple()

    def _compound(self, lexeme: str) -> _Node:
        self.pos += 1
        if lexeme == "{":
            body = self.seq(frozenset({"}"}))
            self._expect_word("}")
            return _Group(body)
        if lexeme == "if":
            return self._if()
        body = self.seq(frozenset())
        if not _is_op(self._peek(), ")"):
            raise _Unreadable("')' is missing")
        self.pos += 1
        return _Subshell(body)

    def _if(self) -> _If:
        arms: list[tuple[_Seq, _Seq]] = []
        while True:
            condition = self.seq(frozenset({"then"}))
            self._expect_word("then")
            arms.append((condition, self.seq(frozenset({"elif", "else", "fi"}))))
            if self._word("elif"):
                self.pos += 1
                continue
            otherwise = None
            if self._word("else"):
                self.pos += 1
                otherwise = self.seq(frozenset({"fi"}))
            self._expect_word("fi")
            return _If(tuple(arms), otherwise)

    def _simple(self) -> _Simple:
        words: list[str] = []
        if self._word("[["):  # bash's test: its && and || are not the shell's
            while self._peek() is not None and not self._word("]]"):
                self.pos += 1
            self._expect_word("]]")
            return _Simple("other")
        while (lexeme := self._peek()) is not None:
            if not isinstance(lexeme, _Op):
                words.append(lexeme)
            elif lexeme.startswith("<<"):
                raise _Unreadable("a here-document")
            elif "<" in lexeme or ">" in lexeme:
                target = self.tokens[self.pos + 1] if self.pos + 1 < len(self.tokens) else None
                if target is None or isinstance(target, _Op):
                    raise _Unreadable("a redirection without a target")
                self.pos += 1
            elif lexeme == "(":
                raise _Unreadable("a function definition")
            else:
                break
            self.pos += 1
        return _classify(words, self.depth)


def _parse(tokens: Sequence[str], depth: int = 0) -> _Seq:
    return _Parser(tokens, depth).parse()


#: The exit status Airlock's command ends with when it cannot run (missing, crashed,
#: killed): any status but 0 and 2. Statuses are kept as 0, 1 (any other), 2 and this.
_FAILED = 127
#: (exit status, the shell has exited, Airlock's command ran on this path and its status
#: was not thrown away: in a background job or a pipe's left side it is).
_State = tuple[int, bool, bool]
_START: frozenset[_State] = frozenset({(0, False, False)})


def _status(value: int) -> int:
    return value if value in (0, 2, _FAILED) else 1


class _Eval:
    """Every way a command can end, when Airlock's command ends with ``outcome``.

    A condition is taken both ways unless its status is known, and a command this lint does
    not know ends with 0 or 1, where 1 stands for every status but 0: ``&&``, ``||`` and
    ``if`` treat 2 as they treat 1, and 2 would only refuse, so 1 is the worse case.
    ``tests/test_hook_lint_0_18_0.py`` runs a corpus of commands under ``/bin/sh`` and
    ``dash`` and checks that each real status is one this predicts.
    """

    def __init__(self, outcome: int) -> None:
        self.outcome = outcome

    def seq(self, seq: _Seq, states: frozenset[_State]) -> frozenset[_State]:
        for and_or, background in seq.items:
            after: set[_State] = set()
            for state in states:
                if state[1]:
                    after.add(state)
                elif background:
                    after.add((0, False, state[2]))  # a background job's status is lost
                    # zsh runs all but the last pipe of `a && b &` in the shell itself, so
                    # an `exit` there ends the hook.
                    after |= {each for each in self.and_or(and_or, state) if each[1]}
                else:
                    after |= self.and_or(and_or, state)
            states = frozenset(after)
        return states

    def and_or(self, node: _AndOr, state: _State) -> set[_State]:
        states = self.pipeline(node.first, state)
        for operator, pipeline in node.rest:
            after: set[_State] = set()
            for each in states:
                runs = not each[1] and (each[0] == 0) == (operator == "&&")
                after |= self.pipeline(pipeline, each) if runs else {each}
            states = after
        return states

    def pipeline(self, node: _Pipeline, state: _State) -> set[_State]:
        states = self.command(node.commands[-1], state)
        if len(node.commands) > 1:
            # The last part's status is the pipe's. sh, dash and bash run it in a subshell,
            # zsh in the shell itself, so `a | exit 0` ends a zsh hook; its `$?` starts as
            # the previous status in dash and as 0 in bash.
            states |= self.command(node.commands[-1], (0, False, state[2]))
            states |= {(status, False, ran) for status, _, ran in states}
        if node.negated:
            states = {(s, e, r) if e else (0 if s else 1, False, r) for s, e, r in states}
        return states

    def command(self, node: _Node, state: _State) -> set[_State]:
        if isinstance(node, _Simple):
            return self.simple(node, state)
        if isinstance(node, _Subshell):
            inner = self.seq(node.body, frozenset({state}))
            return {(status, False, ran) for status, _, ran in inner}
        if isinstance(node, _Group):
            return set(self.seq(node.body, frozenset({state})))
        return self.branch(node, state)

    def branch(self, node: _If, state: _State) -> set[_State]:
        ended: set[_State] = set()
        pending = frozenset({state})
        for condition, body in node.arms:
            untaken: set[_State] = set()
            for status, exited, ran in self.seq(condition, pending):
                if exited:
                    ended.add((status, exited, ran))
                elif status == 0:
                    ended |= self.seq(body, frozenset({(0, False, ran)}))
                else:
                    untaken.add((status, False, ran))
            pending = frozenset(untaken)
        if pending and node.otherwise is not None:
            ended |= self.seq(node.otherwise, pending)
        else:  # no branch ran: an if's status is then 0
            ended |= {(0, False, ran) for _, _, ran in pending}
        return ended

    def simple(self, node: _Simple, state: _State) -> set[_State]:
        current, _, ran = state
        exits = node.exec_
        if node.kind == "airlock":
            return {(self.outcome, exits, True)}
        if node.kind == "shell" and node.script is not None:
            inner = self.seq(node.script, frozenset({(0, False, ran)}))
            return {(status, exits, inner_ran) for status, _, inner_ran in inner}
        if node.kind in ("true", "false"):
            return {(0 if node.kind == "true" else 1, exits, ran)}
        if node.kind == "exit":
            argument = node.exit_arg
            if argument is None or argument in ("$?", "$LASTEXITCODE"):
                return {(current, True, ran)}
            if argument.isdigit():
                return {(_status(int(argument) % 256), True, ran)}
            return {(0, True, ran), (1, True, ran)}
        return {(0, exits, ran), (1, exits, ran)}


def _endings(seq: _Seq, outcome: int) -> frozenset[_State]:
    return _Eval(outcome).seq(seq, _START)


def _final_statuses(seq: _Seq, outcome: int) -> frozenset[int]:
    return frozenset(status for status, _, _ in _endings(seq, outcome))


def _fails_closed(seq: _Seq, *, exit_2: bool) -> bool:
    """Whether the hook refuses whenever Airlock does not admit the call.

    When Airlock refuses, every path that ran it must exit 2. A path that never ran it
    (``if`` without an ``else``, ``true || airlock-hook``) and every path when Airlock
    cannot run must refuse as the host reads a failure: exit 2 on a host that blocks only
    on 2 (``exit_2``), any status but 0 elsewhere.
    """

    def refuses(status: int) -> bool:
        return status == 2 if exit_2 else status != 0

    for status, _, ran in _endings(seq, 2):
        if (status != 2) if ran else not refuses(status):
            return False
    return all(refuses(status) for status, _, _ in _endings(seq, _FAILED))


def _walk(reading: _Reading) -> _Seq:
    """``reading`` as a command line to walk; an exec-form command is one simple command."""
    if reading.shell:
        return _parse(reading.tokens)
    simple = _classify(reading.tokens, 0)
    return _Seq(((_AndOr(_Pipeline((simple,), False), ()), False),))


# ---------------------------------------------------------------------------- rules


@dataclass(frozen=True)
class _Context:
    """How a file holds its hooks, and what it switches off by name."""

    shape: str = "object"  # "object": keyed by event; "kiro": a Kiro V3 list of entries
    prefix: str = "hooks."
    disabled_names: frozenset[str] = frozenset()


def _hook_deadline(handler: Mapping[str, Any], invocation: _Invocation) -> tuple[float, str]:
    """Airlock's own deadline for this hook, and where the number comes from."""
    from airlock_hook_client import MAX_TIMEOUT

    if invocation.deadline is not None:
        return invocation.deadline, ", from --timeout"
    env = handler.get("env")
    if isinstance(env, Mapping):
        configured = _deadline(str(env.get("AIRLOCK_HOOK_TIMEOUT", "")) or None)
        if configured is not None:
            return configured, ", from env AIRLOCK_HOOK_TIMEOUT"
    return MAX_TIMEOUT, (
        ", the most AIRLOCK_HOOK_TIMEOUT can set; pass --timeout to state a shorter one"
    )


def _timeout(
    handler: Mapping[str, Any], keys: tuple[str, ...], default: float, where: str
) -> float:
    raw: Any = default
    for key in reversed(keys):  # the first key wins over its aliases
        raw = handler.get(key, raw)
    if isinstance(raw, bool) or not isinstance(raw, int | float):
        raise HookConfigError(f"{where}: {keys[0]} is not a number")
    try:
        return float(raw)
    except OverflowError:  # an integer past a double's range: past every bound there is
        return math.inf if raw > 0 else -math.inf


def _host_findings(
    host: str,
    event: str,
    handler: Mapping[str, Any],
    reading: _Reading,
    walked: _Seq | None,
    location: str,
) -> list[Finding]:
    def finding(rule: str, **values: Any) -> Finding:
        values.setdefault("host", host)
        return Finding(rule, location, _RULE_TEXT[rule].format(**values), host)

    events = PRE_TOOL_EVENTS[host]
    if event not in events:
        return [finding("not-pre-tool-event", event=event, events=", ".join(sorted(events)))]
    found: list[Finding] = []
    background = handler.get("async") is True or handler.get("asyncRewake") is True
    if host == "claude-code" and background:
        found.append(finding("claude-code-async"))
    if host in ("claude-code", "droid") and handler.get("onFailure") != "block":
        found.append(finding(f"{host}-on-failure"))
    if host == "cursor" and handler.get("failClosed") is not True:
        found.append(finding("cursor-fail-closed"))
    if host in ("copilot", "kiro"):
        keys = ("timeoutSec", "timeout") if host == "copilot" else ("timeout",)
        default = COPILOT_DEFAULT_TIMEOUT_SEC if host == "copilot" else KIRO_DEFAULT_TIMEOUT_SEC
        timeout = _timeout(handler, keys, default, location)
        deadline, why = _hook_deadline(handler, reading.invocation)
        short = timeout <= deadline and not (host == "kiro" and timeout == 0)
        if short or not timeout <= LONGEST_TIMER_SEC:
            found.append(
                finding(
                    f"{host}-timeout",
                    timeout=timeout,
                    deadline=deadline,
                    why=why,
                    longest=LONGEST_TIMER_SEC,
                )
            )
    if walked is not None:
        exit_2 = host in _EXIT_2_HOSTS
        if not _fails_closed(walked, exit_2=exit_2):
            name = _EXIT_2_HOSTS.get(host, host)
            found.append(
                finding("exit-2-on-failure" if exit_2 else "exit-status-masked", host=name)
            )
    return found


def _unlintable(host: str | None, shape: str) -> str | None:
    """Why this lint has no rules for ``host`` in a file of ``shape``, or None."""
    known = ", ".join(sorted(PRE_TOOL_EVENTS))
    if host is None:
        return f"the hook names no host; this lint has rules for {known} only"
    if host not in PRE_TOOL_EVENTS:
        return f"the hook names host {host!r}; this lint has rules for {known} only"
    if host == "kiro" and shape != "kiro":
        return (
            "the hook names host 'kiro' outside a Kiro V3 hook file (a hooks list of trigger "
            "and action, .kiro/hooks/*.json), the only Kiro hook form this lint reads"
        )
    if host != "kiro" and shape == "kiro":
        return f"the hook names host {host!r} in a Kiro hook file, which Kiro runs"
    return None


def _lint_handler(
    handler: Any, event: str, location: str, result: LintResult, ctx: _Context
) -> None:
    if not isinstance(handler, Mapping):
        raise HookConfigError(f"{location} is not an object")
    if handler.get("type", "command") != "command":
        return  # an http, prompt or agent hook runs no command, whatever else it holds
    findings: list[Finding] = []
    is_airlock = False
    for reading in _readings(handler, location):
        is_airlock = True
        if isinstance(reading, _Unread):
            message = _RULE_TEXT["unreadable-command"].format(why=reading.why)
            findings.append(Finding("unreadable-command", location, message))
            continue
        walked: _Seq | None = None
        try:
            walked = _walk(reading)
        except _Unreadable as exc:
            message = _RULE_TEXT["unreadable-command"].format(why=exc)
            findings.append(Finding("unreadable-command", location, message))
        for host in dict.fromkeys(reading.invocation.hosts):
            named = _unlintable(host, ctx.shape)
            if named is not None:
                message = _RULE_TEXT["unknown-host"].format(named=named)
                findings.append(Finding("unknown-host", location, message, host))
                continue
            assert host is not None  # nosec B101 - _unlintable returns a reason for None
            findings.extend(_host_findings(host, event, handler, reading, walked, location))
    if not is_airlock:
        return
    result.airlock_hooks += 1
    findings += _switched_off(handler, location, ctx)
    for item in findings:
        if item not in result.findings:
            result.findings.append(item)


def _switched_off(handler: Mapping[str, Any], location: str, ctx: _Context) -> list[Finding]:
    """The Airlock hook's own off switches: Kiro's ``enabled`` and Gemini's names."""
    found = []
    if ctx.shape == "kiro" and handler.get("enabled") is False:
        found.append(Finding("hooks-disabled", location, _DISABLED_TEXT["enabled"], "kiro"))
    for key in ("name", "command"):
        name = handler.get(key)
        if isinstance(name, str) and name in ctx.disabled_names:
            why = _DISABLED_TEXT["hooksConfig.disabled"].format(name=name)
            found.append(Finding("hooks-disabled", location, why, "gemini"))
            break
    return found


def _lint_event(event: str, entries: Any, result: LintResult, ctx: _Context) -> None:
    where = f"{ctx.prefix}{event}"
    if not isinstance(entries, list):
        if event in _KNOWN_EVENTS:
            raise HookConfigError(f"{where} is not a list")
        return  # a setting kept under hooks that is no event list this lint reads
    if event not in _KNOWN_EVENTS and not all(isinstance(e, Mapping) for e in entries):
        return
    for index, entry in enumerate(entries):
        location = f"{where}[{index}]"
        if isinstance(entry, Mapping) and "hooks" in entry:
            group = entry["hooks"]
            if not isinstance(group, list):
                raise HookConfigError(f"{location}.hooks is not a list")
            for inner, handler in enumerate(group):
                _lint_handler(handler, event, f"{location}.hooks[{inner}]", result, ctx)
        else:
            _lint_handler(entry, event, location, result, ctx)


def _lint_kiro(hooks: list[Any], result: LintResult, ctx: _Context) -> None:
    """A Kiro V3 hooks list: each entry's ``trigger``, ``action`` and switches."""
    for index, entry in enumerate(hooks):
        location = f"hooks[{index}]"
        if not isinstance(entry, Mapping):
            raise HookConfigError(f"{location} is not an object")
        trigger, action = entry.get("trigger"), entry.get("action")
        if not isinstance(trigger, str):
            raise HookConfigError(f"{location}.trigger is not a string")
        if not isinstance(action, Mapping):
            raise HookConfigError(f"{location}.action is not an object")
        if "enabled" in entry and not isinstance(entry["enabled"], bool):
            raise HookConfigError(f"{location}.enabled is not a boolean")
        if action.get("type") != "command":
            continue  # an agent prompt runs no command
        handler = {key: entry[key] for key in ("name", "timeout", "enabled") if key in entry}
        if "command" in action:
            handler["command"] = action["command"]
        _lint_handler(handler, trigger, location, result, ctx)


def _flag(document: Mapping[str, Any], key: str, where: str) -> bool | None:
    value = document.get(key)
    if value is not None and not isinstance(value, bool):
        raise HookConfigError(f"{where} is not a boolean")
    return value


def _file_switches(document: Mapping[str, Any], result: LintResult) -> frozenset[str]:
    """Findings for the switches that turn every hook off; Gemini's disabled names."""

    def off(where: str, host: str | None) -> None:
        text = _DISABLED_TEXT[where.removeprefix("hooks.")]
        result.findings.append(Finding("hooks-disabled", where, text, host))

    if _flag(document, "disableAllHooks", "disableAllHooks") is True:
        off("disableAllHooks", None)
    if _flag(document, "hooksDisabled", "hooksDisabled") is True:
        off("hooksDisabled", "droid")
    hooks = document.get("hooks")
    if isinstance(hooks, Mapping) and _flag(hooks, "hooksDisabled", "hooks.hooksDisabled"):
        off("hooks.hooksDisabled", "droid")
    config = document.get("hooksConfig")
    if config is None:
        return frozenset()
    if not isinstance(config, Mapping):
        raise HookConfigError("hooksConfig is not an object")
    if _flag(config, "enabled", "hooksConfig.enabled") is False:
        off("hooksConfig.enabled", "gemini")
    names = config.get("disabled", [])
    if not isinstance(names, list) or not all(isinstance(n, str) for n in names):
        raise HookConfigError("hooksConfig.disabled is not a list of strings")
    return frozenset(names)


def _lint_document(document: Mapping[str, Any], result: LintResult) -> None:
    disabled = _file_switches(document, result)
    top_level = {key: value for key, value in document.items() if key in _KNOWN_EVENTS}
    if "hooks" in document:
        hooks = document["hooks"]
        if isinstance(hooks, list):  # Kiro V3: a hook file, or an agent profile's list
            _lint_kiro(hooks, result, _Context("kiro", "", disabled))
        elif isinstance(hooks, Mapping):
            for event, entries in hooks.items():
                _lint_event(str(event), entries, result, _Context("object", "hooks.", disabled))
        else:
            raise HookConfigError("hooks is neither an object nor a list")
        # Devin reads .devin/hooks.v1.json's top-level events whatever else it holds, so an
        # event beside a `hooks` key is read too.
        events: Mapping[str, Any] = top_level
    elif top_level or "hooksDisabled" in document:
        # Droid's hooks.json and Devin's .devin/hooks.v1.json: the hooks object itself.
        events = document
    elif any(key in document for key in _SWITCH_KEYS):
        return  # a settings file that switches hooks and holds none
    else:
        raise HookConfigError(
            'unknown format: the file has no "hooks" key and no pre-tool event key ('
            + ", ".join(sorted(_KNOWN_EVENTS))
            + "), so this lint cannot tell which hooks it holds"
        )
    for event, entries in events.items():
        _lint_event(str(event), entries, result, _Context("object", "", disabled))


def lint_config(document: Any, *, source: str = "<config>", allow_none: bool = False) -> LintResult:
    """Lint one decoded hook file.

    Args:
        document: The file's JSON value.
        source: The name the result carries.
        allow_none: Accept a file that runs no Airlock hook; by default that is a finding
            (``no-airlock-hook``).

    Returns:
        The file's :class:`LintResult`; ``error`` is set when the hooks section cannot be
        read or the file holds none this lint knows.
    """
    result = LintResult(source)
    try:
        if not isinstance(document, Mapping):
            raise HookConfigError("the file is not a JSON object")
        _lint_document(document, result)
    except HookConfigError as exc:
        return LintResult(source, error=str(exc))
    if result.airlock_hooks == 0 and not allow_none:
        result.findings.append(Finding("no-airlock-hook", "(file)", _RULE_TEXT["no-airlock-hook"]))
    return result


def lint_file(path: str | Path, *, allow_none: bool = False) -> LintResult:
    """Read and lint one hook file; a file that cannot be read is a result with ``error``."""
    from ..doors.wire import DoorInputError, read_json

    name = str(path)
    try:
        raw = Path(path).read_bytes()
    except OSError as exc:
        return LintResult(name, error=f"cannot read the file ({exc.strerror or exc})")
    try:
        document = read_json(raw, numbers="as_sent")
    except DoorInputError as exc:
        return LintResult(name, error=str(exc))
    return lint_config(document, source=name, allow_none=allow_none)


def _print_text(results: Sequence[LintResult]) -> None:
    for result in results:
        if result.error is not None:
            print(f"ERROR {result.path}: {result.error}")
            continue
        for item in result.findings:
            host = f" ({item.host})" if item.host else ""
            print(f"FAIL  {result.path} {item.location}{host} {item.rule}: {item.message}")
        if not result.findings:
            count = result.airlock_hooks
            what = f"{count} Airlock hook" + ("s" if count != 1 else "")
            print(f"OK    {result.path} ({what if count else 'no Airlock hook'})")
    findings = sum(len(result.findings) for result in results)
    unread = sum(result.error is not None for result in results)
    print(f"{len(results)} file(s): {findings} finding(s), {unread} unreadable")


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="airlock hook-lint",
        description="Check that coding-agent hook files (Claude Code, Codex, Copilot, Cursor, "
        "Gemini CLI, Factory Droid, Augment, Devin, Kiro) run Airlock fail-closed. Exit 0 "
        "clean, 1 findings, 2 a file could not be read.",
    )
    parser.add_argument("files", nargs="+", metavar="FILE", help="hook configuration files")
    parser.add_argument("--output", choices=("text", "json"), default="text")
    parser.add_argument(
        "--allow-none",
        action="store_true",
        help="accept a file that runs no Airlock hook (otherwise a finding, no-airlock-hook)",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Run ``airlock hook-lint``; return 0 clean, 1 findings, 2 a file unreadable."""
    args = _parser().parse_args(argv)
    results = [lint_file(path, allow_none=args.allow_none) for path in args.files]
    code = max(result.exit_code for result in results)
    if args.output == "json":
        body = {"files": [result.to_dict() for result in results], "exit_code": code}
        print(json.dumps(body, indent=2))
    else:
        _print_text(results)
    return code


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())

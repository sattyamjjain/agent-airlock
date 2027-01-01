"""What a shell line's computed expansions give (1.3.15).

One rule, in one place: an expansion that computes text (``${X#q}``, ``${X/a/b}``, ``$X:t``,
``${!X}``, ``${@:2}``) from a value the line gives is worked out exactly, for bash, zsh and
dash, or is refused where a program's name stands. :class:`LineValues` reads every text a line
hands a shell, collects each value the line gives a name or a positional parameter, wherever on
the line it does, and writes a text again with each computed expansion replaced by what it
gives. :class:`~agent_airlock.shell_command_policy.ShellCommandPolicy` then judges that text as
it judges any other, beside the line as written, and the worse verdict stands.

"Cannot compute" is a value too (:data:`UNCOMPUTED_TEXT`): it goes where the value would have
gone, through any variable or argument, and the policy refuses the command it would name. A
name the line does not give is left as written.
"""

from __future__ import annotations

import bisect
import itertools
import math
import re
from bisect import bisect_left
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass, field, replace

from . import _shell_patterns as patterns
from ._shell_patterns import ANY, CANNOT, CODE, COUNT, MARKS, MAX_CHOICES, PART, STAR, UNKNOWN, Work
from ._shell_words import (
    DECLARING,
    Assignment,
    Command,
    Expansion,
    Literal,
    Place,
    Script,
    Unread,
    Word,
    literal_text,
    read_script,
    read_word,
)

#: What stands in a rewritten text for a value the check cannot compute, and for one that may
#: hold characters a shell reads as more than text. No line holds them.
UNCOMPUTED_TEXT = "_airlock_uncomputed_text_"
UNCOMPUTED_CODE = "_airlock_uncomputed_code_"
#: The variables a rewritten text reads where an expansion gives several values.
VALUE_NAME = "_airlock_value_"
#: A name no line sets, for text only the environment gives.
_UNSET_NAME = "_airlock_environment"
_UNKNOWN_DIRECTORY = "airlock_environment"

SHELLS = ("bash", "zsh", "dash")
_ROUNDS = 8
_MAX_LISTS = 32
_SHORT_LIST = 4
_LONG_LIST = 64
#: How many names a value may be read through to one written out.
_DEEPEST = 40
#: How many values a name is given apart from the text (the policy's own ``_MAX_VARIANTS``).
_MOST_TAKEN = 32
_ACTIVE = {"*": STAR, "?": ANY}
#: Text that may hold an expansion which computes something.
MAY_COMPUTE = re.compile(r"\$[{=~^\w@*]", re.ASCII)
_HEAD = re.compile(r"[A-Za-z_][A-Za-z0-9_]*|[0-9]+|[@*#?$!_-]", re.ASCII)
#: ``"$@"``, ``"${@:2}"`` and ``"${A[@]}"``, which may be no word even in quotes.
_LISTS = re.compile(r"^@|\[@\]")
_COUNTED = re.compile(r"#(?:[A-Za-z_]\w*(?:\[[^\]]*\])?|[0-9@*]+)$", re.ASCII)
_ZSH_FLAGS = re.compile(r"\(([^()]*(?:\([^()]*\))?[^()]*)\)")
#: zsh's ``$^A``: what stands beside it is joined to each word, not to the first and last.
_EACH = re.compile(r"[=~]*\^")
_GIVES = re.compile(r"(:?)([-=+?])")
_SUM = re.compile(
    r"\s*[-+]?\s*(?:\d+|[A-Za-z_]\w*)(?:\s*[-+*]\s*(?:\d+|[A-Za-z_]\w*))*\s*$", re.ASCII
)
#: An option that takes its name from the next word.
_NAMED_OPTION = re.compile(r"[-+][A-Za-z]*[oO]")
_SHELL_LINE_OPTION = re.compile(r"[-+][A-Za-z]*c[A-Za-z]*", re.ASCII)
_OTHER_LANGUAGES = re.compile(r"(?:.*/)?(?:python|perl|ruby|node|php|lua|git|psql|sqlite)[\w.]*")
#: Numbers a shell keeps itself, which a line need not give.
_SHELL_NUMBERS = frozenset(
    {"RANDOM", "SRANDOM", "SECONDS", "EPOCHSECONDS", "LINENO", "UID", "EUID", "PPID", "SHLVL"}
    | {"BASHPID", "BASH_SUBSHELL", "COLUMNS", "LINES", "HISTCMD"}
)
#: Parameters that always have a value.
_ALWAYS_SET = frozenset("?$#0")
_SHELLS = re.compile(r"(?:.*/)?(?:ba|z|da)?sh")
_ADDS_WORDS = re.compile(r"(?:.*/)?(?:xargs|parallel)")
_READERS = frozenset({"read", "mapfile", "readarray", "getopts", "vared"})
#: The builtins that end the value a name or a parameter had, and all that give one.
_ENDERS = frozenset({"set", "shift", "unset", "read", *DECLARING})
_SETTERS = frozenset({"printf", "print", *_READERS, *_ENDERS})
#: The words a builtin may stand after.
_LEADS = frozenset({"command", "builtin", "noglob", "nocorrect", "-"})
#: What may put something else in place of one of them.
_REPLACES_ENDER = re.compile(r"\balias|\benable\b|\bdisable\b|BASH_FUNC")
_REPLACERS = frozenset({"alias", "enable", "disable"})
#: The options every covered shell's ``set`` takes; past another it may give no parameters.
_SET_OPTIONS = re.compile(r"[-+][aefnuvx]*o?")
_SET_NAMES = frozenset(
    {"allexport", "errexit", "noexec", "noglob", "nounset", "pipefail", "verbose", "xtrace"}
)
#: A ``printf -v`` format that makes only numbers and plain letters, and the numbers in it.
_NUMBER = re.compile(r"%(?:0\d*)?[diu]")
_NUMBERS = re.compile(r"(?:[A-Za-z0-9_.:-]|%(?:0\d*)?[diu])*")
#: ``NAME=VALUE`` among the words of a declaration, where quotes or a ``$`` hide the ``=``.
_GIVEN_WORD = re.compile(r"([A-Za-z_]\w*)(\[[^\]]*\])?(\+?)=(.*)", re.ASCII | re.DOTALL)
#: zsh's ``${NAME::=WORD}``.
_ALWAYS_GIVES = re.compile(r"\$\{(?:\([^()]*\))?([A-Za-z_]\w*)::=", re.ASCII)
_PLAIN_NAME = re.compile(r"[A-Za-z_]\w*|\d+|[@*]", re.ASCII)
#: A value that may be the name of an alias, which the shell expands only where it is written.
_NAMED = re.compile(r"[\w.-]+", re.ASCII)

#: A computed form's name, for a word in any quotes; one that reads the arguments; and a
#: default, which is a value the line writes.
_COMPUTED_FORM = re.compile(r"\$\{[^}]*[^\w}][^}]*|\$[=~^]?[A-Za-z_]\w*(?=[:\[])", re.ASCII)
_NUMBERED_FORM = re.compile(r"\$\{\W{0,2}[0-9@*][^}]|\$[0-9@*][:\[]|\$\{!?#|argv")
_DEFAULT_FORM = re.compile(r"\$\{[^}$]*[-=+?]")

Choices = tuple[str, ...]
#: The words of ``$1`` on, each with the values it may have.
Arguments = tuple[Choices, ...]


@dataclass(frozen=True)
class _Handed:
    """The words one ``set``, call or shell line gives ``$1`` on, with its ``$0``."""

    zero: Choices | None
    words: Arguments
    #: The ``set`` that gives them; None for the shell's or the function's own.
    by: _Maker | None = None
    #: Whether xargs or parallel adds words of its input after them.
    more: bool = False


@dataclass(frozen=True)
class _Maker:
    """What gives a name a value, or takes it away: ``key`` names it, ``at`` and ``place`` are
    where it stands in ``text``, and ``sure`` says the shell surely runs it there."""

    key: object
    text: str
    at: int
    place: Place
    sure: bool = False
    #: Whether it takes all of a list: a scalar given to one leaves the other elements.
    whole: bool = False


@dataclass(frozen=True)
class _Use:
    """Where a value is read."""

    text: str
    at: int
    place: Place


#: The name an assignment reads for itself: its values without that assignment's own (the
#: second), but for those of the time before in a loop (the third).
_Own = tuple[str, object, Choices | None]


@dataclass
class _Text:
    """One text a shell reads, and what is known of the shell reading it: ``scope`` names
    that shell, a ``child`` where the line starts it."""

    script: Script
    scope: str
    text: str = ""
    child: bool = False
    #: Whether only the policy's own readers find it, so that where it runs is not known.
    loose: bool = False
    #: What gives each of its names a value, and where the values before surely end.
    makers: dict[str, list[_Maker]] = field(default_factory=dict)
    ends: dict[str, list[_Maker]] = field(default_factory=dict)
    inside: dict[str, list[_Maker]] = field(default_factory=dict)
    keys: set[object] = field(default_factory=set)
    #: The function ``eval`` reads it in, whose parameters it reads and sets.
    called: str = ""
    #: Where the texts that run this one stand; one where the order is known.
    hosts: set[_Use] = field(default_factory=set)

    def __post_init__(self) -> None:
        for each in self.script.assignments:
            sure = each.certain and each.everywhere and each.index is None
            whole = each.elements is not None
            self._make(each.name, id(each), each.at, each.place, sure, whole)
        for loop in self.script.loops:
            self._make(loop.name, id(loop), loop.at, loop.place, False)
        for body in self.script.bodies:
            end = _Maker(id(body), self.text, body.at, body.place, True)
            self.ends.setdefault(body.name, []).append(end)
        for command in self.script.commands:
            first = literal_text(command.words[0]) if command.words else None
            if first == "unset" and any(
                re.match("-[a-z]*[fn]", literal_text(word) or "") for word in command.words[1:]
            ):
                continue  # it ends a function or a nameref, and no other name's value
            words = [literal_text(word) or "" for word in command.words[1:]]
            if words[:1] == {"read": ["-r"], "unset": ["-v"]}.get(first or ""):
                words = words[1:]
            # an option or a name one shell does not take, and nothing is read or unset
            plain = all(re.fullmatch(r"[A-Za-z_]\w*", word, re.ASCII) for word in words)
            for name in words if first in ("unset", *_READERS) else ():
                sure = command.certain and plain and first in ("unset", "read")
                key, whole = (id(command), name), first == "unset"
                self._make(name, key, command.at, command.place, sure, whole)
        for made in (*self.makers.values(), *self.ends.values()):
            made.sort(key=lambda each: each.at)
        for name, made in self.makers.items():
            self.inside[name] = [each for each in made if each.place.function]

    def scope_at(self, place: Place) -> str:
        """Whose parameters ``$1`` on are at ``place``."""
        return place.function or self.called or self.scope

    def _make(
        self, name: str, key: object, at: int, place: Place, sure: bool, whole: bool = False
    ) -> None:
        maker = _Maker(key, self.text, at, place, sure, whole)
        self.keys.add(key)
        self.makers.setdefault(name, []).append(maker)
        if sure:
            self.ends.setdefault(name, []).append(maker)


@dataclass(frozen=True)
class _Repeating:
    """The parts of a quoted word from its first expansion to its last, and where that ends.
    ``around``: for the text a shell runs, what stands before and after them."""

    parts: tuple[Expansion | Literal, ...]
    end: int
    around: tuple[str | None, str | None] | None = None


@dataclass(frozen=True)
class Rewritten:
    """A text with its computed expansions replaced, the values of the names it then reads,
    and what each of those names stands for."""

    text: str
    values: tuple[tuple[str, tuple[str, ...]], ...] = ()
    shown: tuple[tuple[str, str], ...] = ()
    #: Every value of each of those names, those the text itself assigns included.
    named: tuple[tuple[str, tuple[str, ...]], ...] = ()


@dataclass
class _Parsed:
    """The inside of a ``${...}``: what it starts from, and the operator after it."""

    name: str = ""
    nested: Word | None = None
    flags: str | None = None
    counted: bool = False
    indirect: bool = False
    subscript: str | None = None
    rest: str = ""


def _program_part(command: Command) -> Expansion | None:
    """The one expansion that is all of ``command``'s program word, where nothing else of the
    line reads it: in no function or subshell, with no assignment before it."""
    parts = [p for p in command.words[0] if p != Literal("", True)] if command.words else []
    if len(parts) != 1 or not isinstance(parts[0], Expansion):
        return None
    if command.assigned or command.fed or command.place.function or command.place.groups:
        return None
    return parts[0]


@dataclass
class LineValues:
    """The values one decision's line gives, and its texts written with them."""

    ansi: Callable[[str], str]
    #: Whether the heredoc bodies of a text are text no shell runs.
    bodies_apart: Callable[[str], bool]
    work: Work = field(default_factory=Work)
    #: Whether the expansion being written is all of its word, and in no quotes.
    _lone: bool = False
    texts: dict[str, _Text] = field(default_factory=dict)
    #: Each name's values by what gives them, in the order written.
    given: dict[str, dict[object, Choices]] = field(default_factory=dict)
    arrays: dict[str, dict[object, list[Arguments]]] = field(default_factory=dict)
    arguments: dict[str, dict[_Handed, None]] = field(default_factory=dict)
    #: Those whose words are written out.
    plain_words: set[_Handed] = field(default_factory=set)
    #: The text each giver stands in, those whose value is written out, and each expansion's.
    origins: dict[object, str] = field(default_factory=dict)
    written: set[object] = field(default_factory=set)
    #: The words of each assignment, and of each `set`, that only adds plain text and names.
    words: dict[object, tuple[Word, ...]] = field(default_factory=dict)
    homes: dict[int, _Use] = field(default_factory=dict)
    functions: set[str] = field(default_factory=set)
    #: Whether a ``+=`` stands on the line.
    appended: bool = False
    keyed: set[str] = field(default_factory=set)
    #: What gives one element of an array.
    elements: set[object] = field(default_factory=set)
    #: Each ``shift``: its text, its place, by how many, and whether that is certain.
    shifted: dict[str, dict[tuple[_Maker, int | None], None]] = field(default_factory=dict)
    exported: set[str] = field(default_factory=set)
    respelled: set[str] = field(default_factory=set)
    #: Names a function or a text of its own unsets.
    unset: set[str] = field(default_factory=set)
    #: Names a ``readonly`` or a nameref may keep from an assignment.
    fixed: set[str] = field(default_factory=set)
    #: Where the line itself makes each of those a nameref or the target of one, in no loop
    #: or function; None among them for any other declaration of it.
    turned: dict[str, set[int | None]] = field(default_factory=dict)
    #: The line itself.
    first: str = ""
    extended: bool = False
    folded: bool = False
    aliased: bool = False
    #: Whether a function or an alias may stand for a builtin that ends a value.
    doubted: bool = False
    spent: bool = False
    made: dict[str, Rewritten] = field(default_factory=dict)
    count: int = 0
    _changed: set[str] = field(default_factory=set)
    _reading: str = ""
    #: Whether a command of the text being read sources a file.
    _sourcing: bool = False
    _use: _Use | None = None
    #: The one value a name has while a word that reads it more than once is worked out.
    _pinned: tuple[str, str] | None = None
    #: What each expansion gave since something last changed.
    _known: dict[tuple[object, ...], list[str]] = field(default_factory=dict)
    #: What reaches each place a name is read at (:meth:`_live`).
    _lives: dict[tuple[object, ...], list[object]] = field(default_factory=dict)
    #: The forms of words the policy may still read the line with (past 32 of one word).
    forms: int = 60_000
    #: The arrays made of more lists than are kept, by what gives them.
    grown: set[object] = field(default_factory=set)
    _many: bool = False
    #: The parameters that may stand at each place (:meth:`_in_place`).
    _reached: dict[tuple[str, _Use | None], list[_Handed]] = field(default_factory=dict)
    #: Each list of parameters in the order the line makes them (:meth:`_in_order`).
    _ordered: dict[tuple[str, str], tuple[int, list[int], list[int], list[int]]] = field(
        default_factory=dict
    )
    #: The texts that give each name, and its givers that stand at no one place.
    sources: dict[str, set[str]] = field(default_factory=dict)
    others: dict[str, list[object]] = field(default_factory=dict)
    #: What :meth:`_is_written` found of each expansion.
    _plain: dict[int, bool] = field(default_factory=dict)

    # ---- the texts and what they give ----

    def add(self, command: str | list[str]) -> None:
        """Read ``command``, a line or an argv, and all it hands a shell."""
        try:
            if VALUE_NAME in (command if isinstance(command, str) else " ".join(command)):
                raise patterns.Spent  # the names a rewritten text reads are the check's own
            if isinstance(command, str):
                self.first = command
                self._read(command, "", False)
            else:
                words: list[Word] = [(Literal(word, True),) for word in command]
                self.texts[""] = _Text(Script(commands=[Command(words)]), "")
            self._settle()
        except patterns.Spent:
            self.spent = True

    def _read(
        self, text: str, scope: str, child: bool, host: _Use | None = None, called: str = ""
    ) -> None:
        if text not in self.texts:
            self.work.spend(len(text) + 1)
            self.extended = self.extended or "extglob" in text or "extendedglob" in text.lower()
            self.folded = self.folded or "nocase" in text.lower()
            self.aliased = self.aliased or "alias" in text
            script = read_script(text, self.ansi, bodies=not self.bodies_apart(text))
            self.texts[text] = _Text(script, scope, text, child, called=called)
            for part in script.found:
                at = part.span[0] if part.assigned is None else part.assigned
                self.homes[id(part)] = _Use(text, at, part.place)
            self.functions |= script.functions
            if script.odd or script.functions & _ENDERS or _REPLACES_ENDER.search(text):
                self.doubted = True
            if self.doubted:  # a builtin of that name is not surely what runs
                for read in self.texts.values():
                    read.ends.clear()
            self._note("")
        hosts = self.texts[text].hosts
        if host is not None and host not in hosts:
            hosts.add(host)
            self._note("")

    def _settle(self) -> None:
        """Collect what every text gives until nothing new comes of it. What still changes
        after :data:`_ROUNDS` passes is a value the check cannot compute."""
        for _ in range(_ROUNDS):
            self._changed = set()
            for read in list(self.texts.values()):
                self._collect(read)
            if not self._changed:
                return
        for name in self._changed:
            self.given.setdefault(name, {})["unsettled"] = (CANNOT,)
            self._forget()

    def _collect(self, read: _Text) -> None:
        script = read.script
        self._reading = read.text
        if "=~" in read.text:
            for name in ("BASH_REMATCH", "MATCH", "match"):
                self._give(name, ("matched", read.text), [CANNOT])
        for assignment in script.assignments:
            self._assign(assignment, read)
        for name in _ALWAYS_GIVES.findall(read.text) if "::=" in read.text else ():
            self._give(name, ("always", read.text), [CANNOT])
        for name in script.unread:
            self._give(name, ("unread", read.text), [CANNOT])
        for name in script.counted:
            self._give(name, ("counted", read.text), [COUNT])
        for loop in script.loops:
            scope = read.scope_at(loop.place)
            self._use = _Use(read.text, loop.at, loop.place)
            if loop.words is None:
                given = self._in_place(list(self.arguments.get(scope, ())))
                lists = [each.words for each in given]
            else:
                lists = self._word_lists(loop.words, scope, globs=True)
                if all(literal_text(word) is not None for word in loop.words):
                    self.written.add(id(loop))
            each = [choice for one in lists for choices in one for choice in choices]
            self._give(loop.name, id(loop), each if lists else [UNKNOWN])
        for command in script.commands:
            self._use = _Use(read.text, command.at, command.place)
            self._follow(command, read)
        if self._sourcing:
            self._sourcing = False
            self._read_sourced(read)
        self._use = None

    def _give(self, name: str, giver: object, values: Iterable[str]) -> None:
        kept = _fewer(tuple(dict.fromkeys(values)))
        if len(kept) > MAX_CHOICES:
            kept = (CANNOT,)
        self.work.spend(len(kept) + 1)
        self._source(name, giver)
        givers = self.given.setdefault(name, {})
        if givers.get(giver) != kept:
            givers[giver] = kept
            self._note(name)

    def _forget(self) -> None:
        self._known.clear()
        self._lives.clear()
        self._reached.clear()
        self._ordered.clear()

    def _source(self, name: str, giver: object) -> None:
        """Note where ``giver`` stands."""
        if giver in self.given.get(name, ()) or giver in self.arrays.get(name, ()):
            return
        self.origins[giver] = self._reading
        self.sources.setdefault(name, set()).add(self._reading)
        read = self.texts.get(self._reading)
        if read is None or giver not in read.keys:
            self.others.setdefault(name, []).append(giver)

    def _note(self, name: str) -> None:
        """Something the line gives ``name`` is new: what was computed before may not hold."""
        self._changed.add(name)
        self._forget()

    def _assign(self, assignment: Assignment, read: _Text) -> None:
        name, scope = assignment.name, read.scope_at(assignment.place)
        giver = id(assignment)
        self._use = _Use(read.text, assignment.at, assignment.place)
        if name == "argv":  # zsh's name for the parameters
            self._hand_unknown(scope, _Maker(giver, read.text, assignment.at, assignment.place))
        if assignment.elements is not None and any(map(_keyed, assignment.elements)):
            words = [_element(word) for word in assignment.elements]
            each = [value for word in words for value in self._word(word, scope)]
            self.keyed.add(name)
            self._give(name, giver, each)
            return
        if assignment.index is not None:
            if any(
                self.origins.get(each) and each not in self.elements
                for each in self.given.get(name, {})
            ):
                self._give(name, ("character", name), [CANNOT])  # zsh sets one character
            self.elements.update((giver, ("character", name)))
            self.keyed.add(name)
        if assignment.elements is not None:
            self._many = False
            lists = self._word_lists(assignment.elements, scope, globs=True)
            if self._many:  # and from now on, or a list made from itself never settles
                self.grown.add(giver)
            if giver in self.grown:
                lists = _begun(lists)
            if assignment.appends:
                lists = self._added(assignment, lists, read)
            kept = self.arrays.setdefault(name, {})
            self._source(name, giver)
            if kept.get(giver) != lists:
                kept[giver] = lists
                self._note(name)
            return
        plain = assignment.everywhere or assignment.appends
        if plain and not assignment.piped and assignment.index is None:
            self.words[giver] = (assignment.word,)
        values = self._word(assignment.word, scope, own=(name, giver, None))
        if assignment.appends:
            self.appended = True
            before = self._values(name, scope, "bash", (name, giver, None))
            before = ["" if each == UNKNOWN else each for each in before]
            if "" not in before and self._may_be_unset(name, scope):
                before.append("")
            values = [first + value for first in before for value in values]
        if assignment.appends or _reads(assignment.word, name):
            if self._again(name, read, self._use):
                values = self._looped(assignment, scope, values)
        self._give(name, giver, values)

    def _added(
        self, assignment: Assignment, lists: list[Arguments], read: _Text
    ) -> list[Arguments]:
        """The lists ``NAME+=(...)`` makes: those before, each with one of ``lists``."""
        name, giver = assignment.name, id(assignment)
        live = [e for e in self._live(name) if e != giver]
        given = self.arrays.get(name, {})
        before = [one for each in live for one in given.get(each, ())]
        before += [
            ((value,),)
            for each in live
            if each not in self.elements
            for value in self.given.get(name, {}).get(each, ())
        ]
        again = self._use is not None and self._again(name, read, self._use)
        if len(before) > 8 * _MAX_LISTS:  # only the longest with each first word is kept below
            most: dict[Arguments, Arguments] = {}
            for one in before:
                if len(one) > len(most.get(one[:1], ())):
                    most[one[:1]] = one
            before, again = [*most.values()] or [()], True
        made = list(dict.fromkeys((*first, *last) for first in before or [()] for last in lists))
        if len(made) > _MAX_LISTS or again:
            longest = {one[:1]: one for one in sorted(made, key=len)}
            # past its first words, one a loop makes longer each time says nothing more
            made = [one[:_LONG_LIST] for one in longest.values()]
            for first, one in longest.items():
                made += [(*one[:_SHORT_LIST], (CANNOT,)), (*first, *((CANNOT,),) * 8)]
        return made if len(made) <= 2 * _MAX_LISTS else [((CANNOT,),)]

    def _looped(self, assignment: Assignment, scope: str, values: list[str]) -> list[str]:
        """The values an assignment a loop repeats gives its own name, each time from the
        last: all of them when they end. When they do not, what comes after them is one the
        check cannot compute, or only more words where each turn adds words."""
        giver = id(assignment)
        found = dict.fromkeys(values)
        last = values
        for _ in range(_ROUNDS * 4):
            if assignment.appends:
                added = self._word(
                    assignment.word, scope, own=(assignment.name, giver, tuple(last))
                )
                fresh = [first + value for first in last for value in added]
            else:
                fresh = self._word(
                    assignment.word, scope, own=(assignment.name, giver, tuple(last))
                )
            fresh = [each for each in dict.fromkeys(fresh) if each not in found]
            if not fresh:
                return list(found)
            if len(found) + len(fresh) > _MAX_LISTS:
                break
            if all(any(each.startswith(old + " ") for old in last if old) for each in fresh):
                return [*found, *(f"{each} {CANNOT}" for each in fresh)]
            found.update(dict.fromkeys(fresh))
            last = fresh
        return [*found, CANNOT]

    def _again(self, name: str, read: _Text, use: _Use) -> bool:
        """Whether what is assigned at ``use`` may be read there the next time round a loop,
        or in the next call of a function."""
        if not use.place.loops and not use.place.function:
            return False
        ends = [each for each in read.ends.get(name, ()) if each.at < use.at]
        return not any(_covers(each.place, use.place) for each in ends)

    def _follow(self, command: Command, read: _Text) -> None:
        """What one command gives: arguments to a function or a shell, and names it sets."""
        scope = read.scope_at(command.place)
        if command.words:
            self.exported.update(each.name for each in command.assigned)
        words = [self._word(word, scope, globs=True) for word in command.words]
        firsts = words[0] if words else []
        if words:
            self._give("_", id(command), words[-1])
        for name in self.functions.intersection(firsts):
            self._hand(name, None, command.words[1:], scope)
        lead = 0
        while lead < len(words) - 1 and (
            _LEADS.intersection(words[lead])
            or (lead and all(choice[:1] == "-" for choice in words[lead]))
        ):
            lead += 1
        sure = bool(words) and not lead and command.certain
        sure = sure and literal_text(command.words[0]) is not None
        for program in words[lead] if words else ():
            self._builtin(program, command, lead, words[lead:], scope, read, sure)
            if re.match(r"\d+\+?=", program):  # zsh sets a parameter by its number
                self._hand_unknown(scope, _Maker(id(command), read.text, command.at, command.place))
            head = program.split(maxsplit=1)
            if len(head) > 1 and (head[0] in _SETTERS or head[0] in self.functions):
                self._read_again(command.words[lead:], scope, read)
        for at, choices in enumerate(words):
            if "eval" in choices:
                self._read_again(command.words[at + 1 :], scope, read)
            if at and any(_SHELL_LINE_OPTION.fullmatch(choice) for choice in choices):
                if not any(_OTHER_LANGUAGES.fullmatch(first) for first in words[at - 1]):
                    self._shell_line(command.words, words, at, scope)

    def _read_again(self, words: list[Word], scope: str, read: _Text) -> None:
        """Read the text ``words`` make as ``eval`` does, where they stand."""
        called = scope if scope != read.scope else ""
        for lists in self._word_lists(tuple(words), scope):
            for one in _products(lists):
                self._read_given(" ".join(one), read.scope, read.child, self._use, called)

    def _read_given(
        self, text: str, scope: str, child: bool, host: _Use | None, called: str = ""
    ) -> None:
        if VALUE_NAME in text and not self.count:
            raise patterns.Spent
        if not (MARKS - {PART}) & set(text):
            self._read(text.replace(PART, " "), scope, child, host, called)

    def _shell_line(self, words: list[Word], choices: list[list[str]], at: int, scope: str) -> None:
        """The text after a shell's ``-c``, with the words after it its ``$0``, ``$1`` ..."""
        starts = [at + 1]  # `-o`, also in one word with `-c`, takes the word after it
        if any("o" in choice.lower() for choice in choices[at]):
            starts.append(at + 2)
        for start in starts:
            at = start
            while at < len(words) and all(choice[:1] in ("-", "+") for choice in choices[at]):
                takes = any(_NAMED_OPTION.fullmatch(choice) for choice in choices[at])
                at += 2 if takes else 1
            fed = any(_ADDS_WORDS.fullmatch(each) for word in choices[:at] for each in word)
            for text in choices[at] if at < len(words) else ():
                self._read_given(text, text, True, self._use)
                self._hand(text, None, words[at + 1 :], scope, more=fed, named=True)

    def _hand_unknown(self, scope: str, by: _Maker) -> None:
        """Note that ``by`` gives a parameter a value the check does not compute."""
        kept = self.arguments.setdefault(scope, {})
        handed = _Handed(None, ((CANNOT,),) * 9, by)
        if handed not in kept:
            kept[handed] = None
            self._note("")

    def _hand(
        self,
        scope: str,
        zero: Choices | None,
        words: Iterable[Word],
        outer: str,
        by: _Maker | None = None,
        more: bool = False,
        named: bool = False,
    ) -> None:
        """Give ``scope`` the parameters ``words`` make; ``named``: the first of them is ``$0``."""
        words = tuple(words)
        lists = self._word_lists(words, outer, globs=True)
        lists = [tuple(map(_input_apart, each)) for each in lists]
        kept = self.arguments.setdefault(scope, {})
        for each in lists:
            if named:
                zero, each = (each[0] if each else None), each[1:]
            handed = _Handed(zero, each, by, more)
            if handed not in kept:
                if len(kept) >= MAX_CHOICES * 8:
                    raise patterns.Spent
                kept[handed] = None
                self._note("")
            if scope in self.texts and all(literal_text(word) is not None for word in words):
                self.plain_words.add(handed)

    def _set(self, rest: list[Word], choices: list[list[str]], scope: str, maker: _Maker) -> None:
        """The parameters ``set`` gives: its words after the options and their arguments."""
        todo, seen = [0], set()
        while todo:
            at = todo.pop()
            if at in seen:
                continue
            seen.add(at)
            given = choices[at] if at < len(choices) else []
            options = [each for each in given if each[:1] in ("-", "+")]
            if at < len(rest) and literal_text(rest[at]) is None:
                maker = replace(maker, sure=False)  # with no word left, `set` changes nothing
            if len(options) < len(given):
                self.words[maker.key] = tuple(rest[at:])
                self._hand(scope, None, rest[at:], scope, maker)
            for option in options:
                if option not in ("-", "--") and not self._takes(option, choices, at):
                    maker = replace(maker, sure=False)
                if option == "-" and at + 1 >= len(choices):
                    continue  # it leaves the parameters as they are
                if option.split(maxsplit=1)[0] in ("-", "--"):
                    self.words[maker.key] = tuple(rest[at + 1 :])
                    after = rest[at:] if option not in ("-", "--") else rest[at + 1 :]
                    self._hand(scope, None, after, scope, maker)
                    continue
                if option[1:2] == "A" and at + 1 < len(choices):  # zsh gives an array its words
                    for name in choices[at + 1]:
                        self._give(name, (maker.key, name), [CANNOT])
                if re.search(r"\s", option):  # `A='-e x'; set $A` in one word: two in bash
                    self._hand_unknown(scope, maker)
                if "o" in option.lower():
                    todo.append(at + 2)
                if not _NAMED_OPTION.fullmatch(option):
                    todo.append(at + 1)

    @staticmethod
    def _takes(option: str, choices: list[list[str]], at: int) -> bool:
        """Whether every shell's ``set`` takes ``option``, with the name after it."""
        if not _SET_OPTIONS.fullmatch(option):
            return False
        named = choices[at + 1] if at + 1 < len(choices) else [""]
        return not option.endswith("o") or _SET_NAMES.issuperset(named)

    def _builtin(
        self,
        program: str,
        command: Command,
        lead: int,
        words: list[list[str]],
        scope: str,
        read: _Text,
        sure: bool,
    ) -> None:
        """What ``program`` sets, if it is a builtin: the word at ``lead`` of ``command``, and
        ``words`` from it on. ``sure``: whether the shell surely runs it as one."""
        rest = command.words[lead + 1 :]
        sure = sure and not self.doubted
        maker = _Maker(id(command), read.text, command.at, command.place, sure)
        names = [choice for choices in words[1:] for choice in choices if choice[:1] != "-"]
        flags = "".join(choice for choices in words[1:] for choice in choices if choice[:1] == "-")
        if program in _REPLACERS and not self.doubted:  # its name may be hidden (`al""ias`)
            self.doubted = True
            for known in self.texts.values():
                known.ends.clear()
            self._note("")
        if program == "set":
            self._set(rest, words[1:], scope, maker)
        elif program == "shift":
            count = 1 if not rest else _integer(names[0]) if len(names) == len(rest) == 1 else None
            shift = (maker, count)
            if shift not in self.shifted.setdefault(scope, {}):
                self.shifted[scope][shift] = None
                self._note("")
        elif program in (".", "source"):
            self._sourcing = True
        elif program == "unset" and (command.place.function or read.text != self.first):
            self.unset.update(names)
        elif program in _READERS:
            # what a file, a pipe or the terminal gives it is no value the line gives here:
            # the line as written is refused where that may name a program
            fed = any(set(self._word(word, scope)) != {UNKNOWN} for word in command.fed)
            for name in [*names, *(["REPLY"] if program == "read" else [])]:
                if program == "read":
                    self.written.add((id(command), name))
                self._give(name, (id(command), name), [CANNOT if fed else UNKNOWN])
        elif program in ("printf", "print") and re.search(r"-[A-Za-z]*v", flags):
            attached = re.findall(r"-v([A-Za-z_]\w*)", flags)
            formats = words[2:3] if attached else words[3:4]
            made = [
                _NUMBER.sub(COUNT, each)
                if program == "printf" and _NUMBERS.fullmatch(each)
                else CANNOT
                for each in (formats[0] if formats else [CANNOT])
            ]
            for name in [*names[:1], *attached]:
                if element := re.fullmatch(r"([A-Za-z_]\w*)\[.*\]", name, re.ASCII | re.DOTALL):
                    name = element[1]
                    self.elements.add((id(command), name))
                    self.keyed.add(name)
                self._give(name, (id(command), name), made)
        elif program == "trap" and rest:
            for text in words[1]:
                self._read_given(text, read.scope, read.child, None)
        elif program in ("export", "declare", "typeset", "local", "readonly"):
            place = command.place
            alone = read.text == self.first and not (place.loops or place.function)
            at = command.at if alone and not re.search("[irLRZ]", flags) else None
            names += [each.name for each in command.assigned]
            for each in list(names):
                for word in dict.fromkeys([each, *each.split()]):
                    if given := _GIVEN_WORD.fullmatch(word):
                        name, index, plus, value = given.groups()
                        hidden = bool(index or plus or value[:1] == "(")
                        self._give(name, (id(command), word), [CANNOT if hidden else value])
                        names.append(name)
            self._declared(program, flags, names, at if program != "readonly" else None)

    def _read_sourced(self, read: _Text) -> None:
        """What a file the line writes with ``echo`` or ``printf`` may give the shell that
        sources one."""
        for command in read.script.commands:
            words = tuple(itertools.dropwhile(lambda e: literal_text(e) in _LEADS, command.words))
            first = literal_text(words[0]) if words else ""
            if first not in ("echo", "printf"):  # what is around it may write the file
                continue
            for lists in self._word_lists(words[1:], read.scope_at(command.place)):
                for one in _products(lists):
                    for given in re.finditer(
                        _GIVEN_WORD.pattern.replace("(.*)", r"(\S*)"), " ".join(one)
                    ):
                        value = (
                            given[4]
                            if first == "echo" and re.fullmatch(r"[\w.,:/@%+-]*", given[4])
                            else CANNOT
                        )
                        self._give(given[1], (id(command), given[0]), [value])

    def _turn(self, name: str, at: int | None) -> None:
        """Note that ``name`` is declared at ``at`` (:attr:`turned`)."""
        if at not in self.turned.setdefault(name, set()):
            self.turned[name].add(at)
            self._note(name)

    def _not_yet(self, name: str) -> bool:
        """Whether each declaration of ``name`` stands after where it is read, and runs once:
        its value is then the one the line gave it before."""
        use, turned = self._use, self.turned.get(name)
        if not turned or use is None or use.text != self.first:
            return False
        if use.place.loops or use.place.function:
            return False
        return all(at is not None and at > use.at for at in turned)

    def _declared(self, program: str, flags: str, names: list[str], at: int | None) -> None:
        if program == "export" or "x" in flags:
            self.exported.update(names)
        if program == "readonly" or re.search("[rn]", flags):
            self.fixed.update(names)
            for name in names:
                self._turn(name, at)
        for name in names:
            if program not in ("export", "readonly") and "n" in flags:
                targets = [value for given in self.given.get(name, {}).values() for value in given]
                for target in targets:
                    if target.isidentifier():
                        self._turn(target, at)
                        self._give(target, ("declared", self._reading), [CANNOT])
            if program not in ("export", "readonly") and re.search("[niLRZ]", flags):
                self._turn(name, at)
                self._give(name, ("declared", self._reading), [CANNOT])
            if program not in ("export", "readonly") and re.search("[luc]", flags):
                self.respelled.add(name)

    # ---- words ----

    def _word(
        self,
        word: Word,
        scope: str,
        *,
        globs: bool = False,
        own: _Own | None = None,
    ) -> list[str]:
        """Every text ``word`` may be. ``globs``: where the shell matches it against file
        names. ``own``: the name an assignment reads for itself (:data:`_Own`)."""
        found = [""]
        for part in word:
            if isinstance(part, Literal):
                text = part.text if not MARKS & set(part.text) else CODE  # the line's own
                if globs and not part.quoted:
                    text = re.sub(r"\[[^\]]+\]|[*?]", lambda each: _ACTIVE.get(each[0], ANY), text)
                each = [text]
            elif isinstance(part, Expansion):
                each = self._expansion(part, scope, own)
            else:
                each = [CANNOT if isinstance(part, Unread) and part.arithmetic else UNKNOWN]
            if len(found) * len(each) > MAX_CHOICES:
                return [CANNOT]
            found = [first + last for first in found for last in each]
            self.work.spend(len(found) * (1 + len(found[0]) // 64) if found else 1)
        kept = list(dict.fromkeys(found))
        return [each if len(each) <= patterns.MAX_VALUE * 8 else CODE for each in kept]

    def _word_lists(
        self, words: tuple[Word, ...], scope: str, globs: bool = False
    ) -> list[Arguments]:
        """The lists of words a shell makes of ``words``: one, unless an expansion among them
        may be parted into several or none."""
        lists: list[list[Choices]] = [[]]
        for word in words:
            choices = self._word(word, scope, globs=globs)
            unquoted = any(isinstance(part, Expansion) and not part.quoted for part in word)
            whole = tuple(each for each in choices if PART not in each)
            forms: list[list[Choices]] = [[whole]] if whole else []
            for choice in choices:
                for fields in self._parted(choice, unquoted):
                    if len(fields) != 1 or PART in choice:
                        forms.append([(each,) for each in fields])
            forms = forms or [[]]
            # `"$@"` with no parameters, or a `$X` with no value, is no word at all
            if len(lists) * len(forms) < _MAX_LISTS and _may_be_no_word(word, choices):
                forms.append([])
            many = len(lists) * len(forms) > _MAX_LISTS
            if many and len(lists) * len(forms) > MAX_CHOICES:
                return [((CANNOT,),)]
            lists = [[*first, *form] for first in lists for form in forms]
            if many:
                self._many = True
                begun = _begun([tuple(each) for each in lists])
                if len(begun) > _MAX_LISTS:
                    return [((CANNOT,),)]
                return begun
        return [tuple(each) for each in lists]

    def _parted(self, value: str, unquoted: bool) -> list[list[str]]:
        """The words an expansion's ``value`` is: as zsh keeps it, and parted at blanks and at
        each separator the line gives as bash and dash part it unquoted."""
        parts = value.split(PART)
        found = [parts]
        if unquoted:
            found = [[each for each in parts if each]]
            if len(parts) > 1 and "" in (parts[0], parts[-1]):  # text beside it is a word
                found.append([parts[0], *filter(None, parts[1:-1]), parts[-1]])
            for separators in self._separators():
                pattern = f"[{re.escape(separators)}]"
                split = [each for part in parts for each in re.split(pattern, part) if each]
                if split not in found:
                    found.append(split)
        return found

    def _separators(self) -> list[str]:
        given = [value for values in self.given.get("IFS", {}).values() for value in values]
        return list(dict.fromkeys([" \t\n", *(value for value in given if value)]))

    # ---- expansions ----

    def _expansion(self, part: Expansion, scope: str, own: _Own | None = None) -> list[str]:
        """Every value ``part`` may give in a covered shell."""
        outer = self._use
        self._use = self.homes.get(id(part), outer)
        key = (part.inner, part.tail, part.bare, part.quoted, scope, own, self._use, self._pinned)
        if key not in self._known:
            found: dict[str, None] = {}
            for shell in SHELLS:
                for value in self._in_shell(part, scope, shell, own):
                    found[value] = None
                    if shell == "zsh" and _EACH.match(part.inner):
                        found.update(dict.fromkeys(value.split(PART)))
            kept = [CANNOT] if len(found) > MAX_CHOICES else list(found) or [UNKNOWN]
            self._known[key] = kept
        self._use = outer
        return self._known[key]

    def _in_shell(self, part: Expansion, scope: str, shell: str, own: _Own | None) -> list[str]:
        self.work.spend(len(part.inner) + 1)
        inner = part.inner
        if part.bare:
            name = inner.lstrip("=~^") or inner
            if not part.tail or shell != "zsh":
                values = self._values(name, scope, shell, own)
                return [each if each == UNKNOWN else each + part.tail for each in values]
            inner = name + part.tail  # `$A[1]:t` is `${A[1]:t}`
        parsed, alone = self._parse(inner, shell), list[str]()
        if parsed is None:
            return [CANNOT] if shell == "zsh" and "$" in inner and inner[:1] != "!" else []
        if parsed.nested is not None:
            values = self._word(parsed.nested, scope)
            if parsed.rest.startswith("["):  # it may be a list, and this one of its words
                one = parsed.rest[parsed.rest.find("]") + 1 :]
                words = [word for each in values for word in each.split(PART)]
                alone = self._operate_all(words, one, scope, shell, part.quoted)
        elif parsed.indirect:
            values = self._indirect(parsed, scope, shell)
        else:
            values = self._values(parsed.name, scope, shell, own, parsed.subscript)
        if parsed.counted:
            return [UNKNOWN if MARKS & set(value) else str(len(value)) for value in values]
        gives = _GIVES.match(parsed.rest)
        if (parsed.flags or "").strip(
            "@~"
        ):  # zsh changes the value after the operator: not computed
            known = [parsed.rest] if gives else [each for each in values if each != UNKNOWN]
            return [patterns.uncomputed(each) for each in known] or [UNKNOWN]
        if gives and not parsed.name and parsed.nested is None:
            values = [""]  # zsh's `${:-W}`
        if gives:
            return self._giving(parsed, gives, values, scope, part)
        if parsed.rest.startswith(":"):  # a list of one word is sliced as a list
            surely = parsed.name in ("@", "*") or parsed.subscript in ("@", "*")
            if (
                surely
                or parsed.nested is not None
                or (shell == "zsh" and parsed.name in self.arrays)
            ):
                one_word = [each for each in values if not MARKS & set(each)]
                values = [each for each in values if not surely or each not in one_word]
                for each in one_word:
                    made = self._colon(each, parsed.rest, scope, shell, listed=True)
                    alone += [patterns.uncomputed(each)] if made is None else made
        return [*alone, *self._operate_all(values, parsed.rest, scope, shell, part.quoted)]

    def _parse(self, inner: str, shell: str) -> _Parsed | None:
        """``inner`` as ``shell`` reads it; None for a form it refuses."""
        found = _Parsed()
        text = inner
        if shell == "zsh":
            flags = _ZSH_FLAGS.match(text)
            if flags:
                found.flags, text = flags.group(1), text[flags.end() :]
            text = text.lstrip("=~^") if re.match(r"[=~^]+[\w$@*#\"]", text) else text
            if text[:1] in ("$", '"'):
                return self._nested(found, text)
        if _COUNTED.fullmatch(text):
            found.counted, text = True, text[1:]
        elif text[:1] == "!" and re.match(r"![\w@*#]", text):
            if shell != "bash" and text[1] != "#":
                return None
            if shell == "bash":
                found.indirect, text = True, text[1:]
            else:  # `$!` without what the pattern after the `#` matches
                found.name, found.rest = "!", text[1:]
                return found
        name = _HEAD.match(text)
        if name is None and shell == "zsh" and text.startswith(":"):
            found.rest = text
            return found
        if name is None:
            return None
        found.name, found.rest = name.group(), text[name.end() :]
        if found.rest.startswith("["):
            end = found.rest.find("]")
            if end < 0:
                return None
            found.subscript, found.rest = found.rest[1:end], found.rest[end + 1 :]
        return found

    def _nested(self, found: _Parsed, text: str) -> _Parsed | None:
        """zsh's ``${${X#a}#b}``: the expansion inside, and what follows it."""
        script = read_script(text, self.ansi)
        if not script.found:
            return None
        inside = script.found[0]
        end = inside.span[1] + (
            text[:1] == '"' and text[inside.span[1] : inside.span[1] + 1] == '"'
        )
        found.nested, found.rest = (inside,), text[end:]
        return found

    def _values(
        self,
        name: str,
        scope: str,
        shell: str,
        own: _Own | None = None,
        subscript: str | None = None,
    ) -> list[str]:
        """The values of ``$name``: :data:`UNKNOWN` for one the line does not give.
        Only what may reach the place it is read at (:attr:`_use`) counts."""
        if not name:
            return [""]
        if name.isdigit() or name in "@*" or (name == "argv" and shell == "zsh"):
            values = self._positional(name, scope, subscript)
            if shell == "zsh" and name.isdigit() and subscript is not None:
                return [each for one in values for each in self._characters(one, subscript)]
            return values
        live = self._live(name)
        last: Choices = ()
        if self._pinned is not None and self._pinned[0] == name and subscript is None:
            return [self._pinned[1]]
        if own is not None and own[0] == name:
            live = [each for each in live if each != own[1]]
            last = own[2] or ()
        arrays = self.arrays.get(name, {})
        lists = [each for giver in live for each in arrays.get(giver, ())]
        givers = self.given.get(name, {})
        values = [value for giver in live for value in givers.get(giver, ())]
        values += last
        if not lists and not values:
            return [UNKNOWN]
        if name in self.respelled:
            values = [form for each in values for form in (each, each.lower(), each.upper())]
        if subscript is not None:
            if name in self.keyed:  # one element is given, and a list keeps its others
                others = self._subscripted(lists, [], subscript, shell) if lists else []
                return [*values, *(each for each in others if each and each != UNKNOWN)] or others
            return self._subscripted(lists, values, subscript, shell)
        if shell == "zsh":
            return [*values, *(each for one in lists for each in _joined(one))]
        return [*values, *(each for one in lists for each in (one[0] if one else ("",)))]

    def _live(self, name: str) -> list[object]:
        """What gives ``name`` a value a shell may have where it is read (:attr:`_use`)."""
        use = self._use
        read = self.texts.get(use.text) if use is not None else None
        if use is None or read is None:
            return [*self.given.get(name, ()), *self.arrays.get(name, ())]
        makers = read.makers.get(name, [])
        at = bisect_left(makers, use.at, key=lambda each: each.at)
        early = self._not_yet(name)
        # what another text gives may stand between two reads that no maker here stands between
        apart = use.at if self.sources.get(name, set()) - {use.text} else None
        key = (name, use.text, use.place, at, early, apart)
        if key not in self._lives:
            found = self._straight(name, read, use, at)
            if found is None:
                gone = self._gone(name)
                givers = [*self.given.get(name, ()), *self.arrays.get(name, ())]
                found = [each for each in givers if each not in gone]
            if early:
                found = [e for e in found if not (isinstance(e, tuple) and e[0] == "declared")]
            self.work.spend(1 + len(found) // 4)
            self._lives[key] = found
        return self._lives[key]

    def _straight(self, name: str, read: _Text, use: _Use, at: int) -> list[object] | None:
        """:meth:`_live` for a name only ``read`` gives, read where nothing runs twice since
        its last sure value: what stands between the two. None for any other."""
        if read.loose or name in self.respelled:
            return None
        if name in self.fixed and not self._not_yet(name):
            return None
        if self.sources.get(name, set()) - {use.text}:
            return None
        last = self._last_end(name, read, use)
        again = use.place.loops or use.place.function
        if again and (last is None or last.place.loops != use.place.loops):
            return None
        makers = read.makers.get(name, [])
        first = 0 if last is None else bisect_left(makers, last.at, key=lambda each: each.at)
        givers = self.given.get(name, {})
        arrays = self.arrays.get(name, {})
        self.work.spend(1 + (at - first) // 4 + len(read.inside.get(name, ())) // 4)
        found = [
            each.key
            for each in makers[first:at]
            if each.place.function == use.place.function
            and each.place.groups == use.place.groups[: len(each.place.groups)]
        ]
        found += [
            e.key for e in read.inside.get(name, ()) if e.place.function != use.place.function
        ]
        if use.place.function and last is None:
            return None
        found += self.others.get(name, ())
        return [each for each in dict.fromkeys(found) if each in givers or each in arrays]

    def _last_end(self, name: str, read: _Text, use: _Use) -> _Maker | None:
        """The last thing that surely ended the values before at ``use``, if any."""
        ends = read.ends.get(name, [])
        at = bisect_left(ends, use.at, key=lambda each: each.at)
        while at:
            at -= 1
            self.work.spend(1)
            if ends[at].place.reaches(use.place) and self._ends_all(name, ends[at], use):
                return ends[at]
        return None

    def _ends_all(self, name: str, end: _Maker, use: _Use) -> bool:
        """Whether ``end`` ends every value ``name`` had: a scalar leaves a list its other
        elements, and an ``unset`` in a function may uncover the value around it."""
        if name in self.unset and use.place.function:
            return False
        return end.whole or name not in self.arrays

    def _gone(self, name: str) -> set[object]:
        """What gives ``name`` a value no shell has where it is read: what stands before the
        last assignment surely made there, or after it with nothing to read it again, in a
        subshell it is not in, or in a shell the one reading it does not come from."""
        givers = {**self.given.get(name, {}), **self.arrays.get(name, {})}
        self.work.spend(1 + len(givers) // 8)
        use = self._use
        read = self.texts.get(use.text) if use is not None else None
        if use is None or read is None or (read.loose and name not in read.makers):
            return set()
        above = {read.scope, *(self.texts[each].scope for each in self._around(read))}
        gone = {each for each in givers if self._scope_of(each) not in above}
        if name in self.respelled or (name in self.fixed and not self._not_yet(name)):
            return gone
        texts = {self.origins.get(each) for each in givers}
        passed: set[str | None] = set()
        seen: set[str] = set()
        while use is not None and read is not None and use.text not in seen:
            seen.add(use.text)
            ended = self._dropped(name, read, use, gone)
            for text in texts - seen:
                hosts = self.texts[text].hosts if text is not None else set()
                if len(hosts) == 1 and self._passed(next(iter(hosts)), ended, use):
                    passed.add(text)
            if ended is not None:
                passed |= self._around(read) - seen
                break
            use = next(iter(read.hosts)) if len(read.hosts) == 1 else None
            read = self.texts.get(use.text) if use is not None else None
        return gone | {each for each in givers if self.origins.get(each) in passed}

    def _passed(self, host: _Use, ended: _Maker | None, use: _Use) -> bool:
        """Whether what the text run at ``host`` gives is gone at ``use``: it ran before
        ``ended``, runs after ``use`` only, or runs in a subshell ``use`` is not in."""
        if host.text != use.text or host.place.function or use.place.function:
            return False
        outside = host.place.groups != use.place.groups[: len(host.place.groups)]
        before = ended is not None and host.at < ended.at
        return outside or (not use.place.loops and (before or host.at > use.at))

    def _around(self, read: _Text) -> set[str]:
        """The texts that run ``read``, and those that run them."""
        found: set[str] = set()
        todo = [read]
        while todo:
            for host in todo.pop().hosts:
                if host.text not in found and host.text in self.texts:
                    found.add(host.text)
                    todo.append(self.texts[host.text])
        self.work.spend(len(found))
        return found

    def _scope_of(self, giver: object) -> str | None:
        read = self.texts.get(self.origins.get(giver, ""))
        return read.scope if read is not None else None

    def _dropped(self, name: str, read: _Text, use: _Use, gone: set[object]) -> _Maker | None:
        """Add to ``gone`` the makers of ``read`` whose value has ended at ``use``, and those
        that run after it only; the maker that surely ended the values before, if any."""
        ends = [e for e in read.ends.get(name, ()) if e.at < use.at and e.place.reaches(use.place)]
        if name in self.arrays or name in self.unset:
            ends = [each for each in ends if self._ends_all(name, each, use)]
        makers = read.makers.get(name, ())
        self.work.spend(1 + len(makers) // 4)
        last = ends[-1] if ends else None
        fresh = any(each.place.loops == use.place.loops for each in ends)
        for each in makers:
            place = each.place
            if place.function != use.place.function:
                if last is not None and not place.function:
                    gone.add(each.key)
                continue
            common = place.loops[:1] == use.place.loops[:1] != ()
            again = not fresh and (common or (bool(place.function) and last is None))
            outside = place.groups != use.place.groups[: len(place.groups)]
            before = last is not None and each.at < last.at
            after = each.at > use.at
            if outside or (before and not (again and common)) or (after and not again):
                gone.add(each.key)
        return last

    def _positional(self, name: str, scope: str, subscript: str | None) -> list[str]:
        given = list(self.arguments.get(scope, ()))
        if name == "0" and scope in self.functions:  # the shell's own, not the function's
            given = [each for lists in self.arguments.values() for each in lists if each.zero]
        if not given:
            return [UNKNOWN]
        found: list[str] = []
        whose = f"0 {scope}" if name == "0" else f"* {scope}"  # `$0` has its own list
        kept = self._reached.get((whose, self._use))
        if kept is None:
            kept = self._reached[whose, self._use] = self._in_place(given, whose)
        if all(each.by is not None and not each.by.sure for each in kept) and all(
            each.by is not None for each in given
        ):
            found.append(UNKNOWN)  # and those the shell was started with, if any
        for handed in kept:
            beyond = (UNKNOWN,) if handed.more else ("",)
            for start in self._starts(handed, scope):
                left = handed.words[start:]
                if handed.more:
                    left = (*left, (UNKNOWN,))
                self.work.spend(1 + len(left) // 8)
                if name == "0":
                    found += handed.zero if handed.zero is not None else (UNKNOWN,)
                elif name.isdigit():
                    found += left[int(name) - 1] if int(name) <= len(left) else beyond
                elif subscript is not None and "," in subscript:
                    found += _range(left, subscript)
                elif subscript is not None and subscript not in "@*":
                    found += itertools.chain(*left)
                else:
                    found += _joined(left)
        return list(dict.fromkeys(found)) or [UNKNOWN]

    def _in_place(self, given: list[_Handed], whose: str = "") -> list[_Handed]:
        """Those of ``given`` a shell may still have where they are read. ``whose``: a name
        for ``given``, whose order is then kept for the next place it is read."""
        use = self._use
        if use is None:
            return given
        order = self._ordered.get((whose, use.text))
        if order is None or not whose or order[0] != len(given):
            order = self._ordered[whose, use.text] = self._in_order(given, use.text)
        _, line, places, others = order
        until, last = bisect.bisect_left(places, use.at), -1
        if not self.doubted:
            for index in others:
                by = given[index].by
                if by is not None and by.text == use.text and last < by.at < use.at:
                    last = by.at if by.sure and by.place.reaches(use.place) else last
            for index in reversed(line[:until]):
                by = given[index].by
                if by is None or by.at <= last:
                    break
                if by.sure and by.place.reaches(use.place):
                    last = by.at
                    break
        kept = []
        for index in line[bisect.bisect_left(places, last) : until]:
            by = given[index].by
            if by is not None and by.place.groups == use.place.groups[: len(by.place.groups)]:
                kept.append(index)
        for index in others:
            by = given[index].by
            if by is not None and by.text != use.text:
                by = self._made_in(by, use)
            if by is None or by.text != use.text:
                stays = last < 0 or by is not None
            else:
                again = by.place.loops[:1] == use.place.loops[:1] != ()
                inside = by.place.groups == use.place.groups[: len(by.place.groups)]
                stays = inside and (last <= by.at < use.at or again)
            if stays:
                kept.append(index)
        return [given[index] for index in sorted(kept)]

    @staticmethod
    def _in_order(given: list[_Handed], text: str) -> tuple[int, list[int], list[int], list[int]]:
        """How many ``given`` has, the indexes of those made in ``text`` outside a loop by
        where that is, where each of them is, and the indexes of the others."""
        line: list[tuple[int, int]] = []
        others: list[int] = []
        for index, each in enumerate(given):
            if each.by is not None and each.by.text == text and not each.by.place.loops:
                line.append((each.by.at, index))
            else:
                others.append(index)
        line.sort()
        return len(given), [index for _, index in line], [at for at, _ in line], others

    def _made_in(self, by: _Maker, use: _Use) -> _Maker | None:
        """``by``, which stands in another text than ``use``, at the place in the text of
        ``use`` that runs it. None where its text is one that runs the text of ``use``."""
        read, seen = self.texts.get(use.text), {by.text}
        if read is not None and by.text in self._around(read):
            return None
        while by.text != use.text and by.text in self.texts:
            hosts = self.texts[by.text].hosts
            host = next(iter(hosts)) if len(hosts) == 1 else None
            if host is None or host.text in seen:
                break
            seen.add(host.text)
            by = _Maker(by.key, host.text, host.at, host.place)
        return by

    def _starts(self, handed: _Handed, scope: str) -> Iterable[int]:
        """How many words a ``shift`` may have taken off ``handed`` where it is read."""
        shifts = self.shifted.get(scope)
        if not shifts:
            return (0,)
        use, taken = self._use, {0}
        for shift, count in shifts:
            after = handed.by is not None and shift.at < handed.by.at
            apart = (
                use is None or shift.text != use.text or (handed.by and handed.by.text != use.text)
            )
            if use is None or apart or use.place.loops or count is None:
                return range(len(handed.words) + 1)
            if after or shift.at > use.at:
                continue
            sure = shift.sure and not self.doubted
            if not (sure and shift.place.reaches(use.place)) or shift.place.loops:
                return range(len(handed.words) + 1)
            # past the last word, a shell takes none
            most = len(handed.words)
            past = {each for each in taken if each + count > most}
            taken = {min(each + count, most) for each in taken} | past
        return sorted(taken)

    def _subscripted(
        self, lists: list[Arguments], values: list[str], subscript: str, shell: str
    ) -> list[str]:
        """``${A[subscript]}``: one element where its place is known, else each there is."""
        if subscript in ("@", "*"):
            return [*values, *(each for one in lists for each in _joined(one))]
        found: list[str] = []
        at = _integer(subscript)
        for one in lists:
            place = None if at is None else at - (shell == "zsh" and at > 0)
            if shell == "zsh" and at == 0:
                found.append("")
            elif shell == "zsh" and "," in subscript:
                found += _range(one, subscript)
            elif place is None or values:
                found += itertools.chain(*one)
            elif -len(one) <= place < len(one):
                found += one[place]
            else:
                found.append("")
        if shell == "zsh" and not lists:
            return [each for value in values for each in self._characters(value, subscript)]
        if at not in (None, 0) and values:
            found.append("")  # a plain name has no such element
        return [*found, *values]

    def _characters(self, value: str, subscript: str) -> list[str]:
        """zsh's ``$X[2]`` and ``$X[2,-1]`` of a value that is no array."""
        ends = [_integer(each) for each in subscript.split(",")]
        if len(ends) > 2 or None in ends or MARKS & set(value):
            return [patterns.uncomputed(value)] if value != UNKNOWN else [UNKNOWN]
        size = len(value)
        first, last = (
            each + size + 1 if each < 0 else each for each in (ends[0] or 0, ends[-1] or 0)
        )
        return [value[max(first, 1) - 1 : last]] if last >= max(first, 1) else [""]

    def _indirect(self, parsed: _Parsed, scope: str, shell: str) -> list[str]:
        """bash's ``${!X}``: the value of the name ``X`` holds, or the names themselves."""
        if parsed.name == "#":  # the last argument
            given = self._in_place(list(self.arguments.get(scope, ())))
            if not given:
                return [UNKNOWN]
            lasts = [e.words[-1] if e.words else e.zero or (UNKNOWN,) for e in given]
            return list(itertools.chain(*lasts))
        if parsed.rest in ("@", "*") or parsed.subscript in ("@", "*"):
            parsed.rest = "" if parsed.rest in ("@", "*") else parsed.rest
            return [CANNOT]
        found: list[str] = []
        for name in self._values(parsed.name, scope, shell, None, parsed.subscript):
            target = re.fullmatch(r"([A-Za-z_]\w*|\d+|[@*])(?:\[([^\]]*)\])?", name, re.ASCII)
            if name == UNKNOWN or name == "":
                found.append(UNKNOWN)
            elif target is None:
                found.append(CANNOT)
            else:
                found += self._values(target.group(1), scope, shell, None, target.group(2))
        return found

    def _giving(
        self,
        parsed: _Parsed,
        gives: re.Match[str],
        values: list[str],
        scope: str,
        part: Expansion,
    ) -> list[str]:
        """``${X:-W}``, ``${X:=W}``, ``${X:+W}`` and ``${X:?W}``."""
        colon, operator = gives.groups()
        word = read_word(parsed.rest[gives.end() :], self.ansi, quoted=part.quoted)
        words = [CODE] if word is None else self._word(word, scope)
        listed = parsed.name in ("@", "*") or parsed.subscript in ("@", "*")
        surely = parsed.subscript is not None and not listed  # there may be no such element
        surely = (surely or self._may_be_unset(parsed.name, scope)) and UNKNOWN not in values
        surely = surely or bool(colon and any(value in ("", STAR) for value in values))
        absent = surely or (UNKNOWN in values and parsed.name not in _ALWAYS_SET)
        present = [value for value in values if value or listed or not colon]
        if operator == "+":
            empty = "" if surely else UNKNOWN
            return [*(words if present else []), *([empty] if absent else [])]
        if operator == "=" and absent:
            self._give(parsed.name, ("default", parsed.rest), words)
        if operator != "?" and absent:
            return [*present, *words]
        return present or [UNKNOWN]

    def _may_be_unset(self, name: str, scope: str) -> bool:
        """Whether a covered shell may read ``name`` with no value though the line gives it
        one: where nothing surely gave it one, as after ``unset`` or a ``declare`` dash does
        not have, or in a child shell the name is not exported to."""
        if not name or name in self.unset:
            return True
        if name.isdigit() or name in "@*":
            return "" in self._positional(name, scope, None)
        use = self._use
        read = self.texts.get(use.text) if use is not None else None
        seen: set[str] = set()
        while use is not None and read is not None and use.text not in seen:
            seen.add(use.text)
            ended = self._last_end(name, read, use)
            if ended is not None:
                given = self.given.get(name, {})
                if any(  # an `unset` that may have run since
                    ended.at < each.at < use.at and each.key not in given
                    for each in read.makers.get(name, ())
                    if name not in self.arrays
                ):
                    return True
                return ended.key not in self.given.get(name, {}) and not any(
                    body.at == ended.at for body in read.script.bodies
                )
            if read.child and read.text == read.scope and name not in self.exported:
                return True
            use = next(iter(read.hosts)) if len(read.hosts) == 1 else None
            read = self.texts.get(use.text) if use is not None else None
        return True

    # ---- operators ----

    def _operate_all(
        self, values: list[str], rest: str, scope: str, shell: str, quoted: bool
    ) -> list[str]:
        if not rest:
            return values
        found: list[str] = []
        for value in dict.fromkeys(values):
            if value == UNKNOWN:
                found.append(UNKNOWN)
            if value in ("", UNKNOWN) and rest[0] == "/":
                # an empty pattern matches where the name is empty, but not (bash) unset
                made = self._operated("", rest, scope, shell, quoted)
                found += ["", *made] if any(made) else []
            if value == UNKNOWN:
                continue
            modifier = shell == "zsh" and re.match(r":[A-Za-z&]", rest) is not None
            if modifier and quoted and PART in value:  # of the words as one text, too
                found += self._operated(value.replace(PART, " "), rest, scope, shell, quoted)
            if PART in value and (modifier or rest[0] != ":" or rest[1:2] in ("#", "")):
                each = [
                    self._operated(one, rest, scope, shell, quoted) for one in value.split(PART)
                ]
                found += [PART.join(one) for one in _products(tuple(map(tuple, each)))]
            else:
                found += self._operated(value, rest, scope, shell, quoted)
        return found

    def _operated(self, value: str, rest: str, scope: str, shell: str, quoted: bool) -> list[str]:
        """What the operator ``rest`` makes of ``value`` in ``shell``, or the mark for one the
        check does not compute; nothing where the shell has no such operator."""
        key = (value, rest, scope, shell, "q" if quoted else "")
        if key in self.work.made:
            return list(self.work.made[key] or ())
        self.work.spend(len(value) // 16 + len(rest) + 1)
        if len(value) > patterns.MAX_VALUE or len(rest) > patterns.MAX_OPERATOR:
            found: list[str] | None = None
        else:
            found = self._operator(value, rest, scope, shell, quoted)
        if found is None:
            found = [patterns.uncomputed(value)]
        if not any(name in rest for name in "$`"):  # what it reads may still change
            self.work.made[key] = found
        return list(found)

    def _operator(
        self, value: str, rest: str, scope: str, shell: str, quoted: bool
    ) -> list[str] | None:
        kind = rest[0]
        if kind in "#%":
            twice = rest[1:2] == kind
            return self._removed(value, rest[1 + twice :], twice, kind == "%", scope, shell)
        if shell == "dash":
            return []
        if kind == "/":
            return self._replaced(value, rest[1:], scope, shell)
        if kind == ":":
            return self._colon(value, rest, scope, shell)
        if shell == "zsh":
            if kind != "[":
                return []
            end = rest.find("]")
            made = self._characters(value.replace(PART, " "), rest[1:end])
            if PART in value:  # of a list's words, more than one
                made.append(patterns.uncomputed(value))
            return self._operate_all(made, rest[end + 1 :], scope, shell, quoted)
        if kind == "@":
            if PART in value or MARKS & set(value):
                return None
            return patterns.transformed(value, rest[1:], self.ansi) if len(rest) == 2 else []
        if kind in "^,~":
            twice = rest[1:2] == kind
            made_of = self._patterns(rest[1 + twice :], scope, shell)
            if made_of is None:
                return None
            return [
                patterns.cased(value, rest[: 1 + twice], pieces, self.work) for pieces in made_of
            ]
        return []

    def _patterns(self, text: str, scope: str, shell: str) -> list[list[patterns.Piece]] | None:
        """The patterns ``text`` may be, or None when one of them is not read."""
        word = read_word(text, self.ansi)
        if word is None:
            return None
        found = [""]
        for part in word:
            if isinstance(part, Literal):
                if MARKS & set(part.text):
                    return None
                each = [patterns.escaped(part.text) if part.quoted else part.text]
            else:
                each = self._word((part,), scope)
                if any((MARKS - {UNKNOWN}) & set(one) for one in each):
                    return None
                whole = isinstance(part, Expansion) and part.quoted
                literal = [patterns.escaped(one) if whole else one for one in each]
                each = [form for one in literal for form in _environment(one, "*")]
                if shell == "zsh" and not whole:
                    each += [patterns.escaped(one) for one in each]
            found = [first + last for first in found for last in each]
            if len(found) > MAX_CHOICES:
                return None
        made: list[list[patterns.Piece]] = []
        for one in dict.fromkeys(found):
            for folded in (False, True) if self.folded else (False,):
                pieces = patterns.compiled(one, shell, self.work, self.extended, folded)
                if pieces is None:
                    return None
                made.append(pieces)
        return made

    def _removed(
        self, value: str, text: str, longest: bool, suffix: bool, scope: str, shell: str
    ) -> list[str] | None:
        made = self._patterns(text, scope, shell)
        if made is None:
            return None
        return [
            each
            for pieces in made
            for each in patterns.removed(value, pieces, longest, suffix, self.work)
        ]

    def _replaced(self, value: str, text: str, scope: str, shell: str) -> list[str] | None:
        """``${X/PATTERN/TEXT}``, where bash's ``&`` in ``TEXT`` is what matched."""
        every = text[:1] == "/"
        text = text[every:]
        anchor = text[0] if text[:1] in ("#", "%") and (shell == "zsh" or not every) else ""
        text = text[len(anchor) :]
        cut = _separator(text, 0 if anchor or shell == "zsh" else 1)
        made = self._patterns(text[:cut], scope, shell)
        word = read_word(text[cut + 1 :], self.ansi)
        if made is None or word is None:
            return None
        found: list[str] = []
        for put in self._word(word, scope):
            forms = [lambda _, put=put: put]
            if "&" in put and shell == "bash":
                forms.append(
                    lambda match, put=put: (
                        put.replace("\\&", "\0").replace("&", match).replace("\0", "&")
                    )
                )
            for pieces, form in itertools.product(made, forms):
                if pieces:
                    found += patterns.replaced(value, pieces, form, every, anchor, self.work)
                elif anchor == "%":
                    found.append(value + put)
                elif anchor:
                    found.append(put + value)
                elif shell == "zsh":
                    found.append("".join(put + each for each in value) if every else put + value)
                else:
                    found.append(value)
        return found

    def _colon(
        self, value: str, rest: str, scope: str, shell: str, listed: bool = False
    ) -> list[str] | None:
        """``${X:START:LENGTH}`` (of its words where it is a list, ``listed`` for one of a
        single word), and zsh's modifiers and ``${X:#PATTERN}``."""
        if shell == "zsh" and rest.startswith(":#"):
            made = self._patterns(rest[2:], scope, shell)
            if made is None or MARKS & set(value):
                return None
            return [
                "" if "" in patterns.removed(value, each, True, False, self.work) else value
                for each in made
            ]
        if shell == "zsh" and re.match(r":[A-Za-z&]", rest):
            return None if MARKS & set(value) else patterns.modified(value, rest)
        if shell != "zsh" and re.fullmatch(r":[A-Za-z]/\w*//", rest):
            return []  # zsh's `:s/q//`: no sum, so bash runs nothing
        word = read_word(rest[1:], self.ansi)
        if word is None:
            return None
        found: list[str] = []
        for text in self._word(word, scope):
            start_text, colon, length_text = text.partition(":")
            start = self._number(start_text, scope)
            length = self._number(length_text, scope) if colon else None
            if start is None or (colon and length is None):
                return None
            if listed or PART in value:
                found += _slice(value.split(PART), start, length)
            elif MARKS & set(value):
                return None
            else:
                found += patterns.substring(value, start, length, shell)
        return found

    def _number(self, text: str, scope: str) -> int | None:
        """The whole number a sum of numbers and names is; an empty one is 0."""
        if not text.strip():
            return 0
        if not _SUM.match(text):
            return None
        terms = re.findall(r"[-+*]|\d+|[A-Za-z_]\w*", text)
        numbers: list[str] = []
        for term in terms:
            if term[0].isalpha() or term[0] == "_":
                if term in _SHELL_NUMBERS and term not in self.given:
                    return None
                values = ["1"] if term == "OPTIND" else self._values(term, scope, "bash")
                if values != [UNKNOWN] and not (
                    len(values) == 1 and _integer(values[0]) is not None
                ):
                    return None
                term = "0" if values == [UNKNOWN] else str(_integer(values[0]))
            numbers.append(term)
        total, product, sign = 0, 1, 1
        for term in numbers:
            if term in ("+", "-"):
                sign = -sign if term == "-" else sign
            elif term == "*":
                total -= product
                sign = product
            else:
                product, sign = sign * int(term[:9]), 1
                total += product
        return total

    # ---- the text written again ----

    def changes(self, words: Iterable[str]) -> bool:
        """Whether any text the line hands a shell is written otherwise than it stands, or
        ``words`` hold a form that computes from what the line gives, in a text only the
        policy's own readers find."""
        texts = [each for each in self.texts if each]
        return self.computes(words) or any(self.rewritten(each).text != each for each in texts)

    def computes(self, words: Iterable[str]) -> bool:
        """Whether ``words``, as written, hold an expansion that computes from what the line
        gives, or from a default it writes."""
        text = "\n".join(words)
        if self.spent or "_" in self.given and re.search(r"\$\{?_\W", text):
            return True
        named = set(re.findall(r"[A-Za-z_]\w*", "".join(_COMPUTED_FORM.findall(text))))
        if named & (self.given.keys() | self.arrays.keys()) or self.respelled:
            return True
        numbered = _NUMBERED_FORM.search(text) is not None
        return (numbered and bool(self.arguments)) or _DEFAULT_FORM.search(text) is not None

    def told(self, detail: str) -> str:
        """``detail`` with each name the rewritten texts read as the line has it."""
        for made in self.made.values():
            for name, written in made.shown:
                detail = detail.replace(f"${{{name}}}", written).replace(f"${name}", written)
        return detail

    def rewritten(self, text: str) -> Rewritten:
        """``text`` with each computed expansion of a value the line gives replaced by what it
        gives. Once the work budget is spent, by "cannot compute"."""
        if text not in self.made:
            if not MAY_COMPUTE.search(text) and "=" not in text:
                return Rewritten(text)
            if text not in self.texts and not self.spent:
                if self.first and re.search(r"\(\s*\)|\bfunction\b", text):
                    return self._apart(text)
                try:
                    self._read(text, text, True)
                    self.texts[text].loose = True
                    self._changed = set()
                    self._collect(self.texts[text])
                    if self._changed:
                        self._settle()
                except patterns.Spent:
                    self.spent = True
            self.made[text] = self._rewrite(text)
        return self.made[text]

    def _apart(self, text: str) -> Rewritten:
        """``text``, a form of the line the policy makes itself, read as a line of its own: a
        function in it is not given what the line gives the one of that name."""
        alone = LineValues(self.ansi, self.bodies_apart, self.work, count=self.count)
        alone.add(text)
        self.made[text] = alone.rewritten(text)
        self.count = alone.count
        self.spent = self.spent or alone.spent
        return self.made[text]

    def _rewrite(self, text: str) -> Rewritten:
        read = self.texts.get(text) or _Text(read_script(text, self.ansi), text, text, True)
        self._reading = read.text
        script = read.script  # what stands past that depth, or a quote not closed, is not read
        if script.deep or (not script.complete and self.computes([text])):
            return Rewritten(UNCOMPUTED_CODE)
        if text != self.first and not any(each.words or each.fed for each in read.script.commands):
            return Rewritten(text)  # it runs nothing, and what it sets is known where it is read
        out: list[str] = []
        together = self._together(read)
        programs = {id(_program_part(each)) for each in read.script.commands} - {id(None)}
        lone = {id(w[0]) for each in read.script.commands for w in each.words if len(w) == 1}
        cases = {
            id(part)
            for each in read.script.commands
            if len(each.words) > 2 and literal_text(each.words[0]) == "case"
            for part in each.words[1]
        }
        alike: dict[tuple[str, ...], str] = {}
        left = {id(p) for loop in read.script.loops for w in loop.words or () for p in w}
        left |= {id(p) for each in read.script.commands for w in self._looked_up(each) for p in w}
        left |= {id(p) for each in read.script.commands for p in _named_value(each.words)}
        left |= {id(p) for each in read.script.commands for p in _alias_names(each.words)}
        values: dict[str, tuple[str, ...]] = {}
        shown: dict[str, str] = {}
        sources: dict[str, int] = {}
        at = 0
        for part in sorted(read.script.found, key=lambda each: each.span):
            start, end = part.span
            if part.inner.startswith(VALUE_NAME) and _is_plain(part):
                continue  # the outer text gives it to this one as it does any name
            if start < at or id(part) in left:  # a loop's name is replaced where it is read
                continue
            scope = read.scope_at(part.place)
            put = None
            self._lone = id(part) in lone and not (part.quoted or part.body)
            if id(part) in together:
                put = self._put_together(together[id(part)], scope, values)
                end = together[id(part)].end if put else end
            if put is None:
                shared = alike if id(part) in programs else None
                put = self._put(part, scope, values, shared, text[start:end])
            if put is None:
                continue
            if not put and id(part) in lone and id(part) in cases:
                put = "''"  # `case $X in` has a word, though an empty one
            for name in re.findall(VALUE_NAME + r"\d+", put):
                shown[name] = text[start:end]
                sources[name] = id(part)
            out += [text[at:start], put]
            at = end
        out.append(text[at:])
        named = tuple(
            (name, given)
            for name, given in values.items()
            if name in shown and len(given) <= _MOST_TAKEN
        )
        evaluated = {
            id(part)
            for command in read.script.commands
            if command.words and literal_text(command.words[0]) == "eval"
            for word in command.words
            for part in word
        }
        for name in [name for name, texts in values.items() if len(texts) > _MOST_TAKEN]:
            out.insert(0, _listed(name, values.pop(name), sources.get(name) in evaluated))
        return Rewritten("".join(out), tuple(values.items()), tuple(shown.items()), named)

    def _looked_up(self, command: Command) -> list[Word]:
        """The words ``command -v`` only looks up, which name no program that runs."""
        if self.aliased or "command" in self.functions or not command.words:
            return []
        flags = [literal_text(word) or "" for word in command.words[:2]]
        if flags[0] != "command" or not re.fullmatch("-p?[vV]", flags[-1]):
            return []
        return command.words[2:]

    def _together(self, read: _Text) -> dict[int, _Repeating]:
        """The words that read one name more than once, by the first expansion of each."""
        found: dict[int, _Repeating] = {}
        for command in read.script.commands:
            for at, word in enumerate(command.words):
                places = [at for at, part in enumerate(word) if isinstance(part, Expansion)]
                if len(places) < 2:
                    continue
                parts = [
                    p
                    for p in word[places[0] : places[-1] + 1]
                    if isinstance(p, (Expansion, Literal))
                ]
                first, last = word[places[0]], word[places[-1]]
                if not isinstance(first, Expansion) or not isinstance(last, Expansion):
                    continue
                between = read.text[first.span[0] : last.span[1]]
                for part in parts:
                    if isinstance(part, Expansion):
                        between = between.replace(read.text[slice(*part.span)], "", 1)
                names = [_read_name(part) for part in parts if isinstance(part, Expansion)]
                plain = all(part.quoted for part in parts) and not re.search("[\"'\\\\`$]", between)
                if (
                    plain
                    and len(parts) == places[-1] + 1 - places[0]
                    and len(set(names)) < len(names)
                ):
                    around = None
                    if at > 1 and _is_shell_text(command.words[: at + 1]):
                        around = (
                            literal_text(word[: places[0]]),
                            literal_text(word[places[-1] + 1 :]),
                        )
                    found[id(first)] = _Repeating(tuple(parts), last.span[1], around)
        return found

    def _put_together(
        self, word: _Repeating, scope: str, values: dict[str, tuple[str, ...]]
    ) -> str | None:
        """The text that stands for the parts of ``word``, each reading a name with one of its
        values at a time; None where that name has one value or they are left as written."""
        parts = word.parts
        reads = [part for part in parts if isinstance(part, Expansion)]
        names = [_read_name(part) for part in reads]
        name = max(names, key=names.count)
        found: dict[str, None] = {}
        try:
            if all(self._is_written(part, scope) for part in reads):
                return None
            self._use = self.homes.get(id(reads[0]))
            given = dict.fromkeys(v for shell in SHELLS for v in self._values(name, scope, shell))
            for value in given if len(given) > 1 else ():
                self._pinned = (name, value)
                found.update(dict.fromkeys(self._word(parts, scope)))
        except patterns.Spent:
            self.spent = True
            return None
        finally:
            self._pinned = self._use = None
        if not found or any(MARKS & set(each) for each in found) or len(found) > MAX_CHOICES:
            return None
        if len(found) > _MOST_TAKEN and word.around is not None:
            before, after = word.around
            return '"' + _single(f"{after}\n{before}".join(found)) + '"'
        return self._named(list(found), values)

    def _named(self, texts: Iterable[str], values: dict[str, tuple[str, ...]]) -> str:
        """The variable of a rewritten text that has each of ``texts``."""
        self.count += 1
        name = f"{VALUE_NAME}{self.count}"
        forms = [form for each in texts for form in _spelled(each)]
        if self._lone:  # blanks around it, or more than one, part it into the same words
            forms = [re.sub(" +", " ", each).strip(" \t\n") for each in forms]
        values[name] = tuple(dict.fromkeys(forms))
        self.given[name] = {"computed": values[name]}
        return f"${{{name}}}"

    def _put(
        self,
        part: Expansion,
        scope: str,
        values: dict[str, tuple[str, ...]],
        alike: dict[tuple[str, ...], str] | None = None,
        source: str = "",
    ) -> str | None:
        """The text that stands for ``part``, or None to leave it as written. ``alike``: for
        a program word (:func:`_program_part`), the variables given to those before it, each
        by its text and values: it is read alone, so the same ones are read once."""
        try:
            if self.spent:
                raise patterns.Spent
            found = self._expansion(part, scope)
            written = self._is_written(part, scope)
            gives = None if part.bare else re.match(r"([A-Za-z_]\w*):?=", part.inner, re.ASCII)
            if gives and gives.group(1) in self.given:
                kept = [
                    each for each in self._values(gives.group(1), scope, "bash") if each != UNKNOWN
                ]
                values[gives.group(1)] = tuple(form for each in kept for form in _spelled(each))
        except patterns.Spent:
            self.spent = True
            found, written = [CODE], False
        known = [each for each in found if each != UNKNOWN]
        if _is_plain(part) and part.assigned is not None:
            return None
        if written:
            if not self.appended:
                return None
            # the line as written has all that `+=` adds; dash, without it, the value before
            known = _shortest(known)
        if _is_plain(part):  # a glob in a name's own value is read in the line as written
            known = [each for each in known if not {STAR, ANY} & set(each)]
        if (
            not known
        ):  # braces or a blank inside, or a zsh modifier, hide what follows them where it is read
            braced = not part.bare and part.inner[:1] != "{"
            hides = part.tail or (braced and re.search(r"\$\{|\s", part.inner))
            return f"${{{_UNSET_NAME}}}" if hides else None
        forms = (
            known
            if part.quoted and not any(PART in each for each in known)
            else self._fields(known, part)
        )
        named = self.aliased and len(forms) == 1 and _NAMED.fullmatch(forms[0])
        if (
            len(forms) == 1
            and not named
            and (part.quoted or part.body or not re.search(r"\s", forms[0]))
        ):
            return _inline(forms[0], part)
        name = alike.get((source, *forms)) if alike is not None else None
        if name is None:
            name = self._named(forms, values)
            if alike is not None and len(values[name[2:-1]]) <= _MOST_TAKEN:
                alike[(source, *forms)] = name
        loose = part.quoted and any({STAR, ANY, PART} & set(each) for each in forms)
        return f'"{name}"' if loose else name

    def _is_written(self, part: Expansion, scope: str, depth: int = 0) -> bool:
        """Whether ``part`` is a name's or the parameters' own value, each made of plain text
        and such names in the text ``part`` is in, which the policy reads as it stands."""
        name, use = part.inner, self.homes.get(id(part))
        if not _is_plain(part):
            return False
        if use is not None and use.text != self.first and name.isdigit():
            return self._is_handed(scope)
        if use is not None and use.text != self.first and name.isidentifier():
            return self._is_carried(name, use)
        if use is None or use.text != self.first or depth > _DEEPEST:
            return False
        if name in self.respelled or use.text[use.at - 1 : use.at] == "{":
            return False
        if id(part) not in self._plain:
            self._plain[id(part)] = True  # while it is looked at: a name that reads itself
            before, self._use = self._use, use
            self._plain[id(part)] = self._all_written(name, scope, use, depth)
            self._use = before
        return self._plain[id(part)]

    def _is_carried(self, name: str, use: _Use) -> bool:
        """Whether each value ``name`` has in a child's text is written out in the line
        itself, which the policy hands the child."""
        read = self.texts.get(use.text)
        if (
            read is None
            or read.loose
            or name in read.makers
            or use.text[use.at - 1 : use.at] == "{"
        ):
            return False
        if name in self.respelled or name in self.arrays:
            return False
        before, self._use = self._use, use
        live = self._live(name)
        self._use = before
        return bool(live) and all(
            self._is_literal(each) and self.origins.get(each) == self.first for each in live
        )

    def _is_literal(self, giver: object) -> bool:
        """Whether the value ``giver`` gives is written out where it stands."""
        words = self.words.get(giver)
        return giver in self.written or (
            words is not None and all(literal_text(word) is not None for word in words)
        )

    def _is_handed(self, scope: str) -> bool:
        """Whether the words of the shell ``scope`` are all written out where it is started,
        which the policy gives its text."""
        given = self.arguments.get(scope, {})
        return (
            bool(given)
            and scope not in self.shifted
            and all(
                each.by is None and not each.more and each in self.plain_words for each in given
            )
        )

    def _all_written(self, name: str, scope: str, use: _Use, depth: int) -> bool:
        if name in self.arrays:
            return False
        if name.isidentifier():
            givers = self._live(name)
        else:
            sets = [each.by for each in self._in_place(list(self.arguments.get(scope, ())))]
            if None in sets:
                return False
            givers = list(dict.fromkeys(each.key for each in sets if each is not None))
        for giver in givers:
            if self.origins.get(giver, use.text) != use.text:
                return False
            if giver in self.written:
                continue
            for word in self.words.get(giver, ((Unread(),),)):
                for each in word:
                    if isinstance(each, Unread):
                        return False
                    # a parameter goes on as written only from one `set` to the next
                    reads = each.inner if isinstance(each, Expansion) else ""
                    if reads in ("@", "*") and name.isidentifier() or reads.isdigit():
                        return False
                    if isinstance(each, Expansion) and not self._is_written(each, scope, depth + 1):
                        return False
        return True

    def _fields(self, known: list[str], part: Expansion) -> list[str]:
        """``known`` as the words a shell parts them into, each list joined again."""
        found: dict[str, None] = {}
        for value in known:
            for fields in self._parted(value, not part.quoted):
                if len(fields) > 1 and any(re.search(r"\s", each) for each in fields):
                    if len(known) > 1:
                        found[CANNOT] = None
                        continue
                found[PART.join(fields)] = None
            if not part.quoted and PART not in value:
                found[value] = None
        return list(found)


def _input_apart(choices: Choices) -> Choices:
    """A word's ``choices``, what find and xargs put their input in place of being none the
    line gives."""
    return tuple(UNKNOWN if "{}" in each else each for each in choices)


def _covers(place: Place, use: Place) -> bool:
    """Whether what is surely run at ``place`` is run again each time ``use`` is."""
    return place.reaches(use) and place.loops == use.loops


def _begun(lists: list[Arguments]) -> list[Arguments]:
    """For each first word of ``lists``, short lists of what may stand after it, and that word
    with words after it the check cannot compute."""
    after: dict[Arguments, list[set[str]]] = {}
    for one in lists:
        places = after.setdefault(one[:1], [])
        for place, choices in enumerate(one[1:_SHORT_LIST]):
            if place == len(places):
                places.append(set())
            places[place].update(each for each in choices if not MARKS & set(each))
    if () in after:  # any word may come first
        return [((CANNOT,),)]
    kept: list[Arguments] = []
    for first, places in after.items():
        # what is not known in a place is in the last list
        words = [tuple(sorted(each)) for each in itertools.takewhile(bool, places)]
        kept.append(first)
        for size in range(1, len(words) + 1):
            if math.prod(map(len, words[:size])) <= 2 * _MAX_LISTS:
                kept.append((*first, *words[:size]))
        kept.append((*first, *((CANNOT,),) * 8))
    return kept


def _fewer(values: Choices) -> Choices:
    """``values``, or where a line builds many by adding words to one (``C="$C -v"``), those
    with the most words for each program, and one with words the check cannot compute."""
    if len(values) <= _MOST_TAKEN:
        return values
    programs: dict[str, list[str]] = {}
    for each in values:
        programs.setdefault(each.split(" ", 1)[0] if PART not in each else each, []).append(each)
    kept: list[str] = []
    for first, forms in programs.items():
        kept += forms if len(forms) < 3 else [max(forms, key=len), f"{first} {CANNOT}"]
    return tuple(kept)


def _shortest(values: list[str]) -> list[str]:
    """Those of ``values`` no other one is the start of."""
    kept: list[str] = []
    for each in sorted(values):  # what starts with one stands after it
        if not kept or not each.startswith(kept[-1]):
            kept.append(each)
    return kept


def _may_be_no_word(word: Word, choices: list[str]) -> bool:
    """Whether an expansion that is the whole of ``word`` may give no word."""
    if not any(choice in ("", UNKNOWN) for choice in choices):
        return False
    return all(
        (isinstance(part, Literal) and not part.text)
        or (isinstance(part, Expansion) and (not part.quoted or _LISTS.search(part.inner)))
        or (isinstance(part, Unread) and not part.arithmetic)
        for part in word
    )


def _keyed(word: Word) -> bool:
    return _element(word) != word


def _element(word: Word) -> Word:
    """An array's word without the ``[key]=`` it may start with."""
    first = word[0] if word else None
    if isinstance(first, Literal) and not first.quoted:
        key = re.match(r"\[[^\]]*\]=", first.text)
        if key:
            return (Literal(first.text[key.end() :]), *word[1:])
    return word


def _is_plain(part: Expansion) -> bool:
    """Whether ``part`` is a name's or a parameter's own value (zsh's ``$argv`` is a list)."""
    if part.tail or part.inner == "argv":
        return False
    return _PLAIN_NAME.fullmatch(part.inner) is not None


def _named_value(words: list[Word]) -> Word:
    """What ``$v=TEXT`` sets the name in ``v`` to, in a text ``eval`` runs."""
    word = words[0] if words else ()
    for at, part in enumerate(word):
        if isinstance(part, Literal) and not part.quoted and "=" in part.text:
            return word[at + 1 :]
        if not (isinstance(part, Expansion) or re.fullmatch(r"\w+", getattr(part, "text", ""))):
            return ()
    return ()


def _is_shell_text(words: list[Word]) -> bool:
    """Whether the last of ``words`` is the text a shell named first runs, written in full
    but for its expansions."""
    shell, option = literal_text(words[0]) or "", literal_text(words[-2]) or ""
    literal = all(isinstance(part, Literal | Expansion) for part in words[-1])
    runs = _SHELLS.fullmatch(shell) and _SHELL_LINE_OPTION.fullmatch(option)
    return literal and bool(runs or shell == "ssh")


def _alias_names(words: list[Word]) -> Iterator[Expansion]:
    """The plain names in what ``alias $n=TEXT`` calls its aliases."""
    if words and literal_text(words[0]) == "alias":
        for word in words[1:]:
            for part in word:
                if isinstance(part, Literal) and "=" in part.text:
                    break
                if isinstance(part, Expansion) and _is_plain(part):
                    yield part


def _read_name(part: Expansion) -> str:
    """The name ``part`` reads, or itself where it reads one another way or sets it."""
    head = re.match(r"([A-Za-z_]\w*)(?!\w|\[|:?=)", part.inner, re.ASCII)
    return head.group(1) if head else f"{part.inner}{part.tail}"


def _reads(word: Word, name: str) -> bool:
    return any(
        isinstance(part, Expansion) and name in re.split(r"\W+", part.inner) for part in word
    )


def _products(choices: tuple[Choices, ...]) -> Iterator[tuple[str, ...]]:
    """Every list that takes one of each word's values, or one that is not computed."""
    size = 1
    for each in choices:
        size *= max(len(each), 1)
        if size > MAX_CHOICES:
            yield (CODE,)
            return
    yield from itertools.product(*choices)


def _range(words: Arguments, subscript: str) -> list[str]:
    """zsh's ``$A[2,-1]`` of a list: the words from one place to another."""
    ends = [_integer(each) for each in subscript.split(",")]
    if len(ends) != 2 or ends[0] is None or ends[1] is None:
        return [*itertools.chain(*words), CANNOT]
    first, last = (each + len(words) + 1 if each < 0 else each for each in (ends[0], ends[1]))
    return _joined(words[max(first, 1) - 1 : max(last, 0)])


def _joined(words: Arguments) -> list[str]:
    return [PART.join(each) for each in _products(words)]


def _environment(text: str, stands: str) -> list[str]:
    """``text`` with what only the environment gives left out, and as ``stands``."""
    if UNKNOWN not in text:
        return [text]
    return [text.replace(UNKNOWN, ""), text.replace(UNKNOWN, stands)]


def _integer(text: str) -> int | None:
    found = re.fullmatch(r"\s*([-+]?\d{1,9})\s*", text, re.ASCII)
    return int(found.group(1)) if found else None


def _separator(text: str, start: int) -> int:
    """Where the ``/`` between a pattern and its replacement stands, or the end."""
    index, open_braces = start, 0
    while index < len(text):
        character = text[index]
        if character == "\\":
            index += 1
        elif character in "'\"":
            closed = text.find(character, index + 1)
            index = closed if closed > 0 else index
        elif text.startswith("${", index):
            open_braces += 1
        elif character == "}" and open_braces:
            open_braces -= 1
        elif character == "/" and not open_braces:
            return index
        index += 1
    return len(text)


def _slice(words: list[str], start: int, length: int | None) -> list[str]:
    """``${@:START:LENGTH}`` and ``${A[@]:START:LENGTH}``: ``$1`` is the parameters' 1 and an
    array's first element its 0, so both."""
    found = []
    for first in (start, start - 1):
        if start < 0:
            first = len(words) + start
        if first >= 0 and (length is None or length >= 0):
            found.append(
                PART.join(words[first:] if length is None else words[first : first + length])
            )
    return list(dict.fromkeys(found))


def _listed(name: str, values: Iterable[str], evaluated: bool) -> str:
    """Text that gives ``name`` each of ``values``, more than the policy takes beside a text,
    and runs nothing. No one of them is surely the last, so a program word that reads the
    name is held to all: a loop's are each judged; in what ``eval`` runs, where a loop's are
    never read, an assignment that may not happen (after ``&&``)."""
    each = [_single(value) for value in values]
    if evaluated:
        return "".join(f"{_UNSET_NAME}_= && {name}={value}\n" for value in each)
    return f"for {name} in {' '.join(each)}; do {_UNSET_NAME}_=; done\n"


def _single(text: str) -> str:
    return "'" + text.replace("'", "'\\''") + "'"


def _marked(text: str) -> str:
    text = text.replace(COUNT, "1")  # a number: no option, name or path but digits
    return text.replace(CANNOT, UNCOMPUTED_TEXT).replace(CODE, UNCOMPUTED_CODE)


def _spelled(value: str) -> list[str]:
    """``value`` as a variable's text."""
    text = value.replace(PART, " ")
    if {STAR, ANY} & set(text):
        text = re.sub(r"\s", "?", text).replace(STAR, "*").replace(ANY, "?")
    return [_marked(each) for each in _environment(text, _UNKNOWN_DIRECTORY)]


def _inline(value: str, part: Expansion) -> str:
    """``value`` as text of the line, in place of ``part``."""
    if part.body:
        return _marked(value.replace(PART, " ").replace(STAR, "*").replace(ANY, "?")).replace(
            UNKNOWN, f"${{{_UNSET_NAME}}}"
        )
    # an argument only the environment gives is some text: the line as written has it unknown
    value = value.replace(PART + UNKNOWN + PART, PART + _UNKNOWN_DIRECTORY + PART)
    if value.endswith(PART + UNKNOWN):
        value = value[: -len(UNKNOWN)] + _UNKNOWN_DIRECTORY
    active = "" if part.quoted else "*?[]"
    out: list[str] = []
    for text in re.split(f"([{STAR}{ANY}{UNKNOWN}{PART}]|[{re.escape(active) or PART}])", value):
        if text in (STAR, ANY):
            out.append("*" if text == STAR else "?")
        elif text == PART:
            out.append(" ")
        elif text == UNKNOWN:
            out.append(f'"${{{_UNSET_NAME}}}"')
        elif text and text in active:
            out.append(text)
        elif text or not value:
            out.append(_single(_marked(text)))
    made = "".join(out)
    if part.quoted:
        return f'"{made}"'
    return "" if not value else made


__all__ = ["LineValues", "Rewritten", "UNCOMPUTED_CODE", "UNCOMPUTED_TEXT", "MAY_COMPUTE"]

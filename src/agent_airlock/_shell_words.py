"""Shell text as words whose quotes, blanks and expansions are kept apart (1.3.15).

:mod:`agent_airlock.shell_command_policy` reads a line with a scanner that gives each word as
the text a program gets: the quotes are gone, and a blank inside ``${X/ /}`` ends a word.
That is enough for every rule it decides, and not for computing what ``${X#'a '}`` gives.
:func:`read_script` keeps what the computation needs. It decides nothing itself: text it
cannot read gives no commands, and the scanner's own refusals stand.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass, field, replace

_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]*", re.ASCII)
_ASSIGNED = re.compile(
    r"([A-Za-z_](?:[A-Za-z0-9_]|\\\n)*)(\[[^\]]*\])?(?:\\\n)*(\+?)(?:\\\n)*=", re.ASCII
)
_BLANKS = " \t"
_ENDS_WORD = frozenset(" \t\n;&|<>()")
_SPECIAL = frozenset("@*#?$!-0123456789")
#: zsh's subscripts and modifiers after a bare name (``$X[2,-1]``, ``$X:t``, ``$X:s/a/b/``).
_BARE_TAIL = re.compile(
    r"(?:\[[^\[\]{}\s'\"]*\])*(?::(?:g?s/[^/\s]*/[^/\s]*/?|[htreaAPlucQqx]\d*(?![A-Za-z0-9_])))*"
)
_ZSH_PREFIX = re.compile(r"[=~^]+(?=[\w{@*])", re.ASCII)
#: The words a command's own first word may follow.
KEYWORDS = frozenset(
    {"if", "then", "elif", "else", "while", "until", "do", "!", "{", "time", "coproc"}
)
#: How many constructs may stand one in another: each keeps the list of those around it.
_DEEPEST_NESTING = 1000
_ARITHMETIC_SET = re.compile(
    r"([A-Za-z_]\w*)\s*(?:\[[^\]]*\])?\s*(?:[-+*/%&|^]|<<|>>)?=(?!=)"
    r"|([A-Za-z_]\w*)\s*(?:\+\+|--)|(?:\+\+|--)\s*([A-Za-z_]\w*)",
    re.ASCII,
)


@dataclass(frozen=True)
class Place:
    """What a command stands in: each a path of numbers, the outermost first. ``blocks`` are
    the branches and bodies the shell may pass over, ``loops`` those it may run again and
    ``groups`` the subshells; ``function`` is the function whose body it is, or ""."""

    blocks: tuple[int, ...] = ()
    loops: tuple[int, ...] = ()
    groups: tuple[int, ...] = ()
    function: str = ""

    def reaches(self, other: Place) -> bool:
        """Whether a command surely run here has surely run where ``other`` is, after it."""
        return (
            self.function == other.function
            and self.blocks == other.blocks[: len(self.blocks)]
            and self.groups == other.groups[: len(self.groups)]
        )


@dataclass(frozen=True)
class Literal:
    """Text of a word, and whether a quote or a backslash keeps it from the shell."""

    text: str
    quoted: bool = False


@dataclass(frozen=True)
class Expansion:
    """``$NAME`` or ``${...}``: what its braces hold as written, or a bare name and the text
    after it that only zsh reads with it (``tail``). ``span`` is its place in the text, and
    ``body`` whether that is a heredoc's body, where a quote is text."""

    inner: str
    quoted: bool
    bare: bool = False
    tail: str = ""
    span: tuple[int, int] = field(default=(0, 0), compare=False)
    body: bool = field(default=False, compare=False)
    place: Place = field(default=Place(), compare=False)
    #: Where the assignment that holds it stands.
    assigned: int | None = field(default=None, compare=False)


@dataclass(frozen=True)
class Unread:
    """A part no reader computes: a substitution, or one that nests too deep. ``text`` is
    ``$((...))``'s own for arithmetic."""

    text: str = ""
    arithmetic: bool = False


Part = Literal | Expansion | Unread
Word = tuple[Part, ...]


@dataclass
class Command:
    """One simple command: its words in order, those that assign before it, and where."""

    words: list[Word] = field(default_factory=list)
    assigned: list[Assignment] = field(default_factory=list)
    #: What its here-strings hold.
    fed: list[Word] = field(default_factory=list)
    #: Whether a redirection, which may fail, is on it.
    redirected: bool = False
    #: Where it ends, whether the shell surely runs it where it stands, and that place.
    at: int = 0
    certain: bool = False
    place: Place = Place()


@dataclass(frozen=True)
class Assignment:
    """``NAME=WORD``: ``index`` a subscript as written, ``elements`` an array's words."""

    name: str
    word: Word
    index: str | None = None
    appends: bool = False
    elements: tuple[Word, ...] | None = None
    #: Whether every covered shell makes it: dash has no ``declare``, ``let`` or ``+=``.
    everywhere: bool = True
    #: Whether the shell surely makes it where it stands.
    certain: bool = True
    #: Whether it ends a pipeline, which zsh runs in the line's own shell.
    piped: bool = False
    #: Where it stands in the text.
    at: int = 0
    place: Place = Place()


@dataclass(frozen=True)
class Loop:
    """``for NAME in WORDS``; ``words`` is None for a loop over the parameters."""

    name: str
    words: tuple[Word, ...] | None
    at: int
    place: Place


@dataclass
class Script:
    """What :func:`read_script` finds in one text."""

    commands: list[Command] = field(default_factory=list)
    assignments: list[Assignment] = field(default_factory=list)
    loops: list[Loop] = field(default_factory=list)
    #: Where each loop's body starts: its name surely has a value of the loop's there.
    bodies: list[Loop] = field(default_factory=list)
    functions: set[str] = field(default_factory=set)
    #: Names arithmetic sets (``((I=2))``), whose value is not computed.
    counted: set[str] = field(default_factory=set)
    #: Every expansion read, in the order written.
    found: list[Expansion] = field(default_factory=list)
    complete: bool = True
    #: Whether it holds a form only some shells read, so nothing surely runs where it seems to.
    odd: bool = False
    #: Names it gives a value that is not read.
    unread: set[str] = field(default_factory=set)
    #: Whether it nests deeper than is read (:data:`_DEEPEST_NESTING`).
    deep: bool = False


class _Unclosed(ValueError):
    """The text ends inside a quote or an expansion."""


def plain_text(word: Word) -> str:
    """``word`` as the policy's scanner gives it: with its quotes gone."""
    out = []
    for part in word:
        if isinstance(part, Literal):
            out.append(part.text)
        elif isinstance(part, Expansion):
            inner = re.sub(r"[\\'\"]", "", part.inner)
            out.append(f"${inner}{part.tail}" if part.bare else f"${{{inner}}}")
        else:
            out.append(part.text or "$()")
    return "".join(out)


def literal_text(word: Word) -> str | None:
    """``word`` when the shell expands nothing in it."""
    if all(isinstance(part, Literal) for part in word):
        return "".join(part.text for part in word if isinstance(part, Literal))
    return None


class WordReader:
    """Reads words out of ``text``. ``ansi`` gives what ``$'...'`` holds."""

    def __init__(self, text: str, ansi: Callable[[str], str], base: int = 0) -> None:
        self.text = text
        self.at = 0
        self.ansi = ansi
        self.base = base
        self.place = Place()
        self.body = False
        self.assigning: int | None = None
        self.found: list[Expansion] = []

    def _expansion(self, start: int, inner: str, quoted: bool, bare: bool, tail: str) -> Expansion:
        span = (self.base + start, self.base + self.at)
        made = Expansion(inner, quoted, bare, tail, span, self.body, self.place, self.assigning)
        self.found.append(made)
        return made

    def word(self, stop: frozenset[str] = _ENDS_WORD) -> Word:
        """The word at the place read, up to an unquoted character of ``stop``."""
        parts: list[Part] = []
        text = self.text
        while self.at < len(text) and text[self.at] not in stop:
            character = text[self.at]
            if character == "\\":
                if text.startswith("\n", self.at + 1):
                    self.at += 2
                    continue
                parts.append(Literal(text[self.at + 1 : self.at + 2] or "\\", True))
                self.at += 2
            elif character == "'":
                end = self._closing("'")
                parts.append(Literal(text[self.at + 1 : end], True))
                self.at = end + 1
            elif character == '"':
                self.at += 1
                parts += self.double()
            elif character == "`":
                self.at = self._closing("`") + 1
                parts.append(Unread())
            elif character == "$":
                parts += self.dollar(quoted=False)
            else:
                parts.append(Literal(character))
                self.at += 1
        return _joined(parts)

    def double(self, whole: bool = False) -> list[Part]:
        """The parts of a double-quoted string up to its end; ``whole``: of all the text,
        read as if it stood in one."""
        parts: list[Part] = [Literal("", True)]
        text = self.text
        while whole or self.at >= len(text) or text[self.at] != '"':
            if self.at >= len(text):
                if whole:
                    return parts
                raise _Unclosed(text)
            character = text[self.at]
            if character == "\\" and text[self.at + 1 : self.at + 2] in ("$", "`", '"', "\\"):
                parts.append(Literal(text[self.at + 1], True))
                self.at += 2
            elif text.startswith("\\\n", self.at):
                self.at += 2
            elif character == "`":
                self.at = self._closing("`") + 1
                parts.append(Unread())
            elif character == "$":
                parts += self.dollar(quoted=True)
            else:
                parts.append(Literal(character, True))
                self.at += 1
        self.at += 1
        return parts

    def dollar(self, quoted: bool) -> list[Part]:
        """What the ``$`` at the place read starts."""
        text, start = self.text, self.at
        after = text[start + 1 : start + 2]
        if after == "'" and not quoted:
            self.at += 1
            end = self._closing("'", escapes=True)
            body = text[self.at + 1 : end]
            self.at = end + 1
            return [Literal(self.ansi(body), True)]
        if after == '"' and not quoted:
            self.at += 2
            return self.double()
        if after == "{":
            end = self._brace_end(start + 2, quoted)
            self.at = end + 1
            return [self._expansion(start, text[start + 2 : end], quoted, False, "")]
        if after in ("(", "["):
            return [self._substitution()]
        flags = _ZSH_PREFIX.match(text, start + 1)
        begin = flags.end() if flags else start + 1
        name = _NAME.match(text, begin)
        end = name.end() if name else begin + 1 if text[begin : begin + 1] in _SPECIAL else begin
        if end == begin or (begin < len(text) and end > len(text)):
            self.at += 1
            return [Literal("$", quoted)]
        tail = _BARE_TAIL.match(text, end)
        after_name = tail.group() if tail else ""
        self.at = end + len(after_name)
        return [self._expansion(start, text[start + 1 : end], quoted, True, after_name)]

    def _substitution(self) -> Unread:
        """``$(...)``, ``$((...))`` or ``$[...]``, passed over."""
        start = self.at
        opener = self.text[start + 1]
        closer = ")" if opener == "(" else "]"
        arithmetic = opener == "[" or self.text.startswith("((", start + 1)
        level, index = 0, start + 1
        while index < len(self.text):
            character = self.text[index]
            if character == "\\":
                index += 1
            elif character in "'\"" and not arithmetic:
                self.at = index
                index = self._closing(character, escapes=character == '"')
            elif character == opener:
                level += 1
            elif character == closer:
                level -= 1
                if level == 0:
                    self.at = index + 1
                    whole = self.text[start : self.at]
                    inside = whole[2:-1] if opener == "[" else whole[3:-2]
                    return Unread(inside if arithmetic else "", arithmetic)
            index += 1
        raise _Unclosed(self.text)

    def _closing(self, quote: str, escapes: bool | None = None) -> int:
        """Where the ``quote`` opened at the place read closes."""
        index = self.at + 1
        escaped = quote != "'" if escapes is None else escapes
        while index < len(self.text):
            if self.text[index] == "\\" and escaped:
                index += 1
            elif self.text[index] == quote:
                return index
            index += 1
        raise _Unclosed(self.text)

    def _brace_end(self, start: int, quoted: bool) -> int:
        """Where the ``${`` whose braces start at ``start`` ends: past its quotes, its
        escapes and the expansions in it. A single quote is text in the word of ``-``, ``=``,
        ``+`` and ``?`` inside double quotes."""
        single = not quoted or not re.match(
            r"!?[\w@*#?$!-]*(?:\[[^\]]*\])?:?[-=+?]", self.text[start : start + 256]
        )
        stack = [single]
        index = start
        while index < len(self.text):
            character = self.text[index]
            if character == "\\":
                index += 1
            elif self.text.startswith("$'", index) and stack[-1]:
                before, self.at = self.at, index + 1
                index, self.at = self._closing("'", escapes=True), before
            elif character == "'" and stack[-1]:
                index = self.text.find("'", index + 1)
                if index < 0:
                    break
            elif character == '"':
                index = self._double_end(index + 1)
            elif character == "`":
                index = self.text.find("`", index + 1)
                if index < 0:
                    break
            elif self.text.startswith("${", index):
                stack.append(stack[-1])
                index += 1
            elif self.text.startswith("$(", index):
                before, self.at = self.at, index
                self._substitution()
                index, self.at = self.at - 1, before
            elif character == "}":
                stack.pop()
                if not stack:
                    return index
            index += 1
        raise _Unclosed(self.text)

    def _double_end(self, index: int) -> int:
        """Where a double quote opened before ``index`` closes, expansions passed over."""
        open_braces = 0
        while index < len(self.text):
            character = self.text[index]
            if character == "\\":
                index += 1
            elif self.text.startswith("${", index):
                open_braces += 1
                index += 1
            elif character == "}" and open_braces:
                open_braces -= 1
            elif character == '"' and not open_braces:
                return index
            index += 1
        raise _Unclosed(self.text)


def _joined(parts: list[Part]) -> Word:
    """``parts`` with neighbouring literals of one kind made one."""
    out: list[Part] = []
    run: list[str] = []
    kind = False
    for part in parts:
        if isinstance(part, Literal) and run and part.quoted == kind:
            run.append(part.text)
            continue
        if run:
            out.append(Literal("".join(run), kind))
            run = []
        if isinstance(part, Literal):
            run, kind = [part.text], part.quoted
        else:
            out.append(part)
    if run:
        out.append(Literal("".join(run), kind))
    return tuple(out)


class _ScriptReader:
    """Reads the commands of a text into a :class:`Script`. ``bodies``: whether a heredoc's
    body is read as commands."""

    def __init__(
        self, text: str, ansi: Callable[[str], str], base: int = 0, bodies: bool = True
    ) -> None:
        self.reader = WordReader(text, ansi, base)
        self.closes: dict[int, int] | None = None  # where each `(` ends, once asked
        self.text = text
        self.script = Script()
        self.command = Command()
        self.opened: list[tuple[str, Place]] = []  # each open construct, and the place around it
        self.numbered = base << 12  # the last number a construct was given
        self.looping: Loop | None = None  # the `for` whose body is not read yet
        self.defining: str | None = None
        self.reads_bodies = bodies
        self.bodies: list[tuple[str, bool, bool]] = []  # each end, `<<-` or not, quoted or not
        self.pattern = False  # whether a `case` pattern comes next
        self.names_process = False  # whether a `coproc` stands before the words read
        self.last_defined: str | None = None
        self.before: set[int] = set()  # where the assignments before a command's words stand
        self.follows = False  # whether the command read is after a `&&` or `||`
        self.piped = False  # or after a `|`

    def read(self) -> Script:
        try:
            while self.reader.at < len(self.text):
                self._step()
        except (_Unclosed, RecursionError):
            self.script.complete = False
        self._end()
        self.script.found += self.reader.found
        return self.script

    def _step(self) -> None:
        reader, text = self.reader, self.text
        character = text[reader.at]
        if self.pattern and character != "#":
            self._pattern()
            return
        if self.defining is not None and _SIMPLE_BODY.match(text, reader.at):
            self._open("body")  # a function of one command, which its end leaves
        if character in _BLANKS or text.startswith("\\\n", reader.at):
            reader.at += 1 if character in _BLANKS else 2
        elif character == "#":
            end = text.find("\n", reader.at)
            reader.at = len(text) if end < 0 else end
        elif character in "<>":
            self._redirection()
        elif character == "(":
            self._parenthesis()
        elif character == ")":
            self._end()
            self._close("(")
            reader.at += 1
        elif character == "\n" and self._awaits_in():
            reader.at += 1
        elif character in ";&|\n":
            if text.startswith("&>", reader.at):
                reader.at += 1
                self.command.redirected = True  # dash runs what is before it on its own
                return
            both = text.startswith(("&&", "||"), reader.at)
            alone = character in "&|" and not both and text[reader.at - 1 : reader.at] != character
            blank = character == "\n" and self._is_empty()  # what `&&` and `|` lead to is below
            self._end(apart=alone)
            if blank:
                reader.at += 1
                self._skip_bodies()
                return
            self.follows = both or (self.follows and character in "&|")
            self.piped = character == "|" and not both and text[reader.at - 1] != "|"
            if clause := _CLAUSE_END.match(text, reader.at):
                if self.opened and self.opened[-1][0] == "case":
                    self._close("case")
                    self._open("case", blocks=True)
                    self.pattern = True
                else:
                    self.script.odd = True
                reader.at = clause.end()
                return
            reader.at += 2 if self.piped and text.startswith("|&", reader.at) else 1
            if character == "\n" and self.bodies:
                self._skip_bodies()
        else:
            self._word()

    def _awaits_in(self) -> bool:
        """Whether a ``case`` has its word, and not its ``in`` yet."""
        words = self.command.words
        return len(words) == 2 and literal_text(words[0]) == "case"

    def _opens_block(self) -> bool:
        """Open the block a ``{`` after other words starts: that of ``coproc NAME``, of
        several functions, or of a zsh loop or condition. False where it is a plain word."""
        words = self.command.words
        first = literal_text(words[0])
        if self.opened and self.opened[-1][0] == "body":
            self._end()
            self.defining = self.last_defined
        elif self.names_process and len(words) == 1:
            self.command = Command()
        elif first in ("repeat", "[[", *_FOR) or literal_text(words[-1]) == "]]":
            self._end()
        else:
            return False
        self._open("{", blocks=True)
        return True

    def _pattern(self) -> None:
        """Pass over a ``case`` clause's pattern, whose ``)`` closes nothing."""
        reader, text = self.reader, self.text
        if text[reader.at] in " \t\n":
            reader.at += 1
            return
        if text.startswith("\\\n", reader.at):
            reader.at += 2
            return
        self.pattern = False
        if re.compile(r"esac(?![\w.-])").match(text, reader.at):
            return
        if text[reader.at] == "(":
            reader.at += 1
        level = 0
        while reader.at < len(text):
            character = text[reader.at]
            if character == ")" and not level:
                reader.at += 1
                return
            before = reader.at
            if character not in "()|<>;& \t\n":
                reader.word()
            if reader.at == before:  # `|`, a blank, or a group of an extended pattern
                level += {"(": 1, ")": -1}.get(character, 0)
                reader.at += 1

    def _is_empty(self) -> bool:
        command = self.command
        return not (command.words or command.assigned or command.fed or command.redirected)

    def _word(self) -> None:
        reader = self.reader
        start = reader.at
        assigned = _ASSIGNED.match(self.text, start)
        declares = bool(self.command.words) and literal_text(self.command.words[0]) in DECLARING
        if assigned and (declares or self._only_assigned()):
            reader.at = assigned.end()
            self._assign(assigned, declares)
            return
        word = reader.word()
        if reader.at == start:  # nothing a word may start with
            reader.at += 1
            return
        text = literal_text(word)
        bare = all(isinstance(part, Literal) and not part.quoted for part in word)
        words = self.command.words
        if text == "do" and bare and len(words) == 2 and literal_text(words[0]) in _FOR:
            self._end()  # `for i do`, over the parameters
        elif bare and words and (text in ("{", "}") or literal_text(words[-1]) == "]]"):
            self.script.odd = True  # zsh opens or closes a block there
            if text == "{" and self._opens_block():
                return
        if not self.command.words and not self.command.assigned and bare:
            self._construct(text or "")
            if text in KEYWORDS or text == "}":
                return
        self.command.words.append(word)
        if bare and self.command.words[0] == word and len(self.command.words) == 1:
            return
        if len(self.command.words) == 3 and literal_text(self.command.words[0]) == "case":
            if text in ("in", "{"):  # zsh takes a brace for `in`
                self._end()
                self.pattern = True
                if text == "{":
                    self._open("{")
            return
        if len(self.command.words) == 2 and literal_text(self.command.words[0]) == "function":
            self._define(text or "")

    def _construct(self, word: str) -> None:
        """Follow a reserved word into, through or out of the construct it is of. What a
        construct's own condition does, no shell surely does for what follows it: it may stand
        after a ``&&``, before a ``|``, or after a ``break``."""
        if word in ("while", "until"):
            self._open("loop", loops=True, blocks=True)
        elif word == "do":
            if not self.opened or self.opened[-1][0] != "loop" or self.looping is not None:
                self._open("loop", loops=True)
            self._open("do", blocks=True)
            if self.looping is not None:
                self.script.bodies.append(replace(self.looping, place=self.reader.place))
                self.looping = None
        elif word in ("if", "case"):
            self._open(word, blocks=True)
        elif word in ("then", "elif", "else"):
            self._close("branch")
            self._open("branch", blocks=True)
        elif word in ("time", "coproc"):  # a program in some shells, a subshell in others
            self.follows = True
            self.names_process = word == "coproc"
            self.script.odd = self.script.odd or self.names_process
        elif word in ("repeat", "foreach", "end"):
            self.script.odd = True
        elif word == "{":
            self._open("{", blocks=True)
        elif word in _CLOSES:
            self._close(_CLOSES[word])

    def _only_assigned(self) -> bool:
        words = [literal_text(word) for word in self.command.words]
        return all(word == "env" or (word or "$").startswith("-") for word in words)

    def _assign(self, match: re.Match[str], declares: bool) -> None:
        name, index, plus = match.groups()
        name = name.replace("\\\n", "")
        elements: tuple[Word, ...] | None = None
        word: Word = ()
        self.reader.assigning = self.reader.base + match.start()
        if self.text.startswith("(", self.reader.at) and index is None:
            elements = self._elements()
        else:
            word = self.reader.word()
        self.reader.assigning = None
        first = literal_text(self.command.words[0]) if declares else None
        found = Assignment(
            name,
            word,
            index[1:-1] if index else None,
            bool(plus),
            elements,
            elements is not None or (not plus and first not in ("declare", "typeset")),
            not (first == "local" and not self.reader.place.function),
            self.piped,
            self.reader.base + match.start(),
            self.reader.place,
        )
        self.command.assigned.append(found)
        if not declares:
            self.before.add(found.at)

    def _elements(self) -> tuple[Word, ...]:
        reader = self.reader
        reader.at += 1
        found: list[Word] = []
        while True:
            while reader.at < len(self.text) and self.text[reader.at] in " \t\n":
                reader.at += 1
            if reader.at >= len(self.text):
                raise _Unclosed(self.text)
            if self.text[reader.at] == ")":
                reader.at += 1
                return tuple(found)
            if self.text[reader.at] == "#":
                end = self.text.find("\n", reader.at)
                reader.at = len(self.text) if end < 0 else end
                continue
            before = reader.at
            found.append(reader.word())
            if reader.at == before:
                raise _Unclosed(self.text)

    def _redirection(self) -> None:
        reader, text = self.reader, self.text
        last = self.command.words[-1:] and literal_text(self.command.words[-1])
        if last and last.isdigit() and text[reader.at - 1].isdigit():
            self.command.words.pop()
        operator = re.compile(r"<<<|<<-?|[<>]\(|<>|>>|>\||[<>]&|[<>]").match(text, reader.at)
        assert operator is not None  # nosec B101 - called at a `<` or `>`
        if operator.group().endswith("("):
            reader.at += 1
            self.command.words.append((Unread(),))
            level = 0
            while reader.at < len(text):
                level += {"(": 1, ")": -1}.get(text[reader.at], 0)
                reader.at += 1
                if level == 0:
                    return
            raise _Unclosed(text)
        reader.at = operator.end()
        while text[reader.at : reader.at + 1] in (" ", "\t"):
            reader.at += 1
        start = reader.at
        word = reader.word()
        if operator.group() == "<<<":
            self.command.fed.append(word)
        elif operator.group().startswith("<<"):
            raw = text[start : reader.at]
            ends = literal_text(word)
            ends = re.sub(r"[\"'\\]", "", raw) if ends is None else ends
            self.bodies.append((ends, operator.group() == "<<-", bool(set(raw) & set("\"'\\"))))
        elif literal_text(word) != "/dev/null" and not (
            operator.group() == ">&" and literal_text(word) in ("1", "2")
        ):  # it may not open, and then the command does not run
            self.command.redirected = True

    def _skip_bodies(self) -> None:
        """Read each heredoc's body as commands of its own: a shell may be given it."""
        for end_word, strips, quoted in self.bodies:
            start = stop_at = self.reader.at
            joined = False
            while self.reader.at < len(self.text):
                stop = self.text.find("\n", self.reader.at)
                stop = len(self.text) if stop < 0 else stop
                line = self.text[self.reader.at : stop]
                self.reader.at = min(stop + 1, len(self.text))
                ends = (line.lstrip("\t") if strips else line) == end_word
                if ends and joined:  # shells differ on a line the one before it runs on into
                    self.script.odd = True
                if ends:
                    break
                joined = not quoted and (len(line) - len(line.rstrip("\\"))) % 2 == 1
                stop_at = stop
            if not self.reads_bodies:
                continue
            start_at = self.reader.base + start
            body = _ScriptReader(self.text[start:stop_at], self.reader.ansi, start_at)
            around = self.reader.place
            body.reader.place = replace(around, blocks=(*around.blocks, -1 - start_at))
            body.reader.body = True
            merge(self.script, body.read())
        self.bodies = []

    def _parenthesis(self) -> None:
        reader, text = self.reader, self.text
        if text.startswith("((", reader.at) and self._arithmetic():
            self.defining = None
            after = re.compile(r"[ \t]*").match(text, reader.at)
            if after and text[after.end() : after.end() + 1] not in (*";&|\n)#", ""):
                self.script.odd = True  # zsh's `if ((X)) COMMAND`
            return
        if self.command.words and literal_text(self.command.words[0]) in _FOR:
            self.script.odd = True  # zsh's `for X (A B) COMMAND`
        closed = re.compile(r"\(\s*\)").match(text, reader.at)
        if closed and self.defining is not None and not self.command.words:
            reader.at = closed.end()
            return
        if closed and len(self.command.words) == 1:
            self._define(literal_text(self.command.words[0]) or "")
            reader.at = closed.end()
            return
        if closed and self.command.words:  # zsh gives each of the words the function
            names = [literal_text(word) or "" for word in self.command.words]
            self.script.functions.update(filter(None, names))
            self.script.odd = True
        self._end()
        self._open("(", groups=True)
        reader.at += 1

    def _arithmetic(self) -> bool:
        """Pass over ``((...))``, keeping the names it sets; False for two subshells."""
        text, start = self.text, self.reader.at
        if self.closes is None:
            self.closes, opened = {}, []
            for match in re.finditer(r"[()]", text):
                if match[0] == "(":
                    opened.append(match.start())
                elif opened:
                    self.closes[opened.pop()] = match.start()
        index = self.closes.get(start + 1)
        if index is None or not text.startswith(")", index + 1):
            return False
        self._count(text[start + 2 : index])
        self.reader.at = index + 2
        words = self.command.words
        if words and literal_text(words[0]) == "for":
            self.command = Command()
        return True

    def _count(self, text: str) -> None:
        for names in _ARITHMETIC_SET.findall(text):
            self.script.counted.update(filter(None, names))

    def _define(self, name: str) -> None:
        self.command = Command()
        if name:
            self.script.functions.add(name)
            self.defining = self.last_defined = name

    def _open(
        self, kind: str, *, blocks: bool = False, loops: bool = False, groups: bool = False
    ) -> None:
        """Enter a construct, a function's body among them."""
        if len(self.opened) >= _DEEPEST_NESTING:
            self.script.deep = True
            raise _Unclosed(self.text)
        around = self.reader.place
        self.opened.append((kind, around))
        self.numbered += 1
        inside = around
        if blocks:
            inside = replace(inside, blocks=(*inside.blocks, self.numbered))
        if loops:
            inside = replace(inside, loops=(*inside.loops, self.numbered))
        if groups:
            inside = replace(inside, groups=(*inside.groups, self.numbered))
        if self.defining is not None:
            inside = Place((self.numbered,), (), (), self.defining)
            self.defining = None
        self.reader.place = inside
        self.follows = self.piped = False

    def _close(self, kind: str) -> None:
        """Leave the innermost construct of ``kind``, and what is open inside it."""
        for index in range(len(self.opened) - 1, -1, -1):
            if self.opened[index][0] == kind:
                self.reader.place = self.opened[index][1]
                del self.opened[index:]
                return
            if self.opened[index][0] in ("(", "{") or (kind == "branch"):
                return

    def _end(self, apart: bool = False) -> None:
        """Keep the command read, and start the next one. ``apart``: a ``|`` or ``&`` after it
        runs it in a shell of its own."""
        command, self.command = self.command, Command()
        self.names_process = False
        command.place = self.reader.place
        command.at = self.reader.base + self.reader.at
        command.certain = not (self.follows or self.piped or apart or command.redirected)
        declares = bool(command.words) and literal_text(command.words[0]) in DECLARING
        plain = all(_NAME.fullmatch(literal_text(word) or "") for word in command.words[1:])
        alone = command.certain and (plain if declares else not command.words)
        # zsh drops what stands before `export` when that has run
        ahead = self.before if command.words else ()
        kept = [
            replace(each, certain=each.certain and alone and each.at not in ahead)
            for each in command.assigned
        ]
        self.before = set()
        command.assigned = kept
        self.script.assignments += kept
        if not command.words and not command.assigned and not command.fed:
            return
        if self.opened and self.opened[-1][0] == "body":
            self._close("body")
        first = literal_text(command.words[0]) if command.words else None
        if first in _FOR and len(command.words) > 1:
            texts = [literal_text(word) or "" for word in command.words[1:]]
            if "in" in texts[2:]:  # zsh takes several names
                self.script.odd = True
                self.script.unread.update(texts[: texts.index("in", 2)])
            name = literal_text(command.words[1]) or ""
            listed = len(command.words) > 2 and literal_text(command.words[2]) == "in"
            words = tuple(command.words[3:]) if listed else None
            self.looping = Loop(name, words, command.at, command.place)
            self.script.loops.append(self.looping)
            return
        if first == "let":
            for word in command.words[1:]:
                self._count(plain_text(word))
        self.script.commands.append(command)


#: The words that start a loop over a list.
_FOR = ("for", "select", "foreach")
#: What ends a clause of a ``case``.
_CLAUSE_END = re.compile(r";;&|;;|;&|;\|")
#: The start of a function's body that is one simple command.
_SIMPLE_BODY = re.compile(
    r"(?!\s|\\\n|[(){}#;&|]|(?:if|case|for|select|foreach|while|until|repeat|time|function)\b)"
)
#: What each closing word closes.
_CLOSES = {"done": "loop", "fi": "if", "esac": "case", "}": "{"}
#: The builtins whose words are assignments too.
DECLARING = frozenset({"export", "declare", "typeset", "local", "readonly"})


def merge(script: Script, other: Script) -> None:
    """Add what ``other`` holds to ``script``."""
    script.commands += other.commands
    script.assignments += other.assignments
    script.loops += other.loops
    script.bodies += other.bodies
    script.functions |= other.functions
    script.counted |= other.counted
    script.unread |= other.unread
    script.odd = script.odd or other.odd
    script.found += other.found


def read_script(text: str, ansi: Callable[[str], str], *, bodies: bool = True) -> Script:
    """The commands and assignments of ``text``. What stands before a quote that never
    closes is kept, with :attr:`Script.complete` False. ``bodies``: whether a heredoc's body is
    read as commands too."""
    return _ScriptReader(text, ansi, bodies=bodies).read()


def read_word(text: str, ansi: Callable[[str], str], *, quoted: bool = False) -> Word | None:
    """All of ``text`` as one word, ``quoted`` as if in double quotes; None when a quote or
    an expansion in it does not close."""
    reader = WordReader(text, ansi)
    try:
        return _joined(reader.double(whole=True)) if quoted else reader.word(frozenset())
    except (_Unclosed, RecursionError):
        return None

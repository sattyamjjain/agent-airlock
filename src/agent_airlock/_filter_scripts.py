"""Read the text a filter program runs for what it starts, writes or reads (V0.10.40).

A rule such as ``sed *`` or ``awk *`` admits the program, but the script it is handed
can run another one: GNU sed's ``e`` command and ``s///e`` flag run a shell command, and
its ``r`` / ``R`` / ``w`` / ``W`` commands and ``s///w`` read or write a file; awk's
``system()`` and pipes (``print | "cmd"``, ``"cmd" | getline``, gawk's ``|&``) run
commands, gawk's ``@`` loads an extension or calls a function by name, and
``print > "file"`` writes one. ``ShellCommandPolicy`` reads scripts with these and refuses
what they find (``shell_command_policy._sed``, ``_awk``). The tar substitutions
(``--transform``, bsdtar ``-s``) are read here too.

A script a reader cannot follow raises ``ValueError``: the policy refuses it, as sed and
awk refuse a script they cannot parse. Imports nothing from the package.
"""

from __future__ import annotations

from dataclasses import dataclass

# ------------------------------------------------------------------------------------ sed

#: GNU sed commands with no argument, with an optional number, with text to the end of the
#: line, with a label, and with a file name to the end of the line.
_SED_PLAIN = frozenset("=dDgGhHnNpPxzF")
_SED_NUMBER = frozenset("qQlL")
_SED_TEXT = frozenset("aic")
_SED_LABEL = frozenset("btTv:")
_SED_FILE = frozenset("rRwW")
#: ``s`` flags other than ``e`` and ``w``.
_SED_S_FLAGS = frozenset("gpiImM0123456789")


def sed_commands(script: str) -> frozenset[str]:
    """The commands of a sed script that act outside its text: ``e``, ``r``, ``R``, ``w``
    and ``W``, an ``s`` command's ``e`` flag reported as ``e`` and its ``w`` flag as ``w``.

    Read as GNU sed 4 reads a script: a label ends at ``;`` or a newline, text for ``a``,
    ``i`` and ``c`` and a file name run to the end of the line, and a ``/`` inside a
    bracket expression does not end a regex.

    Raises:
        ValueError: A script GNU sed refuses, or one this reader cannot follow.
    """
    return frozenset(_SedReader(script).read())


class _SedReader:
    def __init__(self, text: str) -> None:
        self.text = text
        self.pos = 0
        self.found: set[str] = set()

    def read(self) -> set[str]:
        while True:
            self._skip(" \t\n;")
            if self.pos >= len(self.text):
                return self.found
            char = self.text[self.pos]
            if char == "#":
                self._to_line_end()
            elif char == "}":
                self.pos += 1
                self._end()
            else:
                self._addresses()
                self._command(self._take())

    def _peek(self) -> str:
        return self.text[self.pos] if self.pos < len(self.text) else ""

    def _take(self) -> str:
        char = self._peek()
        if not char:
            raise ValueError("the script ends where a command was expected")
        self.pos += 1
        return char

    def _skip(self, chars: str) -> None:
        while self.pos < len(self.text) and self.text[self.pos] in chars:
            self.pos += 1

    def _digits(self) -> bool:
        start = self.pos
        while self._peek().isdigit():
            self.pos += 1
        return self.pos > start

    def _to_line_end(self) -> None:
        end = self.text.find("\n", self.pos)
        self.pos = len(self.text) if end == -1 else end + 1

    def _end(self) -> None:
        """A command's end: a separator, a ``}``, a comment or the end of the script."""
        self._skip(" \t")
        if self._peek() not in ("", ";", "\n", "}", "#"):
            raise ValueError("extra characters after a command")

    def _addresses(self) -> None:
        if self._address(second=False):
            self._skip(" \t")
            if self._peek() == ",":
                self.pos += 1
                self._skip(" \t")
                if not self._address(second=True):
                    raise ValueError("a range with no second address")
        self._skip(" \t")
        while self._peek() == "!":
            self.pos += 1
            self._skip(" \t")

    def _address(self, *, second: bool) -> bool:
        char = self._peek()
        if char.isdigit():
            self._digits()
            if self._peek() == "~":
                self.pos += 1
                self._digits()
            return True
        if char == "$":
            self.pos += 1
            return True
        if second and char and char in "+~":
            self.pos += 1
            if not self._digits():
                raise ValueError("an address offset with no number")
            return True
        if char and char in "/\\":
            self.pos += 1
            delimiter = self._take() if char == "\\" else "/"
            if delimiter in "\n\\":
                raise ValueError("an address regex with no delimiter")
            self._delimited(delimiter, regex=True)
            while self._peek() in ("I", "M"):
                self.pos += 1
            return True
        return False

    def _delimited(self, delimiter: str, *, regex: bool) -> None:
        """Move past one part of an address or an ``s`` / ``y`` command, up to its closing
        ``delimiter``: a backslash escapes the next character, and in a regex a bracket
        expression is read whole."""
        while True:
            char = self._take()
            if char == delimiter:
                return
            if char == "\\":
                self._take()
            elif char == "\n":
                raise ValueError("a newline inside a regex or replacement")
            elif char == "[" and regex:
                self._bracket()

    def _bracket(self) -> None:
        if self._peek() == "^":
            self.pos += 1
        if self._peek() == "]":
            self.pos += 1
        while True:
            char = self._take()
            if char == "]":
                return
            if char == "\n":
                raise ValueError("a newline inside a bracket expression")
            if char == "[" and self._peek() in (":", ".", "="):
                close = self.text.find(self._peek() + "]", self.pos + 1)
                if close == -1:
                    raise ValueError("an unclosed class in a bracket expression")
                self.pos = close + 2

    def _command(self, command: str) -> None:
        if command == "{":
            return
        if command in _SED_PLAIN:
            self._end()
        elif command in _SED_NUMBER:
            self._skip(" \t")
            self._digits()
            self._end()
        elif command in _SED_TEXT:
            self._text()
        elif command in _SED_LABEL:
            while self._peek() not in ("", ";", "\n"):
                self.pos += 1
        elif command in _SED_FILE or command == "e":
            self.found.add(command)
            self._to_line_end()
        elif command == "s":
            self._substitute()
        elif command == "y":
            delimiter = self._take()
            if delimiter in "\n\\":
                raise ValueError("a y command with no delimiter")
            self._delimited(delimiter, regex=False)
            self._delimited(delimiter, regex=False)
            self._end()
        elif command == "#":
            self._to_line_end()
        else:
            raise ValueError(f"an unknown command {command!r}")

    def _text(self) -> None:
        """``a``, ``i`` or ``c`` text: to the end of the line, a backslash continuing it."""
        self._skip(" \t")
        while self.pos < len(self.text):
            char = self.text[self.pos]
            self.pos += 2 if char == "\\" else 1
            if char == "\n":
                return

    def _substitute(self) -> None:
        delimiter = self._take()
        if delimiter in "\n\\":
            raise ValueError("an s command with no delimiter")
        self._delimited(delimiter, regex=True)
        self._delimited(delimiter, regex=False)
        while True:
            char = self._peek()
            if char == "e":
                self.found.add("e")
            elif char == "w":
                self.found.add("w")
                self._to_line_end()
                return
            elif not char or char not in _SED_S_FLAGS:
                break
            self.pos += 1
        self._end()


# ------------------------------------------------------------------------------------ awk


@dataclass(frozen=True)
class AwkEffects:
    """What an awk program does outside its input and output streams.

    Attributes:
        runs: What runs a command or loads code: ``system()``, ``|`` (a pipe to or from
            a command, gawk's ``|&`` included) or ``@`` (gawk's ``@load``, ``@include``
            or a call by name); None when nothing does.
        writes: The files ``print`` / ``printf`` redirect to (``>``, ``>>``) as string
            literals.
        unplaced: Whether a redirection names its file by an expression (``print >
            $1".txt"``), which is not known until awk runs.
    """

    runs: str | None
    writes: tuple[str, ...]
    unplaced: bool


#: Words after which a ``/`` starts a regex rather than dividing.
_AWK_BEFORE_EXPRESSION = frozenset(
    {"print", "printf", "return", "in", "if", "while", "for", "do", "else", "case"}
    | {"getline", "delete", "exit", "BEGIN", "END", "BEGINFILE", "ENDFILE"}
)


def awk_effects(program: str) -> AwkEffects:
    """Read an awk program (POSIX, gawk, mawk or BWK awk) for what it runs and writes.

    A ``>`` is a redirection inside a ``print`` or ``printf`` statement outside
    parentheses, as awk's grammar has it; elsewhere it compares.

    Raises:
        ValueError: An unterminated string or regex.
    """
    return _AwkReader(program).read()


class _AwkReader:
    def __init__(self, text: str) -> None:
        self.text = text
        self.pos = 0
        self.operand = False  # whether the last token ends an operand (so `/` divides)
        self.printing = False  # inside a print or printf statement
        self.depth = 0  # parentheses open inside it
        self.runs: str | None = None
        self.writes: list[str] = []
        self.unplaced = False

    def read(self) -> AwkEffects:
        while self.pos < len(self.text):
            self._token()
        return AwkEffects(self.runs, tuple(self.writes), self.unplaced)

    def _token(self) -> None:
        text, char = self.text, self.text[self.pos]
        nxt = text[self.pos + 1] if self.pos + 1 < len(text) else ""
        if char in " \t\r" or (char == "\\" and nxt and nxt in "\r\n"):
            self.pos += 1 if char != "\\" else 2
        elif char == "#":
            end = text.find("\n", self.pos)
            self.pos = len(text) if end == -1 else end
        elif char == '"':
            self.pos = _awk_string_end(text, self.pos)
            self.operand = True
        elif char == "/" and not self.operand:
            self.pos = _awk_regex_end(text, self.pos)
            self.operand = True
        elif char.isalpha() or char == "_":
            self._word()
        elif char.isdigit() or (char == "." and nxt.isdigit()):
            while self.pos < len(text) and (text[self.pos].isalnum() or text[self.pos] == "."):
                self.pos += 1
            self.operand = True
        else:
            self._operator(char, nxt)

    def _word(self) -> None:
        start = self.pos
        while self.pos < len(self.text) and (
            self.text[self.pos].isalnum() or self.text[self.pos] == "_"
        ):
            self.pos += 1
        word = self.text[start : self.pos]
        if word == "system":
            self.runs = self.runs or "system()"
        if word in ("print", "printf"):
            self.printing, self.depth = True, 0
        self.operand = word not in _AWK_BEFORE_EXPRESSION

    def _operator(self, char: str, nxt: str) -> None:
        self.pos += 1
        if char == "@":
            self.runs = self.runs or "@"
        elif char == "|":
            if nxt == "|":
                self.pos += 1
            else:
                self.runs = self.runs or "|"
        elif char == "(":
            self.depth += 1
        elif char == ")":
            self.depth -= 1
        elif char in "\n;{}":
            self.printing = False
        elif char == ">" and nxt != "=" and self.printing and self.depth <= 0:
            if nxt == ">":
                self.pos += 1
            self._redirect()
            return
        if char in "+-" and nxt == char:
            self.pos += 1  # ++ / --: the operand state is unchanged
            return
        self.operand = char in ")]"

    def _redirect(self) -> None:
        """The target after ``print >``: a string literal ending the statement is a file
        the policy can judge; anything else is not known until awk runs."""
        while self.pos < len(self.text) and self.text[self.pos] in " \t":
            self.pos += 1
        if self.pos < len(self.text) and self.text[self.pos] == '"':
            end = _awk_string_end(self.text, self.pos)
            literal = self.text[self.pos + 1 : end - 1]
            rest = self.text[end:].lstrip(" \t")
            if "\\" not in literal and (not rest or rest[0] in ";}\n#"):
                self.writes.append(literal)
                self.pos, self.operand = end, True
                return
        self.unplaced = True
        self.operand = False


def _awk_string_end(text: str, start: int) -> int:
    index = start + 1
    while index < len(text):
        char = text[index]
        if char == "\\":
            index += 2
            continue
        if char == '"':
            return index + 1
        if char == "\n":
            break
        index += 1
    raise ValueError("an unterminated string")


def _awk_regex_end(text: str, start: int) -> int:
    index, bracket = start + 1, False
    while index < len(text):
        char = text[index]
        if char == "\\":
            index += 2
            continue
        if char == "\n":
            break
        if char == "[":
            bracket = True
        elif char == "]":
            bracket = False
        elif char == "/" and not bracket:
            return index + 1
        index += 1
    raise ValueError("an unterminated regex")


# -------------------------------------------------------------------- tar substitutions


def substitution_replacements(text: str, *, leading_s: bool) -> list[str]:
    """The replacement part of each substitution in ``text``, escapes undone.

    GNU tar's ``--transform`` takes ``s/regex/replacement/flags`` expressions separated by
    ``;`` (``leading_s``); bsdtar's ``-s`` takes ``/regex/replacement/flags``. Any
    character may be the delimiter. GNU tar's case escapes (``\\L``, ``\\l``, ``\\U``,
    ``\\u``, ``\\E``) change the case of what follows and put no text in.

    Raises:
        ValueError: Text that is not such a substitution.
    """
    out: list[str] = []
    pos = 0
    while True:
        while pos < len(text) and text[pos] in " \t;":
            pos += 1
        if pos >= len(text):
            if not out:
                raise ValueError("no substitution")
            return out
        if leading_s:
            if text[pos] != "s":
                raise ValueError("a transform expression that is not s///")
            pos += 1
        if pos >= len(text) or text[pos] in "\\\n":
            raise ValueError("a substitution with no delimiter")
        delimiter = text[pos]
        _, pos = _substitution_part(text, pos + 1, delimiter)
        replacement, pos = _substitution_part(text, pos, delimiter, case_escapes=leading_s)
        out.append(replacement)
        while pos < len(text) and text[pos].isalnum():
            pos += 1  # flags
        if not leading_s and pos < len(text):
            raise ValueError("text after a bsdtar substitution")


def _substitution_part(
    text: str, pos: int, delimiter: str, *, case_escapes: bool = False
) -> tuple[str, int]:
    """One part of a substitution up to ``delimiter``, with ``\\X`` read as ``X`` (bar a
    back-reference digit, and with ``case_escapes`` GNU's case escapes, which give no
    text), and the position after the delimiter."""
    part: list[str] = []
    while pos < len(text):
        char = text[pos]
        if char == delimiter:
            return "".join(part), pos + 1
        if char == "\\" and pos + 1 < len(text):
            escaped = text[pos + 1]
            if not (case_escapes and escaped in "LlUuE"):
                part.append("\\" + escaped if escaped.isdigit() else escaped)
            pos += 2
            continue
        part.append(char)
        pos += 1
    raise ValueError("an unterminated substitution")

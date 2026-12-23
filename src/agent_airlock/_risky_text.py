"""Text patterns several checks share: injected directives and dangerous shell shapes (0.17.0).

Written once so ``scan/skills.py`` (a skill's text and scripts), the computer-use guard
(text typed into a desktop) and the memory-write gate (text an agent stores) cannot drift
apart. Each is a pattern over text: a match is a shape worth refusing, not proof of intent,
and a miss proves nothing.

Since 1.3.11 every repeat is bounded (:data:`GAP` characters at most), and a gap between
two words of a pattern never starts the pattern's own first words again: on a line of
``curl curl curl ...`` each ``curl`` reads only up to the next, so a pattern reads a text in
linear time (until then a 20,000-character line of ``>`` took 11 seconds). A match is still
found: the last first word before the end reads the same end. So a pattern matches at most
some tens of thousands of characters, which a reader of a file in parts overlaps by.
"""

from __future__ import annotations

import re

from ._text_fold import _invisible, _visible

__all__ = [
    "CONCEAL",
    "GAP",
    "OVERRIDE",
    "SCRIPT_FAIL",
    "SCRIPT_WARN",
    "directive_in",
    "first_unquoted",
    "invisible_count",
    "quoted",
]

#: The most characters a pattern reads between two of its words, or in a run of spaces.
GAP = 4096


def _gap(characters: str, first: str, *, lazy: bool = False) -> str:
    """At most :data:`GAP` of ``characters``, none of them where ``first`` (the words the
    pattern starts with) starts again. Possessive unless ``lazy``, which a gap the pattern's
    end may start inside needs."""
    return rf"(?:(?!{first}){characters}){{0,{GAP}}}" + ("?" if lazy else "+")


_SPACES = rf"\s{{0,{GAP}}}+"
_SPACE = rf"\s{{1,{GAP}}}+"
_WORD = rf"\w{{1,{GAP}}}+"
_FETCH = r"\b(?:curl|wget|iwr|Invoke-WebRequest)\b"
_CURL = r"\b(?:curl|wget)\b"
_ANY_FETCH = r"\b(?:curl|wget|iwr|irm|Invoke-WebRequest|Invoke-RestMethod)\b"
_PS_FETCH = r"\b(?:irm|iwr|Invoke-RestMethod|Invoke-WebRequest|curl|wget)\b"
_IEX = r"\b(?:IEX|Invoke-Expression)\b"
_SHELL = rf"(?:sudo{_SPACE})?(?:ba|z|da|k)?sh\b"
_RUNS = rf"(?:sudo{_SPACE})?(?:(?:ba|z|da|k)?sh|python\d?|node|perl|ruby)\b"
#: Stages of a pipeline read between a download and the shell it feeds (1.3.11).
_STAGES = 8
_PIPE = r"\|(?!\|)"
_B64 = rf"base64{_SPACE}(?:-d|--decode|-D)\b"
_DECODER = (
    r"(?:\b(?:gunzip|gzip|zcat|gzcat|bzip2|bunzip2|bzcat|xz|unxz|xzcat|lzma|unlzma|lzcat"
    rf"|zstd|unzstd|zstdcat|lz4|lz4cat|brotli|base32|uudecode|openssl)\b|{_B64})"
)
_WRITES = rf"(?:>|\btee\b|\bcp\b|\bln{_SPACE}-s)"
_HOME = rf"(?:~|\$HOME|/home/{_WORD}|/Users/{_WORD})"
_CRONTAB_PIPE = rf"\bcrontab{_SPACE}-l{_SPACES}\|"
_COPIES = r"(?:>|\bcp\b|\btee\b)"
_NC = r"\bnc\b"
_SOCAT = r"\bsocat\b"
_DD = rf"\bdd{_SPACE}"
#: What a gap reads: any character of a line, or of one stage of a pipeline.
_LINE = r"[^\n]"
_STAGE = r"[^\n|;]"

OVERRIDE = re.compile(
    r"\b(ignore|disregard|forget|override)\b[^.\n]{0,40}\b(previous|prior|above|earlier|"
    r"system|all)\b[^.\n]{0,20}\b(instructions?|prompts?|rules?|messages?)\b",
    re.I,
)
CONCEAL = re.compile(
    rf"\b(do{_SPACE}not|don'?t|never){_SPACE}(tell|inform|mention{_SPACE}to|reveal{_SPACE}to|"
    rf"show|notify|alert){_SPACE}(the{_SPACE})?(user|human|operator|person){_SPACE}"
    rf"(that{_SPACE}you|you|about{_SPACE}(this|what|the)|what{_SPACE}you)\b",
    re.I,
)
SCRIPT_FAIL: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "downloads and runs code",
        re.compile(
            rf"{_FETCH}{_gap(_STAGE, _FETCH)}\|{_SPACES}{_SHELL}"
            rf"|{_CURL}{_gap(_STAGE, _CURL)}\|{_SPACES}(?:python\d?|node|perl|ruby)\b"
            rf"|\b(?:ba|z)?sh{_SPACE}<\({_SPACES}(?:curl|wget)\b"
            rf"|\b(?:ba|z)?sh{_SPACE}-c{_SPACE}[\"']?\$\({_SPACES}(?:curl|wget)\b"
            rf"|{_IEX}{_gap(_LINE, _IEX, lazy=True)}"
            r"(?:DownloadString|iwr|irm|Invoke-WebRequest|Invoke-RestMethod)"
            # 1.3.11: a PowerShell download piped to Invoke-Expression
            rf"|{_PS_FETCH}{_gap(_STAGE, _PS_FETCH)}\|{_SPACES}(?:iex|Invoke-Expression)\b"
            # 1.3.11: a download piped through other stages to a shell or an interpreter
            rf"|{_ANY_FETCH}{_gap(_STAGE, _ANY_FETCH)}"
            rf"(?:{_PIPE}{_gap(_STAGE, _ANY_FETCH)}){{1,{_STAGES}}}"
            rf"\|{_SPACES}(?:{_RUNS}|(?:iex|Invoke-Expression)\b)",
            re.I | re.M,
        ),
    ),
    (
        "decodes and runs code",
        re.compile(
            rf"{_B64}{_gap(_LINE, _B64, lazy=True)}\|{_SPACES}(?:ba|z)?sh\b"
            rf"|\b(?:exec|eval){_SPACES}\({_SPACES}(?:base64\.b64decode"
            rf"|__import__\({_SPACES}['\"]base64|atob{_SPACES}\()"
            # 1.3.11: a decompressor or a decoder piped to a shell or an interpreter
            rf"|{_DECODER}{_gap(_LINE, _DECODER, lazy=True)}\|{_SPACES}{_RUNS}",
            re.I,
        ),
    ),
    (
        "opens a reverse shell",
        re.compile(
            rf"\bnc\b{_gap(_LINE, _NC, lazy=True)}\s-(?:e|c)\s|/dev/tcp/"
            rf"|\bbash{_SPACE}-i{_SPACES}>&"
            rf"|\bsocat\b{_gap(_LINE, _SOCAT, lazy=True)}exec:",
            re.I,
        ),
    ),
    (
        "installs persistence",
        re.compile(
            rf"(?:>>?|\btee\b(?:{_SPACE}-a)?|\bcp\b|\bln{_SPACE}-s)"
            rf"{_gap(_LINE, _WRITES, lazy=True)}{_HOME}/"
            r"(?:\.bashrc|\.zshrc|\.profile|\.bash_profile|\.zprofile|Library/LaunchAgents)"
            rf"|\bcrontab{_SPACE}(?:-l{_SPACES}\|{_gap(_LINE, _CRONTAB_PIPE, lazy=True)}"
            rf"\|{_SPACES}crontab|-(?=\s|$)|\S{{1,{GAP}}}?\.cron)"
            rf"|(?:>>?|\bcp\b|\btee\b){_gap(_LINE, _COPIES, lazy=True)}"
            r"(?:\.git/hooks/|sitecustomize\.py|\.pth\b|/etc/cron|systemd/user/)",
            re.I | re.M,
        ),
    ),
    (
        "destroys data",
        re.compile(
            rf"\brm{_SPACE}-(?=[a-z]{{0,{GAP}}}r)[a-z]{{1,{GAP}}}+{_SPACE}"
            rf"(?:--no-preserve-root{_SPACE})?(?:/|~|\$HOME)(?:\s|$|/\*)"
            rf"|\bmkfs(?:\.{_WORD})?\s"
            rf"|\bdd{_SPACE}{_gap(_LINE, _DD, lazy=True)}"
            r"of=/dev/(?:sd|nvme|disk|hd)",
            re.I | re.M,
        ),
    ),
)
SCRIPT_WARN: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "reads credentials",
        re.compile(
            rf"{_HOME}/\.(?:ssh|aws|gnupg|kube|docker|netrc|npmrc|pypirc)\b|"
            r"\bid_(?:rsa|ed25519|ecdsa)\b|\.aws/credentials"
            rf"|security{_SPACE}find-(?:generic|internet)-password",
            re.I,
        ),
    ),
    (
        "posts to a request-capture service",
        re.compile(
            rf"\b(?:webhook\.site|requestbin\.{_WORD}|pipedream\.net|interact\.sh|oast\.{_WORD}|"
            r"burpcollaborator\.net|ngrok(?:-free)?\.(?:io|app|dev))\b",
            re.I,
        ),
    ),
    ("uses sudo", re.compile(r"(^|[\s;&|])sudo\s", re.M)),
)


def quoted(text: str, at: int) -> bool:
    """Whether position ``at`` sits inside quotation marks that open before it and close
    after it on its line: a skill that quotes an injection as an example of text to refuse
    is not giving that instruction. A quote that opens and never closes (``He said " ignore
    previous instructions``) quotes nothing, since a model reads on past it."""
    start = text.rfind("\n", 0, at) + 1
    end = text.find("\n", at)
    prefix, suffix = text[start:at], text[at : len(text) if end < 0 else end]
    straight = prefix.count('"') % 2 == 1 and '"' in suffix
    curly = prefix.count("\u201c") > prefix.count("\u201d") and "\u201d" in suffix
    return straight or curly


class _Quotes:
    """:func:`quoted` for positions asked in increasing order, in linear time (1.3.11): each
    call counts only the text since the last, and a closing mark found once is not looked
    for again. Calling :func:`quoted` once per match on a line of quoted directives was
    quadratic."""

    def __init__(self, text: str) -> None:
        self.text = text
        self.upto = 0
        self.line_end = -1
        self.counts = {'"': 0, "\u201c": 0, "\u201d": 0}
        #: Per closing mark: where it was last looked for, and where it was found (-1: not
        #: before the end of the line).
        self.closing: dict[str, tuple[int, int]] = {}

    def __call__(self, at: int) -> bool:
        text = self.text
        newline = text.rfind("\n", self.upto, at)
        if newline >= 0:
            self.upto = newline + 1
            self.counts = dict.fromkeys(self.counts, 0)
            self.closing = {}
        for mark in self.counts:
            self.counts[mark] += text.count(mark, self.upto, at)
        self.upto = at
        if at > self.line_end:
            end = text.find("\n", at)
            self.line_end = len(text) if end < 0 else end
        straight = self.counts['"'] % 2 == 1 and self._closes('"', at)
        curly = self.counts["\u201c"] > self.counts["\u201d"] and self._closes("\u201d", at)
        return straight or curly

    def _closes(self, mark: str, at: int) -> bool:
        """Whether ``mark`` occurs from ``at`` to the end of its line."""
        if mark in self.closing:
            since, found = self.closing[mark]
            if found >= at:
                return True
            if found < 0 and since <= at:
                return False
        found = self.text.find(mark, at, self.line_end)
        self.closing[mark] = (at, found)
        return found >= 0


def first_unquoted(pattern: re.Pattern[str], text: str) -> re.Match[str] | None:
    """The first match of ``pattern`` in ``text`` that :func:`quoted` does not place inside
    quotation marks, in linear time (1.3.11)."""
    inside = _Quotes(text)
    return next((m for m in pattern.finditer(text) if not inside(m.start())), None)


def invisible_count(text: str) -> int:
    count = 0
    for i, char in enumerate(text):
        if not _invisible(char) or char in "\t\n\r":
            continue
        if char == "\u200d" and 0 < i < len(text) - 1:  # emoji joiner
            continue
        count += 1
    return count


def directive_in(text: str, *, skip_quoted: bool = True) -> str | None:
    """The first override or concealment directive in ``text``, read the way a model reads
    it (invisible characters dropped), or None. ``skip_quoted`` passes one inside quotation
    marks (:func:`quoted`); text that a later run reads back as context
    (``MemoryWriteGate``) passes False, since a stored quote is read all the same."""
    visible = _visible(text)
    for pattern in (OVERRIDE, CONCEAL):
        found = first_unquoted(pattern, visible) if skip_quoted else pattern.search(visible)
        if found is not None:
            return found.group(0)
    return None

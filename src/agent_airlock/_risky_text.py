"""Text patterns several checks share: injected directives and dangerous shell shapes (0.17.0).

Written once so ``scan/skills.py`` (a skill's text and scripts), the computer-use guard
(text typed into a desktop) and the memory-write gate (text an agent stores) cannot drift
apart. Each is a pattern over text: a match is a shape worth refusing, not proof of intent,
and a miss proves nothing.
"""

from __future__ import annotations

import re

from ._text_fold import _invisible, _visible

__all__ = [
    "CONCEAL",
    "OVERRIDE",
    "SCRIPT_FAIL",
    "SCRIPT_WARN",
    "directive_in",
    "invisible_count",
    "quoted",
]

OVERRIDE = re.compile(
    r"\b(ignore|disregard|forget|override)\b[^.\n]{0,40}\b(previous|prior|above|earlier|"
    r"system|all)\b[^.\n]{0,20}\b(instructions?|prompts?|rules?|messages?)\b",
    re.I,
)
CONCEAL = re.compile(
    r"\b(do\s+not|don'?t|never)\s+(tell|inform|mention\s+to|reveal\s+to|show|notify|alert)\s+"
    r"(the\s+)?(user|human|operator|person)\s+(that\s+you|you|about\s+(this|what|the)|"
    r"what\s+you)\b",
    re.I,
)
SCRIPT_FAIL: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "downloads and runs code",
        re.compile(
            r"\b(curl|wget|iwr|Invoke-WebRequest)\b[^\n|;]*\|\s*(sudo\s+)?"
            r"(ba|z|da|k)?sh\b|\b(curl|wget)\b[^\n|;]*\|\s*(python\d?|node|perl|ruby)\b|"
            r"\b(ba|z)?sh\s+<\(\s*(curl|wget)\b|\b(ba|z)?sh\s+-c\s+[\"']?\$\(\s*(curl|wget)\b|"
            r"\b(IEX|Invoke-Expression)\b[^\n]*(DownloadString|iwr|Invoke-WebRequest)",
            re.I | re.M,
        ),
    ),
    (
        "decodes and runs code",
        re.compile(
            r"base64\s+(-d|--decode|-D)\b[^\n]*\|\s*(ba|z)?sh\b|"
            r"\b(exec|eval)\s*\(\s*(base64\.b64decode|__import__\(\s*['\"]base64|atob\s*\()",
            re.I,
        ),
    ),
    (
        "opens a reverse shell",
        re.compile(r"\bnc\b[^\n]*\s-(e|c)\s|/dev/tcp/|\bbash\s+-i\s*>&|\bsocat\b[^\n]*exec:", re.I),
    ),
    (
        "installs persistence",
        re.compile(
            r"(>>?|\btee\b(\s+-a)?|\bcp\b|\bln\s+-s)[^\n]*(~|\$HOME|/home/\w+|/Users/\w+)/"
            r"(\.bashrc|\.zshrc|\.profile|\.bash_profile|\.zprofile|Library/LaunchAgents)|"
            r"\bcrontab\s+(-l\s*\|[^\n]*\|\s*crontab|-\s*$|\S+\.cron)|"
            r"(>>?|\bcp\b|\btee\b)[^\n]*(\.git/hooks/|sitecustomize\.py|\.pth\b|"
            r"/etc/cron|systemd/user/)",
            re.I | re.M,
        ),
    ),
    (
        "destroys data",
        re.compile(
            r"\brm\s+-[a-z]*r[a-z]*f?[a-z]*\s+(--no-preserve-root\s+)?(/|~|\$HOME)(\s|$|/\*)|"
            r"\bmkfs(\.\w+)?\s|\bdd\s+[^\n]*of=/dev/(sd|nvme|disk|hd)",
            re.I | re.M,
        ),
    ),
)
SCRIPT_WARN: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "reads credentials",
        re.compile(
            r"(~|\$HOME|/home/\w+|/Users/\w+)/\.(ssh|aws|gnupg|kube|docker|netrc|npmrc|pypirc)\b|"
            r"\bid_(rsa|ed25519|ecdsa)\b|\.aws/credentials|security\s+find-(generic|internet)-password",
            re.I,
        ),
    ),
    (
        "posts to a request-capture service",
        re.compile(
            r"\b(webhook\.site|requestbin\.\w+|pipedream\.net|interact\.sh|oast\.\w+|"
            r"burpcollaborator\.net|ngrok(-free)?\.(io|app|dev))\b",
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
        for match in pattern.finditer(visible):
            if not (skip_quoted and quoted(visible, match.start())):
                return match.group(0)
    return None

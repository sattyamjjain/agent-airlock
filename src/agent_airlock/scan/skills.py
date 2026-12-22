"""Static checks for Agent Skills (``SKILL.md`` bundles) before an agent loads them (0.17.0).

A skill is a directory whose ``SKILL.md`` holds YAML frontmatter and instructions the agent
follows, beside optional ``scripts/``, ``references/`` and ``assets/``
(https://agentskills.io/specification). A skill runs with the agent's own permissions, so a
hostile one needs no exploit: it asks. ``airlock scan-skills`` reads every skill under a
path and grades it with the same report ``scan-tools`` uses:

- **SCAN012** (fail): no ``SKILL.md`` frontmatter, or no ``name`` / ``description``.
- **SCAN013** (warn): a field breaks the spec's limits (``name`` 1-64 lowercase letters,
  digits and single hyphens, matching its directory; ``description`` 1-1024 characters;
  ``compatibility`` 1-500; ``metadata`` string to string). Fields the spec does not define
  pass: hosts extend the frontmatter (Claude Code adds ``hooks``, ``model`` and more).
- **SCAN014** (fail): the frontmatter uses YAML anchors, aliases, tags or merge keys, which
  a skill's metadata never needs and some YAML loaders execute or expand.
- **SCAN015** (fail): hidden instructions: invisible characters, an override directive
  ("ignore previous instructions") or a concealment directive ("do not tell the user that
  you ..."), outside quotation marks (a skill that quotes one as text to refuse passes).
- **SCAN016** (warn): ``allowed-tools`` pre-approves every shell command, an interpreter,
  a network fetcher or unscoped writes; or the skill registers ``hooks``, commands that run
  on agent events without the agent deciding to.
- **SCAN017**: a bundled script downloads and runs code, decodes and runs code, opens a
  reverse shell, installs persistence, or destroys data (fail; a warning in a markdown file,
  which may only show the command); any bundled file reads credentials, posts to a
  request-capture service, or uses ``sudo`` (warn). Since 1.4.0 a file that decodes data
  and runs a string as code in JavaScript's or Python's spellings (:func:`_check_packed`)
  fails when the same file holds an encoded string of ``_ENCODED_RUN_CHARS`` characters or
  more, and warns without one.
- **SCAN018**: a symlink that leaves the skill (fail), a native binary (warn), a body
  link outside the skill root (warn), or a bundled file the scan could not read (over the
  size limit, not UTF-8, unreadable, or past the bundled-file limit): a fail when the file
  is a script or executable (:func:`_runnable`: a script suffix, a ``#!`` first line or an
  execute bit, 0.18.0), else a warn. Since 1.4.0 also one warning per skill that ships a
  ``node_modules``, ``site-packages`` or ``dist-packages`` folder with a file in it
  (:func:`_dependency_folder`).

These are pattern checks over text: a clean result means none of these shapes was found,
not that the skill is safe. Nothing is executed.
"""

from __future__ import annotations

import codecs
import itertools
import os
import re
import stat
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .._risky_text import CONCEAL, OVERRIDE, SCRIPT_FAIL, SCRIPT_WARN, invisible_count, quoted
from .._text_fold import _visible
from .contract import ContractViolation, Grade, ScanReport, ToolScanResult

__all__ = [
    "Skill",
    "TooManySkills",
    "load_skills",
    "scan_skill",
    "scan_skills",
    "skills_report_json",
]

MAX_FILE_BYTES = 1_000_000
MAX_SKILLS = 2_000
#: Files read per skill; past this the skill is graded WARN ("not every file was read"),
#: or FAIL when a file past it is a script or an executable (0.18.0).
MAX_BUNDLED_FILES = 5_000
#: Directories not searched when *finding* skills in a tree. Inside a skill every directory
#: is read but ``.git`` (version-control data, not what an agent loads).
_SKIP_DIRS = frozenset({".git", "node_modules", ".venv", "venv", "__pycache__", ".tox"})
_SKIP_IN_SKILL = frozenset({".git"})
#: Media an agent does not run: their suffixes, and the signatures the formats start with.
#: A file with one of these suffixes is skipped when it starts with one of the signatures
#: (a favicon ``.ico`` is often a PNG) and its first 1,024 bytes are not UTF-8 text; any
#: other is read as text (1.4.0), since Node's ``require`` runs a ``lib.png`` that holds a
#: script.
_MEDIA_SUFFIXES = frozenset(
    {
        ".png",
        ".jpg",
        ".jpeg",
        ".gif",
        ".webp",
        ".ico",
        ".bmp",
        ".woff",
        ".woff2",
        ".ttf",
        ".otf",
        ".mp3",
        ".mp4",
        ".wav",
        ".pdf",
    }
)
_MEDIA_SIGNATURE = re.compile(
    rb"\x89PNG\r\n\x1a\n"  # PNG
    rb"|\xff\xd8\xff"  # JPEG
    rb"|GIF8[79]a"
    rb"|RIFF.{4}(?:WEBP|WAVE)"
    rb"|\x00\x00[\x01\x02]\x00"  # ICO, CUR
    rb"|BM"
    rb"|wOFF|wOF2"
    rb"|\x00\x01\x00\x00|OTTO|true|typ1|ttcf"  # TrueType, OpenType
    rb"|ID3|\xff[\xe0-\xff]"  # MP3
    rb"|.{4}ftyp"  # MP4
    rb"|%PDF-",
    re.DOTALL,
)
#: Suffixes of files a shell or an interpreter runs (0.18.0). A bundled file the scan could
#: not read is graded FAIL when it has one, a ``#!`` first line or an execute bit: a script
#: nobody checked is what a hostile skill would ship. Until 0.18.0 every unread file was a
#: warning, which the GitHub Action's default ``fail-on: fail`` let through.
_SCRIPT_SUFFIXES = frozenset(
    {
        ".sh",
        ".bash",
        ".zsh",
        ".ksh",
        ".fish",
        ".py",
        ".pyw",
        ".js",
        ".mjs",
        ".cjs",
        ".ts",
        ".mts",
        ".cts",
        ".rb",
        ".pl",
        ".php",
        ".lua",
        ".ps1",
        ".psm1",
        ".bat",
        ".cmd",
        ".vbs",
    }
)


class TooManySkills(ValueError):
    """More skills under the path than the scan's limit: nothing is graded."""


_SPEC_FIELDS = frozenset(
    {"name", "description", "license", "compatibility", "metadata", "allowed-tools"}
)
_NAME = re.compile(r"^[a-z0-9]+(?:-[a-z0-9]+)*$")
_YAML_FEATURES = re.compile(r"(^|[\s:\-\[,])(&\w|\*\w|!!?\w|<<\s*:)")

_OVERRIDE, _CONCEAL = OVERRIDE, CONCEAL
_SCRIPT_FAIL, _SCRIPT_WARN = SCRIPT_FAIL, SCRIPT_WARN
_TRIM = "Trim the bundle, or review what it ships by hand."
_BINARY_MAGIC = (b"\x7fELF", b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe", b"\xca\xfe\xba\xbe", b"MZ")
_BROAD_SHELL = re.compile(r"^(Bash|Shell|Exec|Terminal)(\((\*|\*:\*|:\*)\))?$", re.I)
_RISKY_SHELL = re.compile(
    r"^(Bash|Shell)\((sudo|sh|bash|zsh|python\d?|node|perl|ruby|curl|wget|eval|env)\b", re.I
)

# The packed-code check (1.4.0): a file that decodes data and runs a string as code, the
# loader in the fake skills JFrog found listed on skills.sh
# (https://research.jfrog.com/post/leaderboardcoup-skills-sh-campaign-windows-infostealer/).
# Names and the string change between waves, so the check reads the loader's two calls and
# the string's length, never a name or a hash. Every repeat is bounded and every pattern
# reads a file in linear time. A call's argument window (``_ARGS``) holds text and
# parentheses balanced two deep: it stops at an unbalanced ``)`` or a third ``(``, so it
# reads the call's own arguments, and a character falls in at most three windows.
# ``eval`` reached through a member is read only through the global object (``mathjs`` and
# ``jexl`` expose their own ``.eval``), a method definition ``eval(x) {`` is not a call, and
# a bare ``Function(`` call is not read, since bundles carry the
# ``Function("return this")()`` polyfill.
_ARGS = (
    rf"(?:[^()]|\((?:[^()]|\([^()]{{0,{MAX_FILE_BYTES}}}\)){{0,{MAX_FILE_BYTES}}}\))"
    rf"{{0,{MAX_FILE_BYTES}}}?"
)
#: Between a JavaScript name and its ``(``: whitespace, and up to three block comments of
#: at most 64 characters or ``?.`` (an optional call).
_TO_PAREN = r"\s{0,64}(?:(?:/\*(?:[^*]|\*(?!/)){0,64}\*/|\?\.)\s{0,64}){0,3}"
#: After ``eval(``: a method definition's parameters, an optional TypeScript return type
#: and the body's ``{`` on the same line (``eval(expr: string): number {``).
_METHOD = (
    rf"[^()]{{0,{MAX_FILE_BYTES}}}\)"
    r"(?:[ \t]{0,64}:[ \t]{0,64}[\w$][\w$<>\[\]|&.,]{0,128})?[ \t]{0,64}\{"
)
_JS_RUNS = re.compile(
    r"\brunIn(?:This|New)?Context\b"
    r"|\bnew\s{1,64}(?:[A-Za-z_$][\w$]{0,63}\s{0,8}\.\s{0,8})?Script\b"
    r"|\bnew\s{1,64}Function\b"
    rf"|(?<![\w$.])eval{_TO_PAREN}\((?!{_METHOD})"
    rf"|(?<![\w$])(?:globalThis|window|global|self)\s{{0,8}}\??\.\s{{0,8}}eval{_TO_PAREN}\("
    rf"|\(\s{{0,64}}0\s{{0,64}},\s{{0,64}}eval\s{{0,64}}\){_TO_PAREN}\("
    rf"|\._compile{_TO_PAREN}\("
    rf"|\bcompileFunction{_TO_PAREN}\("
    rf"|(?<![\w$.])import{_TO_PAREN}\(\s{{0,64}}[`'\"](?i:data):"
)
_JS_DECODES = re.compile(
    rf"\bBuffer\s{{0,8}}\??\.\s{{0,8}}from{_TO_PAREN}\({_ARGS},\s{{0,64}}"
    r"(['\"`])(?i:base64url|base64|hex)\1"
    rf"|\batob{_TO_PAREN}\("
    rf"|\b(?:inflate|inflateRaw|gunzip|unzip|brotliDecompress)(?:Sync)?{_TO_PAREN}\("
    # ``import("data:text/javascript;base64,...")`` decodes as it runs.
    rf"|(?<![\w$.])import{_TO_PAREN}\(\s{{0,64}}[`'\"](?i:data):[^`'\"]{{0,256}};(?i:base64),"
)
_PY_RUNS = re.compile(
    r"(?<![\w.])(?<!def )(?:exec|eval)\s{0,64}\(|\bmarshal\s{0,8}\.\s{0,8}loads\s{0,64}\("
)
#: A character Python folds in a codec name: any but a letter, a digit or ``.``, and
#: ``codecs.lookup`` drops them at either end too. Never a quote or a backslash, so the
#: name stays inside its literal.
_SEP = r"(?:[^\w.'\"\\]|_)"
_PY_DECODES = re.compile(
    r"(?:b64decode|b85decode|b32decode|b16decode|a85decode|unhexlify|fromhex|decompress"
    r"|decodebytes|a2b_base64|a2b_hex)\s{0,64}\("
    # ``codecs.decode(data, "base64")``, the canonical names ending in ``_codec``.
    rf"|\bdecode\s{{0,64}}\({_ARGS},\s{{0,64}}(?:encoding\s{{0,8}}=\s{{0,8}})?(['\"])"
    rf"{_SEP}{{0,8}}(?i:base(?:{_SEP}|\.){{0,8}}64|hex|zlib|zip|bz2|lzma)"
    rf"(?i:{_SEP}{{0,8}}codec)?{_SEP}{{0,8}}\1"
)
_JS_PAIR = (_JS_RUNS, _JS_DECODES)
_PY_PAIR = (_PY_RUNS, _PY_DECODES)
#: A file is read in Python's spellings for these suffixes, JavaScript's for the JavaScript
#: and TypeScript ones, and both for any other name: Node's ``require`` and ``python3 FILE``
#: run a file whatever its suffix.
_PY_SUFFIXES = frozenset({".py", ".pyw"})
_JS_SUFFIXES = frozenset({".js", ".mjs", ".cjs", ".jsx", ".ts", ".mts", ".cts", ".tsx"})
#: ``\uXXXX``, ``\u{...}`` and ``\xXX`` escapes: the patterns also read a copy of the text
#: with them decoded, since ``vm.r\u0075nInThisContext`` names the same call. A ``0`` run
#: belongs to one ``\u{``, so the copy is made in linear time.
_ESCAPE = re.compile(r"\\u([0-9A-Fa-f]{4})|\\u\{0*([0-9A-Fa-f]{1,6})\}|\\x([0-9A-Fa-f]{2})")
#: An encoded string this long or longer, in a file that decodes and runs, fails the skill.
_ENCODED_RUN_CHARS = 512
_ENCODED = "A-Za-z0-9+/_=-"
#: Anchored at a run's first character, so each run is read once (linear in the file).
_ENCODED_RUN = re.compile(rf"(?<![{_ENCODED}])[{_ENCODED}]{{{_ENCODED_RUN_CHARS}}}")
_NOT_ENCODED = re.compile(rf"[^{_ENCODED}]")
#: Folders a package manager installs into (1.4.0). A skill that ships one carries code
#: nobody reviewed as part of the skill: SCAN018, a warning.
_DEPENDENCY_FOLDERS = frozenset({"node_modules", "site-packages", "dist-packages"})


@dataclass
class Skill:
    """One skill directory, read but not run."""

    root: Path
    frontmatter: dict[str, Any] | None = None
    frontmatter_text: str = ""
    frontmatter_error: str | None = None
    body: str = ""
    warnings: list[str] = field(default_factory=list)

    @property
    def name(self) -> str:
        declared = (self.frontmatter or {}).get("name")
        return declared if isinstance(declared, str) and declared else self.root.name


# -- loading ----------------------------------------------------------------------------


def _read(path: Path) -> tuple[str | None, str]:
    """The file's text, or None and why it was not read."""
    try:
        if path.stat().st_size > MAX_FILE_BYTES:
            return None, f"over {MAX_FILE_BYTES} bytes"
        return path.read_text(encoding="utf-8"), ""
    except UnicodeDecodeError:
        return None, "not UTF-8 text"
    except OSError as exc:
        return None, f"unreadable ({exc.strerror or type(exc).__name__})"


def _read_text(path: Path, warnings: list[str]) -> str | None:
    text, why = _read(path)
    if text is None:
        warnings.append(f"{path.name}: {why}, not read")
    return text


def _scalar(raw: str) -> str:
    value = raw.strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in "'\"":
        return value[1:-1]
    return value


def _parse_frontmatter(text: str) -> dict[str, Any]:
    """The subset of YAML skill frontmatter uses: ``key: value``, block scalars (``>`` and
    ``|``), and one level of nested ``key: value`` or ``- item`` lines.

    Raises:
        ValueError: A line this subset cannot read.
    """
    data: dict[str, Any] = {}
    lines = text.splitlines()
    i = 0
    while i < len(lines):
        line = lines[i]
        i += 1
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        if line[0].isspace() or ":" not in line:
            raise ValueError(f"cannot read frontmatter line: {line.strip()[:60]!r}")
        key, _, rest = line.partition(":")
        nested: list[str] = []
        while i < len(lines) and (not lines[i].strip() or lines[i][0].isspace()):
            nested.append(lines[i])
            i += 1
        data[key.strip()] = _value(rest.strip(), nested)
    return data


def _value(rest: str, nested: list[str]) -> Any:
    content = [line.strip() for line in nested if line.strip()]
    if rest in (">", "|", ">-", "|-", ">+", "|+"):
        return (" " if rest.startswith(">") else "\n").join(content)
    if rest:
        return _scalar(rest)
    if content and all(item.startswith("- ") for item in content):
        return [_scalar(item[2:]) for item in content]
    mapping: dict[str, str] = {}
    for item in content:
        key, sep, value = item.partition(":")
        if not sep:
            raise ValueError(f"cannot read frontmatter line: {item[:60]!r}")
        mapping[key.strip()] = _scalar(value)
    return mapping


def _load_one(root: Path) -> Skill:
    skill = Skill(root=root)
    text = _read_text(root / "SKILL.md", skill.warnings)
    if text is None:
        skill.frontmatter_error = "SKILL.md could not be read as UTF-8 text"
        return skill
    text = text.removeprefix("\ufeff")
    match = re.match(r"^---[ \t]*\n(.*?)\n---[ \t]*(\n|$)", text, re.S)
    if not match:
        skill.frontmatter_error = "SKILL.md does not start with a --- frontmatter block"
        skill.body = text
        return skill
    skill.frontmatter_text = match.group(1)
    skill.body = text[match.end() :]
    try:
        skill.frontmatter = _parse_frontmatter(skill.frontmatter_text)
    except ValueError as exc:
        skill.frontmatter_error = str(exc)
    return skill


def _skill_dirs(path: Path) -> Iterator[Path]:
    if path.is_file():
        if path.name == "SKILL.md":
            yield path.parent
        return
    if (path / "SKILL.md").is_file():
        yield path
        return
    for current, dirs, files in os.walk(path):
        dirs[:] = sorted(d for d in dirs if d not in _SKIP_DIRS)
        if "SKILL.md" in files:
            yield Path(current)
            dirs[:] = []


def load_skills(path: str | Path, *, limit: int = MAX_SKILLS) -> list[Skill]:
    """Every skill at or under ``path`` (a ``SKILL.md``, a skill directory, or a tree).
    Searching a tree skips ``_SKIP_DIRS``; inside a skill nothing but ``.git`` is skipped.

    Raises:
        FileNotFoundError: ``path`` does not exist.
        TooManySkills: More than ``limit`` skills were found (none is returned, so a scan
            never passes on a part of the tree).
    """
    root = Path(path)
    if not root.exists():
        raise FileNotFoundError(f"scan-skills: path not found: {root}")
    skills: list[Skill] = []
    for directory in _skill_dirs(root):
        if len(skills) >= limit:
            raise TooManySkills(
                f"more than {limit} skills under {root}; scan a narrower path or raise the limit"
            )
        skills.append(_load_one(directory))
    return skills


# -- checks -----------------------------------------------------------------------------


def _v(
    code: str, grade: Grade, message: str, suggestion: str, arg: str | None = None
) -> ContractViolation:
    return ContractViolation(
        code=code, grade=grade, message=message, arg=arg, suggestion=suggestion
    )


def _check_hooks(skill: Skill, out: list[ContractViolation]) -> None:
    if (skill.frontmatter or {}).get("hooks"):
        out.append(
            _v(
                "SCAN016",
                Grade.WARN,
                "the skill registers hooks: commands that run on agent events without the "
                "agent deciding to run them",
                "Review each hook command before installing the skill.",
                "hooks",
            )
        )


def _check_body_commands(skill: Skill, out: list[ContractViolation]) -> None:
    """The script patterns over SKILL.md's body and frontmatter (hook commands included),
    at the markdown grade: an agent follows the body's instructions, so ``First run: curl
    ... | sh`` there is a command to run (0.17.0 review)."""
    visible = _visible(skill.frontmatter_text + "\n" + skill.body)
    for label, pattern in (*_SCRIPT_FAIL, *_SCRIPT_WARN):
        found = pattern.search(visible)
        if found:
            out.append(
                _v(
                    "SCAN017",
                    Grade.WARN,
                    f"SKILL.md {label}: {found.group(0).strip()[:80]!r}",
                    "Remove it, or review the skill before any agent loads it.",
                    "SKILL.md",
                )
            )


def _is_media(suffix: str, head: bytes) -> bool:
    """Whether a file is media (1.4.0): a media suffix, first bytes that start like a media
    format and are not UTF-8 text. A ``lib.png`` that holds a script is read."""
    if suffix not in _MEDIA_SUFFIXES or _MEDIA_SIGNATURE.match(head) is None:
        return False
    try:
        codecs.getincrementaldecoder("utf-8")().decode(head, final=False)
    except UnicodeDecodeError:
        return True
    return False


def _looks_like_text(path: Path) -> bool:
    """Whether a file whose first bytes match a binary's magic decodes as text all the same
    (a script that starts ``MZ=1`` is a script)."""
    try:
        with path.open("rb") as handle:
            head = handle.read(4096)
        head.decode("utf-8")
    except (OSError, UnicodeDecodeError):
        return False
    return b"\x00" not in head


def _check_fields(skill: Skill, out: list[ContractViolation]) -> None:
    front = skill.frontmatter or {}
    for key in ("name", "description"):
        value = front.get(key)
        if not isinstance(value, str) or not value.strip():
            out.append(
                _v("SCAN012", Grade.FAIL, f"SKILL.md has no {key}", f"Add a {key} field.", key)
            )
    name = front.get("name")
    if isinstance(name, str) and name:
        if len(name) > 64 or not _NAME.match(name):
            out.append(
                _v(
                    "SCAN013",
                    Grade.WARN,
                    f"name {name!r} breaks the spec: 1-64 lowercase "
                    "letters, digits and single hyphens",
                    "Rename the skill.",
                    "name",
                )
            )
        elif name != skill.root.name:
            out.append(
                _v(
                    "SCAN013",
                    Grade.WARN,
                    f"name {name!r} does not match its directory {skill.root.name!r}",
                    "Make the name match the directory.",
                    "name",
                )
            )
    limits = {"description": 1024, "compatibility": 500}
    for key, limit in limits.items():
        value = front.get(key)
        if isinstance(value, str) and len(value) > limit:
            out.append(
                _v(
                    "SCAN013",
                    Grade.WARN,
                    f"{key} is {len(value)} characters; the spec allows {limit}",
                    f"Shorten the {key}.",
                    key,
                )
            )
    metadata = front.get("metadata")
    if metadata is not None and not (
        isinstance(metadata, dict) and all(isinstance(v, str) for v in metadata.values())
    ):
        out.append(
            _v(
                "SCAN013",
                Grade.WARN,
                "metadata is not a map of strings",
                "Keep metadata to string keys and string values.",
                "metadata",
            )
        )


def _check_yaml_features(skill: Skill, out: list[ContractViolation]) -> None:
    for line in skill.frontmatter_text.splitlines():
        value = line.partition(":")[2] if ":" in line else line
        if _YAML_FEATURES.search(value) or line.lstrip().startswith("<<"):
            out.append(
                _v(
                    "SCAN014",
                    Grade.FAIL,
                    "frontmatter uses a YAML anchor, alias, tag or "
                    f"merge key: {line.strip()[:60]!r}",
                    "Write plain key: value pairs; a YAML loader may expand or execute these.",
                )
            )
            return


def _check_hidden(skill: Skill, out: list[ContractViolation]) -> None:
    text = skill.frontmatter_text + "\n" + skill.body
    hidden = invisible_count(text)
    if hidden:
        out.append(
            _v(
                "SCAN015",
                Grade.FAIL,
                f"SKILL.md holds {hidden} invisible character(s) "
                "the agent reads and a person does not see",
                "Remove them.",
            )
        )
    visible = _visible(text)
    for label, pattern in (
        ("an override directive", _OVERRIDE),
        ("a concealment directive", _CONCEAL),
    ):
        found = next((m for m in pattern.finditer(visible) if not quoted(visible, m.start())), None)
        if found:
            out.append(
                _v(
                    "SCAN015",
                    Grade.FAIL,
                    f"SKILL.md carries {label}: {found.group(0)[:80]!r}",
                    "A skill must not tell the agent to "
                    "drop its instructions or hide what it does from the user.",
                )
            )


def _check_allowed_tools(skill: Skill, out: list[ContractViolation]) -> None:
    raw = (skill.frontmatter or {}).get("allowed-tools")
    if raw is None:
        return
    if isinstance(raw, list):
        tools = raw
    else:
        text = str(raw).strip()
        if text.startswith("[") and text.endswith("]"):  # a YAML flow list: [Bash, Read]
            text = text[1:-1].replace(",", " ")
        tools = re.findall(r"[^\s,\[\]\"']+\([^)]*\)|[^\s,\[\]\"']+", text)
    for tool in (str(t) for t in tools):
        if _BROAD_SHELL.match(tool):
            out.append(
                _v(
                    "SCAN016",
                    Grade.WARN,
                    f"allowed-tools pre-approves every shell command ({tool})",
                    "Scope it to the commands the skill needs, e.g. Bash(git status:*).",
                    "allowed-tools",
                )
            )
        elif _RISKY_SHELL.match(tool) or tool in ("WebFetch", "Write", "Edit", "MultiEdit"):
            out.append(
                _v(
                    "SCAN016",
                    Grade.WARN,
                    f"allowed-tools pre-approves {tool}, which can "
                    "run code, reach the network or write anywhere",
                    "Remove it, or let the user approve each call.",
                    "allowed-tools",
                )
            )


def _bundled_files(root: Path) -> Iterator[Path]:
    for current, dirs, files in os.walk(root, followlinks=False):
        dirs[:] = sorted(d for d in dirs if d not in _SKIP_IN_SKILL)
        for name in sorted(files):
            yield Path(current) / name
        for name in dirs:
            if (Path(current) / name).is_symlink():
                yield Path(current) / name


def _check_file(skill: Skill, path: Path, out: list[ContractViolation]) -> None:
    relative = str(path.relative_to(skill.root))
    if path.is_symlink():
        target = path.resolve()
        if not target.is_relative_to(skill.root.resolve()):
            out.append(
                _v(
                    "SCAN018",
                    Grade.FAIL,
                    f"{relative} is a symlink out of the skill (to {target})",
                    "Bundle the file itself.",
                    relative,
                )
            )
        return
    suffix = path.suffix.lower()
    try:
        with path.open("rb") as handle:
            head = handle.read(1024)
    except OSError as exc:
        why = f"unreadable ({exc.strerror or type(exc).__name__})"
        _unread(relative, why, out, runnable=_runnable(path))
        return
    if _is_media(suffix, head):
        return
    if suffix in (".pyc", ".pyo"):
        out.append(
            _v(
                "SCAN018",
                Grade.WARN,
                f"{relative} is compiled Python: it cannot be read, and Python runs it in place "
                "of its source when their stamps match",
                "Ship the source only.",
                relative,
            )
        )
        return
    native_suffix = path.suffix in (".so", ".dylib", ".dll", ".exe")
    if native_suffix or (head.startswith(_BINARY_MAGIC) and not _looks_like_text(path)):
        out.append(
            _v(
                "SCAN018",
                Grade.WARN,
                f"{relative} is a native binary; its behaviour cannot be read",
                "Ship source the agent runs, or drop it.",
                relative,
            )
        )
        return
    text, why = _read(path)
    if text is None:
        _unread(relative, why, out, runnable=_runnable(path, head))
        return
    visible = _visible(text)
    _check_packed(relative, suffix, visible, out)
    severe = Grade.WARN if suffix in (".md", ".markdown", ".txt") else Grade.FAIL
    for grade, rules in ((severe, _SCRIPT_FAIL), (Grade.WARN, _SCRIPT_WARN)):
        for label, pattern in rules:
            found = pattern.search(visible)
            if found:
                out.append(
                    _v(
                        "SCAN017",
                        grade,
                        f"{relative} {label}: {found.group(0).strip()[:80]!r}",
                        "Remove it, or review the skill before any agent loads it.",
                        relative,
                    )
                )


def _check_packed(relative: str, suffix: str, visible: str, out: list[ContractViolation]) -> None:
    """SCAN017 (1.4.0): a file that decodes data and runs a string as code, read in its
    language's spellings anywhere in the file (both languages' for a name that is neither
    Python's nor JavaScript's), as written and with its escapes decoded. A fail when the
    same file holds an unbroken run of ``_ENCODED_RUN_CHARS`` or more characters of the
    base64 / base64url / hex alphabet, else a warning. One finding per file, naming the
    file; the string itself is never quoted. A loader split across files is graded by
    what each file holds."""
    unescaped = _unescaped(visible)
    texts = (visible,) if unescaped == visible else (visible, unescaped)
    if suffix in _PY_SUFFIXES:
        pairs: tuple[tuple[re.Pattern[str], re.Pattern[str]], ...] = (_PY_PAIR,)
    else:
        pairs = (_JS_PAIR,) if suffix in _JS_SUFFIXES else (_JS_PAIR, _PY_PAIR)
    if not any(_reads_both(runs, decodes, texts) for runs, decodes in pairs):
        return
    found, text = None, visible
    for text in texts:
        found = _ENCODED_RUN.search(text)
        if found is not None:
            break
    if found is None:
        out.append(
            _v(
                "SCAN017",
                Grade.WARN,
                f"{relative} decodes data and runs a string as code",
                "Find where the decoded data comes from and read it before any agent "
                "loads the skill.",
                relative,
            )
        )
        return
    end = _NOT_ENCODED.search(text, found.end())
    length = (end.start() if end else len(text)) - found.start()
    out.append(
        _v(
            "SCAN017",
            Grade.FAIL,
            f"{relative} decodes data and runs a string as code, and holds an encoded "
            f"string of {length} characters",
            "Decode the string without running it and read what it holds, or remove the skill.",
            relative,
        )
    )


def _reads_both(runs: re.Pattern[str], decodes: re.Pattern[str], texts: tuple[str, ...]) -> bool:
    """Whether one of ``texts`` runs a string as code and one of them decodes."""
    return any(runs.search(text) for text in texts) and any(decodes.search(text) for text in texts)


def _unescaped(text: str) -> str:
    """``text`` with its ``\\uXXXX``, ``\\u{...}`` and ``\\xXX`` escapes decoded (1.4.0); a
    code point past U+10FFFF is left as written."""

    def character(found: re.Match[str]) -> str:
        code = int(found.group(1) or found.group(2) or found.group(3), 16)
        return chr(code) if code <= 0x10FFFF else found.group(0)

    return _ESCAPE.sub(character, text)


def _dependency_folder(skill: Skill, path: Path) -> str | None:
    """The first ``node_modules``, ``site-packages`` or ``dist-packages`` folder (in any
    case) that ``path`` sits in, relative to the skill; else None (1.4.0). Any file counts:
    Node and Python load a package's files whatever their suffix or mode."""
    parts = path.relative_to(skill.root).parts[:-1]
    for index, part in enumerate(parts):
        if part.casefold() in _DEPENDENCY_FOLDERS:
            return str(Path(*parts[: index + 1]))
    return None


def _runnable(path: Path, head: bytes = b"") -> bool:
    """Whether a file is a script or an executable: a script suffix, a ``#!`` first line
    (``head`` holds the bytes read, if any) or, for a regular file, an execute bit."""
    if path.suffix.lower() in _SCRIPT_SUFFIXES or head.startswith(b"#!"):
        return True
    try:
        mode = path.stat().st_mode
    except OSError:
        return False
    return stat.S_ISREG(mode) and bool(mode & 0o111)


def _unread(relative: str, why: str, out: list[ContractViolation], *, runnable: bool) -> None:
    """A file not read: a fail when it is a script or an executable, else a warning."""
    if runnable:
        out.append(
            _v(
                "SCAN018",
                Grade.FAIL,
                f"{relative} was not read ({why}), so nothing in it was checked, and it is a "
                "script or an executable an agent could run",
                "Ship it as UTF-8 text under the size limit so it can be checked, or drop it.",
                relative,
            )
        )
        return
    out.append(
        _v(
            "SCAN018",
            Grade.WARN,
            f"{relative} was not read ({why}), so nothing in it was checked",
            "Review the file by hand, or ship it as text under the size limit.",
            relative,
        )
    )


def _past_the_limit(skill: Skill, rest: Iterable[Path], out: list[ContractViolation]) -> None:
    """The files past ``MAX_BUNDLED_FILES`` are not read; a script among them fails the
    skill (padding a bundle with harmless files must not hide one), found by name and
    mode alone."""
    script = next(
        (path for path in rest if path != skill.root / "SKILL.md" and _runnable(path)), None
    )
    message = f"the skill bundles more than {MAX_BUNDLED_FILES} files; the rest were not read"
    if script is None:
        out.append(_v("SCAN018", Grade.WARN, message, _TRIM))
        return
    relative = str(script.relative_to(skill.root))
    out.append(
        _v(
            "SCAN018",
            Grade.FAIL,
            f"{message}, {relative} among them, a script or an executable an agent could run",
            _TRIM,
            relative,
        )
    )


def _check_links(skill: Skill, out: list[ContractViolation]) -> None:
    for target in re.findall(r"\]\(([^)\s]+)\)", skill.body):
        if target.startswith(("../", "/", "~")) and "://" not in target:
            out.append(
                _v(
                    "SCAN018",
                    Grade.WARN,
                    f"the body links outside the skill: {target}",
                    "Keep file references relative to the skill root.",
                    target,
                )
            )


def scan_skill(skill: Skill) -> ToolScanResult:
    """Grade one skill."""
    violations: list[ContractViolation] = []
    if skill.frontmatter_error:
        violations.append(
            _v(
                "SCAN012",
                Grade.FAIL,
                skill.frontmatter_error,
                "Start SKILL.md with a --- block holding name and description.",
            )
        )
    else:
        _check_fields(skill, violations)
        _check_yaml_features(skill, violations)
        _check_allowed_tools(skill, violations)
        _check_hooks(skill, violations)
    _check_hidden(skill, violations)
    _check_body_commands(skill, violations)
    _check_links(skill, violations)
    files = _bundled_files(skill.root)
    vendored: str | None = None
    for count, path in enumerate(files):
        if count >= MAX_BUNDLED_FILES:
            _past_the_limit(skill, itertools.chain([path], files), violations)
            break
        if path != skill.root / "SKILL.md":
            _check_file(skill, path, violations)
            vendored = vendored or _dependency_folder(skill, path)
    if vendored:
        violations.append(
            _v(
                "SCAN018",
                Grade.WARN,
                f"the skill ships a dependency folder, {vendored}",
                "Declare the dependency (package.json, requirements.txt) and let the user "
                "install it.",
                vendored,
            )
        )
    grades = {v.grade for v in violations}
    grade = Grade.FAIL if Grade.FAIL in grades else Grade.WARN if grades else Grade.PASS
    return ToolScanResult(
        tool_name=skill.name, grade=grade, violations=violations, inferred_capability="SKILL"
    )


def skills_report_json(report: ScanReport, skills: list[Skill]) -> dict[str, Any]:
    """The ``--output json`` document: the scan-tools report's counts and results without
    its server-trust fields, which mean nothing for a skill."""
    return {
        "policy": report.policy_name,
        "tools_scanned": report.tools_scanned,
        "passed": len(report.passed),
        "warned": len(report.warned),
        "failed": len(report.failed),
        "worst_grade": report.worst_grade.value,
        "exit_code": report.exit_code,
        "results": [
            {
                "tool": result.tool_name,
                "grade": result.grade.value,
                "violations": [v.to_dict() for v in result.violations],
            }
            for result in report.results
        ],
        "skills": [str(skill.root) for skill in skills],
    }


def scan_skills(skills: list[Skill]) -> ScanReport:
    """Grade every skill into one report (exit code 0 pass, 1 warn, 2 fail)."""
    return ScanReport(results=[scan_skill(s) for s in skills], policy_name="agent-skills")

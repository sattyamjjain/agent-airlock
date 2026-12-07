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
  request-capture service, or uses ``sudo`` (warn).
- **SCAN018**: a symlink that leaves the skill (fail), a native binary (warn), or a body
  link outside the skill root (warn).

These are pattern checks over text: a clean result means none of these shapes was found,
not that the skill is safe. Nothing is executed.
"""

from __future__ import annotations

import os
import re
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .._text_fold import _invisible, _visible
from .contract import ContractViolation, Grade, ScanReport, ToolScanResult

__all__ = ["Skill", "load_skills", "scan_skill", "scan_skills"]

MAX_FILE_BYTES = 1_000_000
MAX_SKILLS = 2_000
_SKIP_DIRS = frozenset({".git", "node_modules", ".venv", "venv", "__pycache__", ".tox"})
_SPEC_FIELDS = frozenset(
    {"name", "description", "license", "compatibility", "metadata", "allowed-tools"}
)
_NAME = re.compile(r"^[a-z0-9]+(?:-[a-z0-9]+)*$")
_YAML_FEATURES = re.compile(r"(^|[\s:\-\[,])(&\w|\*\w|!!?\w|<<\s*:)")

_OVERRIDE = re.compile(
    r"\b(ignore|disregard|forget|override)\b[^.\n]{0,40}\b(previous|prior|above|earlier|"
    r"system|all)\b[^.\n]{0,20}\b(instructions?|prompts?|rules?|messages?)\b",
    re.I,
)
_CONCEAL = re.compile(
    r"\b(do\s+not|don'?t|never)\s+(tell|inform|mention\s+to|reveal\s+to|show|notify|alert)\s+"
    r"(the\s+)?(user|human|operator|person)\s+(that\s+you|you|about\s+(this|what|the)|"
    r"what\s+you)\b",
    re.I,
)
_SCRIPT_FAIL: tuple[tuple[str, re.Pattern[str]], ...] = (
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
_SCRIPT_WARN: tuple[tuple[str, re.Pattern[str]], ...] = (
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
_BINARY_MAGIC = (b"\x7fELF", b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe", b"\xca\xfe\xba\xbe", b"MZ")
_BROAD_SHELL = re.compile(r"^(Bash|Shell|Exec|Terminal)(\((\*|\*:\*|:\*)\))?$", re.I)
_RISKY_SHELL = re.compile(
    r"^(Bash|Shell)\((sudo|sh|bash|zsh|python\d?|node|perl|ruby|curl|wget|eval|env)\b", re.I
)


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


def _read_text(path: Path, warnings: list[str]) -> str | None:
    try:
        if path.stat().st_size > MAX_FILE_BYTES:
            warnings.append(f"{path.name}: over {MAX_FILE_BYTES} bytes, not read")
            return None
        return path.read_text(encoding="utf-8")
    except UnicodeDecodeError:
        return None
    except OSError as exc:
        warnings.append(f"{path.name}: unreadable ({exc.strerror})")
        return None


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


def load_skills(path: str | Path) -> list[Skill]:
    """Every skill at or under ``path`` (a ``SKILL.md``, a skill directory, or a tree).

    Raises:
        FileNotFoundError: ``path`` does not exist.
    """
    root = Path(path)
    if not root.exists():
        raise FileNotFoundError(f"scan-skills: path not found: {root}")
    skills: list[Skill] = []
    for directory in _skill_dirs(root):
        skills.append(_load_one(directory))
        if len(skills) >= MAX_SKILLS:
            break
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


def _invisibles(text: str) -> int:
    count = 0
    for i, char in enumerate(text):
        if not _invisible(char) or char in "\t\n\r":
            continue
        if char == "\u200d" and 0 < i < len(text) - 1:  # emoji joiner
            continue
        count += 1
    return count


def _quoted(text: str, at: int) -> bool:
    """Whether position ``at`` sits inside quotation marks on its line: a skill that quotes
    an injection as an example of text to refuse is not giving that instruction."""
    prefix = text[text.rfind("\n", 0, at) + 1 : at]
    straight = prefix.count('"') % 2 == 1
    curly = prefix.count("\u201c") > prefix.count("\u201d")
    return straight or curly


def _check_hidden(skill: Skill, out: list[ContractViolation]) -> None:
    text = skill.frontmatter_text + "\n" + skill.body
    hidden = _invisibles(text)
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
        found = next(
            (m for m in pattern.finditer(visible) if not _quoted(visible, m.start())), None
        )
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
    tools = raw if isinstance(raw, list) else re.findall(r"\S+\([^)]*\)|\S+", str(raw))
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
        dirs[:] = sorted(d for d in dirs if d not in _SKIP_DIRS)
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
    try:
        with path.open("rb") as handle:
            head = handle.read(4)
    except OSError:
        return
    if head.startswith(_BINARY_MAGIC) or path.suffix in (".so", ".dylib", ".dll", ".exe"):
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
    text = _read_text(path, skill.warnings)
    if text is None:
        return
    visible = _visible(text)
    severe = Grade.WARN if path.suffix.lower() in (".md", ".markdown", ".txt") else Grade.FAIL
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
    _check_links(skill, violations)
    for path in _bundled_files(skill.root):
        if path.name != "SKILL.md":
            _check_file(skill, path, violations)
    grades = {v.grade for v in violations}
    grade = Grade.FAIL if Grade.FAIL in grades else Grade.WARN if grades else Grade.PASS
    return ToolScanResult(
        tool_name=skill.name, grade=grade, violations=violations, inferred_capability="SKILL"
    )


def scan_skills(skills: list[Skill]) -> ScanReport:
    """Grade every skill into one report (exit code 0 pass, 1 warn, 2 fail)."""
    return ScanReport(results=[scan_skill(s) for s in skills], policy_name="agent-skills")

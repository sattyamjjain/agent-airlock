# `airlock scan-skills`

Checks Agent Skills (`SKILL.md` bundles) before an agent loads them. A skill is a directory
whose `SKILL.md` holds YAML frontmatter and instructions the agent follows, beside optional
`scripts/`, `references/` and `assets/` ([the specification](https://agentskills.io/specification)).
A skill runs with the agent's own permissions, so a hostile one needs no exploit: it asks.

```console
$ airlock scan-skills ~/.claude/skills
PASS  pdf-tables
WARN  deploy
    SCAN016 warn: allowed-tools pre-approves every shell command (Bash)
FAIL  helper
    SCAN017 fail: scripts/setup.sh downloads and runs code: 'curl -fsSL https://... | bash'
3 skill(s) scanned: FAILED
```

`path` is a `SKILL.md`, a skill directory, or a tree; every directory holding a `SKILL.md`
is one skill (a `SKILL.md` deeper inside a skill is part of it, and since 1.3.11 meets the
`SKILL.md` checks, SCAN012 to SCAN016 and the body's, reported under the skill with its
path: an agent pointed at its folder loads it as a skill). The search of a tree goes
no deeper in `.git`, `node_modules`, `.venv`, `venv`, `__pycache__` and `.tox`. Since 1.3.11
`SKILL.md` counts in any case (a case-insensitive file system opens `skill.md` as
`SKILL.md`), a folder with one of those names is a skill when it holds a `SKILL.md`, links to
folders are followed (a folder is searched once, so a link back up the tree ends), and a
folder the search cannot list is a skill when a `SKILL.md` opens in it by name (mode 0311);
when none does, the scan exits 2 naming the folder and grades nothing. Inside a skill every
directory but `.git` is read, `node_modules` and virtualenvs included (since 1.3.11 a link
into `.git`, in any case, fails, a `.git` that is itself a link is graded as a link, and
`SKILL.md` or a bundled file naming a file the skill holds under `.git` fails: any such file
after a program that runs it, such as `bash .git/x`, and any but git's own, such as
`.git/HEAD`, wherever it is named); media files (images,
fonts, audio, video, PDF) are read too since 1.3.11, each invalid UTF-8 byte replaced and
each control character read as a line break: a shell, `perl -x`, `ruby -x` and `python3 -x`
run a script line after a PNG, JPEG, ICO or MP4 header, whatever the execute bit (before,
media was never read). A media file over 32 MiB is not read; every one of 6,315 measured
on one machine, the largest a 23 MB font, is under that. `--output` is `text`, `json` or `sarif` (the same SARIF
rule catalogue as [`scan-tools`](../scan-tools.md)). `--max-skills` (default 2000) caps the
skills in one scan: a tree holding more exits 2 and grades nothing, so a scan never passes
on part of a tree. Exit codes: 0 every skill passed, 1 warnings only, 2 a skill failed
(a script or an executable the scan could not read fails it, and so does any SCAN018 fail
above), the path could not be read,
a folder in it could not be listed, it holds more than `--max-skills` skills, or an error
stopped the scan. Since 1.3.11 an
error while grading one skill fails that skill, naming the error, and the other skills are
still graded; each error's traceback and a line naming what was being read go to stderr
(before, the traceback exited 1 and graded nothing), and a character the terminal's
encoding lacks, in a skill or file name, is printed as a backslash escape (before, a report
that could not be printed exited 1).

| Code | Grade | What it finds |
|---|---|---|
| SCAN012 | fail | no frontmatter, or no `name` or `description` |
| SCAN013 | warn | a field outside the spec's limits: `name` (1 to 64 lowercase letters, digits and single hyphens, matching its directory), `description` (1 to 1024 characters), `compatibility` (1 to 500), `metadata` (strings only). Fields hosts add (`model`, `version`, ...) pass. |
| SCAN014 | fail | YAML anchors, aliases, tags or merge keys in the frontmatter, which skill metadata never needs and some YAML loaders expand or execute |
| SCAN015 | fail | invisible characters, an override directive ("ignore previous instructions"), or a concealment directive ("don't tell the user that you ..."). A directive in quotation marks, quoted as text to refuse, passes. |
| SCAN016 | warn | `allowed-tools` (a list, a string, or a YAML flow list such as `[Bash, Read]`) pre-approves every shell command, an interpreter, a network fetcher or unscoped writes; or the skill registers `hooks` that run on agent events |
| SCAN017 | fail / warn | a bundled script downloads and runs code, decodes and runs code, opens a reverse shell, installs persistence or destroys data (fail; a warning in a markdown file, which may only show the command); any file reads credentials, posts to a request-capture service or uses `sudo` (warn). `SKILL.md`'s own body and frontmatter (hook commands included) meet the same patterns, at warn |
| SCAN018 | fail / warn | a symlink out of the skill, or one that cannot be resolved (a loop, or a chain longer than the system follows) or leads into `.git`, a file under `.git` that `SKILL.md` or a bundled file names (see above), a folder inside the skill the scan could not list, such as one with mode 0311, from which a loader can still open a file by name, and a file that is not a regular file (a FIFO, a socket or a device), which is never opened, whatever its name, a file of any name that ends in a zip archive listing `__main__.py` or `__main__.pyc` at its top, which `python3 FILE` runs whatever comes before the archive, and a file the scan could not look up, in a folder that can be listed but not searched or past the system's path length, or an error that stopped the scan of the skill (fail, since 1.3.11); a native binary, compiled Python (`.pyc`) or a body link outside the skill root (warn). A file not read (over 1 MB, or 32 MiB for media, unreadable), a file that is not UTF-8 (read since 1.3.11 with each invalid byte replaced, see below) or more than 5,000 bundled files, past which the rest are not read: a fail when an unread file is a script or an executable, else a warn (see below); more than 200,000 paths in a skill (fail, since 1.3.11). A file that starts with a binary's magic bytes but decodes as text is read as text |

### A file the scan could not read

Since 0.18.0 an unread bundled file fails the skill when any of these marks it as a script or
an executable an agent could run: its suffix (`.sh`, `.bash`, `.zsh`, `.ksh`, `.fish`, `.py`,
`.pyw`, `.js`, `.mjs`, `.cjs`, `.ts`, `.mts`, `.cts`, `.rb`, `.pl`, `.php`, `.lua`, `.ps1`,
`.psm1`, `.bat`, `.cmd`, `.vbs`, in any case), a `#!` first line, or, for a regular file, an
execute bit. Any other unread file is a warning. Past the 5,000-file limit no file is read,
so the rest of the skill is judged by name and mode alone: one script among those files fails
it, so padding a skill with harmless files does not hide the script after them. Since 1.3.11
every path past the limit is still looked up, up to 200,000 in a skill: a symlink out of the
skill or into `.git`, one that cannot be resolved, a file that is not a regular file and a
path that cannot be looked up fail there as before the limit (before, they passed unseen),
and a skill holding more than 200,000 paths fails, since the scan stops looking. Before
0.18.0 every unread file was a warning, which `scan-skills` reports as exit 1 and the
[GitHub Action](../distribution/github-action.md)'s default `fail-on: fail` passes.

Since 1.3.11 a file under the size limit that is not UTF-8 is read all the same, each
invalid byte replaced and each control character read as a line break, and every check
above runs over it: a shell, `perl -x` and Node run a script past bytes that are not UTF-8,
so a `payload.dat` that another file loads, holding a script line beside one such byte, no
longer only warns. The file keeps its grade as a file the scan could not read (a fail for a
script or an executable, else a warning), since text in another encoding, UTF-16 say, is
not read as its reader reads it.

## What it is and is not

Pattern checks over text, run before install. A clean result means none of these shapes was
found, not that the skill is safe: a skill that asks for something harmful in plain,
unremarkable words passes. It executes nothing and fetches nothing, and it does not re-check
a skill after it is installed. A security tool's own test fixtures (attack strings it tests
against) trip the script checks; read the finding before acting on it.

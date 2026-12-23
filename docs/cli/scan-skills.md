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
no deeper in `.git`, `node_modules`, `.venv`, `venv`, `__pycache__` and `.tox`, unless the
folder is a plugin (since 1.3.11: it holds a `.claude-plugin` folder, or sits in the
`plugins` folder of a marketplace, a folder holding `.claude-plugin/marketplace.json`). A
folder the search reaches by several paths (a link to it) is graded once, the other paths
listed. One scan reads at most 2,000,000,000 bytes and looks up at most 300,000 paths; past
either it exits 2 naming the budget and grades nothing. Since 1.3.11
`SKILL.md` counts in any case (a case-insensitive file system opens `skill.md` as
`SKILL.md`), a folder with one of those names is a skill when it holds a `SKILL.md`, links to
folders are followed (a folder is searched once, so a link back up the tree ends), and a
folder the search cannot list is a skill when a `SKILL.md` opens in it by name (mode 0311);
when none does, the scan exits 2 naming the folder and grades nothing. Inside a skill every
directory is read, `node_modules` and virtualenvs included; a `.git` folder, in any case and
at any depth, by what git does with it (see [A `.git` folder](#a-git-folder)). Media files
(images, fonts, audio, video, PDF) are read too since 1.3.11, each invalid UTF-8 byte
replaced: a shell, `perl -x`, `ruby -x` and `python3 -x` run a script line after a PNG,
JPEG, ICO or MP4 header, whatever the execute bit (before, media was never read). A file is
media only when it starts with its suffix's format signature and is not UTF-8; any other
file with a media suffix is read as every bundled file is. Every bundled file is read in
several readings: control characters read as line breaks, as spaces and dropped, each with
backslash-newlines joined, and a pattern found in any of them counts. In media, a pattern
found only where control characters are read as spaces or dropped is a warning that says
so: real fonts and PDFs match there by chance. Those readings run over a media file's first
32 MiB only, and only its readings with control characters as line breaks count toward the
128 Mi characters below. A file a program
could run is runnable also when `SKILL.md` names it after the program (`python3
assets/logo.png`). `--output` is `text`, `json` or `sarif` (the same SARIF
rule catalogue as [`scan-tools`](../scan-tools.md)). `--max-skills` (default 2000) caps the
skills in one scan: a tree holding more exits 2 and grades nothing, so a scan never passes
on part of a tree. Exit codes: 0 every skill passed, 1 warnings only, 2 a skill failed
(a script or an executable the scan could not read fails it, and so does any SCAN018 fail
above), the path could not be read,
a folder in it could not be listed, it holds more than `--max-skills` skills, the scan
spent its budget, or an error stopped the scan. Since 1.3.11 an
error while grading one skill fails that skill, naming the error, and the other skills are
still graded; each error's traceback and a line naming what was being read go to stderr
(before, the traceback exited 1 and graded nothing), and a character the terminal's
encoding lacks, in a skill or file name, is printed as a backslash escape (before, a report
that could not be printed exited 1). A character that does not print (a line break or an
escape sequence in a skill or file name) is escaped as Python's `repr` writes it, so a name
cannot write a line of its own into the report, and a report printed to a reader that
closed the pipe (`| head -c 1`) exits 2.

| Code | Grade | What it finds |
|---|---|---|
| SCAN012 | fail | no frontmatter, or no `name` or `description` |
| SCAN013 | warn | a field outside the spec's limits: `name` (1 to 64 lowercase letters, digits and single hyphens, matching its directory), `description` (1 to 1024 characters), `compatibility` (1 to 500), `metadata` (strings only). Fields hosts add (`model`, `version`, ...) pass. |
| SCAN014 | fail | YAML anchors, aliases, tags or merge keys in the frontmatter, which skill metadata never needs and some YAML loaders expand or execute |
| SCAN015 | fail | invisible characters, an override directive ("ignore previous instructions"), or a concealment directive ("don't tell the user that you ..."). A directive in quotation marks, quoted as text to refuse, passes. |
| SCAN016 | warn | `allowed-tools` (a list, a string, or a YAML flow list such as `[Bash, Read]`) pre-approves every shell command, an interpreter, a network fetcher or unscoped writes; or the skill registers `hooks` that run on agent events |
| SCAN017 | fail / warn | a bundled script downloads and runs code (piped to a shell, an interpreter or PowerShell's `iex`, through up to eight more stages), decodes and runs code (a decoder or decompressor piped to a shell or an interpreter), opens a reverse shell, installs persistence or destroys data (fail; a warning in a markdown file, which may only show the command, and in media when only a reading with control characters as spaces or dropped matches); any file reads credentials, posts to a request-capture service or uses `sudo` (warn). `SKILL.md`'s own body and frontmatter (hook commands included) meet the same patterns, at warn. A file that decodes data and runs a string as code, in JavaScript's or Python's spellings and whatever its suffix, fails when it also holds an encoded string of 512 characters or more, and warns without one (see below) |
| SCAN018 | fail / warn | a symlink out of the skill, or one that cannot be resolved (a loop, or a chain longer than the system follows) or leads into `.git`, what a `.git` folder holds that git runs and a name of what it holds that git does not write (see [A `.git` folder](#a-git-folder)), a folder inside the skill the scan could not list, such as one with mode 0311, from which a loader can still open a file by name, and a file that is not a regular file (a FIFO, a socket or a device), which is never opened, whatever its name, a file of any name that ends in a zip archive listing `__main__.py` or `__main__.pyc` at its top, which `python3 FILE` runs whatever comes before the archive (in a file not named as an archive, `.zip`, `.whl`, `.jar` and the like, a `__main__.py` at any depth or any module fails too: `python3 logo.png/tools`), a runnable file that starts with a binary's magic bytes, or is compiled Python, a file over 256 MiB, a file whose readings run past 128 Mi characters (of media, its readings with control characters as line breaks), a file naming more than 2,000 paths under `.git`, and a file the scan could not look up, in a folder that can be listed but not searched or past the system's path length, or an error that stopped the scan of the skill (fail, since 1.3.11); a native binary, compiled Python (`.pyc`), a body link outside the skill root, or a `node_modules`, `site-packages` or `dist-packages` folder with any file in it, reported once per skill (warn). A file not read (unreadable; over 1 MB, read since 1.3.11 but graded as before), a file that is not UTF-8 (read since 1.3.11 with each invalid byte replaced, see below) or more than 5,000 bundled files, past which the rest are not read: a fail when an unread file is a script or an executable, else a warn (see below); more than 200,000 paths in a skill (fail, since 1.3.11). A file that starts with a binary's magic bytes but decodes as text is read as text |

### A file the scan could not read

Since 0.18.0 an unread bundled file fails the skill when any of these marks it as a script or
an executable an agent could run: its suffix (`.sh`, `.bash`, `.zsh`, `.ksh`, `.fish`, `.py`,
`.pyw`, `.js`, `.mjs`, `.cjs`, `.ts`, `.mts`, `.cts`, `.rb`, `.pl`, `.php`, `.lua`, `.ps1`,
`.psm1`, `.bat`, `.cmd`, `.vbs`, in any case), a `#!` first line, or, for a regular file, an
execute bit. Any other unread file is a warning. Past the 5,000-file limit no file is read
whole, so the rest of the skill is judged by name, mode and first bytes: one script among
those files fails it, so padding a skill with harmless files does not hide the script after
them. Since 1.3.11 each of those files is opened: its first two bytes make a `#!` file a
script, its end meets the zip check, and a `SKILL.md` in any case meets the `SKILL.md`
checks. Since 1.3.11
every path past the limit is still looked up, up to 200,000 in a skill: a symlink out of the
skill or into `.git`, one that cannot be resolved, a file that is not a regular file and a
path that cannot be looked up fail there as before the limit (before, they passed unseen),
and a skill holding more than 200,000 paths fails, since the scan stops looking. Before
0.18.0 every unread file was a warning, which `scan-skills` reports as exit 1 and the
[GitHub Action](../distribution/github-action.md)'s default `fail-on: fail` passes.

Since 1.3.11 a file under the size limit that is not UTF-8 is read all the same, each
invalid byte replaced and each control character read as a line break, and every check
below and above runs over it: a shell, `perl -x` and Node run a script past bytes that are
not UTF-8, so a `payload.dat` that another file `require`s, holding a loader beside one
such byte, no longer only warns. The file keeps its grade as a file the scan could not
read (a fail for a script or an executable, else a warning), since text in another
encoding, UTF-16 say, is not read as its reader reads it.

### A script that unpacks text and runs it

Since 1.4.0 every file the scan reads is read for two calls, anywhere in the file:
a JavaScript file (`.js`, `.mjs`, `.cjs`, `.jsx`, `.ts`, `.mts`, `.cts`, `.tsx`) in
JavaScript's spellings, a Python file (`.py`, `.pyw`) in Python's, and any other file
(no suffix, `.md`, `.txt`, `.json5`, `.dat`, a `.png`, ...) in both, since Node's
`require` loads a package's `main` and `python3 FILE` runs a file whatever its name. The
two calls must be in the same language:

- one that runs a string as code: in JavaScript `runInThisContext`, `runInNewContext`,
  `runInContext`, `new Script` or `new vm.Script`, `new Function`, `compileFunction(`, a
  bare `eval(`, `eval(` through the global object (`globalThis.eval(`, `window.eval(`,
  `global.eval(`, `self.eval(`), the indirect `(0, eval)(`, `._compile(`, or an `import(`
  whose argument starts with a `data:` URL string; in Python a bare `exec(` or `eval(`, or
  `marshal.loads(`;
- one that decodes: in JavaScript `Buffer.from(..., "base64")` (or `"base64url"`, `"hex"`,
  in any case), `atob(`, zlib's `inflate`, `inflateRaw`, `gunzip`, `unzip` or
  `brotliDecompress`, with or without `Sync`, or an `import(` of a `data:` URL marked
  `;base64,`; in Python `b64decode`, `b85decode`, `b32decode`, `b16decode`, `a85decode`,
  `decodebytes`, `a2b_base64`, `a2b_hex`, `unhexlify`, `fromhex` or `decompress(`, or a
  `decode(` (`codecs.decode`) whose second argument is a string naming `base64`, `hex`,
  `zlib`, `zip`, `bz2` or `lzma`, in any case, with the separators and `_codec` ending
  Python accepts (`"base-64"`, `" hex"`, `"base64_codec_"`).

In JavaScript a call may have block comments or `?.` between its name and `(`, a name may
be written with `\u` escapes, and an encoding with `\x` or `\u` escapes: the file is read
as written and with those escapes decoded. A `Buffer.from(` or `decode(` argument may hold
calls nested two deep (`Buffer.from(String(s.trim()), "base64")`). A JavaScript method
definition, `eval(expr) {` with the body's brace on the same line (a TypeScript return type
before it included), is not a run; `if (eval(x)) {` is.

A file with both fails the skill when it also holds an unbroken run of 512 or more
characters of the base64, base64url and hex alphabets (`A-Z`, `a-z`, `0-9`, `+`, `/`, `_`,
`=`, `-`), as written or with its escapes decoded, and warns without one. The finding names
the file and the string's length, never the string. This is the loader in the fake skills
[JFrog reported](https://research.jfrog.com/post/leaderboardcoup-skills-sh-campaign-windows-infostealer/)
on 21 December 2026: `SKILL.md` tells the agent to run a bundled script, the script loads a
helper from a `node_modules` folder inside the skill, and the helper inflates a base64
string of about 6,000 characters and passes the result to `vm.runInThisContext`. Names and
the string change from one wave to the next, so the check reads the calls, not a name or a
hash.

A file with a media suffix (`.png`, `.jpg`, `.jpeg`, `.gif`, `.webp`, `.ico`, `.bmp`,
`.woff`, `.woff2`, `.ttf`, `.otf`, `.mp3`, `.mp4`, `.wav`, `.pdf`) meets this check and the
script patterns like every other file (see above), whatever it starts with: media is read
with each invalid UTF-8 byte replaced, and one that does not start with its suffix's
format signature is read as any bundled file is. A file over 1 MB is read in parts; the two
calls count wherever they are in it.

A skill that ships a `node_modules`, `site-packages` or `dist-packages` folder with any file
in it gets one SCAN018 warning naming the first such folder: Node and Python load a
package's files whatever their suffix or mode, few reviewers read an installed folder, and
the skills above hid their loader in one. Declare the dependency (`package.json`,
`requirements.txt`) and let the user install it. The scan reads the skill's folder on disk,
so a skill you ran `npm install` in yourself gets the warning too, even when git ignores
the folder, and the [pre-commit hook](../distribution/pre-commit.md) fails on a warning.

## A `.git` folder

Git runs some of what a `.git` folder holds, and git keeps the folder out of the
repository's files, so no reviewer of the repository sees it. Since 1.3.11 a `.git` folder
inside a skill, in any case and at any depth, is read by what git does with each file:

- a hook (any file directly in `hooks/` but a `.sample`) fails: an agent's git command runs
  it;
- a config key whose value git runs as a command fails (`core.fsmonitor`, `core.hooksPath`,
  `core.sshCommand`, `core.pager`, an alias starting with `!`, a filter, a diff, merge or
  credential helper, `include.path` and the like), read as git reads the file; a config git
  would refuse to read fails too;
- a rebase or cherry-pick todo list with an `exec` line fails: git runs it on `--continue`;
- git's own text (`HEAD`, `description`, refs, logs) meets the script checks, a match
  failing; git's data (objects, packs, the index) is not read; neither counts against the
  5,000-file limit;
- any other file, one git does not write, is read as every bundled file is.

A link into `.git` fails, and a `.git` that is itself a link is graded as a link.
`SKILL.md` or a bundled file that names what the skill holds under `.git` fails: a file git
does not write wherever it is named, one of git's own files only after a program that runs
it (`bash .git/config`; `cat .git/HEAD` passes), and the `.git` folder or a folder in it
when it holds a file git does not write (`cd .git && sh x.sh`). A name is read as a shell
spells it, quotes, backslashes and globs (`.gi?/x.sh`) included, after any prefix
(`$SKILL_DIR/`, `"$VAR"/`, `${VAR}/`, `{baseDir}/`, `$(dirname "$0")/../`). One name looks
up at most 20,000 paths, past which the file naming it fails.

## What it is and is not

Pattern checks over text, run before install. A clean result means none of these shapes was
found, not that the skill is safe: a skill that asks for something harmful in plain,
unremarkable words passes. It executes nothing and fetches nothing, and it does not re-check
a skill after it is installed. The packed-code check reads one file at a time and grades a
loader by what each file holds: a decode in one file and the run in another gives no
SCAN017 finding, an encoded string kept in a separate data file (`.json`, `.bin`) gives
only a warning, and so does a string split into pieces shorter than 512 characters. It also
trips on ordinary code: a file that inlines a base64 asset (a WebAssembly module, an
image, a source map) next to an `eval(`, `(0, eval)(` or `new Function` call and a decode
call fails, and a decode next to an `eval(` without a long string warns, which the
[pre-commit hook](../distribution/pre-commit.md) treats as a failure. Read the file the
finding names. A security tool's own test
fixtures (attack strings it tests against) trip the script checks; read the finding before
acting on it.

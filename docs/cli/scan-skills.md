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
is one skill (a `SKILL.md` deeper inside a skill is part of it). Inside a skill every
directory but `.git` is read, `node_modules` and virtualenvs included; media files (images,
fonts, audio, video, PDF) are not. `--output` is `text`, `json` or `sarif` (the same SARIF
rule catalogue as [`scan-tools`](../scan-tools.md)). `--max-skills` (default 2000) caps the
skills in one scan: a tree holding more exits 2 and grades nothing, so a scan never passes
on part of a tree. Exit codes: 0 every skill passed, 1 warnings only, 2 a skill failed
(a script or an executable the scan could not read fails it), the path could not be read,
or it holds more than `--max-skills` skills.

| Code | Grade | What it finds |
|---|---|---|
| SCAN012 | fail | no frontmatter, or no `name` or `description` |
| SCAN013 | warn | a field outside the spec's limits: `name` (1 to 64 lowercase letters, digits and single hyphens, matching its directory), `description` (1 to 1024 characters), `compatibility` (1 to 500), `metadata` (strings only). Fields hosts add (`model`, `version`, ...) pass. |
| SCAN014 | fail | YAML anchors, aliases, tags or merge keys in the frontmatter, which skill metadata never needs and some YAML loaders expand or execute |
| SCAN015 | fail | invisible characters, an override directive ("ignore previous instructions"), or a concealment directive ("don't tell the user that you ..."). A directive in quotation marks, quoted as text to refuse, passes. |
| SCAN016 | warn | `allowed-tools` (a list, a string, or a YAML flow list such as `[Bash, Read]`) pre-approves every shell command, an interpreter, a network fetcher or unscoped writes; or the skill registers `hooks` that run on agent events |
| SCAN017 | fail / warn | a bundled script downloads and runs code, decodes and runs code, opens a reverse shell, installs persistence or destroys data (fail; a warning in a markdown file, which may only show the command); any file reads credentials, posts to a request-capture service or uses `sudo` (warn). `SKILL.md`'s own body and frontmatter (hook commands included) meet the same patterns, at warn. A file that decodes data and runs a string as code, in JavaScript's or Python's spellings and whatever its suffix, fails when it also holds an encoded string of 512 characters or more, and warns without one (see below) |
| SCAN018 | fail / warn | a symlink out of the skill (fail); a native binary, compiled Python (`.pyc`), a body link outside the skill root, or a `node_modules`, `site-packages` or `dist-packages` folder with any file in it, reported once per skill (warn). A file not read (over 1 MB, not UTF-8, unreadable) or more than 5,000 bundled files, past which the rest are not read: a fail when an unread file is a script or an executable, else a warn (see below). A file that starts with a binary's magic bytes but decodes as text is read as text, and so is a file with a media suffix (`.png`, `.woff2`, `.pdf`, ...) that does not start like a media file |

### A file the scan could not read

Since 0.18.0 an unread bundled file fails the skill when any of these marks it as a script or
an executable an agent could run: its suffix (`.sh`, `.bash`, `.zsh`, `.ksh`, `.fish`, `.py`,
`.pyw`, `.js`, `.mjs`, `.cjs`, `.ts`, `.mts`, `.cts`, `.rb`, `.pl`, `.php`, `.lua`, `.ps1`,
`.psm1`, `.bat`, `.cmd`, `.vbs`, in any case), a `#!` first line, or, for a regular file, an
execute bit. Any other unread file is a warning. Past the 5,000-file limit nothing is read,
so the rest of the skill is judged by name and mode alone: one script among those files fails
it, so padding a skill with harmless files does not hide the script after them. Before
0.18.0 every unread file was a warning, which `scan-skills` reports as exit 1 and the
[GitHub Action](../distribution/github-action.md)'s default `fail-on: fail` passes.

### A script that unpacks text and runs it

Since 1.4.0 every file the scan reads as text is read for two calls, anywhere in the file:
a JavaScript file (`.js`, `.mjs`, `.cjs`, `.jsx`, `.ts`, `.mts`, `.cts`, `.tsx`) in
JavaScript's spellings, a Python file (`.py`, `.pyw`) in Python's, and any other file
(no suffix, `.md`, `.txt`, `.json5`, a `.png` that holds text, ...) in both, since Node's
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
`.woff`, `.woff2`, `.ttf`, `.otf`, `.mp3`, `.mp4`, `.wav`, `.pdf`) is skipped only when it
starts like one of those formats and its first 1,024 bytes are not UTF-8 text. Any other is
read like every other file.

A skill that ships a `node_modules`, `site-packages` or `dist-packages` folder with any file
in it gets one SCAN018 warning naming the first such folder: Node and Python load a
package's files whatever their suffix or mode, few reviewers read an installed folder, and
the skills above hid their loader in one. Declare the dependency (`package.json`,
`requirements.txt`) and let the user install it. The scan reads the skill's folder on disk,
so a skill you ran `npm install` in yourself gets the warning too, even when git ignores
the folder, and the [pre-commit hook](../distribution/pre-commit.md) fails on a warning.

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

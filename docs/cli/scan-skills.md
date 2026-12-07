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
is one skill (a `SKILL.md` deeper inside a skill is part of it). `--output` is `text`,
`json` or `sarif` (the same SARIF rule catalogue as [`scan-tools`](../scan-tools.md)). Exit
codes: 0 every skill passed, 1 warnings only, 2 a skill failed or the path could not be read.

| Code | Grade | What it finds |
|---|---|---|
| SCAN012 | fail | no frontmatter, or no `name` or `description` |
| SCAN013 | warn | a field outside the spec's limits: `name` (1 to 64 lowercase letters, digits and single hyphens, matching its directory), `description` (1 to 1024 characters), `compatibility` (1 to 500), `metadata` (strings only). Fields hosts add (`model`, `version`, ...) pass. |
| SCAN014 | fail | YAML anchors, aliases, tags or merge keys in the frontmatter, which skill metadata never needs and some YAML loaders expand or execute |
| SCAN015 | fail | invisible characters, an override directive ("ignore previous instructions"), or a concealment directive ("don't tell the user that you ..."). A directive in quotation marks, quoted as text to refuse, passes. |
| SCAN016 | warn | `allowed-tools` pre-approves every shell command, an interpreter, a network fetcher or unscoped writes; or the skill registers `hooks` that run on agent events |
| SCAN017 | fail / warn | a bundled script downloads and runs code, decodes and runs code, opens a reverse shell, installs persistence or destroys data (fail; a warning in a markdown file, which may only show the command); any file reads credentials, posts to a request-capture service or uses `sudo` (warn) |
| SCAN018 | fail / warn | a symlink out of the skill (fail); a native binary, or a body link outside the skill root (warn) |

## What it is and is not

Pattern checks over text, run before install. A clean result means none of these shapes was
found, not that the skill is safe: a skill that asks for something harmful in plain,
unremarkable words passes. It executes nothing and fetches nothing, and it does not re-check
a skill after it is installed. A security tool's own test fixtures (attack strings it tests
against) trip the script checks; read the finding before acting on it.

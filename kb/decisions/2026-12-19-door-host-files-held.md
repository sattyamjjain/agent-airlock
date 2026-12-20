---
date: 2026-12-19
decided_by: Sattyam Jain (maintainer), work order; the added hosts and the anchoring are Claude's
recorded_by: Sattyam Jain
area: argument-value-gates
status: accepted
source: session 2026-12-19, the 1.3.5 work order
---
`AGENT_CONFIG_DENY_PATTERNS` holds the hook and MCP files that the docs of the hosts Airlock
has a door for name, plus VS Code's `.vscode/settings.json`, so `SafePath` and
`redirect_deny` refuse a write to them. The MCP files among them that carry a server's environment are in `read_deny` too;
hook files stay readable.

Left out on purpose: generic names (`hooks/hooks.json`, a bare `settings.json`), and files
that steer an agent without being a hook or MCP file (`AGENTS.md`, `CLAUDE.md`,
`.cursor/rules`, `.envrc`, `devcontainer.json`). The guide names that second group as not
held.

One 1.3.2 test changed with it, by the same work order: `cp settings.json .vscode/` was
"ordinary use" and is now refused. This is the exception to "every existing shell test stays
green unchanged", not a new reading of it.

Decided while doing the work (Claude session, under the standing approval): the work order's
list named Codex, Cursor, Copilot, Gemini CLI, Droid, Augment, Devin, Kiro, Junie, Warp,
Cline and goose. The plugin directories of Amp, OpenCode and Kilo Code, their config files,
Amp's settings, Zed's settings, the MCP files of Kiro, Droid and Copilot CLI, Gemini CLI's
extensions, Claude Code's plugin directory, VS Code's user settings and Airlock's own
policy and state directories joined them, because those files run Airlock, hooks or MCP
servers as a hook file does elsewhere. A project's root `opencode.json` and `kilo.json` are
held from writes only: in `read_deny` a glob meets them, and `cat *` was refused. goose's
Windows config and VS Code's macOS and Windows user settings are written `*/AppData/...`
and `*/Library/...`: unanchored, the writers' cut at `AppData` held a project's own
`AppData/` from `cp -r`.

Why: `airlock hook-lint` read these files as ones that run commands, but only Claude Code's
were guarded, so an allow rule for `tee` let an agent rewrite the hook that runs Airlock.

---
date: 2026-12-19
decided_by: Claude session, under Sattyam Jain's standing approval
recorded_by: Sattyam Jain
area: argument-value-gates
status: accepted
source: session 2026-12-19, the 1.3.4 release
---
The 1.3.4 shell readings shipped the way 1.3.3's did: the fixes sat on a local branch, went
into the release PR under neutral wording with tests under neutral names, and were described
in the guide, `src/agent_airlock/CLAUDE.md` and the kb only after PyPI served 1.3.4. The
advisory, GHSA-qv87-69p8-r994, was published after that.

What the advisory counts: each line that gets past a check the guide states. That covers
inline code through words the shell supplies when the line runs (`$_`, positional
parameters, run-time setters, unset and unexported variables, words `nullglob` or `{,}`
removes); an interpreter reading its program from a descriptor or an empty script word;
functions and callbacks the policy did not follow; and a substitution a builtin performs
from a single-quoted value. Arithmetic, `${X@P}`, `unset` of a subscript and quoted
compound values count under "command substitution where the shell performs it". The shell's
command tables (`BASH_CMDS`, zsh's `commands`) count under "setting a variable that changes
which program runs", and zsh's `nameddirs` under the read check. `STTY` counts, although zsh
runs it only when stdin is a terminal.

What it leaves out, though the release fixes it: `python -m` modules that run their own
words or stdin, and writes by programs outside the writer list (sqlite3's files, `python -m
json` and `uu`, zsh's `sysopen` and `mapfile`). Those fall under limits the guide already
named ("what a program does with its input", "a program that writes ... is not one of the
writers"), and hardening a documented limit is public work (2026-12-15 ruling). Option-named
glob values were left out too: #732 had already fixed that family in public.

Why: the 2026-11-01 ruling sends a bypass of a stated check to a private advisory first. An
advisory that also listed documented limits would overstate what earlier versions promised.

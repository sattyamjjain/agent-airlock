---
date: 2026-12-23
decided_by: Sattyam Jain
recorded_by: Claude session
area: call-path
status: accepted (its enforce clause superseded-by 2026-12-26-stdin-shell-options-enforce.md)
source: ruling relayed by the 1.4.0 team lead (Claude session), 2026-12-23 ("Enforce under shadow")
---
Under `SecurityPolicy(enforcement="shadow")` a script a line feeds a shell on stdin counts as a
part the shell policy could not read. The refusal is marked `ShellCommandDecision.unreadable`
and step 2.77 gives it the rule id `shell_command:uninspectable_argument`, as for the other
unreadable lines, so shadow mode refuses it instead of recording it and running it.

What counts: a shell that reads its program from stdin (no `-c` and no script file: `sh`,
`bash -s`, `sh -i` and every other shell the policy knows) on a line that feeds stdin. That
covers a heredoc, a here-string, a pipe (`echo ... | sh`, `curl ... | bash`), `<` and the
other input redirections, `coproc`, and a program feeding what an option or variable starts
(a git or man pager, `split --filter`, `strace -o '|sh'`). A command that opens such a shell
on a fed line counts too: su, runuser, newgrp and sg with no command, a shell behind pkexec,
docker exec or the other shell runners, `sudo -s` / `-i`, `doas -s`, `chroot` with no
command, a runner such as `unshare`, `firejail` or `script` with none. Each counts wherever
the read-on reaches it: inside substitutions, functions and heredoc bodies, in a shell's
`-c` text, and past a refusal shadow mode would otherwise waive.

What stays waivable: a shell with nothing fed to it (`bash`, `sh -s`, `f() { sh; }; f`), a
shell ssh opens on another machine (a line ssh runs is still not read), and an interpreter
or tool that reads stdin (`python3`, `sqlite3`), which is not a shell. The policy reads
whether a line feeds stdin, not which command it feeds, so a shell reading stdin anywhere
on a fed line counts (`cat x | grep y; bash`), as su's check has since 1.2.1. An enforcing
policy refuses all of these as `unanalyzable`, as before; nothing about enforce mode
changes.

This changes one clause of
[2026-12-20-shadow-never-waives-unreadable-shell.md](2026-12-20-shadow-never-waives-unreadable-shell.md),
which said a program a shell reads from stdin, a heredoc or a here-string is not read. The
rest of that decision stands.

Why: the script such a shell runs is input the policy never saw, the same as the other
unreadable lines shadow mode already enforces. Recording it and running it would let a
shadow rollout run any program a line pipes into a shell.

---
date: 2026-12-10
decided_by: Sattyam Jain (maintainer), relayed by forme-48; the origin-only default and refusing before the approver are Claude's design in PR #646
recorded_by: Sattyam Jain
area: argument-value-gates
status: accepted
source: session 2026-12-10; PR #646 (0.18.3)
---
`ShellCommandPolicy.git_remotes` (off unless set) lists the remotes, URLs and paths a git command may name. `shell_command_defaults()` sets it to `("origin",)`. A git command naming anything else, a git subcommand not known to stay local, a `git config` write that reroutes git, or any git command on a line that sets `HOME` or `XDG_CONFIG_HOME` is denied before any approver is asked. `git_remotes=None` restores the 0.18.2 behaviour. The preset's policy hash changed, and the PR body states the change for approvers.

Why: the preset asked before every `git push`, so an approver who granted pushes could let `git push backup --all` through: the exfiltration step of the "backup skill" Unit 42 reported on 2026-12-05.

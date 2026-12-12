---
date: 2026-11-12
decided_by: Claude Code session, flagged to Sattyam Jain as a deviation; merged on his "merge"
recorded_by: Sattyam Jain
area: argument-value-gates
status: accepted
source: session 2026-11-12; PR #479 (0.10.34)
---
An argv list for a program that runs its arguments as shell text (`eval`, `trap`, `alias`, `su`, `runuser`, `sg`, `ssh`, `script`, `flock`, `tmux`, `screen`, `parallel`, or a shell after argv[0]) gets the same substitution check as a command string. ``["eval", "echo `id`"]`` is refused.

Why: wrappers hand commands to `eval` or `su` as argv lists internally, so without it ``sudo su -c 'echo `id`'`` would pass. The work order said not to change the argv path; this was the one deviation, stated in the PR.

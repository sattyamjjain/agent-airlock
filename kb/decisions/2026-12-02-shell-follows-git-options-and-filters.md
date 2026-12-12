---
date: 2026-12-02
decided_by: Sattyam Jain (maintainer), work order; the listed deviations are Claude's
recorded_by: Sattyam Jain
area: argument-value-gates
status: accepted
source: session 2026-12-02; PR #566 (0.10.40); CVE-2026-114496
---
The shell policy follows git subcommand options that run a program (`--upload-pack`, `clone -u`, `--receive-pack`, `--exec`, `difftool -x`, `rebase --exec`, `bisect run`, `submodule foreach`, `clone -c`), sed and awk scripts, `man -P`, `tcpdump -z`, vim's `-c`, and tar options that drop member containment. Where the 1 Dec and 2 Dec orders conflict, the 2 Dec order wins. Claude's deviations, listed in the PR: vim refuses any `-c`, `--cmd` or `+cmd`; a `PAGER=`, `EDITOR=` or similar assignment is judged by the allow list rather than refused; `git ls-remote -u` counts as a launch. `git diff` without `--no-ext-diff` stays allowed, and `git diff --output=FILE` goes through the write-target check.

Why: `allow=("git *",)` admitted `git fetch --upload-pack=id origin` (CVE-2026-114496). vim runs programs through `:lua os.execute()` and `:py3` with neither `!` nor `system(`. Refusing every `git diff` would break ordinary work, so that limit is stated in the docstring instead.

---
date: 2026-11-30
decided_by: Sattyam Jain (maintainer), work order
recorded_by: Sattyam Jain
area: argument-value-gates
status: accepted
source: session 2026-11-30; PR #561 (0.10.39); CVE-2026-138028
---
`ShellCommandPolicy` follows options that name a program: `rsync -e` / `--rsh` / `--rsync-path`, ssh, scp and sftp `-o ProxyCommand` and the other command options, tar `--to-command` / `-I` / `--checkpoint-action=exec=`, `zip -TT`, and the others the man pages name. The outer argv stays a leaf, so `rsync *` must still allow rsync, and the launched command is judged as a shell line. Unknown rsync options are not refused; only the named ones are read. Assignments that change what runs (`RSYNC_RSH`, `TAR_OPTIONS`, `ZIPOPT`, `SSH_ASKPASS` and similar) are refused. Each option spelling is checked against the program's man page on the box, and a difference from the order follows the man page and is stated in the PR body.

Why: bagel-mcp's `allow=("rsync *", "sh *")` admitted `rsync -e "sh -c id" a b:c`, which runs `id`. The order ruled out refusing unknown rsync options: "rsync has hundreds".

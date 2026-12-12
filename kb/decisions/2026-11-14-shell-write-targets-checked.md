---
date: 2026-11-14
decided_by: Sattyam Jain (maintainer)
recorded_by: Sattyam Jain
area: argument-value-gates
status: accepted
source: session 2026-11-14; PR #486 (0.10.35); generalbots/generalbots#2366
---
`ShellCommandPolicy` checks where a command writes. A redirection target that `redirect_deny` names and `redirect_allow` does not is denied, whatever `default` says. A target the shell decides at run time (a `$` value, a glob, a brace, `~user`) is asked about when the policy has an ask rule, else denied. `find`'s write actions (`-delete`, `-fprint*`, `-fls`) need an allow rule that names them. A run of operator characters such as `;>` is split as bash splits it. Released in the same PR, as 0.10.35.

Why: the generalbots#2366 bypass list showed both gaps. On 0.10.34 `ls ;>x rm -rf /` was read as one `ls` command, a real allow-list bypass.

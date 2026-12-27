---
date: 2026-12-27
decided_by: Sattyam Jain
recorded_by: Claude session
area: argument-value-gates
status: accepted
source: 'main session answer "yes", 2026-12-27, relayed by the coordinator'
---
Under `enforcement="shadow"` the shell policy refuses these as unreadable, where it only
recorded them before:

1. A file the line downloads or writes without the policy having read its text, then run by a
   shell (`curl -o f URL; sh f`), as it already refused `./f` and `. ./f`.
2. Such a file used as a shell's startup file (`bash --rcfile f -i`, `--init-file`,
   `BASH_ENV=f bash -c :`, `ENV` for sh).
3. A command built from a substitution and handed to a program that starts it
   (`watch "$(cat f)"`, `flock l -c`, `script -c`, a `!` git alias), written there or as a value
   the line set from one. The rule is eval's
   ([decision](2026-12-26-shadow-eval-of-command-output.md)), with the same shell-setup
   printers.

It never refuses a line an enforcing policy allows, and enforce mode does not change. A file
whose text the line shows is read as before, and `sh script.sh` on a file the line does not
write stays waivable.

Why: a record of such a call could not say what ran, which is the reason shadow mode already
gives for `./f`, eval and a shell's `-c` program. One reading for all of them is easier to
state than an exception for each.

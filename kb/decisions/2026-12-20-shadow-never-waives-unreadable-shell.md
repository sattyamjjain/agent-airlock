---
date: 2026-12-20
decided_by: Sattyam Jain
recorded_by: Claude session
area: call-path
status: accepted (its eval clause superseded-by 2026-12-23-shadow-refuses-ambiguous-lines.md)
source: AskUserQuestion in session, 2026-12-20 about 22:35 IST ("YES, narrow, ships in 1.4.0")
---
Under a shadow-mode policy, a shell command the shell policy could not read at all is refused,
not recorded and run. The ruling is the narrow one: only input the policy did not read counts,
never a line that was only hard to follow, and where the two meet, the narrow reading wins.

What counts: a line or argv holding a NUL character, a value that is neither text nor an argv
(bytes that are not UTF-8 included), a reader failure ("it cannot be read"), and the nesting
limits no ordinary line reaches: more separately judged commands than the budget (64) or known
commands and the text su runs past the character budget, and wrappers, Python modules, expansions or subscripts
nested too deep. A URL whose host no reading can decide (1.3.8) counts too. The decision is marked `ShellCommandDecision.unreadable` and its step-2.77
refusal carries the rule id `shell_command:uninspectable_argument` (a host alone keeps
`shell_command:unreadable_host`), which `_undecidable()` already recognises.

A refusal found first does not hide such a part. After a refusal a shadow-mode policy reads
on only to look for one, past each command it cannot follow, through every further reading
and the commands su runs, and it reads the URL hosts of a reading whose judging stopped;
`evaluate()` marks the call when any argument's command has one. The refusal keeps its words,
so the marked refusal may name another command's rule. Splitting a line into commands reads
past what stops it too (the first review round found that a stop on the same line or before
hid the unreadable part): a substitution is passed over as a word and its text read as a line
of its own, a heredoc body is read where bash reads it, an array the shell runs from is read
past, and an unclosed quote or substitution is itself unreadable, since nothing tells where
its text ends. Only an extended glob or a heredoc the reader cannot place still stops a line;
the lines before it are read when they hold only whole commands. A program a shell runs with
`-c` is read the same way wherever the walk runs that shell, every command around it passed
over whole, and a command stopped by a reason it cannot follow is read on into the program it
starts (an `env`, `nice`, `timeout` or `sudo` option it does not know, a loader variable, a
shell's own unknown option, the line xargs or find hands a shell). `eval`, `trap`, `alias`
and su's or runuser's `-c` line meet a substitution anywhere in their words first; a line ssh
runs, a heredoc's data and a program a shell reads from stdin, a heredoc or a here-string are
not read.

Only a shadow-mode decision reads on, and only within a work budget (four times the work the
decision did, plus a fixed allowance); a refused line it cannot finish reading within that is
marked. An enforcing decision does not read on, so it costs what 1.3.x did (the first review
round measured a 240 KB line at 0.27 s before and 8.7 s with an unbounded read-on in both
modes).

What stays waivable: every other `unanalyzable` reason, including the budgets an ordinary line
can reach (more values, texts or readings of its words, more `file:` text than the check reads,
more module readings than the policy reads),
since a loop over a few files with a `$f` in three options passes the values budget. Enforcing
mode answers as before; only the operator's rule id is new. It ships in the 1.4.0 minor release.

Why: unreadable input is never waived anywhere else in shadow mode, and these lines are input
the policy did not read. The change is kept narrow so that a shadow rollout sees no new
refusals of lines that were only hard to follow.

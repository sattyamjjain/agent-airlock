---
date: 2026-12-23
decided_by: 1.4.0 team lead (Claude session), on two independent reviews
recorded_by: Claude session
area: call-path
status: accepted
source: review round 2 of the 1.4.0 shadow branches, 2026-12-23
---
Shadow mode's read-on reads a line as bash does, and its budget counts the work it does.

A heredoc is placed only where bash places one: none inside `((...))` at a command start,
`$((...))`, `$[...]`, `${...}` or a `name[...]` subscript, which are read whole. Its
delimiter is the word as bash takes it (quotes removed, `$'...'` decoded, `$"..."` as
`"..."`, substitution text kept as written, a carriage return part of the word), and body
lines are compared as written (`<<-` strips leading tabs). A substitution ends where bash
ends it: a command starts after every word that starts one but `in`, `${ ...; }` and
`${| ...; }` close at a `}` where a command starts, and heredoc bodies inside it are read.

Where the scan is unsure (a delimiter that still holds `$`, a backtick or a carriage return,
a body that reaches the end of the text, or a substitution bash 3.2 ends elsewhere), the text
is read a second way too, as commands, and either reading's finding refuses the line. What
was read before a stop is never dropped, and lines are never marked unreadable wholesale,
since that refuses readable lines.

The budget counts characters scanned and the words of each command walked, and the read-on
may spend about twice the decision's work or a step per 16 characters of the command,
whichever is more, plus a fixed allowance, so its time grows with the line. No ordinary line
is cut short by it.

Why: the reviews found lines bash runs that the read-on read as heredoc data or left unread,
ordinary heredoc idioms in a substitution that it refused, and inputs whose read-on time grew
with the square of the line while the budget counted one step.

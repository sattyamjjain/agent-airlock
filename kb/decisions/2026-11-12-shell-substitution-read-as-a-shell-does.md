---
date: 2026-11-12
decided_by: Sattyam Jain (maintainer)
recorded_by: Sattyam Jain
area: argument-value-gates
status: accepted
source: session 2026-11-12; PR #479 (0.10.34)
---
`ShellCommandPolicy` refuses command and process substitution only where a shell performs it: unquoted, inside double quotes, in a comment, in a heredoc line, in text a followed wrapper runs, and in the arguments of a program that runs them as shell text. Single-quoted text is text, as POSIX says. `sudo -s` and `sudo -i` keep the raw marker check, because sudo versions escape those words differently.

Why: the raw check refused ordinary coding-agent work, such as grepping Markdown for a backtick, and the string form of a command disagreed with its argv form.

---
date: 2026-12-26
decided_by: 1.4.0 team lead (Claude session), for the maintainer's review of the 1.4.0 branch
recorded_by: Claude session
area: argument-value-gates
status: accepted
source: 1.4.0 round-2 bug review, 2026-12-26 (finding 1), relayed by the 1.4.0 team lead
---
From 1.4.0 the shell policy reads a shell whose options end with `--` and no word after it,
or with the options' own words after it, as a shell that reads its program from stdin, in
enforce mode as in shadow mode: `sh -s --`, `sh -s x --`, `bash -i --`, `ash -i --` and
`sh -o -- -s`. The first three run what stdin gives them (checked in bash 5.3, bash 3.2,
dash and zsh); every shell refuses `-o --` as an option name, so the last runs nothing. The
policy refuses each as `unanalyzable` ("reads its program from stdin or a terminal"), the
refusal `sh -s` already gets.

This changes enforce decisions on purpose. Through 1.3 these lines were read as a shell
running a script file named by the last word, which `shell_command_defaults()` answers with
`ask` (`script (unread file)`). From 1.4.0 that preset answers `deny` with the rule
`unanalyzable`; a policy whose `default` is `allow`, or one that allows the shell by name,
denied them before (`script (unread file)`) and denies them now under the new rule. Only
`sh -- FILE` names a script after `--`.

This changes the clause of
[2026-12-23-shadow-enforces-stdin-scripts.md](2026-12-23-shadow-enforces-stdin-scripts.md)
that said nothing about enforce mode changes. The rest of that decision stands.

Why: a reading that took `--` or an option's word for a script file asked a person to
approve a file that does not exist while the shell ran a program from stdin. Refusing it is
the reading every supported shell gives, and enforce mode is never weaker than it was.

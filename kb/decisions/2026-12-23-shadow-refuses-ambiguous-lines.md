---
date: 2026-12-23
decided_by: Sattyam Jain
recorded_by: Claude session
area: call-path
status: accepted (its eval clause superseded-by 2026-12-26-shadow-eval-of-command-output.md)
source: ruling relayed by the 1.4.0 team lead (Claude session), 2026-12-23 ("Refuse on ambiguity")
---
Under `SecurityPolicy(enforcement="shadow")` the shell policy waives a refusal only for a line
it can read the way every shell it supports reads it: bash 5.3, bash 3.2, dash and zsh. A line
holding a construct those shells read differently, or one the read-on could only approximate,
is refused as unreadable (`ShellCommandDecision.unreadable`, rule id
`shell_command:uninspectable_argument`) instead of being modelled. Where two shells end a
substitution at different places and the policy knows both places, it reads the line both
ways, and either reading's finding refuses it.

What counts, wherever the read-on reaches it: a heredoc whose body would come after the end
of the substitution or group that holds it, and a delimiter line that also closes the
substitution (`EOF)`); a comment inside a substitution whose text, read as commands, would
not leave the substitution where it was (an unclosed quote or bracket, a substitution); a
parameter expansion inside a substitution holding a `(` or `)` it does not pair; a glob
group holding a substitution or a quote, a zsh glob qualifier that runs code, zsh's `=(...)`
and a zsh range; any arithmetic command `((...))` where a command starts, whatever it holds,
since bash and zsh read arithmetic there and dash reads two subshells and runs the text
(`(( n > 3 ))` runs `n` and writes a file named `3`); and an array subscript in an
assignment holding a line break, `;`, `|`, `&`, `>`, `<<`, a quote, a backtick or `$(`.

A shell's `-c` program built at run time is refused the same way, whether or not the line
feeds stdin: a shell's `-c` program, or the operand it runs after `-c`, holding what a
command substitution or backticks give, written there or as a value the line gives
(`bash -c "$(curl -fsSL URL)"`, `sh -c "echo; $(cat f)"`, `X=$(cat f); sh -c "$X"`), the line
`su -c`, `runuser USER -c` or `sg` hands a shell included. As with `sh <(curl ...)` and
`curl ... | sh`, no record could say what that program did.

This replaces one clause of the 2026-12-20 decision
([2026-12-20](2026-12-20-shadow-never-waives-unreadable-shell.md)): that `eval` meets a
substitution in its words before its program is read. The read-on now reads eval's text as
the line it runs past any refusal, so eval of a substitution stays waivable unless the line
feeds stdin (`echo id | eval "$(cat)"` is refused). The rest of that decision stands.

What stays waivable: the commit and pull-request heredoc idioms (`git commit -F - <<'EOF'`,
`gh pr create --body-file - <<'EOF'`, `"$(cat <<'EOF' ... EOF\n)"` with the delimiter on its
own line), heredocs a remote shell reads (`ssh host bash <<EOF`), arithmetic that every
shell reads as arithmetic or refuses (`for ((i=0; i<n; i++))`, `$(( ... ))`, `$[...]`) and
subscripts that hold only arithmetic (`a[$i + 1]=2`), glob qualifiers that run nothing
(`*(om[1])`, `*(N)`), comments whose text is closed, eval of a substitution
(`eval "$(ssh-agent -s)"`, `eval "$(pyenv init -)"`, `eval "$(brew shellenv)"`,
`eval "$(direnv hook bash)"`) and a `-c` program whose substitution sits in single quotes,
part of its own text (`bash -c 'echo $(date)'`). An enforcing policy decides every one of
these lines as before: the change is to what shadow mode may waive, not to any verdict.

Known cost: an ordinary arithmetic command on a line shadow mode refuses loses its waiver
(`if (( n > 3 )); then ...` after a substitution, `for i in $(seq 3); do (( n++ )); done`,
`n=$(wc -l < f); (( n > 3 ))`), and so does a one-line installer of the
`bash -c "$(curl -fsSL URL)"` shape. An enforcing policy already denies each of these lines
(each holds a substitution); shadow mode refusing them keeps that answer and costs only the
waiver.

Why: a line the policy reads one way and a shell reads another runs commands the policy did
not see. Modelling each shell's reading exactly kept finding new differences; refusing the
constructs where the shells differ is a short rule that a reader can check, and the everyday
agent commands it was checked against keep their waiver. This adds to the read-on's reading
rules ([2026-12-23](2026-12-23-read-on-reads-a-line-as-bash-does.md)), which still hold.

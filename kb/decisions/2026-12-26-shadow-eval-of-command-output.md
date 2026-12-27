---
date: 2026-12-26
decided_by: Sattyam Jain
recorded_by: Claude session
area: call-path
status: accepted
source: AskUserQuestion answer relayed by the 1.4.0 team lead, 2026-12-26 ("Refuse unless setup idiom")
---
Under `SecurityPolicy(enforcement="shadow")` the shell policy refuses as unreadable
(`ShellCommandDecision.unreadable`) a line whose eval, trap or alias runs what a command
printed, unless that command only prints a shell's setup. It counts as such text whether it
sits in eval's own words (`eval "$(curl -fsSL URL)"`, `` eval `cat f` ``,
`trap "$(cat f)" EXIT`) or comes as a `$` value the line set from a command substitution
(`X=$(curl -s URL); eval "$X"`, a declaring builtin's operand, `printf -v`, a loop variable,
an array, `${X:=$(...)}`, a positional parameter the line hands a function or `set`),
followed through the values that name it (`Y=$(cat f); X="$Y"; eval "$X"`). alias counts
as eval here: the text it defines runs when the alias is used, so `alias x="$(cat f)"` is
refused the same way.

The setup printers that stay waivable are one constant, `_SHELL_SETUP_PRINTERS` in
`shell_command_policy.py`: `ssh-agent` (options only), `pyenv init` and
`pyenv virtualenv-init`, `rbenv`, `nodenv`, `goenv` and `jenv init`, `brew shellenv`,
`direnv hook`, `conda shell.bash hook` and `conda shell.zsh hook`, `starship init`,
`zoxide init`, `mise activate`, `rtx activate`, `fnm env`, `thefuck --alias`, and
`gh`, `kubectl` and `helm completion`. A printer matches by its name or an absolute path to
it (`/opt/homebrew/bin/brew shellenv`), then its setup words, then literal words only: a `$`,
a quote, a further substitution, a pipe, a `;` or a line break in the substitution refuses
it, and so does a relative path (`./brew`). Arithmetic (`eval "$((1 + 2))"`) prints no
command's output and stays waivable, as does text in single quotes, which the shell does not
expand before eval runs it (`eval 'echo "$x"'`).

This replaces one clause of the 2026-12-23 decision
([2026-12-23](2026-12-23-shadow-refuses-ambiguous-lines.md)): that eval of a substitution
stays waivable unless the line feeds stdin. The rest of that decision stands. An enforcing
policy decides every one of these lines as before: it already refuses any line holding a
command substitution.

Known limits, left as they are: a `$` program word with no value the line gives
(`$E "$(curl URL)"`) and a program word built by a substitution (`$(echo eval) "$(cat f)"`)
stay waivable, and so does eval of text that runs the output only as a program word, split
into words and not read again as a line (`Y=$(cat f); X='$Y'; eval "$X"`,
`f() { eval '$1'; }; f "$(cat f)"`), as the program-word reading treats `$(which python3)
x.py`. In the other direction, a variable that held a command's output at any point on the
line counts even after a plain assignment replaces it (`X=$(curl URL); X='echo hi';
eval "$X"`), a value set inside eval's own text has no command the policy kept
(`eval "X=$(brew shellenv)"; eval "$X"` is refused), and a printer named through `$HOME`, `~`
or a relative path is refused.

Why: eval runs whatever the substituted command printed, so a record of the line could not
say what ran, as with `sh <(curl ...)` and `curl ... | sh`. The named printers are the
shell-setup idioms people paste into a session every day; their output is the tool's own.

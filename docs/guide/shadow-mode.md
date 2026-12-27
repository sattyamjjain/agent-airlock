# Shadow mode

Shadow mode runs a policy without enforcing it. Each refusal its gates would make is
recorded and the call runs, so you can see what a new policy would block before it blocks
anything.

```python
from agent_airlock import Airlock, AirlockConfig, SecurityPolicy

candidate = SecurityPolicy(
    allowed_tools=["read_file", "search"],
    default_deny=True,
    rate_limits={"search": "100/hour"},
    enforcement="shadow",
)


@Airlock(policy=candidate, config=AirlockConfig(audit_log_path="airlock_audit.json"))
def send_email(to: str, body: str) -> str: ...
```

`send_email` runs, and its audit record says what the policy would have done:

```json
{"tool_name": "send_email", "blocked": false,
 "shadow_refusals": [{"layer": "2:policy", "block_reason": "policy_violation",
                      "rule_id": "tool_not_allowed", "policy_layer": "policy"}]}
```

## Where it shows

- **The audit record**: `shadow_refusals`, one entry per refusal in call-path order, each
  with the step (`layer`), `block_reason`, `rule_id` and `policy_layer`. A call with none
  has no such key, so other records keep their bytes.
- **The decision record**: `verdict` is `"warn"` (not `"allow"` or `"block"`), with the same
  `shadow_refusals`.
- **`on_blocked`**: called for each shadowed refusal with `info["shadow"] = True` and that
  refusal's own `block_reason`. An enforced refusal's call carries no `shadow` key.
- **`airlock audit summarize`**: a `shadow` block counts the calls, and their refusals by
  reason, rule and step.

Each later gate still runs after a shadowed refusal, so one call can record several, and
every call guard runs and records rather than the first that refuses.

## What is never shadowed

Shadow mode does not record these; they refuse as they would under `"enforce"`:

| Step or reason | Why |
| --- | --- |
| Steps 0 to 1 (kill switch, startup hooks, token audience, halt latch, ghost arguments) | they run before there is a policy |
| 2.1 delegation ceiling, and any refusal a delegation chain's policy makes (2.2's post-quantum requirement) | a child's mode cannot relax its parent's policy |
| 2.3 run-guard loops, and a halted run | they stop a runaway run |
| 3 filesystem paths, 4 capabilities and the sandbox requirement, 4.5 argument leases, 5 endpoints | they are the config's gates, not the policy's: a policy cannot waive them |
| the approval binding (arguments changed while the approver decided) | the approval was for other arguments |
| 6.5 at-most-once dispatch | a replayed side effect cannot be undone |
| a frozen policy that was changed | the change could be the switch to shadow mode itself |
| an approver's denial or timeout | a person decided |
| a [quarantine](../cli/quarantine.md) (a call guard's `quarantined` refusal) | it is containment, like the kill switch: the agent, run or tool stays out of service until it is released or the quarantine expires |
| `policy_indeterminate` (a gate that could not decide), and input a gate could not read (nested too deeply, self-containing, an unreadable shape, since 1.3.8 a URL whose host no check can read, and since 1.4.0 a shell command the shell policy could not read: a NUL character, a value that is neither text nor an argv, bytes that are not UTF-8, a reader failure, more separately judged commands than the budget (64) or a line whose known commands and the text su runs outrun the character budget, or wrappers, Python modules, expansions or subscripts nested past their limits) | nothing decided |
| a step-2 denial of a tool an approver would be asked about (`escalate_tools`, or an irreversible tool under `EffectGuard(require_approval_for_irreversible=True)`) | step 2 denies before it weighs the escalation, so shadowing the denial would skip the approver |
| validation errors and sandbox failures | the tool cannot run as called |

An escalation with no approver to ask (`escalation_required`) is shadowed; one with an
approver still asks it. Since 1.4.0 the same goes for a shell command the policy's
`shell_command_policy` refuses (step 2.77): with an approver, it is asked about the command,
as it is about one the rules answer `ask`, rather than the refusal being recorded and the
call run. Its grant runs the call, and the call's `shadow_refusals` name what step 2.77
found. Its denial, timeout or failure refuses the call, and that refusal is an enforced one:
it is not in `shadow_refusals`, and its `on_blocked` call carries no `shadow` mark. An
approver's denial of a shell refusal reports both: `on_blocked` is called once for the
rule's refusal (`shell_command_denied`) and once for the escalation (`escalation_required`).
A refusal that is never shadowed (a URL host no reading decides, a command the policy could
not read) is refused without asking. With no approver the refusal is recorded and the call
runs, as before; that includes a door (`airlock serve`, `check`, `hook`) whose policy names
none, since the stand-in the door installs to hand an escalation to its host is not the
policy's approver. Only that installed object counts as the stand-in: the same class, or a
subclass of it, given as the policy's own approver is asked.

A shell command the policy read but cannot follow (command substitution, inline code, more
values or `file:` text than it reads, as a loop over a few files can give) is shadowed: it
is recorded and runs. An unclosed quote or substitution is not: the policy cannot tell where
its text ends, so a shadow-mode policy refuses it (an enforcing one gives the same refusal
it always did). A refusal found first, on the line or on another argument, does not hide an
unreadable part: a shadow-mode policy reads on past it, past each command it cannot follow,
through each further reading and the commands su runs, and reads the URL hosts of a line it
stopped judging. An enforcing policy does not read on, so it costs no more than in 1.3 and
decides what it did then, with one change: a shell given `--` or an option's word and no
script (`sh -s --`, `sh -s x --`, `bash -i --`) is read as a shell that reads its program
from stdin and refused as `unanalyzable`, as `sh -s` is, where 1.3 read the last word as a
script file and `shell_command_defaults()` asked about it. The read-on has a work budget
that grows with the line: twice the work the decision did or a step for every 16 characters
of the command, whichever is more, for the line as written and again for each other text a
shell may read from it (bash's where a backslash-newline or a lone carriage return joins it,
dash's where those, a `$'` or a `&>` make it differ) and twice more for a line whose heredoc
bodies are only text, which is also read with them left out, plus a fixed allowance of 8,192 steps,
where a step is a command walked, eight of its words, or 64 characters read. The commands
the runners on a line start spend a budget of their own: twice a decision's start budget
(eight characters for each character of the command, plus 4,096), again for each of those
texts. A refused line it cannot finish reading within these is counted as unreadable and
refused; a line that is allowed or asks is not read on.

Splitting a line of text into commands reads past what the policy cannot follow. A command
or process substitution, backticks or `${ ...; }` is passed over as a word, and the text
inside it is read as a line of its own. Its end is where bash ends it: quotes, comments,
`case` commands and heredocs inside it are read, so a `)` in a pattern, a comment or a
heredoc's body does not end it. A heredoc is placed only where bash places one (none inside
`((...))`, `$((...))`, `$[...]`, `${...}` or an array subscript), its delimiter is the word
as bash takes it (quotes removed, `$'...'` decoded), and its body is read where bash reads
it, the substitutions in an unquoted one too; an array the shell runs from (`PS4=(...)`,
`path=(...)`) is read past. So twenty `env` wrappers before or after `: $(:)`, on its line or
another, are refused. Where the policy cannot be sure of a heredoc (a delimiter holding `$`,
a backtick or a carriage return, or a body with no end), or where bash 3.2, which reads no
heredoc, comment or `case` inside a substitution, ends one elsewhere, the line is read a
second way too: the heredoc's text as commands and the substitution ended as bash 3.2 ends
it. A part either reading finds unreadable refuses the line.

Bash 5.3, bash 3.2, dash and zsh read some text differently, and a shadow-mode policy waives a
refusal only for a line it can read the way each of them reads it. So it refuses as unreadable
a line holding, wherever the read-on reaches it:

- a heredoc whose body would come after the end of the substitution or group that holds it
  (`$(cat <<EOF)` with the body on the next lines), or a delimiter line that also closes the
  substitution (`EOF)`); write the delimiter on its own line and the `)` on the next;
- a comment inside a substitution whose text, read as commands, would move the
  substitution's end: an unclosed quote or bracket, or a substitution, in the comment;
- a parameter expansion inside a substitution holding a `(` or `)` it does not pair
  (`${x#)}`);
- a glob group holding a substitution or a quote, a zsh glob qualifier that runs code
  (`*(e:...:)`, `*(+name)`), zsh's `=(...)`, or a zsh range (`<1-2>`);
- an arithmetic command `((...))` where a command starts, whatever it holds: bash and zsh
  read arithmetic there, while dash reads two subshells and runs the text as commands
  (`(( n > 3 ))` runs `n` and writes a file named `3`);
- an array subscript in an assignment holding a line break, `;`, `|`, `&`, `>`, `<<`, a quote,
  a backtick or `$(`.

The commit and pull-request heredoc idioms keep running (`git commit -F - <<'EOF'`,
`gh pr create --body-file - <<'EOF'`, and `"$(cat <<'EOF'` with `EOF` on its own line before
the `)`), and so do arithmetic expansions and loops (`$(( ... ))`, `$[...]`,
`for ((i=0; i<n; i++))`), arithmetic subscripts (`a[$i + 1]=2`), glob qualifiers that run
nothing (`*(om[1])`, `*(N)`) and closed comments. A plain `((...))` command on a line shadow
mode refuses, such as `if (( n > 3 ))` after a substitution, loses its waiver; an enforcing
policy denies that line already. An enforcing policy decides all of these lines as before.

An extended glob still stops the split: that reason decides for the line and every line
after it, and the lines before it, up to the last line break before which only whole
commands stand, are read (a loop or `if` left open, a trailing `|`, or `f()` with its body on
the next line is not whole). A program a shell runs with `-c` is read the same way wherever
the walk runs that shell (`sh -c`, or behind `time`, `command`, `taskset`, `flock`, `runuser -u USER --` and
the like, and the line `script -c`, `flock -c` or `sg` runs), and every command around it is
passed over whole, since their words hold the rest of the program.

A command the policy cannot follow is read on into what it starts: the command again with a
refused `NAME=value` word passed over (`LD_PRELOAD=x sh -c '...'`), the program a later word
names when an option or word stops the reading (`env --bogus sh -c '...'`,
`timeout --bogus 5 sh -c '...'`, `docker run img sh -c '...'`, `strace -f sh -c '...'`), the
line after a shell's `-c` (`bash --rcfile x -c '...'`), and the line `xargs -I{}` or
`find -exec` hands a shell, input placeholder and all. `eval`'s words are read as the line
it runs, whatever stopped `eval` itself, with the values and array elements the line gives
put in (`X=('echo id | sh'); eval "${X[0]}"`, `"${X[@]}"`, `X+=(...)`, `X[1]=...`, zsh's
`set -A X ...`, and a loop's variable or another value that holds an element; an index is read
from 0 as bash counts and from 1 as zsh does, and `$X` as bash's first element and as zsh's
every element). The elements are put in the words of a shell, `su`, `runuser` and `sg` too
(`sh -c "${X[@]}"`). An `eval` of an array's element on a line that feeds stdin is refused, as
the policy is not sure which text the array holds then, and a command whose words take more
than 256 readings of its arrays is not read this way. Also read is the line a `!` git alias runs
(`git -c alias.x='!...' x`). `trap`, `alias`, `su` and `runuser` stop at a substitution
anywhere in their words, before their program is read, except that a `-c` program built at
run time is refused (below). A line `ssh` runs on
another machine is not read, nor is a heredoc's data where the policy is sure it is data:
these stay waivable.

A script the line feeds a shell on stdin is a program the policy does not see, so shadow mode
refuses it as unreadable: `bash <<EOF`, `sh <<< id`, `echo ... | sh`, `curl ... | bash`,
`sh < script.sh`, `coproc sh`, `tee >(sh)`, or a shell a program feeds through an option or
variable (a git or `man` pager, `GIT_PAGER=sh`, `split --filter=sh`). So does a command that
opens such a shell on a line that feeds stdin: `su`, `runuser`, `newgrp` or `sg` with no
command, `sudo -s`, `doas -s`, `chroot` or a runner such as `unshare` or `script` with none,
a shell behind `pkexec` or `docker exec`, and any of these named by a value the line gives
(`X=su; echo id | $X`). So does a shell that reads its program from what the line feeds:
`sh /dev/stdin`, `sh /dev/fd/0`, `. /dev/stdin`, `sh -s --`, `sh -c` with no command
(`echo id | xargs sh -c`), a startup file there (`BASH_ENV=/dev/stdin bash -c :`,
`bash --rcfile /dev/stdin -i`), and a line built from stdin (`sh -c "$(cat)"`,
`eval "$(cat)"`). This holds wherever the read-on reaches the shell: inside substitutions,
functions, heredoc bodies and a shell's `-c` text. A shell with nothing fed to it (`bash`,
`sh -s`, `sh /dev/stdin` alone), one `ssh` opens on another machine, and an interpreter or
tool that reads stdin (`python3`, `sqlite3`) stay waivable. The policy reads whether a line
feeds stdin, not which command it feeds, so `cat x | grep y; bash` is refused too. An
enforcing policy refuses every one of these as `unanalyzable`: it did so before 1.4.0 for
all but `sh -s --` and its kin (`sh -s x --`, `bash -i --`), which it now refuses too.

A program word the shell decides as it runs is read the same way: a command substitution
or backticks (`$(true) sh`, where an empty one leaves the next word the program), a `$`
word with no value the line surely gives (`$E sh`, `$SHELL`, `"$0"`, a positional
parameter), and the input `find` or `xargs` puts in place of a word (`find ... -exec {}
\;`). On a line that feeds stdin any of them may be a shell that reads what the line feeds,
so it is refused as unreadable; on any line the words after it are read as the command it
may run (`$(true) sh -c 'echo id | sh'`). With nothing fed, or a value the line gives, it
stays waivable (`$(which python3) x.py`, `X=grep; echo $(date) | $X a`).

After a refusal the read-on also reads every command an enforcing policy decides on its own: a
program in another spelling (`SH`), one a glob, a brace or an alias names, a value put in
`eval`'s or a child shell's text, and a file the line writes and sources.

A variable that holds what stdin gave, or a value naming one, is a script the policy does
not see when eval, trap, alias, a shell's `-c` text or a program word runs it: one `read`,
`mapfile`, `readarray` or zsh's `vared` sets (their default `REPLY` and `MAPFILE` too), or a
command substitution's output on a line that feeds stdin (`echo id | { read x; eval "$x";
}`, `while read x; do sh -c "$x"; done < list`). Shown or passed as an argument
(`read x <<< hi; echo "$x"`, `... | while read f; do wc -l "$f"; done`) it stays waivable.

A file the line writes a heredoc body or a here-string into (`cat > f <<'EOF'`, `tee f <<<
...`) and then runs or sources (`sh f`, `. ./f`, `./f`) is read as the script it is, so a part the
policy cannot read there is refused. A file the line writes and then sources (`. ./f`), runs
by a path (`curl -o f URL; ./f`), hands a shell as its script (`curl -o f URL; sh f`,
`sudo bash f`) or as its startup file (`bash --rcfile f -i`, `BASH_ENV=f bash -c :`) is
refused as unreadable when the policy does not read its text; what a plain `echo` or `printf`
writes to such a file is read. For the shell and the sourced file a copy or an edit on the
line counts as a write (`cp a f; sh f`). `sh` on a file the line does not write, or writes
only afterwards, stays waivable. On a line that feeds stdin, a shell running a link the line makes straight
at stdin (`ln -s /dev/stdin s; sh s`) reads stdin.

zsh reads some lines its own way. A form only zsh reads (`foreach`, `repeat`, the short
`for i (1 2) CMD`, `if [[ X ]] CMD`, first in a command or after `then`, `do`, `else`, `{`
or `time`, and a `}` that ends a group after a word, as in `{ sh }` or `() { sh }`) is
refused as unreadable, since the policy cannot say which shell's reading
runs. `=sh`, `$commands[sh]` and `${commands[sh]}` are read as the program sh. These forms
are read in a command a shell parses, not in an argv the policy is given as words, which runs
without a shell (`["{", "sh", "}"]` names the program `{`), nor in the command a program such
as `nice` or `env` runs (`nice { sh }`).

A shell's `-c` program that the line builds as it runs is refused as unreadable whether or
not the line feeds stdin: one holding what a command substitution or backticks give, written
in it or as a value the line gives (`bash -c "$(curl -fsSL URL)"`, `sh -c "echo; $(cat f)"`,
`X=$(cat f); sh -c "$X"`, an array's element, `X=($(cat f)); sh -c "${X[0]}"`), with the
operand a shell runs after `-c` and the line `su -c`, `runuser USER -c` or `sg` hands a
shell. No record could say what that program ran. Text in
single quotes is the program's own, so `bash -c 'echo $(date)'` stays waivable.

The same holds for eval, trap and alias (whose text runs when the alias is used) run on
what a command printed, written in their words (`eval "$(curl -fsSL URL)"`,
`` eval `cat f` ``, `trap "$(cat f)" EXIT`) or as a value the line set from a substitution
(`X=$(curl -s URL); eval "$X"`, `local X=$(cat f)`, `printf -v X`, a loop variable, an
array, `${X:=$(cat f)}`, a positional parameter the line hands a function or `set`, and any
value that names one of these). Such a line is refused as unreadable unless each substituted
command only prints a shell's setup, as one of these does:

| Program | Its setup words |
| --- | --- |
| `ssh-agent` | options only (`ssh-agent -s`, `ssh-agent -c -t 3600`) |
| `pyenv` | `init`, `virtualenv-init` |
| `rbenv`, `nodenv`, `goenv`, `jenv` | `init` |
| `brew` | `shellenv` |
| `direnv` | `hook` |
| `conda` | `shell.bash hook`, `shell.zsh hook` |
| `starship`, `zoxide` | `init` |
| `mise`, `rtx` | `activate` |
| `fnm` | `env` |
| `thefuck` | `--alias` |
| `gh`, `kubectl`, `helm` | `completion` |

The program may be named or given by an absolute path (`eval "$(/opt/homebrew/bin/brew
shellenv)"`), and literal words may follow its setup words (`eval "$(pyenv init - bash)"`).
A `$`, a quote, a further substitution, a pipe, a `;` or a line break in the substitution
refuses the line, and so does a relative path (`./brew shellenv`). Arithmetic
(`eval "$((1 + 2))"`) and text in single quotes, which the shell does not expand before eval
runs it (`eval 'echo "$x"'`), stay waivable. An enforcing policy refuses each of these lines
as `unanalyzable`, as it did before 1.4.0.

The same rule holds for a command line another program starts: `watch "$(cat f)"`,
`flock l -c "$(cat f)"`, `script -c "$(cat f)"`, `git -c alias.x="!$(cat f)" x`, and each with
a value the line set from a substitution (`X=$(cat f); watch "$X"`). So
`flock l -c "echo $(date)"` is refused, as eval of that text is, while `watch 'echo $(date)'`,
`git -c user.name="$(whoami)" commit` and a substitution in a word that is not part of the
line it starts (`flock "$(mktemp)" -c 'ls'`) stay waivable.

Text a line has the shell evaluate again is read on the same way. A value the line gives a
variable that the shell evaluates again is refused as unreadable when it holds a command
substitution, a backtick or a subscript that expands a value, followed through the names in
it: `x='$(id)'; : "${x@P}"`, zsh's `${(e)x}` (and `${(e)${x}}`, `${(e):-$x}`, any text
after the flags), zsh's `print -P $x`, which a startup file's `PROMPT_SUBST` makes run
substitutions, and arithmetic over `x='a[$(id)]'` in `(( x ))`, `$((x))`, `let`,
`[[ $x -eq 1 ]]`, `test -v`, `unset`, `printf -v "$x"`, `read "$x"`, `declare -i y=x` and
`for ((i=x;0;))`. So does a name the shell reads from such a value: a declaring builtin's
operand spelled with `$` (`declare "$x=1"`, `typeset`, `export`, `local`), a nameref's
target (`declare -n r=$x`) and the words `compgen -W "$x"` expands. A plain subscript
(`a[1]`) stays waivable outside a `((...))` command. So is a process
substitution a shell runs as its script, its sourced file or its startup file
(`sh <(curl ...)`, `source <(...)`, `. <(...)`, `BASH_ENV=<(...) bash -c :`), a script the
line builds as it runs; one a program reads as a file (`diff <(ls) <(ls a)`) stays
waivable.

A URL whose host no reading can decide is read further than that. Since 1.3.10 the walk reads
every command of a line and of a program a command runs (a shell's `-c` text, the line `ssh`
or `docker run` runs) past a refusal there, and such a host is then the refusal's own reason,
`shell_command:unreadable_host`, which shadow mode never waives and enforce mode reports in
place of the first reason: `sh -c 'curl http://[::1]x/; echo $(id)'` is refused for the host.

## Per-guard shadow and warn modes

A single guard can shadow inside an enforcing policy:
`GuardBinding(guard, mode="shadow")`, or a preset's `attach(policy, mode="shadow")`. A gate
configured to warn records its findings the same way under any policy: `ToolArgSinkGuard`
and `SequenceGuard` with `mode="warn"` / `action="warn"`, `ActionContradictionGate` with
`action="warn"`, and an `AmplificationBudget` with `action="warn"`.

## Moving to enforce

`enforcement` joins the frozen policy digest when it is `"shadow"`, so switching a frozen
policy between modes is a policy change. Under delegation, a child of an enforcing parent
must enforce. When the shadow records show only the refusals you expect, set
`enforcement="enforce"` (the default) or drop the field from your
[policy file](policy-file.md).

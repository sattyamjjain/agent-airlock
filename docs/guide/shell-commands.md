# Shell commands

Since 0.10.29 a `ShellCommandPolicy` decides what an agent's shell tool may run: allow,
ask, or deny, by rule. Until then nothing judged the command beyond `ToolArgSinkGuard`'s
metacharacter screen, and an allowlist of the first word lets `env rm -rf /` through,
since `env` is harmless on its own.

```python
from agent_airlock import Airlock
from agent_airlock.policy_presets import shell_command_defaults


@Airlock(policy=shell_command_defaults()["policy"])
def run_shell(command: str) -> str:
    ...
```

## The preset

`shell_command_defaults()`:

| | Commands |
| --- | --- |
| allow | `git status`, `git log`, `git diff`, `rg`, `ls`, `cat` |
| ask | `git push`, `git commit`, `sudo`, `doas` |
| deny | a recursive `rm`, a force push (`--force`, `-f`, a `+refspec`), `find -delete`, `rg --pre` |
| refused whatever the rules say | a shell or interpreter reading its program from a pipe (`curl ... \| sh`), and the rest of what the policy cannot follow (below) |
| denied by where it writes | a redirection to a device or system path (`cat /dev/zero > /dev/sda`, `ls > /etc/cron.d/x`) or to a file git or a coding agent runs from (`git diff --output=.git/hooks/pre-commit`), the `redirect_deny` default (below) |

Anything else gets `default`, `ask` in the preset: the policy's approver decides, and with
no approver registered the call is refused. `rg --pre` is denied because it runs a command
on every file it searches.

## How a command is read

The command is split into words the way POSIX `sh` reads quoting, never by running a
shell: `echo 'a; rm -rf /'` is one command, and `ls; rm -rf /` is two. A line is split at
`;`, `&&`, `||`, `|`, `&` and newlines, a `#` comment is dropped, and redirections are not
words. A run of operator characters is read as the operators a shell reads in it, so
`ls ;>x rm -rf /` is `ls`, then `rm -rf /` writing to `x`. Every command of the line is
judged.

Since 0.10.35 the policy also reads where a command writes. A redirection that writes
(`>`, `>>`, `>|`, `&>`, `&>>`, `<>`, and `>&` to a file) has its target checked against
`redirect_deny` and `redirect_allow` (below), after the deny rules and whatever `default`
is: with `echo` allowed, `echo x >/dev/sda` is still denied. `2>&1`, `>&2` and `>&-` move
or close a descriptor, and `<`, `<<` and `<<<` only read. An absolute target is read with
`.` and `..` resolved, so `/tmp/../dev/sda` is `/dev/sda`. A target the shell decides
when it runs (a `$` value, a glob, a brace expansion, `~user`) is asked about when the
policy has an `ask` rule, and denied when it has none. Redirections in the line a wrapper
runs (`sh -c`, `watch`, a `git -c` command key) are read the same way.

`find`'s write actions (`-delete`, `-fprint`, `-fprint0`, `-fprintf`, `-fls`) need an
`allow` rule that names them: `find` admits `find . -name '*.py'` but not `find / -delete`,
which `find -delete` admits. A `find` that also runs `-exec` is checked the same way.

Wrappers are followed to the command they launch, and both are judged:

| Wrapper | What it launches |
| --- | --- |
| `env`, `nohup`, `timeout`, `nice`, `ionice`, `stdbuf`, `setsid`, `chroot`, `busybox`, `sudo`, `doas` | the command after their own options |
| `xargs` | its command (`echo` when it has none) |
| `find -exec`, `-execdir`, `-ok`, `-okdir` | each command up to its `;` or `+` |
| `sh -c`, `bash -c`, `zsh -c` and the other shells; `watch` | the line they run |
| `python -m mod` | `mod`, as a command |
| `git -c key=value` | for a key that names a command (`core.sshCommand`, `core.pager`, `credential.helper`, ...), that command |
| `rsync -e`, `--rsh`, `--rsync-path` | the remote shell it names, and the command it runs on the remote end |
| `ssh`, `scp`, `sftp -o` `ProxyCommand` / `LocalCommand` / `KnownHostsCommand` / `XAuthLocation` | that command or program (`ProxyCommand=none` launches nothing) |
| `scp` and `sftp -S`, `-D` | the program they connect with, the local SFTP server |
| GNU `tar --to-command`, `-I` / `--use-compress-program`, `--checkpoint-action=exec=`, `-F` / `--info-script` / `--new-volume-script`, `--rsh-command`, `--rmt-command` | that command |
| `zip -TT`, `--unzip-command` | the command it tests the archive with |
| `git fetch` / `pull` / `ls-remote` / `clone --upload-pack` (`clone -u`), `push --receive-pack` / `--exec`, `archive --exec`, `difftool -x` / `--extcmd`, `rebase --exec` / `-x`, `bisect run`, `submodule foreach`, `grep -O`, `send-email --to-cmd` / `--cc-cmd` / `--header-cmd` / `--sendmail-cmd` | that command |
| `git clone -c` / `--config` | as `git -c` |
| `man -P` / `--pager`, `-H` / `--html` (attached); `tcpdump -z` | the pager, browser or rotation program |
| `PAGER=`, `MANPAGER=`, `BROWSER=`, `EDITOR=`, `VISUAL=` in front of a command | the program the variable names |

The last five rows are options that name a program (0.10.39). The command itself is still
judged by its own rules, and what the option runs by its rules too, so
`rsync -e "ssh -p 2222" a b:c` needs both `rsync` and `ssh` allowed. Until 0.10.39
`allow=("rsync *", "sh *")` admitted `rsync -e "sh -c id" a b:c`, which runs `id`: bagel-mcp's
`run_pipeline` put model text into rsync's options
([CVE-2026-138028](https://nvd.nist.gov/vuln/detail/CVE-2026-138028), CWE-88). Options are
read wherever these programs read them (after the files too, abbreviated long options for
GNU tar and zip; ssh's before the destination and again after it, up to the remote command).
macOS `tar` is bsdtar, where `-I` is `-T` (a list of files): the policy reads `-I` as GNU
tar's compress program, so `tar -I list.txt` is denied unless `list.txt` is allowed.

The rows after those are 0.10.40's. A git subcommand's own options can name a program:
codebase-memory-mcp put model text into git's options
([CVE-2026-114496](https://nvd.nist.gov/vuln/detail/CVE-2026-114496), CWE-88), and
`git fetch --upload-pack=id origin` runs `id`, so until 0.10.40 `allow=("git *",)` admitted
it. git's abbreviations (`--upl=`) and options after the operands are read too. A file a
git option names is checked as a redirection's target is (`redirect_deny`,
`redirect_allow`): `--output` on `diff`, `log`, `show` and `format-patch`, `archive -o`, and
`format-patch -o DIR`, read as a file in `DIR`. So `git diff --output=~/.bashrc main` is
denied and `git diff --output=/tmp/x main` is allowed, as `git diff main > /tmp/x` is.
Since 0.10.41 `redirect_deny` also holds the files git and coding agents run from, in any
directory: `.git/hooks/*`, `.git/config` (`core.hooksPath`, `core.fsmonitor` and
`core.sshCommand` name programs) and husky's `.husky/*`, with the rest of `SafePath`'s
agent-config list (`.mcp.json`, `.claude/settings.json`, `.vscode/tasks.json`,
`~/.gitconfig`). Until then `allow=("git *",)` admitted
`git diff --output=.git/hooks/pre-commit main` and `git format-patch -o .git/hooks HEAD~1`,
and with `echo` allowed, `echo x > .mcp.json` was written.
`PAGER=cat man ls` needs `cat` allowed. sed, awk, man, tcpdump and vim run commands from
their scripts or options in the same way, and are read for them:

- sed: a script with `e`, `s///e`, `w`, `W`, `s///w`, `r` or `R`, a script from a file
  (`-f`) and one the policy cannot read are refused, unless `--sandbox` is given (GNU sed
  rejects those commands itself then). The script is every `-e`, else the first operand;
  BSD sed's `-i ''` suffix is read as BSD sed reads it;
- awk: `system()`, a pipe (`print | "cmd"`, `"cmd" | getline`, gawk's `|&`) and gawk's `@`
  are refused, and so are `-f`, `-i`, `-l`, `-E` and mawk's `-W exec`, whose code the
  policy cannot see. A file `print >` names as a string is checked as a write; one named
  by an expression is refused. `gawk --sandbox` clears the refusals, for `gawk` only: BWK
  awk, macOS's `awk`, ignores an option it does not know and runs the program;
- vim, vi, nvim and the rest of the family: `-c`, `--cmd`, `+cmd`, `-S`, `-s`,
  `--remote-send`, `--remote-expr` and nvim's `-l` run editor commands, and `-u` / `-U`
  load a vimrc, so each is refused (`+`, `+N`, `+/pattern` and `-u NONE` are not); `-e`,
  `-E` and `ex` read commands from stdin and are refused too. Keys piped into a plain
  `vim` are not read: the policy does not see stdin;
- tar: `-P` / `--absolute-names` (bsdtar `--insecure`) in any mode, and a `--transform` or
  bsdtar `-s` renaming that starts with `/` or holds a `..` segment, let a member land
  outside the directory: refused. This is shell tar only; node-tar's library bugs are out
  of a tool-call guard's view.

`git diff` with no `--no-ext-diff` still runs a `diff.external` program set in config; it
stays allowed, or every `git diff` would be refused. `--ext-diff` is refused.

`git`'s global options (`-C dir`, `--no-pager`) are skipped, so a rule for `git status`
matches `git -C repo status`. A program is matched by its name only when it is a bare name
or sits in a system directory (`/usr/bin/git`): `./git` is not `git`.

What the policy cannot follow is refused, whatever the rules say:

- command or process substitution (`$(...)`, backticks, `<(...)`, `>(...)`) where the
  shell performs it: unquoted, inside double quotes, in a line with a heredoc (`<<`), in
  the text a followed wrapper runs (`bash -c`, `sudo -s`, `watch`, `find -exec sh -c`,
  a `git -c` command key), and in the arguments of a program that runs them as shell
  text (`eval`, `trap`, `alias`, `su`, `runuser`, `sg`, `ssh`, `script`, `flock`, `tmux`,
  `screen`, `parallel`, or a shell named later in a command the policy does not follow,
  such as `docker exec c sh -c`), and in a comment. Single-quoted text is text, as it is
  to the shell, so `` grep '`' a.txt `` and `` sed -n '/`/p' a.txt `` are judged by the
  rules like any other command;
- inline code: `python -c`, `node -e`, `perl -e` and `-c`, `ruby -e`;
- a shell or interpreter with no program to read but stdin or a terminal: `sh` in a pipe,
  `bash -s`, `sudo -i`, `doas -s`, `chroot` with no command;
- an option a wrapper's parser does not know, since guessing could take the command for
  an option's value;
- setting a variable that changes which program runs or how it loads (`PATH`,
  `LD_PRELOAD`, `PYTHONPATH`, any `GIT_*`, since 0.10.39 `RSYNC_RSH`,
  `RSYNC_CONNECT_PROG`, `RSYNC_SHELL`, `TAR_OPTIONS`, `ZIPOPT`, `ZIP` and `SSH_ASKPASS`, and
  since 0.10.40 `MANOPT`, `LESSOPEN` and `LESSCLOSE`), as `NAME=value cmd` or through `env`;
- `ssh`, `scp` or `sftp -F` with a config file other than `/dev/null` or `none`, which can
  set ProxyCommand; `ssh -I` and `-o PKCS11Provider=` / `SecurityKeyProvider=`, which load a
  library; an old-style `tar` first word holding `I` or `F` (`tar xIf p a.tar`), whose
  values the policy cannot match up;
- `git --config-env`, `--exec-path=`, an alias or `include.path` set with `-c` (or
  `clone -c`), and any `-c` key the policy does not know to be harmless; `git clone` /
  `init --template`, whose hooks the policy cannot see, and `--ext-diff` (0.10.40);
- the sed, awk, vim and tar forms in the list above (0.10.40), and `man -C`, a man-db
  config that can define the pager.

A script file is held, not followed: `sh FILE`, `/bin/sh FILE`, `bash -x FILE` and
`bash -- FILE` run text the policy never reads. Since 0.10.37 such a command is asked about
when the policy has an ask rule and denied when it has none, the way an undecided redirect
target is. An allow rule that names the exact path, with no glob, still allows that file:

```python
ShellCommandPolicy(allow=("sh ./scripts/ci.sh",))  # allows sh ./scripts/ci.sh only
```

Until 0.10.37 the shell was judged as itself, so `allow=("sh *",)` admitted
`sh /tmp/x/cmds.txt`, a file the model could have written. An interpreter running a script
(`python script.py`) is still judged as the interpreter.

## Rules

A rule is words, then options: `git push --force` matches a command whose program is
`git` and whose next word is `push`, with `--force` anywhere after. Each part is a
case-sensitive glob. A part starting with `-` or `+` may sit anywhere after the words, and
a rule cannot put a word after an option, so it cannot name an option's value.

- A `deny` rule matching any command of the line refuses it. That includes a wrapper, a
  command it launches, and a command an unknown wrapper puts later in the line, such as
  `strace rm -rf /`. A denial depends only on the command, so a retry, or an approver who
  would say yes, gets the same answer.
- An `ask` rule escalates to the policy's `approver` (rule `shell_command`). With none
  registered, the call is refused as `escalation_required`.
- Otherwise every innermost command must match an `allow` rule, or be named by an `ask`
  rule. Anything else gets `default`.

A line with a `$` expansion outside single quotes (`ls $HOME`) is allowed by no rule,
since the shell decides its words later: an `ask` rule naming it, or `default`, decides.

The refusal names the program, never the rule or the whole command: `policy_violation`
with `violation_type` `shell_command_denied`, or `shell_command_unanalyzable` saying what
could not be followed. The decision record's layer is `2.77:shell_command`.

## Settings

| Setting | Default | |
| --- | --- | --- |
| `allow`, `ask`, `deny` | `()` | rule strings |
| `default` | `"deny"` | the verdict for an innermost command no rule names |
| `command_args` | `("command", "cmd")` | the arguments holding the command: a string is a shell line, a list of strings one command's argv |
| `tools` | `()` | tool-name globs to apply it to; empty means every tool with one of `command_args` |
| `redirect_deny` | `/dev/*`, `/etc/*`, `/boot/*`, `/sys/*`, `/proc/*`, `/bin/*`, `/sbin/*`, `/usr/*`, `/lib/*`, `/lib64/*`, `/var/spool/cron/*`, `~/.ssh/*` and `.ssh/*` anywhere, `~/.bashrc`, `~/.bash_profile`, `~/.profile`, `~/.zshrc`, and the places `SafePath` refuses because they start a program again (shell start files, cron, launchd, systemd, `authorized_keys`, Python startup hooks) or a coding agent, an IDE or git runs from (`.mcp.json`, `.claude/settings.json`, `.vscode/tasks.json`, `~/.gitconfig`, `.git/hooks/*`, `.git/config`, `.husky/*`), in any directory | globs (`*` crosses `/`, matched whatever the case) of paths a redirection may not write; `()` turns the redirection check off |
| `redirect_allow` | `/dev/null`, `/dev/stdout`, `/dev/stderr`, `/dev/tty`, `/dev/fd/*` | globs under `redirect_deny` a redirection may still write |

## With the argument screen

`ShellCommandPolicy` reads pipelines and lists. `ToolArgSinkGuard` (step 2.75) refuses
shell metacharacters in an argument outright. With both on, the screen runs first, so
`ls; git status` is refused as `tool_arg_sink` even though the policy would allow each
command.

## What it does not see

- A repository's own config: an alias, pager or hook defined in `.git/config` runs
  whatever it names. Only the command line is read.
- What a program does with its input. An `allow` rule for an interpreter
  (`python *`) admits any script it runs.
- A wrapper not in the table is judged as the command itself. Only `deny` and `ask` rules
  look past it.
- A program that writes to a path in its own arguments (`tee`, `dd of=`, `cp`, `install`,
  `sed -i`) is judged by its rules, not by `redirect_deny`: deny those programs if where
  they write matters.
- A relative redirection target is not resolved against a working directory, and a
  symbolic link is not followed: `> ../../etc/passwd` and `> link-to-a-device` are judged
  as written. `redirect_allow` is case-sensitive. The system paths are Linux's: on macOS,
  where `/etc` is `/private/etc`, add the paths you need to `redirect_deny`.
- With `default="allow"`, a command no rule names is allowed: `find / -delete` included.
  Add `find -delete` to `deny` in a deny-list policy.

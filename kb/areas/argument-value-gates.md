---
owners: [Sattyam Jain]
last_verified: 2026-12-12
---
# Argument value gates

These gates read what is inside a tool call's arguments: shell commands, strings headed
for a shell or an installer, function names a tool dispatches on, secrets, URLs,
filesystem paths, and the actions of computer-use, memory, egress and payment tools. The
network airgap and the DNS pin then hold a running tool to what was checked. Each gate is
off until a policy turns it on.

One gate is the tool's, not the policy's: step 2.74 (1.3.0) holds an argument the tool marks
`path_segment` to one URL path segment, whether or not there is a policy (a shadow-mode
policy records it instead of refusing, as it does step 2.75).

The mechanics are steps 2.74 to 2.78, 3, 5 and 7 in `src/agent_airlock/CLAUDE.md`, and the
guides `docs/guide/shell-commands.md`, `shell-and-installer-arguments.md`,
`dispatch-arguments.md`, `argument-secrets.md` and `agent-actions.md`. How arguments are
walked, and argument roles, are on [call path](call-path.md). The read-only SQL guard and
the filter-eval guard live in `mcp_spec/` ([MCP spec guards](mcp-spec-and-cve-guards.md)).
Install commands and package specs are [package install checks](package-install-checks.md).

## Rules every value gate follows

- Every argument is read, positional and nested ones included
  ([why](../decisions/2026-10-10-value-gates-read-every-argument.md)).
- Unreadable input is refused, never skipped: too deep, holding itself, or a shape the gate
  cannot read ([why](../decisions/2026-10-02-guards-read-every-shape-or-refuse.md)). The
  Phase 5 guards failed this at review and were fixed before 0.17.0 shipped: AP2 allowed any
  payment under a mandate it could not read, and computer use passed key sequences,
  `Super_L` key names and unreadable coordinates.
- A refusal tells the model the argument and the kind of problem, never the whole value and
  never the deny rule ([why](../decisions/2026-10-17-refusals-show-only-the-positive-space.md)).
  `ToolArgSinkGuard` also names the offending token
  ([why](../decisions/2026-10-29-tool-arg-sink-refusal-names-the-token.md)). The shell
  policy's matching rule goes to the log only.
- What a gate cannot follow, it asks about or denies. It never guesses an allow.
- Over-refusal on ordinary coding-agent work is a bug too: grepping Markdown for a backtick
  must not be refused as substitution.
- A shared list has one home: metadata addresses in `safe_types._CANONICAL_METADATA_IPS`
  (task and pod credential addresses count; each names the page it was read from; Azure's
  168.63.129.16 is left out on purpose, a public address with other uses),
  metadata host names in `safe_types._METADATA_HOSTNAMES`, injected-directive and
  dangerous-shell text in `_risky_text.py`, http(s) host reading in `_url_host.http_host`.

## Shell commands (`ShellCommandPolicy`, step 2.77)

It splits a command with its own POSIX scanner, never a shell, follows wrappers to the
commands they launch, and decides with allow, ask and deny rules. Deny and ask rules match
anywhere in the line; every innermost command must match an allow rule, or `default` decides.

- Substitution is refused only where a shell performs it; single-quoted text is text
  ([why](../decisions/2026-11-12-shell-substitution-read-as-a-shell-does.md)). Argv lists
  for programs that run their arguments as shell get the same check
  ([why](../decisions/2026-11-12-argv-lists-of-shell-running-programs.md)).
- Where a command writes is checked against `redirect_deny` and `redirect_allow` whatever
  `default` says, and `find -delete` needs an allow rule naming it
  ([why](../decisions/2026-11-14-shell-write-targets-checked.md)). The default deny list
  covers system paths, every persistence pattern and, since 0.10.41, every agent-config
  pattern, `.git/hooks/*`, `.git/config` and `.husky/*` among them, since 1.3.5 the hook,
  plugin and MCP files the door hosts' docs name, VS Code's settings and Airlock's own
  policy and state directories
  ([why](../decisions/2026-12-19-door-host-files-held.md)), and since 1.3.2 git's
  metadata (`.git`, `commondir`, `config.worktree`, a submodule's or worktree's config and
  hooks) and the Homebrew, Linuxbrew, MacPorts and conda system `gitconfig`. Since 1.3.2
  the paths writers name in their arguments (`cp`, `mv`, `install`, `ln`, `rsync`, `scp`,
  `tee`, `dd of=`, `sed -i`, `tar -C` / `-c`, `unzip -d`, `7z`, and their backups and
  option-named files) meet the same check, each read as a file, and as a directory when the
  command may fill it with names the line does not show (mv, ln, ditto, an extraction, a
  recursive or archive copy, a glob or unnamed `find` `{}` source; the root and a home
  included). A plain copy of named files is read by those names (`cp x ~/` and
  `cp extensions.json .vscode/` are allowed), and a backup named after its source as that
  file; a redirection stays file-only. Brace words, zsh's `=cp` and loopback scp / rsync
  targets are read for writers only: deny rules keep 1.2.0's reading of a word the shell
  makes. ssh's `-E` and `UserKnownHostsFile` are read where the line spells them, and
  ssh's `$` words never hold it. A relative write under a directory
  the line cannot follow is held, as a read there is, and so is a writer's word the shell
  decides (`mv $X`, `tee "$LOG"`, `cp "$f" dir/`: it may become an option, several words
  or a name like `.git` inside `dir/`). A `$HOME` or `$PWD` path is no option and is read
  for the deny list, but as a target it stays undecided, as `> "$HOME/x"` was: deciding it
  would lower a 1.3.1 verdict. A value the line gives is put in
  ([why](../decisions/2026-12-18-writers-destinations-meet-redirect-deny.md)). Since 1.3.3
  more writers (curl, wget, sort, uniq, perl / ruby `-i`, patch, split, csplit, base64,
  iconv, truncate, sponge, xxd, openssl, ssh-keygen, the compressors) are read, judged
  after the URL, git-remote and quantum checks so a 1.3.2 rule keeps naming its line;
  a `$` path of ssh-keygen or openssl is left to the quantum check. A link the line makes
  and writes through is followed, ssh's sockets are writes, a backup-named destination of a
  filling command is a directory too, an option-named glob is held (`./*` and `--` are the
  way out; `unzip` reads an option after `--`, so only `./*` helps there; since 1.3.4 also
  a glob a loop or assignment hands an interpreter's options, `X=*.js; node $X`), and a runner
  (`unshare`, `flock`, `systemd-run`, `script` ...) has its command walked, a bare shell it
  would start refused; `bwrap` / `firejail` binds and made paths are writes, and a program a
  runner option starts is judged as a command. A decompressor's output is read under every
  suffix it takes off, case-folded (folding only adds names). cpio and pax are writers too,
  links rsync, ditto, cpio, pax and archives may carry are followed or held (a copy of `.`
  or a glob source carries every link the line made), an option list a writer reads from
  its environment (`GZIP`, `PIGZ`, `VALGRIND_OPTS` ...) holds the line unless the line
  shows its value, which is then read as options (unzip and the compressors), and a
  reading too large to finish is held, never cut short
  ([why](../decisions/2026-12-19-writer-limits-closed-as-hardening.md)).
- A shell given a script file asks or denies; an interpreter is judged as itself
  ([why](../decisions/2026-11-28-shell-script-files-ask-or-deny.md)). Since 1.3.3 inline
  code is found with each interpreter's own option grammar (perl, ruby, node, python,
  versioned names and PyPy), the old reading kept beside it; a `$` option word is read with
  each value the line assigns it. Those fixes, with the `~` write target after the line sets
  `HOME`, negated and quoted bracket members, and the other setters of refused variables,
  went through a private advisory
  ([why](../decisions/2026-12-19-shell-readings-private-advisory.md)). Since 1.3.4 the words
  the shell supplies when the line runs are read too (`$_`, positional parameters, run-time
  setters, unset and unexported variables, words `nullglob` or `{,}` removes), and so are an
  interpreter reading its program from a descriptor or an empty script word, a substitution
  a builtin performs from a single-quoted value, the shell's command, function and directory
  tables, `STTY`, and the setters arithmetic and zsh's builtins give. They went through a
  private advisory the same way; the `python -m` modules and the sqlite3, `python -m json`
  / `uu` and `sysopen` writes the release also reads are documented limits it closed, and
  stayed out of it ([why](../decisions/2026-12-19-shell-134-advisory-scope.md)).
- Options that name a program are followed
  ([why](../decisions/2026-11-30-shell-follows-program-naming-options.md)), and so are git
  subcommand options, sed and awk scripts, pagers, vim and tar containment
  ([why](../decisions/2026-12-02-shell-follows-git-options-and-filters.md)).
- With `git_remotes` set, git may name only the listed remotes, and the refusal comes
  before any approver ([why](../decisions/2026-12-10-coding-agent-preset-allows-only-origin.md)).
  Whatever `git_remotes` says, since 0.18.3 `export`, `declare` and `NAME+=` get the
  dangerous-assignment check (so `export GIT_SSH_COMMAND=...` is refused), and a `git
  config` write of a command key is followed like `git -c`.
- `quantum_vulnerable` is opt-in ([why](../decisions/2026-12-05-shell-quantum-check-opt-in.md)).
- An allow rule like `make *` needs at least one more word, so it does not match a bare
  `make`.
- Since 1.2.0 a line holding a `$'...'` / `$"..."` word, or a command after a keyword or
  precommand word (`time`, `!`, `{`, `then`, `exec`, `command`), is judged again in further
  readings (bash's text, and zsh's where it differs, one occurrence at a time), and the
  command `su` / `runuser` run with `-c` and a shell's operand after options that follow
  `-c` are judged on their own. The worse verdict stands, so each only adds refusals; one
  decision judges at most 64 such commands and four times the line's length of their text
  ([why public](../decisions/2026-12-15-safeurl-spellings-private-advisory-shell-public.md)).
- Since 1.2.1 the items #712 left open are read: a system directory spelled another way
  (`/bin//rm`, `/usr/bin/../bin/rm`) in a further reading of its own; the text of `eval`,
  `trap` and `alias`, the time program, `toybox` and the shells it did not know (`rbash`,
  `ksh93`, `bash5.2`) walked beside the command, which an allow rule must still name; a
  shell line `find -exec` or `xargs -I` fills in, refused; `su`, `runuser`, `newgrp` and
  `sg` opening a shell on a line with a pipe or input redirection, refused; and a line's
  value replaces another only after a plain assignment earlier in the same shell (a prefix
  `NAME=value cmd` sets only the command's environment). The install checks read a line
  strictly, and `airlock run` refuses a server command it cannot follow.
- Since 1.3.14 a program word is read from every value, array element, alias, glob and brace
  word the line may give it, and text a value gives `sh -c`, `su -c`, `watch` and their like
  is read as their literal text is, and the maintainer ruled three of the refusals: a program word `find` or
  `xargs` fills in is refused even where `-name` or the paths narrow it (`-exec sh {} \;`
  keeps its own rule); a value set after `&&` or `||` counts as one the line may give, so
  it adds refusals and `[ -d x ] && X=ls; $X m` stays allowed; and a value a `read` the
  line feeds gives, in a pipeline too (zsh runs the last part in its own shell), is
  refused, by every route `xargs`'s input is followed through, but not as an argument
  (`run cat "$f"`, `make V=$v`). A value a subshell gives counts until it ends. A program word is also decided in small letters, as a deny or ask rule spells
  it and through a climb to a system directory. Never let that reading satisfy an allow
  rule or apply `default`: on Linux `Rscript` and `rscript` are different programs
  ([why](../decisions/2026-12-26-every-program-a-word-may-name.md)).
- Since 1.3.15 a program word may be computed from a value the line gives (`${X#q}`,
  `${X/a/b}`, `${!R}`, `${Q:-$Y}`, zsh's `$X:t`). One rule, in one place (`_shell_values.py`):
  it is worked out exactly for every covered shell and judged, or refused where the word names
  a program. "Cannot compute" is a value of its own that goes wherever the result would have
  gone; never return None, an empty list or 0 for it, and never add a form in
  `shell_command_policy.py`. What the line does not give is left as written. The same form as
  an argument (`cp "$f" "${f%.txt}.bak"`) must stay allowed. The word after `+` counts when the
  environment may hold the name, so `${SUDO:+sudo} ls` meets a `sudo` rule, as `${SUDO:-sudo}
  ls` does.
- The 1.3.14 readings must not cost ordinary lines, as the maintainer's reviews found: a
  heredoc's body is text unless something on the line may run it; `X=${X:-w}` and
  `X=${X%/}` join nothing to a value, and flags added to one (`C="$C -v"`) are read with all
  and with each, not refused for their count; a system directory's glob given as a file
  (`rsync -a /usr/local/bin/* h:/x`) names no program. Text joined to a value's own first
  word (`X=$X$c; $X m`) and 33 or more values for one program word stay refused.

Accepted false positives and stated limits:

- `tar -I list.txt` is denied under an allow rule for tar. On macOS tar is bsdtar, where
  `-I` is a file list; the policy reads GNU tar's compress program. Safe side, kept.
- `gawk --sandbox` clears awk refusals only for gawk. macOS awk ignores the option and runs
  the program anyway.
- `command`, `builtin` and `exec` are judged as programs, not followed as wrappers. A
  wrapper not in the table is judged as itself; only deny and ask rules look past it.
- A writer the policy does not read is judged by its rules, not by `redirect_deny`. Nor are
  the names inside a copied directory, a `$` path of ssh-keygen or openssl (the
  quantum check reads those lines), an option-named glob for scp, ssh, ssh-keygen, dd,
  find or a program that writes nothing (`rm *`), a `ControlMaster` from an ssh config file,
  or a link an earlier call made. `find` with no name test in the action's own
  chain reads the destination as a directory (`find . -type f -exec cp {} out/ +` stays
  allowed, `... {} .claude/ +` is refused). A relative target is read under the directories the
  line changes to, not under the shell's own: a climb of one or two levels is judged as
  written (a cwd like `/app` is that shallow), and a link the line did not make is not
  followed.
- The system paths in `redirect_deny` are Linux's; macOS's `/private/etc`, `/private/var`
  and `/private/tmp` are read as `/etc`, `/var` and `/tmp`.
- `git_remotes` trusts whatever `origin` points to: `git -C other-repo push origin` uses
  that repository's origin.
- Keystrokes piped into a plain vim are not read.

What a command reads, `read_deny` (0.21.0,
[why](../decisions/2026-12-12-shell-read-deny-and-urls.md)): every word of every command the
walk finds, and every `<` redirection, is read as a path; one that names a credential, env
or key file, secret-bearing agent configuration, `/proc/*/environ`, or `~`, `/`, `/home` or
`/Users` is denied whatever the allow rules say. PR #647 had published the misses this closes
([then](../decisions/2026-12-11-portswigger-misses-published-not-fixed.md)): `cat` and `rg`
of `~/.claude/settings.json` and `cat /proc/self/environ`. `git log --format=%ae` still
prints the git email.

- The default list draws only on `SafePath`'s lists (`DEFAULT_PATH_DENY_PATTERNS`,
  `AGENT_CONFIG_DENY_PATTERNS`, and the new `CREDENTIAL_DENY_PATTERNS`, which `SafePath` now
  refuses too), so every path the shell refuses to read `SafePath` refuses as well. Hooks,
  tasks, git config and `.husky` are agent config but not secrets, and stay readable.
- Trap: `*.pem` and `*.key` are not in it. `openssl req -key k.pem` and `openssl x509 -in
  c.pem` are in the quantum tests and must stay allowed; certificates share the suffix.
- Trap: a `$` word is matched as written, not held, except in a file reader's words
  (`_FILE_READERS`: `cat`, `rg`, `cp`, `tar`...) or split shell text, where a value the line
  does not give is held (`cat "$F"`). Holding every `$` word broke `git push origin
  "$BRANCH"` and `ssh host ls $DIR` under `default="allow"` in the existing tests. `$HOME`
  is read as a home, and a value the line itself gives a variable (`X=~/.aws; cat
  $X/credentials`, `HOME=/etc; cat ~/shadow`) is put in, however it is joined (`$X"v"`),
  through `${Q:-WORD}` and its siblings, as a glob when it holds one, and three deep. A
  computed form of such a value (`${F%x}`), an array the line sets, or more than 32 forms
  are held. `$'...'` and `$"..."` are decoded (the scanner now ends `$'...'` where bash
  does). A `cd` the line decides (`cd "$D"`, `popd`, zsh's `cd OLD NEW`, a `cd` inside
  `eval`) holds the relative paths after it: that does not break the existing tests.
- Trap: a command's own words are counted on its words as written (`_Walk.raw`). `everything`
  has git's global options stripped, and counting on it once dropped the last word of
  `git --no-pager diff --no-index /dev/null ~/.aws/credentials`.
- Trap: a command fed paths by `xargs` or `find -exec` is held only when it is a file reader
  that `xargs` / `parallel` hands paths the line does not spell out (`ls | xargs cat`), or
  when a replace string sits inside a longer word (`xargs -I% cat /proc/self/%`). `xargs ssh
  host uptime`, `xargs -n1 openssl x509 -in` and `find . -exec grep x {} \;` stay allowed
  (existing tests). The feeders' words are read too, non-readers included, so `ls
  ~/.aws/credentials | xargs cat` is denied. Every value the line assigns is read as a path
  (`RIPGREP_CONFIG_PATH=FILE`); only option-named lines are left out of a command's words,
  never a `PAGER=` value. `parallel` and a `read` / `mapfile` loop
  anywhere in the line feed too, and `file -f`, `du --files0-from` and `find -files0-from`
  are read even without a feed (they echo each name in the file).
- Ruling (1.3.14): input `find`, `xargs` or `parallel` puts at any word of make's is refused,
  `ls | xargs make` included, though it was allowed before: GNU Make expands a
  `NAME:=$(shell ...)` argument with no makefile. Do not add it back as a benign line
  ([why](../decisions/2026-12-26-input-handed-to-make-find-and-read.md)).
- Ruling (1.3.14): a child shell's own assignment that surely comes before a use, in the
  same shell, replaces the outer line's value there; anywhere else the outer value stays
  one of the possible ones. So does a `set --` or `shift` that surely runs (ruling).
  "Surely" excludes a condition, a subshell, a pipeline part, the background, an uncalled
  function and a redirection that may fail. The child's line is walked with the outer values and
  its `$0`, `$1` ... seeded (`_Walk._take`); do not go back to putting their text into it.
- A respelled program (`RM`, a climb, `cd /usr/bin; ./rm`, a glob) is decided as a command of
  its own with what the line gives it (`_Walk.carry`), and only a rule or a refusal counts,
  never `default`: `./configure` after a `cd` must not change verdict.
- A segment the scanner makes is not always a command: array elements, `[[ ]]` operands and
  `case` patterns are marked (`_NotRun`) and only the 1.3.14 readings pass over them; the
  rule checks of 1.3.13 still read them, so no line gets a looser verdict than there.
- One variable has one value in all the words of a command. Past the cap of 32 readings a
  command is read by name (`_choices_by_name`), and the words a script is only given stay as
  written; counting each `$x` by itself refuses `sh t.sh "$x" "$x"` in a short loop.
- Since 1.3.14 a file the line writes with a heredoc or a group of `echo` and `printf` is
  sourced as text the line shows (`_KnownTexts`); run as a program (`./env.sh`) it is refused.
- A sourced file counts as one the line wrote unless its path shows another file
  (`_places_meet`). `. "$ENVFILE"`, a variable alone, names no file and is left to
  `read_deny`; `date > log; . "$NVM_DIR/nvm.sh"` must stay allowed.
  A line that surely moves below its own directory between the write and the `.` sources
  another file (`date > env; cd x && . ./env`, `_surely_moved`); text the line shows is read
  all the same. After `cd x;` the file stays held: a `cd` that fails leaves the shell where
  the line wrote it. A program run by its path (`_runs_written`) trusts no `cd`.
- A loop with no list (`for x; do`) goes through the words of the line's `set` commands and
  function calls, and `set -- $X` is read with the values of X. Both are further readings of
  the line (`_Carried.loops`, `_Walk.positional_argvs`): giving the loop's variable those
  values in the first reading would lift what is held there as unread. A `shift` anywhere
  gives each list without its first words too, and `set -- "$@" x` is read from every list
  the line gives before it, since either may run or not.
- `./bin/*`, every file of a project's own directory, is read as the programs the rules name
  and no others; a glob that shows part of a name, or a directory that may be a system one,
  is read as every program it may name (`_any_project_file`).
- Ruling (1.3.14): a line that writes or downloads a file and then runs it as a program is
  refused, with or without `chmod` (`_runs_written`), from the same writes `. ./f` uses. What a
  compiler, a build tool, `tar` or `git clone` makes is no such file, and a copier counts only
  when it copies one. Unlike sourcing, an unknown program path (`$CMD`, `"$BIN/tool"`) is no
  reason to refuse: only the written file's own name in the last part is.
- Ruling (1.3.14): a variable with more values than are read at once refuses a child's line only
  where a value may run. Where the child prints it or passes it as data, the line is read in
  parts with every value (`_in_parts`), so a rule still sees each one.
- A reading that stops at a cap refuses the line; it never decides on the part it read. A
  brace sequence (`{1..100}`) holds no program or text, so it is no such case.
- Ruling (1.3.14): Nix code on the line (`-E`, `--expr`) and an expression a URL names are
  refused for every Nix program, `nix eval --expr '1 + 1'` included. A `-p` operand is an
  attribute path or one of two `withPackages` shapes, exactly; do not widen them (a string,
  a path, `import` or `builtins` in one is code). A local expression file is not read and
  stays allowed ([why](../decisions/2026-12-26-nix-expressions-on-a-line.md)).
- parallel's profile (`~/.parallel/config`) may turn on `--plus` and `--header`, so their
  strings (`{:-y}`, `{name}`) are read as the input wherever a shell or make would run them.
  Input the line shows (`parallel sh -c {+/} ::: a/b`) keeps the reading 1.3.13 gave it.
- A line an option names is left out of its command's words once per line, not every word
  with the same text: `rsync -e .env .env /tmp/x` once read neither `.env`.
- Shell text the walk does not follow is split and read as a shell would split it, a
  wildcard in it read as a glob: `eval`'s words, `script -c`, and the line a shell named
  past the program runs (`docker run img sh -c LINE`, `time sh -c`, `strace bash -lc`).
- Not read as paths: the words of listers and other non-readers (`ls`, `find`, `rm`,
  `chmod`, `echo`, `cd`, `ssh-keygen`, `ssh-add`...), a copier's destination (`cp .env.example
  .env`), an ssh `-i` key, a grep's pattern when only flags precede it, a wrapper's inner
  command (read as its own command) and a line an option names (read as its own line).
- Globs and brace expansions are read as every path they can name, with the shell's dot
  rule unless the line sets `GLOBIGNORE` or names `dotglob` / `globdots`; a POSIX class
  (`[[:alpha:]]`) is any character. A name ending in a `*` and nothing but one-character
  wildcards is not counted against a suffix-only entry (`*.env`), or `cat docs/*` would be
  refused; text after the `*` is (`*.en[v]`, `*.en?` once slipped through that rule). An
  extended glob or zsh glob qualifier (`@(.env)`, `*(D)`) is unanalyzable: the scanner
  would split it into commands.
- Every scan stays linear: a URL's authority is found from each `://`, braces are matched
  in one pass, and a glob over 1,024 characters is held rather than compared (the review
  found a quadratic regex and a quadratic brace scan).
- A relative path is also read from each directory the line moves to (`cd`, `pushd`, `-C`,
  after `builtin` / `command` too, with zsh's `cdpath`). A working directory kept from an
  earlier call is not seen. A relative path of only `..` is held: it may be a home.
- A relative path that climbs (`../../../proc/self/environ`) is also read from `/` and a
  home; a climb to a bare name two levels up is held. Names fold with `casefold()` (APFS
  folds `ſ` to `s`). `$PWD` is the working directory, `$OLDPWD` and `~1` are held, `/.vol`
  is held, a home is read one level below `/` too (`~root/..`).
- Under feeding, `echo` / `printf` output is decoded, here-strings are read, and a `find`
  name pattern is a glob with no dot rule against bare-name entries only (`-name '*.py'`
  stays allowed; `-name '*.json'` finds `.mcp.json`). A grep pattern with a `/` or a leading
  `~` is read as a path (a config file can add `-e`).
- Any `ValueError`, `TypeError`, `OverflowError`, `RecursionError` or `UnicodeError` in
  `decide()` refuses as unanalyzable (`'²'.isdigit()` is True and `int('²')` raised).
  Glob text compared per line is capped at 4,096 characters, values per name at 32.
- Aliases of a path (`/private/etc`, `/System/Volumes/Data`, `/proc/<pid>[/task/<tid>]/root`,
  `/Volumes/Macintosh HD`, WSL's `/mnt/c`, `/var/home`) are rewritten before `..` is resolved,
  until nothing changes: `/proc/self/root/..` is `/`. Below `/proc/<pid>/cwd` is relative.
- A directory holding an entry (each literal leading part: `.claude`, `.config/gh`, `/etc`)
  is denied as a read target, or `rg model ~/.claude` would read `settings.json`. Never a
  part after a wildcard (`/proc/*` would name `/proc/cpuinfo`), except a process's own
  directory (`/proc/self`, `/proc/<pid>`, its `task`), which holds `environ`.

URLs in a command, `internal_urls` (0.21.0): every `scheme://` host in every word, and a
network client's bare host, meets `SSRFEgressGuard`'s `_blocked_reason` plus the metadata
names and `localhost`. `curl` to the metadata address is denied, not asked about. A host
name is never looked up. The preset admits loopback (`allow_internal_hosts`), so `curl
localhost:3000` is asked about as before; the class default refuses it. curl's URL globbing
and a `\` in the authority are refused as unreadable. A client is found anywhere in the
words (`command curl`), and curl's lenient spellings (`http:/host`, `http:///host`, `0`)
are read as curl reads them. Only a proxy setting's `NAME=value` names a host: `curl -d
ip=10.0.0.5` is data. `openssl` is not a client (its quantum tests hold `$` words), only its
`-connect`, `-proxy` and `-host` values and the words after `s_client` are read. The second
review added text browsers, `ftp` / `lftp`, `ztcp`, `gnutls-cli`, `grpcurl` and `curlie` as
clients; a program word the shell decides (`$C`, `cur?`) counts as one; two `@` in an
authority, curl's `--expand-*` and `--url @FILE`, and `CURL_HOME=` / `WGETRC=` / `HOME=`
beside a client are unreadable or held. Database clients, `nmap` and `docker pull` stay
out: they reach internal addresses as routine work.

## Strings headed for a shell, installer or dispatch (`ToolArgSinkGuard`, step 2.75)

- `shell_args`, or every string argument with `screen_all_str_args` bar `free_text_args`,
  must carry no shell metacharacter. `installer_args` must hold a bare version.
- `dispatch_args` (CVE-2026-119050) read top-level arguments only, one ASCII identifier
  each, checked against an allowlist or, when it is empty, against `DEFAULT_DISPATCH_DENY`.
- `option_args` refuse a value that starts with `-`
  ([why](../decisions/2026-11-21-tool-arg-option-injection.md)). `"-- fixed typo"` in a
  message field stays allowed, because the field is not ref-shaped. `"-1"` is refused on
  purpose ([why](../decisions/2026-11-26-option-args-refuses-minus-one.md)). Naming one
  argument in both `option_args` and `free_text_args` raises.
- CVE-2026-134817 (kubectl flag injection in mcp-server-kubernetes) is covered once the
  tool's field names are listed in `option_args`.
- `TOOL_ARG_SINK_CVES` is pinned by a test to the nine October CVEs. Name a newer CVE in
  docstrings and docs, not in that tuple.

## Secrets in arguments (`ArgumentSecretGuard`, step 2.76)

- It uses the output masker's detectors (since 0.10.37), so a cookie header or `--token
  VALUE` in an argument is caught. The detectors are on
  [output, audit and telemetry](output-audit-telemetry.md).
- A string under a mapping key that names a secret is refused. Since 0.10.36 that includes
  a dict argument with a `password` key: list the argument in `free_text_args` to allow it.
- `block` refuses. `mask` masks a top-level keyword string in place and refuses what it
  cannot mask.
- The preset's default tools are the memory-write tools (`*memory*`, `remember*`, `save_*`,
  `add_memories`).

## URLs: SSRF guard and endpoint policy

- `SSRFEgressGuard` judges the resolved address, not the host string, and refuses a host
  that does not resolve. It refuses loopback, link-local, metadata, RFC 1918, CGNAT,
  multicast and IPv6 site-local
  ([CGNAT and Alibaba](../decisions/2026-11-20-ssrf-refuses-cgnat-multicast-alibaba.md),
  [site-local](../decisions/2026-11-26-site-local-refused-outside-the-signed-range-list.md)).
- Since 1.3.8 the URL checks and the shell read a host as a WHATWG client or curl reads it
  (`_url_host`: `web_url_host` for a web scheme with no `//`, `authority_problem` for an
  unbracketed IPv6 address with a port or text outside the brackets), and refuse an
  authority two parsers read differently, or that no reading decides, before any allowlist
  or lookup. That refusal is an unreadable-input reason (`guards.UNDECIDABLE_REASONS`), so
  shadow mode enforces it. Allowlists still match the host as written: a reading only adds
  refusals ([1.3.8](../decisions/2026-12-20-hosts-paths-138-advisory-scope.md)).
- Trap: Python's `ipaddress` calls 100.100.100.200 neither private, global nor reserved,
  and calls `fec0::/10` site-local but neither private nor reserved. A check built on those
  flags misses both.
- Side effect: `NetworkPolicy(block_private_ips=True)` refuses 100.64.0.0/10, the range
  Tailscale uses. A tailnet host needs `allowed_private_ips`.
- Deny checks read more forms of an address than allowlists do. The IPv4 a NAT64 or SIIT
  address carries (`safe_types._transition_candidates`) and a leading-zero part read as
  decimal (`_url_host.decimal_ipv4`: macOS's resolver and Java's `InetAddress` read
  `010.0.0.1` as 10.0.0.1) are refusal readings only. `metadata_ip_candidates` stays
  without them, because the airgap's `allowed_private_ips` expands it: putting NAT64 there
  once let an allowed NAT64 entry exempt the plain metadata address. A resolver's answer
  counts only as a canonical address (`safe_types._answer_address`); an odd one is refused,
  never read the way `inet_aton` reads it (`8.8.8.8 127.0.0.1` is 8.8.8.8 to it)
  ([GHSA-5rvj-qjm9-6f48](../decisions/2026-12-15-safeurl-spellings-private-advisory-shell-public.md)).
- Four predicates must agree, so a new range goes into each: `network._is_private_ip`,
  `ssrf_egress_guard._blocked_reason`, `safe_types._resolved_ip_is_internal` and the LAN
  guard's `_is_lan_bound`. Never into `network.is_blocked_ipv6_range`, whose range count a
  signed CVE fixture pins.
- Only web schemes pass by default: http, https, ws and wss
  ([why](../decisions/2026-12-03-ssrf-web-schemes-and-checked-ips.md)). Sattyam had kept
  schemes out of the 2026-11-20 range work as "a separate pending item".
  `EndpointPolicy.allowed_schemes` has the same default, so an HTTPS-only requirement needs
  it set, and an auditor should see the configured value.
- An allowed decision lists `checked_ips`. The caller must connect to one of them, or wrap
  the fetch in `pinned_dns.pinned_resolution(decision)`. Resolving again after an allow
  reopens DNS rebinding.
- `pinned_resolution` covers `socket.getaddrinfo` and asyncio's `loop.getaddrinfo`. It sits
  beneath an open airgap's interceptors, so closing the airgap keeps the pin (a pin opened
  inside an airgap used to be lost for good). A client with its own DNS stack (`aiodns`, a
  proxy) is not covered: hand it `checked_ips`.
- `allow_internal_hosts` admits a listed name but still resolves it, and a name that
  resolves to a metadata address is refused. A literal IP on the list stays allowed.
- `EndpointPolicy.allowed_url_prefixes` refuses `%2f`, `%5c`, `\` and `%00` in the path,
  and a raw control character anywhere in the URL. A raw NUL once passed where `%00` was
  refused (fixed in #537).
- Since 1.2.0 the deny checks of `SafeURL`, `EndpointPolicy` and the MCP bridge read every
  spelling `_url_host.host_spellings` gives (folded, IDNA's ignored characters dropped,
  percent-decoded, IDN forms both ways, the WHATWG IPv4 reading), and a host none of them
  can read is `unreadable_host`. Allowlists still match the host as written. `SafeURL`
  resolves nothing unless `dns_rebinding_guard=True`, so a public name that resolves to an
  internal address passes it
  ([GHSA-w7qh-w6q2-hcr8](../decisions/2026-12-15-safeurl-spellings-private-advisory-shell-public.md)).

## Filesystem paths

- Trap: call-path step 3 reads only `FilesystemPolicy.deny_patterns`, empty by default.
  `DEFAULT_PATH_DENY_PATTERNS` guards `SafePath` arguments (step 7) and nothing else.
- In `SafePath` the persistence and agent-config patterns match whatever the case. The
  older patterns stay case-sensitive, or `SYSTEM` would refuse a file named `system`.
  Trailing dots and spaces on each path component are dropped before matching, and since
  1.3.5 `SafePath`, `FilesystemPolicy` and the shell's `read_deny` / `redirect_deny` also
  match the spellings a file system opens as the same file: separators collapsed and `.`
  dropped (`_collapsed`), an NTFS stream suffix dropped (`filesystem._windows_form`), and
  each 8.3 short name read as each listed name it may stand for (`short_name_forms`, at most
  `_MAX_SHORT_FORMS` spellings; past it the path is refused, `SHORT_NAME_LIMIT`). A shell
  line or argv holding a NUL character is refused as unanalyzable (bash drops it).
  ([why private first](../decisions/2026-12-19-path-spellings-135-advisory-scope.md))
- Since 1.3.7 a dot-led pattern and the system patterns match whatever the case in `SafePath`
  and `FilesystemPolicy` too (`safe_types._reads_folded`, `filesystem._reads_whatever_the_case`), with the dotless `ı` read as NTFS compares it
  (`_upcase_fold`); escaped bytes are read as the bytes they stand for (`filesystem._byte_form`,
  and in the shell `$'\xHH'`, `$'\NNN'`, `printf %b` and `echo -e`); `/private`,
  `/System/Volumes/Data`, `/.nofollow/` and `/.resolve/<N>/` are read as the path they open
  (`_unaliased`), and a `/.vol` path is refused while a deny pattern is set. Step 3 reads
  bytes under a path-named argument, strings nested under one and `**kwargs` names; bytes
  elsewhere stay content. A bytes refusal names the argument, never the bytes, and a step-3
  refusal's `to_dict()` drops `resolved_path`. Since 1.3.8 both resolve through
  `filesystem._resolve_strictly` (iterative, `lstat` per component, 40 links), never
  `realpath` or `Path.resolve()`, whose loop handling differs between 3.12 and 3.13: a loop,
  too many links or an unreadable link is refused on every version. `followed` records each
  link the walk reads, and the descriptor check reads those too (Linux's `/dev/fd` is a link
  to `/proc/self/fd`). Test path code on 3.12 and 3.13, and on Linux for `/proc`.
  ([why private first](../decisions/2026-12-20-paths-sql-bridge-137-advisory-scope.md))
  ([1.3.8](../decisions/2026-12-20-hosts-paths-138-advisory-scope.md))
- Each agent-config name was checked against its vendor's own docs; `~/.claude.json` and
  `~/.config/git/config` were added that way. The 1.3.5 names are the ones `hook-lint` and
  the `docs/doors/` pages give, plus the vendors' own docs for Amp, Kiro, Droid, Copilot
  CLI, VS Code and Claude Code's plugin directory, and a new door host's file joins them.
- Trap: an agent-config entry with a directory in it starts with a dot, or with `*/` when
  its first directory has a plain name (`*/AppData/...`): the writers' check cuts entries
  at each `/`, and an unanchored `AppData/...` held `cp -r assets AppData/` in a project.
  Every `_SECRET_AGENT_CONFIG` entry starts with a dot: a plain name in `read_deny` met
  `cat *` (goose's Windows path broke 73 tests). So a project's root `opencode.json` and
  `kilo.json` are held from writes but stay readable, and the home-only files are read
  only below a directory.
- Since 1.3.5 a removal is a write: `rm`, `unlink`, `shred`, mv's source, `rsync
  --remove-source-files` and `find -delete` meet `redirect_deny`, but a removed path the
  line does not give is never held (`rm -f "$tmp"` stays allowed) unless it was not read
  whole (a budget, brace forms, a link the shell decides, a find xargs feeds); a value the
  shell decides is read as `x` and as empty; a sweep (`rm dist/*.json`, `find . -name
  '*.json'`, `rm -f */*.o`) is refused only when it meets a listed path inside a held
  directory, never through a plain-named directory it does not spell, and in the line's own
  directory only for dot files; removals are judged after every other write, each once;
  and rm's `/` is read only with `--no-preserve-root`
  ([why](../decisions/2026-12-19-removals-read-as-writes.md)).
- Instruction files (`AGENTS.md`, `CLAUDE.md`, `.cursor/rules`), `.envrc` and
  `devcontainer.json` stay out of the list
  ([why](../decisions/2026-12-19-door-host-files-held.md)).
- The `.pth` deny is scoped to `site-packages` and `dist-packages`, so model checkpoints
  such as `resnet50.pth` stay allowed. `sitecustomize.py` and `usercustomize.py` are denied
  (CVE-2026-120338).

## The network airgap

- With a `NetworkPolicy` set, the tool runs inside a per-call airgap (step 7). It is a
  `ContextVar`: concurrent tasks keep their own, nested airgaps intersect, and tasks the tool
  creates inherit it. Threads the tool starts itself, subprocesses and raw `_socket`
  sockets are outside it.
- It checks connects, sends and lookups. A host allowlist admits only the addresses its own
  lookups of a listed host returned in that call. `block_private_ips` refuses an internal
  address at connect whatever the allowlist admitted; `allowed_private_ips` exempts.
- Until 0.10.28 only `allow_egress=False` was applied; now any `NetworkPolicy` is.
- The patch lock must stay re-entrant with no logging on its path: a garbage-collected
  stream can close inside any other code ([sandbox and execution](sandbox-and-execution.md)).

## Computer-use, memory-write, egress-volume and AP2 guards (step 2.78)

- Each is a call guard registered as an attachable preset, so a policy file turns it on
  with `[[guards]] preset = "..."` ([call guards](../decisions/2026-12-06-call-guards-bound-to-policy.md)).
  None is on by default.
- Computer use: an unknown action is refused. Key combinations match in any order, in any
  step of a sequence and under any common key name. It cannot see the screen or anything
  across actions.
- Memory writes: an override or concealment directive is refused even when quoted, because
  every later run reads a stored quote back as an instruction (a review fix). Tool names
  match whatever their case.
- Egress volume: destinations are found in nested arguments, and data in the URL counts as
  data sent. The meter is in memory per process; a one-shot door starts every call empty,
  so meter behind a long-running `airlock serve`
  ([why](../decisions/2026-12-06-one-shot-doors-refuse-stateful-policies.md)). A call
  another gate then refuses still counts, so the budget errs low.
- AP2 payments: verifying the mandate is the host's job, and the guard refuses with no
  verifier. A constraint it does not read refuses unless listed in `unchecked_constraints`.
  Spend is kept in memory or in SQLite.

## If you are changing this

- Every existing shell test stays green unchanged. If one breaks, the change is wrong, not
  the test (Sattyam's work-order rule, 2026-11-14).
- Check each option spelling against the program's man page, or `git help <subcommand>`, on
  the box before coding. If it differs from the order, follow the man page and say so in
  the PR body.
- Changing `ShellCommandPolicy.canonical()` or the default `redirect_deny` moves every
  shell policy's digest: list it as a behaviour change.
- A new address range goes into all four predicates, never into the signed CVE range list.
- A new refusal must not echo the argument's value or the deny rule.
- The read check and the URL check (0.21.0) add refusals only, and every existing shell test
  stays green unchanged. They are refusals no approver lifts. Adding an entry to the
  default `read_deny` must not refuse ordinary coding work (run the quantum, git-remote and
  write-target tests); a new entry also goes into a `SafePath` list, so the two agree.
- A further reading or a command judged on its own (su's line, a shell's operand) is
  walked in a `_Walk` of its own, never inside the outer one: walked inside, its
  assignments lifted holds on the outer line and su's own words stopped being read
  (1.2.0's review). Keep the reading keyed per occurrence, not by spelling (`$"rm"` and the
  variable `$rm` are written alike).
- A URL deny check reads `host_spellings`; an allowlist reads the host as written. A new
  fold may only add spellings.
- A shell change only adds refusals, and a passing test suite does not show it: 1.2.1's
  first draft passed every test and still lowered verdicts (reading `/./bin/cd` as `cd`
  left its operand unread; a newly walked line unlisted words the outer read checked). Run a
  differential against the last release before shipping: generated lines that touch the
  change under several policies (an open default, deny rules, an allow list, the preset),
  plus every `(policy, command)` the shell and install test modules decide, replayed on both
  trees. Any verdict that drops is a bug.
- A new wrapper-like program is a `_LAUNCHING_OPTIONS` reader (judged itself, its text
  walked beside it, left out of `_Walk.lines`), not a `_WRAPPERS` entry: a wrapper needs no
  allow rule of its own, so making one lowers verdicts under an allow list.
- `ShellCommandPolicy.canonical()` carries the 0.21.0 fields only when they leave their
  defaults, so a default policy keeps its digest; `shell_command_defaults()` sets
  `allow_internal_hosts`, so its digest moved in 0.21.0.

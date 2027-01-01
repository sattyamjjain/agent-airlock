---
owners: [Sattyam Jain]
last_verified: 2026-12-26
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
- An object the host builds is read through its own methods: the walk iterates a `list` or
  `dict` subclass with its own `__iter__` and `items()`, and the URL checks read a `bytes`
  subclass through its `__bytes__`. Model-written arguments arrive as JSON (plain `str`,
  `list`, `dict`), so only host code can pass one. This is a documented limit, not a bug to
  fix in a patch ([why](../decisions/2026-12-20-host-built-objects-documented.md)).
- Over-refusal on ordinary coding-agent work is a bug too: grepping Markdown for a backtick
  must not be refused as substitution.
- A shared list has one home: metadata addresses in `safe_types._CANONICAL_METADATA_IPS`
  (task and pod credential addresses count; each names the page it was read from; Azure's
  168.63.129.16 is left out on purpose, a public address with other uses),
  metadata host names in `safe_types._METADATA_HOSTNAMES`, injected-directive and
  dangerous-shell text in `_risky_text.py`, http(s) host reading in `_url_host.http_host`.
  `tests/test_one_url_host_reader_1_4_0.py` fails on a new `urlsplit` or `urlparse` elsewhere
  until its function is listed there with the reason its reading is safe.

## Shell commands (`ShellCommandPolicy`, step 2.77)

It splits a command with its own POSIX scanner, never a shell, follows wrappers to the
commands they launch, and decides with allow, ask and deny rules. Deny and ask rules match
anywhere in the line; every innermost command must match an allow rule, or `default` decides.

- `tests/test_shell_policy_real_shells.py` runs every generated line the policy allows in
  bash, zsh and dash, in a container. A disagreement it finds is a vulnerability: keep the
  line out of public text, CI logs included, until the fix is on PyPI.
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
- Any exception in `decide()` but an `AssertionError` (which no reader raises; a test's
  check that a reader ran does) refuses as unanalyzable, "it cannot be read"
  (`'²'.isdigit()` is True and `int('²')` raised; its budget is worked out inside that
  `try` too). That refusal, a NUL, a value that is neither text nor an argv, bytes that are
  not UTF-8, the nesting limits (more separately judged commands than the budget (64) or
  known commands and the text su runs past the character budget, and wrappers, Python
  modules, expansions, subscripts nested too deep) and a URL host no reading can decide are
  marked unreadable (`_Unreadable`, `ShellCommandDecision.unreadable`), which shadow mode
  enforces. A budget an ordinary line can reach (the values, texts or readings of its words,
  `file:` text, and 1.3.10's module readings, "its readings run more modules than the
  policy reads") stays a plain `_Unanalyzable`, waivable: a loop over four files with three
  `$f` options passes the values budget. 1.3.10's reader errors in `_walk_item` and `_Walk.of`
  ("it cannot be read") are `_Unreadable` too, and `_read_unset` passes one on. After a refusal `decide(shadow=True)` reads on only to look
  for a marked part (`_unreadable_part`), keeping the first refusal's words; step 2.77
  passes `shadow` only under `enforcement="shadow"` (`evaluate(shadow=True)`), and without
  it nothing is read on, so an enforcing decision is 1.3.x's in output and cost. The
  read-on spends within a work budget (`_Work` in the `_WORK` context variable). A step is
  a walked command and each `_WORD_STEP` (8) of its words, a scan and each `_SCAN_STEP` (64)
  characters it read, up to where it stopped, and each 64 steps a span reader takes (counted
  every `_COUNT_EVERY` steps, so a reader that reads the same text again from each opener is
  stopped as it reads). The read-on may spend `_READ_ON_FACTOR` (2) times the decision's work
  or a step per `_READ_ON_SHARE` (16) characters of the command, whichever is more, plus
  `_READ_ON_FLOOR`; past it every step raises `_Unreadable` and the refusal is marked. So
  its time grows with the line (60 to 80 microseconds a step: about 6 seconds a MiB at most),
  and an ordinary line (12,000 `mkdir` lines, the shell tests' strings) is read whole; the
  tests count the work on n and 2n copies, never the clock
  ([why](../decisions/2026-12-23-read-on-reads-a-line-as-bash-does.md)). Each reading is a
  read-past `_Walk`
  (`read_past`): `_past` undoes a command's additions to the walk's lists and settings
  (`_past_mark` / `_past_restore`; `_PAST_KEPT` keeps the variable journal and the module
  caches, which 1.3.10's own `_mark` / `_put_back` manage) and walks on, and after a plain
  reason at a command reads on into what it launches (`_launched_past`: the command again
  with `lenient_vars` when a `NAME=value` word refused it, a later word `_runs_programs`
  names, a shell's `-c` line through `_walk_line_past`). `_walk_item` reads a line holding
  xargs's or find's input marker in a read-past walk. In a read-past walk
  an `_Unreadable` or `_ReadUpTo` leaves `_walk_item`, `command`'s groups, `_walk_commands`
  and `_defer` at once rather than after the rest is walked, as the enforcing walk does. The URL hosts of a reading whose judging stopped are read alone
  (`_names_unreadable_host`). The read-past scan (`_Line.scan(read_past=True)`) steps over a
  substitution as a word (`_SUBSTITUTED_VALUE`, `_SUBSTITUTED_PATH` for `<(` / `>(`) and
  keeps its text on `_Line.substituted`, which `_segments` walks as lines of their own
  (`_substituted`, to `_MAX_DEPTH`). Its span ends where bash 5 ends it (`_SpanReader`
  behind `_span_end` and `_Line._span`): quotes, nested spans, `${...}` to its first `}`,
  arithmetic, comments, a `case` to its `esac` wherever a command starts (after `then`,
  `do`, `{`, `!`, `time -p`, a pattern's `)`, `f()`; not after `in`), `${ ...; }` and
  `${| ...; }` to a `}` where a command starts, and heredocs inside it with their bodies
  (bash 5.3 also ends a body, and the span, at a delimiter line followed by `)`). It places
  a heredoc only where bash does: none inside `((...))` at a command start, `$((...))`,
  `$[...]`, `${...}` or a `name[...]` subscript where an assignment stands, which are read
  whole; a `<<` with no word places none. The delimiter is the word as bash takes it
  (`_heredoc_word`: quotes removed, `$'...'` decoded, `$"..."` as `"..."`, substitution text
  kept, a carriage return part of it; a `$'...'` or `$"..."` part makes it unsure, since dash
  reads it as `$` and a quoted word), and body lines are compared as written (`<<-` strips
  tabs); bodies are read in bash's order (`_line_ends`, `_read_bodies`), an unquoted body's
  substitutions too. Where the scan is unsure (`_Line.unsure`, `_Work.unsure`: a delimiter
  holding `$`, a backtick or a carriage return, a body that reaches the end of the text, or
  a span whose end bash 3.2 puts elsewhere, since it reads no heredoc, comment or `case`
  there), `_unreadable_part` reads the command a second time (`_Walk.unsure_reading`):
  unsure heredocs as commands, spans ended as bash 3.2 ends them, and what is not closed
  only a stop (`_not_closed`); either reading's finding counts, and each nested command
  saves and restores `_Work.unsure` for its own. The first reading raises `_Unreadable` for
  an unclosed quote or substitution and passes over an array the shell runs from. An
  extended glob, and in the second reading what is not closed, are plain stops:
  `_scanned_lines` then reads the text up to the last line break read whole before which
  only whole commands stand (`_Line._whole_cut`, `_last_whole`, one pass;
  `_Unanalyzable.newline`), checked again with `_whole_commands` (every compound closed, a
  function's name followed by its body, so `f()` with its body on the next line is not
  whole, nothing waiting at the end); otherwise it raises the first stop. In a program a
  command runs, the cut text
  is raised as `_ReadUpTo` (empty when nothing is read): `_past` re-raises it out of every
  command that holds the program, so the outermost one is passed over whole (its words hold
  the rest of the program), and `_walk_whole` then walks the cut text where the innermost
  command would have (`_read_up_to`). `_refuse_shell_text` is skipped in a read-past walk when the walk runs the shell's
  program itself (`_reads_its_shell`: a launched shell argv, `script -c`, `flock -c` or `sg`'s
  line, runuser's argv, each compared once as the suffix it would be), never for
  `_SHELL_TEXT_STOPS` (eval, trap, alias, su); `_launched_past` then walks eval's words as
  the line eval runs, whatever stopped eval, and a `!` git alias's line (`_GitAlias`). A
  precommand word the walk passed over (`_Walk.prefixed`) schedules bash's further reading,
  which reads the command it runs. Not read: a line ssh runs, a heredoc's data, `sh -s`'s
  parameters, and the words of trap, alias and su past a substitution marker
  ([why](../decisions/2026-12-20-shadow-never-waives-unreadable-shell.md)). A shell that
  reads its program from stdin on a fed line is unreadable there: `_shell`, the bare
  runners, `script`, `sudo -s`, `doas -s`, a bare `chroot` and `_su_commands`'
  `_opens_a_shell` branch raise `_StdinScript` (an `_Unanalyzable`, so enforce output is
  unchanged), and `_Walk._command` raises it again as `_Unreadable` when the walk reads past
  and the line or a module walk feeds stdin (`stdin_fed`, `_fed_stdin`). `_runs_through_ssh`
  (ssh, or ssh behind `_RUNNERS` whose options it reads) keeps a remote shell plain, and
  `_reads_unreadable` counts a `_StdinScript` out of `_su_commands`, and its known-argv loop
  passes the readings' own `stdin_fed`
  ([why](../decisions/2026-12-23-shadow-enforces-stdin-scripts.md)). So do 1.3.11's readers:
  `_starter_search` for a bare `_Starter`, `_parallel` when any reading of its words may run
  lines from stdin (`_parallel_fed_files`: no input source, a `::::` / `-a` file
  `_names_stdin` reads as stdin: `-`, a descriptor however spelled, or a name the shell
  decides; a word `+` leads where the command would start, which Getopt::Long may read as an
  option; under `--retry-failed` a joblog `_names_stdin` reads as stdin, with or without its
  `+`, or one beside no `-a` file, since parallel 20261122 empties the command line when
  the joblog holds no job and reads stdin), in the words of whatever refusal its reader met
  first, and `_queued` when `_queue_files` does (at and
  batch with no `-f` file or such a one, crontab with `-` or no operand, or `-e`, whose editor
  reads a fed stdin). A process substitution among those files (`crontab <(...)`, `at -f
  <(...)`, `parallel :::: <(...)`) raises `_SubstitutedScript`, marked on any line, fed or
  not, as `sh <(...)` is. A named file stays a plain refusal, waivable. `_TOO_MANY_STARTS` (both
  `_Walk._spend_started` and `_innermost_argvs(strict=True)`) and `_UNREAD_DELIMITER` (the
  three `_Joiner` raises) are `_Unreadable`: the first stops a line part read, and zsh runs
  past a `<<E(x)` delimiter where bash and dash stop. `_unreadable_part` reads each joined
  text after the text as written (`_text_unreadable` with `joined`, the walks it makes kept
  in `made`) where `_read_on_reads` says so: the made walks' `_bash_differs` /
  `_dash_differs`, as `_decide` asks them, or, when no walk was made, `_read_on_texts`'
  characters. The blank texts (`_BLANK_BASH` / `_BLANK_DASH`) are read on only when every
  heredoc body is text alone (`_blanked_unreadable`), dash's only where it differs, and
  such a line has two allowances more. `_read_on`
  gives each text `_read_on_texts` may read its own allowance and sets a fresh
  `_STARTS_LEFT` cell, `_READ_ON_FACTOR` times a decision's (`_START_WORK * _length +
  _START_WORK_FLOOR`) for each such text, since a decision that walked its runners within
  its budget leaves too little for a second walk, and the read-on reads past what stopped
  the decision; a cell spent below zero marks the line whatever the walk returned (a reader
  that catches `_Unanalyzable` around `_commands_of` may have swallowed the refusal).
  `_within_starts` raises `_ManyStarts`, and `_launched_past` reads such a command again with
  `_ALL_STARTS` set, every place followed, within the cell. In a read-past walk
  `_feeds_a_script` counts a script, a `.` / `source` file and a startup file
  (`_STARTUP_FILE_VARIABLES`, `_STARTUP_FILE_OPTIONS`) that is a process substitution
  (`_SUBSTITUTED_PATH`) or, on a fed line, a descriptor; `_reads_unreadable` also checks a
  first reading's `walk.scripts`, since a script verdict reuses the walk that read no
  further. `_shell` reads `sh -s --`, `sh -s x --` and `sh -i --` as stdin shells (only `sh --
  FILE` names a script), and its `-c` with no command raises `_StdinScript`. That reading is
  an enforce change too: through 1.3 these lines named a script file, which
  `shell_command_defaults()` asked about, and from 1.4.0 every policy refuses them as
  `unanalyzable` ([why](../decisions/2026-12-26-stdin-shell-options-enforce.md)).
  `_command_words(read_past=True)` follows `GIT_PAGER` (`_READ_PAST_PAGERS`): an enforcing
  walk refuses every `GIT_*` assignment, and `cli/run.py`'s strict reading must stay as it
  was. `_walk_item` marks a shell line holding a substitution or an input marker on a fed
  line, except eval's when every substitution in its words is a listed setup printer. `_Walk._runs_values` reads the values of the names evaluated again (`rerun`,
  `rerun_operands`, `evaluated`, which `_declared_arithmetic`, `_zsh_evaluated` (`${(e)...}`
  with any text after the flags, `print -P`), `_loop_math_names` (`for ((...))`) and, in
  `_launched_past` before its lenient walk returns, a setter's operands,
  `_evaluated_operand_names` (a declaring builtin's `$` name, a nameref's target, `compgen
  -W`'s words) fill) for `_RERUN_CODE` or `_EXPANDING_SUBSCRIPT`; `rerun_code` itself is not
  converted, since `for i in $(seq 3); do (( n++ )); done` sets it. The read-on also reads:
  what eval and trap run of a line-given value (`_Walk.read_on_argvs`, with `_handed_words`
  for a function's `"$@"`); a program word the shell decides as it runs (`_named_as_it_runs`),
  whose later words `_Walk._run_time_program` walks and whose `run_time_programs` entry
  `_refuse_fed_run_time_programs` refuses on a fed line when it is given, substituted or of no
  known value (not in the unsure reading, which dash may read otherwise); a variable stdin
  fills (`_stdin_read_names` into `stdin_names` and `fed_stdin_names`), followed through the
  line's values into what eval, trap, alias and the `$` texts in `run_texts` run
  (`_Walk.fed_values_run`); zsh's own forms (`_zsh_only_form`, at the top of `_walk_command`, first or after the
  reserved words of `_ZSH_LEADING`, for a `_Segment` only: an argv runs without a shell, and
  so does a wrapper's command)
  and program words (`_zsh_named_program`: `=sh`, `$commands[sh]`); a heredoc body or
  here-string a command writes into a file (`_Line.body_texts`, `_written_scripts`,
  `_Walk.written_scripts`), read as the script when a shell runs or sources that file
  (`_read_written_script`); and a link the line makes at a descriptor, run on a fed line
  (`_links_a_descriptor`). A first reading that holds such a program word or runs a file it
  writes is walked again (`_names_programs_as_it_runs`, `_runs_a_written_file`), and
  `fed_values_run` is also read on a reused first reading. eval, trap or alias of a
  command's output is refused unless that command only prints a shell's setup
  (`_SHELL_SETUP_PRINTERS`, `_Walk._refuse_evaluated_output`)
  ([why](../decisions/2026-12-26-shadow-eval-of-command-output.md)), and by the same rule so is
  a line another program starts (`_Walk.launched_lines`, `_refuse_launched_output`; not
  `ssh`'s, which runs on another machine) ([why](../decisions/2026-12-27-shadow-refuses-unread-scripts-and-built-commands.md)); awk's `system()` and
  print to a pipe, and an interpreter reading stdin, stay waivable
  ([why](../decisions/2026-12-23-shadow-enforces-stdin-scripts.md)). `_bare_names` reads a
  long bare name by the names the line gives when they are fewer than its prefixes, and
  `_Line._assignment_position` reads back only over tokens added since its last call; both
  were quadratic.
  Glob text compared per line is capped at 4,096 characters, values per name at 32.
- The read-on also reads each command 1.3.14 decides on its own (`_read_on_commands`): what an
  alias, a brace, glob or unset program word may name, a program in another spelling, values
  and arrays put in (`_Walk._read_on_arrays`, over 1.3.14's `_array_commands`), what a child
  runs with what the line gives it (`_Carried`), a sourced file's text, and the line again with
  what that file sets (`_sourced_gives`). Each reader runs in `_until_refused`, so a cap one
  meets does not hide the next, and each command, child or array inside a reader in
  `_one_part`, so a waivable reason ends that one alone: what is left of the line is still
  read. `_glob_commands` passes over a glob that no known program makes unreadable
  (`_holds_nothing_unread`), which spares the read-on some 300 readings of `* m`. A reader added to `_read`, `_known` or `_expansions_of` must be
  added there too, or a refusal found first hides what it would have read. When a reader's
  waivable refusal stops a command before the line it runs is walked, `_launched_past` must
  read past it (`_NixCode`: `nix-shell -p 'a b' --run LINE`). When the bodies of a line's
  heredocs are text alone (`_bodies_apart`), these are read of the line with the bodies
  blanked (`_blanked_unreadable`), as an enforcing policy reads them: `*** End Patch` in a
  patch is no glob program.
- The class of each refusal 1.3.14 added: `_Unreadable` for its nesting limits, its separately
  judged commands and characters, a file the line writes and then sources or runs by a path
  and whose text it does not show (`_WRITTEN_UNREAD`, `_WRITTEN_RUN`, waivable where
  `_written_runs` knows the text, which the read-on then reads as `bash run.sh`'s). For the
  read-on alone, `_shell_file_runs` does the same for a file a shell runs (`sh f`) or reads as
  it starts (`_Walk.script_runs`), from the writes `. ./f` counts, so a copy counts too
  ([why](../decisions/2026-12-27-shadow-refuses-unread-scripts-and-built-commands.md)). `_Unreadable` too is a value `read` or `mapfile` takes from what the
  line feeds (`_READ_RUN`). Waivable: its value, alias, brace and glob budgets
  (`_MORE_VALUES` and the like), Nix code or a Nix URL on the line, make given `find`'s or
  `xargs`'s input, `busybox --install`, and a shell or program run on that input, which is
  unreadable only on a line that feeds stdin.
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

- `SSRFEgressGuard.check` reads a `SimpleNamespace`'s attributes since 1.3.10, through its
  instance `__dict__`, and refuses one that holds itself as unreadable. It reads that class
  only: a subclass of it, and an instance of any other class, is the host's (a logger, a
  connection, a client), and reading one refused calls for what the host set
  ([why](../decisions/2026-12-21-ssrf-reads-simplenamespace-only.md)).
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
  reopens DNS rebinding. When the guard is bound to a policy (`SecurityPolicy.guards`),
  `@Airlock` does this itself: `check()`'s allow carries `pins`, an enforcing binding's
  `GuardResult.pins` reach `context._dns_pins`, and the tool runs inside them
  (`core._execution_scope`, deferred results through `_call_scope`). A name one guard lists
  twice keeps every address it gave (`_merge_pins` unions within one result); two guards,
  or a guarded tool inside another, keep only the addresses both checked; none left fails
  the lookup. An allow that checked no address pins its host to nothing. A lookup meets a
  pin when any of its folded spellings does (`_keys`), so a UTS #46 client's `xn--` name is
  held. A shadow binding or a shadow-mode policy pins nothing, since shadow only records.
  Doors and engine adapters decide without running the tool, so they pin nothing
  ([why](../decisions/2026-12-20-airlock-pins-ssrf-addresses.md)).
- `pinned_resolution` and `pinned_hosts` cover `socket.getaddrinfo` and asyncio's `loop.getaddrinfo`, for every spelling `_url_host.host_spellings` gives the host; a host pinned to no address fails its lookup (`ips is None` means "not pinned"). They sit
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
- Since 1.3.9 `FilesystemPolicy.deny_patterns` meet the path as written (made absolute) and
  the place of each link the walk reads, as well as the resolved path, so with
  `allow_symlinks=True` a link inside a denied directory is refused wherever it points. The
  places of one path share one short-name budget. Eight patterns or more are first asked as
  one compiled expression; keep a new pattern form expressible there or the fast path and the
  per-pattern match disagree. Windows reads the written and the resolved path only
  ([why](../decisions/2026-12-20-door-readings-139-advisory-scope.md)).
- Since 1.3.10 a relative path is read where its host opens it: under the call's base
  directory when a door set one (`_base_dir`: step 3 and `bind_resolved_paths` through
  `core._path_base` and `validate_path(base=)`, `policy_engines.checked_facts` and a
  `WRITE_FILE` lease through `under_base`), refused as `relative_path` when the door's host
  named no usable directory (`usable_directory`), and from the process's working directory
  when none is set (`@Airlock` in process). A new reader of a path argument reads it the
  same way, never by rewriting the argument. A reader checks every form a tool may open,
  not one, and every reader takes them from the one reader in `_base_dir`: `path_texts`
  (as sent, trimmed, as a WHATWG URL parser prepares it) and `file_uri_paths` (each
  `file:` URI among them as Python's `urllib` and a WHATWG client read it). Never add a
  reader of its own: four of them read `file:` URIs four ways until 1.3.10, and a Node
  tool opened files none of them read. A `file:` URI that names no single absolute path
  (relative or empty, a host, two readings that differ) is refused by every reader, in
  process too. Outside an argument with the path role or a path-named key, text with
  whitespace right after `file:` is prose (`file_uri_prose`) to step 3 and `paths`, so
  `File: report.pdf attached` keeps 1.3.9's verdict; the hook door's own reading still
  refuses it there, as 1.3.9's did. Step 3 selects a value by those texts too, reads it in
  each, and names the path as sent when one fails; a value whose path it cannot read is a
  refusal (`uninspectable_argument`), never an exception. A policy engine's `paths` holds
  those forms resolved, a `~` path expanded and (under a base) as a directory named `~`,
  for each value under a path role (its value and list items whatever their shape, keys and
  object properties by the nested rule; bytes are no fact) or path-named key, each value
  nested in a path-named argument that step 3 reads as a path, and, under any key, each
  value step 3 reads as a path by what it is (a `file:` URI, an `os.PathLike`, an absolute,
  home-relative or traversing shape, read with any web URL in the text left out); a
  relative value shaped only by a separator or extension is a fact only under a path role
  or path-named key. With no base directory named, a plain word under a key none of whose
  words names a path is no fact (`policy_engines._unread_without_a_base`,
  `_key_names_a_path`: the path words, their exceptions such as `profile`, and the
  `url` / `uri` last word unless an `or` offers a path). A relative fact under a base this
  process cannot search or resolve is refused (`resolved_under_base`, `UnsearchableBase`).
  A rule that judges where a path lands reads `paths`, while `arguments` holds what the
  host sent. A `WRITE_FILE` lease must cover every form and refuses a `~` target under a base.
  A guard that compares a path argument with roots reads a relative one under the base
  too (the GitPilot preset, `StdioCommandInjectionGuard`'s `cwd_allowlist`), and refuses
  it with none, as it did before doors handed it over unchanged
  ([why](../decisions/2026-12-21-door-arguments-as-sent-under-a-base-directory.md)).
- Since 1.3.10 a string holding `://` is a path to step 3, the hook doors' own readings and
  the `paths` fact when its first part (to the first `/`, and to the first `/` or `\`)
  names a directory or a link where the tool opens it (`_base_dir.names_a_local_entry`,
  looked up once per door call through `remembering_entries`). There is no scheme list:
  never add one, and never let a regular file count. `names_a_local_entry` answers None
  where nothing can be looked in, and each reader decides that case by the key: under a
  door with no directory a path-named nearest key or `path` role makes it a path, a missing
  or unsearchable base leaves it a URL under any other key (an accepted trade-off), in
  process an unsearchable working directory leaves it a URL, and a symlink-loop base counts
  every first part. A first part is looked up before its directory, so a base too deep to
  look up still counts. `bind_resolved_paths` passes an `http(s)` value as sent
  (`core._WEB_URL`). Check a change here with a differential of door calls against the
  last release, as 1.3.10's was ([why](../decisions/2026-12-22-scheme-shaped-strings-read-as-paths.md)).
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
  data sent. A buffer (`memoryview`, `mmap`, `array.array`, `PickleBuffer`, ctypes arrays)
  counts its bytes on top of its text and is read for a URL where the argument walk reads
  (mappings, sequences, sets, named tuples, dataclasses, pydantic models; no other object,
  a `SimpleNamespace` included, which is 1.4.0's plain-object work). It is sized and read
  through its built-in type's own export, never a subclass's `__buffer__`; an object whose
  own `__buffer__` fails to export (a `TypeError` included, or no view returned), or exports
  a different size to a plain request than to `memoryview()`, is refused as unreadable,
  never read as "no buffer" or counted at the smaller size; a container that also exports a buffer is
  walked as well; `u` / `w` arrays and ctypes wide buffers
  are read by item size. Nothing is copied whole: a buffer up to 64 KiB is read for a URL
  as a string is, a longer one only as far as the start of its text (a view that is not
  contiguous a few rows at a time), and refused when that
  starts `http:` or `https:` after the blanks a client skips. One that cannot be read is
  refused. The meter is in memory per process; a one-shot door starts every call empty,
  so meter behind a long-running `airlock serve`
  ([why](../decisions/2026-12-06-one-shot-doors-refuse-stateful-policies.md)). A call
  another gate then refuses still counts, so the budget errs low. A value the meter cannot
  measure as UTF-8 is refused as `egress_unreadable`, never raised or skipped.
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
  variable `$rm` are written alike). The modules a reading of an interpreter's words runs
  are not such a reading: they are walked inside the outer walk (below).
- A URL deny check reads `host_spellings`; an allowlist reads the host as written. A new
  fold may only add spellings.
- A shell change only adds refusals, and a passing test suite does not show it: 1.2.1's
  first draft passed every test and still lowered verdicts (reading `/./bin/cd` as `cd`
  left its operand unread; a newly walked line unlisted words the outer read checked). Run a
  differential against the last release before shipping: generated lines that touch the
  change under several policies (an open default, deny rules, an allow list, the preset),
  plus every `(policy, command)` the shell and install test modules decide, replayed on both
  trees. Any verdict that drops is a bug.
- Since 1.3.11 a line is also walked as each shell reads it where they part from the
  scanner, and every reading's commands are judged (`_commands_of`): with its
  backslash-newlines deleted and a lone carriage return (`_LONE_CR`) read as a word
  character, as bash and zsh do (`_JOINED_BASH`), and as dash does, `$'` and `&>` included
  (`_JOINED_DASH`), and, on a line where a quote follows a heredoc's
  first line break, with each body blanked (`_BLANK_BASH`, `_BLANK_DASH`). A reading is
  made only where it differs from the scanner's, so a line without those characters costs
  nothing more. An extra reading only adds commands: never let it replace the scanner's,
  and never drop one that raises `_Unanalyzable` (only an `_EmptyLine` from a dash or
  blanked text, which runs nothing, is skipped). A heredoc delimiter the joiner cannot end
  (`_UNREAD_DELIMITER`) refuses only on the lines those readings cover; widening it to
  every line refuses ordinary heredocs 1.3.10 admitted. CRLF text makes no extra reading.
- Since 1.3.11 the command a package or environment runner starts (`_STARTERS`, read by a
  `_Starter`) is walked beside it, so an allow rule naming only the runner (`uv *`) no
  longer admits what it starts. That moved verdicts users relied on: keep it, and name the
  started program in tests and docs (`uv *` and `pytest *`). An option a starter does not
  know may start the subcommand at more than one word; past `_MAX_STARTS` places the line
  is refused. Every command runners start is charged to one budget per decision
  (`_start_budget`: 8 characters per character of the line, at least `_START_WORK_FLOOR`),
  shared by every reading and every text a reader walks on its own: a budget per reading
  let nested runners grow the work with the square of the line.
- Since 1.3.13 the programs that run what a line hands them are read with their own option
  tables, each from one named source: `at`, `batch` and `crontab` as BSD getopt reads them,
  the nix-shell family from the Nix 2.35.6 manual and source, GNU `parallel` and `sem` from
  parallel 20261122. A table is a snapshot: when one of those programs adds an option, the
  table moves with a test. The input `xargs`, `find`, `parallel` and `sem` hand on is
  carried by a marker through every wrapper and runner to the program that runs it
  (`_shell_runs_marked`, `_Walk`), so a wrapper with no command of its own runs the input
  (`xargs timeout 5`). The tests pin what stays allowed beside each refusal
  (`ls | xargs echo bash -c`, `xargs -n1 tmux kill-session -t`, `poetry -C shell install`,
  `parallel python3 {} ::: a.py`): a narrower reading that refuses those is a regression
  too. bash's spaced `$[ X ]` is joined back into one expansion (`_rejoined`), as a split
  `${ X }` is.
- `parallel` and `sem`'s option table comes from parallel 20261122's
  `options_completion_hash`, every alias included: an option missing from it is read both
  as a flag and as taking a value, so `--link echo {1}` read `echo` as a value until the
  flags were listed. `_Strings` searches a renamed string (`-I @@`) through the whole word
  and the patterns that end in `}` only up to the last `}`, which keeps the search linear:
  `test_the_search_finds_what_one_pattern_finds` holds it to the single
  `renamed|defaults` pattern it replaced, so a change to either half keeps that test.
- `nix-shell --command` reads a word of `_KEEPING_OPEN` (`return`, `alias`, `enable`) only
  as a command, past builtin prefixes and keywords (`_command_word_first`), and blanks a
  heredoc's body in the line with the `exit` it appends (`_exit_runs_last`), as bash reads
  the startup file. `export F={}` and `readonly F={}` put parallel's input in as the
  assignment `F={}` (`_declared_as_assigned`); `declare`, `typeset` and `local` stay
  refused, since a compound value into an existing array is evaluated. That reading holds
  only on a line that cannot make `export` something else (`_may_rename_builtins`: `alias`
  in any word, a function-defining word, `enable` / `disable` / `eval` / `source` / `trap`
  as a command, or a command word the shell decides); otherwise the plain refusal stands.
  Each command is also judged past its builtin prefixes (`_past_precommands`), so a value
  reaches the shell `exec`, `command` or `builtin` starts.
- A starter's idle option (`xcrun -f`) hides the program only in the readings that give it:
  `_starter_options(active=)` collects the starts some reading reaches with no idle option
  before it. Reading idle across all readings at once dropped `xcrun -zf bash -c LINE`'s
  verdict. Past `_MAX_UNKNOWN_LETTERS` unknown letters a cluster is read as 1.3.11 read one
  (the rest or the next word, then it ends), never refused: refusing there refused
  `pipenv run -v pytest -pno:cacheprovider`.
- Since 1.3.10 a reading with unset variables empty (`_read_unset`) refuses the line for
  every refusal it meets, as the line written that way is refused. It passes over only a
  stdin program on a line that feeds none and Python's own `-m` naming no module
  (`_NamesNoModule`), where Python runs nothing; even then what runs first is still read
  (a profiler's `-o` file, the module before `-i`'s console), as a `_ModuleReading`. Never
  catch `_Unanalyzable` wholesale there: a nesting limit must stand. The words that name
  what Python runs (the module, `runpy`'s, `trace`'s and the profilers' arguments,
  `_module_places`) are read with unset texts as options are.
- Since 1.3.10 the modules a reading of an interpreter's words runs (with unset variables
  empty, or given the line's values) are walked inside the outer walk, at the interpreter's
  place (`_InterpreterPlace`, `_Walk._walk_readings`), as the modules of the words as
  written are: the directory, the values and the stdin the line feeds exist only there.
  They are commands the interpreter runs, not a further reading of the line, and as plain
  argvs they make no value sure. A reading the walk cannot follow (past `_MAX_VARIANTS`, or
  past the walk's reading budget) refuses where it may run a module. A `$` program's value
  (`known_argvs`) is decided with the stdin the line feeds.
- The module commands leave the line's variable state as they found it (`_VARIABLE_STATE`,
  put back after `_walk_commands`), and so do the commands a path-named interpreter or a
  `$` program's wrapper runs (`named_inner`, `valued`): a child process sets no shell
  variable, and a value recorded there turned a later read of the line undecided. The mark
  is taken before such a text is scanned, so the scanner's arrays and functions are put
  back too. What a `$` program's eval or precommand value runs (`prefixed`) runs in the
  line's own shell: it is walked beside the command (`beside=True`, so a scanned array
  unsures a name rather than hiding its values) at the command's place with `plain`
  False, and never put back. Placed as plain, its assignment would become the latest sure
  one and lower 1.3.9's verdict (`D=rm; X=eval; $X 'D=x'; $D -rf /tmp/x`); put back, its
  scanned array hid a value the line gave (the third review's drop). The
  state is put back by an undo journal (`_Walk._mark` / `_put_back`): every change to a
  `_VARIABLE_STATE` field goes through `_add_to`, `_append_to`, `_extend`, `_entry`,
  `_put` or `_flag`, or it is not undone; a copy of the state per reading made long lines
  quadratic. Add a new variable-state field to `_VARIABLE_STATE` and change it only
  through those helpers. A wrapper's own inner command (`python3 -m mapfile D`, `env read
  D`) still leaves its changes, as 1.3.9 did: putting it back lowers 1.3.9's ask to allow
  on a benign value.
- The module walk is bounded by work, not only by readings: a command already walked with
  the same context at no greater depth is skipped (`_module_key`; any command that records
  a variable or tokenizes text makes the walk unclean and turns the memo off), and the
  walk refuses past `4 * len(line) + 1024` characters of walked commands. A refusal met
  there keeps the walk (`_Unanalyzable.walk`), so an unreadable URL host stays the reason
  in shadow mode (`_walked_unreadable_url`); never let a waivable refusal replace it. A
  refusal met in the line's own segments leaves the rest walked (`_Walk.of`), and so does
  one met in any text or argv a command runs (`_Walk._walk_item`, and the groups loop over
  what a command runs): the first refusal is raised after, with the walk, so the hosts
  every command names are read. A reader's unexpected shape (`_READER_ERRORS`) is such a
  refusal ("it cannot be read"), never an exception that leaves the walk behind. A memo hit
  counts the skipped walk's reach toward the nesting limit.
- An interpreter named by a path, or a Python in any spelling `install_command._python_name`
  folds (a free-threaded name, another case, a Windows suffix, path or drive letter, the
  windowed and debug builds, zsh's `=`, the `py` launcher with its picking word dropped by
  `_launcher_words`), is read by `_named_interpreter` as one in the line as written and in
  its readings: it refuses where its name does, and what it runs is walked beside it
  (`named_inner` in `_command`), whose leaves are leaves of the line: allow rules read them
  as they read python3's module commands. It is never made a wrapper, so allow rules read
  the command itself as written too: making `PYTHON3` or `py` one would let
  `allow=("pip *",)` admit `PYTHON3 -m pip install x`, which 1.3.9 refused. The same fold decides where a Python's module writes
  (`_python_module_writes`) and which interpreters a glob among the options holds
  (`_interpreter_named` in `_planted_globs`, `_valued_globs`, `_shifting_words`). A refusal
  such an interpreter meets (its words, its readings, what it runs) is kept by
  `_Walk._defer` and raised by `_Walk.of` once the line is walked, with the walk on it, so
  an unreadable URL host anywhere in the line stays the reason, as it was while 1.3.9 read
  no interpreter there; a wrapper's own refusal (`python3 -c 1`) still stops the walk where
  it stands, as in 1.3.9 (the line's other segments are still walked for their hosts). A
  `$` program whose value names a wrapper, a precommand word or `eval` walks the command it
  runs beside the line's own (`valued` and `prefixed` in `_command`, `_prefixed_command`; a
  value assigned after a keyword read through `_ValuesWith`, built once while
  `keyword_values` stays the same), never in place of it. A launcher's pick a reading gives
  (`X=-3.12-arm64; py $X -c 1`) is dropped by `_launcher_words` in `_interpreter_values`
  and `_read_unset` before the reader sees the words. find's `{}` among an interpreter's
  options is refused where it may start with `-` (`_Walk._marker_may_be_option`): a start
  that is an expression word or that the shell decides (`$`, a glob), and under
  `-execdir` / `-okdir` (BSD passes the bare name) unless `_names_no_option` holds for the
  action's name tests.
- Deny and ask rules read `_Walk.operand_forms`: each command with the values the line gives
  its `$` words, values assigned after a keyword and a literal array's elements
  (`_array_elements`, `_array_forms`). A command whose `$` words take more values or
  combinations than `_operand_values` reads goes to `_Walk.operands_cut`; it is refused as
  unanalyzable where a deny rule names its program and asked about where only ask rules
  do (`_cut_for_a_rule`, after the held list, so a later deny still stands): a rule is
  never read against part of the values. The count that decides it (`_past_the_values`,
  `_forms_count`) mirrors `_with_values`: each expansion as written or as one of its
  values, so a cut and a full read meet at 32 forms. `_array_forms` reads a negative index
  from the end and cuts past 32 assignments or `_MAX_ARRAY_ELEMENTS` elements, at an
  element holding `$` and at an index of more than nine digits (never `int()` of a longer
  one). Forms are kept once (`_add_operand_forms`) and charged to the decision's character
  budget; past it the command is a cut. A program value assigned after a keyword is read
  for writers (`commands`) and in `known_argvs`. Not read: `set --`, `read`,
  `${X:=WORD}` in another command, computed forms, `$X$NOPE` and an element set after the
  literal.
- A new wrapper-like program is a `_LAUNCHING_OPTIONS` reader (judged itself, its text
  walked beside it, left out of `_Walk.lines`), not a `_WRAPPERS` entry: a wrapper needs no
  allow rule of its own, so making one lowers verdicts under an allow list.
- `ShellCommandPolicy.canonical()` carries the 0.21.0 fields only when they leave their
  defaults, so a default policy keeps its digest; `shell_command_defaults()` sets
  `allow_internal_hosts`, so its digest moved in 0.21.0.

---
date: 2026-12-18
decided_by: Sattyam Jain (maintainer)
recorded_by: Sattyam Jain
area: argument-value-gates
status: accepted
source: session 2026-12-18, the 1.3.2 work order (Agentica's CVE-2026-154724, NVD 2026-12-17)
---
The paths a writer names in its own arguments meet `redirect_deny` and `redirect_allow` as a
redirection's target does: the destination of `cp`, `mv`, `install`, `ln`, `rsync` and `scp`
(or their `-t` directory; for rsync and scp only a local one), every file `tee` names,
`dd of=`, the files `sed -i` edits, and the directory `tar -x -C`, `unzip -d` and `7z x -o`
extract into. Each is read as a file and as a directory: as a directory it is refused when a
`redirect_deny` glob, cut at a `/` after a part holding a character other than `*` and `?`,
matches it and `redirect_allow` does not admit the whole glob beneath it. A redirection keeps
its file-only reading. A writer's path the shell decides (a `$` value, a glob, a brace,
`~user`, xargs or `find -exec` input) is held as an undecided read is: asked about when the
policy can ask (an ask rule or `default="ask"`), else denied. `redirect_deny` also holds
`.git`, `.git/modules/*/config`, `.git/modules/*/hooks/*` and `.git/config.worktree`, each in
any directory; `SafePath`'s lists stay as they are. The read check still skips a copier's
destination.

Why: 1.3.1's docs stated the writers were judged by their rules only, so an allow rule for
`cp` or `tee` let an agent plant a nested repository's `core.fsmonitor`, which the host's
next `git status` runs. Because the docs listed it as not read, closing it is hardening, not
a bypass of a stated check, and it went out as a public PR. The known cost: `install` into
`/usr/local/bin` and a copy into `~` itself need `redirect_allow`, and a glob in a writer's
path (`sed -i s/a/b/ *.py`) is asked about or denied.

The same PR, under the 2026-12-17 standing approval, also reads each source's name inside a
copier's destination (after the read check, so a refused read keeps its reason), rsync's log,
batch, backup, partial and temporary paths, and every relative write target under the
directories the line changes to.

After two independent reviews of the first draft, the same PR also reads: backups and the
other files an option names (`-S` / `--suffix` / `install -B`, `install -M`, `--exchange`,
`--write-batch`), tar's archive on create and its renamings' text, `7z a`, `link`, `ditto`,
`gnutar`, `bsdunzip` and `coreutils cp`; GNU's option reading with `POSIXLY_CORRECT`; a
source name's glob or brace as a pattern (a wildcard-led one only under dot globbing, so
`cp -r src/* dist/` stays allowed) and find's `-name` pattern as `{}`; `$HOME`,
`/private/etc` and climbs out of a home or of three levels or more, for redirections too;
the root `/` as a directory; `commondir`, worktree configs and the packaged system
`gitconfig` files. A relative write under `cd "$D"` or `find -execdir` is held, as a read
there already was. `mv` onto `/dev/null` is refused (it replaces the device). The program
`install --strip-program` or `STRIPBIN` names is judged by its own rules. A climb of one or
two levels stays read as written: reading it from `/` would refuse `cp x ../lib/y` in any
project one or two levels below `/`.

The second round's fail-open review (run on the real tools) found eight more ways to write
unread; 1.3.1 allowed each, so none was a regression. Six are fixed here: a `+` that is not
right after `{}` stays in find's command; find's `-path`, `-wholename`, `-regex` and `-o`
branches name `{}`; a writer's `$` word is put in with the line's value or holds the command;
zsh's `-4` turns on dot globbing; a glob past the length limit is held; ditto joins a file
source; `scp -t` is held. Two stay outside this release, as documented limits: a program
behind a wrapper the walk does not know (`caffeinate`, `flock`, an alias) is judged by its
own rule, which only `default="allow"` admits; and a `find` action with no name test before
it copies what it finds unread, as `cp -r evil/. sub/` copies a directory's contents. The
same round turned `find . -name '*.py' -exec cp {} out/ ';'` back to allowed: a
wildcard-led name read under dot globbing now stands only for the dot files it matches, so
it no longer met `sitecustomize.py`. The round-2 bug and bypass review stopped before it
reported, so round 3 is the last.

The third round (a fail-open hunt and a correctness review, each on the real tools) found
more lines written unread, all allowed by 1.3.1 too; every one is fixed here, and these fixes
shipped without a fourth review, since three rounds is the limit: BSD sed's `-H`, a brace
word or zsh's `=cp` that makes an option or a program, find's escapes, negations, test
values and each action's own `-and` chain, a `BASHOPTS` that turns on dot globbing,
`TAPE`, bsdtar's `-W` and leading backslash, GNU tar's `\L` / `\U` case escapes, 7-Zip's
`-u...!NAME`, a local `rsync -M`, `POSIXLY_CORRECT` for rsync and ditto, scp and rsync to a
loopback host, ssh's `-E` and `UserKnownHostsFile`, `~+` / `~-` with `PWD` set, an array
as the program, and `coreutils mv` onto `/dev/null`. The same round showed the directory
reading cost ordinary copies, so a plain copy of named files is now read by those names
(`cp settings.json .vscode/`, `cp x ~/` and `cp ~/.bashrc ~/.bashrc.bak` are allowed); a
recursive copy, mv, ln, ditto, an extraction, a glob source or a `find` `{}` with no name
test still reads the destination as a directory. Two readings stay narrow on purpose, since
widening them broke tests earlier releases pin: brace and `=` words are read for writers,
not against deny rules (`{rm,-rf} /tmp/x` meets no rule, as 1.2.0 says), and ssh's `$`
words hold nothing (`ssh "$HOST" uptime` stays allowed). `FIGNORE` was proposed as a
dot-globbing switch; bash and zsh both use it only for completion, so it is not read.
Stated limits: a glob matching a planted file named like an option, a wrapper the walk does
not know, a backup-named destination that already is a directory, state earlier calls left,
and ssh's sockets.

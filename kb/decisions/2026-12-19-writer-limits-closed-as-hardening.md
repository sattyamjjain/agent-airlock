---
date: 2026-12-19
decided_by: Sattyam Jain (maintainer)
recorded_by: Sattyam Jain
area: argument-value-gates
status: accepted
source: session 2026-12-18/19, "complete every thing from it, make it 100% complete" on the 1.3.2 completion report
---
The limits the 1.3.2 guide listed as not read are read in 1.3.3, as public hardening: more
writers' own paths (curl, wget, sort, uniq, perl and ruby `-i`, patch, split, csplit,
base64, iconv, truncate, sponge, xxd, openssl, ssh-keygen, the compressors), a link the line
makes and then writes through, an unquoted glob before `--` that may expand to a file named
like an option, the command a runner program (`unshare`, `nsenter`, `flock`, `systemd-run`,
`pkexec`, `script` and the rest of `_RUNNERS`) runs, a backup-named destination of a command
that may fill a directory, and the sockets ssh creates. A runner or `script` that would start
a shell with no command is refused, as `chroot` with none was.

Why: each was a documented limit, so closing it is hardening, not a bypass of a stated check
(the 2026-12-15 ruling), and it ships in a public PR.

How it is judged: the 1.3.3 writers' destinations are judged after every check 1.3.2 made
(the URL, git-remote and quantum checks), so a line those rules named keeps their rule and
detail; the URL and quantum tests pin that. A `$` path of ssh-keygen or openssl is not
read (a glob or tilde form is), and their `$` words hold nothing, since the quantum tests pin
`ssh-keygen -f "$HOME/.ssh/id"` and `openssl genpkey ... -out "$KEY"` to the quantum check.
An option-named glob is held for writers and for programs whose options run a command, and
for cp, mv, ln, tee and the path-only writers only when a name it may expand to meets
`redirect_deny`; `./*` and `--` are the way out. A link is followed in any order the line
makes it, through up to four links and a budget of link paths; past either the write is
held.

The reviews of the draft widened the same readings, still public hardening: every suffix a
decompressor takes off, in any case, and pigz, pbzip2, lbzip2, the lzip family and lzop;
`perl -x` and `ruby -C` beside `-i`; `curl -T file:`, `--output-dir` and wget's `;type=`;
`patch -d`; openssl's `-CAserial` and serial file, ssh-keygen `-O checkpoint=`, valgrind's
other output files; any ssh `ControlMaster` value but `no` / `false`, with `%` tokens put
in; an option word the shell finishes (`"-$X"`) held for a writer; `unzip`, which reads an
option after `--`, held on a glob there; `systemd-run -p` properties read or refused; the
places `bwrap` and `firejail` bind or make writable; and a program a runner option starts
(`fakeroot --faked`, `dbus-run-session --dbus-daemon`, `faketime --date-prog`) judged as a
command.

The second round of reviews widened them again, also public hardening: `cpio` and `pax`
as writers (an extraction that may write absolute paths, `cpio -i` without
`--no-absolute-filenames` or `pax -r`, is held); links `rsync` and `ditto` carry, and a
write into a copy `cpio -p`, `pax -rw` or an archive made after a link (held); GNU sort's
`-y` before an option; curl's loopback `file:` hosts and `--proto-default file`; ruby's
`-X` and a second `-C`; ssh's `%k` / `%r` tokens and the backslashes `-L` drops; a
`systemd-run` working directory written with `-` read also where the command runs without
it; firejail's `--dbus-log`, its unknown options refused, and a write into
`~/.config/firejail` held on a line that runs firejail without `--noprofile`; brace words
read before their globs; python and node in the planted-glob list, read only before the
script; option variables of pigz, lzop, lbzip2 and valgrind, and a `.valgrindrc` the line
writes, held; openssl's `$HOME` / `$PWD` paths and `srp -srpvfile`; and readings too large
to finish (perl and ruby `-i` suffixes by directories, `curl -O` names by output
directories) held instead of cut short.

The third round widened them once more, also public hardening. Three rounds is the limit,
so these fixes were not reviewed again, and the release PR says so: firejail's and
valgrind's places keep the deny list; a link named by an absolute path is followed; zsh's
`=sort` and `valgrind.bin` are read as the tool for the 1.3.1 checks; pax is read with and
without permutation; ssh's `-D` / `DynamicForward` sockets and a forward's leading spaces are
read; curl's `file:` path is read without its query and fragment; a `--` that is an option's
value ends nothing for the planted-glob check; every python version (`python3.12 *`) is in
the planted-glob list; an option list the line gives a plain value (`GZIP='-S rc' gzip`,
`XZ_OPT`, `UNZIP`) is read as options instead of held; a bracket ends at `[=c=]` and
`[.c.]` as at `[:class:]`; a copy of `.` or a glob source carries the links the line made;
and a planted glob too long to read is held.

Kept as is (the 2026-12-18 ruling stands): one- and two-level climbs, archive members and a
copied directory's contents, brace and `=` words against deny rules, ssh's `$` words, and
state earlier calls left. Also left: a firejail profile or `.valgrindrc` an earlier call wrote (firejail's
`--profile=:NAME` is looked up in `~/.config/firejail` too), ssh-keygen's `$` paths, a `ControlMaster` set in an ssh config file (sockets
cannot replace an existing file, since ssh links them into place) and an option-named glob
for scp, ssh, ssh-keygen, dd and find, whose readings tests pin.

Known costs: `curl -OJ`, `wget -r` and a `$`-led writer operand are held; an ssh master socket in `~/.ssh` is denied;
`mv ~/.bashrc ~/.bashrc.bak` is denied; `truncate -s0 *.log`, `lzop -x` and `unzip -- *`
are held; `fakeroot -l`, `dbus-run-session --config-file`, a `firejail --profile` file
outside `/etc/firejail`, `firejail --join`, a `bwrap --symlink` beside a writable bind and an
unlisted `systemd-run -p` property are refused; and `cp * dist/`,
`tar czf a.tgz *`, `gzip *.log`, `sed -n p *.txt`, `sort *.txt` and `vim *.py` are asked
about under an allow default, and so are `python3 *`, `cpio -i < a.cpio`, `pax -r -f a.pax`,
`GZIP=-9 gzip f`, `curl -s -- *` (no table of curl's options is kept) and
`cp p ~/.config/firejail/x.profile && firejail make`.

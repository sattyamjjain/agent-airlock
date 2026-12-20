---
date: 2026-12-19
decided_by: Claude Code session, under Sattyam Jain's standing approval of 2026-12-17
recorded_by: Sattyam Jain
area: argument-value-gates
status: accepted
source: session 2026-12-19, building the 1.3.5 work order
---
Since 1.3.5 the shell policy reads a removal as a write: the files `rm`, `unlink` and
`shred` name, a source `mv` moves away and what `rsync --remove-source-files` sends meet
`redirect_deny`. Holding the hook file from writes meant little while `rm .codex/hooks.json`
or `mv .cursor/hooks.json /tmp/x` took Airlock out of the agent's way.

A removed path is quiet: it is read in every form the line gives it, but a path the line
does not give is never held, since removing a file the list does not name writes nothing.
So `rm -f "$tmp"` and `mv src/*.py lib/` stay allowed. A value the shell decides is read
as a plain name and as empty, so the text around it still counts: `rm ".github/hooks/$f"`
and `rm ".codex/hooks.json$x"` are refused, `rm "$f"` is not. The empty reading is skipped
where it would make a relative word absolute: `rm -rf "$d"/*` stays with rm's own rules.
What xargs hands a remover is held (`ls *.tmp | xargs rm` is asked about), and so is a find
xargs runs or gives its input to, a removal whose reading runs past a budget (a long glob,
a long chain of links, brace forms not all read) and one through a link whose target the
shell decides: it is never dropped.

A sweep is read the way `rm -r build` is. A wildcard-led glob is refused only when its
directory holds a listed path and the glob meets that path (`rm .codex/*`, not
`rm .github/*.md` or `rm dist/*.json`). find's `{}` and `-delete` are read through find's
start directories and through name tests that start with no wildcard, against a listed
file's name or a dot directory; `-name '*.json'` and `-name data` are sweeps. The second
review found the wider readings refused `find . -name 'tmp*' -exec rm {} +` and
`rm -f .vscode/*.log`, which is why they were narrowed. The third found `rm -f */*.o`
refused because `*` could be an `authorized_keys/` directory (sshd's per-user layout, held
anywhere): a wildcard-led directory part now reaches such a plain-named directory only
when the path spells it. A wildcard-led name in the line's own directory is read only for
its dot files, so `rm -f *.json` beside an `opencode.json` is allowed: reading it whole
would refuse every `rm *.json` and `rm *.py` (`sitecustomize.py` is listed), and the guide
names it as a limit.

Removals, and the files find's own actions write, are judged after every other write, so
they never spend the link budget the other writes were read with; the second and third
reviews each found a line whose deny fell to ask because one of them ran first.

rm keeps `/` unless `--no-preserve-root` is given, as GNU rm does by default and BSD rm
always does; a pinned 0.10.29 verdict (`sh -c 'rm -rf /'` is ask under an ask policy)
depends on it. find's `-delete` from `/` is likewise left to the policy's rules, which
the write-action tests pin.

Not read, and named in the guide: a directory above a held one, a find name test that is
a sweep or uses `-path` / `-regex`, a `cd` the shell decides, values given through
positional parameters, arrays and other forms the policy does not follow, programs that
remove as they go (compressors, `tar --remove-files`, `zip -m`, `trash`), git's
working-tree commands, `chmod` / `chown` / `chattr`.

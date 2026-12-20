---
date: 2026-12-20
decided_by: Claude session, under Sattyam Jain's standing approval
recorded_by: Sattyam Jain
area: argument-value-gates
status: accepted
source: session 2026-12-20, the 1.3.7 release
---
The 1.3.7 path, SQL and bridge readings shipped the way the 1.3.3 to 1.3.6 fixes did: the
work sat on a local branch, went into the release PR as one commit under neutral wording,
with tests under a neutral name (`tests/test_reading_forms_1_3_7.py`), and the docs and kb
described it only after PyPI served 1.3.7. Three advisories were published after that.

GHSA-jvmx-vq39-vhr2 counts a listed file `SafePath`, `FilesystemPolicy` (`validate_path` and
the `@Airlock` filesystem step) or the shell's `read_deny` admitted under another spelling a
file system opens (case, characters APFS or NTFS fold, escaped bytes, macOS's `/private`,
`/System/Volumes/Data`, `/.nofollow/`, `/.resolve/<N>/` and `/.vol`), an unrooted `SafePath`
that did not follow links, a link past `PATH_MAX`, and the step-3 arguments it did not read
(bytes, nested names, `**kwargs` names).

GHSA-mh2j-rp3q-r4rv counts what `ReadOnlySQLGuard` admitted in a fragment field: a statement
whose first word is not a data-changing keyword (`ROLLBACK`, `SET`, `CHECKPOINT`, `EXPORT
DATABASE`, DuckDB's `INSTALL AND LOAD`), the keys of a mapping under a fragment field, and a
NUL character.

GHSA-hx2g-hwg8-gpxx counts what `CodeSandboxBridgeGuard` admitted: a Python loader kept as a
value where the guard did not read, a by-name lookup whose literal name is in parentheses,
prefixed or joined, a bytes literal given to a code runner, and `require` handed on through a
class or a value it returns.

Not counted, and public: the false refusals the SQL reading adds (a bare `end` or plain text
such as `Install guide` in a condition field), listed under Changed in the changelog; and
the rooted `SafePath` reading of a symlink loop, which depends on the Python version (refused
on 3.11 and 3.12, admitted from 3.13 as 1.3.5 admitted it there; the open fails with ELOOP).
Making every path check refuse a loop on every version is left to the next patch. The 3.13
docstring compile failure CI caught before the merge never shipped.

Why: the 2026-11-01 ruling sends a bypass of a stated check to a private advisory first. The
docs said `SafePath` and the deny patterns refuse listed files, the SQL guard keeps a fragment
to a condition, and the bridge guard refuses a loader handed on as a value.

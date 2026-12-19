---
date: 2026-12-19
decided_by: Claude session, under Sattyam Jain's standing approval
recorded_by: Sattyam Jain
area: argument-value-gates
status: accepted
source: session 2026-12-19, the 1.3.5 release
---
The 1.3.5 path spellings shipped the way 1.3.3's and 1.3.4's shell readings did: the fix sat
on a local branch, went into the release PR under neutral wording with tests under neutral
names (`tests/test_path_forms_1_3_5.py`), and was described in the guide,
`src/agent_airlock/CLAUDE.md` and the kb only after PyPI served 1.3.5. The advisory,
GHSA-jc5p-5497-f733, was published after that.

What the advisory counts: a listed file admitted under a spelling a file system opens as the
same file. That covers an NTFS stream suffix, an 8.3 short name, a trailing space on a shell
write target, a doubled separator or a `.` component, and a NUL character in a shell line,
which bash drops. The door hosts' hook, plugin and MCP files that 1.3.5 added to the deny
lists are not in it: those names were never listed before, and adding them was public work
(#735).

Why: the 2026-11-01 ruling sends a bypass of a stated check to a private advisory first.
Until 1.3.5 SafePath's docstring said it refuses a path that matches a deny pattern "as
written or with each component's trailing dots and spaces dropped, as Windows opens it", so
another spelling the file system opens as a listed file got past a stated check.

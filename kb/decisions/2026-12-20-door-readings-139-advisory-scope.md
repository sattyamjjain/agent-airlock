---
date: 2026-12-20
decided_by: Claude session, under Sattyam Jain's standing approval
recorded_by: Claude session
area: doors
status: accepted
source: session 2026-12-20, the 1.3.9 release
---
The 1.3.9 door path readings, the `FilesystemPolicy` deny-pattern readings and the
`EgressVolumeGuard` encoding refusal shipped the way the 1.3.3 to 1.3.8 fixes did: a local
branch, three review rounds, folded into the release PR as one commit under neutral wording,
with tests under a neutral name (`tests/test_readings_1_3_9.py`). The docs and kb described
them only after PyPI served 1.3.9, and two advisories were published then.

GHSA-5g4p-h3qw-xg4q (medium) counts the hook and permission-prompt paths read where Airlock
runs rather than where the host opens them: nested values, keys and argument names, the
`url`, `secret_ok` and `path_segment` roles, `file:` URIs, `~` paths, whitespace or U+FEFF
at either end, and a Codex call's own `files` argument replaced by the derived one.

GHSA-9w3c-xvj8-536f (low) counts `FilesystemPolicy` with `allow_symlinks=True` matching deny
patterns only against the resolved path. It needs a non-default setting and a link already in
the project, hence low.

Not counted, and public: the `EgressVolumeGuard` refusal of a value it cannot encode (it
raised before, which the call path already turned into a refusal), the same refusal reason on
every Python for a path `validate_path` cannot resolve, and the permission-prompt and Docker
interceptor refusals of `~` and `file:` paths with no working directory (listed under Changed).

The order inside a hook is the rule to keep: the engine decides first on 1.3.8's arguments,
and the door's own readings refuse only a call the engine admitted. An earlier draft refused
in the door before the engine ran, so a call the engine would also refuse skipped its alerts,
quarantine, run budget, sequence history and decision log; the third review round caught it
(`TestARefusalTheEngineMakesKeepsItsRecords`). A top-level relative path with no working
directory is still refused first, as in 1.3.8.

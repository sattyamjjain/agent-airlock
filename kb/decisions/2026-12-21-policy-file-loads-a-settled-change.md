---
date: 2026-12-21
decided_by: Claude session
recorded_by: Claude session
area: policies-and-presets
status: accepted
source: session 2026-12-21, the 1.3.10 review of policy-file reloads
---
`PolicyFile` loads a changed file only once it has settled: when a check finds the same bytes
and mode (size, mode, SHA-256) as the check before it, whatever its mtime or inode, or when
the file was last modified two seconds ago or more (`_SETTLE_SECONDS`). A change still
pending after `_PENDING_LIMIT_SECONDS` (10 s on the resolver's clock) is loaded as its bytes
then are. A check that waits logs `policy_file_change_pending` (a warning, once per change).
The first load and `PolicyFile.reload()` are not delayed. A reload that fails is tried again
at every check, without waiting to settle again. A reload loads only the bytes the settled
check saw (`_EXPECTED_SHA256`), refusing other bytes before `_adopt_state` links anything,
and records the stamp of what it loaded. A file holding the bytes and mode it was loaded from
is not loaded again.

Why: an editor that saves in place truncates the file and then writes it. A check landing
between the two read a complete-looking but shorter file: both reads agreed, the stat had not
moved, and a policy with its last lines cut off loaded (a `denied_tools` line lost lets the
tool through). Only time tells a finished save from one still being written.

Round 2 of the review changed three things. A whole stamp seen twice never matched a file
rewritten before every check (a sync loop's `cp`, a template renderer): its mtime moved each
time, so a tightened policy was never served, a broken one never refused under `deny`, and
nothing was logged; the bytes decide now, and the pending limit bounds the wait for bytes
that never repeat. A save that started after the settled check was loaded part-written, and
a `cp -p` rollback after a change during the load matched the recorded stamp and never
loaded; the expected SHA-256 closes both. And every check hashed the whole file under the
lock (0.4 ms for 1 MB at `check_interval=0`); a check now hashes only when the stat, ctime
included, moved since the last hash or the file changed in the last `_TICK_SECONDS` (3 s),
where a rewrite of the same size in the same tick shows only in its bytes. On Windows,
where Python gives the creation time as `st_ctime`, every check still hashes.

Round 3 changed five more. A hash dated from the wall clock was trusted once the file was
three seconds old, so on a file system with coarse timestamps (1 s on HFS+ and ext3, many
network mounts) a same-size rewrite in the tick of a hash was never loaded, and the reload
expecting the hashed bytes failed for good; a hash is now reused only when it was taken
`_TICK_SECONDS` after the file's ctime (the ctime alone, which `utime` cannot set: a future
mtime from `cp -p` hashed at every check), and a failed reload drops it. A failed reload now
ends the wait it settled, so the next change waits afresh rather than loading cut short at
first sight. A check that finds no readable file expects bytes no file has, so a file that
appears before the read loads only once settled, and no stamp is ever recorded as loaded
without a file. A failed reload is logged once per error and file, not at every check.

The cost: a change made a moment ago takes effect up to one `check_interval` later (one call
later with `check_interval=0`), and once a cut save has loaded, the complete file waits one
more settle, so the cut policy is served up to one `check_interval` longer than in 1.3.9. A test or tool that writes a file and expects the very next
check to load it must check once more, or date the file back. Writers should still rename a
complete file into place: a save that stops part-way across two checks, or for two seconds,
can still be read part-written (less likely than before, and a reload after an in-place
change of size logs `policy_file_rewritten_in_place`).

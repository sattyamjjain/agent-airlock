---
date: 2026-12-23
decided_by: Sattyam Jain (planning question for 1.3.11)
recorded_by: Claude session
area: doors
status: accepted
source: 1.3.11 planning ruling of 2026-12-23; shipped in 1.3.11
---
In every door (`airlock check`, `serve`, the hooks, `permission-prompt`) a string holding
`://` keeps the reading 1.3.10 gave it
([scheme-shaped strings](2026-12-22-scheme-shaped-strings-read-as-paths.md)): a path when
the text before its first `/` names a directory or a link where the door reads relative
paths, a URL when it names none. No door adds a refusal by the shape of the text before
`://` (a space, a leading digit, a doubled colon, a `/`). `tests/doors/
test_url_shaped_values_keep_their_reading.py` holds that reading for each shape.

Why: a refusal by shape refuses ordinary values that hold `://` and open nothing, and the
1.3.10 reading already looks up what the tool would open. Change the reading itself, in
`_base_dir`, rather than adding a door-only refusal beside it.

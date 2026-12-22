---
date: 2026-12-22
decided_by: Sattyam Jain (the work order), and the lead session's rulings on its reviews under his standing approval of 2026-12-17
recorded_by: Claude session
area: argument-value-gates
status: accepted
source: work order of 2026-12-21 and review rulings of 2026-12-22; shipped in 1.3.10
---
A string holding `://` is read as a path by step 3, the hook doors' own readings and a
policy engine's `paths` when the text before its first `/` (or its first `/` or `\`) names
a directory or a link, a dangling one too, where the tool opens a relative path
(`_base_dir.names_a_local_entry`). Nothing else decides: there is no list of schemes, and a
regular file so named does not count. Step 5 still reads the value as a URL.

Where nothing can be looked in:

- A door whose host named no directory: a path under a `path` role or under a path-named
  key nearest the value (refused as relative), a URL under any other key.
- A base directory that is missing, is no directory, or that this process may not search
  (EACCES, EPERM): a URL under a key that names no path. Accepted trade-off: `xy://creds`
  under such a key is admitted when the host's directory is closed to Airlock.
- In process, a working directory this process may not search: a URL under every key.
- A base directory that is a symlink loop (ELOOP): a first part counts as there, so such a
  string is read as a path and refused.
- A base directory too deep to look up (ENAMETOOLONG): each first part is looked up before
  its directory, and a relative `paths` fact there is refused (`_UNRESOLVABLE`), as step 3
  refuses the path.

`bind_resolved_paths=True` passes an `http://` or `https://` value to the tool as sent; a
string of another scheme read as a path is rebound. The `paths` fact reads the shape of text
holding a web URL with that URL left out, and reads a `path` role's mapping keys and object
properties by the nested rule, as step 3 does.

Why: a check must read the place `open()` opens. A list of schemes misses a name any host
can create, and reading every `://` string as a path would refuse ordinary URLs. Looking up
the first part reads what the tool will open. Where Airlock cannot look, a URL under a key
that names no path keeps 1.3.9's verdict, and a path role or path name still refuses.

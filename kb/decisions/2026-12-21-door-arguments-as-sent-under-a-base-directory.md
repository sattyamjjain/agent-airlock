---
date: 2026-12-21
decided_by: Claude session (the lead session's plan), under Sattyam Jain's standing approval of 2026-12-17
recorded_by: Claude session
area: doors
status: accepted
source: 1.3.10 door fixes, session 2026-12-21
---
A door hands the engine every argument exactly as its host sent it. The directory the host
opens paths in goes with the call as its base directory (`agent_airlock._base_dir`, set by
the door around `DecisionEngine.check`, never read from the arguments), and each reader of a
path argument reads a relative path under it, in every form a tool may open it: step 3,
`bind_resolved_paths`, a policy engine's `paths` fact, a `WRITE_FILE` lease scope and the
door's own path readings. A relative path one of them needs, in a call whose host named no
usable directory, is refused (`relative_path`).

Which directory each door reads under:

- A door that runs apart from the agent reads under what the host names, and refuses with
  none: the hook routes (the payload's cwd, then `--cwd` or `X-Airlock-Cwd`), serve's
  `/v1/check`, AuthZEN and ACS routes (`X-Airlock-Cwd`), and the ContextForge, agentgateway
  and LiteLLM plug-ins (their gateways send no directory, so none).
- `airlock check`, `airlock run`, `airlock permission-prompt` and the in-process adapters
  read the process's working directory: there the process runs where the tool opens the
  path (a one-shot run its caller places, the MCP server `airlock run` starts, the server
  `claude -p` starts in the session's directory, the tool's own process). None gets a new
  flag for it.

A directory that is relative or holds a control character (C0, DEL or C1) or a `..`
segment names none. serve reads `X-Airlock-Cwd` as UTF-8 and answers 400 for one that is
not, for such a directory, for one with surrounding whitespace, and for one sent more than
once, rather than reading the call under no directory.

"Every form" means each place a tool may open the value: as sent, as a host that trims it
reads it, as a WHATWG URL parser prepares it, and each path a `file:` URI among those names
to Python's `urllib` and to a WHATWG client. One reader in `_base_dir` gives them
(`path_texts`, `file_uri_paths`), and every path reader calls it. A `file:` URI that names
no single absolute path (relative or empty, a host, two readings that differ) is refused by
each, except that outside a path argument text with whitespace right after `file:` is prose
to step 3 and `paths` (`File: report.pdf attached` keeps 1.3.9's verdict). Step 3 reads
them all, in process too, so a door that runs where its client works reads what a hook door
reads.

A guard that compares a path argument with roots (the GitPilot preset,
`StdioCommandInjectionGuard`'s `cwd_allowlist`) reads a relative one under the base
directory too, as 1.3.9's hook doors handed it over made absolute. A rule over a policy
engine's raw `arguments` is not changed: `arguments` holds what the host sent, and a rule
that judges where a path lands reads `paths`.

Why: a gate that reads a value as text (a command line, a URL, an option, a payload) reads
what the host runs, and only the readers of a path need to know where it lands. The
directory a door runs in says nothing about where its client's tool opens a path, so a
verdict must not depend on it.

Supersedes `2026-12-06-relative-paths-anchored-only-under-a-path-policy.md`. Its reason still
holds: a value such as `owner/name` is read as a path only by a configured path reader
(step 3 under a filesystem policy, and a policy engine's `paths` only under a `path` role or
a path-named key).

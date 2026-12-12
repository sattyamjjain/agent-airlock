---
date: 2026-11-21
decided_by: Sattyam Jain (maintainer)
recorded_by: Sattyam Jain
area: argument-value-gates
status: accepted
source: session 2026-11-21; PR #519 (0.10.36); CVE-2026-114496
---
`ToolArgSinkGuard(option_args=...)` refuses a string, or a list item, whose first non-space character is `-` (`deny_option_injection`). With `screen_all_str_args`, an argument whose name ends in branch, ref, rev, revision, commit, tag or remote gets the same check unless it is in `free_text_args`. `tool_arg_sink_defaults` lists `base_branch`, `branch`, `ref`, `rev`, `revision`, `commit`, `tag` and `remote`.

Why: codebase-memory-mcp passed a model-written `base_branch` to git, and `--output=<file>` made git write a file the model chose (CVE-2026-114496, CWE-88).

---
date: 2026-11-07
decided_by: Sattyam Jain (maintainer), work order of 2026-11-07
recorded_by: Sattyam Jain
area: mcp-spec-and-cve-guards
status: accepted
source: session 2026-11-07, CVE-2026-123783 work order; shipped in 0.10.32
---
When an advisory names one route, the fix closes every route of its class. His words for
CVE-2026-123783 (Skyvern, `types.CodeType`): "Close the CLASS: every way a string argument
obtains or builds a code object, not only the CodeType name." `EvalRCEGuard` gained a
code-object screen (`_CODE_OBJECT_ROUTES`), on by default; `extra_sinks` only adds and cannot
turn it off.

Implementation calls (Claude): the names stay out of `DEFAULT_EVAL_SINKS`, because presets
copy that set, a test pins it, and its call-shape regex misses aliases and attribute forms.
Of Skyvern's own fix it took `CodeType`, `FunctionType` and `LambdaType`, not `sys` or `types`.

Why: a denylist that blocks only the disclosed spelling is the defect the CVE is. `sys` and
`types` get no code object alone and are ordinary words.

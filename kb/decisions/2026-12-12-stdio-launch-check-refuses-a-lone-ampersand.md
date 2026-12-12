---
date: 2026-12-12
decided_by: Sattyam Jain (maintainer)
recorded_by: Sattyam Jain
area: mcp-spec-and-cve-guards
status: accepted
source: session 2026-12-12 (0.20.0 work order, "do all the best recommended")
---
`validate_stdio_command` refuses every token `StdioCommandInjectionGuard` refuses: from 0.20.0 `StdioGuardConfig.metachars` holds a lone `&`, `<(` and `>(` beside the tokens it had, adding refusals only. `StdioCommandInjectionGuard` does not gain a lone `$`: the one difference between the two sets is kept on purpose. The guard reads arguments a model wrote, where `$` is ordinary text, the CVE-2026-108953 and CVE-2026-111451 fixtures pin that a bare `$VAR` passes, and `DEFAULT_SHELL_METACHARS` is shared with `ToolArgSinkGuard`, whose Honest scope leaves `$VAR` out. `validate_stdio_command` reads a launch argv from configuration and keeps refusing `$`, as it has since v0.5.1.

Why: a lone `&` (the background separator) passed the launch check while the other stdio check refused it, the gap 0.10.25's red team closed in the guard. The work order asked whether the guard should also refuse `$`; the signed fixtures and the ToolArgSinkGuard scope show the gap is a recorded boundary, not drift. A differential of 300,000 generated argv (1.5 million decisions across both configs, both platforms and the guard) found no lost refusal and 19,038 new ones.

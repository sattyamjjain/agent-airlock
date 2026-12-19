# External listings: where each one stands

**Status: read from each list and pull request on 2026-12-08; the corrections below went out on 2026-12-09. Nothing here is posted
automatically; the maintainer opens, edits and closes every pull request by hand.**

Every row below was checked against the live repository (the pull request's state and the
line it adds, or the line on the list's default branch). Seven lines call the library
default-deny, which it is not as it ships: validation, output masking and the audit log are
on by default, tool allowlists and the guards are opt-in, and only
`SecurityPolicy(default_deny=True)` makes an empty allowlist refuse every tool. The same
correction already landed on `scadastrangelove/awesome-ai-security-tools` (on #154, and
through issue #238, opened by the maintainer and closed), and the repository has gated its
own copy since 0.10.29 (`test_self_description_makes_no_unqualified_deny_by_default_claim`).

Since 0.20.0 (2026-12-12) `default_deny` is on by default, so a `SecurityPolicy` with an
empty allowlist refuses every tool. The comments below, posted on 2026-12-09, describe the
release they were written against. The correction still holds for the library as a whole:
`@Airlock()` with no policy checks no tool name.

| List | Where | State | Action |
| --- | --- | --- | --- |
| `corca-ai/awesome-llm-security` | `## Tools` | PR #240 open since 2026-06-22; line corrected and comment posted 2026-12-09 | Wait for review |
| `ottosulin/awesome-ai-security` | `### MCP Security` | PR #515 open since 2026-10-04; line corrected and comment posted 2026-12-09 | Wait for review |
| `wearetyomsmnv/Awesome-LLMSecOps` | Agentic security table | PR #86 open since 2026-10-04; row corrected and comment posted 2026-12-09 | Wait for review |
| `RiccardoBiosas/awesome-MLSecOps` | AI Agent Security table | PR #97 open since 2026-10-09; row corrected and comment posted 2026-12-09 | Wait for review |
| `0xNyk/awesome-agent-cortex` | Agent Security and Robustness | PR #118 open since 2026-10-10; line corrected and comment posted 2026-12-09 | Wait for review |
| `LLMSecurity/awesome-agent-skills-security` | `## Tools & Frameworks` | PR #83 merged 2026-10-07; correction PR #151 opened 2026-12-09 | Wait for review |
| `basitalisandhu/awesome-agent-security` | tools list | PR #15 merged 2026-10-18; correction PR #37 opened 2026-12-09 | Wait for review |
| `e2b-dev/awesome-ai-agents` | none fits | PR #264 closed 2026-12-09 with the comment below | None |
| `ProjectRecon/awesome-ai-agents-security` | Guardrails & Compliance | PR #172 open since 2026-10-29 | None: the line is accurate |
| `systempromptio/awesome-ai-agent-governance` | Open-Source Governance Toolkits | PR #100 merged 2026-09-24 | None: the line is accurate |
| `scadastrangelove/awesome-ai-security-tools` | `WATCHLIST.md` | PR #154 merged 2026-10-12, corrected after issue #238 | None |
| `Puliczek/awesome-mcp-security` | Runtime protection & audit | not submitted | Hold: the list needs 50 stars, the repo has 21 ([`awesome-mcp-security.md`](awesome-mcp-security.md)) |
| `punkpeye/awesome-mcp-devtools` | `## Libraries` | PR #542 opened 2026-12-09 ([`awesome-mcp-devtools.md`](awesome-mcp-devtools.md)) | Wait for review |

Keep this table current: update the State column when a pull request is opened, edited,
merged or closed.

## Open pull requests: corrected lines and comments

Push the replacement line to the pull request's branch first, then post the comment, so the
comment describes what the reviewer will see.

### corca-ai/awesome-llm-security #240

Replacement line (same format and badge as the original):

```markdown
- [agent-airlock](https://github.com/sattyamjjain/agent-airlock): in-process contract layer for AI agent and MCP tool calls. Checks arguments with Pydantic strict mode before the tool runs, strips arguments the tool never declared, masks secrets and PII in tool output, and has opt-in guards for SSRF, shell injection and specific MCP CVE classes. ![GitHub Repo stars](https://img.shields.io/github/stars/sattyamjjain/agent-airlock?style=social)
```

Comment:

```text
Hi, one correction before you review. The line I first pushed said agent-airlock denies by default, and that's wrong for how it ships: tool allowlists are opt-in, and an empty one refuses every tool only with SecurityPolicy(default_deny=True). I've updated the line to say what it does out of the box. Sorry for the noise.
```

### ottosulin/awesome-ai-security #515

This pull request also adds agent-audit-kit; change only the agent-airlock line.

```markdown
* [agent-airlock](https://github.com/sattyamjjain/agent-airlock) - _In-process contract layer for AI agent and MCP tool calls. One decorator adds Pydantic strict validation, strips arguments the tool never declared and returns fix hints the model can retry against. It also runs as a coding-agent hook or in front of an MCP server. Apache-2.0._
```

```text
Hi, I've reworded the agent-airlock line. It said the library denies by default, which isn't how it ships: tool allowlists are opt-in, and an empty one refuses every tool only with SecurityPolicy(default_deny=True). The agent-audit-kit line is unchanged.
```

### wearetyomsmnv/Awesome-LLMSecOps #86

```markdown
| [agent-airlock](https://github.com/sattyamjjain/agent-airlock) | In-process contract layer for AI agent tool calls: one decorator adds Pydantic strict validation, strips arguments the tool never declared and returns fix hints the model can retry against. Runs with any agent framework or MCP server. Apache-2.0, Python. | ![GitHub stars](https://img.shields.io/github/stars/sattyamjjain/agent-airlock?style=social) |
```

```text
Hi, I've reworded the agent-airlock row. It said the library denies by default, which isn't how it ships: tool allowlists are opt-in, and an empty one refuses every tool only with SecurityPolicy(default_deny=True). The agent-audit-kit row is unchanged.
```

### RiccardoBiosas/awesome-MLSecOps #97

```markdown
| [agent-airlock](https://github.com/sattyamjjain/agent-airlock) | Open-source, in-process contract layer for agent tool calls that applies Pydantic strict validation, strips undeclared arguments and enforces an opt-in tool policy before a tool runs |
```

```text
Hi, small fix to the row: it said the policy is deny-by-default, but it's opt-in. An empty allowlist refuses every tool only with SecurityPolicy(default_deny=True). Updated the wording, nothing else changed.
```

### 0xNyk/awesome-agent-cortex #118

```markdown
- [agent-airlock](https://github.com/sattyamjjain/agent-airlock) - In-process contract layer for agent tool calls that validates arguments with Pydantic strict mode and strips undeclared ones before the tool runs.
```

```text
Hi, small fix to the line: it opened with deny-by-default, which isn't how the library ships. Tool allowlists are opt-in, and an empty one refuses every tool only with SecurityPolicy(default_deny=True). Dropped the word, nothing else changed.
```

### e2b-dev/awesome-ai-agents #264

The 2026-09-15 check of this list found no security or tooling section; agent-airlock is not
an agent. Close the pull request with:

```text
Closing this one. agent-airlock guards an agent's tool calls, it isn't an agent itself, and the list has no section for that kind of tool. The title also called it a firewall, which is not how I describe it any more. Thanks.
```

## Merged lines: correction pull requests

### LLMSecurity/awesome-agent-skills-security (row from #83)

Title: `Correct the agent-airlock description`

```markdown
| **[agent-airlock](https://github.com/sattyamjjain/agent-airlock)** | In-process contract layer for agent tool calls: Pydantic strict validation, undeclared-argument stripping and retryable fix hints through one decorator, plus `airlock scan-skills`, static checks of Agent Skills bundles | [![GitHub](https://img.shields.io/github/stars/sattyamjjain/agent-airlock)](https://github.com/sattyamjjain/agent-airlock) |
```

Pull request body:

```text
The row I added in #83 calls agent-airlock deny-by-default. That's not how it ships: tool allowlists are opt-in, and an empty one refuses every tool only with SecurityPolicy(default_deny=True). This fixes the description and adds airlock scan-skills, a static check of Agent Skills bundles that shipped in 0.17.0, since it fits this list. One row changed, nothing else. I'm the author of agent-airlock.
```

### basitalisandhu/awesome-agent-security (line from #15)

Title: `Correct the agent-airlock description`

```markdown
- [agent-airlock](https://github.com/sattyamjjain/agent-airlock) - In-process contract layer for AI agent tool calls, with strict argument validation, ghost-argument stripping and self-healing retries, applied as one decorator.
```

```text
The line I added in #15 calls agent-airlock deny-by-default. It isn't, as shipped: tool allowlists are opt-in, and an empty one refuses every tool only with SecurityPolicy(default_deny=True). This drops that word and changes nothing else. I'm the author of agent-airlock.
```

## Not on any list yet

- `Puliczek/awesome-mcp-security`: its `CONTRIBUTING.md` (read 2026-12-08) takes tools with
  at least 50 GitHub stars, at least 3 months old, with commits in the last 6 months. The
  repo has 21 stars, so hold it; the entry is ready in
  [`awesome-mcp-security.md`](awesome-mcp-security.md).
- `punkpeye/awesome-mcp-devtools`: submitted as PR #542 on 2026-12-09
  ([`awesome-mcp-devtools.md`](awesome-mcp-devtools.md)).
- `bureado/awesome-agent-runtime-security` (pushed 2026-11-09) fits "securing where agents
  run" but has no contribution guide; no draft until it states how it takes entries.
- Server directories and the MCP Registry stay out: agent-airlock is a library, not a
  runnable server ([`awesome-mcp-servers.md`](awesome-mcp-servers.md)).

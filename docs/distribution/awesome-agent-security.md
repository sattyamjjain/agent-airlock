# Draft: awesome agent-security lists

> **Status: DRAFT for the operator to submit.** Nothing here is auto-submitted.

The agent-security lists are less consolidated than the LLM and MCP ones. agent-airlock is
already on four of them; read 2026-12-08:

| List | State | What is needed |
| --- | --- | --- |
| [`ProjectRecon/awesome-ai-agents-security`](https://github.com/ProjectRecon/awesome-ai-agents-security) | PR #172 open since 2026-10-29, Guardrails & Compliance | Nothing: its line is accurate |
| [`basitalisandhu/awesome-agent-security`](https://github.com/basitalisandhu/awesome-agent-security) | PR #15 merged 2026-10-18 | A correction pull request: the line calls the library default-deny |
| [`LLMSecurity/awesome-agent-skills-security`](https://github.com/LLMSecurity/awesome-agent-skills-security) | PR #83 merged 2026-10-07, Tools & Frameworks | A correction pull request: same claim |
| [`0xNyk/awesome-agent-cortex`](https://github.com/0xNyk/awesome-agent-cortex) | PR #118 open since 2026-10-10 | Replace the line: same claim |

The corrected lines, titles and pull request bodies for each are in
[`submissions.md`](submissions.md). Refresh any test count to the README TEST-BADGE value at
submission time (v1.3.12 = 32,134).

## Entry for a new list (free-form bullet)

Check the list's contribution guide first and match its in-file format; this is the
default wording.

```markdown
- [agent-airlock](https://github.com/sattyamjjain/agent-airlock) - In-process contract layer for AI agent tool calls: one decorator adds Pydantic strict validation, strips arguments the tool never declared and returns fix hints the model can retry against. It also runs as a coding-agent hook or in front of an MCP server. Apache-2.0.
```

## PR title

```text
Add agent-airlock (argument validation for agent tool calls)
```

## PR body

```text
agent-airlock checks the arguments an agent passes to a tool before the tool runs: Pydantic strict validation, arguments the tool never declared stripped or refused, and a refusal with fix hints the model can retry against. Output masking and an audit log are on by default; tool allowlists, capability gates and the per-CVE MCP presets are opt-in. The same check runs as a pre-tool-use hook for Claude Code, Codex, Copilot CLI, Cursor, Gemini CLI, Amp, Augment, Devin, Factory Droid, Kilo Code, Kiro and OpenCode, and in front of MCP servers. Adapters for LangChain, LangGraph, the OpenAI Agents SDK, the Claude Agent SDK, PydanticAI, CrewAI, Google ADK and more. Apache-2.0, Pydantic-only core, 32,134 tests. I'm the author.

Repo: https://github.com/sattyamjjain/agent-airlock
PyPI: https://pypi.org/project/agent-airlock/
```

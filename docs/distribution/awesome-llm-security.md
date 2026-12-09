# Draft: awesome-llm-security

> **Status: DRAFT for the operator to submit.** Nothing here is auto-submitted.

- **Target list:** [`corca-ai/awesome-llm-security`](https://github.com/corca-ai/awesome-llm-security)
  (read 2026-12-08; last push to the list 2025-08-20, so expect a slow review)
- **Section:** `## Tools`
- **Contribution guide:** `CONTRIBUTING.md` follows the Awesome Manifesto and asks only for a
  pull request.
- **State:** pull request [#240](https://github.com/corca-ai/awesome-llm-security/pull/240)
  has been open since 2026-06-22. Its line calls the library default-deny, which it is not
  as it ships, so the line needs replacing before anyone reviews it. The replacement line and
  the comment to post are in [`submissions.md`](submissions.md#corca-aiawesome-llm-security-240).
- **Test count:** this list's format has no room for one. If a later list does, use the
  README TEST-BADGE value at submission time (v0.18.1 = 15,681).

## Entry (the list's own format: name, colon, description, stars badge)

```markdown
- [agent-airlock](https://github.com/sattyamjjain/agent-airlock): in-process contract layer for AI agent and MCP tool calls. Checks arguments with Pydantic strict mode before the tool runs, strips arguments the tool never declared, masks secrets and PII in tool output, and has opt-in guards for SSRF, shell injection and specific MCP CVE classes. ![GitHub Repo stars](https://img.shields.io/github/stars/sattyamjjain/agent-airlock?style=social)
```

## If #240 is closed instead: a fresh pull request

PR title:

```text
Add agent-airlock to Tools
```

PR body:

```text
agent-airlock checks the arguments an LLM passes to a tool before the tool runs: Pydantic strict validation with no type coercion, arguments the tool never declared stripped or refused, and a structured refusal with fix hints the model can retry against. Output masking for secrets and PII is on by default; tool allowlists and the guards for SSRF, shell injection and specific MCP CVE classes are opt-in. Apache-2.0, Python, Pydantic-only core. I'm the author.

Repo: https://github.com/sattyamjjain/agent-airlock
PyPI: https://pypi.org/project/agent-airlock/
```

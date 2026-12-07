# Draft: awesome-mcp-security

> **Status: ON HOLD. Do not submit yet.** Nothing here is auto-submitted.

- **Target list:** [`Puliczek/awesome-mcp-security`](https://github.com/Puliczek/awesome-mcp-security)
  (the largest MCP security list; read 2026-12-08, last push 2026-12-07)
- **Section:** `## 🧑‍🚀 Tools and code`, subsection `### Runtime protection & audit`,
  newest entry on top. agent-airlock is a library, so not "MCP Security Servers".
- **Why it is on hold:** the list's `CONTRIBUTING.md` (read 2026-12-08) accepts tools with
  at least 50 GitHub stars, at least 3 months old, with commits in the last 6 months, and
  calls the star threshold a security measure. The repo was created 2026-01-31 and is
  active, but had 21 stars on 2026-12-08. Submit once it has 50 or more; a pull request
  before that only spends the maintainer's review time.
- **Other rules from that guide:** edit only `README.md`; one pull request per entry; don't
  touch other entries, formatting or line endings; disclose affiliation in the pull request.
- **Test count:** the entry format has no room for one. If you add one to the pull request
  body, use the README TEST-BADGE value at submission time (v0.18.0 = 15,660).

## Entry (the guide's template; replace DD.MM.YYYY with the submission date)

```markdown
- (DD.MM.YYYY) [agent-airlock by sattyamjjain](https://github.com/sattyamjjain/agent-airlock) - Apache-2.0 Python library that checks MCP and agent tool-call arguments in-process before the tool runs: Pydantic strict validation, undeclared arguments stripped or refused, secrets and PII masked in tool output, and opt-in guards for specific MCP CVE classes. Also runs as a coding-agent hook and in front of any stdio MCP server (`airlock run`).
```

## PR title

```text
Add agent-airlock to Runtime protection & audit
```

## PR body

```text
Adds agent-airlock to Runtime protection & audit. I'm its author and maintainer.

It checks the arguments an agent passes to a tool before the tool runs: Pydantic strict validation, arguments the tool never declared stripped or refused, and a refusal with fix hints the model can retry against. Output masking and an audit log are on by default; tool allowlists, SSRF and shell-argument guards and the per-CVE presets are opt-in. airlock run puts the same check in front of any stdio MCP server. Apache-2.0; 172 releases on PyPI between 2026-01-31 and 2026-12-07.

Repo: https://github.com/sattyamjjain/agent-airlock
PyPI: https://pypi.org/project/agent-airlock/
```

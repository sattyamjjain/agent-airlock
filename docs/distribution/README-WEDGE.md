# Distribution copy: the wedge, one message everywhere

Single source of truth for how agent-airlock is described in external listings
(awesome-lists, plugin directories, PyPI, social). Keep every channel on this message so
discovery copy stays consistent. **Not a runtime feature: this directory is copy and draft
submissions only.** Nothing here is posted or submitted automatically; the maintainer does
every submission by hand. [`submissions.md`](submissions.md) tracks where each listing
stands.

## The one-liner (canonical)

> **in-process least-privilege for AI tool calls, strict argument validation, per-CVE presets.**

Lead with **least-privilege / type-checker / contract layer for tool calls**.
Do **not** call it a "firewall" (crowded term; collides with an existing WAF
vendor and several other "airlock" projects, and it undersells the in-process,
per-argument angle).

Do not call the library default-deny either. Validation, output masking and the audit log
are on by default; a `SecurityPolicy` and the guards are opt-in, so `@Airlock()` with no
policy checks no tool name. Since 0.20.0 a policy's empty allowlist refuses every tool
(until then only `SecurityPolicy(default_deny=True)` made it refuse). Seven
listing lines submitted between June and October 2026 said otherwise; `submissions.md` has
the correction for each.

## The entry line (awesome-lists)

One factual sentence, reused verbatim across every list that takes a free-form bullet:

> **agent-airlock**: in-process least-privilege decorator for AI tool calls;
> strict argument validation, PII masking, per-CVE presets, 33,762 tests.

The longer form, for lists that take a sentence or two:

> In-process contract layer for AI agent and MCP tool calls. One Python decorator checks
> arguments with Pydantic strict mode, strips arguments the tool never declared, and returns
> fix hints the model can retry against. The same check also runs outside your process, as a
> coding-agent hook or in front of an MCP server. Apache-2.0.

> [!NOTE]
> **Refresh the test count** to the current README **TEST-BADGE** value at the
> moment you submit each PR (badge is regenerated every release). As of v1.3.13
> it is **33,762**.

## PyPI description (already on-message)

The `[project].description` in `pyproject.toml`, which the GitHub About text copies:

> Checks every AI agent tool call before it runs: strict argument validation, policy, and path, URL and shell checks, with a fix hint the model can retry against. In-process for Python tools, and the same decision in front of Claude Code, Codex and other coding agents, MCP servers and gateways. Pydantic-only core.

Keep them aligned: if you sharpen one, sharpen the other.

## Why these words

- **in-process**: the check runs at the `@Airlock` decorator seam, in the tool
  process. No sidecar, no model call. Since 0.14.0 the same decision also runs outside
  the process (`airlock serve`, `airlock check`, coding-agent hooks) and, since 0.16.0, in
  front of an MCP server (`airlock run`, four gateway plug-ins); say "in-process" for the
  library and name the door when you mean one.
- **least-privilege**: a `SecurityPolicy` allow-lists exactly the tools/args a
  task needs, and everything else is refused, an empty allowlist included (since 0.20.0;
  `default_deny=False` restores the older allow-all reading). The policy itself is opt-in.
- **strict argument validation**: Pydantic strict mode at the call boundary: a
  wrong-typed argument is refused with fix hints before the tool runs, and ghost
  arguments are stripped or refused.
- **per-CVE presets**: curated, opt-in policy bundles that track named MCP CVEs
  and spec SEPs (composed from existing primitives, Pydantic-only core).
- **PII masking**: the output sanitizer masks 19 PII and secret types, 6 of them
  India-locale (Aadhaar, PAN, UPI, IFSC, Devanagari names, mobile numbers) and opt-in.

## Distribution surfaces (submit where builders already look)

- [`submissions.md`](submissions.md): every external listing, its state on 2026-12-08, and
  the paste-ready correction or entry for each
- `awesome-mcp-security.md`: `Puliczek/awesome-mcp-security`, on hold until the repo
  meets the list's star threshold
- `awesome-mcp-devtools.md`: `punkpeye/awesome-mcp-devtools`, `## Libraries`
- `awesome-llm-security.md`: `corca-ai/awesome-llm-security`, open PR that needs its line
  corrected
- `awesome-agent-security.md`: the agent-security lists, one merged line to correct
- `awesome-mcp-servers.md`: do not submit (server-only lists; it is a library)
- `listing.json`: plugin-directory copy and the verified submission route for each
  directory

Each file is **draft text for the operator to submit**; nothing here is auto-submitted.

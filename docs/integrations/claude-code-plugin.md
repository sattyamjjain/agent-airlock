# Claude Code plugin and skill

The repository is a Claude Code plugin marketplace. Its one plugin,
`plugins/agent-airlock/`, ships the `airlock` skill: when you ask Claude Code to write,
review or fix tools an agent calls, it loads guidance on wrapping them with `@Airlock`,
choosing a `SecurityPolicy`, and reading an `AIRLOCK_BLOCK` refusal (`block_reason`,
`fix_hints`, `retryable`).

## Install

On Claude Code 2.1.275 or later:

```
/plugin install agent-airlock --marketplace sattyamjjain/agent-airlock
```

On any version:

```
/plugin marketplace add sattyamjjain/agent-airlock
/plugin install agent-airlock@agent-airlock
```

## What it does not do yet

The plugin carries no hooks and no MCP server, so it does not screen Claude Code's own
Bash, Edit or MCP calls. It teaches the library; it does not enforce anything by itself.
For Claude Code's headless mode, the
[permission-prompt server](claude-code-permission-prompt.md) decides by tool name.

## Validating the manifests

```bash
claude plugin validate --strict .
claude plugin validate --strict plugins/agent-airlock
```

`tests/test_plugin_manifests.py` runs the same shape checks offline in CI, and
`tests/test_marketplace_metadata.py` pins the plugin version to the package version.
The store-listing copy (feature bullets, proof points) lives in
`docs/distribution/listing.json`, not in the manifests.

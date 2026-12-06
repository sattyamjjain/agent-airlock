# Plugins and extensions

Each host gets a bundle under `plugins/` that runs the [hook](hooks.md). Install
`agent-airlock` (`pip install agent-airlock`) where the agent runs, and start
[`airlock serve`](serve.md) unless you want in-process decisions. A bundle on a machine
without agent-airlock refuses every call, with a reason saying what to install.

| Host | Bundle | Marketplace file |
| --- | --- | --- |
| Claude Code | `plugins/agent-airlock` (hook and the `airlock` skill) | `.claude-plugin/marketplace.json` |
| Codex | `plugins/agent-airlock-codex` (Agent Plugins 1.0 manifest) | `.agents/plugins/marketplace.json` |
| Copilot | `plugins/agent-airlock-copilot` (Agent Plugins 1.0 manifest, `com.github.copilot/hooks/hooks.json`) | `.github/plugin/marketplace.json` |
| Gemini CLI | `plugins/agent-airlock-gemini` (`gemini-extension.json`, `hooks/hooks.json`) | none |
| Cursor | no bundle: use a [hooks file](managed-settings.md#cursor) | |

Each bundle follows its host's published reference as read on 6 December 2026. Only the
Claude Code bundle is checked by its host's own tool: `claude plugin validate --strict`
runs on the plugin and the marketplace in CI. The others are held to their documented
shape by `tests/test_plugin_hooks_0_14_0.py`, which also runs the shared launcher.

## Claude Code

```console
$ claude plugin marketplace add sattyamjjain/agent-airlock
$ claude plugin install agent-airlock@agent-airlock
```

The plugin's options reach the hook as environment variables:

| Option | Becomes | |
| --- | --- | --- |
| `serve_url` | `AIRLOCK_SERVE_URL` | `http://127.0.0.1:8765` or `unix:/path/to/socket`; empty decides in-process |
| `token_file` | `AIRLOCK_SERVE_TOKEN_FILE` | default: `serve.token` in Airlock's state directory |
| `policy_file` | `AIRLOCK_POLICY_FILE` | the policy for in-process decisions |

A variable already set in the environment wins over the option.

## Codex

Add the repository as a plugin marketplace (`codex plugin marketplace add
sattyamjjain/agent-airlock`) and install `agent-airlock-codex`. Codex runs a plugin's hooks
only after you review and trust them (`/hooks`).

## Copilot

The repository publishes `.github/plugin/marketplace.json`; add it as a marketplace and
install `agent-airlock-copilot`. Its hook calls `airlock` from `PATH`, and Copilot denies
the call on any non-zero exit, a missing `airlock` included.

## Gemini CLI

Install the extension in `plugins/agent-airlock-gemini` (for example
`gemini extensions link plugins/agent-airlock-gemini` from a clone). Gemini runs hooks
with a reduced environment; if `AIRLOCK_SERVE_URL` does not reach the hook, the client's
default (`http://127.0.0.1:8765`, token from the default state directory) is what it uses.

## The launcher

Claude Code, Codex and Gemini run `hooks/airlock-pre-tool-use.sh HOST`, the same file in
each bundle. It runs `airlock-hook` when a serve URL is set, else `airlock hook`, and exits
2 with the host's own refusal on every failure path, including a missing install and an
unknown host. It is a POSIX shell script: on Windows, configure the hook command directly
(`airlock-hook --host <host>`).

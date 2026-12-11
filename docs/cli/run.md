# `airlock run`

```text
airlock run [--policy FILE] [--agent-id ID] [--pins tofu|off] [--pin-file PATH]
            [--allow-binary NAME]... [--container IMAGE] [--container-network NAME]
            [--no-package-check] -- COMMAND [ARGS...]
```

Starts a stdio MCP server and checks every tool call to it ([what it checks](../doors/mcp-run.md)).
Logs go to stderr; stdout is the MCP transport.

| Option | |
|---|---|
| `--policy FILE` | the policy file (TOML or JSON); default `$AIRLOCK_POLICY_FILE`. Required |
| `--agent-id ID` | the caller's identity; default `$AIRLOCK_AGENT_ID` |
| `--pins tofu\|off` | `tofu` (default) pins the first tool listing and refuses tools that change later |
| `--pin-file PATH` | where the pins persist; default `<state dir>/run-pins/<server>.json` |
| `--allow-binary NAME` | another launcher name to accept as the server's `argv[0]` |
| `--container IMAGE` | run the server in this Docker image, with no network and no capabilities |
| `--container-network NAME` | the container's network (default `none`) |
| `--no-package-check` | skip the check of the package a launcher fetches (below) |

The state directory is `$AIRLOCK_STATE_DIR`, else `$XDG_STATE_HOME/agent-airlock`, else
`~/.local/state/agent-airlock`; the audit log is there too.

## The package a launcher fetches

Since 0.19.0, when the server command is a package launcher, Airlock checks the package before
it starts the server: `npx` and `bunx` (npm), `uvx`, `pipx run`, `uv tool run` and
`uv run --with` (PyPI), matched by the command's file name, and under `--container` the
command given to the image. The check is the
[publish-window guard](../policies/npm-oidc-publish-window-guard.md): the malware lists, the
OSV malware lookup for the version the spec resolves to, and the seven-day release age.

```text
$ airlock run --policy policy.toml -- npx -y gate-local-mcp@1.19.2
airlock run: the server command is refused (deny_known_malicious_version): gate-local-mcp@1.19.2 is listed as malware (MAL-2026-21078)
```

- The guard is the one the policy file binds (`[[guards]]` with
  `preset = "npm_oidc_publish_window_guard_defaults"`), so its `args` apply; a binding with
  `mode = "shadow"` only logs. With none, it is the preset's for the launcher's registry.
- It makes HTTPS requests to `registry.npmjs.org` or `pypi.org` and to `api.osv.dev`. With
  no route to them every package's age is unknown and the launch is refused.
- A package published in the last seven days is refused: pin an older version, list the
  package in the binding's `release_age_allow`, or pass `--no-package-check`.
- A check that cannot run refuses the launch (`package_check_error`). A command that fetches
  nothing (`node server.js`, `uv run server.py`) is not checked.

## Exit codes

| Code | |
|---|---|
| the server's | the server exited |
| 2 | no policy, a policy that does not load, a refused server command, or a server that cannot start |

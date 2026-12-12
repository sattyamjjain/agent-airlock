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
| `--no-package-check` | skip the check of the package a launcher fetches or the command runs (below) |

The state directory is `$AIRLOCK_STATE_DIR`, else `$XDG_STATE_HOME/agent-airlock`, else
`~/.local/state/agent-airlock`; the audit log is there too.

## The package a launcher fetches

Since 0.19.0, when the server command fetches a package to run it, Airlock checks the package
before it starts the server. The command is read as the publish-window guard reads a
`command` argument: through wrappers such as `env` and `sudo`, then each command by the
installer table on the guard's page (`npx`, `npm exec`, `pnpm dlx`, `yarn dlx`, `bunx`,
`bun x` for npm; `uvx`, `pipx run`, `uv tool run`, `uv run --with` for PyPI). A program name is
read case-folded with a `.exe`, `.cmd`, `.bat`, `.com` or `.ps1` suffix and trailing dots
dropped, so `NPX.CMD` is `npx`. Under `--container` it is the command given to the image. The
check is the
[publish-window guard](../policies/npm-oidc-publish-window-guard.md): the malware lists, the
OSV malware lookup for the version the spec resolves to, the seven-day release age, and (the
preset's defaults) a package from a URL or git repository, or whose npm manifest names a
dependency from one, refused.

```text
$ airlock run --policy policy.toml -- npx -y gate-local-mcp@1.19.2
airlock run: the server command is refused (deny_known_malicious_version): gate-local-mcp@1.19.2 is listed as malware (MAL-2026-21078)
```

- Every guard of this kind the policy binds decides (`[[guards]]` with
  `preset = "npm_oidc_publish_window_guard_defaults"`, or bindings built in Python), whatever
  `tools` a binding names, since a launch is not a tool call. Their `args` apply; a refusal from
  an enforcing binding refuses the launch, and one from a `mode = "shadow"` binding is only
  logged (`run_package_check_shadow`). With none bound, the preset's guard for the command's
  registry decides. A bound guard without the OSV lookup or the release-age check is logged as
  `run_package_check_partial`, and a note the guard admits a call with as `run_package_check_note`.
- It makes HTTPS requests to `registry.npmjs.org` or `pypi.org` and to `api.osv.dev`. With
  no route to them every package's age is unknown and the launch is refused.
- A package published in the last seven days is refused: pin an older version, list the
  package in the binding's `release_age_allow`, or pass `--no-package-check`.
- A check that cannot run refuses the launch (`package_check_error`). A command that fetches
  nothing is checked by what it runs (next section).

## Installed commands

Since 0.19.3 a command that fetches nothing is checked by the installed package it runs.
`zotero-mcp-server` 0.18.1 was a compromised PyPI release whose payload ran on `zotero-mcp
serve`, not at install ([MAL-2026-21771](https://osv.dev/vulnerability/MAL-2026-21771)); until
0.19.3 that launch started unchecked. Airlock finds the program on `PATH` and follows its
symlinks (a pipx or `uv tool` link in `~/.local/bin`), reads the interpreter from a Python
console script's first line, and takes the name and version from the `*.dist-info` (or
`*.egg-info`) in that interpreter's `site-packages` whose file list names the script. It reads
`python -m <module>` the same way, and for npm, a file under `node_modules/<package>/` (a global
bin link, or `node <file>`) by that package's `package.json`. It reads files only: it imports
nothing, starts nothing and asks no registry.

```text
$ airlock run --policy policy.toml --allow-binary zotero-mcp -- zotero-mcp serve
airlock run: the server command is refused (deny_known_malicious_version): zotero-mcp-server==0.18.1 (installed at /home/me/.local/share/pipx/venvs/zotero-mcp-server/bin/zotero-mcp) is listed as malware (MAL-2026-21771)
```

- The version is checked against the same malware lists and OSV lookup as a fetched one, with
  no release-age check: the install already happened, and a legitimate update a day old must
  not stop a launch.
- A file list that names the program but cannot be read, or a version that cannot be, is an
  unknown status, never a clean one: the binding's `unknown_malware_status` decides (a logged
  note under `allow`, the default; `deny_malware_status_unknown` under `deny`).
- A plain script no package owns (`python3 server.py`, `node server.js`) is not checked. Nor
  are a compiled executable a wheel installs (it has no first line naming an interpreter), a
  Windows `.cmd` npm shim, or `python -m` inside `sh -c`.

## Exit codes

| Code | |
|---|---|
| the server's | the server exited |
| 2 | no policy, a policy that does not load, a refused server command, or a server that cannot start |

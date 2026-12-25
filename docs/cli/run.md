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
dropped, so `NPX.CMD` is `npx`; since 1.3.10 a Python is read the same way, with a Windows
path or drive letter, the windowed and debug builds and the `py` launcher too, so
`py -3.12 -m pip install x` and `C:\Python312\python.exe -m pip install x` name `x` as
`python3 -m pip install x` does. Under `--container` it is the command given to the image. The
check is the
[publish-window guard](../policies/npm-oidc-publish-window-guard.md): the malware lists, the
OSV malware lookup for the version the spec resolves to, the seven-day release age, and (the
preset's defaults) a package from a URL or git repository, or whose npm manifest names a
dependency from one, refused. Since 0.19.3 the same OSV answer's other advisories are noted
(`run_package_check_note`), or refused under a binding with `vulnerable_versions = "deny"`
([versions with a published advisory](../policies/npm-oidc-publish-window-guard.md#versions-with-a-published-advisory-0193)).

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
  package in a binding's `release_age_allow`, or pass `--no-package-check`. The refusal
  names the newest stable release old enough (not a pre-release, not deprecated, not above
  npm's `latest`, not yanked on PyPI) and both ways to run the newer one:

  ```text
  $ airlock run --policy policy.toml -- npx -y @modelcontextprotocol/server-filesystem ~/notes
  airlock run: the server command is refused (deny_release_too_new): @modelcontextprotocol/server-filesystem (the version the registry installs by default) was published 2026-12-18T07:22:37Z, 6 d 20 h before this call; the policy requires 7 d
  airlock run: the newest release older than 7 d is @modelcontextprotocol/server-filesystem@2.4.3 (published 2026-12-11T08:14:05Z): pin that version in the server command, and it is checked as usual
  airlock run: to run the newer release anyway, list the package in the release_age_allow of a guard the policy binds (https://sattyamjjain.github.io/agent-airlock/cli/run/), or pass --no-package-check, which skips every package check, the malware lists and lookups included
  ```

  The suggestion takes one more registry request, made only after the refusal and given 5 s;
  it is left out when the registry cannot answer in that time, or when the guard's lookup is
  not the registry lookup the preset builds. A PyPI release is named as `name version`,
  since uvx pins with `name@version` and pipx with `name==version`. The version is the
  newest old enough of all the package's releases, whatever version the command asked for.
  `--no-package-check` skips every package check, so pinning the named release is the way
  that keeps them. To exempt one package, bind the guard with its registry:

  ```toml
  [[guards]]
  preset = "npm_oidc_publish_window_guard_defaults"
  args = { installs_from = "npm", release_age_allow = ["@modelcontextprotocol/server-filesystem"] }
  ```

  A binding without `installs_from` builds no guard, and the policy file is refused. Every
  line `airlock run` writes itself has its control and format characters escaped (`\x1b`,
  `\u202e`, a line break as `\x0a`), the refusal and the log lines the checks write
  (structured logging or the stdlib fallback) alike, so a packument or a server command
  cannot add a line of its own to its output. A traceback or a warning in a log line keeps
  its line breaks, with each line escaped and indented by two spaces, so none starts at the
  left margin where `airlock run:` lines start. The server's own stderr passes through as
  the server writes it. The suggestion names an npm release only as `MAJOR.MINOR.PATCH`,
  never one above the registry's `latest` tag, and none when that tag is missing,
  unreadable or names no listed version: without it a release on another tag could be
  named. None is asked for under a network airgap (an embedder's `network_airgap`), since
  the request could outlast the airgap, and an interrupt during the wait drops only the
  suggestion: the refusal still prints and the exit status is still 2.
- A check that cannot run refuses the launch (`package_check_error`). A command that fetches
  nothing is checked by what it runs (next section).
- Since 1.2.1 a server command the check cannot follow (a substitution in a shell line, a
  shell fed its commands from a pipe, an option a wrapper does not know) is refused after
  what it can read passes (`package_check_error`, "the check cannot follow what it runs"):
  until then it was read as one argv, so `sh -c 'npx pkg@1 $(x)'` fetched a package nobody
  checked. A server started from inline code (`python -c`, `node -e`, since 1.3.10 also
  through an interpreter named by a path or a free-threaded name, `.venv/bin/python -c`,
  or a Python spelled another way, `py -3.12 -c`, `C:\Python312\python.exe -c`; only the
  interpreter at the top of the command: inline code a command it starts runs, as in
  `python3 -m runpy sh -c 'npx -y x; node -e 1'`, is a line the check cannot follow) and an
  `env` or `sudo` in front of the command that sets `PATH`, `PYTHONPATH`, `PYTHONUSERBASE` or `HOME`
  (what the installed-command check follows) are read as before; any other loading variable
  there (`LD_PRELOAD`, `NODE_OPTIONS`), or such an assignment anywhere else (`time env
  PATH=...`, inside a shell line or `watch`), refuses the launch, and so does a program
  `xargs` or `find` names from its input (`xargs -a names.txt -I{} {} serve`). Behind a wrapper it does not know (`time`, `xargs`), the
  installed-command check still walks an `env`, `sudo`, `nice` or `timeout` it finds.

## Installed commands

Since 0.19.3 a command that fetches nothing is checked by the installed package it runs.
`zotero-mcp-server` 0.18.1 was a compromised PyPI release whose payload ran on `zotero-mcp
serve`, not at install ([MAL-2026-21771](https://osv.dev/vulnerability/MAL-2026-21771)); until
0.19.3 that launch started unchecked. Airlock reads the command through `env` (its
assignments, `-i`, `-u`, `-P`, `-C`, `-S`), `sudo`, `doas`, `timeout`, `nice`, `nohup`,
`setsid` and `stdbuf`, with the `PATH`, `PYTHONPATH` and working directory the command will
see. It finds the program and follows its symlinks (a pipx or `uv tool` link in
`~/.local/bin`), and takes the name and version from every `*.dist-info` (or `*.egg-info`)
whose file list names it, in the `site-packages` or `dist-packages` of the interpreter its
first line names (pip's Windows `.exe` launcher included) and of the prefix it sits in, so a
shell script or compiled program a wheel installs is found too. It reads `python -m <module>`
(the interpreter's site, `PYTHONPATH` and the user site; since 1.3.10 also for a Python
spelled another way, `py -3.12 -m`, `python3-dbg -m`, and a first line naming one),
`uv run <command>` (the project's
`.venv`), and for npm a file under `node_modules` (a global bin link, or `node <file>`), by
the `package.json` of every package from the outermost `node_modules` down to the file. Every
owner it finds is judged, and the launch is refused if any is refused; when a distribution's
metadata names it differently from its folder, both names are judged. It reads files only:
it imports nothing, starts nothing and asks no registry.

```text
$ airlock run --policy policy.toml --allow-binary zotero-mcp -- zotero-mcp serve
airlock run: the server command is refused (deny_known_malicious_version): zotero-mcp-server==0.18.1 (installed at /home/me/.local/share/pipx/venvs/zotero-mcp-server/bin/zotero-mcp) is listed as malware (MAL-2026-21771)
```

- The version is checked against the same malware lists and OSV malware lookup as a fetched
  one, with no release-age check: the install already happened, and a legitimate update a day
  old must not stop a launch. The advisory check (`vulnerable_versions`) is not applied to an
  installed command.
- What it recognises but cannot read is an unknown status, never a clean one: a dist-info
  whose file list is missing or unreadable, a version that cannot be read, an option
  `env`, `sudo`, `node`, `python` or `uv run` does not have before the command, or (1.2.1) a
  shell line it cannot follow to the programs it runs. The binding's
  `unknown_malware_status` decides (a logged note under `allow`, the default;
  `deny_malware_status_unknown` under `deny`).
- A plain script no package owns (`python3 server.py`, `node server.js`) is not checked. Nor
  are a Debian `.egg-info` with no file list (dpkg owns those files), a Windows `.cmd` npm
  shim, `node -r <module>`, or `python -m` inside `sh -c`.

## Exit codes

| Code | |
|---|---|
| the server's | the server exited |
| 2 | no policy, a policy that does not load, a refused server command, or a server that cannot start |

---
owners: [Sattyam Jain]
last_verified: 2026-12-12
---
# Package install checks

When an agent asks a tool to install or launch an npm or PyPI package, Airlock decides
whether that exact release may be fetched or run. One guard does it,
`OIDCPublishWindowGuard`, usually built by the preset `npm_oidc_publish_window_guard_defaults()`.
`airlock run` runs the same guard over an MCP server's launch command before it starts the
server. The guard's name is historical (the TanStack OIDC publish-window incident of
2026-05-11); it is now the general package check.

Code: `src/agent_airlock/mcp_spec/{oidc_publish_window_guard,malware_lookup,malware_advisory_feed,release_age,install_command,installed_command}.py`,
`src/agent_airlock/cli/run.py`, `src/agent_airlock/data/malware_blast_*.json`,
`scripts/refresh_malware_blast.py`. The implementation detail (what each reader accepts,
the class-attribute pattern, test fixtures) is in `src/agent_airlock/mcp_spec/CLAUDE.md`,
the bullets from "`malware_advisory_feed` reads a document by its keys" to "Non-registry
sources and dependencies". This page carries the rulings and the reasons.

## Where it runs

- **On a tool call**, as a call guard bound in the policy (step 2.78, see
  [call path](call-path.md)). It reads `package`, `version` and `url`, and since 0.10.37 an
  install written as a command in `command`, `cmd` or `argv`.
- **At `airlock run` launch**, before `Popen`. Every `OIDCPublishWindowGuard` the policy binds
  decides, whatever tools its binding names, because a launch is not a tool call. With none
  bound, the preset's guard for the launcher's registry decides
  ([why](../decisions/2026-12-11-airlock-run-checks-the-launch-package.md)).
- The rest of `airlock run` (the stdio proxy) belongs to [doors](doors.md).

## Two sets of defaults

The preset is the recommended path. A guard built by hand keeps the older, quieter
defaults so that existing code does not start refusing or calling the network.

| Setting | Preset default | Hand-built guard |
|---|---|---|
| Release age (`min_release_age`) | 168 hours | off; logs `oidc_publish_window_release_age_off` once per process |
| Unknown age (`unknown_release_age`) | `deny` | `deny` |
| OSV malware lookup | on whenever the preset builds the registry lookup | none |
| Unknown malware status | `allow`, with a note naming the snapshot date | `allow` |
| Published advisories (`vulnerable_versions`) | `warn` at `HIGH` and above | `off` |
| Non-registry sources | refused | allowed |
| Non-registry npm dependencies | refused, only with a `RegistryLookup` | allowed |
| npm dependencies pinned to a listed version (`check_dependencies_for_malware`, 1.2.0) | asked, with the OSV lookup | asked when the guard has a `malware_lookup` and a release lookup whose `release()` carries manifests ([why](../decisions/2026-12-14-dependency-malware-check-on-for-hand-built-guards.md)) |

Each "preset on, guard off" row was a deliberate choice, so direct-construction tests keep
passing and nobody gets a network call they did not build
([release age](../decisions/2026-11-26-release-age-gate-on-by-default-in-preset.md),
[non-registry](../decisions/2026-12-11-refuse-non-registry-sources.md)).

## The order of checks, and why it matters

1. **Lists, offline**: the incident pairs plus the malware snapshot's pairs, whole packages
   (`blocked_packages`), rescoped MCP names, tarball URLs. A listed release always reports
   its list verdict first.
2. **Non-registry source** of each spec, after that spec's lists.
3. **Malware** for the version each spec resolves to: snapshot pairs, then the OSV lookup.
   A malware hit wins over everything after it. agentbootup 0.9.0 (MAL-2026-21045) reads
   as malware with the lookup on and as too new with it off. Since 1.2.0 the same step
   then checks the npm dependencies each resolved manifest pins to an exact version
   (MAL-2026-21803: a platform binary in `optionalDependencies`), so a listed dependency is
   a malware refusal too, ahead of advisories and any unknown status.
4. **Published advisories** from the same OSV answer, judged only after every query has its
   malware answer, so a malware hit anywhere is what the refusal reports.
5. **Non-registry npm dependencies** of the resolved manifest, before the age check, so a
   young package reports its bad dependency rather than its age.
6. **Release age**, last. An unread manifest is noted beside an age refusal.

Do not reorder these. Users and tests read the verdict code, and the order decides which
code a call gets.

## Lists and the malware snapshot

- The snapshot is GitHub's malware advisories for npm and pip, read offline from
  `data/malware_blast_<date>.json`. The loader takes the newest file by name. The newest is
  `malware_blast_2026_11_20.json` (published since 2026-10-11, 2,860 advisories).
- The window is by publish date, not update date. GitHub re-touched 82,108 old malware
  advisories after 2026-08-12, so an update-date window is useless. The full feed is over
  120,000 advisories; 90 days was 9.8 MB per refresh in git
  ([why](../decisions/2026-11-10-malware-snapshot-is-a-publish-date-window.md)).
- Refresh rules, from Sattyam's work orders: run `scripts/refresh_malware_blast.py` (it needs a
  GitHub token and the network), commit the new file in its own PR, keep the older files,
  never hand-edit the JSON. If it cannot run, skip it and say so
  ([why](../decisions/2026-11-11-malware-snapshot-refresh-rules.md)). Keep `--since` at the
  current file's `published_since`, because a test asserts advisories by name in the newest
  file (`scripts/CLAUDE.md`).
- A refresh can remove entries: GitHub withdraws advisories (three dropped on 13 Nov,
  `screenshot-desktop` 1.16.0 on 16 Nov). A test that needs a name pins an older snapshot.
- No workflow refreshes the snapshot. Since 0.19.0 the OSV lookup covers releases after the
  snapshot date, except when the lookup is off or unreachable. Since 0.21.0 a guard that
  names its snapshot's date logs `oidc_publish_window_malware_snapshot_stale` once per process
  when that date is more than 30 days before today (UTC, its own clock: never the guard's
  `clock`, so a stepping clock still gives the release-age check its answer) and the lookup
  is off (checked when
  the guard is built) or could not answer (checked then). It is a log line only: a Python
  warning would stop every suite run under `-W error` a month after each release
  ([why](../decisions/2026-12-12-warn-when-malware-snapshot-is-old.md)). Sattyam had left the
  warning "for a later block" on 2026-11-11 and out of the release-age PR on 2026-11-21.
  `tests/conftest.py` pins that clock (`_utc_now`) to the newest snapshot's date, so no test
  depends on the day it runs. The log call is wrapped: a closed stdout or an unencodable
  date once made building a guard with no lookup raise. A date after today warns as
  unreadable (a negative age once passed `age <= 30` silently).
- OSV records count as malware only with a `MAL-*` id or CWE-506. A reviewed GHSA in OSV
  form lists vulnerable versions, not malicious ones.
- GitHub writes "every version" as `> 0` (72,910 of 141,683 live entries on 2026-11-10), not
  `>= 0`. The first run skipped 72,559 entries until `> 0` was read as the whole package.
- A whole-package entry (`blocked_packages`) is matched only in one registry, so
  `installs_from` is required with it. 589 npm malware names are real PyPI projects,
  `pydantic` and `typing-extensions` among them
  ([why](../decisions/2026-11-10-installs-from-required-with-blocked-packages.md)).
- Exact pairs still match in either registry. Among PyPI's top 2,000 projects only
  `asgiref` 1.0 equals an npm malware pair.
- Rescoped MCP names (0.10.36, GHSA-m5xq-h2p4-962g): a scoped npm name whose basename a
  listed MCP malware package carries is refused under any other scope, before any advisory
  names the copy. Generic basenames (`mcp`, `mcp-server`, `mcp-client` and the like) are
  never indexed. "The refresh alone is not the fix" was Sattyam's word: the rescope check
  is what catches the next one
  ([why](../decisions/2026-11-20-refuse-rescoped-mcp-malware-names.md)).
- Trap: a legitimate `@yourco/dev-mcp` or `@yourco/image-mcp` is refused until it is put on
  `rescope_allow`.

## Release age

- A version younger than 168 hours is refused (`DENY_RELEASE_TOO_NEW`), as pnpm's
  `minimumReleaseAge` does. A list names a package only after someone reviewed it:
  GHSA-h82f-cjm4-g22r was installable for four days before its advisory, and five malware
  packages of 2026-11-25 were in no snapshot. Sattyam called the default "class control"
  ([on by default](../decisions/2026-11-26-release-age-gate-on-by-default-in-preset.md);
  it started [opt-in](../decisions/2026-11-21-release-age-gate-opt-in.md)).
- Age, not name, decides: the same names 200 days old are allowed.
- Every version a call carries is judged, the embedded one and each of `version`. A
  two-version spec once admitted a one-hour-old release; fixed before 0.10.36 shipped.
- A failed lookup on one registry no longer passes because the other registry answered old.
  `None` means the registry does not have the package; an exception means it could not be
  read. Keep the two apart.
- There is no semver resolver. A range, dist-tag or bare name is judged by the registry's
  default version (npm `latest`), and the refusal says so. A bare name with no
  `installs_from` asks both registries and judges the younger release.
- Only exact-version answers are cached. A cached `latest` would go stale and let a new
  release through.
- An unknown age is refused. A name on neither registry (for example `mcp-aevo-server`,
  404 on PyPI) is an unknown age.
- Trap: the gate can hold back a fix published this week while the vulnerable version is
  refused by the advisory check. Such a fix may need `release_age_allow`.

## OSV malware and advisory lookups

- Since 0.19.0 the preset asks OSV (`POST api.osv.dev/v1/query`) about the exact version
  each spec resolves to. The snapshot ends at its date: MAL-2026-21078 (`gate-local-mcp`
  1.19.2) was published after the 2026-11-20 snapshot and was already older than seven days
  ([why](../decisions/2026-12-11-osv-malware-lookup-in-preset.md)).
- An unreachable or unclear OSV answer is allowed by default, with a note naming the
  snapshot's date. An OSV outage must not stop every install. `unknown_malware_status="deny"`
  refuses instead.
- Since 0.19.3 (released 2026-12-12, #670) the same OSV answer also reports published
  advisories at or above `HIGH`. The preset warns; `vulnerable_versions="deny"` refuses with
  `DENY_KNOWN_VULNERABLE_VERSION`. A record with no severity, or a lookup that answers
  nothing, is a note and never refuses. The trigger was `@circleci/mcp-server-circleci`
  0.19.1 (CVE-2026-95858, CRITICAL), admitted with no note
  ([why](../decisions/2026-12-12-advisory-lookup-warns-by-default.md)).
- One OSV request per version serves both checks. The #670 review found a failed answer
  asked twice per version, which doubled the wait in an outage. Keep the hand-off between
  the two readers.
- The preset builds the advisory lookup only beside its own `"osv"` malware lookup. With
  your own `release_time_lookup` (a mirror), there is no OSV lookup unless you pass one.
- The opt-outs are documented in `docs/`, not the README (Sattyam's 2026-12-11 work order).

## Non-registry sources and dependencies

- Since 0.19.0 the preset refuses a spec that installs from a URL off the npm registry, a
  git spec, npm's `user/repo` shorthand or a PEP 508 direct reference, unless its host is in
  `allowed_source_hosts` (`DENY_NON_REGISTRY_SOURCE`). No list, age or lookup can judge
  such a source ([why](../decisions/2026-12-11-refuse-non-registry-sources.md)).
- Local paths (`./`, `../`, `~`, `file:`) are out of scope and allowed.
- An npm version whose manifest names a URL or git dependency is refused
  (`DENY_NON_REGISTRY_DEPENDENCY`), read one hop deep from the packument the age check
  already fetched. PyPI is checked on direct specs only, since PyPI refuses uploads with a
  direct-URL `Requires-Dist`.
- Trap: the scp form `git@host:` needs a dotted host, so `pkg@github:user/repo` and
  `name@workspace:*` are not read as sources.
- Trap: the refusal text redacts user information (`user:token@`). Never copy a real
  embedded token into a fixture; the recorded fixture uses the fake `x-token`.

## Install commands

- Since 0.10.37 `npm i`, `npx -y`, `pip install`, `uvx` and the command-plus-args form get
  exactly the verdict their `package` argument would
  ([why](../decisions/2026-11-28-install-commands-meet-the-package-checks.md)).
- Shell text is split by the shell policy's own scanner, not a second tokenizer, so
  `cd x && npm i y`, `sudo pip install y` and `sh -c "npx -y y@1"` reach the parser.
- What cannot be inspected is refused: `-r FILE`, `-c FILE`, `-e`, local paths, command
  substitution. A command with no install in it stays allowed.
- `uv run`'s plain words are the command it runs, never packages; uv splits a `--with`
  value at commas.
- `installs_from` never skips an install the command names in another registry. A guard set
  to `pypi` still judges `npm i x`
  ([why](../decisions/2026-11-28-installs-from-never-skips-another-registry.md)).

## `airlock run`: what it fetches and what it runs

- A launcher command (`npx`, `bunx`, `uvx`, `pipx`, `uv tool run`, `uv run --with`, and the
  image's command under `--container`) is read through the guard's own reader. The first
  version had a five-name launcher table; the review replaced it.
- A refusal stops the launch before `Popen` with "the server command is refused
  (<verdict>)". A check that cannot run also refuses (`package_check_error`). A shadow binding
  only logs.
- Since 0.19.3 (#671) a command that fetches nothing is judged by the installed packages it
  runs: a console script, a pipx or `uv tool` link, `python -m`, `uv run`, an npm global
  bin or `node <path>`. The trigger was `zotero-mcp-server` 0.18.1 (MAL-2026-21771), whose
  payload ran on `zotero-mcp serve`, not at install.
- That installed check is malware only, with no release age. The install already happened,
  and a fresh legitimate update must not stop a launch
  ([why](../decisions/2026-12-12-installed-command-check-no-release-age.md)).
- Anything recognised but unread (a missing `RECORD`, the bound, an unknown option, and since
  1.2.1 a shell line it cannot follow) is an owner with an empty version, which follows
  `unknown_malware_status`. It is never "no owner". A plain script (`python3 server.py`) has
  no owner and is admitted unchecked.
- Since 1.2.1 a server command the shell walk cannot follow (a substitution in a line, a fed
  su, an unknown wrapper option) is refused after the checks it can run admit it: until
  then it was read as one argv, so `sh -c 'npx pkg@1 $(x)'` fetched a package nobody
  checked. Inline code at the top (`python -c`, `node -e`, which a test pins as launching;
  an interpreter named by a path or a free-threaded name, or a Python spelled another way,
  too, but only when that interpreter's own words run it: `_runs_inline_code`; inline code
  a command it starts runs is a line the check cannot follow, its refusal carrying the
  packages read before it, `cli/run.py` `_read_so_far`),
  an empty command and an `env` / `sudo` prefix whose loader variables are only `PATH`,
  `PYTHONPATH`, `PYTHONUSERBASE` or `HOME` (read again without them; the installed check
  follows those) keep their reading; `LD_PRELOAD` or `NODE_OPTIONS` there, and a program
  `xargs` or `find` names from its input, refuse the launch. The three install readers pass
  `_innermost_argvs(strict=True)`; its default stays best effort, which 1.2.0 tests pin
  ([GHSA-27rw-4v7q-3q4w](../decisions/2026-12-16-airlock-run-package-check-private-advisory.md):
  a way past this check goes through a private advisory).
- One fold says what names a Python: `install_command._python_name` (case folded, a Windows
  suffix, path or drive letter dropped, zsh's `=`; CPython or PyPy with a version, `w`,
  ABI letters after a digit and `-dbg`; the `py` / `pyw` launcher), with `_launcher_words`
  dropping the launcher's first word when it picks a Python (`-3.12`, `-V:...`), in the
  line as written and in each reading a `$` value gives (`X=-3.12-arm64; py $X -m pip
  install x`), and starting none for its listing alone (`py -0`). The shell walk (`_named_interpreter`), the
  install readers, `airlock run` and the installed check read it; never add a name list of
  your own. It only widens what is read as Python: a name it reads stays no wrapper, so an
  allow rule still reads the command as written. The installed check keeps its own older
  `_PYTHON` pattern beside it (a name only the fold reads is judged as a program and as a
  Python), and skips a Python leaf of a shell line only by that older pattern, so the fold
  never drops a leaf it judged before.
- The publish-window guard reads an MCP launch whose `command` is not a bare program (a
  Windows path, a path with a space) both as a line and as `[command, *args]`: a launch
  starts its program with no shell, so its `args` belong to the command whatever the
  program's path looks like.
- The owner search reads files only: no import, no subprocess, no network, at most 4,096
  file lists, nothing over 8 MiB.
- The #671 review found two launches that started unchecked: a `PATH` set through `env`, and
  pip's Windows `.exe` launcher. Wrappers that change what a command finds must be walked.
- `--no-package-check` skips both checks (an offline host, a local package path).
- A release-age refusal from `airlock run` names the newest stable release old enough to
  pin (`RegistryLookup.newest_before`) and both overrides (`release_age_allow`,
  `--no-package-check`). The suggestion is advice no check reads: one more registry request
  after the refusal, at most 5 s, in a thread that carries the caller's `contextvars`
  context. None is asked for under an airgap: the request could outlast the wait, and the
  airgap closes with the caller (once the last one closes, connects go unchecked). An
  interrupt during the wait drops only the suggestion. It names an npm release only as
  `MAJOR.MINOR.PATCH`, never above npm's `latest`, and none when `latest` is missing,
  unreadable or names no listed version, since a release on another tag could then be
  named. Only the first refusal gets a suggestion. The 7-day default stays
  ([decision](../decisions/2026-12-25-release-age-refusal-names-what-passes.md)).
- Everything `airlock run` writes itself is escaped through `_log.escaped_for_terminal`:
  each refusal where it is made, any other message whole, and the checks' log lines through
  the doors' structlog processors or, without structlog, `_log.TerminalFormatter`. A
  registry or a server command chooses text in these lines, so a raw control or format
  character, or a line break in a traceback, could forge an `airlock run:` line; a
  traceback's lines are indented for that reason.
- Trap: a policy binding holds a `DecisionAdapter` around the guard, not the guard itself.

## Network and offline hosts

- The preset makes HTTPS requests at call time: one to npm or PyPI per unseen name and
  version, one to OSV per version (kept an hour). A hand-built guard makes none unless given
  a lookup.
- An offline or air-gapped host has every install refused under the preset (unknown age is
  `deny`) until it passes its own `release_time_lookup` (a mirror's publish times), lists
  names in `release_age_allow`, or sets `min_release_age_hours=None`.
- Tests never call the registries or OSV. They answer from recorded fixtures under
  `tests/fixtures/malware/` and `tests/fixtures/osv/`.

## If you are changing this

- A new default network call or default refusal in the preset reaches users only on a
  release, and Sattyam's 2026-12-11 work order put such changes in a minor release
  (`RELEASES.md`). Check [releases](releases-and-distribution.md) before you bump.
- Add each new optional guard setting as a class attribute set only when given, so a guard
  built without it keeps its `settings_digest` (`mcp_spec/CLAUDE.md`).
- Never delete a snapshot a test or fixture loads by name
  (`grep -rnE 'malware_blast_[0-9_]+\.json' tests`). Delete the previous one only after
  the new one has shipped.
- Verify every advisory and CVE id against GitHub's global advisory API before a test names
  it ([CVE triage](cve-triage-and-fixtures.md)). One trap: GHSA-vw9j-7fh8-35gf lists
  `logger-libs` 0.4.1 to 0.4.6 without 0.4.4.
- Ask Sattyam before changing a preset default, the check order, the unknown-status
  defaults, or what `airlock run` checks by default. Each was his ruling.

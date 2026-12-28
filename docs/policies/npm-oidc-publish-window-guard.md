# OIDC publish-window guard (TanStack postmortem 2026-05-11, v0.7.6+)

`agent_airlock.mcp_spec.oidc_publish_window_guard.OIDCPublishWindowGuard`
is the runtime gate for the **TanStack 2026-05-11** npm OIDC trusted-
publisher compromise (42 packages × 84 versions, 12M weekly DL blast
radius).

## Why

Per the [TanStack postmortem][postmortem]: an attacker extracted the
runner's OIDC token from `/proc/<pid>/maps` and `/proc/<pid>/mem` of
the Runner.Worker process and used it to republish packages **outside
the workflow's own publish step**. The npm trusted-publisher binding
has no per-publish review — once configured, any code path in the
workflow can mint a publish-capable token.

Airlock's runtime surface for this class is:

> Agent that fetches / runs just-mutated package versions should
> reject blast-list pairs before tool execution.

The guard fails-closed on a `(package, version)` pair appearing in
the operator-supplied blast list, OR on a registry tarball URL
targeting any pair in the list.

It reads each spelling a package manager resolves to the same release:
`name@1.2.3`, an alias (`alias@npm:name@1.2.3`), a `version` written
`npm:1.2.3` or `npm:@scope/real@1.2.3` (Yarn, pnpm), a tarball URL given
as the `package` or as `name@<url>`, and a URL as Node's `new URL()`
reads it, with a backslash as a path separator and `.` / `..` segments
(`%2e` spellings included) resolved. Until 0.10.28 each of those walked
past it.

[postmortem]: https://tanstack.com/blog/npm-supply-chain-compromise-postmortem

## Install

Core. No optional extra. The `npm` / `pypi` package metadata clients
are **not** loaded — the guard is a frozenset lookup + a compiled
regex.

## Quickstart

```python
from agent_airlock import (
    OIDCPublishWindowGuard,
    OIDCPublishWindowVerdict,
    load_blast_list_from_2026_05_11,
)

guard = OIDCPublishWindowGuard(blast_list=load_blast_list_from_2026_05_11())

decision = guard.evaluate(
    {"package": "@tanstack/react-router", "version": "1.169.5"}
)
# decision.allowed is False
# decision.verdict == OIDCPublishWindowVerdict.DENY_BLAST_LIST_PAIR
```

## Companion preset

`agent_airlock.policy_presets.npm_oidc_publish_window_guard_defaults()`
returns the recommended config dict (preset_id, severity,
default_action, advisory_url, ghsa_url, blast_list pre-loaded from the
current dated snapshot, `data/oidc_publish_blast_2026_10_28.json`).

Since 0.10.32 it also carries the malware advisory snapshot (below): its exact releases are
added to `blast_list`, and `blocked_packages`, `advisories` and `malware_feed_as_of` come back
beside it. `include_malware_feed=False` leaves it out, and an explicit `blast_list` still
replaces the pairs. Since 0.10.36 `rescoped_names` comes back too (see
[Rescoped MCP malware names](#rescoped-mcp-malware-names)), and `min_release_age` with
`release_time_lookup`, `unknown_release_age` and `release_age_allow` (see
[Release age](#release-age): on by default since 0.10.37, at 168 hours). Build the guard from
all of them:

```python
from agent_airlock import OIDCPublishWindowGuard
from agent_airlock.policy_presets import npm_oidc_publish_window_guard_defaults

cfg = npm_oidc_publish_window_guard_defaults(installs_from="npm")
guard = OIDCPublishWindowGuard(
    blast_list=cfg["blast_list"],
    blocked_packages=cfg["blocked_packages"],
    advisories=cfg["advisories"],
    installs_from=cfg["installs_from"],
    rescoped_names=cfg["rescoped_names"],
    min_release_age=cfg["min_release_age"],
    release_time_lookup=cfg["release_time_lookup"],
    unknown_release_age=cfg["unknown_release_age"],
    release_age_allow=cfg["release_age_allow"],
)
decision = guard.evaluate({"package": "@ethersphere/bee-js@13.3.0"})
# decision.allowed is False; decision.detail names GHSA-hh7j-5m3j-23pf
```

## Rescoped MCP malware names

A malicious MCP server is often published again under a fresh npm scope with the same package
name. [GHSA-m5xq-h2p4-962g][m5xq] (2026-11-19, critical) is `@fdcasj_dfew/md-doc-mcp` 1.0.0
and 1.0.1: advertised as a Markdown toolkit, its `index.js` queries Alibaba Cloud's instance
metadata service when the module loads, before any MCP message, and the advisory ties it to the
earlier `@ifasn` family. The 2026-11-14 snapshot already listed `@ifasn/md-doc-mcp`, `-mdd-`,
`-mmd-`, `-mmdd-`, `-ms-doc-mcp` and `@rfewqa-fes/mnm-doc-mcp`, but the guard matched exact
`@scope/name`, so each new scope passed until the next refresh.

Since 0.10.36 the preset also returns `rescoped_names`, built by
`rescoped_name_index(feed)`: every scoped npm name in the snapshot whose basename (the part
after `@scope/`) names MCP, mapped to one listed full name and its advisory ids. A scoped npm
name that the pair and whole-package lookups did not match, whose basename is in that index,
and which is not itself listed, is refused at every version as `DENY_RESCOPED_MALWARE_NAME`:

```python
# With the 2026-11-14 snapshot, before any advisory named the new scope:
decision = guard.evaluate({"package": "@fdcasj_dfew/md-doc-mcp@1.0.0"})
# decision.verdict == OIDCPublishWindowVerdict.DENY_RESCOPED_MALWARE_NAME
# decision.detail starts "@fdcasj_dfew/md-doc-mcp shares the basename of
#   @ifasn/md-doc-mcp, GHSA-rvw8-22w3-342v"
```

The shipped 2026-11-20 snapshot lists `@fdcasj_dfew/md-doc-mcp` itself, so that call is now a
`DENY_BLAST_LIST_PAIR`, and the next scope (`@newscope/md-doc-mcp`) is the one the rescope
check refuses. Where several scopes list one basename, the index names the first in sorted
order, so the refusal may cite another scope's advisory than the one you expect.

The same test reads a registry tarball URL's package path. Only basenames with `mcp` as a whole
word are indexed (`md-doc-mcp`, `mcp-weather-server`), never a generic one (`mcp`,
`mcp-server`, `server-mcp`, `mcp-client`, `mcp-tools`, `mcp-cli`), so `@company/mcp` and
`@modelcontextprotocol/sdk` pass. From the 2026-11-14 snapshot the index holds 11 basenames;
from the 2026-11-20 one, 13.

If you publish a package that shares a listed basename, put its full name on the guard's
`rescope_allow`:

```python
guard = OIDCPublishWindowGuard(
    blast_list=cfg["blast_list"],
    blocked_packages=cfg["blocked_packages"],
    advisories=cfg["advisories"],
    installs_from=cfg["installs_from"],
    rescoped_names=cfg["rescoped_names"],
    rescope_allow=frozenset({"@yourco/md-doc-mcp"}),
)
```

`npm_oidc_publish_window_guard_defaults(match_rescoped=False)` leaves `rescoped_names` empty,
which is the guard as it was before 0.10.36. An unscoped copy (`md-doc-mcp`) or a copy under a
new basename still passes until an advisory names it.

## Release age

Every list above names a package only after someone has reviewed it.
[GHSA-h82f-cjm4-g22r][h82f] (critical, published 2026-11-20T13:00:09Z) is malicious code in
`@guicai777/mcp-doctor`. The npm registry's `time` for it:

| Version | Published |
|---|---|
| `0.0.0-stage` | 2026-11-16T11:10:09Z |
| `1.0.1` | 2026-11-16T11:15:51Z |
| `0.0.1-security` | 2026-11-20T13:02:14Z (npm's security holding) |

So 1.0.1 was installable for about four days before any advisory existed. The 2026-11-20
snapshot (taken 05:08Z) does not list it, and no faster refresh could have before 13:00Z
that day. The control that covers those four days is a cooldown: refuse a version too new
to have been reviewed by anyone, as pnpm (`minimumReleaseAge`), npm (`--before`) and uv
(`exclude-newer`) do at install time. Since 0.10.36 the guard applies it at the tool-call
boundary, and since 0.10.37 the preset turns it on by default:

```python
from agent_airlock import OIDCPublishWindowGuard
from agent_airlock.policy_presets import npm_oidc_publish_window_guard_defaults

cfg = npm_oidc_publish_window_guard_defaults(
    installs_from="npm",
    release_age_allow=frozenset({"@yourco/internal-tool"}),  # yours, published today
)
guard = OIDCPublishWindowGuard(
    blast_list=cfg["blast_list"],
    blocked_packages=cfg["blocked_packages"],
    advisories=cfg["advisories"],
    installs_from=cfg["installs_from"],
    rescoped_names=cfg["rescoped_names"],
    min_release_age=cfg["min_release_age"],
    release_time_lookup=cfg["release_time_lookup"],
    unknown_release_age=cfg["unknown_release_age"],
    release_age_allow=cfg["release_age_allow"],
    malware_lookup=cfg["malware_lookup"],
    unknown_malware_status=cfg["unknown_malware_status"],
    malware_snapshot_as_of=cfg["malware_snapshot_as_of"],
)
decision = guard.evaluate({"package": "@guicai777/mcp-doctor@1.0.1"})
# on 2026-11-20 at 12:00Z: decision.verdict == OIDCPublishWindowVerdict.DENY_RELEASE_TOO_NEW
# decision.detail == "@guicai777/mcp-doctor@1.0.1 was published 2026-11-16T11:15:51Z,
#   4 d 0 h before this call; the policy requires 7 d"
```

The preset's default is `DEFAULT_MIN_RELEASE_AGE_HOURS`, 168 hours (seven days). In 0.10.36
the check was opt-in; on 2026-11-25 GitHub published five Critical malware advisories
(GHSA-jxr7-4663-2qrm `mcp-sysinfo-tools`, GHSA-7vxr-6h54-ww37 `mcp-runtime-report`,
GHSA-5gwx-j786-m4mq `mcp-env-report` and GHSA-3fgm-7pvj-pj4r `mcp-diag-7f3a` on PyPI,
GHSA-4c46-v99r-6h9r `create-ai-agent-setup` on npm) whose releases no snapshot listed, and a
guard built from the preset admitted every one, so 0.10.37 made it the default.
It calls the registry: `registry_release_time_lookup()` (`agent_airlock.mcp_spec.release_age`)
makes an HTTPS request to `registry.npmjs.org` or `pypi.org` per version it has not seen, reads
npm's `time[<version>]` (with no version, the one `dist-tags.latest` names) or the earliest
`upload_time_iso_8601` of a PyPI release, and caches an exact version's answer in process
(1,024 entries). Pass your own `release_time_lookup` to use a mirror or an internal
registry: any callable `(kind, normalised name, version or None) -> aware datetime or None`.
Return None when the registry does not have that release and raise when you cannot tell
(`ReleaseTimeUnavailableError`, or any exception); the shipped lookup returns None only for a
404 or a version missing from the package's document.

A full npm packument carries every version's metadata. vite's was 39,064,262 bytes on
2026-12-13, over the 32 MiB the lookup read before 1.1.0, so every vite version was an
unknown publish time and the preset refused it. The lookup now reads up to 128 MiB, and a
larger answer is refused with the limit in the reason (`registry document over 134217728
bytes`). Reading one that large holds a few hundred MB while it is parsed.

- **What is looked up.** Each registry spec the lists did not refuse, in the registry its
  syntax names, else the one `installs_from` names, else both (the younger release is
  judged). A registry tarball URL's package and version are looked up too. A git spec, a
  path, a link or a URL on any other host is not. A spec with no exact version (none, a
  range, a dist-tag such as `next`) is judged by the version the registry installs by
  default. Every version a call carries is judged, the one in `package` and each one in
  `version`, since which of them the tool installs is not the guard's to guess.
- **Lists first.** A listed release still reports `deny_blast_list_pair` (or its own
  verdict): `@fdcasj_dfew/md-doc-mcp@1.0.0` is a pair hit, not an age refusal.
- **Unknown age.** A version no registry asked has is `DENY_RELEASE_AGE_UNKNOWN`, and so is
  one a registry could not be read for (a timeout, a 5xx, an unreadable answer), even when the
  other registry answered with an old release. Since 1.1.0 the refusal, and the
  `dependency check unavailable` note, say why the answer could not be read (an exception's
  class name such as `URLError`, or that the answer was over 128 MiB; a custom lookup's own
  reason only when it is shaped like an exception's class name, else that error's class
  name). A release that is
  too new on one of them is
  `DENY_RELEASE_TOO_NEW` either way. Pass `unknown_release_age="allow"` to let the unknown
  ones through instead.
- **Your own new package.** A package you published today is refused like any other: put
  its full name on `release_age_allow`.
- **Offline or air-gapped hosts.** With no route to the registries every version is an
  unknown age, so every install is refused. Pass a `release_time_lookup` of your own (your
  mirror's publish times), list the names you trust in `release_age_allow`, or pass
  `min_release_age_hours=None` to turn the check off.
- **A guard built by hand.** `OIDCPublishWindowGuard`'s own default is unchanged: no
  `min_release_age`, no check. A guard given `installs_from` without one logs
  `oidc_publish_window_release_age_off` once per process, naming
  `DEFAULT_MIN_RELEASE_AGE_HOURS`.

## Install commands

An agent installs through a shell tool far more often than through a `{"package": ...}`
argument. Until 0.10.37 the guard read only `package`, `version` and `url`, so
[GHSA-pm3r-rxg9-cj5j][pm3r] (`tzero-mcp` 12.3.0 on npm, 2026-11-26) written as
`npm i tzero-mcp@12.3.0` and [GHSA-v3pr-5www-qwjr][v3pr] (`qwen-tts-runtime` 0.3.0 on PyPI,
2026-11-27) written as `pip install` or `uvx` reached no list and no release-age check.

The guard now reads `command`, `cmd` and `argv` too. A string is a shell line, split and
followed through its wrappers (`cd x && ...`, `sudo`, `env`, `sh -c`, `python -m pip`;
since 1.3.10 also a Python named by a path or a free-threaded name, `.venv/bin/python -m
pip`, or spelled another way: in another case, with a Windows suffix, path or drive letter,
as the windowed or a debug build, or through the `py` launcher, `py -3.12 -m pip`) the way
[`ShellCommandPolicy`](../guide/shell-commands.md) reads it; a list of strings is one argv;
a bare `command` beside an `args` list (an MCP server launch,
`{"command": "npx", "args": ["-y", "x"]}`) is the argv `[command, *args]`, and since 1.3.10
any other `command` beside one (a Windows path such as `C:\Python312\python.exe`, a path
with a space) is read both as a line and as that argv, since a launch starts its program
with no shell. Each package an install names takes the path a `package` argument takes,
in the registry its installer names:

| Installer | Read as |
|---|---|
| `pip` / `pip3` / `python -m pip` `install`, `uv pip install`, `uv add`, `uv tool install`, `uvx` / `uv tool run` (or `--from`), `uv run --with`, `pipx install` / `run` / `inject` | PyPI |
| `npm install` (`i`, `add` ...), `npm exec` / `npx` (or `-p`), `pnpm add` / `dlx`, `yarn add` / `dlx`, `bun add`, `bunx` | npm |

```python
guard.evaluate({"command": "cd app && npm i tzero-mcp@12.3.0"})
# 12 hours after it was published: decision.verdict == DENY_RELEASE_TOO_NEW
```

`installs_from` decides only what a bare `package` name means: a guard set to `"pypi"` still
judges `npm i x`, as it judges `{"package": "x@1.0"}`. A command with no install
(`ls -la`, `npm test`, `npm install` with no package) passes. Refused as
`DENY_UNINSPECTABLE`, naming why: text the scanner cannot follow (`npm i $(cat pkgs)`,
`python -c ...`), a requirements or constraints file (`-r`, `-c`), an editable or local
install (`-e`, `.`, `./x.tgz`), a `$` value, packages `xargs` or `find -exec` add, and shell
text an installer runs (`npx -c`).

Not read: an install of a project's own manifest (`npm ci`, `uv sync`), other installers
(`poetry`, `pdm`, `pipenv`, `conda`), and which index an install uses (`--index-url`,
`--registry`): every spec is judged against the public registry's lists and times.

## Malware lookup at the install call

The snapshot ends at its date. [MAL-2026-21078][mal21078] lists `gate-local-mcp` 1.19.2 on npm
as malware; OSV published it on 2026-12-03, after the 2026-11-20 snapshot, and the version was
already older than seven days. A bare `npm install gate-local-mcp` installs 1.19.2, so the
lists and the release-age check both admitted it.

Since 0.19.0 the guard asks a malware lookup about the exact version each registry spec
resolves to. It runs after the lists and before the release-age check:

```python
guard.evaluate({"command": "npm install gate-local-mcp"})
# decision.verdict == OIDCPublishWindowVerdict.DENY_KNOWN_MALICIOUS_VERSION
# decision.detail == "gate-local-mcp@1.19.2 is listed as malware (MAL-2026-21078);
#   'gate-local-mcp' names no exact version and the registry installs 1.19.2"
```

- **The lookup.** `osv_malware_lookup()` (`agent_airlock.mcp_spec.malware_lookup`) sends
  `POST https://api.osv.dev/v1/query` with the package name, its ecosystem (`npm` or `PyPI`)
  and the version, and keeps the records the snapshot loader calls malware: an id starting
  `MAL-` or one carrying CWE-506, withdrawn records left out. A reviewed vulnerability (a
  lodash GHSA) is not malware. Each request times out after 3 seconds, a call follows at most
  5 pages, and an answer is kept in process for an hour (1,024 entries); a failed one is not
  kept.
- **The version.** An exact spec is asked about as written. A spec with no version, `latest`
  or `*` is asked about the version the registry installs by default, from the same registry
  answer the release-age check reads. A range or a dist-tag (`^1.2`, `~1.19.0`, `beta`, a pip
  `>=0.1`) may install another version than the default, so the default is still asked about
  (and refused when it is malware), and the status of the range itself is unknown: a note
  under `unknown_malware_status="allow"`, `DENY_MALWARE_STATUS_UNKNOWN` under `"deny"`. Pin
  an exact version to have it checked.
- **The snapshot's pairs too.** With a lookup set, the version a bare name resolves to is
  also matched against the blast list, so a listed release installed by its bare name is
  refused as the pair it is.
- **When it cannot tell.** A lookup that raises or returns None, an OSV answer of another
  shape (a key OSV does not send, a page token that is not a string), a registry that does
  not say which version it installs, or a package no registry asked lists leaves the status
  unknown. A record whose `withdrawn` time is in the future, or not a time, still counts. By default
  (`unknown_malware_status="allow"`) the call goes ahead with a note on the decision,
  `malware lookup unavailable for x@1.0.0; snapshot as of 2026-11-20`, and a warning in the
  log. `unknown_malware_status="deny"` refuses it as `DENY_MALWARE_STATUS_UNKNOWN`.
- **The preset.** `npm_oidc_publish_window_guard_defaults()` builds the OSV lookup whenever it
  builds the registry lookup (the release-age check on and no `release_time_lookup` of your
  own). `malware_lookup="off"` turns it off; a callable `(kind, name, version) -> advisory ids
  or None` replaces it, for a mirror or an internal feed. A caller with its own
  `release_time_lookup` gets no OSV lookup unless it passes one: an unpinned spec is then
  resolved only by a lookup that has a `release(kind, name, version)` method, as the shipped
  one does. When `"osv"` builds no lookup for one of those reasons the preset logs
  `oidc_publish_window_malware_lookup_off` once per process.
- **The note.** Under `@Airlock` the note an admitted call carries reaches its audit record
  and decision entry as `guard_note`.
- **What leaves the host.** Each package name and version the guard checks goes to
  `api.osv.dev`. Pass `malware_lookup="off"` where names must not leave the network.

The `airlock run` door runs the same check on the package a launcher fetches before it starts
an MCP server ([`airlock run`](../cli/run.md)).

### Dependencies pinned to a listed version (1.2.0)

npm installs a platform binary through optionalDependencies, so OSV can list the binary
while the package you name stays clean. @ttsc/graph 0.39.8 pins @ttsc/graph-darwin-arm64
0.39.8, which OSV lists as malware (MAL-2026-21803, 13 December 2026). Before 1.2.0 the
lookup asked about @ttsc/graph alone, so its install went through once the release passed
the 7-day age gate, or at once with a shorter min_release_age_hours.

The guard now reads the exact pins in the resolved version's dependencies,
optionalDependencies and peerDependencies, from the packument it already fetched, and
asks the malware lookup about each one, up to 64 per call. A listed pin refuses the
install as deny_known_malicious_dependency. A pin the lookup cannot answer follows
unknown_malware_status, the same as the package you named.

```python
guard.evaluate({"command": ["npm", "install", "@ttsc/graph@0.39.8"]})
# decision.verdict == OIDCPublishWindowVerdict.DENY_KNOWN_MALICIOUS_DEPENDENCY
# decision.detail == "@ttsc/graph@0.39.8 depends on @ttsc/graph-darwin-arm64@0.39.8,
#   which is listed as malware (MAL-2026-21803)"
```

It skips a dependency named by a range (^2.0.0), since the guard does not resolve
ranges. It reads one hop, so a dependency's own dependencies go unasked, and it does
not read PyPI requirements. Set check_dependencies_for_malware=False to turn it off.

- **What counts as a pin.** A version npm reads as exact, read with semver's loose-mode
  pattern: `0.39.8`, `=0.39.8`, `v0.39.8`, `v 0.39.8`, `00.39.8`, with a prerelease or a
  build (the build is dropped before asking, since npm installs the version it decorates),
  and spellings that pattern reads by backtracking (`1.2.34.5` is `1.2.3-4.5`). It agrees with
  npm 10.9.8 on every reading recorded in
  `tests/fixtures/malware/npm_exact_pin_readings_2026_12_14.json`. An `npm:`
  alias that pins one (`"name": "npm:other@1.2.3"`) is asked about `other@1.2.3`, and a
  registry tarball URL about the version its file name spells (one that spells none is an
  unknown status). A tarball URL is read as a URL parser reads it (`https:registry.npmjs.org/...`
  and backslashes included), on registry.npmjs.org, registry.yarnpkg.com or
  registry.npmjs.com; the non-registry check still treats registry.npmjs.com as another host. A dependency from outside a registry stays the non-registry check's.
- **Order.** With a malware lookup set, every registry dependency meets the snapshot's
  whole-package list whatever its spec (`^1.0.0` included; an alias or tarball by the
  package it names), and every pin the blast list; neither costs a request. Then the lookup is asked. This runs right after the named versions' own malware
  check, before their advisories, any unknown status and the age check, so a listed
  dependency is reported as malware rather than as an advisory, an unknown status or a
  young release.
- **A version spelled loosely.** npm installs 0.39.8 for `00.39.8` or `0.39.8+b`; when the
  registry does not list the spelling, the check also reads the release npm installs.
- **A manifest it cannot read.** With the shipped registry lookup, a version whose manifest
  could not be read, or a registry that did not answer, is an unknown status too (`neither
  the lists nor the malware lookup were applied to the dependencies of x@1.0.0`). A lookup of
  your own with a `release()` has the manifests it carries read, and one that raises is
  reported, but a manifest it leaves out is not; the guard logs `oidc_publish_window_dependency_malware_check_off` once per
  process to say so.
- **More than 64 pins.** The cap is per call, across every package it names. The rest are
  not asked, though the lists still apply to them, and their status is unknown: a note
  (`malware lookup asked about the first 64 pinned dependencies of x@1.0.0; 6 more were not
  asked; snapshot as of 2026-11-20`, naming each package whose pins went unasked) under `unknown_malware_status="allow"`, `DENY_MALWARE_STATUS_UNKNOWN` under
  `"deny"`. Pins are asked in the order the call names packages, then manifest order, so a
  publisher who lists 64 pins before a listed one, or a command that names 64 pins' worth
  of other packages first, gets a note, not a refusal, under the default `"allow"`.
- **Not read.** `rescoped_names` is not applied to dependency names, and a dependency is
  checked only when the guard has a `malware_lookup` (so not with `malware_lookup="off"`,
  the lists included) and a release lookup with a `release()` that carries manifests
  (`registry_release_time_lookup()`); a guard with none logs
  `oidc_publish_window_dependency_malware_check_off` once per process. `airlock run`'s
  check of an installed command reads no dependencies.
- **Time.** A lookup `osv_malware_lookup()` built, whatever `opener` it was given, is asked
  on 16 daemon worker threads the process shares, one request per pin, within 2.5 s for all
  of a call's pins (1 s when it already failed for a package the call names). A pin still
  unanswered then has an unknown status, so the pins add at most that to a call; each
  package the call names still waits for its own lookup's timeout. A second call asking
  about a pin already in flight waits on that request rather than sending another, an ask
  no caller still waits for is dropped, and a worker never keeps a one-shot process such as
  `airlock check` from exiting. An ask that came back empty from another call's request is
  asked again in this call's own context. The workers serve every call in the process in
  turn, so a call with many slow pins can hold another call's pins past its deadline: those
  are an unknown status too. When no worker can start, the pins are asked on the calling
  thread until the 2.5 s are up (one asked just before then still runs to its request
  timeout). Any other lookup callable is asked one pin at a time, with no deadline. On 14 December 2026 (live registry and OSV,
  median of three cold runs) a first `npm install @ttsc/graph@0.39.8` (seven pins) took 1.5 s
  against 0.9 s on 1.1.0, and `npm install esbuild@0.25.0` (26 pins) 2.1 s against 1.0 s;
  asked one after another, esbuild's took 15 s, past `airlock serve`'s 5 s decision
  deadline. Answers are kept for an hour, so a repeat on the same guard usually takes a few
  milliseconds (eight of nine repeats in that run; one took 1.1 s).

## Versions with a published advisory (0.19.3)

The guard asks OSV once about the version a spec resolves to and reads two
things from the answer: malware records, and every other advisory that is not
withdrawn. The preset warns by default, so the call goes through and the
decision carries a note with the advisory, its severity and the fixed version.
Set `vulnerable_versions="deny"` to refuse instead. `vulnerable_min_severity`
(HIGH by default) sets the floor. A record with no severity goes in a note and
never refuses. `vulnerable_allow` takes a name or name@version you have accepted.

Example: `@circleci/mcp-server-circleci@0.19.1` has GHSA-xv5j-cwgj-22r4
(CVE-2026-95858, CRITICAL), fixed in 0.19.2. 0.19.2 has been on npm since
2026-08-05 and passes the release-age gate. 0.21.0 was published on 2026-12-09,
so the 168-hour gate holds it until 2026-12-16 unless you list it in
`release_age_allow`.

```text
$ airlock run --policy policy.toml -- npx -y @circleci/mcp-server-circleci@0.19.1
airlock run: the server command is refused (deny_known_vulnerable_version): @circleci/mcp-server-circleci@0.19.1 has advisory GHSA-xv5j-cwgj-22r4 (CVE-2026-95858, CRITICAL, fixed in 0.19.2)
```

(with `args = { installs_from = "npm", vulnerable_versions = "deny" }` in the policy's
`[[guards]]` binding; under the preset default the server starts and the note is logged as
`run_package_check_note`).

- **One request.** The preset builds the advisory lookup on the OSV malware lookup's own
  answers (`osv_advisory_lookup(sharing=...)`), so both checks cost one OSV request per
  version, and a malware hit is still what a refusal reports. With `malware_lookup="off"` or
  a callable of your own there is no advisory lookup, and `vulnerable_versions` comes back
  `"off"`; build the guard with `advisory_lookup=osv_advisory_lookup()` to add one.
- **What never refuses.** A lookup that cannot answer, answers a record it cannot read, or a
  version the guard cannot resolve adds `advisory lookup unavailable for ...` to the notes
  and lets the call through, whatever `vulnerable_versions` says: an outage at OSV does not
  stop installs. A failed answer is not kept: the next call asks again.
- **Building the guard by hand.** `advisory_lookup` alone turns the check on (`"warn"`), as
  `malware_lookup` alone turns its own on. A `vulnerable_min_severity` other than `"HIGH"`,
  a `vulnerable_allow`, or an `advisory_lookup` given with the check `"off"` is refused
  (`ValueError`), since it would do nothing, and so is an allow entry with an empty version
  (`name@`, `name==`).

## Non-registry sources and dependencies

A list, a release age or a malware lookup can only judge what a registry serves. Three npm
packages in OSV show what passes when the code comes from somewhere else:

- [MAL-2026-21564][mal21564], `furukotest` 4.7.0, the `latest` tag: its manifest names
  `uttr` as `https://aiinvaders.art/uttr.tar`.
- [MAL-2026-21130][mal21130], `demo-pkg-e2e` 1.0.0: `demo-pkg-core` from a `.tgz` URL on
  another host.
- [MAL-2026-21623][mal21623], `connect-express-redis` 1.0.1, the `latest` tag: a
  `reflect-metadata` dependency written `git+https://<token>@github.com/...`.

On 0.18.0 `npm install furukotest@4.7.0`, `npm install https://aiinvaders.art/uttr.tar`,
`npm install github:someone/somepkg#v1` and `pip install git+https://...` were all admitted.
Since 0.19.0 the preset turns on two checks:

```python
guard.evaluate({"command": "npm install connect-express-redis@1.0.1"})
# decision.verdict == OIDCPublishWindowVerdict.DENY_NON_REGISTRY_DEPENDENCY
# decision.detail == "connect-express-redis@1.0.1 depends on 'reflect-metadata', which
#   installs from a git repository on github.com:
#   git+https://***@github.com/antti-vii/reflect-metadata.git; allowed_source_hosts names
#   the hosts a dependency may come from"

guard.evaluate({"command": "npm install https://aiinvaders.art/uttr.tar"})
# decision.verdict == OIDCPublishWindowVerdict.DENY_NON_REGISTRY_SOURCE
```

- **Sources** (`refuse_non_registry_sources`). A spec, or a `version`, that is a URL off the
  npm registry, a git spec (`git+`, `git://`, `github:`, `gitlab:`, `bitbucket:`, `gist:`,
  `sourcehut:`, scp-style `git@host:path`, npm's `user/repo` shorthand), another
  version-control URL (`ssh://`, pip's `hg+`, `svn+`, `bzr+`), a network share
  (`\\server\share`, `//server/share`, `file://server/...`) or a PEP 508 direct reference
  (`name @ https://...`, `name[extra] @ git+...`) is refused as `DENY_NON_REGISTRY_SOURCE`.
  So is any other `scheme:` (`ftp:`, `jsr:`, `https:` written without `//`), its host
  unread unless written `scheme://host`; `npm:` aliases and pnpm's `catalog:` are registry
  specs. A spec nested more than eight aliases deep is refused as unreadable. A registry
  tarball URL (`registry.npmjs.org`, `registry.yarnpkg.com`) is still read by the lists. In a
  pip command `dist/pkg` is a directory, not a GitHub shorthand.
- **Dependencies** (`refuse_non_registry_dependencies`). For every npm spec the release-age
  check resolves, the guard reads `dependencies`, `optionalDependencies` and
  `peerDependencies` of the version it resolves to, from the packument that check already
  fetched: no second request. A value that is a URL or git spec, by the same rule, is
  refused as `DENY_NON_REGISTRY_DEPENDENCY`, before the release-age check, so a young package
  reports its dependency. The detail names the dependency, its spec with user information
  (`user:token@`, or the user of `token@host:repo`) and the query withheld, and the resolved
  version; so does the log.
- **Ranges and tags.** The guard does not resolve a range (`^1.2`, `<2`) or a dist-tag other
  than `latest`. It reads the default version's manifest (a source there refuses the call)
  and, from the same packument, every listed release's dependency specs: when another
  release names a source outside the registry, the range may install it, so its status is
  unknown and follows `unknown_release_age` with the note `... names a range or tag the guard
  does not resolve, and x@1.0.0, a release the registry lists, depends on ...`. A package
  none of whose releases names one (lodash) is admitted. Pin an exact version to have only
  its own manifest read.
- **Allowed hosts.** `allowed_source_hosts=frozenset({"git.yourco.example"})` admits a source
  or dependency from those hosts. Entries are host names, compared lowercased with a trailing
  dot dropped; a port, path, wildcard or `@` is refused when the guard is built. A URL whose
  host Python and a browser-style parser could read differently (`\`, `%5c` or whitespace in
  the authority, as in `https://evil.example\@yourco.example/`) is never on the list.
- **Local paths** (`./`, `../`, `~`, `/`, `C:`, `file:` with no host, `link:`, `workspace:`,
  `exec:`) install nothing from the network and are out of scope: a `package` argument or a dependency naming one is
  admitted as before. An install command naming one was already refused as uninspectable
  (0.10.37).
- **When the manifest cannot be read.** A registry that does not answer, a removed version
  (npm keeps its publish time and drops its manifest), a table of another shape, or, for a
  range, a listed release's manifest of another shape follows
  `unknown_release_age`: under `"deny"` (the preset's default) the release-age refusal comes
  first and carries the note `dependency check unavailable for ...`; with the age check off
  the call is refused as `DENY_NON_REGISTRY_DEPENDENCY`; under `"allow"` it goes ahead with
  the note, which `@Airlock` writes to the audit record as `guard_note`.
- **One hop.** Only the resolved version's own manifest is read. A registry dependency is not
  followed to its dependencies; npm's lockfile or `npm install --ignore-scripts` with a
  registry mirror is the place for the rest of the tree.
- **PyPI** is judged on direct specs only: PyPI refuses an upload whose `Requires-Dist`
  names a URL, so its dependencies are not read.
- **The preset.** Both checks are on by default. The dependency check reads the answers of
  the registry lookup the preset builds, or of a
  `agent_airlock.mcp_spec.release_age.RegistryLookup` you pass (what
  `registry_release_time_lookup()` returns); with a lookup of your own of another kind, or `min_release_age_hours=None`, it is off and the preset logs
  `oidc_publish_window_dependency_check_off` once per process. A guard built by hand has
  both off unless you set them; `refuse_non_registry_dependencies=True` needs a
  `release_time_lookup`.

## Refreshing from malware advisories

The incident list covers one incident. GitHub's advisory database and OSV publish malicious
npm and PyPI packages every day, and until 0.10.32 none of them reached the guard until
someone edited a JSON file.

- `scripts/refresh_malware_blast.py` (maintainer-run, the only part that uses the network)
  pages through `GET https://api.github.com/advisories?type=malware` for `npm` and `pip`, can
  also read an osv.dev `all.zip` already on disk (`--osv-zip`), and writes
  `src/agent_airlock/data/malware_blast_<YYYY_MM_DD>.json`. Set `GITHUB_TOKEN` for the
  authenticated rate limit. `--since YYYY-MM-DD` limits it to advisories published since
  then. It filters on the publish date because GitHub re-touches old malware advisories in
  bulk, so an update-date window is most of the feed.
- The shipped snapshot, `malware_blast_2026_12_27.json`, holds advisories published since
  2026-10-11: 5,207 advisories, 9,372 entries (6,123 exact releases, 3,249 whole packages),
  1.1 MB. It replaces `malware_blast_2026_11_20.json` (2,860 advisories, 4,450 entries,
  among them GHSA-m5xq-h2p4-962g); the older files stay in `data/` and the loader reads
  the newest. GitHub withdrew GHSA-68q3-vw3h-2mrf (`futrou` 2.0.40) on 2026-12-25, so it is
  not in the new one. One advisory in the 2026-11-14 file, GHSA-q2mc-9hgr-vmx2
  (`screenshot-desktop` 1.16.0), was withdrawn by GitHub on 2026-11-16 and is not in the
  2026-11-20 one; two in the 2026-11-11 file were withdrawn on 2026-11-13. When
  counted on 2026-11-10, the whole feed was 121,888 malware advisories, mostly from three
  waves (July, August and September 2026); a snapshot of the last 90 days alone was 87,842
  entries and 9.8 MB, took about 0.7 s and 73 MB to load, and would add that much to the
  repository at every refresh. npm takes most flagged packages down, so old entries mostly guard releases the
  registry no longer serves, though a caching proxy can still serve them. Run the script with
  an earlier `--since` if yours does.
- `load_malware_blast_snapshot()` reads the newest snapshot the install ships, offline;
  `load_blast_list_from_advisories(paths)` reads advisory files you supply.
- An advisory that names exact versions adds pairs. One that calls every version malicious
  (`> 0`, which most GitHub malware advisories use, `>= 0`, an empty range, or OSV
  `introduced: "0"` with no versions list) adds a whole package: any version is refused, and so
  is a request with no version.
- A whole package has no version to narrow it, so it is matched in one ecosystem: the one the
  argument's syntax names (a pip specifier such as `==`, `>=` or `[extra]` is PyPI;
  `@scope/name`, `name@1.2.3`, `npm:` or a tarball URL is npm), else the one `installs_from`
  names. `installs_from` (`"npm"`, `"pypi"` or `"any"`) is required with `blocked_packages`:
  npm malware squats real PyPI names. Across GitHub's whole malware feed on 2026-11-10, 589 npm
  whole-package names were also PyPI projects, 82 of them in PyPI's top 15,000, among them
  `typing-extensions`, `pydantic`, `python-dotenv`, `uvicorn` and `gunicorn`. A pip tool on a
  guard that read bare names in both registries would refuse them all. Pairs still match in
  either ecosystem; among PyPI's top 2,000 projects one npm malware pair equals a real release
  (`asgiref` 1.0).
- Skipped, and counted in the snapshot's `skipped` and `skipped_by_reason`: another ecosystem, a range such as
  `< 2.0.0` (the advisory does not say which releases inside it are malicious), and an OSV
  record that is not malware (a reviewed GHSA vulnerability: reading its affected versions as
  malicious would block safe releases). An OSV record counts as malware when its id is
  `MAL-*` or it carries CWE-506. Withdrawn advisories are left out.
- A malformed document stops the refresh with the file and field named; nothing is written
  from a partial read.

The snapshot is only as current as its date (`malware_feed_as_of`). A package flagged after it
passes until the next refresh, unless the malware lookup (above) is on and answers.

### When the snapshot is old (0.21.0)

A guard that names its snapshot's date (`malware_snapshot_as_of`, which the preset passes)
logs `oidc_publish_window_malware_snapshot_stale` once per process when that date is more than
30 days (`MALWARE_SNAPSHOT_MAX_AGE_DAYS`) before today, in UTC (or is after today, said as a
date that cannot be read), and nothing covers the
gap: the guard has no `malware_lookup` (checked when it is built: `malware_lookup="off"`, your
own `release_time_lookup`, or `min_release_age_hours=None` in the preset), or the lookup could
not answer for a version (checked then, on a tool call or an `airlock run` launch). The event
carries `snapshot_as_of`, `age_days` (None when the date cannot be read) and a `hint`. It is a
log line, not a refusal and not a Python warning, so a test suite run under `-W error` is not
stopped by it. It reads the time itself and never calls the guard's `clock`, so a clock that
answers differently on each call gives the release-age check the answer it would have given.
A log call that fails (a closed stdout, a date the log cannot encode) is dropped: building or
calling the guard never raises for it.

To clear it, upgrade agent-airlock for a newer snapshot (from a source checkout,
`scripts/refresh_malware_blast.py` writes one; see above), or turn the live lookup on: the
preset builds it with `malware_lookup="osv"` (its default) beside the registry lookup it
builds, and a guard you build takes `malware_lookup=osv_malware_lookup()`. A guard built
without `malware_snapshot_as_of` says nothing: it cannot tell the date.

## Decision shape

`evaluate(args)` returns `OIDCPublishWindowDecision` mirroring
`AllowlistVerdict` / `OutcomesRubricDecision` / `FilterEvalRCEDecision`
— all expose `allowed: bool` for chain-friendly composition.

| Verdict | When |
|---|---|
| `ALLOW` | no blast-list pattern matched |
| `DENY_BLAST_LIST_PAIR` | `(package, version)` arg pair on the list |
| `DENY_BLAST_LIST_TARBALL_URL` | npm-registry tarball URL targeting a blast pair |
| `DENY_RESCOPED_MALWARE_NAME` | a scoped npm name sharing a listed MCP malware package's basename under another scope (0.10.36) |
| `DENY_RELEASE_TOO_NEW` | a registry version published less than `min_release_age` before the call (0.10.36) |
| `DENY_RELEASE_AGE_UNKNOWN` | with `min_release_age` set, a version whose publish time the lookup could not tell (0.10.36) |
| `DENY_KNOWN_MALICIOUS_VERSION` | the version a spec resolves to is listed as malware by `malware_lookup` (0.19.0) |
| `DENY_MALWARE_STATUS_UNKNOWN` | under `unknown_malware_status="deny"`, a version whose malware status could not be told (0.19.0) |
| `DENY_KNOWN_VULNERABLE_VERSION` | under `vulnerable_versions="deny"`, the version a spec resolves to has a published advisory at or above `vulnerable_min_severity` (0.19.3) |
| `DENY_NON_REGISTRY_SOURCE` | a spec or version that installs from a URL off the npm registry, a git repository or a PEP 508 direct reference, on a host `allowed_source_hosts` does not name (0.19.0) |
| `DENY_NON_REGISTRY_DEPENDENCY` | the resolved npm version's manifest names such a dependency, or, under `unknown_release_age="deny"` with the age check passed or off, it could not be read or a range may install a release that names one (0.19.0) |
| `DENY_KNOWN_MALICIOUS_DEPENDENCY` | a registry dependency of the resolved npm version's manifest is on the whole-package list (any range or version), or one it pins to an exact version is on the blast list or listed as malware by `malware_lookup` (1.2.0, MAL-2026-21803) |
| `DENY_UNINSPECTABLE` | an argument shape the guard cannot read |

## Honest scope

- The guard is a **known-bad blast-list** denier. It is **not** a
  generic OIDC anomaly detector. The architectural fix is npm's
  per-publish-review feature request (see postmortem section
  "Remediation Guidance"); the runtime side is what Airlock can
  cover today.
- Its lists match exact releases only. A range (`^1.169.0`) is judged by the version
  the registry installs by default, and only where a release-time lookup answers.
- A git spec or a tarball on any host but `registry.npmjs.org` and
  `registry.yarnpkg.com` is refused, not read (0.19.0), and dependencies are read one
  hop deep: a registry dependency's own dependencies are not.
- The list is a **point-in-time copy** of the affected-version table of
  [GHSA-g7cv-rxg3-hmpx][ghsa] (CVE-2026-45321), retrieved 2026-10-28: 42 npm
  packages, two exact versions each. Operators must regenerate the JSON as a
  new dated snapshot when new blast-list extensions are confirmed. Sunday
  weekly-review surfaces this as a checklist item.
- Until 0.10.28 the shipped snapshot (`data/oidc_publish_blast_2026_05_11.json`,
  kept as superseded) could not match a real install: 90 of its 93 versions
  carried a synthetic `-compromised-2026-05-11` suffix no registry publishes, it
  named `@tanstack/react-query`, which the postmortem lists as clean, and its
  three PyPI rows appear in neither source it cited.
- The malware lookup knows what OSV lists when the call is made. A package published as
  malware and not yet reported passes it; the release-age check is what covers those days.
- The advisory check (0.19.3) reads OSV's records for the exact version, not the CVE feeds
  or the package's own security notes: a vulnerability OSV does not list for that version
  is not reported, and the fixed version is the lowest `fixed` event above it that OSV
  gives.
- The Vite advisory for CVE-2026-140097 (on CISA KEV since 2026-12-11) was a repository
  advisory with no OSV record when this was written, so vite 8.3.6 got no note. A CVE that
  reaches neither OSV nor the GitHub Advisory Database is not seen.
- The wider Mini Shai-Hulud wave (Mistral, UiPath and other npm scopes, per
  Aikido) is not in the list. Pass those pairs as a caller-supplied
  `blast_list` from their own advisories.

## Primary sources

- [TanStack npm supply-chain compromise postmortem (2026-05-11)][postmortem] — 42 pkgs × 84 versions × 12M weekly DL blast radius
- [GHSA-g7cv-rxg3-hmpx (CVE-2026-45321)][ghsa] — the affected-version table the shipped list is copied from
- [Aikido — Mini Shai-Hulud Is Back (2026-05-11)](https://www.aikido.dev/blog/mini-shai-hulud-is-back-tanstack-compromised) — the wider npm wave (Mistral, UiPath and other scopes); its packages are not in the list
- [GHSA-m5xq-h2p4-962g (2026-11-19)][m5xq], `@fdcasj_dfew/md-doc-mcp`: the `@ifasn` MCP malware under a new scope, the reason for the rescoped-name check

- [GHSA-h82f-cjm4-g22r (2026-11-20)][h82f], `@guicai777/mcp-doctor` 1.0.1, installable for four days before its advisory: the reason for the release-age check

- [MAL-2026-21078 (2026-12-03)][mal21078], `gate-local-mcp` 1.19.2, flagged after the 2026-11-20 snapshot: the reason for the malware lookup
- [OSV query API](https://google.github.io/osv.dev/post-v1-query/), which the lookup calls
- [MAL-2026-21623][mal21623], [MAL-2026-21564][mal21564] and [MAL-2026-21130][mal21130]: npm versions whose manifests name a git or URL dependency, the reason for the non-registry checks

[ghsa]: https://github.com/advisories/GHSA-g7cv-rxg3-hmpx
[mal21078]: https://osv.dev/vulnerability/MAL-2026-21078
[mal21623]: https://osv.dev/vulnerability/MAL-2026-21623
[mal21564]: https://osv.dev/vulnerability/MAL-2026-21564
[mal21130]: https://osv.dev/vulnerability/MAL-2026-21130
[m5xq]: https://github.com/advisories/GHSA-m5xq-h2p4-962g
[h82f]: https://github.com/advisories/GHSA-h82f-cjm4-g22r
[pm3r]: https://github.com/advisories/GHSA-pm3r-rxg9-cj5j
[v3pr]: https://github.com/advisories/GHSA-v3pr-5www-qwjr

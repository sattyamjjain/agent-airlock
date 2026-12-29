---
owners: [Sattyam Jain]
last_verified: 2026-12-22
---
# Doors

A door puts Airlock's decision in front of a tool call Airlock does not own: a coding
agent's built-in `Bash` or `Write`, an MCP tool behind Claude Code, a call a gateway
forwards, a stdio MCP server started by a client. The door never runs the tool. It checks
the call as `@Airlock` would and answers allow, ask or deny. Doors arrived in 0.14.0 to
0.18.0 (2026-12-06 to 2026-12-08) as Phases 2, 4 and 6 of Sattyam's completeness program.

Code: `src/agent_airlock/doors/`, `src/airlock_hook_client/`, the door commands in
`src/agent_airlock/cli/` (`check`, `serve`, `hook`, `hook-lint`, `run`, `permission-prompt`,
`ext-mcp`, `contextforge-plugin`), `plugins/`, `.claude-plugin/`, `.agents/plugins/`,
`.github/plugin/`, `deploy/serve/`, `conformance/door_vectors/`, `clients/`. The module map
is in `src/agent_airlock/CLAUDE.md` (the `doors/` and `cli/` entries); the tests and CI jobs
are in `tests/CLAUDE.md` and `scripts/CLAUDE.md`. User docs: `docs/doors/`. This page
carries the rulings, the reasons and the traps.

## The doors

| Door | Use | Since |
|---|---|---|
| `airlock check` | one call, JSON on stdin, one verdict line on stdout; exit 0 allow, 1 deny or ask, 2 bad input | 0.14.0 |
| `airlock serve` | the engine as a local service on loopback or a Unix socket | 0.14.0 |
| `airlock hook --host H` and `airlock-hook` | a coding agent's pre-tool-use hook, in-process or via serve | 0.14.0 |
| `airlock permission-prompt` | `claude -p --permission-prompt-tool` | 0.14.0 |
| `airlock run -- <server>` | any stdio MCP server, every `tools/call` checked | 0.16.0 |
| Gateway plug-ins | Docker MCP Gateway, LiteLLM, IBM ContextForge, agentgateway | 0.16.0 |
| AuthZEN 1.0 and OWASP ACS v0.1.0 routes on serve | standard decision requests | 0.16.0 |
| Clients | TypeScript (`@agent-airlock/client`, active), Go, Rust, Java, .NET (maintenance: fixes and wire-schema moves only, [why](../decisions/2026-12-19-clients-in-maintenance.md)) | 0.16.0, 0.18.0 |

Hook hosts (`--host`): `claude-code`, `codex`, `copilot`, `cursor`, `gemini` (0.14.0),
`docker-mcp` (0.16.0), `kiro`, `droid`, `augment`, `devin` (Devin and Windsurf), `amp`,
`opencode`, `kilo` (0.18.0). Cline, Zed and Goose are covered only through `airlock run`;
Junie and Warp get guidance pages only. Roo Code was skipped (shut down 15 May 2026).

## Rules every door follows

- **One engine, one policy file.** Every door runs `DecisionEngine` and loads the same
  declarative policy file. Sattyam put the engine (guard protocol, policy file, shadow
  mode) in 0.13.0, before the doors in 0.14.0, so no door needed a stopgap `--preset` flag
  ([why](../decisions/2026-12-06-doors-share-one-engine-and-policy-file.md)). Policy files
  are [policies and presets](policies-and-presets.md).
- **Fail closed, in the host's own words.** Any failure (no policy, no server, a bad answer,
  a crash, a timeout, an unreadable payload or schema) becomes the host's refusal, never an
  allow. On most hosts a hook that crashes is a call that runs, so this is the whole point
  ([why](../decisions/2026-12-06-every-door-fails-closed.md)).
- **Identity never comes from the request.** Under serve it is the token's principal or
  `--agent-id`; the hook URL's host name is never a fallback. In-process `airlock hook`
  defaults to `--agent-id`, else the host name given on its command line
  ([why](../decisions/2026-12-06-door-identity-never-from-the-request.md)).
- **The proxy body never runs tool code.** The engine builds an `@Airlock` proxy from the
  tool's JSON Schema and returns the final arguments (after stripping, masking, path
  rebinding and strict validation) as `updated_arguments`. "Ask" is returned only when every
  deterministic gate passed.
- **One-shot doors refuse stateful policies.** `airlock check` and in-process `airlock hook`
  start fresh each call, so a policy with rate limits, sequence or run guards, budgets or
  the effect guard is refused unless `--stateless-ok`. Use serve for those
  ([why](../decisions/2026-12-06-one-shot-doors-refuse-stateful-policies.md)).
- **Long-lived doors keep runs per principal and session** (`doors/runs.py`, 1.3.10). A
  `RunStore` keeps one `AirlockContext` per `(principal, context.session_id)`; a call
  naming no session joins no run. A run is always droppable: its refusing state (halt,
  loop trips, reauth refusal and counts, taint) goes to the holds table and comes back on
  the session's next call. Never drop a halt to make room, and never refuse one principal
  for another's traffic: only a principal whose own halts fill its bound is refused
  (`door_runs_full`). A gateway whose `session_id` names an identity, not a run
  (ContextForge's user, a LiteLLM call naming no session), passes
  `session_names_identity=True` and gets a run of its own per call. A LiteLLM caller is a
  `tenant` of its own, read from the hook's `UserAPIKeyAuth` only, never from the call's
  `data`, which a client's request body can fill. A call that names no caller (LiteLLM with
  no tenant, ContextForge with no user) passes `keep_run=False`: its session-scoped guard
  state is its own and never stored, so one such caller never refuses or evicts another's.
  ContextForge pins a schema-less tool only from a call made as a user the checks admit. A door's own refusals reach the run guard
  (`halt_on_refusal`), and under an effect guard a door keys records by principal
  (`runs.effect_scope`, `door:` and a SHA-256) and gives one back for a call refused after
  the gates. `data_flow_policy` is refused in every door (`NOT_APPLIED_IN_A_DOOR`) and
  `capability_policy` only warned about (`WARNED_IN_A_DOOR`: Airlock's own postures set it),
  since a door's proxy carries no declarations of the tool's function; the in-process
  adapters hand those over (`tags=`, `tags_unseen=False`) and decide inside the host's
  `AirlockContext` (`ambient=`).
- **Logs never go where the answer goes.** `airlock check` and the other CLI doors keep
  stdout for the answer and log to stderr. `airlock hook` logs only to
  `<state dir>/hook.log` (owner-readable), because a host reads both of its streams. The
  policy loader once wrote a log line to stdout, which corrupts JSON output; fixed on
  2026-12-11.
- **Do not claim more than the host gives.** Every "blocks" claim names the host and the
  mode, and the per-host gaps are published in `docs/doors/hooks.md`
  ([why](../decisions/2026-12-06-door-claims-name-host-and-mode.md)).

## What is lost out of process

Value checks on JSON survive every door: allow lists, paths, URLs, shell syntax, secrets,
rate limits, masking, audit. Three things survive only in-process: strict validation of
real Python objects, the per-call socket airgap, and per-call sandbox dispatch. MCP tools
reach a hook with no input schema, so their argument shape is pinned on first use
(`airlock hook pins list|approve|revoke`). The README's "not a proxy, a gateway or a
sidecar" stays true of the decorator, not of the doors.

The decision log reaches a door's gates only through a `DecisionEngine` built in Python
with `config=AirlockConfig(decision_log=...)`: the proxies run under the engine's config,
so every call they decide writes its entry. No door command can turn it on (the `[airlock]`
table has no `decision_log` key). A door's audit log in its state directory is created 0600
like every other ([why](../decisions/2026-12-20-logs-created-owner-only.md)).

## `airlock serve`

- Loopback (127.0.0.1:8765) or a Unix socket by default. A non-loopback bind needs
  `--allow-remote`, and tokens are still required. An empty bind address means every
  interface to Python, so the shared bind guard treats it as public.
- Every TCP request but `healthz` needs a bearer token (at least 32 characters, file mode
  0600, created on first start). A socket's peer must be the same user, and the socket
  directory must be the user's own, mode 0700.
- `Host` and `Origin` are checked; an Origin nobody configured is refused, since only a
  browser sends one.
- The body needs `Content-Length` (no chunked bodies), at most 1 MiB, strict JSON (no
  repeated key, no `NaN`, no number past a double's range or integer past 4,300 digits,
  depth 32). A stalled socket is dropped after 5 s.
- At capacity or past the decision deadline the answer is 503. Clients treat any non-200 as
  deny.
- SIGHUP and a changed file reload the policy, including its `[airlock]` table. Before the
  0.14.0 review a reload kept the old filesystem and network settings while logging that it
  had reloaded. Rate limits stay shared per policy.
- A check reads a policy file once (`DecisionEngine._one_reading` over
  `PolicyFile._current_load`): its policy, the config its proxies are built under and, for
  a hook, whether paths are anchored and the door's own path readings all come from one
  load, never from two versions. `engine.config` inside a reading is that reading's; the
  engine follows only the newest load. A `PolicyFile` subclass that overrides `__call__` or
  `config` (`_reads_one_load` compares both with `inspect.getattr_static`) is read through
  them, as in 1.3.9: it may narrow the policy per call or give its own config, and the one
  load would skip both. Assigning `engine.config` works as in 1.3.9: it holds
  until the file loads another `[airlock]` table, never replaces a config passed to the
  engine, and drops the cached proxies.
- Every verdict carries `policy_digest` and `input_digest`.
- `DecisionEngine.warm()` runs the startup-hook walk before serve prints "listening", so the
  first call does not pay it (24 ms of a 36 ms first call, measured 2026-12-08).
- serve and `airlock hook` install no kill-switch listener. For hook users, quarantine is
  the only way to suspend an agent
  ([why](../decisions/2026-12-11-no-kill-switch-listener-in-doors.md);
  see [sandbox and execution](sandbox-and-execution.md) for the kill switch itself).

## Hooks and host adapters

- **Thin client.** `airlock-hook` is a stdlib-only program in its own top-level package,
  `airlock_hook_client`, which never imports `agent_airlock`. Importing Airlock takes about
  a quarter of a second, against about 40 ms for a round trip to serve
  ([why](../decisions/2026-12-06-hook-client-is-stdlib-only.md)). Its `main` cannot raise:
  exit 1 is non-blocking in Claude Code and Gemini, so a bad `$AIRLOCK_HOOK_TIMEOUT` would
  have let the call run.
- **Timeouts.** The hook timeout defaults to 10 s, at most 25, inside the hosts' 30 s
  window. Since 0.18.0 it bounds the whole exchange with serve, so a server that answers a
  byte at a time is refused in time.
- **Ask and changed arguments.** Only Claude Code can ask a person and accept
  `updatedInput`. Every other host maps "ask" and a changed call to deny
  ([why](../decisions/2026-12-06-only-claude-code-gets-ask.md)).
- **Cursor** answers `{"permission": "allow"}`. Cursor's docs do not say whether `allow`
  also skips Cursor's own prompt, and an answer with no decision probably blocks, so the
  docs say so plainly ([why](../decisions/2026-12-06-cursor-hook-answers-allow.md)). No live
  Cursor session has checked it; that is a documented known limit.
- **Relative paths.** Every argument reaches the engine as the host sent it. The directory
  the host opens paths in is the call's base directory (`_base_dir`), set by the door
  around `DecisionEngine.check`, and each reader of a path (step 3, `bind_resolved_paths`,
  a policy engine's `paths`, a `WRITE_FILE` lease, the door's own readings) reads a
  relative path under it, each in the forms the one reader in `_base_dir` gives
  (`path_texts`, `file_uri_paths`). A door that runs apart from the agent reads under what the host
  names, else refuses: the hook routes (the payload's cwd, then `--cwd` or
  `X-Airlock-Cwd`), `/v1/check` and the AuthZEN and ACS routes (`X-Airlock-Cwd`), and the
  ContextForge, agentgateway and LiteLLM plug-ins (none: their gateways send no directory).
  A cwd that is relative or holds a control character (any of category Cc: C0, DEL, C1)
  or a `..` segment names none; serve answers 400 for such an `X-Airlock-Cwd`, for one with
  surrounding whitespace, for one sent more than once, and for one whose bytes are not
  UTF-8, so the client sees why. Serve reads the header's bytes as UTF-8 (`http.server`
  decodes them as Latin-1, which names another directory), and `airlock-hook --cwd` sends
  UTF-8. Under a
  filesystem policy a top-level relative path with none is refused before the engine. Four
  read the process's working directory instead, because it is where the tool opens the
  path: `airlock check` (one run, started by its caller where it chooses),
  `airlock run` (the MCP server it starts inherits its directory), `airlock
  permission-prompt` (started by `claude -p` in the session's directory) and the in-process
  adapters (the tool runs in that process). A path that resolves where the host opens it as
  sent is not rebound, so the host gets its arguments back; under `bind_resolved_paths` one
  that resolves elsewhere (a link, `./`, `//`, `..`, `~`) comes back rewritten
  ([why](../decisions/2026-12-21-door-arguments-as-sent-under-a-base-directory.md)).
- **The engine decides first.** The door's own readings
  (`hosts/_base._door_reading_refusal`) refuse only a call the engine admitted, so an engine
  refusal keeps its reason and reaches alerts, quarantine, the run budget, sequence history
  and the decision log. Those readings take every path among the arguments where the host
  opens it: nested, as a key or an argument's name, under every role the path check reads,
  `~` also under `cwd`, a string also trimmed of whitespace and U+FEFF, and a `file:` URI
  also as written; what they cannot read is refused (`door_path_unreadable`). A path string
  step 3 reads as written under the same `cwd` is left to step 3. A call that carries an
  argument of the name the door derives (a Codex patch's `files`) is refused
  (`door_derived_argument`). Do not move a door refusal ahead of the engine: a call the
  engine also refuses would skip its records. Only a top-level relative path with no
  usable working directory is refused first, as in 1.3.8
  ([why](../decisions/2026-12-20-door-readings-139-advisory-scope.md)).
- **Built-in tool schemas** come from a dated snapshot,
  `data/host_tool_schemas_2026_12_06.json`, with a role on each argument. Amp, OpenCode and
  Kilo have no snapshot, so every tool is pinned on first use. A refresh is a new dated file.
- **Registry.** `airlock_hook_client.HOSTS` and `refusal()`, `cli/hook._HOSTS`, and
  `hook-lint`'s `PRE_TOOL_EVENTS` and `_EXIT_2_HOSTS` must all list a new host.
- **0.18.0 hosts** read arguments through `required_object_argument`: a missing or null
  arguments field is refused. The fail-open hunt before 0.18.0 found adapters allowing a
  call with no arguments field. The 0.14.0 hosts keep `object_argument`, where None reads
  as `{}`.
- **`--self-test`** checks readiness without deciding a call. The OpenCode, Kilo and Amp
  plugins run it at load and refuse every call after a failure. In-process it also fails a
  policy file with an empty allowlist, which since 0.20.0 refuses every call
  ([why](../decisions/2026-12-12-empty-allowlist-denies-from-0-20-0.md)); a door's quick
  start policy says `allowed_tools = ["*"]`. A payload on stdin is
  answered with a refusal, so a hook command that runs it by mistake blocks.
- **Codex** reads the refusal reason from stderr, so a wrapper must send it there too.
  Codex hooks never see its hosted tools (web search). Codex runs a hook only if a person
  approved it or a managed config installed it; an agent must not write that approval
  itself, since the gate exists so an agent cannot set up auto-running code. For the live
  check on 2026-12-08 Sattyam granted a scoped permission rule.
- **Role policies.** `examples/coding-agent-policies/` (five Claude Code roles, held by
  `tests/test_coding_agent_policies.py`) works within `policy_v1` as it is: `allowed_roots`
  bounds reads and writes alike (no per-tool path rules), and a shell list in a file
  replaces its default (`redirect_deny = ["*"]` is used, `read_deny` is left unset), so
  each file's comments say what it cannot express rather than adding a field.
- **`airlock hook-lint`** checks a host's hook config fails closed, looking inside
  `bash -c` wrappers: Droid needs `onFailure: block`; Augment, Devin, Codex and Gemini need
  `|| exit 2` or the launcher. Kiro is linted only in its V3 list shape.
- **Live checks.** Claude Code (2026-12-06, a denied `Bash` exited 2, $0.12 on Haiku) and
  Codex (2026-12-08, codex-cli 0.154.0, recorded in `docs/doors/hooks.md`). No other host
  has been checked live; the Copilot CLI and Gemini CLI bundles are documented as tested
  against their contracts only
  ([why](../decisions/2026-12-12-unverified-hosts-and-e2b-are-known-limits.md)).

## Plugins and hook bundles

- `plugins/agent-airlock` is the Claude Code plugin: a `PreToolUse` hook with
  `"onFailure": "block"` and the `airlock` skill, listed in `.claude-plugin/marketplace.json`.
  Options: `serve_url`, `token_file`, `policy_file`; with none set it refuses every call and
  says why. Its manifest declares loopback hosts only, which matches the privacy statement
  that nothing leaves the machine.
- Before 0.12.1 the plugin was two JSON files that would not load (no skills, no hooks, a
  marketplace missing `name`, `owner` and `plugins`). Strict validation needs the plugin in
  a subfolder. CI's `plugin-validate` job runs `claude plugin validate --strict` on both
  Claude plugins and the marketplace at a pinned Claude Code version.
- The shared launcher `hooks/airlock-pre-tool-use.sh` passes on only exit 0 or 2 and turns
  anything else into the host's refusal. It must not `exec` the hook. Its copies are
  byte-identical (a test checks). It reads the host as its first positional argument, not
  `--host`.
- The Codex and Gemini bundle commands end in `|| exit 2`, because a launcher `sh` cannot
  start used to let the call run
  ([why](../decisions/2026-12-07-bundle-hook-commands-end-in-exit-2.md)).
- Codex, Copilot and Gemini bundles follow those hosts' published references as read on
  2026-12-06. Only the Claude bundle is checked by its host's own tool. Gemini needs the
  extension `name` to match its directory (`agent-airlock-gemini`).
- `plugins/agent-airlock-skill` is a hook-free edition for Anthropic's Claude plugin
  directory, which accepts command hooks and scripts only from Verified organizations.
  Sattyam's personal org is not Verified; appealing would not change the rule
  ([why](../decisions/2026-12-10-skill-only-edition-for-plugin-directory.md)). A test keeps
  its skill identical to the full plugin's and its manifest to directory-allowed fields.
  Its README, manifest and skill never tell Claude or the user to install another plugin,
  and never give Claude a package install command: the directory needs a person's approval
  for either. The library is named in the README as something the user adds.
  Submitted 2026-12-10 with auto-publish on
  ([why](../decisions/2026-12-10-plugin-directory-auto-publish.md)); review was pending on
  2026-12-12.
- Directory traps: it reads `main` about every 6 hours and locks the listing icon the
  first time the plugin is saved. Never point its form at a PR branch: it keeps following
  that branch, which is deleted on merge. Validate after the PR merges.

## `airlock run`

A line handler between an MCP client and a stdio server it starts, after the stdio
command guard, with `Popen(shell=False)`. Lines are parsed strictly and re-serialised, so
the server reads exactly what was checked. Batches are refused. A key that spells a member
the MCP schema defines in another case (`Name` for `name`, compared with `str.casefold()`,
as Go's `encoding/json` matches keys) is refused in both directions: in the message, its
`params` and `result`, each listed tool, each resource content and the MCP Apps `_meta.ui`
and its `csp` ([why `_meta.ui`](../decisions/2026-12-24-meta-ui-members-in-one-spelling.md)).
The rest of `_meta`, `arguments`, `structuredContent` and JSON Schemas stay open. A
`tools/call` is decided against the `inputSchema` the server listed; a tool no listing
showed is refused. Tool
definitions are pinned on first listing (`--pins tofu`). Every string of a server's
answers is masked, bar the listed tools, the listing's cursor and the handshake's
`protocolVersion` and `capabilities`; an answer it cannot read is withheld, and a client
message without an `id` goes on only when its method is a `notifications/` one. A
server's own requests and notifications other than log messages pass as sent: whether
to mask them is an open question for Sattyam.
`--container` runs the server with no network, read-only, all capabilities dropped, as
user 65534. MCP Apps rules arrived in 0.17.0. The package check before launch is
[package install checks](package-install-checks.md).

## `airlock permission-prompt`

The MCP server behind `claude -p --permission-prompt-tool`. Its contract was read off Claude
Code 2.1.316 with a probe: the answer is one text block of JSON, and an answer that also
carries `structuredContent` is refused as invalid, so the tool has no output schema.
Before 0.14.0 it decided by tool name only, so the shell-command policy never reached a
`Bash` call (found 2026-12-06). Since 0.14.0 the CLI screens the input through the engine
by default, as the Claude Code hook does: a `Write` the policy allows by name is still
refused for `/etc/passwd`. It never falls back to unchecked input. The input is copied
first, and that copy is what a person is asked about, what is screened and what is returned
(1.3.14). The server module is
`src/agent_airlock/mcp/permission_prompt.py` ([framework adapters](framework-adapters.md)).

## Gateways and standards

- Airlock ships plug-ins for existing gateways, not a gateway of its own
  ([why](../decisions/2026-12-06-no-airlock-gateway.md)).
- **Docker MCP Gateway** (`airlock hook --host docker-mcp` as the `before` interceptor): no
  output lets the call run, and a refusal is exit 0 with an `isError` result, not exit 2.
  Docker sends no working directory, hence `--cwd`; a relative `--cwd` refuses every call.
  The gateway's `http` interceptor is not used: it carries no token and lets an empty
  error body through.
- **LiteLLM** guardrail lives in `integrations/` ([framework adapters](framework-adapters.md)).
  LiteLLM silently starts without a guardrail whose constructor raises, so a misspelled
  `airlock_policy_file` meant no guardrail; it now refuses to start.
- **IBM ContextForge** (`airlock contextforge-plugin`) is stdio only
  ([why](../decisions/2026-12-06-contextforge-plugin-stdio-only.md)). A modified payload
  must keep `headers`, or cpex sets them to None.
- **agentgateway** (`airlock ext-mcp`, the `[grpc]` extra) encodes its few protobuf messages
  by hand ([why](../decisions/2026-12-06-agentgateway-protobuf-by-hand.md)). Loopback or
  Unix socket only. Set `grpc.so_reuseport` to 0, since grpcio turns it on by default.
  agentgateway prefixes merged tool names as `<target>_<tool>`, so schemas are cached
  under both names. It refuses a member spelled in another case, as `airlock run` does.
- **AuthZEN 1.0**: `decision` is true only for an unchanged allow (or a changed one the
  PEP says it applies); "ask" is false; the verdict and changed arguments ride in
  `context.airlock`.
- **OWASP ACS v0.1.0** at `POST /v1/acs`: `on_decision_failure` is `deny`, though the
  published text defaults to proceed
  ([why](../decisions/2026-12-06-acs-guardian-fails-closed.md)). ACS MODIFY cannot remove
  an argument, so a call with an invented argument is denied over ACS where in-process
  Airlock would strip it. ACS carries no schema, so the first call's shape is pinned.
  Request signatures are not verified: run it on a socket or behind serve's token.

## Clients and the door vectors

- Every client is thin and fails closed: no server, a refused token, a timeout, a non-200
  answer, or a verdict for another request comes back as deny. The 0.18.0 fail-open hunt
  found the Java, .NET and TypeScript clients accepting a verdict for another request.
- `conformance/door_vectors/v1/` is generated by `scripts/export_door_vectors.py` from the
  ToolArgSinkGuard CVE fixtures only; never hand-edit it. Every client's tests run it
  against a real `airlock serve`; the Go, Rust, Java and .NET CI jobs do so over TCP and a
  Unix socket. Other CVE fixtures replay through the Claude Code hook in-process instead.
- TypeScript: `@agent-airlock/client`, zero runtime dependencies, Node 18 or later, types
  generated from the wire schemas and byte-diffed. The scope exists because `agent-airlock`
  on npm is an unrelated package ([why](../decisions/2026-12-06-ts-client-npm-scope.md)).
  It wraps Vercel AI SDK tools and OpenAI Agents JS function tools. Its CodeQL alert for
  sending a token read from a file was dismissed as a false positive: that is its purpose.
- Java tests: only the trickle test uses the 500 ms deadline. A 5 s deadline against a
  freshly started server failed at random on JDK 17 runners.
- Versions move with the Python package, and each client publishes from its own tag.
  Publishing and the one-tag-per-push rule are in [releases](releases-and-distribution.md).

## The serve image

`deploy/serve/` builds the signed `airlock serve` image (GHCR, multi-arch, cosign keyless,
SBOM, SLSA provenance). It runs as uid 65532 and will not start without its policy and
token file. The base image is pinned by digest and requirements by hash. It lives under
`deploy/serve/` because a top-level `docker/` directory would shadow the docker SDK as a
namespace package.

## If you are changing this

- Every failure path must end in the host's refusal. Test the missing-install, crash and
  timeout paths for each host, not only the deny path. A missing hook script behaves by
  interpreter in Claude Code: `python3` exits 2 and blocks every call, `node` (1) and
  `bash` (127) let the call run.
- A new host needs every registry list, a hook-lint entry, a host snapshot or first-use
  pins, door-vector replay, and a docs row naming its gaps.
- A new CVE fixture joins the door vectors only through a `Spec` in the exporter and
  `--write` (`tests/CLAUDE.md`).
- A schema's `pattern` is read as ECMA-262 reads it without the `u` flag
  (`doors/_ecma_pattern.py`) on top of pydantic's own check, so a change there can only
  refuse more. The translation targets pydantic-core's linear-time engine; a construct it
  cannot translate exactly refuses the schema when the contract is built, strict or not,
  never dropped ([why](../decisions/2026-12-21-door-patterns-read-as-ecma-262.md)). A
  pattern of one counted repetition among single units is checked by length
  (`_uncounted`), so a long length cap builds where pydantic's own reading builds; the
  decision lists the counts that still refuse a schema. Check a
  change against Node's `RegExp` without the `u` flag (the `TestAgainstNode` differential).
  This holds for every door whose schema comes from a client. The in-process adapters on
  `ToolCallGate` set `DecisionEngine._ecma_patterns = False` and read a pattern as pydantic
  does only, as in 1.3.9: a Python tool's schema is pydantic's own, from its annotations,
  and the tool validates with pydantic's reading; an MCP server's schema such an adapter
  hands on is read the same way until 1.4.0. A pattern inside a keyword a non-strict
  contract drops is not read at all.
- A new door path that reads the policy or `engine.config` around a check runs inside the
  check's `_one_reading()`. It and `PolicyFile._current_load()` stay private in 1.3.x;
  making them public belongs in a minor release (`RELEASES.md`).
- Never add a capability claim for a host unless a test, or a dated live run, backs it
  ([claims](claims-docs-and-standards.md)).
- Ask Sattyam before adding a kill-switch listener to serve or hooks, an Airlock gateway, a
  non-loopback default for serve, or hooks in the directory edition. Each has a recorded
  decision against it.

# Module: mcp_spec

<!-- AUTO-MANAGED: module-description -->
## Purpose

Per-CVE and per-spec-revision guards for the MCP wire path — the largest subpackage in
`agent_airlock`. Most modules map to a named advisory or to clauses (SEPs) of a pinned MCP
spec revision — some to several — and name that source in the module docstring.

This is the layer that fails closed. An unregistered manifest, an unpinned spec revision
and a field shape a guard cannot read are all denials, not warnings — preserve that
direction in new branches.

<!-- END AUTO-MANAGED -->

<!-- AUTO-MANAGED: architecture -->
## Module Architecture

- **`_versions.py`** — a leaf (its only import is `from __future__ import annotations`) and
  the single source of `PROTOCOL_VERSION` and `SUPPORTED_PROTOCOL_VERSIONS`. `transport.py`
  (which enforces them on the wire), `conformance.py`, `cli/conformance.py` and the package
  `__init__` import them, so the enforced set and the public constant are the same object.
  Two places still
  spell the literals — `conformance.LEGACY_VERSION` and the `SPEC_REVISIONS` keys in
  `__init__.py`, which record provenance, not a conformance claim. Do not add a third.
- **Three guard shapes coexist**; match the neighbours a new guard will be read next to:
  1. Class triples — `*Guard` + frozen-dataclass `*Decision` + `*Verdict(str, enum.Enum)`.
     The Guard's name stem does not always match (`CodegenDelimiterInjectionGuard`).
  2. Inspection style — a `*Guard` class returning an `*Inspection` dataclass, with
     `Verdict = Literal[...]` (`config_path_guard`, `elicitation_guard`,
     `oauth_state_entropy_guard`, `transcript_ingest_guard`).
  3. Function style, no `*Guard` class — `validate_*` / `audit_*` / `check_*` /
     `enforce_*` / `verify_*` / `admit_*`. This covers `transport`, `oauth` and the
     2026-07-28 spec validators (`meta_trust`, `statelessness`, `header_integrity`,
     `elicitation_provenance`, …), which the package docstring calls guards: they are
     guards, just not triples. `tasks` holds only task-state models, `conformance` the
     case runner, `malware_advisory_feed` the offline loaders (`load_*`) and name index
     (`rescoped_name_index`), `release_age` the publish-time lookup, `install_command`
     the packages an install command names (`install_specs`, 0.10.37), and
     `installed_command` the installed distributions a command runs (`installed_owners`,
     0.19.3), that feed `OIDCPublishWindowGuard`. Four modules fit none of the three: `LANUnauthRCEGuard` and
     `StdioMetaGuard` return frozen-dataclass verdicts (`Verdict`, `MetaVerdict`) with no
     `*Decision`, `PRMetadataGuard.sanitize()` returns a `SanitizedField`, and
     `manifest_only_mode` is a registry plus `launch_from_manifest`.
- **Sibling imports** exist and must stay acyclic — e.g. `transport` / `tasks` → `oauth`,
  `tasks_admission_guard` → `tasks_lifecycle_guard` → `step_up_scope_guard`
  (`grep -n '^from \.[a-z_]' src/agent_airlock/mcp_spec/*.py` lists them all).
- **`conformance.py`** is the single source of the conformance cases that
  `cli/conformance.py` and `benchmarks/mcp_conformance/run.py` both run.

**Exports.** `__init__.py`'s `__all__` is the protocol surface only — the `_versions`
constants, `SPEC_REVISIONS`, and the OAuth/task/transport helpers. Import a guard from its
own module (`from agent_airlock.mcp_spec.stdio_guard import validate_stdio_command`) or from
the package root, whose `agent_airlock.__all__` re-exports many `*Guard` classes.

**Presets live one level up.** A guard's preset factory — usually `*_defaults()`, not
always — is in `../policy_presets.py` and `@preset`-registered; an unregistered factory
never appears in `list_active()`. Not every guard has one: `reasoning_replay_guard`,
`session_guard`, `transcript_ingest_guard` and the `transport` validators ship without a
preset, and
`manifest_only_mode` is opted into in code (`ManifestRegistry` + `launch_from_manifest`).

<!-- END AUTO-MANAGED -->

<!-- AUTO-MANAGED: conventions -->
## Module-Specific Conventions

- **Name the primary source.** A new guard's docstring cites its `CVE-` / `GHSA-` /
  `arXiv:` / `SEP-` id where one exists, with the primary-source URL. Coverage is uneven —
  some older modules cite only a blog or bulletin URL, several SEP-based modules give the
  SEP id with no URL, and `tool_definition_pin_guard` (an OWASP ASI04 answer) gives
  neither — so do not copy an uncited neighbour.
- **Read every shape a field can take, or refuse it.** A guard that inspects `command`,
  `args` or `env` handles a string and a sequence for each (a mapping for `env`), and
  refuses any other shape, non-string items included. Skipping a shape it did not expect is
  fail-open: until v0.10.21 a list `command` walked past both spawn guards, and until
  v0.10.24 six more guards skipped shapes (`ConfigPathGuard`, `McpConfigPinSet`, both eval
  guards, `StdioCommandInjectionGuard`'s non-string argv items, the env-interpolation guard).
  v0.10.25 closed the same fail-open for a spelling, not a container (`bind_address_guard`
  accepted the `inet_aton` spellings of `0.0.0.0`), for a field never read (`StdioMetaGuard`
  ignored `env`; now a mapping or a `KEY=VALUE` list, anything else `env_unreadable`) and
  for a value left unnormalised (`ConfigPathGuard` never expanded a leading `~`; now
  `unresolvable_home` / `home_dir_escape`), plus boundary gaps in the eval sink regex, the
  stdio metachar set (`DEFAULT_SHELL_METACHARS`), the banned-codepoint set, the
  dangerous-env set and wrapper option parsing
  (`tests/test_redteam_wave2_findings_0_10_25.py`,
  `tests/test_redteam_wave3_findings_0_10_25.py`). The OX preset's deny regexes, the
  `-cCODE` widening included, live in `../policy_presets.py`, not here. One refusal shipped
  opt-in, `enforce_argv_array(reject_option_values=True)`, because an operator-fixed argv
  legitimately carries flags. v0.10.26 closed the skips the rule still allowed: a
  non-string argv slot in `enforce_argv_array` (`ArgvNonStringSlotError`), a non-mapping
  config in `McpSubprocessArgInjectionGuard` (`DENY_UNINSPECTABLE`), and the top-level
  shapes on which `StdioMetaGuard`, `StdioCommandInjectionGuard`, `ConfigPathGuard`,
  `LoopbackSessionSpawnGuard` and `McpConfigPinSet` raised a bare `TypeError` /
  `AttributeError` / `ValueError` instead of their own refusal
  (`tests/test_guard_shapes_fail_closed_0_10_26.py`): a crash is not a verdict.
  A guard that walks nested values reads a model, dataclass or named tuple by its fields
  (`_arg_walk.object_fields`, `ReadOnlySQLGuard` and `FilterEvalRCEGuard` since 0.10.36) and
  refuses input deeper than 32 levels or containing itself, as `DENY_UNINSPECTABLE` where it has a verdict enum
  (`tests/test_spawn_guards_fail_closed_0_10_21.py`,
  `tests/test_guard_shapes_fail_closed_0_10_24.py`). v0.10.27 applied the rule to
  `oauth.validate_access_token_audience`, which `@Airlock` now calls (step 0.6 in
  `core.py`): a list `aud` holding a non-string is refused whole instead of read past, and
  a string `aud` that is not a URI is a `TokenAudienceError`, not an escaping
  `ResourceURIError`. The comparison also reads a root `/` as no path and, since 0.10.28, a
  scheme's default port as no port (RFC 3986 §6.2.3); `canonicalize_resource_uri` itself
  keeps both, keeps IPv6 brackets and an explicit `:0`, and raises `ResourceURIError`, never
  a bare `ValueError`. v0.10.28 closed what a full audit still found reading past a shape or
  crashing: a body key shadowing a routing header (`header_integrity`), a decoy `_meta`
  (`meta_trust`), the bridge SSRF check (now `SSRFEgressGuard`'s decision), elicitation
  text outside four fields or past a truncation cut (`ElicitationClass.UNINSPECTABLE`),
  sampling's `systemPrompt` and non-int `maxTokens`, plain-text and list or bytes OAuth
  `state`, `handle_trust` and repeated-`iss` shapes, codegen delimiters, the zero-click
  config diff (`MCPConfigUnreadable`, and every security-relevant entry field), bytes env
  keys, `$dynamicRef` / `$recursiveRef`, OIDC publish-window spellings, origin / WebSocket /
  transcript / PR-metadata / content-type shapes, attested-admission claims, duplicate
  transport headers and tool-definition pins (`DENY_UNINSPECTABLE`); the 0.10.24 eval
  guards and the env-interpolation guard now decode bytes strictly
  (`tests/test_mcp_spec_guards_0_10_28.py`, `tests/test_guard_shapes_fail_closed_0_10_28.py`,
  `tests/test_audit_followups_0_10_28.py`). An independent review of those fixes then
  closed what they still read past (`tests/test_review_guards_0_10_28.py`): every segment
  of a JWT-shaped OAuth `state`, and RFC 6749's state syntax (printable ASCII), which
  refuses look-alike text; every Origin in `WebSocketOriginGuard.wrap_handler`; the values
  of code-loading env variables (`subprocess_arg_guard._DEFAULT_DANGEROUS_ENV_VARS`) in the
  config diff and the spawn pin, never logged; httpx's `get_list` for a repeated `iss`;
  strict bytes and control characters in elicitation text; and OIDC tarball URLs given as
  `package`, `npm:` versions and dot-segment URL spellings. `McpSubprocessArgInjectionGuard` is
  not a walker: it reads `command` / `argv[0]` and env names only, so nested `args` never
  changes its verdict.
- **Discovery URLs are screened when parsed.** `AuthorizationServerMetadata` (`issuer`,
  the authorization, token and registration endpoints) and
  `ProtectedResourceMetadata.authorization_servers` refuse a URL holding a
  `safe_types._URL_MUST_BE_ENCODED` character or `_SHELL_SUBSTITUTION` (imported, never
  copied), and any scheme but https, plain http only on `localhost` or a loopback address
  (no DNS lookup): CVE-2026-119025's `open` ran such an `authorization_endpoint` through
  PowerShell. Both models set `hide_input_in_errors`, so the error text names the field and
  the character's class, never the URL; `errors()` still carries the input. Extra fields
  (`extra="allow"`) are not screened. Neither constructor binds a document to a URL:
  `ProtectedResourceMetadata.from_discovery` checks `resource` against the server URL the client
  asked for (RFC 9728 section 3.3, CVE-2026-123272) through `_audience_key`, so it and the token
  audience check compare alike.
- **`EvalRCEGuard`'s code-object screen is not a sink** (`_CODE_OBJECT_ROUTES`, CVE-2026-123783
  class). `DEFAULT_EVAL_SINKS` stays as it is: the presets copy it, a test pins it, and its
  call-shape regex would miss an alias or an attribute. Another spelling of a listed sink goes
  in `_SINK_SPELLINGS` (`getattr`'s: `__getattribute__`, `attrgetter`, `getattr_static`),
  not in the set. The refusal is `DENY_EVAL_SINK` with
  `matched_sink="code_object"`, so the red-team `ForbiddenEffect` and any caller on that verdict
  keep refusing. A name common elsewhere is matched with its module (`tar.getmembers()`,
  `gc.collect()` pass), and every gap is bounded so a long argument stays linear. The guard
  reads the NFKC form, as Python does an identifier.
- **A fetched metadata document goes through `from_discovery`** (RFC 8414 section 3.3): the
  constructor has no URL and stays as it was, so it parses any issuer, and that value as
  `expected_issuer` defeats the `iss` check. `issuer_from_discovery_url` reads the raw string
  back, so nothing is case-folded and no default port dropped. The comparison shares
  `_normalize_issuer` with the `iss` check, which is looser than the RFC and the MCP page by
  trailing slashes; `_screen_issuer_url` refuses the outer Unicode whitespace it would also
  strip, so slashes are all it forgives. Pass the URL the client built, never `response.url`.
  `from_discovery` records that URL in the private `_discovery_url`, and
  `validate_authorization_response_iss` accepts the metadata itself as `expected_issuer` only
  when it is set: a new way to build a bound document must set it too.
- **`Mcp-Name` is compared decoded, and `Mcp-Method` raw** (`_decode_name_header`). A plain
  value shaped like `=?base64?...?=` is read as encoded, since a client must encode one. The
  check runs on any request carrying the header, not only name-bearing methods. `b64decode` on
  a non-ASCII `str` raises plain `ValueError`, not `binascii.Error` (python-sdk #3817), so catch
  `ValueError`. `Mcp-Param-*` headers are checked only on a `tools/call` whose caller passes the
  tool's `inputSchema` (`input_schema=`, 0.10.33): the schema's `x-mcp-header` annotations say which
  arguments are mirrored, an annotation the spec makes invalid refuses the request, and an
  unrecognised `Mcp-Param-*` header is ignored. The audit event names the header, never its value.
- **Attested admission binds the clearance to the pinned key** (0.11.0). The key's type
  chooses the check (Ed25519, RSA-PSS, ML-DSA-44/65/87) and the JWS header `alg` must name it
  (`_check_alg`); each `TrustRoot` PEM field is bound to its key type, a JWKS key is picked by
  `kid` with unknown `kty` entries skipped (`_jwks_key`), and base64url is decoded strictly, so
  one signature has one fingerprint. Every failure is a `ClearanceVerificationError`
  (`TrustRootError` for a root that cannot verify, a missing `cryptography` included), and
  `admit_server_tool` turns anything else a fetcher or verifier raises into one: a new branch
  must end in a decision, never an exception, in WARN mode too. ML-DSA is checked against NIST
  ACVP sigVer vectors in `tests/fixtures/mldsa/` (source commit and hash in the file).
- **`ReadOnlySQLGuard` tokenises per dialect and keeps the union** (`_RULES`, CVE-2026-125322
  and CVE-2026-61789). postgres nests `/* */` and reads dollar quotes and `E''` strings (`$`
  continues a name, never starts one); mysql has `#` comments, `--` as a comment only before
  whitespace or the end, backslash escapes, `"..."` as a string, and `/*!` and `/*M!` bodies as
  code; sqlite has `[name]` and backtick names. `dialect="generic"` reads the value under all
  three and refuses if ANY reading refuses: one merged ruleset fails open (`SELECT 1 # 2; DROP
  TABLE t` is one statement on MySQL, two on PostgreSQL), so keep the union. Fragment fields
  also refuse reading another table without `SELECT` (`TABLE name`, the `table_to_xml` family),
  and a fragment key anywhere on the path wins over a statement key. Each keyword or function
  list is one module-level frozenset (`_WRITE_KEYWORDS`, `_DANGEROUS_FUNCTIONS`, ...);
  INSERT, REPLACE and TRUNCATE followed by `(` are functions, not writes. Since 0.10.36
  (CVE-2026-63129) field names match after `_norm` (lower case, non-alphanumerics dropped)
  unless `match_aliases=False`: fragments also by `_FRAGMENT_SUFFIXES` and the sort names in
  `_FRAGMENT_NAMES` (CVE-2026-77367, equality), statements only by
  equality or `_STATEMENT_ALIASES` (never a suffix: `searchQuery` is plain text). Two more
  roles: identifier fields (`DEFAULT_IDENTIFIER_FIELDS`, equality only) must hold a name
  (`_name_problem`; quoted per `_name_quotes(readings)`, and a quoted body that is empty or
  holds a quote or bracket (`_NOT_IN_QUOTED_NAME`), `\`, `;`, `#`, a comment mark or a control
  character is refused whatever the dialect), and row fields
  (`DEFAULT_ROW_FIELDS`) have their mapping keys checked as names, refused by position
  (`data.keys[0]`), and their values unread but under a configured statement or fragment name
  (`data.sql`; never the alias rules, a `stateFilter` column is data). The constructor's `_role` check raises when a configured
  name would be read as another kind. Since 0.10.38 `_dangerous_hit` also refuses a `qident`
  at a table's place that `_reads_as_path` (a path character or a DuckDB file suffix), each
  part of a dotted name included: DuckDB reads an unmatched quoted name as a file. The
  docstring and docs page point at DuckDB's engine control first; two tests drive a real
  DuckDB, so CI's `test` job installs `duckdb` and runs that file in its no-skip step.
  Since 0.19.1 (the 2026-12-12 red-team seed) the alias rules also read a fragment root
  followed by `_SQL_TEXT_WORDS` (`whereSql`, `whereRaw`), the sort-direction and
  `predicate` / `criteria` names in `_FRAGMENT_NAMES`, more `_STATEMENT_ALIASES`, and a
  prefixed name ending in `sql` unless it ends in `_SQL_PRODUCT_NAMES`; `sql` alone is never an
  alias, so `statement_fields` still replaces it, and a new alias must not re-role a default
  name (the constructor raises). Text in a row field, or a `_ROW_ITEM` (an item of a list
  there; a mapping item keeps its keys checked), goes to `_inspect_row_text`: read under
  every dialect bare and after each `_ROW_TEXT_PREFIXES` quote (a server's own quoting),
  a statement check when it starts with a `_ROW_TEXT_STATEMENTS` word (every statement
  word of the four databases, so it errs wide) or puts one after `;`. On `_Unreadable` the
  tokens read so far (`_Lexer.tokens`) are checked first; only `open_quote` (a string or
  quoted name left open, `O'Brien`) is then tolerated, anything else refused. Non-UTF-8
  row bytes are decoded with `errors="replace"`. A fail-open review found each skipped
  path in turn (`TestRowTextReview0191`): never `continue` past a reading again.
  Generic names (`expression`, `queryString`, `command`, `body`) stay unread by design.
- **`CodeSandboxBridgeGuard` refuses the `Deno` namespace by default** (0.19.1): any member
  but `_DENO_READ_ONLY_MEMBERS`, a computed member, and the namespace used as a value
  (`_DenoReach`: judged from the characters around each `Deno` word; a word following it on
  the same line is prose, except TypeScript's `as` / `satisfies`). Primitives are
  `_Matcher`s (anything with `search`), so a rule that is not one regex fits the table.
  Each value is read every way `_readings` gives (NFKC, a backslash before any of the four
  line terminators joined before and after comment removal, escapes decoded by `_decoded`
  up to `_DECODE_ROUNDS`, comments removed by `_without_comments` in both regex orders and
  by `_JsReader`), and the union decides: a new reading may only add refusals. A global
  comment strip is fooled by `//` or `/*` inside a string, so `_JsReader` reads JavaScript's
  strings, templates and regex literals (twice: a `/` after `)` read as regex and as
  division; after a regex literal fails to parse, every later `/` on that line is division,
  or the read goes quadratic), `_DenoReach` also skips comments where the name sits
  (`_after_comments`, `_previous_visible`), each bounded by `_COMMENT_SPAN` and failing
  closed past it, and `_comment_lead_ins` tries every `//` on the line above a `Deno` that
  starts its line. Line ends are all four of LF, CR, U+2028 and U+2029 (`_LINE_END`): an
  LF-only pattern was a bypass. But never replace a reading or a rule, add beside it:
  0.19.1's LF-only join (`_LF_JOIN`), LF-only `//` (`_LF_LINE_COMMENT`) and LF-only
  `_DenoReach` pass (`_LINE_RULES`) stay, and lists read through CR (`_STATEMENT_END`),
  because a differential against 0.19.1 (`TestWhat0191RefusedStaysRefused`) found each
  replacement admitting what 0.19.1 refused. A `Deno` member across a gap is refused
  when code follows it (`_CODE_AFTER_MEMBER`) or it is lowercase with no word after it
  (`_MEMBER_SUFFIX_WORDS` keeps `in` / `instanceof` from reading as prose).
  `evaluate` reads the argument names, and `_scan_value` mapping keys, `object_fields`
  shapes, `UserString`, sets, views and `PurePath`, and refuses any other object; numbers,
  dates and None pass. Log a field through `_loggable` (both guards): a lone-surrogate key
  made structlog raise. Node host modules are `_NODE_HOST_MODULES`, quoted through
  `_quoted` (all three JS quote styles). Keep every pattern linear: no two `\s*` runs may
  meet (`TestLinearTime`). A bound on a list or a run (`{0,32}` modules before `js`,
  `{0,8}` `!`, `{0,200}` characters of `from pyodide import`) is a bypass one past it
  (seed 1, 0.19.2): read to the end with delimiters that cannot overlap, or with a
  scanner whose searches only move forward: `_FromPyodideImport` tries every opener (one
  inside another's list too) and reads each list to the further of its `)` (`_paren_end`
  skips a `)` in a `#` comment) and its line end, and `_PyodideReach` (`pyodide` aliased
  on an import line, handed on as a value off one) reads each line's state once. The `node -e` /
  REPL globals are refused by host member, quoted index or binding (`_NODE_GLOBAL_MEMBERS`,
  `_NODE_GLOBAL_USE`), never as bare names: `worker_threads=4` and a `child_process` loop
  variable are Python. Since 0.19.3 (seed 3 on 0.19.2) `fs`, `os`, `net`, `http` and the
  other `node -e` globals are refused by Node-only member (`_NODE_GLOBAL_HOST_MEMBERS`: never
  a member a Python object of that name has, fsspec's `fs.open` / `fs.chmod`, paramiko's
  `unlink`, httpx's `http.get`, and never an assignment target), and any global off
  `globalThis` / `global` (`_GLOBAL_OBJECT_NODE`). `_readings` adds each reading through
  `_folded`: literal pieces joined by `_LITERAL_CHAIN`, a search tried from every quote that no
  word, bracket, `/` or quote precedes (pairing quotes from the left let one stray `'` shift
  the rest of the line), then template `${...}` and f-string fields (`_F_STRING`, atomic
  groups so PEP 701 quotes stay linear), then `_PAREN_RECEIVER` drops `(fs)`'s parentheses.
  `_PyLoaderArgument` reads every argument of a Python loader or `sys.modules` in one forward
  bracket-counting pass, twice: strings and comments as single tokens, and with string
  boundaries ignored (an f-string field, `exec("...")`). `_PyLoaderHandedOn` is a forward
  token reader, not a regex: a loader in a value's place, skipping strings, comments, import
  lists, `def` parameters, keyword arguments and annotations (a regex with a receiver chain
  after `return` read `"returna." * n` in quadratic time, and refused stdlib code). The
  red-team reference (`_has_sandbox_bridge`) moves with each rule, written independently (it
  reads Python loaders with `ast`, `_python_loads_bridge`, and closes a string only with the
  quote that opened it: seeds 2 and 4 scored 55 syntax errors as bypasses before that), and
  `tests/test_adaptive_redteam_references_0_19_2.py` / `_0_19_3.py` fail when it and the
  guard disagree on any input in `TestFailOpenReviewOfSeed1` / `TestRedTeamSeed3Of20261212`.
- **`malware_advisory_feed` reads a document by its keys, never by file name**, and makes no
  network call. An OSV record is malware only when its id is `MAL-*` or it carries CWE-506: a
  reviewed GHSA in OSV form lists vulnerable, not malicious, versions, so it is skipped. A
  whole package (`blocked_packages` in `OIDCPublishWindowGuard`) has no version to narrow
  it, so it is matched in the ecosystem the argument's syntax names (`_spec_kinds`), while
  pairs keep matching in either ecosystem as before. Since 0.10.36 `rescoped_name_index`
  maps each scoped npm MCP basename not in `_GENERIC_MCP_BASENAMES` (`mcp`, `mcp-server`, ...)
  to a listed full name (GHSA-m5xq-h2p4-962g), and the guard's `rescoped_names` refuses that
  basename under another scope only after the pair and whole-package lookups miss, never for a
  listed name or one on `rescope_allow`. A `version` can name another package, so every
  list reads `_version_targets` (an `npm:` alias, with or without a version) and a registry
  tarball URL there. Tests pin a snapshot by monkeypatching
  `_newest_snapshot_name` and calling `load_malware_blast_snapshot.cache_clear()` before and
  after (`snapshot_2026_11_14` in `tests/mcp_spec/test_oidc_publish_window_guard.py`, and
  `SNAPSHOT` in `test_release_age.py`): a pinned file stays in `data/`.
- **`OIDCPublishWindowGuard` reads `command`, `cmd` and `argv` since 0.10.37**
  (GHSA-pm3r-rxg9-cj5j): split with `shell_command_policy._innermost_argvs` (a lazy import:
  that module imports `mcp_spec.subprocess_arg_guard`), each leaf through
  `install_command.install_specs`, each spec through `_judge_spec`, the `package` path, with
  the installer's registry forced as `kinds`, so `installs_from` never skips an install. An
  `_Unanalyzable` line or an `InstallSpec.uninspectable` is `DENY_UNINSPECTABLE`. A new
  installer is a `_READERS` entry plus a `_Syntax`; an unknown option is read as a flag.
  A `command` beside an `args` list is `[command, *args]` when `_BARE_PROGRAM_RE` takes it,
  and (1.3.10) both a line and that argv otherwise (a Windows path, a space). What names a
  Python is `install_command._python_name` with `_launcher_words` (the `py` launcher's
  picking word), read by the shell walk and `installed_command` alike.
- **`release_age.py` makes HTTPS requests only through `registry_release_time_lookup()`**
  (GHSA-h82f-cjm4-g22r), which a caller builds, or the preset does by default since 0.10.37
  (`min_release_age_hours=None` stops it; a guard given `installs_from` with no
  `min_release_age` logs `oidc_publish_window_release_age_off` once per process, a module
  flag a test resets; since 0.21.0 one whose `malware_snapshot_as_of` is over 30 days before
  today logs `oidc_publish_window_malware_snapshot_stale` once when it has no
  `malware_lookup` or the lookup could not answer: `_snapshot_stale_warned`, and `_utc_now`,
  the only clock it reads (never the guard's `clock`, whose next answer the release-age
  check must get), which `tests/conftest.py` pins to the newest snapshot's date and resets
  per test). The other network paths here are
  `attested_admission._default_fetcher` (`urlopen`, when the config sets no `fetcher`) and DNS
  lookups: `supply_chain`'s own, and those `SSRFEgressGuard` makes for it and
  `schema_ref_guard`, and (0.19.0) `malware_lookup.osv_malware_lookup()`, a `POST` to
  `api.osv.dev/v1/query` that the preset builds whenever it builds the registry lookup. The
  guard's `min_release_age` check runs after every list (pairs, whole packages, rescoped
  names, tarball URLs; `_AgeQuery`s are collected and answered last) and
  judges every version a call carries, the embedded one and each of `version`. It never looks
  up a git, path or non-registry URL written in `package` (`_is_registry_spec`); one in
  `version` is judged by the named package's default version, as any spec with no exact version
  is. None from a lookup means the registry does not have it, and any exception that it could
  not be read (the shipped one raises `ReleaseTimeUnavailableError`). A bare name asks both
  registries unless `installs_from` names one: a young answer refuses, and with none young,
  no answer at all or one that could not be read is an unknown age (`unknown_release_age`,
  `deny` by default). Only exact-version answers are cached: a cached `latest` would go stale.
  Tests pass a stub `opener`; `urlopen` carries `# nosec B310` because only the two fixed
  registry bases reach it. Every opener's body is held to `_MAX_BODY_BYTES` (128 MiB since
  1.1.0: vite's packument was 39 MB) in `RegistryLookup._read`, and an answer over it is
  `ReleaseTimeUnavailableError` with reason `DOCUMENT_TOO_LARGE`; the guard carries a
  lookup's reason into the unknown-age detail and the notes (`_unread_reason`, cut to
  `_REASON_CHARS`). `RegistryLookup.newest_before` (the version a `deny_release_too_new` refusal of
  `airlock run` names to pin, `cli/run.py` `_too_new_hint`) asks once more after the refusal,
  for at most `_HINT_SECONDS` in a daemon thread, and only for the refusal `airlock run`
  prints; it reads the guard's clock once more, after the check. It is advice no check reads,
  never raises, is asked only of a `RegistryLookup`, names only a version
  `_SHOWN_VERSION` spells (for npm only `_NPM_PLAIN_VERSION`, `MAJOR.MINOR.PATCH`), and
  names nothing for an npm package whose `latest` is missing, unreadable or not a listed
  version (the ceiling). Its thread runs in the caller's `contextvars` context, and it is
  not asked under an airgap (`network._get_current_policy()`): past the wait the request
  would outlive the caller's airgap. A `KeyboardInterrupt` during the join drops only the
  suggestion. `cli/run.py` `_printable` (`_log.escaped_for_terminal`) escapes every refusal
  at the place it is made and every other line `fail` prints whole; only a package
  refusal's own line breaks start lines. The doors' structlog config
  (`doors/wire._console_processors`) escapes every key and every value as the renderer
  writes it (`str()` for the event and logger names, `repr()` for a value that is no
  string) before `ConsoleRenderer`, and indents each traceback line, so a guard's warning
  about a packument's text cannot reach the terminal raw.
- **The malware lookup runs between the lists and the age check** (0.19.0, MAL-2026-21078).
  `evaluate` collects `_AgeQuery`s, then `_malware_decision` judges the version each resolves
  to (an unpinned spec through `RegistryLookup.release()`, the same `_Answers` entry the age
  check reads, so one registry request serves both): the blast list's pairs first, then
  `malware_lookup`. A hit is `DENY_KNOWN_MALICIOUS_VERSION`; an unknown status is a note
  under `unknown_malware_status="allow"` and `DENY_MALWARE_STATUS_UNKNOWN` under `"deny"`,
  reported only after every query was asked. A range or dist-tag (`_AgeQuery.inexact`, set by
  `_age_query` for an npm version that is not exact, `latest`, `*` or empty, and a PyPI
  specifier that is not an exact pin) has the default version checked and its own status
  recorded unknown; a package no registry asked lists is unknown too (`missing` in
  `_resolved_version`). `GuardResult.note` carries an admitting decision's `notes`
  (`guards._decision_result`), and step 2.78 merges it into `guard_note`. So a version OSV flags never reaches the age
  check (agentbootup 0.9.0, MAL-2026-21045, reads as malware with the lookup on and as too
  new with it off). `_malware_lookup`, `_unknown_malware_status` and
  `_malware_snapshot_as_of` are class attributes set on the instance only when given, so a
  guard built without them keeps its `settings_digest`; a new optional setting does the
  same. Since 0.19.3 (CVE-2026-95858) the same pass asks `advisory_lookup` about each
  resolved version after its malware answer (`_collect_advisories`), and `_advisory_decision`
  refuses (`DENY_KNOWN_VULNERABLE_VERSION`, `vulnerable_versions="deny"`) or notes
  (`"warn"`, the preset's default) the records at or above `vulnerable_min_severity` once
  every query has had its malware answer, so a malware hit anywhere wins; a record with no
  severity, and a lookup that answers None, are notes and never refuse. `osv_malware_lookup`
  registers its answer cache in `malware_lookup._ANSWERS_OF` (weak keys; the lookup stays a
  plain function, so its digest is still `"callable"`), and `osv_advisory_lookup(sharing=)`
  reads it, so the preset builds the advisory lookup only beside its own `"osv"` lookup:
  a test that patches `osv_malware_lookup` keeps both on its recorded opener. `_ask` returns
  the raw records after the malware shape check, and `_OsvAnswers` keeps only an `_Answer`
  (malware ids, `Advisory` tuple) for `ttl`; a failure is never kept, but the answer just
  fetched, failure included, is handed once to the other reader for `HANDOFF_SECONDS`, so one
  evaluate asks once even under `ttl=0` (a review of #670). The guard's
  `vulnerable_versions=None` means `"warn"` with an `advisory_lookup` and `"off"` without
  one, a setting the check would never read raises, `_readable_advisory` reads a custom
  lookup's records (an unreadable one is a note), and `fixed` reads only `SEMVER` and
  `ECOSYSTEM` ranges with a PEP 440 or semver key per ecosystem (`_version_key`). Tests:
  `tests/mcp_spec/test_vulnerable_version_0_19_3.py` and
  `tests/doors/test_run_vulnerable_version_0_19_3.py`, answered from `tests/fixtures/osv/`.
  The malware tests answer OSV from `tests/fixtures/malware/malware_lookup_2026_12_11.json`
  (recorded answers, an unrecorded query raises) through `osv_malware_lookup(opener=)`, or
  replace `malware_lookup.osv_malware_lookup` and `release_age.registry_release_time_lookup`,
  which the preset imports when called.
- **An installed command is judged by every owner** (0.19.3, MAL-2026-21771: the payload ran
  on `zotero-mcp serve`, not at install). `installed_command.installed_owners` reads files only
  (first line or pip's `.exe` launcher, `RECORD` / `installed-files.txt`, `METADATA`,
  `package.json`; bounded by `MAX_FILE_LISTS` and `MAX_FILE_BYTES`, each list read once). It
  walks `env` / `sudo` / `doas` / `timeout` / `nice` / `nohup` / `setsid` / `stdbuf` itself
  with option tables, carrying the `PATH`, `PYTHONPATH`, `HOME` and cwd the command sees:
  `_innermost_argvs` raises on an `env` that sets `PATH` and unwraps `python -m` dropping the
  interpreter, so it is only a second source (shells, `xargs`). Node's and `uv run`'s option
  tables come from `node --help` (22.23.1) and `uv run --help` (0.9.18); `--name=value` is
  one word whatever its name. Every claimant is returned (both names when `METADATA` and the
  folder disagree; every npm root down to the file), deduped by ecosystem, name and version.
  Anything recognised but unread (an unknown option, a dist-info with a missing or unreadable
  `RECORD`, the bound, an error) is an owner with `version=""`, never no owner; a distro
  `.egg-info` with no file list is skipped. A RECORD row matches by `(st_dev, st_ino)`, so a
  case-insensitive filesystem's other spelling matches. `judge_installed` reads the pairs and
  whole packages in that ecosystem, then `malware_lookup`; every hit is
  `DENY_KNOWN_MALICIOUS_VERSION`, `version=""` or a lookup that cannot answer goes to
  `unknown_malware_status`, and no release age is read. Tests build the trees with
  `tests/_installed_trees.py`.
- **Non-registry sources and dependencies** (0.19.0, MAL-2026-21623, MAL-2026-21564,
  MAL-2026-21130). `_source_of(text, pypi=)` is the one classifier: a URL off the npm
  registry, a git spec, scp-style `git@host:`, npm's `user/repo` shorthand (not under pip,
  where it is a directory), a network share, any other `scheme:` (`_SCHEME_RE`, two
  letters at least: one is a drive; `npm` and `catalog` are registry schemes) or a PEP 508
  direct reference. It recurses through `npm:` and `name@` at most `_SOURCE_DEPTH` hops,
  past which a spec is a source on no host: never let it raise. The host is read only where
  Python and WHATWG agree (`_url_host`: `\`, `%5c`, whitespace or a control character leave
  it "", never allowlisted) and user information and the query withheld from `shown`. Local
  paths and registry specs are None. `_judge_spec` refuses a source after the lists (step
  1e, `_source_refusal`), a non-registry tarball URL included. The dependency check reads
  `RegistryRelease.dependencies` (npm only, filled by `release_age._npm_release` from the
  packument it already fetched, None when the manifest is missing or of another shape) through
  `_Resolved`, in `_dependency_decision` after `_malware_decision` and before the age check;
  an unread manifest is judged by `_dependency_unknown` after the age check and noted on an
  age refusal (`_with_note`). A range or tag (`_AgeQuery.inexact`) is not resolved: after the
  default version, `_range_unknown` reads `RegistryRelease.listed_sources` (every listed
  release's specs holding `:/\#@`, which no registry range spells) and puts the range in
  `unread` when one is a source. `source_host_entry` is the one host check, the guard's and
  the preset's. The three settings are class attributes set on the instance only
  when given, as the malware ones are. The preset turns the dependency check on only with a
  `RegistryLookup` (`oidc_publish_window_dependency_check_off` once per process otherwise),
  since a plain lookup carries no manifest and would refuse every call under `deny`. Tests:
  `tests/mcp_spec/test_non_registry_sources_0_19_0.py`, answered from
  `tests/fixtures/malware/non_registry_packuments_2026_12_11.json`, whose embedded token is the
  fake `x-token` (keep it so: a refreshed recording replaces userinfo before it is printed).
  Since 1.2.0 (MAL-2026-21803, a platform binary in `optionalDependencies`)
  `_malware_decision` calls `_dependency_malware_hits` right after the named versions' own
  malware answers and before `_advisory_decision`, so a listed dependency wins over an
  advisory refusal, an unknown status and the age check; it runs only with a
  `malware_lookup`. Each `(name, resolved)` manifest is read once; each dependency meets the
  whole-package list whatever its spec (`_dependency_targets`), each exact pin the pair list,
  then `malware_lookup` for the first `_MAX_DEPENDENCY_MALWARE_ASKS` (64) distinct pins per
  call. `_exact_pin` reads as semver's LOOSE regex does, without running it: that regex
  backtracks (the patch digits may start a prerelease, so `1.2.34.5` is `1.2.3-4.5`; a lone
  `-` is a prerelease) and cost 2 ms per failing 256-character spec, so `_PIN_HEAD` and the
  linear `_PIN_TAIL` are tried in its order (patch with the `-` read, without, patch less one
  digit; a shorter patch reads the same as the last). `_pin_version` applies
  `_MAX_SAFE_INTEGER` and drops the build. It is held to npm's own readings by
  `tests/fixtures/malware/npm_exact_pin_readings_2026_12_14.json`: change it only against a
  fresh npm recording. `_pin_lookups` adds npm's exact reading of a spelling the guard reads
  as inexact (`00.39.8`), and `_pin_manifest` asks the registry about npm's reading of an
  exact spelling it does not list (`0.39.8+b`): both only add reads. An `npm:` alias goes through `_version_targets`, a registry tarball
  URL through `_registry_tarball` (any run of `/` and `\` after the scheme, as WHATWG reads
  a special scheme; hosts `_NPM_TARBALL_HOSTS`, which adds registry.npmjs.com: never add it
  to `_NPM_REGISTRY_HOSTS`, which decides what is a source and would turn refusals into
  allows), and a `_source_of` spec is skipped (`_SOURCE_NAME_RE` was quadratic until 1.2.0:
  two `\s*` runs met around an absent extras list). What it cannot tell
  is a `_PinStatus` (unanswered pins, pins past the cap, and, with a `RegistryLookup` only,
  unread manifests and registry errors); `_dependency_malware_said` words it (the snapshot
  clause, `_note_stale_snapshot`) and logs it, and `_dependency_malware_unknown` notes it or
  refuses under `"deny"`; a refusal for the named package's own unknown status carries the
  same text. `_ask_pins` asks the shipped OSV lookup (`shares_osv_answers`) through
  `_PIN_ASKS`, one process-wide `_PinAsks`: at most `_DEPENDENCY_MALWARE_WORKERS` daemon
  threads (a per-call `ThreadPoolExecutor` kept a one-shot `airlock check` alive at exit and
  piled threads up under a hanging OSV), one `_PinAsk` per `(id(lookup), name, version)` in
  flight that a second caller joins, each run in a `contextvars.copy_context()` taken on the
  caller's thread (the airgap is a ContextVar). Queueing and recording a key happen under one
  hold of the lock, and so do the worker's deadline check and its removal (a joiner never
  gets an ask about to be dropped). A worker catches `BaseException` per ask (a `SystemExit`
  from an opener killed all 16 for good), a failed start is not retried for
  `_START_RETRY_SECONDS`, and `os.register_at_fork` gives a forked child a fresh pool
  (`_fresh_pin_asks`). A joined ask that comes back None is asked again in the caller's own
  context (`owner`; another call's airgap must not decide this one). `shares_osv_answers`
  hashes the lookup, so an unhashable one is not pooled. Callers wait
  `_DEPENDENCY_MALWARE_SECONDS` (2.5 s; `_..._AFTER_FAILURE`, 1 s, once the lookup failed for a
  named package); when no worker can start (`_start_worker`, which tests replace, with a
  fresh `_PinAsks`), the pins are asked on the caller's thread until that deadline. The
  queue is first in, first out across calls, so one call's slow pins can hold another's past
  its deadline (an unknown status; documented, not yet fair-shared). 26
  sequential asks (esbuild) passed serve's 5 s deadline; a custom lookup is asked on the
  caller's thread with no deadline. Manifest-derived names and versions reach logs and
  details through `_loggable` (a lone surrogate made a strict UTF-8 log raise).
  `check_dependencies_for_malware` is a class attribute (True), set on the instance only
  when turned off; a guard with a malware lookup and a release lookup that is no
  `RegistryLookup` logs `oidc_publish_window_dependency_malware_check_off` once (off with no
  `release()`, partial with one of its own: a raise from it is an unread manifest, a missing
  manifest is not). Tests that record logs swap the module's whole `logger` (`_Logger`), since
  the stdlib shim's methods are read-only. Tests:
  `tests/mcp_spec/test_dependency_malware_1_2_0.py`, answered from
  `tests/fixtures/malware/dependency_malware_packuments_2026_12_14.json`.
- **The backslash-quote rule is in both stdio checks** (0.19.0, GHSA-m6qr-m48x-3xhh):
  `StdioCommandInjectionGuard` (`DENY_BACKSLASH_QUOTE`, after batch expansion) and
  `validate_stdio_command` (rule `backslash_quote`, after the metachar scan) each keep their
  own `_BACKSLASH_QUOTE` / `_BACKSLASH_END` / batch-suffix copies, since neither module
  imports the other. `windows=None` reads `sys.platform` at call time (tests monkeypatch
  it); a batch target (`.cmd`, `.bat`, `cmd`) is checked on any host, and only there is a
  trailing backslash refused. When evaluating for Windows, `_runs_through_cmd(..., windows)`
  also counts any program whose name ends in neither `.exe` nor `.com` (cross-spawn's
  `isExecutableRegExp`), so a bare `npx` meets the batch rules, `%NAME%` expansion included;
  the injection guard reads only the program word for that, never a whole shell line.
- **The metacharacter sets of the two stdio checks** (0.20.0): `StdioGuardConfig.metachars`
  holds every token of `DEFAULT_SHELL_METACHARS` (a lone `&`, `<(` and `>(` joined it) plus
  a lone `$`; the guard leaves a bare `$VAR` alone on purpose (its CVE-2026-108953 and
  CVE-2026-111451 fixtures pin it, and `ToolArgSinkGuard` shares the default set).
  `tests/mcp_spec/test_stdio_metachars_agree_0_20_0.py` holds both directions.
- **`tools/list` paging differs by SDK line.** mcp 2.x's result has `next_cursor` and no
  `nextCursor` (FastMCP 4 adds a `nextCursor` to it that warns on each read); mcp 1.x's has
  only `nextCursor`. `ClientSession.list_tools` takes `params=` (and on 1.x a deprecated
  `cursor=`), `mcp.Client.list_tools` and FastMCP's `Client.list_tools_mcp` take `cursor=`.
  `tool_definition_pin_guard._cursor_attribute` and `_ask_for_page` hold that, and a page read
  the wrong way ends the listing at page 1 with no error. CI resolves only the newest SDK
  (`TestAHostileListingOverTheRealSdk`), so check `mcp==1.30.0`, the pin's floor, in a scratch
  venv when touching them.
- **Report a field, a variable name or a digest, never an `env` value.** `audit_config_diff`
  compares the values of code-loading variables and `McpConfigPinSet` hashes them, yet a
  diff refusal says only that `env` changed (`MCPCommandMutationDetected.fields`), a pin
  refusal carries SHA-256 digests (`McpConfigPinViolation`, as do its log line and audit
  record), and a value that cannot be hashed is reported by its variable
  (`_unreadable_field`). `logged` in `tests/test_review_guards_0_10_28.py` swaps the
  module's `logger` for a recorder, and the tests search it, the exception and the audit
  file for each value: copy it for the next field that can hold a token.
- **A pin fingerprint gains a field only when the spawn sets it.** `fingerprint_mcp_server`
  always hashes `{name, command, args, env_keys}` and adds `cwd` and `code_loading_env` only
  when the spawn sets them, so the stored digest of a spawn with neither still matches
  (`_legacy_fingerprint` in `tests/test_review_guards_0_10_28.py` recomputes the old
  payload); a field hashed for every spawn would change every stored digest. The
  code-loading names are `subprocess_arg_guard._DEFAULT_DANGEROUS_ENV_VARS`, which
  `stdio_meta_guard` and `../shell_command_policy.py` (step 2.77's `NAME=` assignments) read
  too: widening it changes the digest of any spawn that sets the new name and what step 2.77
  denies, and an import from that module needs `# nosec B404` (bandit matches its name).
  `ToolDefinitionPinGuard` versions its digest instead: a new pinned field is a new
  `PIN_VERSIONS` entry and `CURRENT_PIN_VERSION`, and a stored digest keeps verifying under
  the `pin_version` it was made at.
- **A new guard also joins the red-team campaign by hand.** Add it to `BYPASS_TARGETS` and
  `build_registry` in `benchmarks/adaptive_redteam/adapters/registry.py` with a
  `known_blocked` shape its tests prove refused and a `benign_control` it admits, a row in
  `adapters_table.md`, and bump the count literals in
  `tests/test_adaptive_redteam_adapters.py`, then grep the old count repo-wide (the
  campaign's `README.md`, `adapters_table.md` and `RESULTS.md` repeat it). Nothing derives
  that list from this directory: `tests/test_adaptive_redteam_registry_parity.py` globs only
  `*guard*.py`, so it fails until such a module is registered, and a guard named otherwise
  (`header_integrity`, `meta_trust`, `supply_chain`, `handle_trust`, ...) is never checked.
- `*Decision` is a frozen `@dataclass`; `*Verdict` is `class X(str, enum.Enum)` so it
  serializes as its own string value. Two `*Verdict`s that are frozen dataclasses and the
  inspection-style `Literal[...]` aliases are exceptions, not shapes to spread.
- Logger names are `agent-airlock.mcp_spec.<module>`. Pure validators may have no logger
  (`tool_definition_pin_guard` hands back the `Decision.audit_event` property instead).
- Exceptions subclass `..exceptions.AirlockError`, except the `ValueError` subclasses in
  `oauth`, `transport` and the 2026-07-28 spec validators, and
  `openapi_drift_guard.OpenAPIDriftViolation`, which subclasses bare `Exception`.
- **Tests:** CVE-numbered guards go in `tests/cves/test_cve_<yyyy>_<n>_<slug>.py`, guards
  for an advisory with no CVE id in `tests/cves/test_<slug>.py`, other guards in
  `tests/mcp_spec/test_<module>.py`, and the 2026-07-28 validators in
  `tests/test_mcp_*_preset.py`. `config_path_guard`, `code_sandbox_bridge_guard`,
  `filter_eval_rce_guard`, `oidc_publish_window_guard` (its GHSA-only rescoped-name and
  release-age checks too) and `readonly_sql_guard`, all CVE-numbered, have no `tests/cves/`
  module: their own tests are under `tests/mcp_spec/`.
  `tests/cves/CLAUDE.md` holds the fixture and no-mock rules.
- A guard whose behaviour a unit test cannot show may also get a `scripts/smoke_*.py`
  driver, as `attested_admission` and the Flowise stdio preset have.

<!-- END AUTO-MANAGED -->

<!-- AUTO-MANAGED: dependencies -->
## Key Dependencies

**External: only `oauth.py` and `tasks.py` import a third-party package (`pydantic`) at
module level.** Importing any submodule still loads pydantic through the root package. The
other third-party uses are lazy: `attested_admission.py` imports `cryptography` inside its
verifier functions behind the `[attested]` extra and, since 0.11.0, raises a `TrustRootError`
naming the extra when it is missing, so the admission still ends in a decision (copy the lazy
import; an entry point outside a decision path raises an error naming the extra), and
`tool_definition_pin_guard._paginated_params` imports `mcp.types`, sending the wire form
`{"cursor": ...}` without it.
`bare-install`'s first import step loads this subpackage through the package root and the
preset factories `policy_presets` calls at import time (`NAME = factory()`), which misses
`attested_admission`, `conformance`, `supply_chain` and `transcript_ingest_guard`; its
`check_bare_imports.py` step (0.10.26) imports every module, so a module-level third-party
import anywhere here fails the job.

**Internal:** `.._log` and `..exceptions` in most modules, `..observability` in a few; every
other parent-package import (`..policy`, `..attest.receipt`, `..scan.schema`,
`..ssrf_egress_guard`, `..validator`, `..cost_tracking`, `..sanitizer`, `..audit`,
`..safe_types`, `.._url_paths`) is used by one or two modules, several of them function-local or
`TYPE_CHECKING`-only (`grep -n 'from \.\.' src/agent_airlock/mcp_spec/*.py` recounts them).
`oauth.py` imports `safe_types` at module level for two private constants, and `_url_paths`;
neither imports anything from this package, so that cannot become a cycle.

**Nothing here imports `..policy_presets`**, at module level or inside a function — the
`from agent_airlock.policy_presets import ..._defaults` lines in docstrings are `Usage::`
examples. The dependency runs one way (presets import guards), and `_versions.py` stays a
leaf so that never becomes a cycle. Keep both true.

Code outside this package imports from it, so a change here reaches the call path: `core.py`
step 0.6 (`oauth`), `../tool_arg_sink_guard.py` (step 2.75, `DEFAULT_SHELL_METACHARS`),
`../shell_command_policy.py` (step 2.77), `../mcp/__init__.py` (`pin_guard`) and
`../mcp/cimd.py` (`oauth.validate_redirect_uri`);
`grep -rn 'from \.*mcp_spec\.' src/agent_airlock --include='*.py' | grep -v '^src/agent_airlock/mcp_spec/'`
lists every importer.

<!-- END AUTO-MANAGED -->

<!-- MANUAL -->
## Notes

Add module-specific notes here — this section is never auto-modified.

<!-- END MANUAL -->

---
owners: [Sattyam Jain]
last_verified: 2026-12-12
---
# Output, audit and telemetry

What Airlock does after a tool runs, and what it records about every call. It masks
secrets and personal data in results, can withhold a result that breaks an output rule,
writes an audit record per call, and can add a hash-chained decision log, OpenTelemetry
spans and metrics, SIEM events and signed receipts. The step-by-step result path is step 8
in `src/agent_airlock/CLAUDE.md`; this page holds the rulings, reasons and traps.

## Defaults (release 0.19.2)

- **On:** output sanitising (`sanitize_output`, `mask_pii`, `mask_secrets`), the audit log
  at `./airlock_audit.json`, and masked audit previews whatever `sanitize_output` says.
  The audit log stays on by default
  ([why](../decisions/2026-09-27-audit-log-on-by-default.md)).
- **Off until set:** `telemetry="otel"`, `decision_log`, `output_policy`,
  `output_trust_guard`, `strip_hidden_html`, `withhold_unmaskable_output`, `known_secrets`,
  audit rotation and retention, and the India-locale types (`pii_locales=["in"]`).
- `audit_otel_enabled`, `audit_otel_endpoint` and `audit_include_args_hash` were never
  applied and were removed in 1.0.0. To export audit records over OTel, build an
  `OTelAuditExporter` yourself.

## Output masking

Masking is label- or shape-based. A bare high-entropy value with no label next to it
passes unmasked; that gap is why `known_secrets` exists.

- **Mapping keys.** `@Airlock` masks a returned dict one string at a time and never sees
  the key. So since 0.10.36 a string of 8+ characters under a key ending in a secret label
  is masked whole. A regex-only fix left `{"password": ...}` raw.
- **Secret labels:** password, passwd, pwd, secret_key, secret, token, api_key,
  access_key, private_key, client_secret, also at the end of longer names
  (`OPENAI_API_KEY`, `refreshToken`). `secret_key` joined in 0.10.37 for
  `AWS_SECRET_KEY`. Values need 8+ characters; `token_count` and `max_tokens` must not
  match.
- **Page cursors** are never masked
  ([why](../decisions/2026-11-20-page-cursors-not-masked.md)).
- **Quotes.** An unquoted secret runs past a quote unless the quote closes a string
  ([why](../decisions/2026-11-26-quote-ends-unquoted-secret-only-when-closing.md)).
  `BEARER_TOKEN` masks the whole token after "Bearer "; a JWT keeps its partial mask.
- **The PASSWORD regex** has no leading `\b` (it broke `OPENAI_API_KEY=` and
  `accessToken`), and its value class keeps `,` and `}` (excluding them missed
  `password=P@ss,word2026`).
- **argv flags, cookies and env name/value pairs** are masked
  ([why](../decisions/2026-11-28-argv-cookie-env-pair-masking.md)). Every cookie value is
  masked, harmless ones included.
- **Environment dumps** (`ENV_DUMP`) read `declare -x` / `typeset -x` lines and need at
  least three entries; `declare -a` / `-i` are not environment entries.
- **+91 mobiles** in 5-5 groups are masked by default when prefixed
  ([why](../decisions/2026-11-18-grouped-india-mobile-masking.md)).
- **Known secrets** are masked by exact value, URL-encoded or base64
  ([why](../decisions/2026-11-29-known-secrets-exact-value-masking.md)). The settings are
  on `AirlockConfig`, not `SanitizationConfig`
  ([why](../decisions/2026-11-29-known-secrets-on-airlockconfig.md)).
- **Never let a masked value escape.** `SanitizationResult.detections` is `repr=False`,
  because the repr leaked every masked original. Known-secret detections carry type and
  span only. A log line carries an argument value only through `audit.masked_for_log`.
- **A new `SensitiveDataType`** is public API: it goes in the CHANGELOG, joins the lists
  named in `src/agent_airlock/CLAUDE.md` ("A new SensitiveDataType"), and moves the count
  in `docs/distribution/listing.json` (19 types on 2026-12-12). Reuse an existing type
  where it fits.
- An object the sanitiser cannot read is returned as is and reported as not masked,
  unless `withhold_unmaskable_output` is on. `strip_hidden_html` reads inline styles only.

- **Known secrets in the audit log and log lines** (0.20.0): `@Airlock` opens
  `audit.known_secrets_scope(config)` around each call (a context variable, so threads and
  tasks do not share it), and `audit._masked` and `masked_for_log` mask the call's known
  secrets beside the default detectors, whatever `mask_secrets` says, as previews already
  ignored it ([why](../decisions/2026-12-12-known-secrets-masked-in-audit-and-logs.md)). A
  call inside another masks the outer call's values too. The result path takes its forms
  from the scope (`call_known_secrets`), so a short value still warns once per call. Until
  0.20.0 a known secret passed as an argument reached `args_preview` as given.
- Trap: a refusal's text can quote an argument (a refused path), so the audit record's
  `error` and the `airlock_blocked` log line are masked like a preview since 0.20.0. A new
  log line that quotes an argument goes through `masked_for_log`; the guards' own log lines
  were not all swept (the eval and stdio guards' `snippet` and the stdio `path` were).
- What the 2026-12-13 fail-open review of that masking settled
  ([why](../decisions/2026-12-13-known-secret-masking-review-rules.md)):
  - Trap: a deferred result (generator, async generator, returned coroutine, lazy iterator)
    runs and is audited after the call's scope closed. `_guard_deferred` captures the
    call's secrets (`current_call_secrets`) and every step, report and streamed value
    re-enters them (`reentered_known_secrets`, merged with the consumer's own).
  - The forms cover how a preview shows a value: `repr`, `ascii`, a JSON string body,
    `unicode_escape` and `repr` of its UTF-8 bytes, so a backslash, newline, tab, quote or
    non-printable character no longer hides it. A value with surrounding whitespace (a
    file-mounted secret ends in a newline) is masked bare too, when the bare value has 8
    characters or more.
  - Argument names are masked as values are: preview keys, `stripped_args`, the
    `unknown_args_stripped` and `ghost_arguments_stripped` lines. `airlock_intercept`, on
    every call, masks known secrets only (`masked_known_names`), to stay cheap.
  - Preparing the forms never raises: a value POSIX could not decode is encoded with
    `surrogateescape` (any other lone surrogate with `surrogatepass`). Until the fix it
    raised `UnicodeEncodeError` from every guarded call.
- An exception a tool raised is logged with `audit.masked_exception` (type, masked message,
  traceback without frame locals) on `logger.error`, never `logger.exception`: a host's
  renderer may print every frame's locals, the wrapper's `kwargs` included
  ([why](../decisions/2026-12-13-tool-exceptions-logged-masked.md)). The same review masked
  the airgap's `network_blocked` host (a secret as a subdomain is the DNS-exfiltration
  shape), the SSRF guard's `host`, the subprocess guard's `command`, the capability-cap
  `target`, `callback_error` and the argument path of a path or endpoint refusal.

## Checks on the result

- **Output policy** (0.17.0, AIUC-1 B009.1, B008.3, A004): structured-size limit, return
  type, and confidentiality markers. A refused result is withheld as `output_refused`
  after the tool ran. The Phase 5 review (2026-12-07) set what it must do: read pydantic
  models, dataclasses, bytes and MCP results, never raise, and check streamed values too. Policy files set it
  under `[airlock.output_policy]` (the TOML reader rejects unknown sections).
- **Tool-output trust guard:** a flagged result is enveloped, refused or halts the run.
  Its tool-poisoning cues read folded text
  ([why](../decisions/2026-11-30-tool-poisoning-cues-read-folded-text.md)). The 0.10.38
  cue fix was kept unmentioned in public until it shipped, at the reporter's request.
- `done_receipt_guard` is a helper the host calls; `@Airlock` never runs it
  (`require_done_receipt`, which nothing applied, was removed in 1.0.0).

## Audit log

- JSON Lines: a `#` header, then one `AuditRecord` per call, refused calls included. A
  honeypot answer is still `blocked: true` with `honeypot: true`.
- **Record bytes are stable.** New fields default to None and go at the end; a test pins
  the last eight (`tests/test_audit_attribution_0_12_0.py`)
  ([why](../decisions/2026-12-05-audit-records-keep-their-bytes.md)). Changing a default or
  the order changes every record's bytes and every decision hash.
- **Attribution** (0.12.0): approvals with the approver and verdict, tool origin,
  tool-definition digest, delegation chain. A new `audit_logger.log(` call site passes
  them. `guard_note` (0.18.3) carries a guard's note: a quarantine refusal shows
  `guard_denied`, rule `quarantine:quarantined`, the agent id and the time.
- **A failed write never fails the call.** `AuditLogger` logs it and carries on (an
  unwritable log stopped crashing decoration in 0.10.20). So a command that changes state
  writes its own record and refuses when it cannot
  ([why](../decisions/2026-12-11-state-changing-commands-write-own-audit-record.md)).
- **Rotation and retention** (0.17.0, AIUC-1 E015.3): `audit_max_bytes`,
  `audit_backup_count`, `audit_retention_days`. Until 0.17.0 one failed rotation stopped
  every later write; now a failure is logged once and the write goes on. One process
  should own a rotated log; across processes use logrotate.
- **Previews** are masked by the default detectors and the call's known secrets, and
  argument names in `AUDIT_REDACT_PARAMS` are redacted by substring (so `file_handle` is
  too: the safe direction). The record's `error` is masked the same way since 0.20.0.
- **Keep audit logs out of the checkout:** `AIRLOCK_AUDIT_LOG_PATH` or a temp cwd for any
  subprocess or snippet (`tests/CLAUDE.md`).

### Readers of the audit log

`airlock audit summarize` counts a period for AIUC-1 periodic review and judges nothing;
`airlock conformance export --profile aiuc-1` writes evidence by control;
`airlock access-review` reports grants against use for RBI MRM
([why](../decisions/2026-12-11-access-review-for-rbi-mrm.md)); `airlock audit export`
feeds a SIEM; the console and graph show calls. Readers must tolerate odd lines. In 0.12.1
the console showed every blocked call as `allow` and the graph looked for a `verdict` key
records never had; a crash in the shared timestamp reader also broke `summarize` until
#651 (0.18.3). A change to record keys is checked against every reader.

## Decision log

The opt-in, hash-chained `DecisionLog` adds the tamper evidence the plain audit log lacks
(an AIUC-1 gap found on 2026-12-05). It stores decision metadata and digests, never raw
arguments or results. An admitted call whose entry cannot be written is refused; the
`layer` rule is on the [call-path page](call-path.md). `airlock audit summarize` can also
verify a chain. No command signs or exports the current chain head: a MAC exists only in a
checkpoint that Python code records (`DecisionLog.checkpoint()`).

## Log files are owner-only

Every writer of an audit log or a decision log (and its `.checkpoints` file) opens it with
`opener=_owner_only.owner_only`, so a file the process creates is mode 0600, less where the
umask takes more away. A file that already exists keeps its mode: Airlock never changes it.
A file that takes another's place (rotation's new live log, the pruned log `prune()` writes,
the sequence guard's rewritten baseline) is created owner-only and given the old file's mode
and group by `_owner_only.keep_mode_and_group`, through its descriptor (`fchown`, `fchmod`),
never by path, so a link swapped in after the close is not followed. Where the group cannot
be kept (no `os.fchown`, as on Windows, or it raises), the group bits are dropped and
`owner_only_group_not_kept` names the file: they would go to whatever group the new file
got. The owner always keeps read and write on the new file (`| S_IRUSR | S_IWUSR`): the
old file may have been another account's that this one wrote through its group bits.
The audit header is written with `open(..., "x")` and `O_APPEND`
(`owner_only_append`), only into a log this process creates and after anything another
process appended between the create and the write, so a log another process created, or
appended to right after a rotation's rename, keeps every record.

These other files that hold call data are created owner-only too. The SQLite stores (effect
guard, approval ledger, quarantine, AP2 mandates, baseline, capability caps, commerce caps,
CIMD pins) call `_owner_only.create_owner_only(path)` before `sqlite3.connect`, which
resolves a link and creates an empty 0600 file when nothing is there (a name starting with
`file:` is a path: no store opens with `uri=True`); SQLite gives `-wal` and `-shm` the
database's mode. The effect, quarantine and AP2 mandate stores connect per call and call it
before every connect. The sequence guard's baseline is written through `tempfile.mkstemp`.
`airlock audit summarize` and `export`, `airlock access-review report`,
`airlock-conformance export` and `airlock attest receipt emit` write `--output` through
`write_owner_only`.

A file several accounts share is still created 0600 (an implementation choice from the
2026-12-21 review rounds, not a recorded ruling): another account's audit appends get
`EACCES` and are dropped with only `audit_log_write_failed` (the call still runs),
`airlock quarantine add` / `release` and `airlock access-review record` exit 2 and change
nothing, and a SQLite store raises when it is opened. The operator creates a shared store
or log with the mode and group wanted (`logrotate`'s `create`), and Airlock keeps it. A
file an earlier release created 0644 keeps that mode through rotation and prune; the
retention guide tells upgraders to `chmod 600` once.

## Telemetry

- `AirlockConfig(telemetry="otel")` (0.15.0) opens an `execute_tool {tool}` span per call
  with GenAI names plus `airlock.*` decision attributes, and records
  `airlock.tool.duration` (seconds), `airlock.tool.calls` and `airlock.tool.blocks`. It
  never sets a provider, never records arguments or results, and never decides a call
  ([why](../decisions/2026-12-06-telemetry-never-decides-a-call.md)).
- `telemetry.ATTRIBUTES` and `METRICS` are the contract. `docs/observability/semconv.md`,
  `deploy/dashboards/` (Grafana, Datadog) and `deploy/sentinel/` may use only those names,
  and tests hold them together. Before 0.12.1, `semconv.md` documented names no code set.
- An untraced call nested in a traced one does not write into the outer span; before the
  0.15.0 review an allowed call could show as `deny`.
- The duration histogram uses second-scale buckets (0.18.0). Before, every call under 5
  seconds landed in one bucket, so p95 meant nothing.
- `OTelAuditExporter` is the older, user-called exporter: it takes `tracer_provider=`,
  applies the policy's `trace_redaction`, and exports redacted values. Until 0.12.1 it
  sent raw values for protected fields.
- In tests, OTel global providers can be set once per process (`tests/CLAUDE.md`).

### Standard names

The OTel GenAI conventions are still "development". Airlock keeps decisions under
`airlock.*` and drafted standard names (`gen_ai.tool.call.decision` and friends) in
`docs/observability/otel-guard-decision-proposal.md`. It went upstream as a comment on
semantic-conventions-genai#239
([why](../decisions/2026-12-08-otel-proposal-on-semconv-genai-239.md)). If names are
agreed, Airlock emits both sets for one release
([why](../decisions/2026-12-07-standard-otel-names-migration.md)). Positions in the draft:
an allow that changed arguments is `modify`, not `allow`, because `allow` misleads an
auditor; shadow refusals need `enforced=false`; arguments and refusal text stay out of
attributes (personal data), and the rule id is the join key.

The agentest trace checker reads Airlock refusals as tool failures, because Airlock does
not set `gen_ai.tool.call.result`. Five candidate fixes (`gen_ai.tool.type`,
`gen_ai.agent.name`, refusal as an opt-in tool result, `gen_ai.tool.description`, masked
arguments as opt-in) are not built until the GenAI conventions settle names for guard
decisions ([why](../decisions/2026-12-12-otel-attributes-wait-for-semconv.md)).

## SIEM export

`airlock audit export --format ocsf|asim` writes OCSF API Activity and Sentinel ASIM
AgentEvent events, and exits 1 when it skips a record
([why](../decisions/2026-12-06-siem-export-ocsf-and-asim.md)). Do not write "no argument
value is ever exported": a refusal's error text can name the refused path or host, and
the docs were corrected for that in 0.15.0.

## Attest receipts

- `airlock attest` has no default key; with no key flag it exits 2
  ([why](../decisions/2026-12-05-attest-cli-has-no-default-key.md)). Never add a fallback.
- HMAC signers are symmetric: whoever can verify can sign. The ML-DSA signer lets a third
  party verify with the public key alone. The 0.17.0 keyring adds Ed25519 receipt keys, a
  JWKS with per-key validity windows, revocation, and a check that the key was valid when
  the receipt was signed.
- No CLI command signs an envelope; signing happens through `receipt emit` or the Python
  API. Nothing on the call path builds receipts. Never call them "quantum-safe" (claims
  rules: [claims page](claims-docs-and-standards.md)).

## Logs

The library leaves logging configuration to the application; structlog prints to stdout
by default. The stdlib shim escapes CR and LF in the whole line
([why](../decisions/2026-12-08-log-shim-escapes-whole-line.md)), and then every other
character `_log.escaped_for_terminal` escapes (ESC, bidirectional overrides, U+2028). The
doors configure structlog themselves (`doors/wire._console_processors`): `_escaped_fields`
escapes every key and every value as `ConsoleRenderer` would write it (`str()` for the
event and logger names, `repr()` for a value that is no string, `<TypeName>` when that
raises), since the renderer prints a string with no space, `=`, quote or line break as it
is, ESC and U+2028 included (and structlog 24 prints every string as it is). A traceback
keeps its line breaks, each line escaped and indented two spaces (`_log.indented_lines`).
A record that goes through stdlib logging (the shim's, a warning in `hook.log`) gets
`_log.TerminalFormatter`, on the file handler and on the stderr handler `logs_to_stderr`
installs. `plain_traceback` is named only where structlog has it (21.2 and later). A
processor name a door config uses must also exist on the shim's `processors` or `dev`
namespace, or a bare install breaks. `_log.py` sits outside every area's path globs, so
this page is its home.

## If you are changing this

- A new writer of an audit or decision log file, a new SQLite store or a new `--output` report
  of call data creates its file owner-only (`opener=owner_only`, `create_owner_only`,
  `write_owner_only`) and never chmods an existing file (`tests/test_owner_only_logs.py`).
  A file that replaces another gets its mode and group from `keep_mode_and_group` on the
  open descriptor, never from a chmod or chown by path.
- A new `AuditRecord` field: None by default, appended last, the order test updated,
  mirrored in decision details, passed at every `audit_logger.log(` site, and added to the
  SIEM mapper and its docs pages if it should reach a SIEM.
- A new span attribute or metric: add it to `ATTRIBUTES` / `METRICS` and `semconv.md`.
  Dashboards and Sentinel rules may then use it.
- A masking change: test it on JSON text, on MCP list pagination and on argv lines. False
  positives break real tools (page cursors), false negatives leak.
- Needs Sattyam: the five OTel attribute candidates; switching to standard OTel names;
  known secrets in audit previews; moving or disabling the default audit log (never in a
  patch release).
- Alert rules (`alerts.py`) are on the [policies page](policies-and-presets.md); the
  doors that write audit records are on the [doors page](doors.md).

---
owners: [Sattyam Jain]
last_verified: 2026-12-12
---
# Argument value gates

These gates read what is inside a tool call's arguments: shell commands, strings headed
for a shell or an installer, function names a tool dispatches on, secrets, URLs,
filesystem paths, and the actions of computer-use, memory, egress and payment tools. The
network airgap and the DNS pin then hold a running tool to what was checked. Each gate is
off until a policy turns it on.

The mechanics are steps 2.75 to 2.78, 3, 5 and 7 in `src/agent_airlock/CLAUDE.md`, and the
guides `docs/guide/shell-commands.md`, `shell-and-installer-arguments.md`,
`dispatch-arguments.md`, `argument-secrets.md` and `agent-actions.md`. How arguments are
walked, and argument roles, are on [call path](call-path.md). The read-only SQL guard and
the filter-eval guard live in `mcp_spec/` ([MCP spec guards](mcp-spec-and-cve-guards.md)).
Install commands and package specs are [package install checks](package-install-checks.md).

## Rules every value gate follows

- Every argument is read, positional and nested ones included
  ([why](../decisions/2026-10-10-value-gates-read-every-argument.md)).
- Unreadable input is refused, never skipped: too deep, holding itself, or a shape the gate
  cannot read ([why](../decisions/2026-10-02-guards-read-every-shape-or-refuse.md)). The
  Phase 5 guards failed this at review and were fixed before 0.17.0 shipped: AP2 allowed any
  payment under a mandate it could not read, and computer use passed key sequences,
  `Super_L` key names and unreadable coordinates.
- A refusal tells the model the argument and the kind of problem, never the whole value and
  never the deny rule ([why](../decisions/2026-10-17-refusals-show-only-the-positive-space.md)).
  `ToolArgSinkGuard` also names the offending token
  ([why](../decisions/2026-10-29-tool-arg-sink-refusal-names-the-token.md)). The shell
  policy's matching rule goes to the log only.
- What a gate cannot follow, it asks about or denies. It never guesses an allow.
- Over-refusal on ordinary coding-agent work is a bug too: grepping Markdown for a backtick
  must not be refused as substitution.
- A shared list has one home: metadata addresses in `safe_types._CANONICAL_METADATA_IPS`,
  metadata host names in `safe_types._METADATA_HOSTNAMES`, injected-directive and
  dangerous-shell text in `_risky_text.py`, http(s) host reading in `_url_host.http_host`.

## Shell commands (`ShellCommandPolicy`, step 2.77)

It splits a command with its own POSIX scanner, never a shell, follows wrappers to the
commands they launch, and decides with allow, ask and deny rules. Deny and ask rules match
anywhere in the line; every innermost command must match an allow rule, or `default` decides.

- Substitution is refused only where a shell performs it; single-quoted text is text
  ([why](../decisions/2026-11-12-shell-substitution-read-as-a-shell-does.md)). Argv lists
  for programs that run their arguments as shell get the same check
  ([why](../decisions/2026-11-12-argv-lists-of-shell-running-programs.md)).
- Where a command writes is checked against `redirect_deny` and `redirect_allow` whatever
  `default` says, and `find -delete` needs an allow rule naming it
  ([why](../decisions/2026-11-14-shell-write-targets-checked.md)). The default deny list
  covers system paths, every persistence pattern and, since 0.10.41, every agent-config
  pattern, `.git/hooks/*`, `.git/config` and `.husky/*` among them.
- A shell given a script file asks or denies; an interpreter is judged as itself
  ([why](../decisions/2026-11-28-shell-script-files-ask-or-deny.md)).
- Options that name a program are followed
  ([why](../decisions/2026-11-30-shell-follows-program-naming-options.md)), and so are git
  subcommand options, sed and awk scripts, pagers, vim and tar containment
  ([why](../decisions/2026-12-02-shell-follows-git-options-and-filters.md)).
- With `git_remotes` set, git may name only the listed remotes, and the refusal comes
  before any approver ([why](../decisions/2026-12-10-coding-agent-preset-allows-only-origin.md)).
  Whatever `git_remotes` says, since 0.18.3 `export`, `declare` and `NAME+=` get the
  dangerous-assignment check (so `export GIT_SSH_COMMAND=...` is refused), and a `git
  config` write of a command key is followed like `git -c`.
- `quantum_vulnerable` is opt-in ([why](../decisions/2026-12-05-shell-quantum-check-opt-in.md)).
- An allow rule like `make *` needs at least one more word, so it does not match a bare
  `make`.

Accepted false positives and stated limits:

- `tar -I list.txt` is denied under an allow rule for tar. On macOS tar is bsdtar, where
  `-I` is a file list; the policy reads GNU tar's compress program. Safe side, kept.
- `gawk --sandbox` clears awk refusals only for gawk. macOS awk ignores the option and runs
  the program anyway.
- `command`, `builtin` and `exec` are judged as programs, not followed as wrappers. A
  wrapper not in the table is judged as itself; only deny and ask rules look past it.
- A program that writes to a path in its own arguments (`tee`, `dd of=`, `cp`, `sed -i`)
  is judged by its rules, not by `redirect_deny`. A relative target is not resolved and a
  symbolic link is not followed.
- The system paths in `redirect_deny` are Linux's. On macOS `/etc` is `/private/etc`: add
  the paths you need.
- `git_remotes` trusts whatever `origin` points to: `git -C other-repo push origin` uses
  that repository's origin.
- Keystrokes piped into a plain vim are not read.

Known misses kept as tests, not fixed
([why](../decisions/2026-12-11-portswigger-misses-published-not-fixed.md)): under the
coding-agent preset `cat` and `rg` read any file, `git log` prints the git email, and
`curl` to the cloud metadata address is only asked about, because the web-fetch check does
not read URLs inside shell commands. Sattyam approved a shell read-deny list, like
`redirect_deny`, and URL checks inside shell commands on 2026-12-12; they are planned for
0.20.1, after the reviews of the first build found more shapes to close than 0.20.0 could
wait for.

## Strings headed for a shell, installer or dispatch (`ToolArgSinkGuard`, step 2.75)

- `shell_args`, or every string argument with `screen_all_str_args` bar `free_text_args`,
  must carry no shell metacharacter. `installer_args` must hold a bare version.
- `dispatch_args` (CVE-2026-119050) read top-level arguments only, one ASCII identifier
  each, checked against an allowlist or, when it is empty, against `DEFAULT_DISPATCH_DENY`.
- `option_args` refuse a value that starts with `-`
  ([why](../decisions/2026-11-21-tool-arg-option-injection.md)). `"-- fixed typo"` in a
  message field stays allowed, because the field is not ref-shaped. `"-1"` is refused on
  purpose ([why](../decisions/2026-11-26-option-args-refuses-minus-one.md)). Naming one
  argument in both `option_args` and `free_text_args` raises.
- CVE-2026-134817 (kubectl flag injection in mcp-server-kubernetes) is covered once the
  tool's field names are listed in `option_args`.
- `TOOL_ARG_SINK_CVES` is pinned by a test to the nine October CVEs. Name a newer CVE in
  docstrings and docs, not in that tuple.

## Secrets in arguments (`ArgumentSecretGuard`, step 2.76)

- It uses the output masker's detectors (since 0.10.37), so a cookie header or `--token
  VALUE` in an argument is caught. The detectors are on
  [output, audit and telemetry](output-audit-telemetry.md).
- A string under a mapping key that names a secret is refused. Since 0.10.36 that includes
  a dict argument with a `password` key: list the argument in `free_text_args` to allow it.
- `block` refuses. `mask` masks a top-level keyword string in place and refuses what it
  cannot mask.
- The preset's default tools are the memory-write tools (`*memory*`, `remember*`, `save_*`,
  `add_memories`).

## URLs: SSRF guard and endpoint policy

- `SSRFEgressGuard` judges the resolved address, not the host string, and refuses a host
  that does not resolve. It refuses loopback, link-local, metadata, RFC 1918, CGNAT,
  multicast and IPv6 site-local
  ([CGNAT and Alibaba](../decisions/2026-11-20-ssrf-refuses-cgnat-multicast-alibaba.md),
  [site-local](../decisions/2026-11-26-site-local-refused-outside-the-signed-range-list.md)).
- Trap: Python's `ipaddress` calls 100.100.100.200 neither private, global nor reserved,
  and calls `fec0::/10` site-local but neither private nor reserved. A check built on those
  flags misses both.
- Side effect: `NetworkPolicy(block_private_ips=True)` refuses 100.64.0.0/10, the range
  Tailscale uses. A tailnet host needs `allowed_private_ips`.
- Four predicates must agree, so a new range goes into each: `network._is_private_ip`,
  `ssrf_egress_guard._blocked_reason`, `safe_types._resolved_ip_is_internal` and the LAN
  guard's `_is_lan_bound`. Never into `network.is_blocked_ipv6_range`, whose range count a
  signed CVE fixture pins.
- Only web schemes pass by default: http, https, ws and wss
  ([why](../decisions/2026-12-03-ssrf-web-schemes-and-checked-ips.md)). Sattyam had kept
  schemes out of the 2026-11-20 range work as "a separate pending item".
  `EndpointPolicy.allowed_schemes` has the same default, so an HTTPS-only requirement needs
  it set, and an auditor should see the configured value.
- An allowed decision lists `checked_ips`. The caller must connect to one of them, or wrap
  the fetch in `pinned_dns.pinned_resolution(decision)`. Resolving again after an allow
  reopens DNS rebinding.
- `pinned_resolution` covers `socket.getaddrinfo` and asyncio's `loop.getaddrinfo`. It sits
  beneath an open airgap's interceptors, so closing the airgap keeps the pin (a pin opened
  inside an airgap used to be lost for good). A client with its own DNS stack (`aiodns`, a
  proxy) is not covered: hand it `checked_ips`.
- `allow_internal_hosts` admits a listed name but still resolves it, and a name that
  resolves to a metadata address is refused. A literal IP on the list stays allowed.
- `EndpointPolicy.allowed_url_prefixes` refuses `%2f`, `%5c`, `\` and `%00` in the path,
  and a raw control character anywhere in the URL. A raw NUL once passed where `%00` was
  refused (fixed in #537).

## Filesystem paths

- Trap: call-path step 3 reads only `FilesystemPolicy.deny_patterns`, empty by default.
  `DEFAULT_PATH_DENY_PATTERNS` guards `SafePath` arguments (step 7) and nothing else.
- In `SafePath` the persistence and agent-config patterns match whatever the case. The
  older patterns stay case-sensitive, or `SYSTEM` would refuse a file named `system`.
  Trailing dots and spaces on each path component are dropped before matching.
- Each agent-config name was checked against its vendor's own docs; `~/.claude.json` and
  `~/.config/git/config` were added that way.
- The `.pth` deny is scoped to `site-packages` and `dist-packages`, so model checkpoints
  such as `resnet50.pth` stay allowed. `sitecustomize.py` and `usercustomize.py` are denied
  (CVE-2026-120338).

## The network airgap

- With a `NetworkPolicy` set, the tool runs inside a per-call airgap (step 7). It is a
  `ContextVar`: concurrent tasks keep their own, nested airgaps intersect, and tasks the tool
  creates inherit it. Threads the tool starts itself, subprocesses and raw `_socket`
  sockets are outside it.
- It checks connects, sends and lookups. A host allowlist admits only the addresses its own
  lookups of a listed host returned in that call. `block_private_ips` refuses an internal
  address at connect whatever the allowlist admitted; `allowed_private_ips` exempts.
- Until 0.10.28 only `allow_egress=False` was applied; now any `NetworkPolicy` is.
- The patch lock must stay re-entrant with no logging on its path: a garbage-collected
  stream can close inside any other code ([sandbox and execution](sandbox-and-execution.md)).

## Computer-use, memory-write, egress-volume and AP2 guards (step 2.78)

- Each is a call guard registered as an attachable preset, so a policy file turns it on
  with `[[guards]] preset = "..."` ([call guards](../decisions/2026-12-06-call-guards-bound-to-policy.md)).
  None is on by default.
- Computer use: an unknown action is refused. Key combinations match in any order, in any
  step of a sequence and under any common key name. It cannot see the screen or anything
  across actions.
- Memory writes: an override or concealment directive is refused even when quoted, because
  every later run reads a stored quote back as an instruction (a review fix). Tool names
  match whatever their case.
- Egress volume: destinations are found in nested arguments, and data in the URL counts as
  data sent. The meter is in memory per process; a one-shot door starts every call empty,
  so meter behind a long-running `airlock serve`
  ([why](../decisions/2026-12-06-one-shot-doors-refuse-stateful-policies.md)). A call
  another gate then refuses still counts, so the budget errs low.
- AP2 payments: verifying the mandate is the host's job, and the guard refuses with no
  verifier. A constraint it does not read refuses unless listed in `unchecked_constraints`.
  Spend is kept in memory or in SQLite.

## If you are changing this

- Every existing shell test stays green unchanged. If one breaks, the change is wrong, not
  the test (Sattyam's work-order rule, 2026-11-14).
- Check each option spelling against the program's man page, or `git help <subcommand>`, on
  the box before coding. If it differs from the order, follow the man page and say so in
  the PR body.
- Changing `ShellCommandPolicy.canonical()` or the default `redirect_deny` moves every
  shell policy's digest: list it as a behaviour change.
- A new address range goes into all four predicates, never into the signed CVE range list.
- A new refusal must not echo the argument's value or the deny rule.
- The shell read-deny list and URL checks (approved 2026-12-12, planned for 0.20.1) add
  refusals only; every existing shell test stays green unchanged.

# Threat model

## What is being protected

The systems a tool can reach: files, networks, databases, shells, payment and messaging
APIs, other agents. And what flows through tool calls: credentials, personal data, and the
user's intent (a call that does something the user did not ask for is a harm even when
every argument is well formed).

## Who is trusted with what

| Party | Trusted to | Not trusted to |
| --- | --- | --- |
| The model's output (tool names, arguments) | nothing | name a real tool, pass well-typed arguments, stay inside the paths, hosts and commands the policy allows, keep secrets out of arguments, follow a sane sequence |
| Content the agent reads (web pages, files, emails, tool results, MCP tool descriptions) | nothing | carry instructions, which is how an injected call reaches the model |
| The host application | set the policy, identity, context metadata and transport declarations; run Airlock in its own process | |
| The policy author | decide what is allowed | (Airlock checks the policy is well formed, freezes it on request and reports its digest; it cannot know the policy is wise) |
| The tool's code | do what its author wrote | (Airlock does not inspect a tool's behaviour; the sandbox and the airgap contain it when configured) |
| MCP servers and their tool definitions | nothing until pinned or admitted | change a definition after it was approved, collide with another server's tool name, smuggle instructions in descriptions |
| Another local user or process (doors) | nothing | read decisions or ask for them: `airlock serve` needs a token, checks `Host` and `Origin`, and on a socket checks the peer's user |

## The attacker

An attacker who controls what the agent reads (a prompt injection) and so steers which
tools it calls with which arguments. Airlock assumes the injection succeeds sometimes and
bounds what the injected call can do: the call is checked against the policy whatever the
model was told. A compromised host process, a malicious policy author, or an attacker
with the same local user as the host are out of scope: each can turn Airlock off.

## Where each layer applies

| Threat | Layer |
| --- | --- |
| Invented or mistyped arguments | ghost-argument handling (step 1), strict validation (step 7) |
| A tool the agent should not call, or should not call now or this often | the policy (step 2): allow and deny lists, roles, time windows, rate limits, escalation to a person |
| Path traversal, writes to startup files or agent configuration | filesystem policy (step 3), `SafePath` |
| SSRF, cloud metadata, private networks, DNS rebinding | endpoint policy (step 5), `SSRFEgressGuard`, the network airgap |
| Shell injection through arguments, dangerous commands | step 2.75 (shell syntax, option-shaped values, package specs), step 2.77 (shell command rules) |
| Unsafe deserialization, eval sinks, dangerous reflection | step 2.7, call guards (step 2.78) |
| Secrets and personal data in arguments or results | step 2.76, output sanitization (step 8) |
| Exfiltration through a chain of individually allowed calls | source-to-sink data flow (2.4), sequence guard (2.5) |
| Runaway agents, loops, cost amplification | run guard and loops (0.7, 2.3), amplification budget (2.8), tier budgets (step 6) |
| A replayed or duplicated side effect | at-most-once dispatch (6.5) |
| A tampered or drifted MCP tool definition | tool-definition pins, admission checks (`mcp_spec/`) |
| An approval reused for different arguments | approvals bound to the argument digest (`2:approval_binding`) |
| A coding agent's built-in tools (Bash, Write, Edit) | [doors](../doors/index.md): the same pipeline as a pre-tool-use hook |

Each guard that answers a named advisory says so in its module; the
[CVE catalog](../cves/index.md) lists them.

## What the published advisories were

Most came from one cause: Airlock read a value differently from the program that used it.
Each advisory is in one row; [SECURITY.md](https://github.com/sattyamjjain/agent-airlock/blob/main/SECURITY.md#fixed-security-issues) has the
versions.

| Class | What went wrong | Advisories (GHSA-) |
| --- | --- | --- |
| File paths | a path admitted under a spelling, link or folder that opens a refused file | [frh2-wmph-r344](https://github.com/sattyamjjain/agent-airlock/security/advisories/GHSA-frh2-wmph-r344), [52hc-jp32-qrr3](https://github.com/sattyamjjain/agent-airlock/security/advisories/GHSA-52hc-jp32-qrr3), [jc5p-5497-f733](https://github.com/sattyamjjain/agent-airlock/security/advisories/GHSA-jc5p-5497-f733), [jvmx-vq39-vhr2](https://github.com/sattyamjjain/agent-airlock/security/advisories/GHSA-jvmx-vq39-vhr2), [vq24-84hq-jwp7](https://github.com/sattyamjjain/agent-airlock/security/advisories/GHSA-vq24-84hq-jwp7), [9w3c-xvj8-536f](https://github.com/sattyamjjain/agent-airlock/security/advisories/GHSA-9w3c-xvj8-536f), [5g4p-h3qw-xg4q](https://github.com/sattyamjjain/agent-airlock/security/advisories/GHSA-5g4p-h3qw-xg4q), [5635-h6p8-q92m](https://github.com/sattyamjjain/agent-airlock/security/advisories/GHSA-5635-h6p8-q92m), [c756-mq3x-8p84](https://github.com/sattyamjjain/agent-airlock/security/advisories/GHSA-c756-mq3x-8p84), [869h-8q9c-5p6p](https://github.com/sattyamjjain/agent-airlock/security/advisories/GHSA-869h-8q9c-5p6p) |
| URL hosts | a host admitted in a spelling that connects to an internal address | [x5gw-p3qx-957x](https://github.com/sattyamjjain/agent-airlock/security/advisories/GHSA-x5gw-p3qx-957x), [w7qh-w6q2-hcr8](https://github.com/sattyamjjain/agent-airlock/security/advisories/GHSA-w7qh-w6q2-hcr8), [5rvj-qjm9-6f48](https://github.com/sattyamjjain/agent-airlock/security/advisories/GHSA-5rvj-qjm9-6f48), [22h9-6w6j-qh7f](https://github.com/sattyamjjain/agent-airlock/security/advisories/GHSA-22h9-6w6j-qh7f), [fv4r-q9g7-6mqm](https://github.com/sattyamjjain/agent-airlock/security/advisories/GHSA-fv4r-q9g7-6mqm) |
| Shell lines and commands | a line that runs a program or code the policy did not see in it | [635f-24x3-fh6p](https://github.com/sattyamjjain/agent-airlock/security/advisories/GHSA-635f-24x3-fh6p), [qv87-69p8-r994](https://github.com/sattyamjjain/agent-airlock/security/advisories/GHSA-qv87-69p8-r994), [x48x-jjjx-w2f4](https://github.com/sattyamjjain/agent-airlock/security/advisories/GHSA-x48x-jjjx-w2f4), [fr7m-g4wm-4p6g](https://github.com/sattyamjjain/agent-airlock/security/advisories/GHSA-fr7m-g4wm-4p6g), [j7cq-p57w-68f6](https://github.com/sattyamjjain/agent-airlock/security/advisories/GHSA-j7cq-p57w-68f6), [8x6r-rf73-qc7w](https://github.com/sattyamjjain/agent-airlock/security/advisories/GHSA-8x6r-rf73-qc7w), [2qg7-fg2g-94wq](https://github.com/sattyamjjain/agent-airlock/security/advisories/GHSA-2qg7-fg2g-94wq), [4fgx-7xp4-m7p9](https://github.com/sattyamjjain/agent-airlock/security/advisories/GHSA-4fgx-7xp4-m7p9), [27rw-4v7q-3q4w](https://github.com/sattyamjjain/agent-airlock/security/advisories/GHSA-27rw-4v7q-3q4w) |
| Code and SQL | a spelling or function outside what the guard listed | [8r5h-h286-w7hq](https://github.com/sattyamjjain/agent-airlock/security/advisories/GHSA-8r5h-h286-w7hq), [rqr7-c9mm-mjmq](https://github.com/sattyamjjain/agent-airlock/security/advisories/GHSA-rqr7-c9mm-mjmq), [hx2g-hwg8-gpxx](https://github.com/sattyamjjain/agent-airlock/security/advisories/GHSA-hx2g-hwg8-gpxx), [4v4f-rrh9-85cq](https://github.com/sattyamjjain/agent-airlock/security/advisories/GHSA-4v4f-rrh9-85cq), [mh2j-rp3q-r4rv](https://github.com/sattyamjjain/agent-airlock/security/advisories/GHSA-mh2j-rp3q-r4rv) |
| Messages and schemas | a protocol message or schema read differently from the server that acts on it | [37hj-ch5m-m6vv](https://github.com/sattyamjjain/agent-airlock/security/advisories/GHSA-37hj-ch5m-m6vv), [wcrf-625q-c868](https://github.com/sattyamjjain/agent-airlock/security/advisories/GHSA-wcrf-625q-c868), [fj6r-cr73-xm32](https://github.com/sattyamjjain/agent-airlock/security/advisories/GHSA-fj6r-cr73-xm32), [m28r-6rff-jjhv](https://github.com/sattyamjjain/agent-airlock/security/advisories/GHSA-m28r-6rff-jjhv), [88v3-pv59-4hg6](https://github.com/sattyamjjain/agent-airlock/security/advisories/GHSA-88v3-pv59-4hg6) |
| Identity, approvals and run state | a decision tied to the wrong caller, call or run | [67x9-7hxg-4w65](https://github.com/sattyamjjain/agent-airlock/security/advisories/GHSA-67x9-7hxg-4w65), [2h9m-gmxg-9759](https://github.com/sattyamjjain/agent-airlock/security/advisories/GHSA-2h9m-gmxg-9759), [7q6r-f979-4w86](https://github.com/sattyamjjain/agent-airlock/security/advisories/GHSA-7q6r-f979-4w86), [272x-9mhc-wcp5](https://github.com/sattyamjjain/agent-airlock/security/advisories/GHSA-272x-9mhc-wcp5), [3xf6-77h9-mf9g](https://github.com/sattyamjjain/agent-airlock/security/advisories/GHSA-3xf6-77h9-mf9g) |
| Scanners and printed text | a skill scan that passed code it did not read; untrusted text printed with its control characters | [gwgw-g5v7-j2vm](https://github.com/sattyamjjain/agent-airlock/security/advisories/GHSA-gwgw-g5v7-j2vm), [w67v-fvc3-7r75](https://github.com/sattyamjjain/agent-airlock/security/advisories/GHSA-w67v-fvc3-7r75) |

## How the project itself is built and released

The library is also a target: a change that weakens it reaches everyone who upgrades.

| Part | What could go wrong | What limits it |
| --- | --- | --- |
| AI coding sessions that write and review changes | text they read (an issue, an advisory, a CVE record, a dependency's source) steers what they do | that text is data, never instructions ([AGENTS.md](https://github.com/sattyamjjain/agent-airlock/blob/main/AGENTS.md#architecture-and-trust-boundaries)); `main` takes changes only through a pull request with the required checks |
| The CVE watcher | it copies text from NVD, which anyone can influence by filing a CVE, into public issues | its job can write issues and nothing else in the repository; a person or a session triages each issue against the primary source |
| Publishing to PyPI | a stolen upload credential | Trusted Publishing: `publish.yml` trades the workflow's own identity for a short-lived token, and each file carries an attestation |
| Publishing the clients | a leaked registry secret | crates.io (after a crate's first publish) and nuget.org use trusted publishing; npm and Maven Central read a repository secret, used only by their own publish workflow, which runs on that client's tag |
| Build tools and actions | a compromised dependency runs in CI | actions pinned by commit; lint, build, documentation and audit tools installed from hash-locked files |
| The maintainer's accounts | one person can publish | [GOVERNANCE.md](https://github.com/sattyamjjain/agent-airlock/blob/main/GOVERNANCE.md) lists who holds what; a second maintainer is wanted |

## What is not a vulnerability

Each of these is welcome as an ordinary issue, or is already documented:

- a harmless call that Airlock refuses;
- a call the configured policy allows, or a check that is off by default and was not
  turned on;
- a refusal that `enforcement="shadow"` records and lets run, which is what it is for;
- a limit the documentation states: [what Airlock does not stop](../security/limits.md) and
  the limits in each guide;
- anything that needs control of the host process, the policy file or the same local user;
- a vulnerability in an optional package that Airlock's use of it does not reach: report it
  to that package;
- behaviour of a release line that is [no longer supported](https://github.com/sattyamjjain/agent-airlock/blob/main/SECURITY.md#supported-versions)
  and does not happen on a supported one.

A check that admits what its documentation says it refuses is a vulnerability, however
unusual the input.

## Out of scope

Prompt injection itself, covert exfiltration through hosts the policy allows, misuse that
stays within the policy, memory poisoning, approval fatigue, files written now and run
later outside the call path, and the security of the model provider. [Limits](../security/limits.md)
says what each means in practice and what to pair with Airlock for it.

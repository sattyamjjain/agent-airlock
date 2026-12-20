# Frequently asked questions

## What is agent-airlock?

A Python library that checks an AI agent's tool calls where they become code: the
arguments against the tool's contract, the call against a policy, and the result before
the agent sees it. It runs in your process (`@Airlock`), in front of coding agents
([doors](doors/index.md)), and as a local decision service. Apache-2.0.

## What does installing it pull in?

`pip install agent-airlock` installs Pydantic and nothing else; a CI job holds the core to
that. Everything else is an extra you choose: `[logging]` (structlog), `[otel]`
(OpenTelemetry API), `[mcp]` (FastMCP), `[sandbox]` (E2B), framework adapters, and so on.

## Does it send data anywhere?

No telemetry, analytics or update check. It makes a network request only where a setting
you turn on needs one:

- DNS lookups of the host names an endpoint policy, `SafeURL` or the SSRF guard checks;
- registry requests (npm, PyPI) for a package's publish time, by the release-age check of
  the OIDC publish-window preset (`min_release_age_hours=None` turns it off);
- attested MCP server admission, which downloads a server's clearance, when you turn it on;
- the E2B API under `@Airlock(sandbox=True)`, and Google's Model Armor when you call it;
- OpenTelemetry exports, only through the providers your application configures.

The audit log and the decision log are local files, and their argument and result
previews are masked.

## Does it stop prompt injection?

No. It bounds what an injected call can do: whatever the model was told, the call still
has to pass the policy, the path, network and shell checks, and the secret screens.
[Limits](security/limits.md) lists what it does not cover.

## How much does it slow a call down?

The checks are in-process and mostly string and set operations; each guard you turn on
adds its own cost. On one arm64 Mac, `@Airlock()` under its defaults added 108 µs to a call
at the median, most of it the audit-log write (36 µs with the audit log and masking off),
and common gates added 9 to 168 µs more ([per-call overhead](benchmarks/overhead.md)).
For coding agents, a hook through `airlock serve` took 39 ms at the median, most of it
starting the hook process ([hooks](doors/hooks.md#latency)).

## Which Python versions?

3.11 to 3.15. A Python version is dropped at the first minor release after its end of
life ([releases and support](https://github.com/sattyamjjain/agent-airlock/blob/main/RELEASES.md)).

## How are releases supported?

The current minor line gets every fix; the previous one gets critical and high-severity
security fixes for 90 days after the next minor ships. agent-airlock follows semantic
versioning from 1.0.0: a stable name changes only in a major release, after a minor
release deprecated it (a `FutureWarning`), and a provisional one may change in a minor
release after a deprecation of at least two minor releases.

## How do I report a vulnerability, and how fast is the answer?

Privately, through GitHub's security advisories ([security policy](SECURITY.md)). A
report is acknowledged within 3 business days and triaged within 7 days, and a critical or
high-severity issue is fixed in a release within 30 days.

## Is it certified against a standard?

No. Its controls map to the OWASP Top 10s for agentic applications, MCP and LLMs, and
produce evidence for AIUC-1 requirements ([standards](compliance/aiuc-1.md)); a mapping is
not a certification, and AIUC-1 certifies a deployed agent, not a library.

## Can I try a policy before enforcing it?

Yes: `SecurityPolicy(enforcement="shadow")` records what it would refuse and lets the call
run ([shadow mode](guide/shadow-mode.md)).

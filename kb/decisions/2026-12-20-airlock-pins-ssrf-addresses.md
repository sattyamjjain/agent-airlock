# @Airlock pins a tool's lookups to what a bound SSRF guard checked

Date: 2026-12-20. Decided by: Sattyam Jain, in session ("yes" to fixing the README
Limitations line on DNS rebinding, the Q1 freeze lifted for it).

## Decision

When an `SSRFEgressGuard` is bound to a policy through `SecurityPolicy.guards`, `@Airlock`
runs the tool with its DNS lookups of every URL host the guard checked held to the
addresses it checked (`GuardResult.pins`, `pinned_dns.pinned_hosts`). Until then the guard
checked once and the tool resolved again, so a rebinding DNS server could hand it an
address no check saw unless the author wrapped the fetch in `pinned_resolution`.

## Rules that follow

- Only an enforcing binding under an enforcing policy pins: shadow records and changes no
  lookup.
- Pins only narrow. One guard that lists a name twice (a round-robin answer read twice)
  keeps every address it checked; two guards, or a guarded tool called inside another, keep
  only the addresses both checked; a name left with none fails its lookup rather than
  asking DNS.
- An allow that checked no address (`deny_on_resolution_failure=False`, an allowlisted name
  that did not resolve, a shape-read value that did not resolve) pins its host to nothing:
  the guard saw no answer, so any answer the tool gets is unchecked.
- A lookup is matched by its folded spellings, and `gethostbyname*` and a socket connected
  by name are held too: the first review round found a UTS #46 client's `xn--` name, those
  lookups and `connect(("name", port))` all reaching DNS unpinned.
- What stays outside: a sandboxed tool (it resolves elsewhere), threads the tool starts
  itself, `run_in_executor` with a plain function, subprocesses, uvloop, clients with their
  own DNS stack (`aiodns`, a proxy) and pooled connections opened earlier. These are the
  airgap's limits too. The doors and engine adapters decide without running the tool, so
  the host resolves again: no pin reaches it.

## Why

The README Limitations line said a re-resolving client can be rebound. Pinning in the call
path stops that for every tool that resolves through the standard library or asyncio's
loop, with no change to the tool.

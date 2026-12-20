# Per-call overhead

What `@Airlock` adds to one tool call, under its defaults and with each common gate on,
measured with `python -m benchmarks.overhead`. Hand-written above the runs; each run below
was written by `--write` and is never edited.

**Method.** One tool per configuration, called with the arguments a model would send, and
every call admitted (a refused call returns early and would understate the cost). Each call
is timed on its own with `time.perf_counter_ns`; the configurations run round-robin, so a
slow stretch on the host lands on all of them, after warm-up calls that take the
once-per-process startup-hook walk out of the samples. p50 and p99 are read from all rounds
pooled; the overhead column is a configuration's p50 minus the undecorated function's.
Audit logs go to a temporary directory; logging is filtered at WARNING, as a production
deployment would set it (unconfigured, structlog prints every debug and info line, and the
run would time the terminal). The door row is `DecisionEngine.check` in-process, without
`airlock serve`'s HTTP or the hook process (see [hooks](https://sattyamjjain.github.io/agent-airlock/doors/hooks/#latency) for the
end-to-end hook latency). The OpenTelemetry row uses the SDK's providers with no exporter.

**Reading it.** These are one host's numbers. The gates are mostly string and set
operations, so the order of the rows carries over between hosts better than the values do.
The filesystem row includes resolving the path on disk, so its cost follows the filesystem.
The 2026-12-06 run measured the 0.15.0 code (commit `d92e3ff3`) before its version bump,
so its header reads 0.14.0.

## Runs

<!-- OVERHEAD-RUNS: newest first; --write inserts below this line -->

### Run 2026-12-20

agent-airlock 1.3.8 · Darwin 27.3.0 on arm64, 10 logical CPUs, Python 3.12.7 (CPython) · 1-minute load average 2.1 at the start and 2.3 at the end · 10,000 timed calls per configuration (5 rounds of 2,000, after 500 warm-up calls each), logging at WARNING · `python -m benchmarks.overhead --calls 2000 --rounds 5 --warmup 500 --write`

| Configuration | Adds | p50 (µs) | p99 (µs) | Overhead at p50 (µs) |
|---|---|---:|---:|---:|
| Undecorated function | (baseline) | 0.1 | 0.2 |  |
| `@Airlock`, audit and masking off | strict validation, ghost arguments | 36.5 | 41.0 | 36.4 |
| `@Airlock`, audit log off | + output masking | 45.4 | 101.9 | 45.2 |
| `@Airlock()` defaults | + audit log (a file write per call) | 108.0 | 176.9 | 107.9 |
| Policy: allowlist and rate limit | + policy check, token bucket | 117.2 | 186.2 | 117.1 |
| Policy: agent identity required | + identity from the context | 118.4 | 405.0 | 118.2 |
| Filesystem policy | + path resolved against the roots | 276.0 | 289.3 | 275.9 |
| Endpoint policy (no DNS) | + URL parsed and checked | 169.3 | 181.6 | 169.2 |
| Secrets in arguments | + secret and PII detectors over the arguments | 128.8 | 154.9 | 128.7 |
| Shell syntax in arguments | + metacharacter screen | 130.0 | 140.7 | 129.8 |
| Shell command policy | + command parsed and matched | 256.2 | 268.6 | 256.1 |
| Door decision (`DecisionEngine.check`) | + wire request parsed, contract cached | 188.4 | 199.5 | 188.3 |
| `@Airlock()` defaults, `telemetry="otel"` | + a span and three metrics (SDK, no exporter) | 147.9 | 158.4 | 147.8 |


### Run 2026-12-06

agent-airlock 0.14.0 · Darwin 27.2.0 on arm64, 10 logical CPUs, Python 3.12.7 (CPython) · 1-minute load average 2.8 at the start and 2.5 at the end · 10,000 timed calls per configuration (5 rounds of 2,000, after 500 warm-up calls each), logging at WARNING · `python -m benchmarks.overhead --calls 2000 --rounds 5 --warmup 500 --write`

| Configuration | Adds | p50 (µs) | p99 (µs) | Overhead at p50 (µs) |
|---|---|---:|---:|---:|
| Undecorated function | (baseline) | 0.1 | 0.2 |  |
| `@Airlock`, audit and masking off | strict validation, ghost arguments | 27.4 | 33.8 | 27.3 |
| `@Airlock`, audit log off | + output masking | 36.8 | 44.0 | 36.7 |
| `@Airlock()` defaults | + audit log (a file write per call) | 93.8 | 314.8 | 93.6 |
| Policy: allowlist and rate limit | + policy check, token bucket | 101.5 | 186.2 | 101.4 |
| Policy: agent identity required | + identity from the context | 101.3 | 155.4 | 101.2 |
| Filesystem policy | + path resolved against the roots | 252.0 | 340.5 | 251.8 |
| Endpoint policy (no DNS) | + URL parsed and checked | 142.4 | 243.5 | 142.2 |
| Secrets in arguments | + secret and PII detectors over the arguments | 110.5 | 141.0 | 110.3 |
| Shell syntax in arguments | + metacharacter screen | 111.6 | 145.1 | 111.5 |
| Shell command policy | + command parsed and matched | 128.2 | 213.2 | 128.1 |
| Door decision (`DecisionEngine.check`) | + wire request parsed, contract cached | 153.2 | 284.4 | 153.1 |
| `@Airlock()` defaults, `telemetry="otel"` | + a span and three metrics (SDK, no exporter) | 133.4 | 500.3 | 133.3 |


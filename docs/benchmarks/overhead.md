# Per-call overhead

How long `@Airlock` adds to a tool call, from a real run of
`python -m benchmarks.overhead` (one host; the method is on this page). For a coding
agent's hook, which adds a process start and, through `airlock serve`, a local HTTP round
trip, see [hook latency](../doors/hooks.md#latency).

--8<-- "benchmarks/overhead/RESULTS.md"

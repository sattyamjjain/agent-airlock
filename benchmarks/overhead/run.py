"""Per-call overhead of ``@Airlock`` under its defaults and with each common gate on.

Each configuration is one tool, called with the same arguments it would receive from a
model. Every call is timed on its own with ``time.perf_counter_ns``; the configurations run
round-robin, ``--rounds`` times ``--calls`` calls each, after ``--warmup`` calls apiece (the
first guarded call in a process walks the interpreter's startup hooks, hundreds of times a
later call's cost). Samples from all rounds are pooled, and p50 and p99 are read from them.
The overhead column is a configuration's p50 minus the undecorated function's.

The audit log of every configuration that writes one goes to a temporary directory. Each
configuration's call is admitted: a refusal returns earlier and would understate the cost.
Logging is filtered at WARNING, as a production deployment would set it: the library leaves
structlog's configuration to the application, and its unconfigured default prints every
debug and info line, which would time the terminal rather than the checks.

``--write`` adds the run, dated (UTC), to ``RESULTS.md`` above the earlier runs, which
stay. Without it the table is only printed.
"""

from __future__ import annotations

import argparse
import datetime as _dt
import os
import platform
import statistics
import sys
import tempfile
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from agent_airlock import (
    Airlock,
    AirlockConfig,
    AirlockContext,
    EndpointPolicy,
    FilesystemPolicy,
    SecurityPolicy,
    ShellCommandPolicy,
    ToolArgSinkGuard,
    __version__,
)
from agent_airlock.argument_secret_guard import ArgumentSecretGuard

RESULTS = Path(__file__).with_name("RESULTS.md")
RUNS_MARKER = "<!-- OVERHEAD-RUNS: newest first; --write inserts below this line -->"


@dataclass(frozen=True)
class Case:
    """One configuration: its label, the gate it adds, and a zero-argument call."""

    label: str
    adds: str
    call: Callable[[], Any]


def _cases(workdir: Path) -> list[Case]:
    audit = workdir / "audit.jsonl"
    target = workdir / "notes.txt"
    target.write_text("x")

    def config(**kwargs: Any) -> AirlockConfig:
        return AirlockConfig(audit_log_path=audit, **kwargs)

    def lookup(city: str, limit: int = 3) -> str:
        return f"{city}:{limit}"

    def read_file(path: str) -> str:
        return path

    def fetch(url: str) -> str:
        return url

    def run_shell(command: str) -> str:
        return command

    def guarded(func: Callable[..., Any], **kwargs: Any) -> Callable[..., Any]:
        return Airlock(**kwargs)(func)

    defaults = guarded(lookup, config=config())
    no_audit = guarded(lookup, config=config(enable_audit_log=False))
    bare_minimum = guarded(lookup, config=config(enable_audit_log=False, sanitize_output=False))
    policy = guarded(
        lookup,
        config=config(),
        policy=SecurityPolicy(
            allowed_tools=["lookup"], default_deny=True, rate_limits={"*": "100000000/hour"}
        ),
    )
    identity = guarded(
        lookup, config=config(), policy=SecurityPolicy(allowed_tools=["*"], require_agent_id=True)
    )
    filesystem = guarded(
        read_file, config=config(filesystem_policy=FilesystemPolicy(allowed_roots=[workdir]))
    )
    endpoint = guarded(
        fetch,
        config=config(
            endpoint_policies={
                "fetch": EndpointPolicy(
                    allowed_endpoints=["api.example.com"], resolve_hostnames=False
                )
            }
        ),
    )
    secrets = guarded(
        lookup,
        config=config(),
        policy=SecurityPolicy(allowed_tools=["*"], argument_secret_guard=ArgumentSecretGuard()),
    )
    sink = guarded(
        run_shell,
        config=config(),
        policy=SecurityPolicy(
            allowed_tools=["*"],
            tool_arg_sink_guard=ToolArgSinkGuard(shell_args=frozenset({"command"})),
        ),
    )
    shell = guarded(
        run_shell,
        config=config(),
        policy=SecurityPolicy(
            allowed_tools=["*"], shell_command_policy=ShellCommandPolicy(allow=("git status",))
        ),
    )
    context = AirlockContext(agent_id="bench-agent")

    def with_identity() -> Any:
        with context:
            return identity(city="Pune")

    cases = [
        Case("Undecorated function", "(baseline)", lambda: lookup(city="Pune")),
        Case(
            "`@Airlock`, audit and masking off",
            "strict validation, ghost arguments",
            lambda: bare_minimum(city="Pune"),
        ),
        Case("`@Airlock`, audit log off", "+ output masking", lambda: no_audit(city="Pune")),
        Case(
            "`@Airlock()` defaults",
            "+ audit log (a file write per call)",
            lambda: defaults(city="Pune"),
        ),
        Case(
            "Policy: allowlist and rate limit",
            "+ policy check, token bucket",
            lambda: policy(city="Pune"),
        ),
        Case("Policy: agent identity required", "+ identity from the context", with_identity),
        Case(
            "Filesystem policy",
            "+ path resolved against the roots",
            lambda: filesystem(path=str(target)),
        ),
        Case("Endpoint policy (no DNS)", "+ URL parsed and checked", lambda: fetch_call(endpoint)),
        Case(
            "Secrets in arguments",
            "+ secret and PII detectors over the arguments",
            lambda: secrets(city="Pune"),
        ),
        Case(
            "Shell syntax in arguments",
            "+ metacharacter screen",
            lambda: sink(command="git status"),
        ),
        Case(
            "Shell command policy",
            "+ command parsed and matched",
            lambda: shell(command="git status"),
        ),
    ]
    engine_case = _engine_case(workdir)
    if engine_case is not None:
        cases.append(engine_case)
    telemetry_case = _telemetry_case(config, lookup)
    if telemetry_case is not None:
        cases.append(telemetry_case)
    return cases


def fetch_call(endpoint: Callable[..., Any]) -> Any:
    return endpoint(url="https://api.example.com/v1/items")


def _engine_case(workdir: Path) -> Case | None:
    """The door decision in-process: ``DecisionEngine.check`` of one wire request."""
    from agent_airlock.doors.engine import DecisionEngine

    engine = DecisionEngine(
        SecurityPolicy(allowed_tools=["*"]),
        config=AirlockConfig(audit_log_path=workdir / "door-audit.jsonl"),
        state_dir=workdir / "state",
    )
    request = {
        "schema": "airlock.check/v1",
        "tool": {
            "name": "lookup",
            "input_schema": {
                "type": "object",
                "properties": {"city": {"type": "string"}},
                "required": ["city"],
            },
        },
        "arguments": {"city": "Pune"},
    }
    return Case(
        "Door decision (`DecisionEngine.check`)",
        "+ wire request parsed, contract cached",
        lambda: engine.check(request),
    )


def _telemetry_case(
    config: Callable[..., AirlockConfig], lookup: Callable[..., Any]
) -> Case | None:
    """``telemetry="otel"`` with the SDK's providers (no exporter), when it is installed."""
    try:
        from opentelemetry import metrics, trace
        from opentelemetry.sdk.metrics import MeterProvider
        from opentelemetry.sdk.trace import TracerProvider
    except ImportError:
        return None
    trace.set_tracer_provider(TracerProvider())
    metrics.set_meter_provider(MeterProvider())
    traced = Airlock(config=config(telemetry="otel"))(lookup)
    return Case(
        '`@Airlock()` defaults, `telemetry="otel"`',
        "+ a span and three metrics (SDK, no exporter)",
        lambda: traced(city="Pune"),
    )


def _quiet_logging() -> None:
    """structlog filtered at WARNING (the stdlib shim when structlog is absent)."""
    import logging

    from agent_airlock._log import structlog

    structlog.configure(
        wrapper_class=structlog.make_filtering_bound_logger(logging.WARNING),
        cache_logger_on_first_use=False,
    )
    logging.getLogger("agent-airlock").setLevel(logging.WARNING)


def _measure(cases: list[Case], *, calls: int, rounds: int, warmup: int) -> dict[str, list[int]]:
    samples: dict[str, list[int]] = {case.label: [] for case in cases}
    for case in cases:
        for _ in range(warmup):
            case.call()
    clock = time.perf_counter_ns
    for _ in range(rounds):
        for case in cases:
            bucket = samples[case.label]
            call = case.call
            for _ in range(calls):
                start = clock()
                call()
                bucket.append(clock() - start)
    return samples


def _percentile(values: list[int], q: float) -> float:
    ordered = sorted(values)
    index = min(len(ordered) - 1, max(0, round(q * (len(ordered) - 1))))
    return float(ordered[index])


def _us(ns: float) -> str:
    return f"{ns / 1000:,.1f}"


def _table(cases: list[Case], samples: dict[str, list[int]]) -> str:
    baseline = statistics.median(samples[cases[0].label])
    lines = [
        "| Configuration | Adds | p50 (µs) | p99 (µs) | Overhead at p50 (µs) |",
        "|---|---|---:|---:|---:|",
    ]
    for case in cases:
        values = samples[case.label]
        p50 = statistics.median(values)
        overhead = "" if case is cases[0] else _us(p50 - baseline)
        lines.append(
            f"| {case.label} | {case.adds} | {_us(p50)} | {_us(_percentile(values, 0.99))} "
            f"| {overhead} |"
        )
    return "\n".join(lines)


def _host() -> str:
    return (
        f"{platform.system()} {platform.release()} on {platform.machine()}, "
        f"{os.cpu_count()} logical CPUs, Python {platform.python_version()} "
        f"({platform.python_implementation()})"
    )


def _load() -> str:
    """The 1-minute load average, or "n/a" where the platform has none."""
    try:
        return f"{os.getloadavg()[0]:.1f}"
    except (AttributeError, OSError):
        return "n/a"


def render(
    cases: list[Case],
    samples: dict[str, list[int]],
    args: argparse.Namespace,
    load: tuple[str, str],
) -> str:
    date = _dt.datetime.now(_dt.UTC).date().isoformat()
    total = len(next(iter(samples.values())))
    return (
        f"### Run {date}\n\n"
        f"agent-airlock {__version__} · {_host()} · 1-minute load average {load[0]} at the "
        f"start and {load[1]} at the end · {total:,} timed calls per configuration "
        f"({args.rounds} rounds of {args.calls:,}, after {args.warmup:,} warm-up calls each), "
        "logging at WARNING · "
        f"`python -m benchmarks.overhead --calls {args.calls} --rounds {args.rounds} "
        f"--warmup {args.warmup} --write`\n\n"
        f"{_table(cases, samples)}\n"
    )


def _write(block: str) -> None:
    text = RESULTS.read_text(encoding="utf-8")
    if RUNS_MARKER not in text:
        raise SystemExit(f"{RESULTS} has no runs marker; refusing to rewrite it")
    RESULTS.write_text(text.replace(RUNS_MARKER, f"{RUNS_MARKER}\n\n{block}", 1), encoding="utf-8")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--calls", type=int, default=2_000, help="timed calls per round")
    parser.add_argument("--rounds", type=int, default=5)
    parser.add_argument("--warmup", type=int, default=500)
    parser.add_argument("--write", action="store_true", help="add the run to RESULTS.md")
    args = parser.parse_args(argv)
    if min(args.calls, args.rounds) < 1 or args.warmup < 0:
        parser.error("--calls and --rounds must be at least 1, --warmup at least 0")
    _quiet_logging()
    with tempfile.TemporaryDirectory(prefix="airlock-overhead-") as tmp:
        cases = _cases(Path(tmp).resolve())
        for case in cases:
            result = case.call()
            refused = isinstance(result, dict) and result.get("success") is False
            if refused or getattr(result, "decision", "allow") != "allow":
                print(
                    f"{case.label} is refused, so its timing would be wrong: {result}",
                    file=sys.stderr,
                )
                return 1
        started = _load()
        samples = _measure(cases, calls=args.calls, rounds=args.rounds, warmup=args.warmup)
        block = render(cases, samples, args, (started, _load()))
    print(block)
    if args.write:
        _write(block)
        print(f"written to {RESULTS}")
    return 0

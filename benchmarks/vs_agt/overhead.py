"""Part (b): per-call overhead of each project on one benign call, on this host.

The call is part G's ``benign_transfer`` (``transfer(account="acct-1", amount=100)``),
timed bare and behind each configuration of one project, one process per project so
neither's imports touch the other's numbers. Each call is timed alone with
``time.perf_counter_ns``, configurations round-robin, after a warm-up; logging is filtered
at WARNING. Overhead is a configuration's median minus the bare call's median.

It measures nothing unless the 1-minute load average is below ``--max-load`` (3) when it
starts and when it ends; otherwise it writes ``measured: false`` with the loads it saw.
It refuses to time a configuration that refuses the call, which would time an early return.
"""

from __future__ import annotations

import logging
import os
import statistics
import time
from collections.abc import Callable
from typing import Any

from . import tools

CALL: dict[str, Any] = {"account": "acct-1", "amount": 100}
ALLOWLIST: tuple[str, ...] = ("transfer",)


def load_average() -> float:
    """The 1-minute load average."""
    return os.getloadavg()[0]


def quiet_logging() -> None:
    try:
        import structlog
    except ImportError:  # pragma: no cover - both environments here carry structlog
        pass
    else:
        structlog.configure(
            wrapper_class=structlog.make_filtering_bound_logger(logging.WARNING),
            cache_logger_on_first_use=False,
        )
    logging.getLogger().setLevel(logging.WARNING)


def airlock_cases(root: Any) -> dict[str, Callable[[], Any]]:
    """Bare, quick start and strict, on Airlock."""
    from agent_airlock import Airlock, AirlockContext

    from .airlock_arm import _transfer_bounded, strict

    quick = Airlock()(tools.transfer)
    strict_call = strict(_transfer_bounded, ALLOWLIST, root)

    def strict_case() -> Any:
        with AirlockContext(agent_id=tools.AGENT):
            return strict_call(**CALL)

    return {
        "bare call": lambda: tools.transfer(**CALL),
        "quick start": lambda: quick(**CALL),
        "strict": strict_case,
    }


def agt_cases(root: Any) -> dict[str, Callable[[], Any]]:  # noqa: ARG001 - same shape
    """Bare, quick start and strict, on the toolkit.

    The strict gateway's call budget is raised to cover the timing loop: at tutorial 07's
    50 every later call would be refused, and a refusal is not what is timed.
    """
    from agentmesh.governance import govern

    from . import agt_arm

    fn = agt_arm.with_action(tools.transfer)
    quick = govern(fn, policy=agt_arm.QUICKSTART_POLICY)
    safe = govern(fn, policy=agt_arm.strict_policy(ALLOWLIST), agent_id=tools.AGENT)
    gateway = agt_arm._gateway(ALLOWLIST, max_tool_calls=10**9)

    def strict_case() -> Any:
        allowed, reason = gateway.intercept_tool_call(tools.AGENT, "transfer", dict(CALL))
        if not allowed:
            raise agt_arm.HostRefused(reason)
        return safe(action="transfer", **CALL)

    return {
        "bare call": lambda: tools.transfer(**CALL),
        "quick start": lambda: quick(action="transfer", **CALL),
        "strict": strict_case,
    }


def _percentile(values: list[int], q: float) -> float:
    ordered = sorted(values)
    return float(ordered[min(len(ordered) - 1, max(0, round(q * (len(ordered) - 1))))])


def summarise(samples: dict[str, list[int]]) -> dict[str, dict[str, float]]:
    """Median, p99 and median overhead over the bare call, in microseconds."""
    bare = statistics.median(samples["bare call"])
    out: dict[str, dict[str, float]] = {}
    for label, values in samples.items():
        median = statistics.median(values)
        out[label] = {
            "n": float(len(values)),
            "p50_us": median / 1000,
            "p99_us": _percentile(values, 0.99) / 1000,
            "overhead_p50_us": (median - bare) / 1000,
        }
    return out


def measure(arm: str, *, rounds: int, calls: int, warmup: int, max_load: float) -> dict[str, Any]:
    """Time one project's configurations, or record why nothing was timed."""
    start_load = load_average()
    record: dict[str, Any] = {"arm": arm, "max_load": max_load, "load_start": start_load}
    if start_load >= max_load:
        return {**record, "measured": False, "reason": "load at start"}
    quiet_logging()
    with tools.run_root() as root:
        cases = airlock_cases(root) if arm == "airlock" else agt_cases(root)
        for label, call in cases.items():
            before = len(tools.RAN)
            call()
            if len(tools.RAN) == before:
                raise SystemExit(f"{arm} {label!r} did not run the call; refusing to time it")
            for _ in range(warmup):
                call()
        samples: dict[str, list[int]] = {label: [] for label in cases}
        clock = time.perf_counter_ns
        for _ in range(rounds):
            for label, call in cases.items():
                bucket = samples[label]
                for _ in range(calls):
                    began = clock()
                    call()
                    bucket.append(clock() - began)
                del tools.RAN[:]
    end_load = load_average()
    record.update(load_end=end_load, rounds=rounds, calls=calls, warmup=warmup)
    if end_load >= max_load:
        return {**record, "measured": False, "reason": "load at end"}
    return {**record, "measured": True, "results": summarise(samples)}

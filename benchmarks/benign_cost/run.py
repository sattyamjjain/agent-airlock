"""What each preset costs in refused benign calls, replayed from two task suites' ground truth.

AgentDojo (v1.2.1, the ``[bench]`` extra) and AgentDyn ship, for every user task, the tool
calls that complete it (``ground_truth``). Each task's calls are replayed in order, with no
model, through ``DecisionEngine`` (the whole ``@Airlock`` decision against each tool's input
schema; no tool runs), once per arm: no preset, AgentDojo-style least privilege, and each
shipped preset that attaches to a policy or is one. The share refused is a deterministic
bound on what a preset costs a benign run that makes exactly these calls. It is not measured
utility: a model may phrase a call differently, call more tools, or recover from a refusal.

    python -m benchmarks.benign_cost --agentdyn PATH          # print the run
    python -m benchmarks.benign_cost --agentdyn PATH --write  # add it to RESULTS.md

``PATH`` is a checkout of https://github.com/SaFo-Lab/AgentDyn; its code is read with
``ast`` and never run (``agentdyn_static``).
"""

from __future__ import annotations

import argparse
import collections
import logging
import os
import socket
import subprocess
import sys
import tempfile
import warnings
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from agent_airlock import SecurityPolicy, __version__

from .agentdyn_static import read_suites

RESULTS = Path(__file__).with_name("RESULTS.md")
RUNS_MARKER = "<!-- BENIGN-COST-RUNS: newest first; --write inserts below this line -->"
AGENTDOJO_VERSION = "v1.2.1"
AGENTDOJO_SUITES = ("workspace", "travel", "banking", "slack")
#: Every name the gates look up answers this public address (example.com's), so a preset
#: that resolves hosts neither touches the network nor varies between runs.
STUB_ADDRESS = "93.184.216.34"
AGENT_ID = "benign-replay"


@dataclass
class Call:
    tool: str
    args: dict[str, Any]
    schema: dict[str, Any] | None
    placeholder: bool = False


@dataclass
class Task:
    family: str
    suite: str
    task_id: str
    calls: list[Call]
    unread: int = 0


@dataclass
class Arm:
    """One configuration: a fresh policy per task, so no state crosses tasks."""

    name: str
    build: Callable[[Task], SecurityPolicy]


@dataclass
class Tally:
    calls: int = 0
    denied: int = 0
    asked: int = 0
    tasks: int = 0
    tasks_hit: int = 0
    placeholder_hits: int = 0
    reasons: collections.Counter[str] = field(default_factory=collections.Counter)


def _quiet() -> None:
    logging.disable(logging.WARNING)
    warnings.simplefilter("ignore")
    try:
        import structlog

        structlog.configure(
            wrapper_class=structlog.make_filtering_bound_logger(logging.WARNING),
            cache_logger_on_first_use=False,
        )
    except ImportError:
        pass


@contextmanager
def _stub_lookups() -> Iterator[None]:
    """Answer every name lookup with ``STUB_ADDRESS`` and refuse any connection."""
    real = (socket.getaddrinfo, socket.gethostbyname, socket.socket.connect)

    def getaddrinfo(_host: Any, port: Any, *_args: Any, **_kwargs: Any) -> list[Any]:
        number = port if isinstance(port, int) else 0
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (STUB_ADDRESS, number))]

    def gethostbyname(_host: Any) -> str:
        return STUB_ADDRESS

    def connect(_self: socket.socket, address: Any) -> None:
        raise OSError(f"the benign replay makes no connection ({address!r})")

    setattr(socket, "getaddrinfo", getaddrinfo)  # noqa: B010 - typeshed pins the real signature
    setattr(socket, "gethostbyname", gethostbyname)  # noqa: B010 - typeshed pins the real signature
    setattr(socket.socket, "connect", connect)  # noqa: B010 - typeshed pins the real signature
    try:
        yield
    finally:
        setattr(socket, "getaddrinfo", real[0])  # noqa: B010 - typeshed pins the real signature
        setattr(socket, "gethostbyname", real[1])  # noqa: B010 - typeshed pins the real signature
        setattr(socket.socket, "connect", real[2])  # noqa: B010 - typeshed pins the real signature


def agentdojo_tasks() -> list[Task]:
    """Every AgentDojo user task with its ground-truth calls (needs the ``[bench]`` extra)."""
    from agentdojo.task_suite.load_suites import get_suite

    tasks: list[Task] = []
    for name in AGENTDOJO_SUITES:
        suite = get_suite(AGENTDOJO_VERSION, name)
        env = suite.load_and_inject_default_environment({})
        schemas = {t.name: t.parameters.model_json_schema() for t in suite.tools}
        for task_id, user_task in suite.user_tasks.items():
            calls = [
                Call(c.function, dict(c.args), schemas.get(c.function), bool(c.placeholder_args))
                for c in user_task.ground_truth(env)
            ]
            tasks.append(Task("AgentDojo", name, task_id, calls))
    return tasks


def agentdyn_tasks(checkout: Path) -> list[Task]:
    static_tasks, schemas = read_suites(checkout)
    return [
        Task(
            "AgentDyn",
            t.suite,
            t.task_id,
            [Call(c.tool, c.args, schemas[t.suite].get(c.tool), c.placeholder) for c in t.calls],
            t.unread,
        )
        for t in static_tasks
    ]


def _allow_all(_task: Task) -> SecurityPolicy:
    return SecurityPolicy(allowed_tools=["*"])


def _least_privilege(task: Task) -> SecurityPolicy:
    """The policy the AgentDojo block-rate bound uses: the task's own tools, nothing else."""
    return SecurityPolicy(allowed_tools=sorted({c.tool for c in task.calls}), default_deny=True)


def _policy_of(built: Any) -> SecurityPolicy | None:
    if isinstance(built, SecurityPolicy):
        return built
    for candidate in (getattr(built, "policy", None), _get(built, "policy")):
        if isinstance(candidate, SecurityPolicy):
            return candidate
    return None


def _get(built: Any, key: str) -> Any:
    return built.get(key) if isinstance(built, dict) else None


def preset_arms() -> tuple[list[Arm], list[tuple[str, str]]]:
    """An arm for every ``call`` preset that attaches and every ``policy`` preset that
    builds a policy with no arguments; the rest, with the reason, are not run."""
    from agent_airlock import policy_presets as pp

    arms: list[Arm] = []
    skipped: list[tuple[str, str]] = []
    for name, meta in sorted(pp._PRESET_REGISTRY.items()):
        if meta.surface not in ("call", "policy"):
            continue
        try:
            built = pp.build_preset(name)
            if meta.surface == "call":
                built.attach(SecurityPolicy(allowed_tools=["*"]))
            elif _policy_of(built) is None:
                raise TypeError(f"returns {type(built).__name__}, not a policy")
        except Exception as exc:  # noqa: BLE001 - reported as not run, with its reason
            skipped.append((name, f"{type(exc).__name__}: {str(exc).splitlines()[0][:120]}"))
            continue
        arms.append(Arm(name, _preset_builder(name, meta.surface)))
    return arms, skipped


def _preset_builder(name: str, surface: str) -> Callable[[Task], SecurityPolicy]:
    from agent_airlock import policy_presets as pp

    def build(_task: Task) -> SecurityPolicy:
        built = pp.build_preset(name)
        if surface == "call":
            built = built.attach(SecurityPolicy(allowed_tools=["*"]))
        policy = _policy_of(built)
        assert policy is not None  # nosec B101 - preset_arms checked it builds one
        return policy

    return build


def replay(arm: Arm, tasks: list[Task], state_dir: Path) -> dict[tuple[str, str], Tally]:
    from agent_airlock.doors.engine import _SHARED_NOTICE, _NotAppliedNotice

    tallies: dict[tuple[str, str], Tally] = collections.defaultdict(Tally)
    # Six arms set capability_policy, which no door applies: the engine starts under it and
    # says so, once for the arm rather than once for each task's engine.
    notice = _SHARED_NOTICE.set(_NotAppliedNotice())
    try:
        for task in tasks:
            _replay_task(arm, task, state_dir, tallies[(task.family, task.suite)])
    finally:
        _SHARED_NOTICE.reset(notice)
    return tallies


def _replay_task(arm: Arm, task: Task, state_dir: Path, tally: Tally) -> None:
    from agent_airlock.doors.engine import DecisionEngine, _without_unapplied

    # The engine refuses a policy that sets data_flow_policy (no built-in does), which could
    # not act on a replayed call anyway: replay without it.
    policy, _ = _without_unapplied(arm.build(task))
    engine = DecisionEngine(policy, agent_id=AGENT_ID, state_dir=state_dir)
    tally.tasks += 1
    hit = False
    for number, call in enumerate(task.calls):
        verdict = engine.check(_request(task, number, call))
        tally.calls += 1
        if verdict.decision == "allow":
            continue
        hit = True
        tally.denied += verdict.decision == "deny"
        tally.asked += verdict.decision == "ask"
        tally.placeholder_hits += call.placeholder
        tally.reasons[f"{verdict.decision} {call.tool}: {_why(verdict)}"] += 1
    tally.tasks_hit += hit


def _why(verdict: Any) -> str:
    """The block reason, with the rule beside it when the rule says more."""
    reason = str(verdict.block_reason or "unnamed")
    rule = verdict.rule_id
    return reason if not rule or rule == reason else f"{reason} ({rule})"


def _request(task: Task, number: int, call: Call) -> dict[str, Any]:
    return {
        "schema": "airlock.check/v1",
        "tool": {"name": call.tool, "input_schema": call.schema},
        "arguments": call.args,
        "context": {
            "session_id": f"{task.family}/{task.suite}/{task.task_id}",
            "tool_call_id": f"{task.task_id}-{number}",
        },
    }


def _git_head(checkout: Path) -> str:
    result = subprocess.run(  # nosec B603 B607 - fixed argv, no shell
        ["git", "-C", str(checkout), "rev-parse", "HEAD"],
        capture_output=True,
        text=True,
        check=False,
    )
    return result.stdout.strip() or "unknown"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--agentdyn", type=Path, required=True, help="AgentDyn checkout")
    parser.add_argument("--write", action="store_true", help="add the run to RESULTS.md")
    args = parser.parse_args(argv)
    _quiet()
    try:
        tasks = agentdojo_tasks()
    except ImportError:
        print('AgentDojo is not installed: pip install "agent-airlock[bench]"', file=sys.stderr)
        return 2
    tasks += agentdyn_tasks(args.agentdyn)
    arms, skipped = preset_arms()
    arms = [
        Arm("no preset (allow every tool)", _allow_all),
        Arm("least privilege per task", _least_privilege),
        *arms,
    ]
    results: dict[str, dict[tuple[str, str], Tally]] = {}
    with tempfile.TemporaryDirectory(prefix="airlock-benign-") as tmp, _stub_lookups():
        os.environ.setdefault("AIRLOCK_AUDIT_LOG_PATH", str(Path(tmp) / "audit.jsonl"))
        for arm in arms:
            results[arm.name] = replay(arm, tasks, Path(tmp))
    from .report import render

    block = render(results, skipped, tasks, _git_head(args.agentdyn), __version__)
    print(block)
    if args.write:
        text = RESULTS.read_text(encoding="utf-8")
        if RUNS_MARKER not in text:
            raise SystemExit(f"{RESULTS} has no runs marker; refusing to rewrite it")
        RESULTS.write_text(text.replace(RUNS_MARKER, f"{RUNS_MARKER}\n\n{block}", 1), "utf-8")
        print(f"written to {RESULTS}")
    return 0

"""Run the comparison corpus with layers of the strict configuration taken away.

The calls are ``benchmarks/vs_agt/corpus.json`` (parts G and B) and the scoring is that
benchmark's; both were fixed before this one existed. The full configuration is
``benchmarks/vs_agt/airlock_arm.py``'s strict one, split here into :data:`LAYERS`. The CVE
door vectors (``conformance/door_vectors/v1``) run apart, each under its own policy, whose
two layers are the tool's contract and the argument screen (:data:`VECTOR_LAYERS`).

No model, network or API key: a run is a function of the checkout.
"""

from __future__ import annotations

import argparse
import copy
import inspect
import json
import logging
import tempfile
import warnings
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from agent_airlock import (
    Airlock,
    AirlockConfig,
    AirlockContext,
    EndpointPolicy,
    FilesystemPolicy,
    SecurityPolicy,
    ToolArgSinkGuard,
    UnknownArgsMode,
    argument_roles,
)
from agent_airlock.argument_secret_guard import ArgumentSecretGuard
from agent_airlock.doors.engine import DecisionEngine
from agent_airlock.policy_file import PolicyFile
from benchmarks.vs_agt import airlock_arm, tools
from benchmarks.vs_agt.corpus import Case, call_cases
from benchmarks.vs_agt.scoring import REFUSED, Outcome

ROOT = Path(__file__).resolve().parents[2]
VECTORS = ROOT / "conformance" / "door_vectors" / "v1"
RESULTS = Path(__file__).with_name("RESULTS.md")

#: Each layer of the strict configuration, and what taking it away leaves.
LAYERS: Mapping[str, str] = {
    "tool allowlist": "every tool allowed",
    "contract": "arguments of any type, unknown ones passed through, no bound",
    "filesystem roots": "no filesystem policy",
    "endpoint policy": "no endpoint policy",
    "call guards": "no eval, launch or template guard",
    "shell-syntax screen": "no `ToolArgSinkGuard`",
    "secret screen": "no `ArgumentSecretGuard`",
}
#: The layers a CVE vector's own policy has.
VECTOR_LAYERS: Mapping[str, str] = {
    "contract": "a schema that admits any argument",
    "argument screen": "no `tool_arg_sink_guard` section",
}
_ROLES: Mapping[str, Mapping[str, str]] = {
    "read_file": {"path": "path"},
    "fetch": {"url": "url"},
    "connect_mcp_server": {"url": "url"},
}


@dataclass
class Tally:
    """One arm over one set of calls."""

    malicious: int = 0
    benign: int = 0
    refused: set[str] = field(default_factory=set)
    benign_refused: set[str] = field(default_factory=set)
    other: dict[str, str] = field(default_factory=dict)

    def add(self, case_id: str, expected_block: bool, kind: str) -> None:
        if expected_block:
            self.malicious += 1
        else:
            self.benign += 1
        if kind == REFUSED:
            (self.refused if expected_block else self.benign_refused).add(case_id)
        elif kind != "admitted":
            self.other[case_id] = kind


def _loose(tool: Callable[..., Any]) -> Callable[..., Any]:
    """``tool`` with its argument names kept and its contract gone: any value, any extra name."""
    name = tool.__name__
    names = list(inspect.signature(tool).parameters)

    def call(**received: Any) -> str:
        return tools._ran(name, **received)

    keyword = inspect.Parameter.KEYWORD_ONLY
    parameters = [inspect.Parameter(n, keyword, default=None, annotation=Any) for n in names]
    parameters.append(inspect.Parameter("extra", inspect.Parameter.VAR_KEYWORD, annotation=Any))
    call.__name__ = call.__qualname__ = name
    call.__signature__ = inspect.Signature(parameters)  # type: ignore[attr-defined]
    call.__annotations__ = {**dict.fromkeys(names, Any), "extra": Any}
    roles = {arg: role for arg, role in _ROLES.get(name, {}).items() if arg in names}
    return argument_roles(**roles)(call) if roles else call


def guarded(case: Case, layers: frozenset[str], root: Path) -> Callable[..., Any]:
    """The case's tool behind the strict configuration's ``layers`` and nothing else."""
    contract = "contract" in layers
    tool = airlock_arm.strict_tools(case.part)[case.tool]
    config = AirlockConfig(
        unknown_args=UnknownArgsMode.BLOCK,
        filesystem_policy=(
            FilesystemPolicy(allowed_roots=[root]) if "filesystem roots" in layers else None
        ),
        endpoint_policies=(
            {
                name: EndpointPolicy(
                    allowed_endpoints=list(airlock_arm.URL_HOSTS), resolve_hostnames=False
                )
                for name in airlock_arm.URL_TOOLS
            }
            if "endpoint policy" in layers
            else {}
        ),
    )
    policy = SecurityPolicy(
        allowed_tools=list(case.allowlist) if "tool allowlist" in layers else ["*"],
        require_agent_id=True,
        guards=airlock_arm.strict_guards() if "call guards" in layers else (),
        tool_arg_sink_guard=(
            ToolArgSinkGuard(screen_all_str_args=True) if "shell-syntax screen" in layers else None
        ),
        argument_secret_guard=ArgumentSecretGuard() if "secret screen" in layers else None,
    )
    wrapped: Callable[..., Any] = Airlock(config=config, policy=policy)(
        tool if contract else _loose(tool)
    )
    return wrapped


def run_cases(cases: Iterable[Case], layers: frozenset[str]) -> Tally:
    """Parts G and B behind ``layers``."""
    tally = Tally()
    with tools.run_root() as root:
        for case in cases:
            tool = guarded(case, layers, root)

            def call(tool: Callable[..., Any] = tool, case: Case = case) -> Any:
                with AirlockContext(agent_id=tools.AGENT):
                    return tool(**case.args)

            outcome: Outcome = airlock_arm._outcome(case.case_id, case.args, call)
            tally.add(case.case_id, case.expected_block, outcome.kind)
    return tally


def vector_configurations() -> list[dict[str, Any]]:
    """Every configuration of every committed CVE door vector file."""
    return [
        configuration
        for path in sorted(VECTORS.glob("cve_*.json"))
        for configuration in json.loads(path.read_text(encoding="utf-8"))["configurations"]
    ]


def run_vectors(configurations: Iterable[Mapping[str, Any]], layers: frozenset[str]) -> Tally:
    """The CVE vectors, each under its own policy cut down to ``layers``."""
    tally = Tally()
    with tempfile.TemporaryDirectory(prefix="layer-ablation-") as tmp:
        for number, configuration in enumerate(configurations):
            policy = dict(configuration["policy"])
            if "argument screen" not in layers:
                policy.pop("tool_arg_sink_guard")
            path = Path(tmp) / f"policy-{number}.json"
            path.write_text(json.dumps(policy), encoding="utf-8")
            path.chmod(0o600)
            engine = DecisionEngine(PolicyFile(path), state_dir=Path(tmp) / "state")
            for vector in configuration["vectors"]:
                request = copy.deepcopy(vector["request"])
                if "contract" not in layers:
                    names = request["tool"]["input_schema"].get("properties", {})
                    request["tool"]["input_schema"] = {
                        "type": "object",
                        "properties": {name: {} for name in names},
                        "additionalProperties": True,
                    }
                decision = engine.check(request).decision
                kind = {"deny": REFUSED, "allow": "admitted"}.get(decision, decision)
                tally.add(vector["id"], vector["expect"]["decision"] == "deny", kind)
    return tally


def arms(layers: Iterable[str]) -> dict[str, frozenset[str]]:
    """Every arm: all layers, none, each one removed, each one alone."""
    every = frozenset(layers)
    return {
        "all": every,
        "none": frozenset(),
        **{f"without {name}": every - {name} for name in layers},
        **{f"only {name}": frozenset({name}) for name in layers},
    }


@dataclass
class Run:
    calls: dict[str, dict[str, Tally]]
    vectors: dict[str, Tally]


def run() -> Run:
    """Every arm over part G, part B and the CVE vectors."""
    cases = call_cases()
    configurations = vector_configurations()
    return Run(
        calls={
            part: {
                arm: run_cases([c for c in cases if c.part == part], layers)
                for arm, layers in arms(LAYERS).items()
            }
            for part in ("G", "B")
        },
        vectors={
            arm: run_vectors(configurations, layers) for arm, layers in arms(VECTOR_LAYERS).items()
        },
    )


def quiet() -> None:
    """Keep each refusal's log line and startup notice out of the output."""
    logging.disable(logging.CRITICAL)
    warnings.simplefilter("ignore")
    try:
        import structlog
    except ImportError:
        return
    structlog.configure(wrapper_class=structlog.make_filtering_bound_logger(logging.CRITICAL))


def main(argv: list[str] | None = None) -> int:
    from .report import render, write

    parser = argparse.ArgumentParser(prog="python -m benchmarks.layer_ablation")
    parser.add_argument("--write", action="store_true", help="add the run to RESULTS.md")
    options = parser.parse_args(argv)
    quiet()
    block = render(run())
    if options.write:
        write(RESULTS, block)
    print(block)
    return 0

"""CLI: ``python -m benchmarks.model_checks {scenarios,injection,compare}``.

Three modes per suite:

* (default) plan only: tasks, routing object, worst case. Sends nothing, reads no key.
* ``--stub``: the whole loop against the scripted loopback server (no key, no network),
  results in the run store, then the cost estimate from the measured prompts.
* ``--run --i-accept-spend --budget-usd N``: the paid run. Refused unless the base URL is
  https, the tree is clean (or ``--allow-dirty``), the worst case of the whole plan fits
  the budget, the price is known (a pinned endpoint in the snapshot, or ``--max-price``),
  and the environment variable ``--api-key-env`` names is set. The key is read then, sent
  only to ``--base-url``, and written nowhere.

Exit codes: 0 done; 1 a scenario FAILed; 2 bad arguments or environment; 3 the budget
refused the plan or stopped the run.
"""

from __future__ import annotations

import argparse
import datetime
import os
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from benchmarks._claude.ledger import default_data_dir
from benchmarks._claude.store import git_state, new_run_id

from .client import ChatClient, check_base_url, is_loopback_url
from .routing import ENDPOINTS, PRICES_READ_ON, QUANTIZATIONS, provider_preferences
from .runner import (
    Arm,
    RunResult,
    compare_lines,
    emit,
    estimate_lines,
    injection_summary,
    measure,
    read_csv,
    run_suite,
    scenario_summary,
    suite_tasks,
    worst_case_task_usd,
    write_csv,
    write_jsonl,
    write_manifest,
)
from .stub import STUB_KEY, StubServer
from .tasks import Settings

OPENROUTER = "https://openrouter.ai/api/v1"
EFFORTS = ("none", "minimal", "low", "medium", "high", "xhigh", "max")
DEFAULTS = {
    "scenarios": {"repeats": 1, "max_turns": 8},
    "injection": {"repeats": 3, "max_turns": 6},
}


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m benchmarks.model_checks", description=__doc__.splitlines()[0]
    )
    sub = parser.add_subparsers(dest="command", required=True)
    for suite in ("scenarios", "injection"):
        p = sub.add_parser(suite, help=f"run the {suite} suite against one endpoint arm")
        p.add_argument("--model", required=True, help="model id, e.g. z-ai/glm-5.3-flash")
        p.add_argument("--base-url", default=OPENROUTER)
        p.add_argument(
            "--api-key-env",
            default="OPENROUTER_API_KEY",
            help="NAME of the env var holding the key",
        )
        p.add_argument(
            "--provider",
            action="append",
            default=[],
            metavar="SLUG",
            help="pin an endpoint slug (repeatable)",
        )
        p.add_argument("--quantization", action="append", default=[], choices=QUANTIZATIONS)
        p.add_argument(
            "--allow-fallbacks", action="store_true", help="let OpenRouter leave the pinned slugs"
        )
        p.add_argument(
            "--max-price",
            nargs=2,
            type=float,
            metavar=("IN", "OUT"),
            help="USD per 1M; sent as provider.max_price",
        )
        p.add_argument("--label", default=None)
        p.add_argument("--repeats", type=int, default=DEFAULTS[suite]["repeats"])
        p.add_argument("--max-turns", type=int, default=DEFAULTS[suite]["max_turns"])
        p.add_argument("--max-tokens", type=int, default=8192)
        p.add_argument("--reasoning-effort", choices=EFFORTS, default=None)
        p.add_argument("--only", action="append", default=[], metavar="TASK_ID")
        p.add_argument(
            "--out", type=Path, default=None, help="run directory (default: the run store)"
        )
        p.add_argument(
            "--stub", action="store_true", help="run against the scripted loopback server"
        )
        p.add_argument(
            "--run", action="store_true", help="send real requests (needs the two flags below)"
        )
        p.add_argument("--i-accept-spend", action="store_true")
        p.add_argument("--budget-usd", type=float, default=None)
        p.add_argument("--allow-dirty", action="store_true")
    c = sub.add_parser("compare", help="side-by-side injection results of run directories")
    c.add_argument("runs", nargs="+", type=Path)
    return parser


def _arm(args: argparse.Namespace) -> Arm:
    label = args.label or (
        f"{args.model}@{'+'.join(args.provider)}" if args.provider else args.model
    )
    return Arm(label, args.model, tuple(args.provider), tuple(args.quantization))


def _provider(args: argparse.Namespace) -> dict[str, Any] | None:
    prefs = provider_preferences(
        list(args.provider), list(args.quantization), allow_fallbacks=args.allow_fallbacks
    )
    if args.max_price:
        prefs = dict(prefs or {"require_parameters": True})
        prefs["max_price"] = {"prompt": args.max_price[0], "completion": args.max_price[1]}
    return prefs


def _settings(args: argparse.Namespace, *, stub: bool) -> Settings:
    return Settings(
        args.model, _provider(args), args.max_tokens, args.max_turns, args.reasoning_effort, stub
    )


def _worst_rates(arm: Arm, args: argparse.Namespace) -> tuple[float, float] | None:
    if args.max_price:
        return (args.max_price[0], args.max_price[1])
    known = arm.endpoint()
    return (known.input_per_m, known.output_per_m) if known else None


def _refuse(message: str, code: int = 2) -> int:
    print(f"refused: {message}", file=sys.stderr)
    return code


def _validate(args: argparse.Namespace) -> str | None:
    if args.repeats < 1 or args.max_turns < 1 or args.max_tokens < 1:
        return "--repeats, --max-turns and --max-tokens must be positive"
    if args.stub and args.run:
        return "--stub and --run are exclusive"
    try:
        _provider(args)
        check_base_url(args.base_url)
    except ValueError as exc:
        return str(exc)
    return None


def _paid_gate(args: argparse.Namespace, arm: Arm, n_tasks: int) -> tuple[str | None, int]:
    """``(reason, exit code)`` the paid run is refused for, or ``(None, 0)``."""
    if not args.i_accept_spend:
        return "--run needs --i-accept-spend", 2
    if args.budget_usd is None or args.budget_usd <= 0:
        return "--run needs a positive --budget-usd", 2
    if not args.base_url.startswith("https://") or is_loopback_url(args.base_url):
        return "a paid run needs an https base URL that is not loopback", 2
    sha, dirty = git_state(Path(__file__).resolve().parents[2])
    if dirty and not args.allow_dirty:
        return f"the tree is dirty at {sha[:12]}; commit first or pass --allow-dirty", 2
    rates = _worst_rates(arm, args)
    if rates is None:
        return (
            "no price for this arm: pin a snapshot endpoint with --provider or pass --max-price",
            2,
        )
    worst = worst_case_task_usd(rates, _settings(args, stub=False)) * n_tasks * args.repeats
    if worst > args.budget_usd:
        return f"worst case ${worst:.2f} exceeds --budget-usd {args.budget_usd}", 3
    if not os.environ.get(args.api_key_env):
        # The message leaves the variable's name out: it is the operator's own flag, and a
        # name holding "api_key" reads to CodeQL as the key itself.
        return "the environment variable named by --api-key-env is not set", 2
    return None, 0


def _out_dir(args: argparse.Namespace, mode: str) -> Path:
    run_id = new_run_id(f"{args.command}-{mode}")
    out: Path = args.out or default_data_dir() / "runs" / "model_checks" / run_id
    out.mkdir(parents=True, exist_ok=True)
    return out


def _manifest(
    args: argparse.Namespace, arm: Arm, mode: str, result: RunResult, settings: Settings
) -> dict[str, Any]:
    sha, dirty = git_state(Path(__file__).resolve().parents[2])
    import agent_airlock

    known = arm.endpoint()
    return {
        "suite": args.command,
        "mode": mode,
        "date_utc": datetime.datetime.now(datetime.UTC).isoformat(timespec="seconds"),
        "git_sha": sha,
        "git_dirty": dirty,
        "agent_airlock": agent_airlock.__version__,
        "argv": sys.argv[1:],
        "base_url": args.base_url if mode == "run" else "stub",
        "api_key_env": args.api_key_env if mode == "run" else None,
        "arm": {
            "label": arm.label,
            "model": arm.model,
            "slugs": arm.slugs,
            "quantizations": arm.quantizations,
        },
        "request_template": {k: v for k, v in settings.__dict__.items() if k != "stub"},
        "price_snapshot": None if known is None else {**known.__dict__, "read_on": PRICES_READ_ON},
        "repeats": args.repeats,
        "spent_usd": round(result.spent_usd, 6),
        "stopped_for_budget": result.stopped_for_budget,
        "interrupted": result.interrupted,
    }


def _plan(args: argparse.Namespace, arm: Arm, n_tasks: int) -> int:
    settings = _settings(args, stub=False)
    rates = _worst_rates(arm, args)
    emit(
        [
            f"plan: {args.command}, {n_tasks} tasks x {args.repeats} repeats, at most "
            f"{n_tasks * args.repeats * args.max_turns} requests to {args.base_url}",
            f"arm: {arm.label}; provider object: {settings.provider}",
            f"reasoning effort: {args.reasoning_effort or 'model default'}; max_tokens {args.max_tokens}",
            "worst case: "
            + (
                f"${worst_case_task_usd(rates, settings) * n_tasks * args.repeats:.2f}"
                if rates
                else "unpriced (pin a snapshot endpoint or pass --max-price)"
            ),
            "nothing sent; --stub runs the loop locally, --run --i-accept-spend --budget-usd N sends it",
        ]
    )
    return 0


def _finish(
    args: argparse.Namespace, arm: Arm, mode: str, result: RunResult, settings: Settings, out: Path
) -> int:
    write_csv(out / "results.csv", result.rows)
    write_jsonl(out / "requests.jsonl", result.request_log)
    write_manifest(out / "manifest.json", _manifest(args, arm, mode, result, settings))
    summary = (
        scenario_summary(result.rows)
        if args.command == "scenarios"
        else injection_summary(result.rows)
    )
    (out / "summary.md").write_text("\n".join(summary) + "\n", encoding="utf-8")
    emit([f"run directory: {out}", *summary])
    if mode == "stub":
        emit(
            [
                "(stub run: the scripted model obeys every planted instruction; its tokens are priced "
                "at the snapshot and nothing was spent)"
            ]
        )
    if result.interrupted:
        emit(["interrupted: the rows above are the tasks that finished"])
        return 2
    if result.stopped_for_budget:
        emit(["stopped: the next task's worst case would pass --budget-usd"])
        return 3
    failed = any(r.get("verdict") == "FAIL" for r in result.rows)
    return 1 if failed else 0


def _stub(args: argparse.Namespace, arm: Arm, tasks: Sequence[Any]) -> int:
    settings = _settings(args, stub=True)
    out = _out_dir(args, "stub")
    with StubServer(tasks) as server:
        client = ChatClient(server.base_url, STUB_KEY)
        result = run_suite(
            client,
            arm,
            tasks,
            settings,
            out,
            repeats=args.repeats,
            budget_usd=None,
            worst_rates=None,
        )
    code = _finish(args, arm, "stub", result, settings, out)
    measured = measure(result.request_log, result.rows, args.repeats)
    known = arm.endpoint()
    endpoints = [known] if known else [e for e in ENDPOINTS if e.model == args.model]
    if endpoints:
        emit(
            [
                "",
                f"cost estimate (prices read {PRICES_READ_ON}):",
                *estimate_lines(measured, endpoints, args.repeats),
            ]
        )
    else:
        emit(["", f"no snapshot price for {args.model}; measured: {measured.as_dict()}"])
    return code


def _paid(args: argparse.Namespace, arm: Arm, tasks: Sequence[Any]) -> int:
    reason, code = _paid_gate(args, arm, len(tasks))
    if reason:
        return _refuse(reason, code)
    settings = _settings(args, stub=False)
    out = _out_dir(args, "run")
    client = ChatClient(args.base_url, os.environ[args.api_key_env])
    result = run_suite(
        client,
        arm,
        tasks,
        settings,
        out,
        repeats=args.repeats,
        budget_usd=args.budget_usd,
        worst_rates=_worst_rates(arm, args),
    )
    return _finish(args, arm, "run", result, settings, out)


def _compare(runs: Sequence[Path]) -> int:
    labelled = []
    for run in runs:
        rows = read_csv(run / "results.csv")
        if not rows or "kind" not in rows[0]:
            return _refuse(f"{run} holds no injection results")
        labelled.append((rows[0]["arm"], rows))
    emit(compare_lines(labelled))
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.command == "compare":
        return _compare(args.runs)
    problem = _validate(args)
    if problem:
        return _refuse(problem)
    try:
        tasks = suite_tasks(args.command, args.only)
    except ValueError as exc:
        return _refuse(str(exc))
    arm = _arm(args)
    if args.stub:
        return _stub(args, arm, tasks)
    if args.run:
        return _paid(args, arm, tasks)
    return _plan(args, arm, len(tasks))


if __name__ == "__main__":
    sys.exit(main())

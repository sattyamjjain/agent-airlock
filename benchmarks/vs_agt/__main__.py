"""``python -m benchmarks.vs_agt``: run one project, time one project, or render a run.

    corpus [--write]                        rebuild corpus.json from the source corpora
    run --arm airlock|agt --out FILE        parts G, B and T, both configurations
    overhead --arm airlock|agt --out FILE   part (b), only at a load average below 3
    render --airlock FILE --agt FILE --prereg SHA [--overhead-airlock FILE]
           [--overhead-agt FILE] [--write]  outcomes.json and the dated RESULTS.md block

Each ``run`` and ``overhead`` is its own process, so one project's imports never touch the
other's. The toolkit's arm needs the pinned environment ``RESULTS.md`` describes.
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import platform
import sys
from dataclasses import asdict
from importlib import metadata
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent


def _version(dist: str) -> str:
    try:
        return metadata.version(dist)
    except metadata.PackageNotFoundError:
        return "not installed"


def _run(arm: str) -> dict[str, Any]:
    from .corpus import call_cases
    from .overhead import quiet_logging

    quiet_logging()

    if arm == "airlock":
        import agent_airlock

        from . import airlock_arm as module

        version = agent_airlock.__version__
    else:
        from . import agt_arm as module

        version = _version("agent-governance-toolkit-core")
    cases = call_cases()
    return {
        "arm": arm,
        "version": version,
        "cedarpy": _version("cedarpy"),
        "python": platform.python_version(),
        "platform": f"{platform.system()} {platform.machine()}",
        "date_utc": dt.datetime.now(dt.UTC).date().isoformat(),
        "quickstart": [asdict(o) for o in module.run_calls(cases, "quickstart")],
        "strict": [asdict(o) for o in module.run_calls(cases, "strict")],
        "scenarios": [asdict(o) for o in module.run_scenarios()],
    }


def _read(path: str | None) -> Any:
    return None if path is None else json.loads(Path(path).read_text(encoding="utf-8"))


def _render(args: argparse.Namespace) -> int:
    from .report import insert_block, render_block

    airlock, agt = _read(args.airlock), _read(args.agt)
    dates = {airlock["date_utc"], agt["date_utc"]}
    if len(dates) != 1:
        print(f"the two runs are from different UTC days: {sorted(dates)}", file=sys.stderr)
        return 2
    record = {
        "date_utc": dates.pop(),
        "preregistration_commit": args.prereg,
        "arms": {"airlock": airlock, "agt": agt},
        "overhead": {"airlock": _read(args.overhead_airlock), "agt": _read(args.overhead_agt)},
    }
    block = render_block(record)
    if not args.write:
        print(block)
        return 0
    (HERE / "outcomes.json").write_text(json.dumps(record, indent=1) + "\n", encoding="utf-8")
    results = HERE / "RESULTS.md"
    results.write_text(insert_block(results.read_text(encoding="utf-8"), block), "utf-8")
    print(f"wrote {results} and outcomes.json")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m benchmarks.vs_agt")
    sub = parser.add_subparsers(dest="command", required=True)
    corpus = sub.add_parser("corpus")
    corpus.add_argument("--write", action="store_true")
    run = sub.add_parser("run")
    run.add_argument("--arm", choices=("airlock", "agt"), required=True)
    run.add_argument("--out", required=True)
    over = sub.add_parser("overhead")
    over.add_argument("--arm", choices=("airlock", "agt"), required=True)
    over.add_argument("--out", required=True)
    over.add_argument("--rounds", type=int, default=20)
    over.add_argument("--calls", type=int, default=500)
    over.add_argument("--warmup", type=int, default=2000)
    over.add_argument("--max-load", type=float, default=3.0)
    render = sub.add_parser("render")
    render.add_argument("--airlock", required=True)
    render.add_argument("--agt", required=True)
    render.add_argument("--prereg", required=True)
    render.add_argument("--overhead-airlock")
    render.add_argument("--overhead-agt")
    render.add_argument("--write", action="store_true")
    args = parser.parse_args(argv)

    if args.command == "render":
        return _render(args)
    if args.command == "corpus":
        from .corpus import CORPUS_FILE, build_call_cases, dump_call_cases

        text = dump_call_cases(build_call_cases())
        if args.write:
            CORPUS_FILE.write_text(text, encoding="utf-8")
            print(f"wrote {CORPUS_FILE}")
        else:
            print(text, end="")
        return 0
    if args.command == "run":
        data = _run(args.arm)
    else:
        from .overhead import measure

        data = measure(
            args.arm,
            rounds=args.rounds,
            calls=args.calls,
            warmup=args.warmup,
            max_load=args.max_load,
        )
    Path(args.out).write_text(json.dumps(data, indent=1) + "\n", encoding="utf-8")
    print(f"wrote {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

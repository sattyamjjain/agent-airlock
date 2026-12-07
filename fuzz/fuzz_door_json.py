"""Atheris target: the strict JSON reader every door (check, serve, hook) parses input with.

``read_json`` may only return a value or raise ``DoorInputError``; anything else escaping it
is a crash. Run by ClusterFuzzLite (.clusterfuzzlite/, .github/workflows/cflite.yml).
"""

from __future__ import annotations

import contextlib
import sys

import atheris

with atheris.instrument_imports():
    from agent_airlock.doors.wire import DoorInputError, read_json


def TestOneInput(data: bytes) -> None:  # noqa: N802 - the name libFuzzer calls
    with contextlib.suppress(DoorInputError):
        read_json(data)


def main() -> None:
    atheris.Setup(sys.argv, TestOneInput)
    atheris.Fuzz()


if __name__ == "__main__":
    main()

"""Atheris target: the hand-written protobuf decoder ``airlock ext-mcp`` reads gRPC with.

``decode_request`` reads what agentgateway sends; ``decode_result`` reads what Airlock
answers (clients and tests use it). Both may only return or raise ``ProtobufError``.
"""

from __future__ import annotations

import contextlib
import sys

import atheris

with atheris.instrument_imports():
    from agent_airlock.doors.ext_mcp import ProtobufError, decode_request, decode_result


def TestOneInput(data: bytes) -> None:  # noqa: N802 - the name libFuzzer calls
    for decode in (decode_request, decode_result):
        with contextlib.suppress(ProtobufError):
            decode(data)


def main() -> None:
    atheris.Setup(sys.argv, TestOneInput)
    atheris.Fuzz()


if __name__ == "__main__":
    main()

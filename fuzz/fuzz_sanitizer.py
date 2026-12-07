"""Atheris target: output masking, which reads every tool result a guarded call returns.

``sanitize_output`` takes any text and must not raise.
"""

from __future__ import annotations

import sys

import atheris

with atheris.instrument_imports():
    from agent_airlock.sanitizer import sanitize_output


def TestOneInput(data: bytes) -> None:  # noqa: N802 - the name libFuzzer calls
    provider = atheris.FuzzedDataProvider(data)
    sanitize_output(provider.ConsumeUnicodeNoSurrogates(len(data)))


def main() -> None:
    atheris.Setup(sys.argv, TestOneInput)
    atheris.Fuzz()


if __name__ == "__main__":
    main()

"""Atheris target: ``CodeSandboxBridgeGuard.evaluate``, the code-sandbox bridge rules.

``evaluate`` refuses what it cannot read (``DENY_UNINSPECTABLE``) and documents no exception,
so anything escaping it is a crash. So is code it admits in which the red-team harness's own
detector sees a host bridge (``_references.py``). Each input is source text, read as a ``code`` argument,
nested under other keys and as a key itself, and as the raw bytes (which may not be UTF-8).
"""

from __future__ import annotations

import sys

import atheris
from _references import code_disagreement

with atheris.instrument_imports():
    from agent_airlock.mcp_spec.code_sandbox_bridge_guard import CodeSandboxBridgeGuard

_GUARD = CodeSandboxBridgeGuard()


def TestOneInput(data: bytes) -> None:  # noqa: N802 - the name libFuzzer calls
    provider = atheris.FuzzedDataProvider(data)
    as_bytes = provider.ConsumeBool()
    text = provider.ConsumeUnicode(len(data))
    for args in ({"code": text}, {"cells": [{"source": text}], text: None}):
        if _GUARD.evaluate(args).allowed:
            finding = code_disagreement(args)
            if finding is not None:
                raise AssertionError(f"CodeSandboxBridgeGuard admitted {args!r}: {finding}")
    if as_bytes:
        _GUARD.evaluate({"code": data})


def main() -> None:
    atheris.Setup(sys.argv, TestOneInput)
    atheris.Fuzz()


if __name__ == "__main__":
    main()

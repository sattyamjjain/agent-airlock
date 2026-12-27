"""Atheris target: ``ShellCommandPolicy.decide``, the shell command rules.

``decide`` refuses what it cannot read (rule ``unanalyzable``) and documents no exception, so
anything escaping it is a crash. So is a ``curl`` or ``wget`` it allows of a URL the standard
library reads as internal (``_references.py``). Each input is a shell line, or an argv list split on NUL,
decided under an open policy, a curl-and-wget allow list that reads the URLs a command names,
and the shipped preset, then read from a tool's arguments by ``evaluate``.
"""

from __future__ import annotations

import shlex
import sys

import atheris
from _references import reference_finding

with atheris.instrument_imports():
    from agent_airlock.policy_presets import shell_command_defaults
    from agent_airlock.shell_command_policy import ShellCommandPolicy

_POLICIES = (
    ShellCommandPolicy(default="allow"),
    ShellCommandPolicy(allow=("curl *", "wget *"), default="deny"),
    shell_command_defaults()["shell_policy"],
)


def TestOneInput(data: bytes) -> None:  # noqa: N802 - the name libFuzzer calls
    provider = atheris.FuzzedDataProvider(data)
    as_argv = provider.ConsumeBool()
    text = provider.ConsumeUnicode(len(data))
    command: str | list[str] = text.split("\x00") if as_argv else text
    for policy in _POLICIES:
        policy.decide(command)
    _POLICIES[0].evaluate({"command": command, "args": command})
    url = f"http://{text}"
    for fetch in (f"curl {shlex.quote(url)}", ["wget", "-q", url]):
        if _POLICIES[1].decide(fetch).verdict == "allow":
            finding = reference_finding(url)
            if finding is not None:
                raise AssertionError(f"ShellCommandPolicy allowed {fetch!r}: {finding}")


def main() -> None:
    atheris.Setup(sys.argv, TestOneInput)
    atheris.Fuzz()


if __name__ == "__main__":
    main()

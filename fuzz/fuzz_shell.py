"""Atheris target: ``ShellCommandPolicy.decide``, the shell command rules.

``decide`` refuses what it cannot read (rule ``unanalyzable``) and documents no exception, so
anything escaping it is a crash. Each input is a shell line, or an argv list split on NUL,
decided under an open policy, a curl-and-wget allow list that reads the URLs a command names,
and the shipped preset, then read from a tool's arguments by ``evaluate``.
"""

from __future__ import annotations

import sys

import atheris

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


def main() -> None:
    atheris.Setup(sys.argv, TestOneInput)
    atheris.Fuzz()


if __name__ == "__main__":
    main()

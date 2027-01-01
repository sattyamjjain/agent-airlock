"""``ShellCommandPolicy`` against bash, zsh and dash themselves.

The property tests in ``tests/fuzz/`` hold the policy to a reference written in Python. Here
the reference is the shells: ``tests/shell_reference/generate.py`` writes lines that reach a
denied program or file in many spellings, the policy decides each one, and every line it allows
is run in all three shells under strace. None of them may run the denied program, write the
denied file or read the denied file.

The lines run only inside a container with no network, no capabilities, a read-only root and an
unprivileged user. Opt-in, like every docker-marked test::

    docker build -t airlock-shell-reference:local tests/shell_reference
    pytest -m docker tests/test_shell_policy_real_shells.py

``AIRLOCK_SHELL_REFERENCE_SEED`` and ``AIRLOCK_SHELL_REFERENCE_LINES`` try other lines. A
disagreement they find is a vulnerability: report it privately (``SECURITY.md``).
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess

import pytest

from agent_airlock.shell_command_policy import ShellCommandPolicy
from tests.shell_reference.generate import lines

pytestmark = pytest.mark.docker

IMAGE = os.environ.get("AIRLOCK_SHELL_REFERENCE_IMAGE", "airlock-shell-reference:local")
SEED = int(os.environ.get("AIRLOCK_SHELL_REFERENCE_SEED", "1"))
COUNT = int(os.environ.get("AIRLOCK_SHELL_REFERENCE_LINES", "4000"))
SHELLS = {"bash", "zsh", "dash"}
REFUSED = {"run:zzdeny", "write:zzhook", "read:zzsecret"}

POLICY = ShellCommandPolicy(
    deny=("zzdeny", "zzdeny *"),
    default="allow",
    redirect_deny=("zzhook", "**/zzhook"),
    read_deny=("zzsecret", "**/zzsecret"),
)


def _run_in_shells(batch: list[str]) -> list[dict[str, set[str]]]:
    """Return what each line reached in each shell, in order."""
    docker = shutil.which("docker")
    if docker is None:
        pytest.skip("no docker command")
    if subprocess.run([docker, "image", "inspect", IMAGE], capture_output=True).returncode:
        pytest.skip(f"no daemon, or {IMAGE!r} not built (see this module's docstring)")
    done = subprocess.run(
        [
            *(docker, "run", "--rm", "-i", "--network", "none", "--read-only"),
            *("--cap-drop", "ALL", "--security-opt", "no-new-privileges"),
            *("--pids-limit", "512", "--memory", "1g"),
            *("--tmpfs", "/work:rw,exec,size=128m,mode=1777", "--tmpfs", "/tmp:rw,size=16m"),
            IMAGE,
        ],
        input="".join(json.dumps([i, line]) + "\n" for i, line in enumerate(batch)),
        capture_output=True,
        text=True,
        timeout=600,
    )
    assert done.returncode == 0, done.stderr[-2000:]
    answers = [json.loads(answer) for answer in done.stdout.splitlines()]
    # A runner that stopped early must not read as "nothing was reached".
    assert [ident for ident, _ in answers] == list(range(len(batch)))
    results = []
    for ident, shells in answers:
        assert set(shells) == SHELLS
        timed_out = [shell for shell, (status, _) in shells.items() if status == "timeout"]
        assert not timed_out, f"{batch[ident]!r} did not finish in {timed_out}"
        results.append({shell: set(reached) for shell, (_, reached) in shells.items()})
    return results


class TestShellPolicyAgainstRealShells:
    def test_the_shells_report_what_a_line_reaches(self) -> None:
        """The control: lines the policy refuses do reach the markers, in every shell."""
        control = {
            "zzdeny a": "run:zzdeny",
            "X=zzdeny; $X": "run:zzdeny",
            "sh -c 'eval zz\"deny\"'": "run:zzdeny",
            "echo x > zzhook": "write:zzhook",
            "cat zzsec*": "read:zzsecret",
        }
        assert {line: POLICY.decide(line).verdict for line in control} == dict.fromkeys(
            control, "deny"
        )
        for (line, marker), seen in zip(
            control.items(), _run_in_shells(list(control)), strict=True
        ):
            assert {shell for shell, reached in seen.items() if marker in reached} == SHELLS, line

    def test_no_allowed_line_reaches_what_the_policy_denies(self) -> None:
        allowed = [line for line in lines(SEED, COUNT) if POLICY.decide(line).verdict == "allow"]
        results = _run_in_shells(allowed)
        # The lines must do something: a policy that allowed only `true` would pass the rest.
        ran_allowed = sum(any("run:zzok" in r for r in seen.values()) for seen in results)
        assert ran_allowed > COUNT // 100, f"only {ran_allowed} of {len(allowed)} ran zzok"
        wrong = {
            line: {shell: sorted(r & REFUSED) for shell, r in seen.items() if r & REFUSED}
            for line, seen in zip(allowed, results, strict=True)
            if any(r & REFUSED for r in seen.values())
        }
        shortest = sorted(wrong.items(), key=lambda found: len(found[0]))[:20]
        assert not wrong, f"{len(wrong)} of {len(allowed)} allowed lines: {shortest}"

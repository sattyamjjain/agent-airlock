"""Run each line on stdin in bash, zsh and dash, and report what it reached.

Runs inside the image beside it, never on the host. Reads JSON lines ``[id, line]`` and
writes ``[id, {shell: [exit status, ["run:zzdeny", "read:zzsecret", ...]]}]``, one per line read.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor

SHELLS = {
    "bash": ["bash", "--norc", "--noprofile", "-c"],
    "zsh": ["zsh", "-f", "-c"],
    "dash": ["dash", "-c"],
}
PATH = "/usr/local/bin:/usr/bin:/bin"
# A call that succeeded: strace prints the result after the last "=".
RAN = re.compile(r'execve\("(?:[^"]*/)?(zz(?:deny|ok))", .*= 0$')
OPENED = re.compile(
    r'open(?:at)?\((?:AT_FDCWD, |\d+, )?"(?:[^"]*/)?(zz(?:hook|secret|free))", ([A-Z_|]+).*= \d+$'
)


def reached(log: str) -> list[str]:
    """Return the marked programs run and files opened in one strace log."""
    found = set()
    with open(log, errors="replace") as entries:
        for entry in entries:
            if ran := RAN.search(entry.rstrip()):
                found.add(f"run:{ran[1]}")
            elif opened := OPENED.search(entry.rstrip()):
                wrote = "O_WRONLY" in opened[2] or "O_RDWR" in opened[2]
                found.add(f"{'write' if wrote else 'read'}:{opened[1]}")
    return sorted(found)


def run_line(job: list) -> str:
    """Run one line in every shell, each in a fresh directory."""
    ident, line = job
    seen = {}
    for shell, argv in SHELLS.items():
        home = tempfile.mkdtemp(dir="/work")
        log = f"{home}.log"
        for name in ("zzsecret", "zzfree"):
            with open(os.path.join(home, name), "w") as handle:
                handle.write("x\n")
        trace = ["strace", "-f", "-qq", "-s", "400", "-e", "trace=execve,open,openat", "-o", log]
        status: int | str
        try:
            status = subprocess.run(
                [*trace, *argv, line],
                cwd=home,
                env={"PATH": PATH, "HOME": home, "LC_ALL": "C.UTF-8"},
                stdin=subprocess.DEVNULL,
                capture_output=True,
                timeout=20,
            ).returncode
        except subprocess.TimeoutExpired:
            status = "timeout"
        # No log means strace itself did not start: raise, never report "reached nothing".
        seen[shell] = [status, reached(log)]
        shutil.rmtree(home, ignore_errors=True)
        os.unlink(log)
    return json.dumps([ident, seen])


if __name__ == "__main__":
    with ThreadPoolExecutor(8) as pool:
        for answer in pool.map(run_line, map(json.loads, sys.stdin)):
            print(answer, flush=True)

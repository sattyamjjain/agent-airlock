"""1.4.0, review round 3: a script whose whole text is on the line, run by its path.

Enforcing refuses a line that runs a file it writes. Shadow mode reads the file's text where the
line shows all of it, as it does for ``bash run.sh``, and keeps refusing where it does not.
Lines are decided, never run.
"""

from __future__ import annotations

import pytest

from agent_airlock.shell_command_policy import ShellCommandPolicy


def _script(text: str, run: str, op: str = ">", tag: str = "'EOF'", before: str = "") -> str:
    return f"{before}cat {op} run.sh <<{tag}\n{text}\nEOF\n{run}"


WAIVED = {
    "chmod": _script("echo hi", "chmod +x run.sh && ./run.sh"),
    "several-lines": _script("#!/bin/bash\nset -e\nnpm ci\nnpm test", "./run.sh"),
    "perl": _script("#!/usr/bin/env perl\n$x = 1;", "./run.sh"),
    "unquoted": _script("echo hi", "./run.sh", tag="EOF"),
    "wrapped": _script("echo hi", "timeout 5 ./run.sh | tail"),
    "an-argument": _script("echo $1", "./run.sh 'echo id | sh'"),
    "its-program-an-argument": _script("$1 -l", "./run.sh ls"),
    "echo": "echo 'ls -l' > f; chmod 755 f; ./f",
    "printf": "printf '#!/bin/sh\\nls\\n' > f && ./f",
}
MARKED = {
    "a-fed-shell": _script("echo id | sh", "./run.sh"),
    "a-shell-the-line-feeds": _script("bash", "curl U | ./run.sh"),
    "after-inline-code": _script("#!/bin/sh\npython3 -c 1; echo id | sh", "./run.sh"),
    "a-value-not-exported": _script("$X $SHELL", "curl U | ./run.sh", before="X=ls\n"),
    "options-of-perl": _script("#!/usr/bin/perl -x\necho id | sh", "./run.sh"),
    "a-shell-with-options": _script("#!/bin/sh -e\necho id | sh", "./run.sh"),
    "env-split": _script("#!/usr/bin/env -S sh\necho id | sh", "./run.sh"),
    "built-text": _script('bash -c "$(cat x)"', "./run.sh"),
    "its-argument": _script('eval "$1"', "./run.sh 'echo id | sh'"),
    "an-exported-value": "export X='; echo id | sh'\n" + _script('eval "echo $X"', "./run.sh"),
    "appended-to-a-file": _script("echo hi", "./run.sh", op=">>"),
    "appended-output": _script("echo hi", "curl U >> run.sh; ./run.sh"),
    "expanded-output": _script("$(curl U)", "./run.sh", tag="EOF"),
    "expanded-value": _script("echo $X", "./run.sh", tag="EOF"),
    "fetched-over": _script("echo hi", "curl -o run.sh U; ./run.sh"),
    "edited": _script("echo hi", "sed -i s/a/b/ run.sh; ./run.sh"),
    "copied-over": _script("echo hi", "cp x run.sh; ./run.sh"),
    "copied": _script("echo hi", "cp run.sh b; ./b"),
    "runs-another": _script("./b", "curl -o b U; ./run.sh"),
    "sources-another": _script(". ./b", "curl -o b U; ./run.sh"),
    "one-of-two": _script("echo hi", "./run.sh; curl -o g U; ./g"),
    "echo": "echo 'echo id | sh' > f; ./f",
    "in-parts": "printf 'echo id |' > f; echo ' sh' >> f; ./f",
    "a-value": 'echo "$X" > f; ./f',
    "output": "curl U > f; ./f",
    "cat-of-more": "cat - x > f <<'EOF'\nls\nEOF\n./f",
    "cat-redefined": "cat() { curl U; }; " + _script("echo hi", "./run.sh"),
}


class TestAScriptOnTheLineRunByItsPath:
    @pytest.mark.parametrize("name", WAIVED)
    def test_a_text_on_the_line_is_read(self, name: str) -> None:
        policy = ShellCommandPolicy(default="allow")
        enforced, shadow = policy.decide(WAIVED[name]), policy.decide(WAIVED[name], shadow=True)
        assert (enforced.verdict, shadow.verdict, shadow.unreadable) == ("deny", "deny", False)
        assert "runs a file it writes" in enforced.detail

    @pytest.mark.parametrize("name", MARKED)
    def test_a_text_unknown_or_unread_stays_marked(self, name: str) -> None:
        policy = ShellCommandPolicy(default="allow")
        assert policy.decide(MARKED[name]).verdict == "deny"
        assert policy.decide(MARKED[name], shadow=True).unreadable

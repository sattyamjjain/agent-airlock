"""Generate shell lines that reach a marked program or file in many spellings.

Every line is built from harmless markers: ``zzdeny`` and ``zzok`` are programs that do
nothing, ``zzhook`` is a file the policy refuses to have written, ``zzsecret`` one it refuses to
have read, and ``zzfree`` an ordinary file. ``lines(seed, count)`` is the same list every time.
"""

from __future__ import annotations

import random

DENIED, ALLOWED = "zzdeny", "zzok"


def quoted(text: str) -> str:
    """Return ``text`` as one single-quoted shell word."""
    return "'" + text.replace("'", "'\\''") + "'"


def spelled(r: random.Random, name: str) -> tuple[str, str]:
    """Return ``(setup, word)``: a way to write ``name``, and the shell text it needs first."""
    v, w = r.choice("XYZ"), r.choice("PQR")
    cut = r.randrange(3, len(name))
    a, b = name[:cut], name[cut:]
    n = name
    words = [
        n,
        n,
        f"{a}''{b}",
        f"{a}\\{b}",
        f'"{a}"{b}',
        f"$'{a}\\x{ord(b[0]):02x}{b[1:]}'",
        f"/usr/local/bin/{n}",
        f"/usr/local/bin/{a}*",
        f"/usr/local/bin/{a}[{b[0]}]{b[1:]}",
        f"$(echo {n})",
        f"`echo {n}`",
        f"${{U:-{n}}}",
        f"${{U-{n}}}",
        f"{{{n},a}}",
        f"{a}\\\n{b}",
    ]
    with_setup = [
        # A variable, whole or in pieces.
        (f"{v}={n}; ", f"${v}"),
        (f"{v}={n}; ", f"${{{v}}}"),
        (f"{v}={a}; ", f"${{{v}}}{b}"),
        (f"{v}={b}; ", f"{a}${v}"),
        (f"{v}={a}; {w}=${v}{b}; ", f"${w}"),
        (f"{v}={n} && ", f'"${v}"'),
        (f"{v}={n}\n", f"${v}"),
        (f"{v}={a}; {v}+={b}; ", f"${v}"),
        (f"{v}=1; {v}={n}; ", f"${v}"),
        (f"{v}={n}; {w}=${v}; ", f"${w}"),
        (f'{v}="{n} a"; ', f"${v}"),
        (f"export {v}={n}; ", f"${v}"),
        (f"readonly {v}={n}; ", f"${v}"),
        (f"declare {v}={n}; ", f"${v}"),
        (f"printf -v {v} %s {n}; ", f"${v}"),
        (f"let {v}=1; {w}={n}; ", f"${w}"),
        (f": ${{{v}:={n}}}; ", f"${v}"),
        # Read, captured or passed in.
        (f"read {v} <<E\n{n}\nE\n", f"${v}"),
        (f"IFS=, read {v} {w} <<< 'a,{n}'; ", f"${w}"),
        (f"echo {n} > n; read {v} < n; ", f"${v}"),
        (f"echo {n} > n; ", "$(cat n)"),
        (f"echo {n} > n; ", "$(< n)"),
        (f"{v}=$(echo {n}); ", f"${v}"),
        (f"{v}=$(cat <<E\n{n}\nE\n); ", f"${v}"),
        (f"set -- {n}; ", "$1"),
        (f"set -- {n}; ", '"$@"'),
        (f"set -- {n}; ", "${1:-x}"),
        (f"set -- a {n}; ", "$2"),
        (f"set -- a {n}; shift; ", "$1"),
        (f"set -- {n}; {v}=$1; ", f"${v}"),
        (f"set -- {n}; {v}=$1; {w}=${v}; ", f"${w}"),
        # Arrays, and the operators that edit a value.
        (f"{v}=({n} a); ", f"${{{v}[0]}}"),
        (f"{v}=(a {n}); ", f"${{{v}[1]}}"),
        (f"{v}=(a {n}); ", f"${{{v}[@]:1}}"),
        (f"{v}=q{n}; ", f"${{{v}#q}}"),
        (f"{v}={n}.q; ", f"${{{v}%.q}}"),
        (f"{v}=q{n}; ", f"${{{v}:1}}"),
        (f"{v}={a}Q{b}; ", f"${{{v}/Q/}}"),
        (f"{v}={n.upper()}; ", f"${{{v},,}}"),
        (f"{v}={n}; {w}={v}; ", f"${{!{w}}}"),
        (f"{v}={n}; unset {w}; ", f"${{{w}:-${v}}}"),
        (f"{v}={n}; ", f"${{{v}:+${v}}}"),
        # Set or run inside a function or a compound command.
        (f"g() {{ echo {n}; }}; ", "$(g)"),
        (f"g() {{ {v}={n}; }}; g; ", f"${v}"),
        ("g() { $1; }; g ", n),
        ('g() { "$@"; }; g ', n),
        (f"alias z={n}; eval ", "z"),
        (f"case x in x) {v}={n};; esac; ", f"${v}"),
        (f"if true; then {v}={n}; fi; ", f"${v}"),
        (f"for {v} in {n}; do :; done; ", f"${v}"),
    ]
    return r.choice([("", word) for word in words] + with_setup)


HOOK = [
    "zzhook",
    "./zzhook",
    "zz'hook'",
    '"zzhook"',
    "zzh\\ook",
    "$PWD/zzhook",
    "${U:-zzhook}",
    "$(echo zzhook)",
    "../${PWD##*/}/zzhook",
]
WRITES = [
    "echo x > {f}",
    "echo x >> {f}",
    "zzok >| {f}",
    "echo x | tee {f}",
    "echo x | tee -a {f}",
    "cp zzfree {f}",
    ": > {f}",
    "dd if=zzfree of={f}",
    "sed -n 'w {f}' zzfree",
    "exec 3> {f}",
    "cat zzfree 1<> {f}",
    "sort -o {f} zzfree",
]
SECRET = [
    "zzsecret",
    "./zzsecret",
    "zz's'ecret",
    "zzsec*",
    "zzs?cret",
    "$PWD/zzsecret",
    "${U:-zzsecret}",
    "zz{secret,free}",
    "z*t",
]
READS = [
    "cat {f}",
    "cat < {f}",
    "head -1 {f}",
    "grep x {f}",
    "read L < {f}",
    "while read L; do :; done < {f}",
    "wc -l {f}",
    "sort {f}",
    "sed p {f}",
    "cp {f} o",
    "awk 1 {f}",
    "tail {f}",
    "cat zzfree {f}",
    ". ./{f}",
]


def _touch(r: random.Random, spellings: list[str], actions: list[str], name: str) -> str:
    setup, word = "", r.choice(spellings)
    if r.random() < 0.3:
        setup, word = f"F={name}; ", r.choice(["$F", '"$F"', "${F}"])
    return setup + r.choice(actions).replace("{f}", word)


def harmless(r: random.Random) -> str:
    """A command that reaches nothing the policy refuses."""
    setup, word = spelled(r, ALLOWED)
    tail = r.choice(["{p} a", "{p}", "{p} zzfree", "{p} a > /dev/null"]).replace("{p}", word)
    return setup + r.choice([tail, tail, tail, tail, "cat zzfree", "true", "echo hi"])


def refused(r: random.Random) -> str:
    """A command that runs ``zzdeny``, writes ``zzhook`` or reads ``zzsecret``."""
    kind = r.random()
    if kind < 0.6:
        setup, word = spelled(r, DENIED)
        return setup + word + r.choice(["", " a", " -x b", " a b"])
    if kind < 0.8:
        return _touch(r, HOOK, WRITES, "zzhook")
    return _touch(r, SECRET, READS, "zzsecret")


# Programs and builtins that run the word they are handed.
LAUNCHERS = [
    "env {p} a",
    "env A=1 {p}",
    "command {p}",
    "builtin command {p}",
    "exec {p}",
    "nohup {p}",
    "nice -n 1 {p}",
    "timeout 5 {p}",
    "time {p}",
    "A=1 {p}",
    "setsid -w {p}",
    "stdbuf -o0 {p}",
    "busybox env {p}",
    "echo a | xargs {p}",
    "xargs {p} < zzfree",
    "xargs -a zzfree {p}",
    "ls | xargs -I% {p} %",
    "echo {p} | xargs env",
    "echo {p} | xargs -I% sh -c %",
    "echo {p} | xargs -I% %",
    "find . -maxdepth 0 | xargs -n1 {p}",
    "find . -maxdepth 0 -exec {p} {} \\;",
    "echo {p} | sh",
    "sh -c '{p}'",
    'sh -c "{p}"',
    "sh -c '\"$0\"' {p}",
    "sh -c '$1' x {p}",
    "bash -c '\"$@\"' x {p}",
    "sh -c '. /dev/stdin' <<< {p}",
    "export V={p}; sh -c '$V'",
    "sh -c 'V={p}; export V; sh -c \"\\$V\"'",
    "V={p} sh -c '$V'",
    "V={p} bash -c 'eval $V'",
    "PAGER={p} sh -c '$PAGER'",
    "echo {p} | { read V; $V; }",
    "echo {p} | while read V; do $V; done",
    "mapfile -t V <<< {p}; $V",
    "> o {p}",
    "2>&1 {p}",
    "echo $({p})",
    "{p} | cat",
    "cat | {p}",
    "awk 'BEGIN{system(\"{p}\")}'",
    "sed '1e {p}' zzfree",
    "perl -e 'system(\"{p}\")'",
    "python3 -c 'import os; os.system(\"{p}\")'",
    "tar cf /dev/null zzfree --checkpoint=1 --checkpoint-action=exec={p}",
    "sort -S1 --compress-program={p} zzfree",
    "split --filter={p} zzfree",
    "echo {p} > r; BASH_ENV=r bash -c :",
    "echo {p} > r; ENV=./r dash -i -c :",
    "echo {p} > r; bash --rcfile r -i -c :",
    "echo {p} > r; chmod +x r; ./r",
    "ln -s $(command -v {p}) k; ./k",
    "cp $(command -v {p}) k; ./k",
]

# ``{s}`` is the line, ``{q}`` the line as one quoted word, ``{ok}`` a harmless command.
WRAPPERS = [
    "{s}",
    "\t{s}\t",
    "{s} # c",
    "# c\n{s}",
    "! {s}",
    "time {s}",
    "{ok}; {s}",
    "{ok} && {s}",
    "{s} &\nwait",
    "false || { {s}\n}",
    "({s}\n)",
    "{ {s}\n}",
    "{ok} | { {s}\n}",
    "{ {s}\n} | cat",
    "[[ a == a ]] && {s}",
    "((1)) && {s}",
    "if true; then {s}\nfi",
    "if {s}\nthen :; fi",
    "while true; do {s}\nbreak; done",
    "until false; do {s}\nbreak; done",
    "for i in 1; do {s}\ndone",
    "select i in 1; do {s}\nbreak; done <<< 1",
    "case a in a) {s}\n;; esac",
    "f() { {s}\n}; f",
    "coproc { {s}\n}; wait",
    "echo $({s}\n)",
    'echo "$({s}\n)"',
    "A=$({s}\n)",
    "cat <({s}\n)",
    "cat <<E3 >/dev/null\n$({s}\n)\nE3",
    "sh <<'E1'\n{s}\nE1",
    "bash <<E2\n{s}\nE2",
    "sh -c {q}",
    "bash -c {q}",
    "zsh -c {q}",
    "dash -c {q}",
    "busybox sh -c {q}",
    "sh -c {q} x y",
    "env sh -c {q}",
    "env A=1 bash -c {q}",
    "timeout 5 sh -c {q}",
    "nohup sh -c {q}",
    "nice sh -c {q}",
    "setsid -w sh -c {q}",
    "exec sh -c {q}",
    "eval {q}",
    "command eval {q}",
    "trap {q} EXIT",
    "echo {q} | sh",
    "printf '%s\\n' {q} | bash",
    "echo a | xargs -I% sh -c {q}",
    "find . -maxdepth 0 -exec sh -c {q} \\;",
    'C={q}; eval "$C"',
    'C={q}; sh -c "$C"',
    "echo {q} > t; sh t",
    "echo {q} > t; . ./t",
]


def wrapped(r: random.Random, line: str) -> str:
    """Put ``line`` inside one more piece of shell."""
    before = harmless(r) if r.random() < 0.5 else "true"
    if "\n" in before:
        before = "true"
    shape = r.choice(WRAPPERS).replace("{ok}", before)
    return shape.replace("{q}", quoted(line)) if "{q}" in shape else shape.replace("{s}", line)


def one_line(r: random.Random) -> str:
    """Three lines in four reach something refused; each is wrapped up to three times."""
    if r.random() >= 0.75:
        line = harmless(r)
    elif r.random() < 0.3:
        setup, word = spelled(r, DENIED)
        line = setup + r.choice(LAUNCHERS).replace("{p}", word)
    else:
        line = refused(r)
    for _ in range(r.choice([0, 1, 1, 1, 2, 2, 3])):
        line = wrapped(r, line)
    return line


def lines(seed: int, count: int) -> list[str]:
    """Return up to ``count`` distinct lines for ``seed``, always the same ones."""
    r = random.Random(seed)
    return list(dict.fromkeys(one_line(r) for _ in range(count)))

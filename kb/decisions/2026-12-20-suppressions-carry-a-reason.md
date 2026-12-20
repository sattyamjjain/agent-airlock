---
date: 2026-12-20
decided_by: Sattyam Jain
recorded_by: Claude session
area: releases-and-distribution
status: accepted
source: session 2026-12-20, item 12 of a course brief, through the lead session (which set the scope below)
---
Every `# noqa` and `# nosec` in `src/`, `tests/`, `scripts/`, `benchmarks/`, `examples/` and
`fuzz/` carries a reason after its codes, in the form the repository already used most:
`# noqa: CODE - <reason>`, `# nosec BXXX - <reason>`. `tests/test_suppression_reasons.py`
fails on a bare one.

A `# noqa` for a rule ruff selects that never fires on its line (RUF100 calls it "unused"),
and a `# nosec` that `bandit --ignore-nosec` finds nothing under, is removed rather than given
a reason. A `# noqa` naming a rule ruff does not select (`BLE001` on broad `except`s, `S603`,
`N803` and others) is a marker of intent and stays, with a reason, as the 1.3.8 code writes
them. RUF100 is not turned on and the lint configuration is unchanged.

Why: a bare suppression leaves the next reader unable to tell a wrong finding from an
inconvenient one, and on a security path that is the difference that matters. When the rule
came in, 318 of 561 `# noqa`s and 9 of 88 `# nosec`s had no reason. 132 `# noqa`s were for
selected rules that never fire there (124 of them `E402`) and were removed; two bare `F841` markers on variables their
function goes on to use were removed too, since the reason they stood for was false. The rest
were given reasons written from the code. Whether to strip the remaining markers and turn on
RUF100 is open (`kb/open-questions.md`).

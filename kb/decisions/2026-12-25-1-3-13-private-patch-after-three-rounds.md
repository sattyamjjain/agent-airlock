---
date: 2026-12-25
decided_by: Sattyam Jain (maintainer)
recorded_by: Claude session
area: releases-and-distribution
status: accepted
source: "do everything, make things complete", 2026-12-25, to the plan that named 1.3.13
---
1.3.13 shipped from `release/1.3.x` as a private patch, its fixes on `main` after PyPI had
it: the `ShellCommandPolicy` readings of job queuers, shell openers and GNU `parallel` and
`sem`, the release-age refusal that names what passes, and the escaped log lines. The shell
change had three rounds of the two reviews (bugs, and ways around a fix); the third
round's findings were fixed in 1.3.13, and what the third round found in code older than
the batch went to the next patch.

Why: the batch only adds refusals (0 lines weaker than 1.3.11 on the decision corpus), and
holding it for a fourth round would have kept shipped lines open longer. The three-round
stop is the repository's rule for every security change, not a one-off.

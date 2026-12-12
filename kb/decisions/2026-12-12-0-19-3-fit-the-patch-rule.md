---
date: 2026-12-12
decided_by: Sattyam Jain (maintainer)
recorded_by: Sattyam Jain
area: releases-and-distribution
status: accepted
source: session 2026-12-12 (closing the open questions, "do all the best recommended")
---
0.19.3 fit the patch rule. Its new default refusal, `airlock run` refusing a server command whose installed package is listed as malware, sits on a path that already failed closed: since 0.19.0 `airlock run`'s launch refused malware-listed packages the command would install. A patch may add a refusal there.

Why: `RELEASES.md` lets a patch add an off-by-default check or one that refuses more on a path that already fails closed; the launch check was already a refusing path.

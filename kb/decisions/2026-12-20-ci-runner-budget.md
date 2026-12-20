---
date: 2026-12-20
decided_by: Sattyam Jain
recorded_by: Claude session
area: releases-and-distribution
status: accepted
source: session 2026-12-20, after he asked why CI took so long
---
CI time goes to waiting for a runner, not to tests. The account is on GitHub Free, so at
most 20 jobs run at once across all its repositories, and agent-audit-kit shares them. On
2026-12-20 (06:30 to 11:45 UTC), in 176 of the 183 minutes an Airlock job was waiting, the
account already had 18 to 20 jobs running. Each push to a PR started about 42 jobs, the push
to `main` after a merge ran the same CI again, and the `test` step ran the suite on one of the
runner's 4 cores (14 to 18 minutes). The volume also spent the repository's hourly API
allowance for its Actions token: later that day five CodeQL jobs on one PR and the 1.3.9
release's image attestation failed with "API rate limit exceeded for installation".

He approved three changes, shipped together:

- The `test` job runs the suite with `pytest -n auto` and then the `timing` tests one at a
  time. Four workers with coverage took 3 min 12 s locally, against 14.5 min serially. A test
  that asserts how long something took carries `@pytest.mark.timing`, and a test fails on one
  left unmarked: two latency tests failed under six local workers that day. The timing step
  stays under coverage, with no floor: each of those tests widens its ceiling while coverage
  runs, and the tight ceilings are for a local run. The first CI run of this change ran them
  without coverage and two failed on 3.15 (1.007 ms against 1.0, 2.71 ms against 2.0).
- A newer push to the same PR, or a newer merge to `main`, cancels the CI and CodeQL run it
  replaces.
- A PR runs the 17 `integrations` entries and the five client jobs only when it changes the
  paths they test (the `changes` job). `main`, a nightly run and a manual run always run them.
  `typescript` is a required check: a job skipped by `if` reports success, while a workflow
  skipped by `paths:` leaves its checks pending, so gates use `if`. If `changes` fails, every
  gated job runs.

Not done: running fewer Python versions on a PR (a 3.13-only import break in 1.3.7 was caught
on its PR), and skipping CI (the required checks gate the merge). Moving the account to GitHub
Pro would raise the limit to 40 jobs; that is his billing decision.

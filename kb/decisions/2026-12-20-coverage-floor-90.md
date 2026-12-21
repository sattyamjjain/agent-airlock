---
date: 2026-12-20
decided_by: Sattyam Jain
recorded_by: Claude session
area: releases-and-distribution
status: accepted
source: session 2026-12-20, item 12 of a course brief, through the lead session
---
The coverage floor is 90%, up from 82%. It is enforced by `--cov-fail-under=90` in the `test`
job's coverage step and repeated in `[tool.coverage.report] fail_under` and in the floor the
`docs/distribution/listing.json` proof point states; `test_coverage_floor_is_consistent` in
`tests/test_marketplace_metadata.py` fails when the three differ.

Why: the floor sat ten points under what the suite covers. Every Python leg of CI reported
91.68 to 91.70% on 2026-12-20, and a local run the way CI runs it (four xdist workers,
`-m "not docker and not timing"`, branch coverage, the `test` job's extras) measured 91.70%.
At 82 close to 8,000 statements and branches (of about 81,700) could lose their tests before
CI noticed; at 90 about 1,400 can. 90 is the number the brief asked for and every leg clears
it; a leg that falls under it fails.

The floor reads only the coverage step's own data, per Python version. The `timing` step
after it runs under coverage with `--cov-fail-under=0` and does not append, so a timing test
adds nothing to the number the floor reads.

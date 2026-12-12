---
date: 2026-12-09
decided_by: Sattyam Jain (maintainer), "complete section 1" item "CEL on 3.15"
recorded_by: Sattyam Jain
area: policies-and-presets
status: accepted
source: session 2026-12-09; 0.18.2
---
The `[cel]` extra installs on Python 3.15 as well, requiring `google-re2>=1.1.20261208` there. The 3.15 test skip and the "use Cedar or OPA" note were removed.

Why: `google-re2` published Python 3.15 wheels on 2026-12-08, so the limit had no cause left.

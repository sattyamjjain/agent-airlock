---
date: 2026-12-09
decided_by: Sattyam Jain (maintainer)
recorded_by: Sattyam Jain
area: releases-and-distribution
status: accepted
source: session 2026-12-09
---
Homebrew ships from his own tap repository (`sattyamjjain/homebrew-tap`), not homebrew-core.
conda-forge gets the recipe through staged-recipes (#36055), with him as maintainer. Claude
writes and tests both; he submits.

Why: homebrew-core likely needs more stars than the project has. Staged-recipes is
conda-forge's route for a new package.

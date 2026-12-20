# Governance

agent-airlock is an open-source project under the Apache-2.0 licence. This file says who
decides what, who holds which access, and what happens if the maintainer is unavailable.
It is written for people evaluating whether to depend on the project, so it states the
current position plainly, including its weak spot: there is one maintainer today.

## Roles

| Role | Who | Can |
| --- | --- | --- |
| Maintainer | [@sattyamjjain](https://github.com/sattyamjjain) | Merge pull requests, cut releases, publish security advisories, change repository settings |
| Contributor | Anyone who opens an issue or pull request | Propose changes; see [CONTRIBUTING.md](CONTRIBUTING.md) |

## How decisions are made

- Changes are proposed in public, as issues or pull requests, and decided by the
  maintainer. A decision that is not obvious is explained in the pull request or the
  changelog, so the reasoning stays on the record.
- Security issues are handled privately first, through
  [GitHub private vulnerability reporting](https://github.com/sattyamjjain/agent-airlock/security/advisories/new),
  under the process and response targets in [SECURITY.md](SECURITY.md).
- The project's public plan is [ROADMAP.md](ROADMAP.md). What it supports and for how long
  is [RELEASES.md](RELEASES.md).
- Claims the project makes about itself (benchmark numbers, coverage maps, compatibility)
  are backed by code and tests in the repository, and gated so they fail CI when they
  drift. A proposal that adds a claim brings its evidence.

## Becoming a maintainer

A second maintainer is a goal on the roadmap, and the call for one is open in
[discussion #635](https://github.com/sattyamjjain/agent-airlock/discussions/635). Issues
labelled `good first issue` are a place to start, and
[review wanted](docs/security/review-wanted.md) names the five parsers where outside review
helps most. The path is:

1. A record of merged contributions and reviews over at least three months.
2. Agreement from the existing maintainer.
3. Two-factor authentication on GitHub and PyPI, and a signed agreement to follow
   SECURITY.md's private-disclosure process.

A new maintainer gets merge rights first, and release and advisory rights after a further
release cycle.

## Access and continuity

| Asset | Held by | How it is protected |
| --- | --- | --- |
| GitHub repository (admin) | Maintainer | Two-factor authentication; `main` protected by a ruleset that requires pull requests and passing checks |
| PyPI project | Maintainer | Releases upload through PyPI Trusted Publishing from `publish.yml`; no long-lived upload token is needed |
| Documentation site | GitHub Pages, built by `docs.yml` | No separate account |
| Security advisories | Maintainer | GitHub private vulnerability reporting |

If the maintainer is unreachable for 60 days with open security reports, the project should
be treated as unmaintained: pin the last release, and fork if you need fixes. The Apache-2.0
licence permits that without asking anyone. Adding a second maintainer with release and
advisory rights is how the project intends to remove this single point of failure.

## Code of conduct

Everyone taking part follows [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).

## Changing this file

Changes to governance are made by pull request like any other change, and noted in
`CHANGELOG.md`.

# Releases and support

How agent-airlock versions its releases, which versions get fixes, and how long a
deprecated feature stays. These are commitments for a project with one maintainer; when
one changes, this file and `CHANGELOG.md` say so in the same release.

## Versioning

agent-airlock is pre-1.0. Until 1.0:

- A **minor** release (`0.X.0`) may change or remove public API, after the deprecation
  period below.
- A **patch** release (`0.X.Y`) fixes bugs and security issues, and may add a check that is
  off by default or refuses more input than before on a path that already failed closed.
- Every release is tagged `vX.Y.Z`, published to PyPI through Trusted Publishing with
  PEP 740 attestations, and described in `CHANGELOG.md` under its dated heading.

At 1.0 the project adopts [Semantic Versioning](https://semver.org/): no breaking change
outside a major release.

## Which versions get fixes

| Line | Gets |
| --- | --- |
| Current minor (named in SECURITY.md) | Every fix: bugs, security issues, documentation corrections. |
| Previous minor | Critical and high-severity security fixes for 90 days after the next minor ships. |
| Anything older | Nothing. Upgrade to the current minor. |

The current line is named in [SECURITY.md](SECURITY.md), and a test fails the build if it
disagrees with `pyproject.toml`. Response targets for security reports are in
SECURITY.md: acknowledge within 3 business days, triage within 7 days, fix critical or
high-severity issues within 30 days.

## Deprecations

- A feature to be removed is deprecated first. Deprecation means a `FutureWarning` at the
  point of use (`FutureWarning`, not `DeprecationWarning`, because Python hides the latter
  outside `__main__`), a note in `CHANGELOG.md`, and the replacement named in both.
- It is removed no earlier than **two minor releases** after the release that deprecated
  it, and never in a patch release.
- A setting that stores a value nothing applies is listed in `config._NOT_APPLIED`, warns
  when set, and is removed at 1.0.

## Python support

agent-airlock supports every CPython version that has not reached its end of life, and the
newest release:

- A new CPython version joins the CI matrix and the package classifiers within one release
  of its final release.
- A version that reaches end of life is dropped at the first minor release after that date,
  announced in the release before.

| Python | Status |
| --- | --- |
| 3.10 | End of life 2026-10-01. Supported up to 0.12.x; not supported from 0.13.0. |
| 3.11, 3.12, 3.13 | Supported. |
| 3.14, 3.15 | Supported since 0.12.1 (tested in CI on every pull request). |

## Cadence

There is no fixed calendar. A release ships when a set of fixes or a phase of the
[roadmap](ROADMAP.md) is ready, and every benchmark row in the README must have been
re-run within 30 days of it (`scripts/check_benchmark_freshness.py --release` refuses to
publish otherwise).

## Upgrading

Each minor release's `CHANGELOG.md` section lists what changed in behaviour and what to do
about it. A behaviour that becomes stricter (a check that now refuses input it used to
admit) is called out there even in a patch release.

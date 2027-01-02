# Homebrew formula

`packaging/homebrew/agent-airlock.rb` is the formula published in the project's tap,
[sattyamjjain/homebrew-tap](https://github.com/sattyamjjain/homebrew-tap) (since
9 December 2026). The tap moves to the version that file names when the formula is copied
there, after the pull request that changes it merges. homebrew-core does not carry
agent-airlock.

```console
$ brew install sattyamjjain/tap/agent-airlock
$ airlock --help
```

The formula has no bottles, so Homebrew builds it from the sdist on install.

## How it is built

It follows homebrew-core's pattern for a Python application
([Homebrew's guidance](https://docs.brew.sh/Language-Specific-Formulae)): a virtualenv under
`libexec` from the PyPI sdist, with the console scripts (`airlock`, `airlock-hook`,
`airlock-scan-tools`, `airlock-explain`, `airlock-conformance`) linked into `bin`.

agent-airlock's only core dependency is pydantic. Rather than a resource block for
pydantic and pydantic-core, which would compile pydantic-core with Rust on every source
install, the formula depends on homebrew-core's bottled `pydantic` formula, as
homebrew-core's own pydantic users do:

```ruby
depends_on "pydantic" => :no_linkage
depends_on "python@3.15"

pypi_packages exclude_packages: "pydantic"
```

The closure pip resolves for agent-airlock 0.17.0 to 1.3.15 (whose core dependency is still pydantic alone) is pydantic, pydantic-core,
annotated-types, typing-extensions and typing-inspection, which are exactly the pydantic
formula's own packages; with `exclude_packages: "pydantic"`, `brew update-python-resources`
has no resource block left to generate. Installing an extra (`[mcp]`, `[crypto]`, ...)
into the formula's virtualenv is not supported; use pip for those.

## Checked

On 2 January 2027 (macOS, Apple Silicon, Homebrew 7.0.24), 1.3.15 from the local tap (the
sdist was uploaded 2027-01-01T12:16Z): `brew upgrade --build-from-source` built it from the
sdist (the command took 33 seconds) and pydantic was imported from the pydantic formula's
prefix. `brew test`, `brew audit --strict --formula` and `brew style` passed, and
`brew update-python-resources --print-only` printed no resource block.

On 28 December 2026 (macOS, Apple Silicon, Homebrew 7.0.22), 1.3.14 from the local tap (the
sdist was uploaded 2026-12-27T05:53Z): `brew upgrade --build-from-source` built it from the
sdist (the command took 6 seconds) and pydantic was imported from the pydantic formula's
prefix. `brew test`, `brew audit --strict --formula` and `brew style` passed, and
`brew update-python-resources --print-only` printed no resource block.

On 26 December 2026 (macOS, Apple Silicon, Homebrew 7.0.22), 1.3.13 from the local tap (the
sdist was uploaded 2026-12-25T12:45Z; 1.3.12 was not packaged): `brew upgrade
--build-from-source` built it from the sdist (the command took 62 seconds) and pydantic was
imported from the pydantic formula's prefix. `brew test`, `brew audit --strict --formula` and
`brew style` passed, and `brew update-python-resources --print-only` printed no resource
block. The formula was then pushed to the tap (commit f1724b1); after `brew update`,
`brew uninstall` and `brew install sattyamjjain/tap/agent-airlock` installed it from GitHub in
6 seconds, `brew test` passed, and the installed `__version__` was 1.3.13.

On 24 December 2026 (macOS, Apple Silicon, Homebrew 7.0.22), 1.3.11 from the local tap (the
sdist was uploaded 2026-12-23T13:50Z): `brew upgrade --build-from-source` built it from the
sdist (the command took 25 seconds) and pydantic was imported from the pydantic formula's
prefix. `brew test`, `brew audit --strict --formula` and `brew style` passed, and
`brew update-python-resources --print-only` printed no resource block. The formula was then
pushed to the tap (commit 079431e); after `brew update`, `brew uninstall` and
`brew install sattyamjjain/tap/agent-airlock` installed it from GitHub in 5 seconds,
`brew test` passed, and the installed `__version__` was 1.3.11.

On 23 December 2026 (macOS, Apple Silicon, Homebrew 7.0.22), 1.3.10 from the local tap (the
sdist was uploaded 2026-12-22T07:10Z; 1.3.5 to 1.3.9 were not packaged):
`brew upgrade --build-from-source` built it from the sdist (the command took 32 seconds) and
pydantic was imported from the pydantic formula's prefix. `brew test`,
`brew audit --strict --formula` and `brew style` passed, and
`brew update-python-resources --print-only` printed no resource block. The formula was then
pushed to the tap (commit b65b84c); after `brew update`, `brew uninstall` and
`brew install sattyamjjain/tap/agent-airlock` installed it from GitHub in 6 seconds,
`brew test` passed, and the installed `__version__` was 1.3.10.

On 20 December 2026 (macOS, Apple Silicon, Homebrew 7.0.21), 1.3.4 from the local tap (the
sdist was uploaded 2026-12-19T06:37Z): `brew upgrade --build-from-source` built it from the
sdist in 3 seconds and pydantic was imported from the pydantic formula's prefix. `brew test`,
`brew audit --strict --formula` and `brew style` passed, and
`brew update-python-resources --print-only` printed no resource block. The formula was then
pushed to the tap (commit 2665f4c); after `brew update`, `brew uninstall` and
`brew install sattyamjjain/tap/agent-airlock` installed it from GitHub in 5 seconds,
`brew test` passed, and the installed `__version__` was 1.3.4.

On 20 December 2026 (macOS, Apple Silicon, Homebrew 7.0.21), 1.3.3 from the local tap (the
sdist was uploaded 2026-12-18T23:44Z; 1.3.2 was skipped, since 1.3.3 came out the same day):
`brew upgrade --build-from-source` built it from the sdist in 12 seconds and pydantic was
imported from the pydantic formula's prefix. `brew test`, `brew audit --strict --formula` and
`brew style` passed, and `brew update-python-resources --print-only` printed no resource
block. The formula was then pushed to the tap (commit cc53901); after `brew update`,
`brew uninstall` and `brew install sattyamjjain/tap/agent-airlock` installed it from GitHub
in 5 seconds, `brew test` passed, and the installed `__version__` was 1.3.3.

On 18 December 2026 (macOS, Apple Silicon, Homebrew 7.0.21), 1.3.1 from the local tap (the
sdist was uploaded 2026-12-17T18:05Z): `brew upgrade --build-from-source` built it from the
sdist in 23 seconds and pydantic was imported from the pydantic formula's prefix.
`brew test`, `brew audit --strict --formula` and `brew style` passed, and
`brew update-python-resources --print-only` printed no resource block. The formula was then
pushed to the tap (commit 3061189); after `brew update`, `brew uninstall` and
`brew install sattyamjjain/tap/agent-airlock` installed it from GitHub in 5 seconds,
`brew test` passed, and the installed `__version__` was 1.3.1.

On 17 December 2026 (macOS, Apple Silicon, Homebrew 7.0.21), 1.3.0 from the local tap (the
sdist was uploaded 2026-12-16T18:11Z; 1.2.1 was skipped, since 1.3.0 came out the same day):
`brew upgrade --build-from-source` built it from the sdist in 26 seconds and pydantic was
imported from the pydantic formula's prefix. `brew test`, `brew audit --strict --formula`
and `brew style` passed, and `brew update-python-resources --print-only` printed no resource
block. The formula was then pushed to the tap (commit 4d7733c); after `brew update`,
`brew uninstall` and `brew install sattyamjjain/tap/agent-airlock` installed it from GitHub
in 4 seconds, `brew test` passed, and the installed `__version__` was 1.3.0.

On 16 December 2026 (macOS, Apple Silicon, Homebrew 7.0.21), 1.2.0 from the local tap (the
sdist was uploaded 2026-12-15T08:21Z): `brew upgrade --build-from-source` built it from the
sdist in 13 seconds and pydantic was imported from the pydantic formula's prefix.
`brew test`, `brew audit --strict --formula` and `brew style` passed, and
`brew update-python-resources --print-only` printed no resource block. The formula was then
pushed to the tap (commit 4915911); after `brew update`, `brew uninstall` and
`brew install sattyamjjain/tap/agent-airlock` installed it from GitHub in 6 seconds,
`brew test` passed, and the installed `__version__` was 1.2.0.

On 15 December 2026 (macOS, Apple Silicon, Homebrew 7.0.21), 1.1.0 from the local tap (1.0.0
was skipped, since 1.1.0 came out the same day; the sdist was uploaded 2026-12-13T17:46Z):
`brew upgrade --build-from-source` built it from the sdist and pydantic was imported from the
pydantic formula's prefix. `brew test`, `brew audit --strict --formula` and `brew style`
passed, and `brew update-python-resources --print-only` printed no resource block. The formula was then pushed to the tap (commit f9ca30a); after `brew update`,
`brew uninstall` and `brew install sattyamjjain/tap/agent-airlock` installed it from GitHub,
`brew test` passed, and the installed `__version__` was 1.1.0.

On 12 December 2026 (macOS, Apple Silicon, Homebrew 7.0.20), 0.19.0 from the local tap
(0.18.3 was skipped, since 0.19.0 came out the same day): `brew upgrade --build-from-source`
built it from the sdist in 4 seconds, pydantic was imported from the pydantic formula's
prefix, and `brew test`, `brew audit --strict --formula` and `brew style` passed. The
formula was then pushed to the tap (commit 185a40c, a day after the 2026-12-11 14:37 UTC
upload), and at 14:46 UTC `brew update` (Homebrew 7.0.21) brought the local tap to that
commit. `brew uninstall` and `brew install sattyamjjain/tap/agent-airlock` built 0.19.0 from
the sdist in 62 seconds, `brew test` passed, the installed `__version__` was 0.19.0, and
`brew update-python-resources --print-only` printed no resource block.

On 11 December 2026 (macOS, Apple Silicon, Homebrew 7.0.20), 0.18.2 from the tap:
`brew upgrade` built it from the sdist in 26 seconds, pydantic was imported from the
pydantic formula's prefix, and `brew test`, `brew audit --strict --formula` and `brew style`
passed. After the formula was pushed to the tap and `brew update` left the local tap at
GitHub's `main`, `brew uninstall` and `brew install sattyamjjain/tap/agent-airlock`
installed it again, `brew test` passed, and the installed package reported `__version__`
0.18.2.

On 9 December 2026 (macOS, Apple Silicon, Homebrew 7.0.20), 0.18.1 from the local tap:
`brew install --build-from-source`, `brew test`, `brew audit --strict --formula` and
`brew style` passed. After the tap was pushed, `brew untap`, `brew tap sattyamjjain/tap`
and `brew install sattyamjjain/tap/agent-airlock` installed it from GitHub, `brew test`
passed, and the installed package reported `__version__` 0.18.1.

Earlier the same day, from a local tap:
`brew install --build-from-source` built 0.18.0 in 12 seconds, `brew test` passed (the
installed `__version__`, `airlock --help`, and `airlock policy check` on a valid and an
invalid file), and `brew audit --strict` reported nothing. pydantic was imported from the
pydantic formula's prefix, not the virtualenv. The tap was then removed. 0.17.0 passed the
same checks on 8 December 2026 (Homebrew 7.0.19, 37 seconds).

`brew update-python-resources --print-only` first ran on 11 December 2026, for 0.18.2 a
day after its upload, and printed no resource block, as the closure above predicts. Before
that it had not run: on 8 December it refused because 0.17.0 had been on PyPI for under a day (it resolves with pip's
`--uploaded-prior-to=P1D`); on 9 December Homebrew 7.0.20 refused to load a formula from a
local tap that had not been marked trusted (`brew trust`).

`tests/test_packaging_0_18_0.py` holds the formula to the release: its URL, version and
sha256 must be the PyPI sdist's, and the conda-forge recipe must build the same sdist.

## Updating it for a release

Move `url` and `sha256` to the new sdist (PyPI's JSON API,
`https://pypi.org/pypi/agent-airlock/<version>/json`, lists both), run
`brew update-python-resources` one day or more after the upload (it should still produce
no resource block), and `brew test`. Then copy the formula to `Formula/agent-airlock.rb`
in sattyamjjain/homebrew-tap. The tap carries the workflows `brew tap-new` generates:
`brew test-bot` on pushes to `main` and on pull requests, a manual bottle-publishing
workflow, and a daily `brew bump` run (`--open-pr`). That run leaves a release alone for its
first day on PyPI: on 10 December 2026 it reported 0.18.2 as "in release cooldown", and the
formula was moved by hand the next day.

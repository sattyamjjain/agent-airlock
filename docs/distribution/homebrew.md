# Homebrew formula

`packaging/homebrew/agent-airlock.rb` is a formula for a Homebrew tap. No tap is
published: copy it into a tap of your own (`brew tap-new <user>/<tap>`, then the
formula into its `Formula/` directory).

```console
$ brew install --build-from-source <user>/<tap>/agent-airlock
$ airlock --help
```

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

The closure pip resolves for agent-airlock 0.17.0 and 0.18.0 (whose core dependency is still pydantic alone) is pydantic, pydantic-core,
annotated-types, typing-extensions and typing-inspection, which are exactly the pydantic
formula's own packages; with `exclude_packages: "pydantic"`, `brew update-python-resources`
has no resource block left to generate. Installing an extra (`[mcp]`, `[crypto]`, ...)
into the formula's virtualenv is not supported; use pip for those.

## Checked

On 9 December 2026 (macOS, Apple Silicon, Homebrew 7.0.20), from a local tap:
`brew install --build-from-source` built 0.18.0 in 12 seconds, `brew test` passed (the
installed `__version__`, `airlock --help`, and `airlock policy check` on a valid and an
invalid file), and `brew audit --strict` reported nothing. pydantic was imported from the
pydantic formula's prefix, not the virtualenv. The tap was then removed. 0.17.0 passed the
same checks on 8 December 2026 (Homebrew 7.0.19, 37 seconds).

`brew update-python-resources` has not been run on this formula. On 8 December it refused
because 0.17.0 had been on PyPI for under a day (it resolves with pip's
`--uploaded-prior-to=P1D`); on 9 December Homebrew 7.0.20 refused to load a formula from a
local tap that had not been marked trusted (`brew trust`). The closure above is from pip's
own report.

`tests/test_packaging_0_18_0.py` holds the formula to the release: its URL, version and
sha256 must be the PyPI sdist's, and the conda-forge recipe must build the same sdist.

## Updating it for a release

Move `url` and `sha256` to the new sdist (PyPI's JSON API,
`https://pypi.org/pypi/agent-airlock/<version>/json`, lists both) one day or more after the
upload, run `brew update-python-resources` (it should still produce no resource block),
and `brew test`.

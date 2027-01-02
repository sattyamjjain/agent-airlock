# conda-forge recipe

`packaging/conda-forge/recipe.yaml` is a recipe for agent-airlock 1.3.15 in conda-forge's
v1 recipe format (CEP 13, built by rattler-build), the format of staged-recipes'
[`recipes/example-v1`](https://github.com/conda-forge/staged-recipes/tree/main/recipes/example-v1).
It was submitted on 9 December 2026 as
[conda-forge/staged-recipes#36055](https://github.com/conda-forge/staged-recipes/pull/36055),
which is under review; agent-airlock is not on conda-forge until that pull request merges
and its feedstock publishes a build. The pull request still carries 0.18.1: it moves to a
newer release only if a reviewer asks for one, and after it merges the feedstock's bot opens
the version bumps.

- `noarch: python`, built from the PyPI sdist with `pip install . --no-deps
  --no-build-isolation` and `hatchling` in `host`.
- Run dependencies: `python >=${{ python_min }}` and `pydantic >=2.0,<3.0`, the same
  specifier as `pyproject.toml`. `python_min` is conda-forge's global pin (3.11 when this
  was written, equal to `requires-python`), so the recipe sets none
  ([conda-forge's noarch guidance](https://conda-forge.org/docs/how-to/basics/noarch/)).
- The five console scripts are listed under `build.python.entry_points`, so a noarch
  install recreates them for its platform.
- Tests: import `agent_airlock` and `airlock_hook_client` with `pip check`, at
  `python_min` and at the newest Python, then run `airlock --help`,
  `airlock policy check --schema`, `airlock-scan-tools --help` and `airlock-hook --help`.

## Checked

Built on 2 January 2027 (1.3.15, with rattler-build 0.82.0; in December 2026, 1.3.14 on 28 December, 1.3.13 on 26 December, 1.3.11 on 24 December, 1.3.10 on 23 December; 1.3.4 and 1.3.3 on 20 December, 1.3.1 on 18 December, 1.3.0 on 17 December, 1.2.0 on 16 December, 1.1.0 on 15 December, 0.19.0 on 12 December, 0.18.2 on 11 December, 0.18.1 and 0.18.0 on 9 December, 0.17.0 on 8 December, with rattler-build 0.81.0; 0.18.3, 1.0.0, 1.2.1 and 1.3.2 were skipped, since 0.19.0, 1.1.0, 1.3.0 and 1.3.3 came out the same days, and 1.3.5 to 1.3.9 and 1.3.12 were not built) from conda-forge on macOS, Apple
Silicon, against the conda-forge channel, with a variant file setting `python_min` to
`"3.11"` as the global pinning does:

```console
$ rattler-build build --recipe recipe.yaml --variant-config variants.yaml -c conda-forge
...
 ✔ all tests passed!
 Artifact: .../noarch/agent-airlock-1.3.15-pyhf69ad22_0.conda (1.89 MiB)
```

The import tests and `pip check` passed under Python 3.11.18 and 3.15.3, and every script
test passed. conda-forge's own linter (`conda-smithy recipe-lint`) was not run.

`tests/test_packaging_0_18_0.py` holds the recipe to the project: the sdist and sha256 the
Homebrew formula uses, PyPI's sha256 for that release, pydantic as the only run dependency
with `pyproject.toml`'s specifier, and `[project.scripts]` as the entry points.

## Submitting it

staged-recipes#36055 adds this recipe as `recipes/agent-airlock/recipe.yaml`, with the
header comment shortened, and names `sattyamjjain` under `recipe-maintainers`, who agreed
in the pull request to maintain the feedstock. Once it merges, conda-forge creates
`conda-forge/agent-airlock-feedstock`, and later releases are bumped there (its bot opens
the pull requests); this file then stays as the reference copy.

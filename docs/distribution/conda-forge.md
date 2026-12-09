# conda-forge recipe

`packaging/conda-forge/recipe.yaml` is a recipe for agent-airlock 0.18.0 in conda-forge's
v1 recipe format (CEP 13, built by rattler-build), the format of staged-recipes'
[`recipes/example-v1`](https://github.com/conda-forge/staged-recipes/tree/main/recipes/example-v1).
It has not been submitted to staged-recipes.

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

Built on 9 December 2026 (0.18.0; 0.17.0 on 8 December) with rattler-build 0.81.0 (from conda-forge) on macOS, Apple
Silicon, against the conda-forge channel, with a variant file setting `python_min` to
`"3.11"` as the global pinning does:

```console
$ rattler-build build --recipe recipe.yaml --variant-config variants.yaml -c conda-forge
...
 ✔ all tests passed!
 Artifact: .../noarch/agent-airlock-0.18.0-pyhf69ad22_0.conda (1.23 MiB)
```

The import tests and `pip check` passed under Python 3.11.18 and 3.15.2, and every script
test passed. conda-forge's own linter (`conda-smithy recipe-lint`) was not run.

`tests/test_packaging_0_18_0.py` holds the recipe to the project: the sdist and sha256 the
Homebrew formula uses, PyPI's sha256 for that release, pydantic as the only run dependency
with `pyproject.toml`'s specifier, and `[project.scripts]` as the entry points.

## Submitting it

A submission copies the recipe to `recipes/agent-airlock/recipe.yaml` in a fork of
[conda-forge/staged-recipes](https://github.com/conda-forge/staged-recipes) and opens a
pull request; each person named under `recipe-maintainers` has to agree to maintain the
feedstock. Move `version` and `sha256` to the newest release first.

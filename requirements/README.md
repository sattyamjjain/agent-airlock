# Hash-pinned tool locks

The tools CI and the release run install from these files with
`pip install --require-hashes -r requirements/<name>.txt`, so a moved version or a
replaced upload fails the job instead of running. Each `.txt` is compiled from the `.in`
beside it (`docs.txt` from `pyproject.toml`'s core and `[docs]` extra plus
`build-backend.in`, so the editable install runs without build isolation):

```console
$ uv pip compile --universal --python-version 3.11 --generate-hashes requirements/lint.in -o requirements/lint.txt
$ uv pip compile --universal --python-version 3.11 --generate-hashes --extra docs pyproject.toml requirements/build-backend.in -o requirements/docs.txt
```

Dependabot updates them weekly. `tests/test_supply_chain_pins.py` fails when a lock no
longer satisfies its input, the docs lock misses a docs or core requirement, a workflow
names a lock that is gone, or a lock is no longer used.

Dependabot does not compile with `--universal --python-version 3.11`, so its lock can drop a
pin that only older Pythons need (a `python_full_version < '3.13'` marker). CI's `security`
job dry-run installs every lock on Python 3.11 with `--require-hashes`, so such a pull
request fails there. Recompile it with the command in the lock's header (adding
`--upgrade-package <name>` to move only the bumped package).

What is not pinned, on purpose: the package's own dependencies in the test, integration,
bare-install, docker-sandbox and TypeScript jobs. Those jobs resolve the newest releases the
package allows, which is what a user installing it gets.

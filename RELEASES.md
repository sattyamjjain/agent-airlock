# Releases and support

How agent-airlock versions its releases, which versions get fixes, and how long a
deprecated feature stays. These are targets for a project with one maintainer, not a
contract; when one changes, this file and `CHANGELOG.md` say so in the same release.

## Versioning

agent-airlock follows [Semantic Versioning](https://semver.org/) from 1.0.0. A version is
`MAJOR.MINOR.PATCH`:

- A **major** release (`2.0.0`) may change or remove the covered surface, after a minor
  release deprecated what it changes (see Semantic versioning from 1.0.0 below).
- A **minor** release (`1.X.0`) adds features and may deprecate. It may change or remove a
  provisional name after the deprecation period below, never a stable one.
- A **patch** release (`1.X.Y`) fixes bugs and security issues, and may add a check that is
  off by default or refuses more input than before on a path that already failed closed.
- Every release is tagged `vX.Y.Z`, published to PyPI through Trusted Publishing with
  PEP 740 attestations, and described in `CHANGELOG.md` under its dated heading.
- Each GitHub release carries a CycloneDX SBOM of the core install (not the optional extras), `SHA256SUMS` of the built files and, since
  0.18.2, a Sigstore bundle (`<file>.sigstore.json`) for the wheel and for the sdist.

Before 1.0.0 a minor release (`0.X.0`) could change or remove public API after the
deprecation period, and 1.0.0 removed what the 0.x releases had deprecated for it.

## Verifying a release

`publish.yml` signs the wheel and the sdist keyless with Sigstore: the signing certificate
names that workflow at the release's tag, and the signature is recorded in the Rekor
transparency log. To check a file you downloaded from the GitHub release or from PyPI,
fetch its bundle from the release and verify it with
[sigstore-python](https://github.com/sigstore/sigstore-python):

```console
$ V=0.18.2
$ curl -LO "https://github.com/sattyamjjain/agent-airlock/releases/download/v$V/agent_airlock-$V-py3-none-any.whl.sigstore.json"
$ python -m pip install sigstore
$ python -m sigstore verify github agent_airlock-$V-py3-none-any.whl \
    --bundle agent_airlock-$V-py3-none-any.whl.sigstore.json \
    --cert-identity "https://github.com/sattyamjjain/agent-airlock/.github/workflows/publish.yml@refs/tags/v$V" \
    --repository sattyamjjain/agent-airlock --trigger release --ref "refs/tags/v$V"
```

The same works for `agent_airlock-$V.tar.gz`. `SHA256SUMS` lists the digest of every built
file, and the `airlock serve` image is signed with cosign
([docs/doors/serve.md](docs/doors/serve.md) has its verify command).

## Semantic versioning from 1.0.0

These rules apply from 1.0.0 to every later release.

From 1.0.0, a change that breaks the covered surface ships only in a major release
(`2.0.0`, `3.0.0`), and only after a minor release has deprecated it.

What it covers:

- **Python names marked stable** in the public API reference
  ([`docs/reference/public-api.md`](docs/reference/public-api.md), generated from
  `src/agent_airlock/_api_status.py`): the package-root names whose status is stable, and
  the names that page lists for each stable submodule. Each keeps resolving from that
  path, and its existing parameters, fields and members keep their meaning. Adding an
  optional parameter, a field with a default or an enum member is not a breaking change.
- **The policy file schema `policy_v1`** (`src/agent_airlock/schemas/policy_v1.json`,
  printed by `airlock policy check --schema`): its keys keep their meaning, and a file
  valid under it stays valid. A new schema version gets a new name.
- **The door wire schemas `door/v1`** (`src/agent_airlock/schemas/door/v1/`, the check
  request and the verdict): a request valid under `v1` stays valid, and every verdict
  keeps to the `v1` schema. A change a `v1` client could not handle gets a new schema
  version.
- **The `airlock` command line**: its subcommands and their flags.
- **Audit record fields**: the fields an audit log record carries (`AuditRecord`) keep
  their names and types. New fields may be added.

What it does not cover:

- names marked provisional or internal on the public API page, names with a leading
  underscore, and a submodule's names that the page does not list;
- the text of log messages;
- the exact wording of a refusal (its `error` text and its `fix_hints`);
- a check that refuses input an earlier release admitted, on a path that already failed
  closed: that is a fix, and `CHANGELOG.md` calls it out (see Upgrading);
- the contents of the dated data snapshots (pricing tables, advisory lists), which a
  release refreshes as new dated files.

How a breaking change happens:

- A stable name or behaviour that will change is deprecated first, in a minor release:
  a `FutureWarning` at the point of use names the replacement, and `CHANGELOG.md` and the
  public API page say so. It changes or goes in a major release after that minor, no
  earlier.
- A provisional name may change or go in a minor release, after the deprecation period
  below.
- Which lines get fixes stays as stated under Which versions get fixes: the current minor,
  and the previous minor for critical and high-severity security fixes for 90 days.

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
- A stable name or behaviour is removed only in a major release, after a minor release
  deprecated it. A provisional one may change or go in a minor release no earlier than
  **two minor releases** after the release that deprecated it. Nothing is removed in a
  patch release.
- A setting that stores a value nothing applies is listed in `config._NOT_APPLIED` and
  warns when set, so it never reads as protection; it is then removed like any other
  deprecated setting. 1.0.0 removed the six the list held, and an `airlock.toml` key or
  environment variable that still names one is refused rather than ignored.
- A name the package root stops exporting still resolves from the root through the
  package's `__getattr__`, with a `FutureWarning` that names the import path to use and the
  earliest release that removes it. The public API page lists each one (0.18.0), and the
  names 1.0.0 removed from the root with the import to use instead.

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

- **One patch release a week, on Friday (UTC).** Every fix ready by then ships in it; a
  week with nothing ready ships nothing.
- **Outside that release** ships only a fix for a high or critical security issue, or for
  one that is already public or exploited. A medium or low one waits for the Friday
  release, and its advisory is published with it.
- **At most one minor release per calendar month.**
- **A patch release ships only for** a fix to a privately reported security issue, a
  correctness bug, or a CVE regression fixture that changes no default. No feature ships in
  a patch release.
- The TypeScript, Go, Java, .NET and Rust clients move with a release, and Homebrew and
  conda-forge a day after it reaches PyPI.
- Every benchmark row in the README must have been re-run within 30 days of a release
  (`scripts/check_benchmark_freshness.py --release` refuses to publish otherwise). A row is
  re-run, never re-dated, so a release can wait on a row. The one exception is the multi-harness
  prompt-injection row, a dated snapshot that says so and is not refreshed monthly.

The weekly release holds from 25 December 2026. From 19 December security fixes shipped as
soon as they were ready, and five patch releases went out in about 20 hours. Before that
there was no fixed calendar, and 1.0.0 and three minor releases shipped in the same week.

## Upgrading

Each minor release's `CHANGELOG.md` section lists what changed in behaviour and what to do
about it. A behaviour that becomes stricter (a check that now refuses input it used to
admit) is called out there even in a patch release.

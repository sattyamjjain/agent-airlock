# `airlock policy check`: is this policy file valid?

`airlock policy check` reads a [policy file](../guide/policy-file.md) and builds everything
in it that does not need a ref. Run it in CI on every change to the file.

```console
$ airlock policy check policy.toml
OK policy.toml (sha256 424e9f8add69edc7298c2a7ee0145f27a79b4e408664a80add271cc042419b68)
  loads with refs= naming: approver, no_drop
$ airlock policy check broken.toml
FAIL broken.toml: require_agent_id: Input should be a valid boolean
$ echo $?
1
```

A file that uses no refs builds completely, and the line under `OK` is its policy digest,
the one `SecurityPolicy.freeze()` records.

## Options

| Option | |
| --- | --- |
| `FILE` | the `.toml` or `.json` policy file |
| `--json` | print `{"file", "ok", "errors", "refs_needed", "policy_digest", "sha256"}` |
| `--schema` | print the policy file's JSON Schema and exit |

## Exit codes

| Code | |
| --- | --- |
| 0 | the file is valid |
| 1 | it is not; each problem is printed, naming where |
| 2 | no file was named |

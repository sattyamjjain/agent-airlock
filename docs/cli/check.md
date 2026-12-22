# `airlock check`: decide one tool call

`airlock check` reads an [`airlock.check/v1`](../doors/decision-api.md) request on stdin
(or `--input FILE`), decides it under a [policy file](../guide/policy-file.md), and prints
one `airlock.verdict/v1` line. The tool never runs.

```console
$ echo '{"schema": "airlock.check/v1", "tool": {"name": "Bash"}, "arguments": {}}' \
    | airlock check --policy policy.toml
{"block_reason": "policy_violation", "decision": "deny", ...}
$ echo $?
1
```

Each run is one process, so a setting that counts across calls (rate limits, sequence and
run guards, budgets, the effect guard) would start fresh every time and never apply. Such
a policy is refused unless `--stateless-ok` says you know; use
[`airlock serve`](serve.md) for it. A relative path in the request is read in the
directory `airlock check` runs in: run it where the tool will open the path. Logs go to
stderr; stdout carries only the verdict.

## Options

| Option | |
| --- | --- |
| `--policy FILE` | the policy file; default `$AIRLOCK_POLICY_FILE` |
| `--input FILE` | read the request from `FILE`; `-` (default) is stdin |
| `--agent-id ID` | the caller's identity; default `$AIRLOCK_AGENT_ID`, never read from the request |
| `--stateless-ok` | decide under a policy with cross-call settings anyway |

## Exit codes

| Code | |
| --- | --- |
| 0 | allow |
| 1 | deny or ask |
| 2 | the request, the policy or the command line could not be read (`{"error": ...}` on stderr): over 1 MiB, a repeated key, `NaN`, a number past a double's range or an integer longer than 4,300 digits, nesting past 32 levels, not an `airlock.check/v1` request |

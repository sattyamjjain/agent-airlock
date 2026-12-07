# Results, alerts and audit retention

Three opt-in settings from 0.17.0 that cover the far side of a call: what a result may be,
who hears about refusals, and how long the audit log keeps them.

## Output policy

```python
from agent_airlock import AirlockConfig
from agent_airlock.output_policy import OutputPolicy

config = AirlockConfig(output_policy=OutputPolicy(
    max_structured_chars=50_000,             # a dict/list result longer than this as JSON
    check_return_type=True,                  # the result must match the tool's return annotation
    confidential_markers=("CONFIDENTIAL", "INTERNAL ONLY"),
))
```

or in a policy file, `[airlock.output_policy]` with the same keys. It runs after masking
and the tool-output trust guard. A result it refuses is withheld, since the tool has already
run, and the caller gets a refusal with `block_reason` `output_refused` and a fix hint.

- `max_structured_chars`: `max_output_chars` truncates a string, but a structured result
  cannot be cut without changing its type, so one past this limit is withheld instead.
- `check_return_type`: the result is validated (pydantic, lax) against the tool's return
  annotation. A tool with no return annotation, or one that cannot be read, is refused
  rather than skipped; annotate it `Any` to opt that tool out.
- `confidential_markers`: whole words or phrases, any case, in the result's text and keys.

A deferred result (a generator, a coroutine) is not checked: its values arrive after the
call returns.

## Alerts

`on_blocked` is called on every refusal. `AlertRouter` is a ready one:

```python
from agent_airlock.alerts import AlertRouter, AlertRule, log_sink, webhook_sink

config = AirlockConfig(on_blocked=AlertRouter(
    [
        AlertRule("refusal-burst", threshold=10, window_seconds=300, per="agent"),
        AlertRule("secrets", block_reasons=frozenset({"argument_secret"}), threshold=1),
    ],
    sink=webhook_sink("https://alerts.example.com/airlock"),
))
```

Each rule counts the refusals it matches (by block reason, tool globs, and per tool, per
agent or overall) in a sliding window, sends one alert at its threshold, and starts
counting again. `quarantine=True` on a rule also [quarantines](../cli/quarantine.md) the
agent it fired on (pass the router a `QuarantineStore`). A sink that raises is logged and
never stops a call. Counts are per process.

## Audit retention

```python
AirlockConfig(audit_max_bytes=50_000_000, audit_backup_count=10, audit_retention_days=90)
```

`audit_max_bytes` rotates the log into `<log>.1` .. `<log>.<audit_backup_count>`;
`audit_retention_days` deletes rotated files older than that. Both are `[airlock]` keys in a
policy file. Rotation is for a log one process owns; when several processes write one
file, rotate it with an external tool (`logrotate`) instead.

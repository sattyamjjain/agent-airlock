# `airlock audit export`: audit records as SIEM events

`airlock audit export` reads an `@Airlock` audit log and writes each record as an
[OCSF](../observability/ocsf.md) 1.10.0 API Activity event or a
[Microsoft Sentinel ASIM](../observability/sentinel-asim.md) AgentEvent 1.0.0 row, one
JSON object per line. Nothing is sent anywhere: ship the output with your own pipeline
([recipes](../observability/collector-recipes.md)).

```console
$ airlock audit export --log airlock_audit.json --format ocsf --since 1d --output today.ocsf.jsonl
wrote 412 ocsf events -> today.ocsf.jsonl
```

## Options

| Option | |
| --- | --- |
| `--log FILE` | the audit log (JSON Lines) |
| `--format ocsf\|asim` | the schema |
| `--since WHEN` | only records at or after this moment: `<N>d` or `<N>h` before now, an ISO 8601 date or datetime (as for `airlock audit summarize`) |
| `--host NAME` | the host name to report (default: this machine's) |
| `--output FILE` | write here instead of stdout |

A malformed line, a record whose timestamp does not read as one (an event is never dated
with the time of the export) and a record that cannot be converted are skipped and counted
on stderr; header and blank lines are skipped. A number JSON cannot carry (`NaN`, an
infinite duration) is left out of the event rather than written as invalid JSON.

## Exit codes

| Code | |
| --- | --- |
| 0 | every record exported |
| 1 | exported, but some records were skipped (counted on stderr) |
| 2 | the log cannot be read, `--since` cannot be read, or the output cannot be written |

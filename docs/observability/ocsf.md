# OCSF export

`airlock audit export --format ocsf --log airlock_audit.json` writes each audit record as
an [OCSF](https://schema.ocsf.io/) 1.10.0 event, one JSON object per line
(`agent_airlock.siem.to_ocsf`). A SIEM that speaks OCSF (Amazon Security Lake, Splunk,
and others) can ingest the file as it is; [shipping recipes](collector-recipes.md) cover
the pipeline.

The event is class **API Activity** (`class_uid` 6003, `category_uid` 6, Application
Activity) with the **Security Control** profile for the decision and, when the record
names an OpenTelemetry span, the **Trace** profile. OCSF has no tool-execution activity,
so the event is `activity_id` 99 (Other) with `activity_name` "Tool Execution", as the
class requires for 99. The agent is the actor's user with `type_id` 99 and `type`
"AI Agent", the mapping the OWASP Agent Observability Standard uses.

| Attribute | Value |
| --- | --- |
| `activity_id` | `99` |
| `activity_name` | `Tool Execution` |
| `category_uid` | `6` |
| `class_uid` | `6003` |
| `type_uid` | `600399` (`class_uid * 100 + activity_id`) |
| `time` | When the call ended, epoch milliseconds |
| `severity_id` | `1` (Informational) when allowed, `3` (Medium) when refused |
| `status_id` / `status` | `1` Success when allowed, `2` Failure when refused |
| `status_detail` | On a refusal: the block reason (`policy_violation`, `path_violation`, ...) |
| `action_id` / `action` | `1` Allowed or `2` Denied (Security Control) |
| `disposition_id` / `disposition` | `1` Allowed or `2` Blocked (Security Control) |
| `is_alert` | `true` on a refusal |
| `actor` | `user`: `uid` and `name` the agent id (`unknown` when the record has none), `type_id` 99, `type` "AI Agent"; `session.uid` the session id when there is one |
| `api` | `operation`: the tool's name |
| `src_endpoint` | `hostname`: the machine the export ran on, or `--host` |
| `metadata` | `version` "1.10.0"; `product` (`name` and `vendor_name` "agent-airlock", `version`); `log_name` "airlock_audit"; `uid` (SHA-256 of the record, the same on every export); `profiles`; `correlation_uid` the session id |
| `trace` | When the record has a span: `uid` the trace id, `span` (`uid`, `start_time`, `end_time`) |
| `message` | The record's error message, when it has one |
| `unmapped` | `airlock`: what OCSF has no field for: `block_reason`, `rule_id`, `policy_layer`, `honeypot`, `shadow_refusals`, `guard_note`, `stripped_args`, `sanitized_count`, `truncated`, `effect`, `standing_grant`, `tool_origin`, `tool_definition_digest`, `delegation_chain`, `approvals`, `amplification_verdict`, `duration_ms`, each only when set |

The audit record's argument and result previews are not exported. `message` is the
refusal's error text as the record holds it, which can name the path or host a call was
refused for. The OCSF version is pinned: a new OCSF release is adopted in
a minor release, with a note in `CHANGELOG.md`.

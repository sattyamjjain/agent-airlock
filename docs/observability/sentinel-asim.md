# Microsoft Sentinel (ASIM)

`airlock audit export --format asim --log airlock_audit.json` writes each audit record as
a row of the ASIM **Agent Event** schema (`EventSchema` "AgentEvent", version 1.0.0), one
JSON object per line (`agent_airlock.siem.to_asim`). Send it to a custom table with the
Logs Ingestion API ([recipes](collector-recipes.md)) and normalize it with the parser
below.

| Field | Value |
| --- | --- |
| `EventCount` | `1` |
| `EventStartTime` / `EventEndTime` | When the call started and ended (ISO 8601, UTC) |
| `EventType` | `ToolExecution` (the Agent Event schema sets no list of values) |
| `EventResult` | `Success` when allowed, `Failure` when refused |
| `EventResultDetails` | On a refusal: the block reason |
| `EventSeverity` | `Informational` when allowed, `Medium` when refused |
| `EventProduct` / `EventVendor` | `Airlock` / `agent-airlock` |
| `EventProductVersion` | The agent-airlock version |
| `EventSchema` / `EventSchemaVersion` | `AgentEvent` / `1.0.0` |
| `EventUid` | SHA-256 of the record, the same on every export |
| `EventSessionId` | The record's session id, when it has one |
| `SrcAgentId` / `SrcAgentName` | The record's agent id, when it has one |
| `ToolName` | The tool's name |
| `DvcHostname` | The machine the export ran on, or `--host` |
| `EventErrorDetails` | The record's error message, when it has one |
| `AdditionalFields` | `decision` (`allow` or `deny`) and, when set, `block_reason`, `rule_id`, `policy_layer`, `honeypot`, `shadow_refusals`, `guard_note`, `duration_ms`, `trace_id`, `span_id` and the record's other attribution fields |

ASIM allocates vendor and product names, and agent-airlock has none: `EventVendor` and
`EventProduct` are its own names, which an ASIM unifying parser may not recognize until
Microsoft lists them.

## A parser

A sample `ASimAgentEventAirlock` parser for a custom table named `AirlockAgentEvents_CL`
whose columns are the fields above. It is a starting point, not tested against a
workspace: adjust the table and column names to your ingestion.

```kql
let ASimAgentEventAirlock = (disabled: bool = false) {
    AirlockAgentEvents_CL
    | where not(disabled)
    | extend
        EventStartTime = todatetime(EventStartTime),
        EventEndTime = todatetime(EventEndTime),
        AdditionalFields = todynamic(AdditionalFields)
    | extend Decision = tostring(AdditionalFields.decision)
    | project-reorder TimeGenerated, EventResult, ToolName, SrcAgentId, Decision
};
ASimAgentEventAirlock
| where EventResult == "Failure"
| summarize Refusals = count() by ToolName, tostring(AdditionalFields.block_reason)
```

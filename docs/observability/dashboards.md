# Dashboards and SIEM rules

agent-airlock ships starting points for three tools under `deploy/` (0.18.0):

| File | What it is |
| --- | --- |
| `deploy/dashboards/grafana/agent-airlock.json` | A Grafana dashboard over the [telemetry metrics](telemetry.md), read from Prometheus |
| `deploy/dashboards/datadog/agent-airlock.json` | A Datadog dashboard (the body of the Dashboard API's `POST /api/v1/dashboard`) over the same metrics, sent to Datadog over OTLP |
| `deploy/sentinel/*.yaml` | Five Microsoft Sentinel scheduled analytics rules over the [ASIM AgentEvent rows](sentinel-asim.md) that `airlock audit export --format asim` writes |

The dashboards need `AirlockConfig(telemetry="otel")` and an OpenTelemetry SDK your
application sets up ([telemetry](telemetry.md)); the rules need the exported audit rows in
a Log Analytics table ([shipping recipes](collector-recipes.md)). Every metric, label, tag
and column these files name is one agent-airlock emits: `tests/test_dashboards_0_18_0.py`
runs guarded calls with the SDK, reads back what was emitted, and fails when a file names
anything else, so renaming a metric or a field breaks the build rather than a dashboard.

## The metric names in each backend

Airlock records three instruments ([semantic conventions](semconv.md#metrics)). A
Prometheus exporter renames them by the OpenTelemetry specification's rules for OTLP to
Prometheus: characters other than letters, digits and `_` become `_`, a unit is added as a
word suffix (`s` becomes `seconds`, a unit in braces such as `{call}` is dropped), a
monotonic sum gets `_total`, and a histogram becomes `_bucket`, `_sum` and `_count`
series. Attribute keys become labels the same way
([specification](https://opentelemetry.io/docs/specs/otel/compatibility/prometheus_and_openmetrics/)).
Datadog's OTLP mapping turns data point attributes into tags, and its examples keep a
metric's dotted name, adding suffixes only for a histogram's extra series
([OTLP metric types](https://docs.datadoghq.com/metrics/open_telemetry/otlp_metric_types/)).

| OpenTelemetry | Prometheus | Datadog | Labels or tags |
| --- | --- | --- | --- |
| `airlock.tool.calls` (counter, `{call}`) | `airlock_tool_calls_total` | `airlock.tool.calls` (count) | `gen_ai.tool.name`, `airlock.decision` |
| `airlock.tool.blocks` (counter, `{call}`) | `airlock_tool_blocks_total` | `airlock.tool.blocks` (count) | `gen_ai.tool.name`, `airlock.block_reason` |
| `airlock.tool.duration` (histogram, `s`) | `airlock_tool_duration_seconds_bucket`, `_sum`, `_count` | `airlock.tool.duration` (distribution) | `gen_ai.tool.name`, `airlock.decision` |

In Prometheus the labels are `gen_ai_tool_name`, `airlock_decision` and
`airlock_block_reason`. `airlock.decision` is `allow`, `deny`, `error` (the call raised
before its audit record was written) or `unknown` (it wrote none); `airlock.block_reason`
is a `BlockReason` value. These lines are what `opentelemetry-exporter-prometheus` 0.67b1
(with `opentelemetry-sdk` 1.46.1) exposed for one allowed and one refused call:

```text
airlock_tool_calls_total{airlock_decision="allow",gen_ai_tool_name="lookup",otel_scope_name="agent-airlock",...} 1.0
airlock_tool_calls_total{airlock_decision="deny",gen_ai_tool_name="delete_all",otel_scope_name="agent-airlock",...} 1.0
airlock_tool_blocks_total{airlock_block_reason="policy_violation",gen_ai_tool_name="delete_all",otel_scope_name="agent-airlock",...} 1.0
airlock_tool_duration_seconds_count{airlock_decision="allow",gen_ai_tool_name="lookup",otel_scope_name="agent-airlock",...} 1.0
```

### Duration buckets

`airlock.tool.duration` is in seconds. Since 0.18.0 its instrument advises second-scale
bucket boundaries (`telemetry.DURATION_BUCKETS`: 0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25,
0.5, 1, 2.5, 5 and 10 seconds), so the p95 panels below read real percentiles. Before
0.18.0 the SDK's millisecond-sized defaults (0, 5, 10 ... 10000) applied, and every call
under 5 seconds landed in one bucket. The mean duration panels divide `_sum` by `_count`
and are exact either way. A View in your SDK setup still overrides the advice, if you want
other boundaries:

```python
from opentelemetry import metrics
from opentelemetry.sdk.metrics import MeterProvider
from opentelemetry.sdk.metrics.view import ExplicitBucketHistogramAggregation, View

duration_buckets = View(
    instrument_name="airlock.tool.duration",
    aggregation=ExplicitBucketHistogramAggregation(boundaries=(0.01, 0.1, 1, 10)),
)
metrics.set_meter_provider(MeterProvider(metric_readers=[reader], views=[duration_buckets]))
```

## Grafana

Import `deploy/dashboards/grafana/agent-airlock.json` into Grafana (its dashboard import
screen, or the HTTP API's `POST /api/dashboards/db` with `{"dashboard": ..., "overwrite":
true}`). It asks for a Prometheus data source (`$datasource`) and a tool filter (`$tool`,
from `label_values(airlock_tool_calls_total, gen_ai_tool_name)`), and has ten panels:
guarded calls, refused calls, the refusal ratio, calls that raised or wrote no record,
calls per second by decision, refusals per second by block reason, the most refused tools,
refusals by tool and reason, mean call duration by tool, and p95 call duration by tool.

It was imported into Grafana 13.3.2 (`grafana/grafana:13.3.2`) through
`POST /api/dashboards/db`, read back through both `GET /api/dashboards/uid/agent-airlock`
and the `dashboard.grafana.app/v1` API, and each panel's query was run through Grafana's
data source proxy against Prometheus 3.16.0 scraping a process making guarded calls: every
panel returned data.

## Datadog

Send the metrics over OTLP (the Datadog Agent's OTLP intake, or the OpenTelemetry
Collector's `datadog` exporter), then create the dashboard from
`deploy/dashboards/datadog/agent-airlock.json` with the Dashboard API
(`POST /api/v1/dashboard`). The queries assume the defaults the Collector's `datadog`
exporter documents in its
[example configuration](https://github.com/open-telemetry/opentelemetry-collector-contrib/blob/9f282230e6e45e7a6c8768495f56819dcd34d6fc/exporter/datadogexporter/examples/collector.yaml):
a cumulative monotonic sum reported as a Datadog count
(`sums.cumulative_monotonic_mode: to_delta`) and a histogram as a distribution
(`histograms.mode: distributions`), which is what the `p95:` and `avg:` duration queries
read. Its eight widgets show guarded calls, refused
calls, the refusal ratio, calls by decision, refusals by block reason, the most refused
tools, and mean and p95 call duration by tool.

The file was checked against Datadog's own API client models (`datadog-api-client` 2.62.0
resolves every widget to its typed definition, and refuses a wrong `display_type` or
`data_source`). It has not been created in a Datadog organization, so the query strings
themselves are unverified against Datadog's query engine.

## Microsoft Sentinel

The rules read the custom table `AirlockAgentEvents_CL` that the
[Fluent Bit recipe](collector-recipes.md#fluent-bit-to-microsoft-sentinel) fills, whose
columns are the ASIM fields `airlock audit export --format asim` writes. Each rule's time
window is `TimeGenerated`, which the data collection rule's transform must set. Change the
table name in each `query` if yours differs.

| File | Fires when | Severity | Maps to |
| --- | --- | --- | --- |
| `AirlockRefusalBurst.yaml` | one agent has 20 or more refusals in an hour | Medium | Execution |
| `AirlockShellSyntaxRefused.yaml` | a refusal with block reason `tool_arg_sink` | Medium | Execution, T1059 Command and Scripting Interpreter |
| `AirlockSensitiveDataInToolArguments.yaml` | a refusal with block reason `argument_secret` | High | Credential Access, T1552 Unsecured Credentials |
| `AirlockEgressRefused.yaml` | a refusal with block reason `network_blocked` or `endpoint_blocked` | Medium | Command and Control, T1071 Application Layer Protocol |
| `AirlockHoneypotAnswered.yaml` | a refusal a honeypot answered with fake success | High | Discovery |

The ATT&CK mappings are this project's reading of what each refusal can indicate, checked
against the technique pages on attack.mitre.org; they are not a vendor's classification.
Every rule runs hourly over the last hour, maps `DvcHostname` to a Host entity, and puts
the agent id and tool in custom details. No Sentinel data connector exists for
agent-airlock, so `requiredDataConnectors` is empty.

The files use the field set of the Azure-Sentinel repository's detection templates, as
its template validator reads them
([`ScheduledTemplateInternalModel`](https://github.com/Azure/Azure-Sentinel/blob/11562e36738666bfba05b1c19f077d6b8560c68f/.script/tests/detectionTemplateSchemaValidation/Models/ScheduledTemplateInternalModel.cs)):
the test checks the required keys, the enumerations, the time ranges, the entity
identifiers and that each technique's tactic is listed. The KQL has not been run against a
Log Analytics workspace.

### The same conditions over OCSF

To port a rule to a SIEM that stores the [OCSF export](ocsf.md) instead, the ASIM columns
the rules read correspond to these OCSF attributes (both written by
`agent_airlock.siem`):

| ASIM column | OCSF attribute |
| --- | --- |
| `EventResult == "Failure"` | `disposition_id` 2 (Blocked), `action_id` 2 (Denied) |
| `EventResultDetails` | `status_detail` |
| `ToolName` | `api.operation` |
| `SrcAgentId` | `actor.user.uid` |
| `EventSessionId` | `actor.session.uid` |
| `DvcHostname` | `src_endpoint.hostname` |
| `AdditionalFields.honeypot`, `.rule_id`, `.policy_layer` | `unmapped.airlock.honeypot`, `.rule_id`, `.policy_layer` |
| `EventErrorDetails` | `message` |

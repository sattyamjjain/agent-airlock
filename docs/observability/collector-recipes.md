# Shipping audit events to a SIEM

agent-airlock writes JSON Lines: the audit log itself, or the same records converted with
[`airlock audit export`](../cli/audit-export.md) to [OCSF](ocsf.md) or
[Sentinel ASIM](sentinel-asim.md). Any log shipper can tail them. These are starting
points for the OpenTelemetry Collector (contrib distribution) and Fluent Bit; the
component names are each project's, and the values in angle brackets are yours.

## OpenTelemetry Collector

Tail the file and parse each line as JSON:

```yaml
receivers:
  filelog/airlock:
    include: [/var/log/airlock/airlock_ocsf.jsonl]
    start_at: beginning
    operators:
      - type: json_parser
```

Then pick an exporter.

```yaml
exporters:
  splunk_hec:
    token: ${env:SPLUNK_HEC_TOKEN}
    endpoint: https://<splunk-host>:8088/services/collector
    sourcetype: airlock:ocsf
  elasticsearch:
    endpoints: [https://<elastic-host>:9200]
    logs_index: airlock-ocsf
  datadog:
    api:
      key: ${env:DD_API_KEY}

service:
  pipelines:
    logs:
      receivers: [filelog/airlock]
      exporters: [splunk_hec]
```

Under `AirlockConfig(telemetry="otel")` the spans and metrics go through your
OpenTelemetry pipeline directly ([telemetry](telemetry.md)); the audit record's `trace_id`
and `span_id` join a record to its span.

## Fluent Bit to Microsoft Sentinel

Fluent Bit's `azure_logs_ingestion` output sends the ASIM rows to a custom table through a
data collection rule:

```ini
[INPUT]
    Name   tail
    Path   /var/log/airlock/airlock_asim.jsonl
    Parser json

[OUTPUT]
    Name           azure_logs_ingestion
    Match          *
    client_id      <app id>
    client_secret  <secret>
    tenant_id      <tenant id>
    dce_url        https://<endpoint>.ingest.monitor.azure.com
    dcr_id         <dcr immutable id>
    table_name     AirlockAgentEvents_CL
```

## Keeping the trail

Export on a schedule (`--since` takes `1h`, `1d` or a date) and keep what you ship in
write-once storage at the destination (an object lock or an immutable index): agent-airlock
cannot make a remote copy tamper-evident. The [decision log](../guide/decision-record.md)
is hash-chained on the machine that writes it.

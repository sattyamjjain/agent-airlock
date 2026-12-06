# Telemetry: a span for every guarded call

`AirlockConfig(telemetry="otel")` (0.15.0) makes each call through `@Airlock` an
OpenTelemetry span, `execute_tool {tool}`, with the GenAI tool attributes and Airlock's
decision, plus three metrics. It is off by default.

```console
$ pip install "agent-airlock[otel]" opentelemetry-sdk opentelemetry-exporter-otlp
```

```python
from opentelemetry import trace
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import BatchSpanProcessor
from opentelemetry.exporter.otlp.proto.grpc.trace_exporter import OTLPSpanExporter

from agent_airlock import Airlock, AirlockConfig, SecurityPolicy

provider = TracerProvider()
provider.add_span_processor(BatchSpanProcessor(OTLPSpanExporter()))
trace.set_tracer_provider(provider)  # your application's setup, not Airlock's


@Airlock(config=AirlockConfig(telemetry="otel"), policy=SecurityPolicy(allowed_tools=["*"]))
def lookup(city: str) -> str: ...
```

In a policy file: `[airlock]` then `telemetry = "otel"`.

What you get:

- a span per call, current while the tool runs, so the tool's own spans nest under it;
- `airlock.decision`, and on a refusal `airlock.block_reason`, `airlock.rule_id`,
  `airlock.policy_layer` and `error.type`; `gen_ai.tool.call.id`,
  `gen_ai.conversation.id` and `gen_ai.agent.id` from the call's `AirlockContext`;
- `airlock.tool.duration`, `airlock.tool.calls` and `airlock.tool.blocks`;
- the span's `trace_id` and `span_id` in the call's audit record and, with a decision log,
  in its decision entry.

Airlock uses the API only and never sets a global provider: with no SDK configured the
spans go nowhere and cost almost nothing. Tool arguments and results are never recorded.
A failure inside OpenTelemetry never decides a call: the call runs untraced. The full list
of names, and the two other span sources (the audit exporter and the observability
provider), is on [OTel semantic conventions](semconv.md).

# Sanitizer API

PII and secret detection and masking.

## sanitize_output

```python
from agent_airlock import sanitize_output
```

### Signature

Generated from the source at build time, so it cannot drift from the code.

::: agent_airlock.sanitizer.sanitize_output
    options:
      show_root_heading: true
      show_root_toc_entry: false
      heading_level: 4
      members: false

`@Airlock` does not go through this conversion for a dict, list, tuple or set result: it masks
the values and dictionary keys and keeps the type. See
[What Gets Masked](../guide/sanitization.md#what-gets-masked).

### Example

```python
from agent_airlock import sanitize_output

content = "Email: john@example.com, API: sk-abcdefghij0123456789"
result = sanitize_output(content, mask_pii=True, mask_secrets=True)

print(result.content)
# "Email: j***@example.com, API: sk-abcd...6789"

print(result.detection_count)
# 2
```

To choose the strategy for a type:

```python
from agent_airlock import MaskingStrategy, SensitiveDataType, sanitize_output

result = sanitize_output(
    "john@example.com",
    mask_config={SensitiveDataType.EMAIL: MaskingStrategy.FULL},
)
print(result.content)
# "[REDACTED]"
```

## SanitizationResult

```python
from agent_airlock import SanitizationResult
```

### Attributes

| Attribute | Type | Description |
|-----------|------|-------------|
| `content` | `str` | Sanitized content |
| `detection_count` | `int` | Number of items masked |
| `detections` | `list[dict]` | Details of each detection (below) |
| `was_truncated` | `bool` | Whether `max_chars` truncated the content |
| `original_length` | `int` | Length of the text before masking |
| `sanitized_length` | `int` | Length of `content` |

### Detections

Each entry in `detections` is a dict:

| Key | Description |
|-----|-------------|
| `type` | The data type, such as `"email"` or `"api_key"` |
| `value` | The detected text |
| `full_match` | The whole text the pattern matched |
| `masked_as` | What it was replaced with |
| `start`, `end` | Its position in the original text |

## WorkspacePIIConfig

```python
from agent_airlock import WorkspacePIIConfig
```

### Signature

Generated from the source at build time, so it cannot drift from the code.

::: agent_airlock.sanitizer.WorkspacePIIConfig
    options:
      show_root_heading: true
      show_root_toc_entry: false
      heading_level: 4
      members: false

### Example

```python
from agent_airlock import WorkspacePIIConfig, sanitize_with_workspace_config

config = WorkspacePIIConfig(
    workspace_id="enterprise",
    allow_email_domains=["company.com"],
    custom_patterns={
        "employee_id": r"EMP-\d{6}",
    },
)

result = sanitize_with_workspace_config("alice@company.com, bob@gmail.com, EMP-123456", config)
print(result.content)
# "alice@company.com, b***@gmail.com, [REDACTED]"
```

## sanitize_with_workspace_config

```python
from agent_airlock import sanitize_with_workspace_config
```

### Signature

Generated from the source at build time, so it cannot drift from the code.

::: agent_airlock.sanitizer.sanitize_with_workspace_config
    options:
      show_root_heading: true
      show_root_toc_entry: false
      heading_level: 4
      members: false

## StreamingAirlock

```python
from agent_airlock import StreamingAirlock
```

### Signature

Generated from the source at build time, so it cannot drift from the code.

::: agent_airlock.streaming.StreamingAirlock
    options:
      show_root_heading: true
      show_root_toc_entry: false
      heading_level: 4
      members: false

### Example

```python
from agent_airlock import StreamingAirlock, AirlockConfig

config = AirlockConfig(sanitize_output=True, mask_pii=True)
streaming = StreamingAirlock(config)

def my_generator():
    yield "Email: john@example.com"
    yield "More content..."

for chunk in streaming.wrap_generator(my_generator()):
    print(chunk)
# "Email: j***@example.com"
# "More content..."
```

### State

```python
streaming = StreamingAirlock(config)
wrapped = streaming.wrap_generator(gen)

# After consuming...
print(streaming.state.truncated)
print(streaming.state.total_chunks)
print(streaming.state.total_chars)
print(streaming.state.sanitized_count)
```

## create_streaming_wrapper

```python
from agent_airlock import create_streaming_wrapper
```

### Signature

Generated from the source at build time, so it cannot drift from the code.

::: agent_airlock.streaming.create_streaming_wrapper
    options:
      show_root_heading: true
      show_root_toc_entry: false
      heading_level: 4
      members: false

### Example

```python
from agent_airlock import create_streaming_wrapper, AirlockConfig

config = AirlockConfig(sanitize_output=True, mask_pii=True)

def my_stream(query: str):
    yield f"Results for {query}..."
    yield "email: user@example.com"

wrapped = create_streaming_wrapper(my_stream, config)

for chunk in wrapped(query="test"):
    print(chunk)
# "Results for test..."
# "email: u***@example.com"
```

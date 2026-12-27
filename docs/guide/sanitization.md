# PII & Secret Masking

Agent-Airlock detects and masks sensitive data in tool outputs.

## Why Sanitize Outputs?

LLMs can leak sensitive data through:
- Conversation history
- Training data extraction
- Prompt injection attacks
- Logging and monitoring

Sanitizing outputs prevents accidental exposure.

## Quick Start

```python
from agent_airlock import Airlock, AirlockConfig

config = AirlockConfig(
    sanitize_output=True,
    mask_pii=True,
    mask_secrets=True,
)

@Airlock(config=config)
def get_customer(customer_id: int) -> dict:
    return {
        "name": "John Doe",
        "email": "john@example.com",
        "ssn": "123-45-6789",
    }

result = get_customer(customer_id=123)
# Returns (default masking strategies):
# {
#     "name": "John Doe",
#     "email": "j***@example.com",
#     "ssn": "[REDACTED]"
# }
```

## What Gets Masked

- **A string result** is masked and, past `max_output_chars`, truncated.
- **A dict, list, tuple or set** is masked value by value and keeps its type.
  Dictionary keys are masked too; when two keys mask to the same string, the later ones
  get a ` (2)`, ` (3)` suffix, so no value is dropped. It is never truncated, because
  truncating its serialized form would hand back a different type.
- **An MCP tool result** (`mcp.types.CallToolResult`, FastMCP's `ToolResult`: a model with
  `content` and `structured_content` / `structuredContent`) is rebuilt with `model_copy`
  and keeps its type: each text block's `text`, the structured content and `_meta` are
  masked, and so is the raw `CallToolResult` a FastMCP `ToolResult` keeps for the wire.
  Other content blocks (an image, an embedded resource) are left as they are, and what
  was found in them is reported as not masked. Until 0.10.29 an MCP result was returned
  unmasked, like any other object.
- **Any other object** (a Pydantic model, a dataclass) is returned as it is, since
  rebuilding it with masked fields could break its own invariants. It is read both as its
  `str()` and as it serializes (`model_dump_json()`, which includes `Field(repr=False)`
  fields; a dataclass field by field), and what was detected in it is logged as
  `output_sensitive_data_unmasked` and returned as a warning that says it was *not*
  masked. With `AirlockConfig(withhold_unmaskable_output=True)` such a result, or a
  container holding one, is refused as `output_unreadable` instead, after the tool ran;
  the CVE-2026-21520 and CVE-2026-75130 injection presets turn it on. The same goes for a value inside a dict, list, tuple or set that the
  walk cannot rebuild (bytes, a model, a dataclass, a deque...): it is left as it is, and
  what was found in it is reported as not masked. Return a dict or a string to have it
  masked. Numbers no detector can match (under nine digits, or a float with a fractional
  part) are not read, so a result full of numbers stays fast; `bytes` are decoded, and the
  first 100,000 characters of a value are read.
- **A value whose text cannot be read** (its `str()` raises, as an ORM row bound to a closed
  session does) is returned as it is, unchecked, with a warning that says so.
- **A result nested too deeply to rebuild** is refused as `output_unreadable` rather than
  returned unmasked.

The audit record's `result_preview` is masked like its `args_preview`, whatever
`sanitize_output` is set to.

Until 0.10.11 only string results were masked. Every other result was reported as
masked, in the log, the warnings and the audit record, and returned raw. Until 0.10.28
dictionary keys were left alone, a value the walk could not rebuild was skipped without a
warning, and `result_preview` held the raw text when output masking was off or the result
was returned unmasked; an unreadable value, or a result too deep to walk, escaped the call
as an exception after the tool had run.

## Sensitive Data Types

"Masked As" is what `@Airlock` returns, using each type's default strategy.

The detectors for ASCII-shaped values (email, phone, card, IP, API and AWS keys, JWT, and
the India types) read word boundaries the ASCII way, so a value written right next to
Devanagari, Arabic, Hebrew, Thai or Bengali text (`ईमेलbob@example.com`) is masked like a
space-separated one; until 0.10.29 it was not. A no-break or other Unicode space between
the groups of a number still counts as a separator. A chained address
(`bob-@list.dan@ex.org`) is masked whole.

### PII (Personally Identifiable Information)

Masked when `mask_pii=True` (the default).

| Type | Pattern Example | Masked As |
|------|-----------------|-----------|
| Email | `john@example.com` | `j***@example.com` |
| Phone | `555-123-4567` | `555***567` |
| SSN | `123-45-6789` | `[REDACTED]` |
| Credit Card | `4111111111111111` | `**** **** **** 1111` |
| IP Address | `192.168.1.100` | `192***100` |

A card number may be split by one consistent `-` or space (`4111-1111-1111-1111`,
`4111 1111 1111 1111`). `pii_locales=["in"]` adds Aadhaar, PAN, UPI ID, IFSC, Devanagari names and Indian
mobile numbers.

### Secrets

Masked when `mask_secrets=True` (the default).

| Type | Pattern Example | Masked As |
|------|-----------------|-----------|
| API Key | `sk-abcdefghijklmnopqrstuvwxyz` | `sk-abcd...wxyz` |
| AWS Key | `AKIAIOSFODNN7EXAMPLE` | `AKIAIOS...MPLE` |
| Password | `password=secret123`, `{"api_key": "..."}` | `password=[REDACTED]` |
| JWT | `eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ4In0.abc` | `eyJhbGciOi...[JWT]` |
| Bearer token | `Authorization: Bearer a8Fk29dLqP0zXv7R` | `Authorization: Bearer [REDACTED]` |
| Connection String | `postgres://user:pass@host` | `[REDACTED]` |
| Private Key | `-----BEGIN PRIVATE KEY-----` | `[REDACTED]` |
| Environment dump | three or more `API_KEY=...` lines | each value `[REDACTED]` |

Detection is by known shape. An API key is an OpenAI key (legacy `sk-...`, or
`sk-proj-`/`sk-svcacct-`/`sk-admin-`), an Anthropic `sk-ant-...` key, a Google `AIza` key, a
GitHub `ghp_`/`gho_`/`ghu_`/`ghs_`/`ghr_`/`github_pat_` token or a Slack `xox` token; a
shorter or unrecognised key passes through. Since 0.10.29 the GitHub and Slack prefixes match
in any case with a body of at least 20 (GitHub) or 10 (Slack) token characters, and an AWS
`AKIA` id matches in lowercase too (its 16-character body still fixed). An environment dump is
three or more `KEY=VALUE` lines (`export` allowed) or JSON `"key": "value"` pairs whose key ends
in `_KEY`, `_TOKEN`, `_SECRET` or `_PAT` or contains `PASSWORD`, in any case: each such value
is masked whatever it looks like. A password is the value (8+ characters) after `=` or `:`
and a label: `password`, `passwd`, `pwd`, `secret`, `token`, `api_key`, `access_key`,
`private_key` or `client_secret` (`_` or `-` optional), also at the end of a longer name
(`OPENAI_API_KEY`, `refreshToken`) and with a JSON key's closing quote after it, so
`{"password": "..."}` is masked (since 0.10.36; before, the quote stopped the match). A quoted
value is read to its closing quote, spaces included. Only the value is masked; the label stays.
A `token` after `page`, `next`, `continuation`, `sync` or `skip` (`nextPageToken`, AWS's
`NextToken`) is a page cursor and is left alone, so an agent can still read the next page.
A bearer token is the 16+ characters after `Bearer` (since 0.10.36); a JWT there keeps the
JWT rule's partial mask. The private-key rule masks the whole PEM block, or the header and the
base64 lines after it when the `END` line is missing.

A dict, list, tuple or set result is masked string by string, so a value is read apart from
the key it sits under. Since 0.10.36 a string of 8+ characters under a key that ends with one
of the labels above (`password`, `api_key`, `refreshToken`, but not `nextPageToken`) is masked
whole with the password strategy, as `"password": "..."` is in text: until then
`{"password": "hunter2hunter2"}` came back from `@Airlock` unmasked.

## Masking Strategies

`@Airlock` masks each type with its default strategy, the one the tables above show:
`FULL` for SSN, password, bearer token, private key and connection string, `TYPE_ONLY` for IFSC, and
`PARTIAL` for the rest. `AirlockConfig` has no strategy setting. To choose a strategy, run
the standalone sanitizer with a `mask_config` mapping:

```python
from agent_airlock import MaskingStrategy, SensitiveDataType, sanitize_output

def mask_email(strategy: MaskingStrategy) -> str:
    config = {SensitiveDataType.EMAIL: strategy}
    return sanitize_output("john@example.com", mask_config=config).content

# Full redaction
mask_email(MaskingStrategy.FULL)       # [REDACTED]

# Partial masking (the default for email)
mask_email(MaskingStrategy.PARTIAL)    # j***@example.com

# Type only
mask_email(MaskingStrategy.TYPE_ONLY)  # [EMAIL]

# Hash (for correlation)
mask_email(MaskingStrategy.HASH)       # [HMAC:3f9a8c2e1b7d4065]
```

The mapping replaces the defaults: a type you leave out of it is masked `FULL`.

`HASH` is an HMAC-SHA256 tag of 16 hex characters under a key (0.10.29). Until then it was an
unkeyed sha256 cut to 8 characters, which anyone could recompute for every phone number or PAN
and so reverse. Pass the request's key as `hash_key=` so one value gets one tag for the whole
request (joins keep working); without one, each call makes its own key, so tags from two calls
cannot be joined. `sanitize_structured` uses one key for a whole structure. Pass
`reverse_map={}` to have it filled with each tag and the value it stands for: that map is for
the host, never for the model.

## Known secret values

Detectors find a secret by its label (`token: ...`) or its shape (`sk-...`, `AKIA...`). A
value with neither passes: `vault returned 4f9a...`, a dashed key, a password on its own.
When you handed the tool that value yourself (an environment variable, a vault read), give
it to the sanitizer and it is masked wherever it appears:

```python
from agent_airlock import Airlock, AirlockConfig, sanitize_output

sanitize_output(f"vault returned {token}", known_secrets=[token]).content
# 'vault returned [REDACTED]'

config = AirlockConfig(known_secret_env=("VAULT_TOKEN",))  # read at each call


@Airlock(config=config)
def read_secret(path: str) -> str: ...
```

Each value is matched exactly, URL-encoded (upper- or lower-case escapes) and base64-encoded
(standard and URL-safe, with or without padding), and since 0.20.0 also as `repr`, `ascii`,
a JSON string and `unicode_escape` show it (a backslash, newline, tab or quote is escaped
there) and with surrounding whitespace stripped (a secret read from a file ends in a
newline), when that leaves 8 characters or more. It is masked as a `password` (`[REDACTED]`
by default) while `mask_secrets` is on. A base64 blob that encodes the value together with
other text, such as a Basic auth header, is not matched. The detection carries the type and
the span, never the value; the sanitizer never logs it, a HASH tag for it is not put in
`reverse_map`, and `AirlockConfig` leaves `known_secrets` out of its repr. A value shorter
than 8 characters would mask ordinary words, so it is ignored, with one warning per call.
Since 0.20.0 the values are masked in the audit log too, whatever `mask_secrets` says: the
argument and result previews, a stripped ghost argument's preview and the record's `error`
(a refusal can quote an argument, such as a refused path), and in the log lines that
quote an argument through `audit.masked_for_log`: `@Airlock`'s refusal line, a refused path
or URL, and the eval and stdio guards' snippets. Until then those went through the default detectors only, so a known
value passed as an argument, or returned with `sanitize_output=False`, reached the audit
file. `@Airlock` masks them for the duration of each call, and in every step of a
generator, coroutine or lazy iterator the tool returns; a call made inside another masks
the outer call's values too. An argument's name is masked as its value is: a ghost
argument or a `**kwargs` key named by a known secret does not reach the record or a log
line.

## Hidden HTML

`AirlockConfig(strip_hidden_html=True)` (0.10.29) removes the parts of an HTML result a person
cannot see before it is masked: elements an inline style hides (`display:none`,
`visibility:hidden`, `opacity:0`, `font-size:0`, a `text-indent` of -100 or more units), the
`hidden` attribute, and comments. Text with the `sr-only`, `visually-hidden` or
`visuallyhidden` class is kept, since a screen reader reads it. Only inline styles are read: a
stylesheet rule that hides an element is not. `sanitize_output(..., strip_hidden_html=True)`
does the same for one string.

## Arguments, Not Only Results

Masking covers what a tool returns. To screen what the model passes in, see
[Secrets in tool arguments](argument-secrets.md).

## Selective Detection

`AirlockConfig` switches detection by group: `mask_pii`, `mask_secrets` and
`pii_locales`. To enable or disable specific data types, use the standalone functions:

```python
from agent_airlock import (
    SensitiveDataType, WorkspacePIIConfig, mask_sensitive_data, sanitize_with_workspace_config,
)

text = "john@example.com, SSN 123-45-6789, card 4111111111111111"

# Only mask specific types
masked, detections = mask_sensitive_data(
    text,
    types=[SensitiveDataType.SSN, SensitiveDataType.CREDIT_CARD],
)
# john@example.com, SSN [REDACTED], card **** **** **** 1111

# Mask all except specific types
config = WorkspacePIIConfig(
    workspace_id="ops",
    disabled_types=[SensitiveDataType.IP_ADDRESS],
)
sanitize_with_workspace_config("host 10.0.0.12, owner ops@example.com", config).content
# host 10.0.0.12, owner o***@example.com
```

## Workspace-Specific Rules

For multi-tenant applications. `sanitize_with_workspace_config` returns a
`SanitizationResult`; the masked text is its `content`.

```python
from agent_airlock import MaskingStrategy, WorkspacePIIConfig, sanitize_with_workspace_config

# Enterprise workspace: Don't mask internal emails
enterprise_config = WorkspacePIIConfig(
    workspace_id="acme-corp",
    allow_email_domains=["acme.com", "acme.internal"],
)

# Sales workspace: Mask competitor emails
sales_config = WorkspacePIIConfig(
    workspace_id="sales",
    mask_email_domains=["competitor1.com", "competitor2.com"],
)

# HR workspace: Custom patterns
hr_config = WorkspacePIIConfig(
    workspace_id="hr",
    custom_patterns={
        "employee_id": r"EMP-\d{6}",
        "salary": r"\$\d{1,3}(?:,\d{3})*(?:\.\d{2})?",
    },
    custom_strategies={
        "salary": MaskingStrategy.FULL,
    },
)

# Apply workspace config
content = "Contact: alice@acme.com or bob@competitor1.com"
result = sanitize_with_workspace_config(content, sales_config)
# result.content == "Contact: alice@acme.com or b***@competitor1.com"
```

A custom pattern is masked as `[REDACTED]`, or as `[EMPLOYEE_ID]` (its name in capitals)
when its strategy is `TYPE_ONLY`.

## Phone Number Filtering

Allow specific phone prefixes:

```python
from agent_airlock import WorkspacePIIConfig, sanitize_with_workspace_config

config = WorkspacePIIConfig(
    workspace_id="support",
    allow_phone_prefixes=["+1800", "1800", "+1888"],  # Toll-free
)

content = "Call us: 1-800-555-1234 or 555-123-4567"
result = sanitize_with_workspace_config(content, config)
# result.content == "Call us: 1-800-555-1234 or 555***567"
```

## Output Truncation

Limit the size of string results to prevent token bloat (structured results are
masked but not truncated; see above):

```python
from agent_airlock import AirlockConfig

config = AirlockConfig(
    sanitize_output=True,
    max_output_chars=10000,  # Character limit (default 20000; 0 = no limit)
)
```

`max_output_chars` is the only limit applied. `AirlockConfig` had a `max_output_tokens`
field that nothing ever truncated on; 1.0.0 removed it.

When truncated, a notice is appended, inside the limit:
```
[OUTPUT TRUNCATED: Showing 10,000 of 15,000 characters]
```

## Streaming Support

`@Airlock` masks each item a generator tool yields as it would a returned value, and runs
each step of the generator under the call's network airgap and context. Until 0.10.20 it
did neither. A coroutine or a lazy iterator a tool returns (`map`, `filter`, an iterator or
async iterator class that is not a context manager) is guarded the same way since 0.10.28,
returned on its own or inside a returned dict, list, tuple, set, pydantic model or
dataclass: each step runs under
the call's airgap and context, and each value is masked. It comes back as a coroutine,
generator or async generator, so an iterator's other attributes are gone: a database
cursor loses `fetchall()` and a `csv.reader` its `line_num` (return `cursor.fetchall()` to
hand back a list). An Airlock
refusal raised while one of these runs (a `NetworkBlockedError`, say) is written to the
audit log as a block before the consumer gets the exception; the call's own record, written
when it returned, counts none of the values. Since 1.3.14 a generator, async generator or
coroutine that is the tool's own body raises `agent_airlock.ArgumentsChangedError` when it is
first read, before any of it runs, if the arguments changed since the call returned and a value
gate, an approval or a [decision log](decision-record.md) had read them; `function` on it names the tool, and the audit log has the block. What `StreamingAirlock` adds is a cap on the
whole stream: `max_output_chars` counted across chunks, ending the stream once it is
reached. Wrap the generator for that:

```python
from agent_airlock import StreamingAirlock, AirlockConfig

config = AirlockConfig(
    sanitize_output=True,
    mask_pii=True,
)

streaming = StreamingAirlock(config)

def generate_report():
    yield "Customer: john@example.com"
    yield "Phone: 555-123-4567"

for chunk in streaming.wrap_generator(generate_report()):
    print(chunk)
# Customer: j***@example.com
# Phone: 555***567
```

## Sanitization Results

Get details about what was masked:

```python
from agent_airlock import sanitize_output

content = "Email: john@example.com, SSN: 123-45-6789"
result = sanitize_output(content, mask_pii=True)

print(result.content)
# "Email: j***@example.com, SSN: [REDACTED]"

print(result.detection_count)
# 2

print(result.detections)
# [
#     {"type": "email", "value": "john@example.com", "start": 7, "end": 23,
#      "full_match": "john@example.com", "masked_as": "j***@example.com"},
#     {"type": "ssn", "value": "123-45-6789", "start": 30, "end": 41,
#      "full_match": "123-45-6789", "masked_as": "[REDACTED]"}
# ]
```

Each detection holds the original `value`, so treat the list as sensitive.

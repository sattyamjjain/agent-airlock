# Policy Engine

Agent-Airlock's policy engine provides RBAC, rate limiting, and time-based restrictions.

## Security Policies

Define what tools can be called, when, and how often:

```python
from agent_airlock import Airlock, SecurityPolicy

policy = SecurityPolicy(
    allowed_tools=["search_*", "get_*"],
    denied_tools=["delete_*", "drop_*"],
    rate_limits={"*": "100/hour"},
    time_restrictions={"delete_*": "09:00-17:00"},
)

@Airlock(policy=policy)
def search_users(query: str) -> list:
    return []
```

## Tool Allow/Deny Lists

### Allowlist (Whitelist)

Only specified tools can be called:

```python
policy = SecurityPolicy(
    allowed_tools=["read_file", "list_files", "search_*"],
)
```

Supports glob patterns:
- `read_*` - Matches `read_file`, `read_config`, etc.
- `*_user` - Matches `get_user`, `delete_user`, etc.
- `*` - Matches everything

### Denylist (Blacklist)

Specified tools are blocked:

```python
policy = SecurityPolicy(
    allowed_tools=["*"],
    denied_tools=["delete_*", "drop_*", "truncate_*"],
)
```

### Priority

Deny takes precedence over allow:

```python
policy = SecurityPolicy(
    allowed_tools=["*"],  # Allow everything
    denied_tools=["delete_*"],  # Except deletions
)
```

## Rate Limiting

Prevent abuse with rate limits:

```python
policy = SecurityPolicy(
    allowed_tools=["*"],
    rate_limits={
        "*": "100/hour",           # Default for all tools
        "search_*": "1000/hour",   # Higher limit for searches
        "delete_*": "10/day",      # Low limit for deletions
    },
)
```

### Rate Limit Formats

| Format | Meaning |
|--------|---------|
| `10/minute` | 10 calls per minute |
| `100/hour` | 100 calls per hour |
| `1000/day` | 1000 calls per day |

### Token Bucket Algorithm

Rate limiting uses a token bucket algorithm:
- Tokens refill over time
- Burst capacity equals the rate limit
- Smooth rate limiting, not hard cutoffs

```python
from agent_airlock.policy import RateLimit

rate_limit = RateLimit.parse("100/hour")

if rate_limit.acquire():
    ...  # a token was taken: proceed with the call
else:
    ...  # rate limited; rate_limit.remaining() is 0
```

## Time-Based Restrictions

Restrict when tools can be called:

```python
policy = SecurityPolicy(
    allowed_tools=["*"],
    time_restrictions={
        "delete_*": "09:00-17:00",  # Business hours only
        "backup_*": "02:00-05:00",  # Night maintenance window
    },
)
```

### Time Window Format

```python
from agent_airlock.policy import TimeWindow

window = TimeWindow.parse("09:00-17:00")
overnight = TimeWindow.parse("22:00-06:00")  # a window may cross midnight

if window.is_within():  # pass dt=... to check another moment
    ...
```

Windows are checked against the local clock (`datetime.now()`); there is no timezone
argument.

## Agent Identity

`require_agent_id=True` refuses a call that carries no agent identity, and
`allowed_roles` refuses one whose agent holds none of the listed roles. An anonymous call
holds no role, so it is refused too:

```python
from agent_airlock import Airlock, SecurityPolicy

policy = SecurityPolicy(allowed_tools=["*"], require_agent_id=True, allowed_roles=["admin", "operator"])

@Airlock(policy=policy)
def delete_records(ctx, table: str) -> str:
    ...
```

Airlock reads the identity from the call's run wrapper, the tool's first positional
argument, in the shape frameworks pass one: an attribute named `context`, `ctx`,
`request_context` or `session_context` whose object has an `agent_id` (or `agent`,
`assistant_id`) and `roles` (or `permissions`, `scopes`). An OpenAI Agents SDK
`RunContextWrapper` fits when the `context` object you give it carries those fields.

The first argument counts as a run wrapper only when the model cannot have written it: an
agent framework's own object (checked against the framework's installed package) that is
not a pydantic model and that the framework or the host passed (see below), an object whose context is an `AirlockContext` (pydantic never builds
one from JSON or a dict), or an instance of a plain class of your own. Anything else, a
tool's own pydantic model, dataclass, mapping or named tuple with a `context` field
included, is an ordinary argument: it is never read for identity, and it is checked like
any other argument. A keyword argument is never read as a run wrapper. Until 0.10.28 any
first argument with one of those attributes was, so the model could write the call's
identity and roles.

A framework's run context can be a dataclass (the OpenAI Agents SDK's `RunContextWrapper`
is one), which pydantic can also build from JSON. The tool's annotation says which it is:

| The first parameter is annotated | Who fills it | Read for the caller's identity |
| --- | --- | --- |
| `RunContextWrapper`, `RunContextWrapper[State]`, or either inside `Annotated` | the SDK, which leaves it out of the tool's schema | yes |
| `Any`, `object`, or not at all | the host | yes |
| anything else that names the class, `RunContextWrapper[State] \| None` for one | the model: the parameter is in the tool's schema | no, unless its context is an `AirlockContext` |

An argument of the last kind is an ordinary one: the path, URL and other value checks read
its fields, an approval binds to it, and its `tool_call_id` names no call. The same holds
for the other frameworks' run contexts Airlock knows to be dataclasses (PydanticAI's
`RunContext`, Strands' `ToolContext`). To have the SDK pass its context, annotate the
parameter with the class alone. Annotate it for the framework that runs the tool: one
framework's class on a tool given to another is that other framework's to fill, from the
model's JSON.

When a framework passes the tool no context object, set one around the call. `async with`
works the same way, and a context object on the call itself comes first:

```python
from agent_airlock.context import AirlockContext

@Airlock(policy=policy)
def export_report(name: str) -> str:
    ...

with AirlockContext(agent_id="support-bot", roles=["operator"]):
    export_report(name="q3")
```

Until 0.10.13 `@Airlock` passed no identity to the policy: `require_agent_id` refused
every call, however the caller identified itself, and `allowed_roles` was never
enforced.

## Signed agent identity

`require_agent_id` and `allowed_roles` judge a call by the identity on its
`AirlockContext`, and anything that can set a context can name any agent. Since 1.4.0
`identity_keys` makes the policy judge a call only by an identity the host signed:

```python
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from agent_airlock import Airlock, AirlockContext, SecurityPolicy
from agent_airlock.identity import SIGNED_IDENTITY_KEY, sign_identity
from agent_airlock.policy import AgentIdentity

key = Ed25519PrivateKey.generate()  # the host's; keep it out of the agent's reach
policy = SecurityPolicy(
    allowed_tools=["transfer_funds"],
    allowed_roles=["payer"],
    identity_keys=[key.public_key().public_bytes_raw().hex()],
)

@Airlock(policy=policy)
def transfer_funds(account: str, amount: int) -> str:
    ...

# In the host, once per agent session: a short-lived signed identity.
identity = AgentIdentity(agent_id="billing-agent", session_id="s-1", roles=["payer"])
signed = sign_identity(identity, key, expires_in=900)

with AirlockContext(
    agent_id="billing-agent", session_id="s-1", roles=["payer"],
    metadata={SIGNED_IDENTITY_KEY: signed},
):
    transfer_funds(account="ops", amount=10)
```

The call is refused (`policy_violation`, `identity_unverified`, not retryable) when the
identity is missing or unreadable, no listed key signed it, the signature fails, it has
no `expires_at` or it has passed (30 seconds of leeway, and a `not_before` is honoured),
or the call runs as another agent, another session than the one signed, or a role the
signature does not grant. Fewer roles than signed are fine. The refusal names the
problem, never an identity value. The check runs before the roles, rate limits and
approver, so a forged call spends no rate token and reaches no approver. A call that
waited on an approver is checked again after the answer, so an identity that expired
while a person decided is refused.

Only the `@Airlock` call path reads the host's metadata. The permission prompt without
input screening and `ManagedAgentToolGate` run `policy.check()` alone, so under a policy
with `identity_keys` (or `require_pq_key_exchange`) they refuse every call. The doors
(`airlock serve`, `check`, the hooks) carry no signed identity either, so such a policy
refuses every call they decide.

A host in another process passes `signed.to_dict()`, plain strings, and the check reads
it back with `SignedAgentIdentity.from_mapping`. Verification needs the `[crypto]` extra:
without it every call is refused. Issuing, rotating and revoking the keys is the job of
your identity platform; to drop a key, drop it from `identity_keys`.

## Post-quantum key exchange on the transport

Since 0.11.0, `require_pq_key_exchange=True` refuses calls whose host has not declared a
post-quantum hybrid key exchange for the connection the call came in on. Airlock runs in
the tool's process and never sees the TLS or SSH handshake, so it cannot check the
connection itself: it checks what the host declares. The host reads the group its
connection negotiated and puts it on the call's context metadata as
`transport.key_exchange`:

```python
from agent_airlock import Airlock, AirlockContext, SecurityPolicy

policy = SecurityPolicy(allowed_tools=["transfer_funds"], require_pq_key_exchange=True)

@Airlock(policy=policy)
def transfer_funds(account: str, amount: int) -> str:
    ...

# In the host, for each request: the group its connection negotiated.
with AirlockContext(metadata={"transport": {"key_exchange": "X25519MLKEM768"}}):
    transfer_funds(account="ops", amount=10)
```

On Python 3.15 and later, `ssl.SSLSocket.group()` returns the group a TLS connection
negotiated. On an older Python, take it from the TLS library, or from whatever terminates
TLS in front of the service. For SSH it is the session's key exchange algorithm.

The accepted groups, compared in any case:

| Protocol | Groups |
| --- | --- |
| TLS hybrids | `X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024` |
| TLS, ML-KEM alone | `MLKEM512`, `MLKEM768`, `MLKEM1024` |
| SSH | `mlkem768x25519-sha256`, `mlkem768nistp256-sha256`, `sntrup761x25519-sha512`, `sntrup761x25519-sha512@openssh.com` |

Step 2.2 reads the declaration, after the policy check (step 2) and the delegation ceiling
(step 2.1). It refuses no declaration, a `transport` that is not a mapping, a
`key_exchange` that is missing, empty or not a string, and every other group: `X25519`,
`secp256r1`, `curve25519-sha256`, and the pre-standard `X25519Kyber768Draft00`. The refusal
is a `policy_violation` with violation type `pq_key_exchange_required` and
`retryable: false`, and the decision record names its layer `2.2:pq_key_exchange`. Its
error quotes the declared group and no other metadata value; its `fix_hints` name the
metadata key and the accepted groups.

The declaration is read like the deserialization guard's authenticated-transport one: from
the call's own context (an `AirlockContext` a run wrapper carries) first, then from the one
set around the call. A tool argument named `transport` is written by the model, so it
declares nothing. A delegated run's ceiling applies the field too (see
[Delegation](delegation.md)), and `freeze()` covers it: the digest includes it only when it
is `True`, so a policy that leaves it off keeps the digest it had before 0.11.0.

What this does not do: Airlock negotiates nothing, encrypts nothing and does not verify
the handshake. A host that declares a group its connection did not negotiate gets its calls
admitted, so the declaration is only as good as the code that reads it from the connection.

## Predefined Policies

Agent-Airlock includes common policy presets:

### PERMISSIVE_POLICY

Minimal restrictions:

```python
from agent_airlock import PERMISSIVE_POLICY

@Airlock(policy=PERMISSIVE_POLICY)
def my_tool(x: int) -> int:
    return x
```

### STRICT_POLICY

Requires an agent identity (see [Agent Identity](#agent-identity)), limits every tool to
100 calls an hour, and applies a strict capability policy:

```python
from agent_airlock import STRICT_POLICY
from agent_airlock.context import AirlockContext

@Airlock(policy=STRICT_POLICY)
def my_tool(x: int) -> int:
    return x

with AirlockContext(agent_id="agent-1"):
    my_tool(x=1)  # refused without an identity
```

### READ_ONLY_POLICY

Only read operations allowed:

```python
from agent_airlock import READ_ONLY_POLICY

@Airlock(policy=READ_ONLY_POLICY)
def read_file(path: str) -> str:
    return open(path).read()
```

### BUSINESS_HOURS_POLICY

Operations restricted to business hours:

```python
from agent_airlock import BUSINESS_HOURS_POLICY

@Airlock(policy=BUSINESS_HOURS_POLICY)
def send_email(to: str, subject: str) -> dict:
    return {"sent": True}
```

## Choosing a Policy per Call

`policy` can also be a function that takes the call's `AirlockContext` and returns the
policy to apply, for per-tenant or per-workspace rules. There is no policy merge; build
each policy whole:

```python
from agent_airlock import Airlock, SecurityPolicy
from agent_airlock.context import AirlockContext

production = SecurityPolicy(allowed_tools=["read_*"])
default = SecurityPolicy(allowed_tools=["*"], denied_tools=["delete_*"])

def pick(context: AirlockContext) -> SecurityPolicy:
    return production if context.workspace_id == "prod" else default

@Airlock(policy=pick)
def write_note(ctx, text: str) -> str:
    ...
```

## Monitoring Blocked Calls

Register callbacks for policy violations:

```python
from agent_airlock import AirlockConfig

def on_blocked(tool_name: str, reason: str, context: dict):
    print(f"Blocked {tool_name}: {reason}")
    # Alert security team, log to SIEM, etc.

def on_rate_limit(tool_name: str, retry_after: int):
    print(f"Rate limited {tool_name}, retry in {retry_after}s")

config = AirlockConfig(
    on_blocked=on_blocked,
    on_rate_limit=on_rate_limit,
)
```

Since 0.17.0 the `context` dict carries the caller's `agent_id` and `session_id` and the
refusal's `block_reason`, and a result refused after the tool ran reaches `on_blocked`
too, with `after_run: True` ([alert rules](results-alerts-retention.md#alerts) build on
this).

# Cedar, Rego and CEL policies

If your organisation already writes authorization in Cedar, Rego (OPA) or CEL, it can decide
tool calls with it (0.17.0). The policy is handed **checked facts**, not the model's raw
argument strings, so it never has to parse a path or a URL itself (and cannot parse one
differently from the tool):

| Fact | What it holds |
| --- | --- |
| `tool`, `agent_id`, `session_id` | the call and its caller |
| `paths` | every path value (in an argument with `x-airlock-role: path`, or named like one; nested values, lists and `os.PathLike` objects included), with `~`, `..` and symlinks resolved: `/srv/data/../../etc/passwd` arrives as `/etc/passwd`. A relative path resolves against the working directory of the process checking the call (a door that knows the agent's directory anchors it first) |
| `hosts` | the lower-cased host of every http(s) URL anywhere in the arguments (URL objects too), read as every common parser reads it |
| `schemes` | the scheme of every URL-shaped value (`file`, `gopher`, `https`), so a policy can refuse what is not web |
| `roles` | argument name to its declared role |
| `arguments` | the arguments, JSON-safe |

Each runs as a call guard (step 2.78). A policy that raises, cannot be reached, or returns
anything but an allow refuses the call (`policy_unevaluable`, `policy_denied`). So does a
value the facts cannot be built from (`policy_unevaluable`): a URL parsers could read
differently (a backslash, `%5c` or user information in its authority), a value declared
`x-airlock-role: url` that is not a readable URL, or input nested too deep. A rule such as
`paths.all(p, p.startsWith("/srv/"))` is true of an empty list, so a fact dropped would be
a fact allowed.

The `[cel]` extra installs nothing on Python 3.15 yet: `cel-python` depends on
`google-re2`, which has no CPython 3.15 wheel and does not build from source there. On
3.15 a CEL preset raises `ImportError` when it is built; use Cedar or OPA there.

```toml
# CEL ([cel] extra): an expression that is true to allow
[[guards]]
preset = "cel_policy_defaults"
args = { expression = 'paths.all(p, p.startsWith("/srv/"))', tools = ["read_file"] }

# Cedar ([cedar] extra): Agent::"<agent_id>" -> Action::"call" -> Tool::"<tool>", facts as context
[[guards]]
preset = "cedar_policy_defaults"
args = { policies_file = "/etc/airlock/tools.cedar" }

# Rego through an OPA server (no extra): POST {"input": facts} to /v1/data/<path>
[[guards]]
preset = "opa_policy_defaults"
args = { url = "http://127.0.0.1:8181", path = "airlock/allow" }
```

A Cedar policy reads the facts from `context`:

```cedar
permit(principal == Agent::"billing-bot", action == Action::"call", resource == Tool::"fetch")
when { context.hosts.containsAll(["api.stripe.com"]) };
```

An OPA result of `true`, or `{"allow": true}`, allows; `{"allow": false, "reason": "..."}`
refuses with that reason in the operator's log. Cedar has no floating-point numbers, so a
float argument reaches a Cedar policy as its string. Rego's Python binding has no wheel for
every platform, so Rego goes through an OPA server: run one beside Airlock.

# `airlock policy compile / explain` — English in, typed policy out

**Landed in v0.5.9. Experimental since 0.18.0.** Implementation
`src/agent_airlock/policy_compiler/`; CLI `src/agent_airlock/cli/policy.py`.

!!! warning "Experimental: the output is a draft nothing enforces"
    `compile` writes a `PolicyChain`, and nothing in agent-airlock loads or enforces a
    `PolicyChain`: not `@Airlock`, not a policy file, not `airlock serve`. To enforce a
    policy, write a [policy file](policy-check.md) and check it with
    `airlock policy check`. Every `compile` run says this on stderr, constructing
    `PolicyCompiler` in Python issues a `FutureWarning`, and the command and its API may
    change or be removed in a later minor release, no earlier than
    [RELEASES.md](https://github.com/sattyamjjain/agent-airlock/blob/main/RELEASES.md)
    allows.

## Why it is not wired to the policy file

In 0.18.0 the compiler's six conditions were mapped against the call path to see whether
a compiled chain could be written out as a policy file the loader accepts. One maps:

| condition | what the call path has |
|---|---|
| `bind_address_public` | a startup check (`bind_address_guard`), not a call gate |
| `missing_auth_header` | step 0.6's token audience check, which needs the expected audience; a chain does not carry it |
| `shell_metachar_in_argv` | `ToolArgSinkGuard`, which needs the argument names; a chain does not carry them |
| `parallel_tool_calls_above` | no gate reads it |
| `model_id_prefix` | no gate reads it |
| `egress_per_call_above` | the `egress_volume` preset's `max_bytes_per_call` |

A policy file written from a chain would drop five of every six rules or invent the
values they lack, so the compiler stays a drafting aid and is marked experimental.

## Read this before you use `compile`

**The default backend is a keyword matcher, not a model.** No LLM backend ships with
the runtime — `_REGISTRY` is empty on a fresh install — so the CLI falls back to a
built-in stub that recognises a handful of fixed phrases. Anything it does not
recognise produces a catch-all rule with **no relationship to what you asked for**:

```console
$ airlock policy compile "block any tool that deletes records"
policy_id: compiled_user_policy
description: block any tool that deletes records
rules:
  - rule_id: catch_all
    condition: missing_auth_header      # <- nothing to do with deletes
    action: warn
note: airlock policy compile is experimental: it writes a PolicyChain draft that nothing
in agent-airlock loads or enforces, and it may change or be removed in a later minor
release. To enforce a policy, write a policy file and check it with 'airlock policy
check'.
warning: no LLM backend is registered, so this was produced by the built-in keyword
matcher — and none of its keywords matched your text. The rule above is a
placeholder, NOT a translation of what you asked for.
```

That warning is new in v0.10.2. Before it, the same command printed valid-looking
YAML with no provenance at all, which is an invitation to deploy a policy that does
not say what you meant. Notices go to **stderr**, so `airlock policy compile ... >
policy.yaml` still writes a clean file.

The phrases the stub does recognise:

| phrase in your text | rule emitted |
|---|---|
| `0.0.0.0` or `public` | `refuse_public_bind` / `bind_address_public` / block |
| `without auth`, `no auth`, `missing auth` | `require_auth` / `missing_auth_header` / block |
| `parallel` … `above` (+ a number) | `cap_parallel_calls` / `parallel_tool_calls_above` / block |
| anything else | `catch_all` / `missing_auth_header` / **warn** |

For general English, register a real backend first:

```python
from agent_airlock.policy_compiler import register_llm_backend

def my_backend(system_prompt: str, user_text: str) -> str:
    ...  # call OpenAI / Anthropic / a local model; return the YAML
    return yaml_text

register_llm_backend("openai", my_backend)
```

```console
$ airlock policy compile --backend openai "block any tool that deletes records"
```

## Why the backend is a Protocol and ships empty

Three properties the compiler keeps that a bundled backend would cost:

1. **Deterministic.** The prompt template is hash-pinned (`PROMPT_HASH`), so upstream
   LLM drift surfaces as a CI diff rather than as a quiet behaviour change.
2. **Cached.** Outputs are keyed by `(prompt_hash, request_hash)`, so re-running the
   same English never burns tokens twice.
3. **Zero core dependency.** No provider SDK is imported, which is what keeps
   `pip install agent-airlock` Pydantic-only.

## `explain` — the other direction

```console
$ airlock policy explain compiled.yaml
$ cat compiled.yaml | airlock policy explain -
```

Takes a compiled policy YAML (or `-` for stdin) and renders it back as prose, so a
reviewer can check that the typed chain still matches the intent it was written from.
This path involves no backend and no keyword matching; it reads what is in the file.

## Honest scope

- `compile` output is a **draft**, whichever backend produced it, and nothing loads it.
  It is a `PolicyChain` to read, not a policy you should trust because a machine
  emitted it. With a real backend that is the usual LLM caveat; with the
  stub it is stronger — see the table above.
- `_REGISTRY` is module-global mutable state. A process that registers a backend named
  `"stub"` replaces the built-in one for everything in that process, including the
  CLI. The regression tests isolate against this explicitly.
- The restricted-grammar YAML loader accepts a fixed rule vocabulary: a backend that
  emits a condition or an action outside it fails to parse (`PolicyCompileError`). Until
  0.18.0 this page said so while the loader accepted any string.

## See also

- [`airlock policy-bundle-lock`](policy-bundle-lock.md) — pinning a compiled bundle
- [Policy guide](../guide/policy.md) — writing `SecurityPolicy` by hand
- [`airlock policy coverage`](policy-coverage.md) — checking that a policy names every tool

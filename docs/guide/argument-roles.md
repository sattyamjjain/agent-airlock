# Argument roles: say what each argument is

The value gates decide by shape when they do not know what an argument is: a string with
a separator and an extension is checked as a path, and a `scheme://` string as a URL (since
1.3.10 also as a path when the text before its first `/` names a directory or link where
the tool opens it; see [a string holding `://`](concepts.md#a-string-holding)). That is the
safe default, and it is wrong for prose. A `Write` tool's `content` that mentions
`/etc/passwd`, or an `Edit`'s `old_string` holding a URL, is refused although nothing will
open it. `@argument_roles` (0.14.0) says what each argument is:

```python
from agent_airlock import Airlock, argument_roles


@Airlock(config=config, policy=policy)
@argument_roles(path="path", content="free_text")
def write_file(path: str, content: str) -> None: ...
```

| Role | What the gates do |
| --- | --- |
| `path` | a top-level string, and (1.3.10) bytes and each string or bytes item of its lists, is checked as a filesystem path at step 3 whatever its shape, and never read as a URL; a mapping key in it, and a value under an object's property, are read by the nested rule as under a path-named key, so `{"lnk": 1}` names no path and `{"a": "lnk/creds"}` does |
| `url` | a top-level string is checked as a URL at step 5 whatever its shape; step 3 still reads it as a path where its shape makes one, as with no role (a `file:` URI, `/etc/passwd`, `../x`, and since 1.3.10 `xy://creds` beside a directory `xy:`) |
| `command` | a shell command by design: step 2.75 does not screen it for shell syntax, and steps 3 and 5 do not read it as a path or URL (a `ShellCommandPolicy`, step 2.77, still reads it) |
| `free_text` | prose or code: steps 2.7, 2.75, 3 and 5 and adapted call guards skip it; step 2.76 still screens it for secrets |
| `secret_ok` | may carry a credential: step 2.76 skips it |
| `path_segment` | one segment of a URL path, such as an ID the tool puts into a REST path: a value with `/`, `\`, `?`, `#` or a control character, or one that is `.` or `..`, is refused, also after percent-decoding and NFKC folding (1.3.0) |

The skipping roles (`command`, `free_text`, `secret_ok`) cover the argument and everything
nested in it; `url` forces the check on a top-level string, `path` on a top-level string and
the items of its lists, and other nested values are read by shape. An argument with no role
is read by shape, as before. The decorator may sit above or below `@Airlock`. Prose that
starts with a directory's name and holds a URL further on (`src/core.py: ... see
https://x.io`) is read as a path when it has no role, so give such an argument `free_text`.
A policy engine's `paths` fact reads a `path` argument the same way, except that bytes are
no fact there ([external policies](external-policies.md)).

Since 1.3.0 `path_segment` covers an ID a tool pastes into an API path. mcp-atlassian's
`confluence_download_attachment` put `attachment_id` into a Confluence REST path, and a
`../` in it reached other endpoints (CVE-2026-152952).
`@argument_roles(attachment_id="path_segment")` refuses that value before the tool runs.
The role adds a check and skips none, so the value is still read as a path or a URL by
its shape.

It is step 2.74, and it runs whether or not the tool has a policy; under a policy with
`enforcement="shadow"` it is recorded instead of refused, as the other shadowable steps are. A refused value comes
back as `path_segment_escape`, naming the argument and the kind of problem, never the
value. A list or tuple has each item read; any other value, and a non-string item, is
refused. A `..` before a `;` counts as `..` (Tomcat and Jetty drop the `;` path
parameter), and a value still percent-encoded after the rounds the check decodes is
refused rather than read short. IIS's `%uXXXX` escapes (either case), overlong UTF-8 dots
and slashes (two to six bytes, a stray byte after them dropped), Windows' best-fit separators (`¥`, `₩`, `∕`, `⁄`) and a dot
segment padded with spaces count too, so a free-text value such as `Price ¥100` is refused:
give the role to IDs. A non-string value is refused, an integer ID and an explicit `null`
included, so give the role to string arguments; an empty list passes. `airlock red-team`
attacks a string argument named `id`, `ids` or `slug`, or ending in `_id`, `_ids`, `_key`,
`_keys` or `_slug`, this way (beside the attacks its name already draws; credential names
such as `api_key` or `ssh_key` aside), and a gap there suggests the role.

Since 1.3.0 roles are read wherever they are declared, and again on every call: below
`@Airlock`, above it, above a decorator that copies its attributes (`functools.wraps`),
above `MCPAirlock`, `secure_tool` or FastMCP's `@mcp.tool()` over `@Airlock`, under a
decorator that sets `__wrapped__` without copying attributes, or set on the function after
decoration. On an object that is not a function with no `@Airlock` reachable beneath it,
`@argument_roles` warns (`UserWarning`): nothing may read the roles there. When two layers give one argument different
roles, the outer one wins, except that a `path_segment` role anywhere stands, since it
only adds a check. A decorator that keeps neither `__wrapped__` nor the attributes hides
the roles beneath it, as it hides `@requires`. A role on a `**kwargs` parameter covers
every argument it collects, as one on `*args` does. A role naming no parameter warns
(`UserWarning`): it applies only where an adapter spreads the arguments into those names,
as the Claude Agent SDK adapter does. The LangChain, PydanticAI, CrewAI, Claude Agent SDK,
Google ADK and LangGraph adapters carry the tool function's roles onto the callable they
guard (since 1.3.10 with its other declarations: `@requires`, `@source` / `@sink`,
`@lease_scoped`, `@reversibility`; LangGraph merges the roles of the tool, its functions and
their `__wrapped__` chains), and the Claude Agent SDK and LangGraph adapters also read `x-airlock-role` in the
tool's own schema (`input_schema`, `tool_call_schema`), as a door does.
`FilesystemPolicy(bind_resolved_paths=True)` never rebinds a `path_segment` argument,
one a `**kwargs` role covers included.

In a [door](../doors/index.md), the tool's JSON Schema declares the same roles with
`x-airlock-role` on a property, the schema its `$ref` names, its array `items` or
`prefixItems`, or its `anyOf` / `oneOf` / `allOf` members, such as an `Optional[str]`
(1.3.0), through local `$ref`, `$dynamicRef` and `$recursiveRef`. A `path_segment` role
anywhere else (a nested property, a property of an item, a `$defs` entry used there as
well as at the top level or used nowhere, the schema's own `allOf`, `patternProperties` or
`dependencies`) makes the schema unreadable, so the call is refused rather than checked
without it; another role there is not read, as before. A role inside `examples`,
`default`, `const` or `enum` is data, never read. The built-in tools of each coding agent take theirs
from a dated snapshot (`agent_airlock/data/host_tool_schemas_2026_12_06.json`).

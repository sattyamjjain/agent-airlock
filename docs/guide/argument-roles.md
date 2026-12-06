# Argument roles: say what each argument is

The value gates decide by shape when they do not know what an argument is: a string with
a separator and an extension is checked as a path, any `scheme://` as a URL. That is the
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
| `path` | a top-level string is checked as a filesystem path at step 3 whatever its shape, and never read as a URL |
| `url` | a top-level string is checked as a URL at step 5 whatever its shape, and never read as a path |
| `command` | a shell command by design: step 2.75 does not screen it for shell syntax, and steps 3 and 5 do not read it as a path or URL (a `ShellCommandPolicy`, step 2.77, still reads it) |
| `free_text` | prose or code: steps 2.7, 2.75, 3 and 5 and adapted call guards skip it; step 2.76 still screens it for secrets |
| `secret_ok` | may carry a credential: step 2.76 skips it |

The skipping roles (`command`, `free_text`, `secret_ok`) cover the argument and everything
nested in it; `path` and `url` force the check on a top-level string, and nested values
are read by shape. An argument with no role is read by shape, as before. The decorator may
sit above or below `@Airlock`.

In a [door](../doors/index.md), the tool's JSON Schema declares the same roles with
`x-airlock-role` on a property, and the built-in tools of each coding agent take theirs
from a dated snapshot (`agent_airlock/data/host_tool_schemas_2026_12_06.json`).

# Cedar, Rego and CEL policies

If your organisation already writes authorization in Cedar, Rego (OPA) or CEL, it can decide
tool calls with it (0.17.0). The policy is handed **checked facts**, not the model's raw
argument strings, so it never has to parse a path or a URL itself (and cannot parse one
differently from the tool):

| Fact | What it holds |
| --- | --- |
| `tool`, `agent_id`, `session_id` | the call and its caller |
| `paths` | every path value, with `~`, `..` and symlinks resolved: `/srv/data/../../etc/passwd` arrives as `/etc/passwd`. Which values count, the forms each is read in and where a relative one resolves are below ([how `paths` is read](#how-paths-is-read)) |
| `hosts` | the lower-cased host of every http(s) URL anywhere in the arguments (URL objects too), read as every common parser reads it |
| `schemes` | the scheme of every URL-shaped value (`file`, `gopher`, `https`), so a policy can refuse what is not web |
| `roles` | argument name to its declared role |
| `arguments` | the arguments as the host sent them, JSON-safe: a relative path is not resolved here, so a rule that judges where a path lands reads `paths` |

Each runs as a call guard (step 2.78). A policy that raises, cannot be reached, or returns
anything but an allow refuses the call (`policy_unevaluable`, `policy_denied`). So does a
value the facts cannot be built from (`policy_unevaluable`): a URL parsers could read
differently (a backslash, `%5c` or user information in its authority), a value declared
`x-airlock-role: url` that is not a readable URL, or input nested too deep. A rule such as
`paths.all(p, p.startsWith("/srv/"))` is true of an empty list, so a fact dropped would be
a fact allowed.

## How `paths` is read

- **Which values.** Every value in an argument with `x-airlock-role: path` (since 1.3.10 its
  value and the items of its lists whatever their shape, and a mapping key or an object's
  property by the nested rule, so `{"doc": {"lnk": 1}}` gives none), or under a key holding
  `path`, `file`, `dir` or `folder`, nested values, lists and `os.PathLike` objects
  included. Since 1.3.10 also each value nested in an argument step 3 reads as a path's
  (`{"files": [{"name": "lnk/creds"}]}`), and, under any key, a value that names a place
  whatever the key: a `file:` URI, an `os.PathLike`, or an absolute, home-relative or
  traversing path. A relative value shaped like a path only by a separator or an extension
  (`owner/name`) is a fact only under a path role or a path-named key. Bytes are no fact (an
  `os.PathLike` aside), though step 3 reads them under a path name or role.
- **A string holding `://`** is read as step 3 reads it
  ([a string holding `://`](concepts.md#a-string-holding)). Under a path role or a name step
  3 reads as a path's it is a relative path, so a policy sees `<base>/https:/x.io/a` for
  `{"path": "https://x.io/a"}`. Under any other key an http(s) or ws(s) URL is a fact only
  when its first part names a directory or link where the tool opens it. No URL's query or
  fragment counts toward a traversing shape, and text holding a web URL is read with that
  URL left out: `{"url": "https://example.com/a/../b"}`, `?next=../dashboard` and
  `see https://x.io/a/../b` give none, while `zz://../../outside` and
  `see ../../etc/passwd` give one.
- **Each form a tool may open** (1.3.10): the value as sent, trimmed of whitespace and as a
  WHATWG URL parser prepares it, a `~` path expanded and, in a door's call, also as a
  directory named `~` under the host's working directory, and each path a `file:` URI
  names to Python and to a WHATWG client such as Node. A `file:` URI that names no single
  absolute path, a relative one among them, is refused. Text with whitespace right after
  `file:` under a key that names no path is prose, not a URI.
- **Where a relative path resolves.** Under a hook's `cwd` or `airlock serve`'s
  `X-Airlock-Cwd` header (1.3.10), else, in process, against the working directory of the
  process checking the call. A door call whose host named neither is refused as
  `relative_path`, under a shadow-mode policy too, except for a plain word (letters, digits,
  `_`, `-`) under a key no word of which names a path. A word that is or ends with file,
  dir, path, folder, filename, directory, pathname or dirname names one (`keyfile`,
  `workdir`, `SSL_KEYFILE`), except profile, direction, directive, redirect, xpath and
  jsonpath, and a key that `url` or `uri` ends names a URL unless an `or` offers a path
  beside it (`path_or_url`). So `{"direction": "north"}` gives no fact there, and
  `{"key_file": "id_rsa"}` is refused. Under a base directory that is there but that this
  process cannot search or resolve (EACCES, EPERM, ELOOP, or one too deep to look up), a
  relative fact is refused as `policy_unevaluable`, as step 3 refuses it. A base directory
  missing on the machine where Airlock runs (`airlock serve` in a container that does not
  mount the host's directory) is read as written, its links unread: Airlock reads links
  only in a file system it can see.

On Python 3.15 the `[cel]` extra needs `google-re2` 1.1.20261208 or later, the first
release with 3.15 wheels (it does not build from source there); the extra asks for it.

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

# .NET client

Status: maintenance. Since 19 December 2026 this client gets fixes and moves with the wire
schema (`airlock.check/v1` and `airlock.verdict/v1`); it gets no new features. It still
takes every release's version. The [TypeScript client](typescript.md) is the one in active
development.

`AgentAirlock.Client` (in `clients/dotnet/`) asks a running
[`airlock serve`](../doors/serve.md) whether a tool call may run, from .NET 8 or later. It
has no package dependencies: `HttpClient` speaks HTTP/1.1 over TCP and, through a
`SocketsHttpHandler.ConnectCallback` that connects a `UnixDomainSocketEndPoint`, over a
Unix socket; JSON goes through `System.Text.Json`. Its tests run every shared
[door vector](../doors/hooks.md#door-vectors) through a real `airlock serve`, over a Unix
socket and over TCP, so the client reads exactly the verdicts the Python decision gives.

It fails closed: no server, a refused token, a non-200 status, a timeout, a cancelled check,
an answer that is not a verdict, a verdict for another request, a token file that cannot be
read or a request that cannot be written as JSON all come back from `CheckAsync` as a
`deny` verdict, never as an exception and never as an allow.

```csharp
using System.Text.Json.Nodes;
using AgentAirlock.Client;

using var airlock = new AirlockClient(new AirlockClientOptions { Url = "unix:/run/airlock/serve.sock" });

var arguments = new JsonObject { ["path"] = "./notes.md" };
Verdict verdict = await airlock.CheckAsync(new CheckRequest(
    new CheckTool("read_file", new JsonObject
    {
        ["type"] = "object",
        ["properties"] = new JsonObject { ["path"] = new JsonObject { ["type"] = "string" } },
        ["required"] = new JsonArray("path"),
    }),
    arguments));

if (!verdict.IsAllowed)
{
    return verdict.Reason; // written for the model, with verdict.FixHints
}
JsonObject run = verdict.UpdatedArguments ?? arguments; // a stripped ghost argument, a masked secret
```

| `AirlockClientOptions` | |
|---|---|
| `Url` | `http://host:port`, `https://...` or `unix:/path`; default `$AIRLOCK_SERVE_URL`, else `http://127.0.0.1:8765` |
| `Token` / `TokenFile` | the bearer token, or a file holding it (`$AIRLOCK_SERVE_TOKEN_FILE`), read on each check; optional on a Unix socket |
| `Timeout` | default 5 seconds, a deadline for the whole check; past it the check is a `deny` |

A refusal made by the client has `RuleId` `client_error`, `BlockReason`
`policy_indeterminate` and a `Reason` that starts `AIRLOCK_BLOCK`, like the TypeScript
client's. `Retryable` is true only where asking again may help: no answer, a timeout, a
cancelled check, a 5xx or 429 status. A refused token (401), a malformed request, an
answer that is not a verdict or a verdict for another request fails the same way every time.

## What it sends and reads

- `CheckRequest`, `CheckTool`, `CheckContext` and `Verdict` are records whose
  `[JsonPropertyName]` names are the wire schemas' properties (`airlock.check/v1`,
  `airlock.verdict/v1`). `SchemaDriftTests` reads the schemas the Python package ships and
  fails when a property is added, removed or retyped.
- Arguments, schemas and metadata are `JsonObject`s. A non-finite number and a string or key
  with an unpaired surrogate are refused before anything is sent: the .NET 8
  `System.Text.Json` writer would write the surrogate as U+FFFD, so the server would check a
  string the tool never gets.
- A verdict is read strictly: a repeated key (which `JsonDocument` alone accepts), trailing
  text, a comment, a trailing comma, a string that is not valid UTF-16, a number a double
  cannot carry or nesting past 256 levels makes the answer "not JSON"; a missing
  `request_id`, `decision` or `input_digest`, or a known field of the wrong type, makes it
  "not a verdict". A field the client does not know is ignored, so a newer server's
  additions do not break it. The body is read up to 1 MiB.
- When the request names a `RequestId` (not null or empty), a verdict whose `request_id` is
  any other id is refused: "airlock serve answered for another request".
- `CheckRequest.FromJson` reads a request strictly (an unknown key is refused), which is
  how the conformance test loads each door vector.

## Build and test

With a .NET 8 SDK and agent-airlock installed:

```sh
cd clients/dotnet
dotnet restore --locked-mode test/AgentAirlock.Client.Tests
AIRLOCK_PYTHON=python3 dotnet test test/AgentAirlock.Client.Tests --no-restore
```

The tests start `airlock serve` with the interpreter `AIRLOCK_PYTHON` names (default: the
checkout's `.venv/bin/python`, else `python3`), once per door-vector configuration and
transport, and fail rather than skip when it cannot start. Test packages are pinned in
`packages.lock.json`.

With no .NET SDK installed, `clients/dotnet/test-in-docker.sh` builds and tests in the
official `mcr.microsoft.com/dotnet/sdk:8.0` image, pinned by digest. It mounts the checkout
read-only, builds in a writable copy of `clients/dotnet`, installs `python3` and
agent-airlock (from the checkout) inside the container, and runs the tests there: the Unix
socket and the loopback port are the container's own, since a Unix socket on a bind mount
from a macOS host cannot be connected from inside the Linux VM.

## Install

The package is on nuget.org as
[`AgentAirlock.Client`](https://www.nuget.org/packages/AgentAirlock.Client) since 0.18.2. Its
version moves with the agent-airlock release.

```console
$ dotnet add package AgentAirlock.Client
```

`.github/workflows/publish-nuget.yml` publishes it from a `clients/dotnet/vX.Y.Z` tag on a
`main` commit, after its tests pass against an `airlock serve` from the same commit, through
nuget.org trusted publishing ([registry setup](../distribution/client-registries.md)). To build
it from the repository instead: `dotnet pack src/AgentAirlock.Client`.

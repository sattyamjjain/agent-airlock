# AgentAirlock.Client

Status: maintenance. Since 19 December 2026 this client gets fixes and moves with the wire
schema (`airlock.check/v1` and `airlock.verdict/v1`); it gets no new features. It still
takes every release's version. The [TypeScript
client](https://github.com/sattyamjjain/agent-airlock/tree/main/clients/typescript) is the
one in active development.

Ask [agent-airlock](https://github.com/sattyamjjain/agent-airlock) whether an AI agent's
tool call may run, from .NET. The client talks to `airlock serve` (a local decision service)
and gets back Airlock's verdict: allow, deny or ask, the reason and fix hints a model can
read, and the arguments the checks passed on.

It fails closed: no server, a refused token, a non-200 status, a timeout, a cancelled check
or an answer that is not a verdict all come back as a `deny`, never as an exception. No
package dependencies; targets net8.0.

```csharp
using System.Text.Json.Nodes;
using AgentAirlock.Client;

using var airlock = new AirlockClient(new AirlockClientOptions { Url = "unix:/run/airlock/serve.sock" });
Verdict verdict = await airlock.CheckAsync(new CheckRequest(
    new CheckTool("read_file", new JsonObject
    {
        ["type"] = "object",
        ["properties"] = new JsonObject { ["path"] = new JsonObject { ["type"] = "string" } },
        ["required"] = new JsonArray("path"),
    }),
    new JsonObject { ["path"] = "/etc/passwd" }));
if (!verdict.IsAllowed)
{
    throw new UnauthorizedAccessException(verdict.Reason);
}
// Run the tool with verdict.UpdatedArguments when it is set, else the original arguments.
```

`Url` defaults to `$AIRLOCK_SERVE_URL`, else `http://127.0.0.1:8765`; a token comes from
`Token` or the file `TokenFile` (`$AIRLOCK_SERVE_TOKEN_FILE`), read on each check. TCP and
Unix sockets (`unix:/path`) both go through `HttpClient` over HTTP/1.1, with no proxy and no
redirects; `Timeout` (default 5 seconds) is a deadline for the whole check.

Install it from NuGet:

```sh
dotnet add package AgentAirlock.Client
```

Build and test with a .NET 8 SDK (the tests start `airlock serve` from this checkout;
`AIRLOCK_PYTHON` names an interpreter with agent-airlock installed):

```sh
dotnet test test/AgentAirlock.Client.Tests
```

or, with no .NET SDK installed, in the official SDK image: `./test-in-docker.sh`.

The request and verdict records follow the wire schemas the Python package ships
(`airlock.check/v1`, `airlock.verdict/v1`), and a test fails when they drift. The tests run
every shared door vector through a real `airlock serve`, over a Unix socket and over TCP.

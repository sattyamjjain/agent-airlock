# agent-airlock client for Java

Status: maintenance. Since 19 December 2026 this client gets fixes and moves with the wire
schema (`airlock.check/v1` and `airlock.verdict/v1`); it gets no new features. It still
takes every release's version. The [TypeScript
client](https://github.com/sattyamjjain/agent-airlock/tree/main/clients/typescript) is the
one in active development.

Ask [agent-airlock](https://github.com/sattyamjjain/agent-airlock) whether an AI agent's
tool call may run, from Java. The client talks to `airlock serve` (a local decision service)
and gets back Airlock's verdict: allow, deny or ask, the reason and fix hints a model can
read, and the arguments the checks passed on.

It fails closed: no server, a refused token, a non-200 status, a timeout or an answer that
is not a verdict all come back as a `deny`, never as an exception. No runtime dependencies;
Java 17 or later.

```java
import io.github.sattyamjjain.agentairlock.client.*;
import java.util.List;
import java.util.Map;

AirlockClient airlock = AirlockClient.builder().url("unix:/run/airlock/serve.sock").build();
Verdict verdict = airlock.check(CheckRequest.of(
        new CheckTool("read_file", Map.of("type", "object",
                "properties", Map.of("path", Map.of("type", "string")),
                "required", List.of("path"))),
        Map.of("path", "/etc/passwd")));
if (!verdict.isAllowed()) {
    throw new SecurityException(verdict.reason());
}
// Run the tool with verdict.updatedArguments() when it is set, else the original arguments.
```

`url` defaults to `$AIRLOCK_SERVE_URL`, else `http://127.0.0.1:8765`; a token comes from
`token(...)` or the file `tokenFile(...)` (`$AIRLOCK_SERVE_TOKEN_FILE`), read on each check.
TCP goes through `java.net.http.HttpClient` (HTTP/1.1, no proxy, no redirects); a Unix
socket (`unix:/path`) through a `StandardProtocolFamily.UNIX` socket channel. `timeout`
(default 5 seconds) is a deadline for the whole check.

Install it from Maven Central (use the agent-airlock release's version):

```xml
<dependency>
  <groupId>io.github.sattyamjjain</groupId>
  <artifactId>agent-airlock-client</artifactId>
  <version>X.Y.Z</version>
</dependency>
```

Build and test (the tests start `airlock serve` from this checkout; `AIRLOCK_PYTHON` names
an interpreter with agent-airlock installed, default `../../.venv/bin/python`, else
`python3`):

```sh
mvn -B verify
```

The request and verdict records follow the wire schemas the Python package ships
(`airlock.check/v1`, `airlock.verdict/v1`), and a test fails when they drift. The tests run
every shared door vector through a real `airlock serve`, over a Unix socket and over TCP.

# Java client

Status: maintenance. Since 19 December 2026 this client gets fixes and moves with the wire
schema (`airlock.check/v1` and `airlock.verdict/v1`); it gets no new features. It still
takes every release's version. The [TypeScript client](typescript.md) is the one in active
development.

`agent-airlock-client` (in `clients/java/`, Maven coordinates
`io.github.sattyamjjain:agent-airlock-client`) asks a running
[`airlock serve`](../doors/serve.md) whether a tool call may run, from Java 17 or later. It
has no runtime dependencies: TCP goes through `java.net.http.HttpClient`, a Unix socket
through a `StandardProtocolFamily.UNIX` socket channel, and JSON through a small strict
reader and writer in the package. Its tests run every shared
[door vector](../doors/hooks.md#door-vectors) through a real `airlock serve`, over a Unix
socket and over TCP, so the client reads exactly the verdicts the Python decision gives.

It fails closed: no server, a refused token, a non-200 status, a timeout, an answer that is
not a verdict, a verdict for another request, a token file that cannot be read or a request
that cannot be written as JSON all come back from `check` as a `deny` verdict, never as an
exception and never as an allow.

```java
import io.github.sattyamjjain.agentairlock.client.*;
import java.util.List;
import java.util.Map;

AirlockClient airlock = AirlockClient.builder().url("unix:/run/airlock/serve.sock").build();

Verdict verdict = airlock.check(CheckRequest.of(
        new CheckTool("read_file", Map.of(
                "type", "object",
                "properties", Map.of("path", Map.of("type", "string")),
                "required", List.of("path"))),
        Map.of("path", "./notes.md")));

if (!verdict.isAllowed()) {
    return verdict.reason();          // written for the model, with verdict.fixHints()
}
Map<String, Object> args = verdict.updatedArguments() != null
        ? verdict.updatedArguments()  // a stripped ghost argument, a masked secret
        : Map.of("path", "./notes.md");
```

| Builder method | |
|---|---|
| `url` | `http://host:port`, `https://...` or `unix:/path`; default `$AIRLOCK_SERVE_URL`, else `http://127.0.0.1:8765` |
| `token` / `tokenFile` | the bearer token, or a file holding it (`$AIRLOCK_SERVE_TOKEN_FILE`), read on each check; optional on a Unix socket |
| `timeout` | default 5 seconds, a deadline for the whole check; past it the check is a `deny` |

A refusal made by the client has `ruleId` `client_error`, `blockReason`
`policy_indeterminate` and a `reason` that starts `AIRLOCK_BLOCK`, like the TypeScript
client's. `retryable` is true only where asking again may help: no answer, a timeout, a
5xx or 429 status. A refused token (401), a malformed request, an answer that is not a
verdict or a verdict for another request fails the same way every time.

## What it sends and reads

- `CheckRequest`, `CheckTool`, `CheckContext` and `Verdict` are records whose components
  are the wire schemas' properties (`airlock.check/v1`, `airlock.verdict/v1`), camel-cased.
  `SchemaDriftTest` reads the schemas the Python package ships and fails when a property is
  added, removed or retyped.
- Argument values are what JSON can carry: `null`, `String`, `Boolean`, the integer types,
  `BigInteger`, a finite `Double` or `Float`, `BigDecimal`, a `Map` with string keys, a
  `Collection` or an `Object[]`. Anything else, `NaN`, an infinity, a string with an
  unpaired surrogate (UTF-8 cannot carry one) and a cycle are refused before anything is
  sent, never converted.
- A verdict is read strictly: a repeated key, trailing text, a number a double cannot carry
  or nesting past 256 levels makes the answer "not JSON"; a missing `request_id`,
  `decision` or `input_digest`, or a known field of the wrong type, makes it "not a
  verdict". A field the client does not know is ignored, so a newer server's additions do
  not break it.
- When the request names a `requestId` (not null or empty), a verdict whose `request_id` is
  any other id is refused: "airlock serve answered for another request".
- Over TCP the client speaks HTTP/1.1 with no proxy and no redirects. Over a Unix socket it
  writes one HTTP/1.1 request itself and reads an answer of at most 64 KiB of headers and
  1 MiB of body; a chunked answer is refused (`airlock serve` sends `Content-Length`).
- `CheckRequest.fromJson` reads a request strictly (an unknown key is refused), which is
  how the conformance test loads each door vector.

## Build and test

```sh
cd clients/java
mvn -B verify
```

The tests start `airlock serve` with the interpreter `AIRLOCK_PYTHON` names (default: the
checkout's `.venv/bin/python`, else `python3`), once per door-vector configuration and
transport, and fail rather than skip when it cannot start.

## Install

The artifact is on Maven Central as
[`io.github.sattyamjjain:agent-airlock-client`](https://central.sonatype.com/artifact/io.github.sattyamjjain/agent-airlock-client)
since 0.18.2. Its version moves with the agent-airlock release (`X.Y.Z` below).

`.github/workflows/publish-maven.yml` publishes it from a `clients/java/vX.Y.Z` tag on a `main`
commit, after its tests pass against an `airlock serve` from the same commit, with sources and
javadoc jars and a GPG signature on every file
([registry setup](../distribution/client-registries.md)). To build it from the repository
instead: `mvn -B install` in `clients/java`.

```xml
<dependency>
  <groupId>io.github.sattyamjjain</groupId>
  <artifactId>agent-airlock-client</artifactId>
  <version>X.Y.Z</version>
</dependency>
```

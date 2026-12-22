# `airlock serve`: the decision engine as a local service

`airlock serve` decides tool calls for other processes: coding-agent hooks (through the
`airlock-hook` client), gateways, and clients in other languages. One long-lived process
means a policy's rate limits, sequence and run guards and budgets count across calls,
which a hook run once per call cannot do: since 1.3.10 per principal and session, in runs
the `/v1/check`, hook and standards routes share ([in a door](../guide/run-guard.md#in-a-door)). Command-line reference: [`airlock serve`](../cli/serve.md).

## Routes

| Route | |
| --- | --- |
| `POST /v1/check` | an [`airlock.check/v1`](decision-api.md) request, an `airlock.verdict/v1` answer |
| `POST /v1/hooks/<host>` | a coding agent's own hook payload (`claude-code`, `codex`, `copilot`, `cursor`, `gemini`), answered as `{"exit_code", "stdout", "stderr"}` for the hook process to replay |
| `GET /v1/contract` | the wire schemas, the package version, the current policy digest and the hosts |
| `GET /v1/healthz` | `{"status": "ok"}`, no token needed |

A client must treat any status but 200 as deny. `airlock-hook` does, and its refusal says
`airlock serve answered HTTP <status>`; its `--self-test` adds the body's `error` when it
can read one, and since 1.3.10 reads a body nested too deep to read as none, so the status
still shows.

A relative path in a request is read in the directory the client's tool opens it in:
the hook payload's own `cwd`, else the `X-Airlock-Cwd` header. The header is sent once,
as UTF-8 bytes naming an absolute path with no surrounding whitespace, control character
(C0, DEL or C1) or `..` segment; any other is 400, so the client sees why. This holds on
every route since 1.3.10. With neither, a relative path that a path check needs (a
filesystem policy, a policy engine's `paths`) is refused as `relative_path`: the service
runs in a directory of its own, which says nothing about the client's. `airlock-hook
--cwd` sends the header, as UTF-8.

Serve reads that directory in its own file system. When it cannot see it (a container that
does not mount the project), a relative path is read as written under it and the links on
its way are not read: Airlock checks links only in a file system it can see, so mount the
project at the same path for that check. A string holding `://` is then a URL under a key
that names no path, and so it is under a directory serve may not search; see
[a string holding `://`](../guide/concepts.md#a-string-holding) for how each case reads.

## What it defends against

The service decides whether code may run, so the requests it must not trust are other
local processes and web pages, not the agent.

| Threat | Defence |
| --- | --- |
| Another local user or process asks for decisions | Every TCP request but `healthz` needs `Authorization: Bearer <token>`, compared in constant time against every configured token. The token file must be yours with mode 0600 (or root's and writable by no one else, as a container secret is), and not a symlink. On a Unix socket, the socket's directory must be yours and mode 0700, the socket is created 0600, and on Linux and macOS a peer running as another user is refused before a request is read. |
| A web page reaches the loopback port (DNS rebinding, a cross-site POST) | `Host` must be the bind address or a configured `--allowed-host` (`McpOriginHostGuard`), and any request carrying an `Origin` nobody configured is refused: only a browser sends one. A request that repeats `Host` or `Origin` is refused. |
| A request smuggles or hides its body | `Content-Length` is required (411), a chunked body is refused (411), the body is at most 1 MiB (413) and `application/json` (415), and it is parsed strictly: a repeated key, `NaN`, a number past a double's range, an integer longer than 4,300 digits or nesting past 32 levels is 400. |
| A slow or stalled client | A connection that stalls for 5 seconds is dropped. |
| A flood | At most `--max-in-flight` decisions run at once and each gets `--decision-seconds`; past either the answer is 503, which a client reads as deny. |
| The request names its own identity | It cannot: identity comes from the token's principal or `--agent-id`. |
| An all-interfaces bind | Refused unless `--allow-remote`, and even then a token is required (`bind_address_guard`). |

It does not defend against a process running as the same user, which can read the token
file, nor against a compromised host. The container image runs as uid 65532.

## Policy reloads

The policy file is checked for changes every `--check-interval` seconds (2 by default)
and on SIGHUP; a changed file is reloaded, rate-limit buckets and other state carried
over, and its `[airlock]` table (filesystem, network and the other `AirlockConfig`
settings) applies from the next call. An edit that no longer loads keeps the last good policy (`--on-reload-error keep`)
or refuses every call until it loads again (`deny`). Every verdict names the
`policy_digest` that decided it. SIGTERM stops the server cleanly.

## The container

`ghcr.io/sattyamjjain/agent-airlock-serve:<version>` is built by the release workflow
from the published wheel on a digest-pinned `python:3.14-slim` with hash-locked
dependencies, for amd64 and arm64, signed keyless with cosign and published with an SBOM
and a build-provenance attestation. It will not start without its policy and token:

```console
$ docker run --rm -p 127.0.0.1:8765:8765 \
    -v "$PWD/policy.toml:/etc/airlock/policy.toml:ro" \
    -v "$PWD/serve.token:/run/secrets/airlock-token:ro" \
    ghcr.io/sattyamjjain/agent-airlock-serve:<version>
```

Inside the container it binds all interfaces (with `--allow-remote`, so the token is
required). Publish the port on loopback as above; if you publish it on another port, pass
the `Host` your clients will send, for example append
`--host 0.0.0.0 --allow-remote --policy /etc/airlock/policy.toml --token-file /run/secrets/airlock-token --allowed-host 127.0.0.1:9000`.

Verify the signature before you run it:

```console
$ cosign verify ghcr.io/sattyamjjain/agent-airlock-serve:<version> \
    --certificate-identity-regexp 'https://github.com/sattyamjjain/agent-airlock/.github/workflows/publish.yml@.*' \
    --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

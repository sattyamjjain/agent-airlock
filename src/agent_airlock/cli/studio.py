"""``airlock studio`` CLI — local rehearsal sandbox (Feature C, v0.6.0+)."""

from __future__ import annotations

import argparse
import sys

from ..studio import StudioApp, StudioState
from ..studio.app import StudioServeError


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="airlock studio", description="airlock studio")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument(
        "--allow-remote",
        action="store_true",
        help="bind one non-loopback interface (the studio has no authentication); "
        "0.0.0.0 and :: are refused always",
    )
    args = parser.parse_args(argv)

    state = StudioState()
    app = StudioApp(state, host=args.host, port=args.port, allow_remote=args.allow_remote)
    try:
        httpd = app.serve()
    except StudioServeError as exc:
        print(f"airlock studio: {exc}", file=sys.stderr)
        return 2
    host, port = str(httpd.server_address[0]), int(httpd.server_address[1])
    print(f"airlock studio serving on http://{host}:{port}", file=sys.stderr, flush=True)
    print(
        "note: no policy is loaded; every line is answered 'allow' by a no-op evaluator. "
        "Rehearse a real policy with agent_airlock.studio.rehearse_transcript(verdict_fn=...).",
        file=sys.stderr,
        flush=True,
    )
    # serve_forever() answers requests; until 0.12.1 this loop only slept, so the server
    # accepted connections and never responded. shutdown() from this same thread would
    # deadlock, so a Ctrl-C just leaves the loop and the socket is closed.
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())


__all__ = ["main"]

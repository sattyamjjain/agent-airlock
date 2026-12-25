"""``airlock run -- <server command>``: a stdio MCP server with every tool call checked.

The client starts ``airlock run --policy FILE -- npx -y @scope/server`` where it would have
started the server itself. Airlock checks the server's command line, starts it, and sits
on its stdio (``doors/stdio_proxy.py`` says what it checks). Logs go to stderr; stdout is
the MCP transport.

With ``--container IMAGE`` the server runs in Docker instead: ``docker run -i --rm
--network none --read-only --cap-drop ALL --security-opt no-new-privileges --user
65534:65534 IMAGE [ARGS...]`` (``--container-network`` names another network).

Since 0.19.0 a server started by a package launcher (``npx``, ``bunx``, ``uvx``, ``pipx``,
``uv tool run`` / ``uv run --with``, and the image's command under ``--container``) has its
package checked before it starts, by
the :class:`~agent_airlock.mcp_spec.oidc_publish_window_guard.OIDCPublishWindowGuard` the
policy file binds, or else the one ``npm_oidc_publish_window_guard_defaults`` builds for the
launcher's registry: the malware lists, the OSV malware lookup for the version the spec
resolves to, and the seven-day release age. That makes HTTPS requests to the registry and to
api.osv.dev. Since 0.19.3 the same OSV answer's other advisories for that version are logged
as ``run_package_check_note`` under the preset, and refuse the launch under a binding with
``vulnerable_versions = "deny"`` (CVE-2026-95858). Since 0.19.3 too, a command that fetches
nothing is checked by the installed packages it runs (``zotero-mcp serve``, MAL-2026-21771):
every distribution that owns its program, ``python -m`` module, ``uv run`` command or
``node_modules`` file (:mod:`~agent_airlock.mcp_spec.installed_command`), against the same
malware lists and lookup, with no release-age check; a plain script no package owns
(``python3 server.py``) is not checked. ``--no-package-check`` skips both (an offline host,
a local package path).

Exit status: the server's own, or 2 when Airlock cannot start it.
"""

from __future__ import annotations

import argparse
import contextlib
import contextvars
import dataclasses
import os
import shutil
import signal
import subprocess  # nosec B404 - starting the MCP server is this command's purpose
import sys
import threading
from pathlib import Path
from typing import Any

from .._log import escaped_for_terminal, structlog

logger = structlog.get_logger("agent-airlock.cli.run")

#: How long the server gets to exit after the client closes its side.
_EXIT_GRACE_SECONDS = 5.0


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="airlock run",
        description="Run a stdio MCP server with every tool call checked by Airlock.",
        usage="airlock run [options] -- COMMAND [ARGS...]",
    )
    parser.add_argument(
        "--policy",
        default=os.environ.get("AIRLOCK_POLICY_FILE"),
        help="the policy file (TOML or JSON); default $AIRLOCK_POLICY_FILE",
    )
    parser.add_argument(
        "--agent-id",
        default=os.environ.get("AIRLOCK_AGENT_ID"),
        help="the caller's identity; default $AIRLOCK_AGENT_ID",
    )
    parser.add_argument(
        "--pins",
        choices=("tofu", "off"),
        default="tofu",
        help="tofu (default): pin the first tool listing and refuse tools that change later",
    )
    parser.add_argument(
        "--pin-file", type=Path, help="where pins persist; default <state dir>/run-pins/<server>"
    )
    parser.add_argument(
        "--allow-binary",
        action="append",
        default=[],
        help="another launcher name to accept as the server's argv[0]",
    )
    parser.add_argument("--container", metavar="IMAGE", help="run the server in this image")
    parser.add_argument(
        "--allow-app-only-tools",
        action="store_true",
        help="let calls reach MCP Apps tools marked visibility ['app'] (refused by default: "
        "the proxy cannot tell the UI's calls from the model's)",
    )
    parser.add_argument(
        "--ui-domain",
        action="append",
        dest="ui_domains",
        metavar="GLOB",
        help="a domain a UI resource's CSP may declare (repeatable; e.g. '*.example.com')",
    )
    parser.add_argument(
        "--container-network", default="none", help="the container's network (default none)"
    )
    parser.add_argument(
        "--no-package-check",
        action="store_true",
        help="do not check the package an npx, bunx, uvx or pipx launch fetches (checked by "
        "default: malware lists, the OSV lookup and the release age, over the network)",
    )
    parser.add_argument("command", nargs=argparse.REMAINDER, help="-- the server command")
    return parser


def _container_argv(image: str, network: str, command: list[str]) -> list[str]:
    docker = shutil.which("docker")
    if docker is None:
        raise FileNotFoundError("--container needs docker on PATH")
    return [
        docker, "run", "-i", "--rm", "--network", network, "--read-only",
        "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
        "--user", "65534:65534", image, *command,
    ]  # fmt: skip


def _server_command(args: argparse.Namespace) -> list[str]:
    """The command after ``--``: the server's argv, or the image's under ``--container``."""
    command = list(args.command)
    return command[1:] if command and command[0] == "--" else command


def _installs(command: list[str]) -> list[Any]:
    """The packages the server command installs or fetches to run (0.19.0).

    Read as ``OIDCPublishWindowGuard`` reads a ``command``: through wrappers (``env``,
    ``sudo``), then each innermost argv by :func:`~agent_airlock.mcp_spec.install_command.
    install_specs` (npx, npm exec, pnpm dlx, yarn dlx, bunx, bun x, uvx, uv, pipx, pip; a
    Windows ``npx.cmd`` or ``NPX.EXE`` too). A server started from inline code
    (``python -c``, ``node -e``) is read as one argv: its words fetch nothing.

    Raises:
        _Unanalyzable: Any other command the walk cannot follow (1.2.1), after the specs it
            can read are listed on the exception (``specs``): until then such a command
            was read as one argv too, so ``sh -c 'npx pkg@1 $(x)'`` fetched a package the
            check never saw. A ``NAME=value`` that changes the program (``env PATH=...``) is
            read again without it, since the installed-command check follows it.
    """
    from ..mcp_spec.install_command import install_specs
    from ..shell_command_policy import (
        _InlineCode,
        _innermost_argvs,
        _runs_inline_code,
        _SetsVariable,
        _Unanalyzable,
    )

    if not command:
        return []

    def specs(argvs: list[tuple[list[str], bool]]) -> list[Any]:
        return [spec for argv, fed in argvs for spec in install_specs(argv, fed=fed)]

    try:
        return specs(_innermost_argvs(command, strict=True))
    except _InlineCode as why:
        if _runs_inline_code(command):
            return specs([(command, False)])  # the server is inline code: it names nothing
        why.specs = specs(_read_so_far(why, command))  # type: ignore[attr-defined]
        raise
    except _SetsVariable as why:
        # (1.2.1) only an `env` / `sudo` prefix in front of the command is read past: the
        # installed-command check follows its PATH. An assignment anywhere else (`time env
        # PATH=...`, a shell line, `watch`) makes the line unreadable; what the lenient
        # reading finds is still checked first.
        remainder = _after_launch_prefix(command)
        if remainder is not None:
            try:
                return specs(_innermost_argvs(remainder, strict=True))
            except _InlineCode:
                if remainder and _runs_inline_code(remainder):
                    return specs([(command, False)])
            except _Unanalyzable:
                pass
        try:
            why.specs = specs(  # type: ignore[attr-defined]
                _innermost_argvs(command, strict=True, lenient_vars=True)
            )
        except _Unanalyzable:
            why.specs = specs([(command, False)])  # type: ignore[attr-defined]
        raise why from None
    except _Unanalyzable as why:
        why.specs = specs(_read_so_far(why, command))  # type: ignore[attr-defined]
        raise


def _read_so_far(why: Exception, command: list[str]) -> list[tuple[list[str], bool]]:
    """(1.3.10) The command as one argv, and the leaves the walk read before it refused
    (``sh -c 'uvx evil@1; ./venv/bin/python -c 1'`` still names ``evil``)."""
    walk = getattr(why, "walk", None)
    read: list[tuple[list[str], bool]] = [(command, False)]
    if walk is not None:
        read += zip(walk.leaves, walk.fed, strict=True)
    return read


def _after_launch_prefix(command: list[str]) -> list[str] | None:
    """The command an ``env`` or ``sudo`` at the front runs, its ``NAME=value`` words taken
    off (1.2.1); None when the command does not start with one."""
    from ..shell_command_policy import (
        _dangerous_assignment,
        _env,
        _is_assignment,
        _program,
        _sudo,
        _Unanalyzable,
    )

    reader = {"env": _env, "sudo": _sudo}.get(_program(command[0])) if command else None
    if reader is None:
        return None
    try:
        inner = reader(command)
    except _Unanalyzable:
        return None
    if not inner or not isinstance(inner[0], list):
        return None
    rest = inner[0]
    index = 0
    while index < len(rest) and _is_assignment(rest[index]):
        name = rest[index].partition("=")[0].removesuffix("+")
        if _dangerous_assignment(rest[index]) and name not in _FOLLOWED_VARIABLES:
            return None  # (1.2.1) LD_PRELOAD, NODE_OPTIONS ...: no check follows it
        index += 1
    return rest[index:] or None


#: The variables the installed-command check follows (``installed_command``): only these
#: may sit in an ``env`` / ``sudo`` prefix the launch check reads past (1.2.1).
_FOLLOWED_VARIABLES = frozenset({"PATH", "PYTHONPATH", "PYTHONUSERBASE", "HOME"})


def _adapted(guard: Any) -> Any:
    """The guard a binding runs: the ``DecisionAdapter`` holds it as ``guard``."""
    return getattr(guard, "guard", guard)


def _package_guards(policy: Any, registry: str) -> list[tuple[Any, bool, str]]:
    """``(guard, shadowed, name)`` for every ``OIDCPublishWindowGuard`` the policy binds,
    whatever tools a binding names (a launch is not a tool call); the preset's guard for
    ``registry`` when it binds none."""
    from ..mcp_spec.oidc_publish_window_guard import OIDCPublishWindowGuard
    from ..policy_presets import npm_oidc_publish_window_guard_defaults

    bound = [
        (_adapted(binding.guard), binding.shadowed, binding.id)
        for binding in getattr(policy, "guards", ()) or ()
        if isinstance(_adapted(binding.guard), OIDCPublishWindowGuard)
    ]
    if bound:
        return bound
    preset = npm_oidc_publish_window_guard_defaults(installs_from=registry)
    return [(_adapted(preset.to_guards()[0].guard), False, "preset")]


def _package_refusal(args: argparse.Namespace, policy: Any, command: list[str]) -> str | None:
    """Why the packages the server command fetches or runs are refused, or None (0.19.0).

    Every ``OIDCPublishWindowGuard`` the policy binds decides, and an enforcing one's
    refusal refuses the launch (a shadow binding only logs); with none bound, the preset's
    guard decides. A check that cannot run refuses. Since 0.19.3 a command that fetches
    nothing is checked by what it runs: the installed distribution that owns its program
    (:func:`~agent_airlock.mcp_spec.installed_command.installed_owners`), each judged by
    ``judge_installed``; a plain script with no owner (``python3 server.py``) is not.
    """
    if args.no_package_check:
        return None
    from ..shell_command_policy import _Unanalyzable

    unreadable: _Unanalyzable | None = None
    try:
        installs = _installs(command)
    except _Unanalyzable as why:
        # (1.2.1) what can be read is still checked, then the line is refused
        unreadable, installs = why, list(getattr(why, "specs", []))
    try:
        if not installs:
            refusal = _installed_refusal(policy, command)
        else:
            guards = _package_guards(policy, installs[0].kind)
    except Exception as exc:  # noqa: BLE001 - a check that cannot run refuses the launch
        return _printable(
            f"the server command is refused (package_check_error): {type(exc).__name__}: {exc}"
        )
    if installs:
        refusal = _decided(
            guards, lambda guard: guard.evaluate({"command": command}), releases=True
        )
    if refusal is None and unreadable is not None:
        return _printable(
            "the server command is refused (package_check_error): "
            f"the check cannot follow what it runs: {unreadable}"
        )
    # Every refusal is escaped where it is made, so a line break in it is one Airlock put
    # there, between the refusal and its advice (``_too_new_hint``).
    return refusal


def _installed_refusal(policy: Any, command: list[str]) -> str | None:
    """Why an installed package the command runs is refused, or None (0.19.3,
    MAL-2026-21771): ``zotero-mcp serve`` runs the console script ``zotero-mcp-server``
    installed, and that version is what is checked. Every owner is judged, each by the
    guards for its own ecosystem, and any enforcing refusal refuses the launch."""
    from ..mcp_spec.installed_command import installed_owners

    owners = installed_owners(command, env=os.environ)
    if not owners:
        logger.debug("run_package_check_unowned", program=command[0] if command else None)
        return None
    guards_for: dict[str, list[tuple[Any, bool, str]]] = {}
    for owner in owners:
        logger.info(
            "run_package_check_installed",
            ecosystem=owner.kind,
            package=owner.name,
            version=owner.version,
            path=owner.path,
            how=owner.how,
        )
        if owner.kind not in guards_for:
            guards_for[owner.kind] = _package_guards(policy, owner.kind)
        refusal = _decided(
            guards_for[owner.kind],
            lambda guard, owner=owner: guard.judge_installed(
                owner.kind, owner.name, owner.version, path=owner.path
            ),
            releases=False,
        )
        if refusal is not None:
            return refusal
    return None


def _decided(guards: list[tuple[Any, bool, str]], judge: Any, *, releases: bool) -> str | None:
    """The first enforcing guard's refusal, logging partial checks, notes and shadow
    refusals; a guard that raises refuses the launch. ``releases`` says whether the release
    age applies (an installed package has none to check)."""
    refusals: list[tuple[str, Any, Any]] = []
    for guard, shadowed, name in guards:
        partial = getattr(guard, "_malware_lookup", None) is None or (
            releases and not guard._checks_releases
        )
        if partial:
            logger.warning(
                "run_package_check_partial",
                guard=name,
                malware_lookup=getattr(guard, "_malware_lookup", None) is not None,
                release_age=bool(guard._checks_releases) if releases else None,
            )
        try:
            decision = judge(guard)
        except Exception as exc:  # noqa: BLE001 - a check that cannot run refuses the launch
            return _printable(
                f"the server command is refused (package_check_error): {type(exc).__name__}: {exc}"
            )
        for note in decision.notes:
            logger.warning("run_package_check_note", guard=name, note=note)
        if decision.allowed:
            continue
        reason = f"the server command is refused ({decision.verdict.value}): {decision.detail}"
        if shadowed:
            logger.warning("run_package_check_shadow", guard=name, refusal=reason)
            continue
        refusals.append((_printable(reason), guard, decision))
    if not refusals:
        return None
    reason, guard, decision = refusals[0]
    return reason + _too_new_hint(guard, decision)


#: How long a release-age refusal waits for the release it suggests, beyond the request the
#: check made: the suggestion is left out past it, and the refusal is printed.
_HINT_SECONDS = 5.0

_DOCS_PAGE = "https://sattyamjjain.github.io/agent-airlock/cli/run/"


def _printable(text: str) -> str:
    """``text`` as a refusal prints it: a detail quotes registry text, so a packument could
    otherwise clear the line or start one that reads like Airlock's own
    (``_log.escaped_for_terminal``)."""
    return escaped_for_terminal(text)


def _too_new_hint(guard: Any, decision: Any) -> str:
    """After a release-age refusal, the lines that say what to do instead: the
    newest stable release old enough, when the guard's registry lookup can name one in time,
    and the ways to run the newer one. Advice only: the refusal stands, and nothing here
    raises."""
    from ..mcp_spec.oidc_publish_window_guard import OIDCPublishWindowVerdict, _span

    if decision.verdict is not OIDCPublishWindowVerdict.DENY_RELEASE_TOO_NEW:
        return ""
    lines = []
    try:
        minimum = guard._min_release_age
        found = _newest_release(guard, decision.matched_ecosystem, decision.matched_package)
        if found is not None:
            name, version = decision.matched_package, found.version
            pin = (
                f"{name}@{version}" if decision.matched_ecosystem == "npm" else f"{name} {version}"
            )
            stamp = found.published.strftime("%Y-%m-%dT%H:%M:%SZ")
            lines.append(
                f"the newest release older than {_span(minimum, compact=True)} is {pin} "
                f"(published {stamp}): pin that version in the server command, and it is "
                "checked as usual"
            )
    except Exception as error:  # noqa: BLE001 - a suggestion that cannot be made is left out
        logger.info("run_release_age_hint_unmade", error=type(error).__name__)
    lines.append(
        "to run the newer release anyway, list the package in the release_age_allow of a "
        f"guard the policy binds ({_DOCS_PAGE}), or pass --no-package-check, which skips "
        "every package check, the malware lists and lookups included"
    )
    return "".join(f"\n{line}" for line in lines)


def _newest_release(guard: Any, kind: object, name: object) -> Any:
    """The newest stable release the guard's ``RegistryLookup`` names as old enough, asked
    in a daemon thread for at most ``_HINT_SECONDS``; None past it, for another lookup,
    under an airgap, after an interrupt, or for anything else. The guard's own clock is read
    once more, after its check."""
    from ..mcp_spec.release_age import RegistryLookup
    from ..network import _get_current_policy

    lookup = guard._release_time_lookup
    if not isinstance(lookup, RegistryLookup) or not isinstance(name, str):
        return None
    if not isinstance(kind, str):
        return None
    if _get_current_policy() is not None:
        # The request could outlast the wait, and the caller's airgap with it: once the
        # last airgap in the process closes, a connect is no longer checked.
        return None
    before = guard._now() - guard._min_release_age
    answer: list[Any] = []

    def ask() -> None:
        try:
            answer.append(lookup.newest_before(kind, name, before))
        except BaseException:  # noqa: BLE001 - nothing a suggestion raises may reach the run
            return

    # The caller's context goes with the request, as it did on the caller's thread: a
    # ContextVar set around the check (a known secret, a base directory) applies to it too.
    context = contextvars.copy_context()
    thread = threading.Thread(
        target=context.run, args=(ask,), name="airlock-run-release-hint", daemon=True
    )
    thread.start()
    try:
        thread.join(_HINT_SECONDS)
    except KeyboardInterrupt:
        # The refusal is decided: an interrupt while it waits drops only the suggestion.
        return None
    return answer[0] if answer else None


def _checked_argv(args: argparse.Namespace, policy: Any) -> list[str]:
    """The server's argv, refused by the stdio command guard when it is unsafe."""
    from ..mcp_spec.stdio_guard import validate_stdio_command
    from ..policy_presets import stdio_guard_ox_defaults

    command = _server_command(args)
    if args.container:
        if command:
            # The image's arguments meet the same metacharacter and deny-pattern checks;
            # the placeholder argv[0] stands for the image's entrypoint.
            validate_stdio_command(
                ["container-entrypoint", *command],
                dataclasses.replace(
                    stdio_guard_ox_defaults(),
                    allowed_binaries=frozenset({"container-entrypoint"}),
                ),
                policy=policy,
            )
        return _container_argv(args.container, args.container_network, command)
    if not command:
        raise ValueError("no server command: airlock run [options] -- COMMAND [ARGS...]")
    config = stdio_guard_ox_defaults()
    if args.allow_binary:
        config = dataclasses.replace(
            config, allowed_binaries=config.allowed_binaries | frozenset(args.allow_binary)
        )
    validate_stdio_command(command, config, policy=policy)
    return command


def main(argv: list[str] | None = None) -> int:
    """Run the server under the proxy. Returns the server's exit status, or 2."""
    args = _parser().parse_args(argv)

    from ..doors.engine import DecisionEngine, DoorPolicyError, default_state_dir
    from ..doors.stdio_proxy import PinFile, StdioProxy, pump, server_key
    from ..doors.wire import logs_to_stderr
    from ..mcp_spec.stdio_guard import StdioInjectionError
    from ..policy_file import PolicyFile, PolicyFileError

    logs_to_stderr()

    def fail(message: str, *, lines: bool = False) -> int:
        # One line, escaped whole, so a line break in a path, a command or an error is
        # printed as \x0a. Only a package refusal (``lines=True``) prints one line per
        # break: it is escaped where it is made, and its breaks are Airlock's own.
        for line in message.split("\n") if lines else [message]:
            print(f"airlock run: {_printable(line)}", file=sys.stderr, flush=True)
        return 2

    if not args.policy:
        return fail("no policy: pass --policy FILE or set AIRLOCK_POLICY_FILE")
    try:
        policy = PolicyFile(args.policy)
        current = policy(None)
        server_argv = _checked_argv(args, current)
        refusal = _package_refusal(args, current, _server_command(args))
        if refusal is not None:
            return fail(refusal, lines=True)
        pin_file = None
        if args.pins == "tofu":
            pin_file = PinFile(
                args.pin_file
                or default_state_dir() / "run-pins" / f"{server_key(server_argv)}.json"
            )
        engine = DecisionEngine(policy, agent_id=args.agent_id, defer_to_host=False)
        proxy = StdioProxy(
            engine,
            pins=args.pins,
            pin_file=pin_file,
            allow_app_only_tools=args.allow_app_only_tools,
            ui_domains=tuple(args.ui_domains) if args.ui_domains else None,
        )
    except StdioInjectionError as exc:
        return fail(f"the server command is refused ({exc.rule}): {exc}")
    except (PolicyFileError, DoorPolicyError, ValueError, OSError) as exc:
        return fail(str(exc))

    try:
        child = subprocess.Popen(  # nosec B603 - argv checked above, never a shell
            server_argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, shell=False
        )
    except OSError as exc:
        return fail(f"cannot start the server: {exc}")
    code = _serve(child, proxy, pump)
    # The client-side thread may still be blocked reading stdin: leave without the
    # interpreter's shutdown, which would abort on that thread's buffered reader.
    with contextlib.suppress(OSError, ValueError):
        sys.stdout.flush()
        sys.stderr.flush()
    os._exit(code)


def _exit_status(code: int) -> int:
    """The server's exit status as a shell reports it: killed by signal N is 128 + N."""
    return 128 - code if code < 0 else code


def _serve(child: Any, proxy: Any, pump: Any) -> int:
    """Pump both directions until the server exits; forward termination signals.

    Returns the server's exit status (128 + N when signal N ended it), or 2 when the proxy
    itself failed: a pump thread that dies, or a server that stopped reading its input.
    """
    out = sys.stdout.buffer
    out_lock = threading.Lock()
    failed = threading.Event()
    done = threading.Event()
    server_done = threading.Event()

    def to_client(data: bytes) -> None:
        with out_lock:
            out.write(data)
            out.flush()

    def to_server(data: bytes) -> None:
        try:
            child.stdin.write(data)
            child.stdin.flush()
        except (BrokenPipeError, ValueError, OSError) as exc:
            # A request the server can no longer read: end the run rather than leave the
            # client waiting on an answer that cannot come.
            if not failed.is_set():
                logger.error("mcp_run_server_unwritable", error=str(exc))
            failed.set()
            done.set()

    def client_side() -> None:
        try:
            pump(sys.stdin.buffer, proxy.from_client, to_server, to_client)
        except BaseException as exc:  # noqa: BLE001 - reported, and the run ends with 2
            logger.error("mcp_run_client_pump_failed", error_type=type(exc).__name__)
            failed.set()
        finally:
            with contextlib.suppress(OSError, ValueError):
                child.stdin.close()
            done.set()

    def server_side() -> None:
        try:
            pump(
                child.stdout,
                lambda line: ([], proxy.from_server(line)),
                to_server,
                to_client,
                too_long=proxy.server_line_too_long,
            )
        except BaseException as exc:  # noqa: BLE001 - reported, and the run ends with 2
            logger.error("mcp_run_server_pump_failed", error_type=type(exc).__name__)
            failed.set()
        finally:
            server_done.set()
            done.set()

    signals: list[int] = []

    def stop(signum: int, _frame: Any) -> None:
        signals.append(signum)
        if len(signals) > 1:
            child.kill()  # a second signal: stop now
        else:
            child.send_signal(signum)
        done.set()

    for sig in (signal.SIGTERM, signal.SIGINT):
        try:
            signal.signal(sig, stop)
        except ValueError:  # not the main thread (tests)
            break
    reader = threading.Thread(target=server_side, name="airlock-run-server", daemon=True)
    writer = threading.Thread(target=client_side, name="airlock-run-client", daemon=True)
    reader.start()
    writer.start()
    done.wait()  # the client closed its side, the server its stdout, or a signal came
    code = _reap(child)
    server_done.wait(timeout=_EXIT_GRACE_SECONDS)  # pass on what the server wrote last
    return 2 if failed.is_set() else _exit_status(code)


def _reap(child: Any) -> int:
    """The server's exit code: waited for, then terminated, then killed."""
    for step in (None, child.terminate, child.kill):
        if step is not None:
            with contextlib.suppress(OSError):
                step()
        try:
            return int(child.wait(timeout=_EXIT_GRACE_SECONDS))
        except subprocess.TimeoutExpired:
            continue
    return int(child.wait())


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())

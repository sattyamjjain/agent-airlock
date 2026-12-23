"""1.3.10: a door hands the engine every argument as its host sent it, and each reader of a
path argument reads a relative one under the hook's working directory (``_base_dir``).

Every gate that reads a value as text (a command line, a URL, an option, a payload) reads
what the host runs; step 3, ``bind_resolved_paths``, the policy engines' ``paths`` fact and a
``WRITE_FILE`` lease read a relative path where the host opens it. A call outside a door
reads paths as before.
"""

from __future__ import annotations

import base64
import contextlib
import json
import os
import pickle
import threading
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest

from agent_airlock import Airlock, AirlockConfig, AirlockContext, SecurityPolicy
from agent_airlock.doors.engine import DecisionEngine
from agent_airlock.doors.hosts import HOOK_HANDLERS, HOSTS, decide_hook
from agent_airlock.filesystem import FilesystemPolicy
from agent_airlock.guards import GuardBinding, GuardCall
from agent_airlock.policy_engines import ExternalPolicyGuard

_METADATA_URL = "http://169.254.169.254/latest"
_TEXT_PICKLE = "cos\nsystem\n(S'cat /etc/passwd'\ntR."
# three secret-named lines: a dump the secret guard reads only from the value's first line
_ENV_DUMP = "MY_PAT=abc/def\nYOUR_PAT=ghi\nTHEIR_PAT=jkl"


def _b64_pickle() -> str:
    text = base64.b64encode(pickle.dumps(b"\xff" * 6, protocol=4)).decode()
    assert "/" in text and text.startswith("gA")
    return text


@pytest.fixture
def work(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """The agent's directory; the door runs in another one."""
    work = (tmp_path / "work").resolve()
    (work / ".ssh").mkdir(parents=True)
    (work / ".ssh" / "config").write_text("Host x\n")
    (work / "docs").mkdir()
    (work / "docs" / "a.txt").write_text("x\n")
    for name in ("-x", "lnk:", "lnk"):
        (work / name).symlink_to(work / ".ssh")
    (work / "home").mkdir()
    monkeypatch.setenv("HOME", str(work / "home"))
    elsewhere = (tmp_path / "elsewhere").resolve()
    elsewhere.mkdir()
    monkeypatch.chdir(elsewhere)
    return work


def _engine(
    tmp_path: Path, work: Path | None, config: Mapping[str, Any] | None = None, **policy: Any
) -> DecisionEngine:
    """A door engine; ``work`` set, with a filesystem policy rooted there."""
    settings: dict[str, Any] = dict(config or {})
    if work is not None:
        settings.setdefault("filesystem_policy", FilesystemPolicy(allowed_roots=[work]))
    return DecisionEngine(
        SecurityPolicy(allowed_tools=["*"], **policy),
        config=AirlockConfig(**settings),
        state_dir=tmp_path / "state",
    )


def _mcp(
    arguments: dict[str, Any], cwd: Path | str | None, tool: str = "mcp__srv__t"
) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "hook_event_name": "PreToolUse",
        "tool_name": tool,
        "tool_input": arguments,
    }
    if cwd is not None:
        payload["cwd"] = str(cwd)
    return payload


def _exit(engine: DecisionEngine, payload: dict[str, Any], host: str = "claude-code") -> int:
    return decide_hook(engine, HOSTS[host], payload).exit_code


class TestEveryGateReadsAPathNamedArgumentAsSent:
    def test_a_shell_command(self, tmp_path: Path, work: Path) -> None:
        from agent_airlock.shell_command_policy import ShellCommandPolicy

        shell = ShellCommandPolicy(deny=("rm",), command_args=("cmd",), default="allow")
        engine = _engine(tmp_path, work, shell_command_policy=shell)
        assert _exit(engine, _mcp({"cmd": "rm -rf /tmp/x"}, work)) == 2
        assert _exit(engine, _mcp({"cmd": "ls -l docs/a.txt"}, work)) == 0

    @pytest.mark.parametrize(
        "arguments",
        [
            {"source": _METADATA_URL},
            {"src": _METADATA_URL},
            {"target": _METADATA_URL},
            {"destination": _METADATA_URL},
            {"path": _METADATA_URL},
            {"paths": [_METADATA_URL]},
        ],
        ids=["source", "src", "target", "destination", "path", "paths-list"],
    )
    def test_a_url_reaches_the_endpoint_policy(
        self, tmp_path: Path, work: Path, arguments: dict[str, Any]
    ) -> None:
        from agent_airlock.network import EndpointPolicy

        policies = {"mcp__srv__t": EndpointPolicy(allowed_endpoints=["example.com"])}
        engine = _engine(tmp_path, work, {"endpoint_policies": policies})
        assert _exit(engine, _mcp(arguments, work)) == 2

    def test_a_url_reaches_a_bound_ssrf_guard(self, tmp_path: Path, work: Path) -> None:
        from agent_airlock.ssrf_egress_guard import SSRFEgressGuard

        guard = SSRFEgressGuard(resolver=lambda _host: ["93.184.216.34"])
        engine = _engine(tmp_path, work, guards=(guard,))
        assert _exit(engine, _mcp({"source": _METADATA_URL}, work)) == 2

    def test_a_url_reaches_the_egress_meter(self, tmp_path: Path, work: Path) -> None:
        from agent_airlock.egress_volume_guard import EgressVolumeGuard

        engine = _engine(tmp_path, work, guards=(EgressVolumeGuard(max_bytes_per_call=10),))
        payload = _mcp({"source": "http://example.com/" + "a" * 50}, work)
        assert _exit(engine, payload) == 2

    def test_an_option_reaches_the_sink_guard(self, tmp_path: Path, work: Path) -> None:
        from agent_airlock.tool_arg_sink_guard import ToolArgSinkGuard

        sink = ToolArgSinkGuard(option_args=frozenset({"target"}))
        engine = _engine(tmp_path, work, tool_arg_sink_guard=sink)
        assert _exit(engine, _mcp({"target": "--upload-pack=/x"}, work)) == 2

    @pytest.mark.parametrize(
        "arguments",
        [{"source": _b64_pickle()}, {"path": _TEXT_PICKLE}],
        ids=["base64-under-source", "text-under-path"],
    )
    def test_a_pickle_reaches_the_deserialization_guard(
        self, tmp_path: Path, work: Path, arguments: dict[str, Any]
    ) -> None:
        from agent_airlock.safe_types import UnsafeDeserializationGuard

        engine = _engine(tmp_path, work, guards=(UnsafeDeserializationGuard(),))
        assert _exit(engine, _mcp(arguments, work)) == 2

    @pytest.mark.parametrize("key", ["file", "path"])
    def test_an_env_dump_reaches_the_secret_guard(
        self, tmp_path: Path, work: Path, key: str
    ) -> None:
        from agent_airlock.argument_secret_guard import ArgumentSecretGuard

        engine = _engine(tmp_path, work, argument_secret_guard=ArgumentSecretGuard(mode="block"))
        assert _exit(engine, _mcp({key: _ENV_DUMP}, work)) == 2

    def test_the_docker_gateway_hook_with_a_working_directory(
        self, tmp_path: Path, work: Path
    ) -> None:
        from agent_airlock.shell_command_policy import ShellCommandPolicy

        shell = ShellCommandPolicy(deny=("rm",), command_args=("cmd",), default="allow")
        engine = _engine(tmp_path, work, shell_command_policy=shell)
        call = {"Session": {}, "Params": {"name": "t", "arguments": {}}, "Extra": None}
        call["Params"]["arguments"] = {"cmd": "rm -rf /tmp/x"}
        refused = decide_hook(engine, HOSTS["docker-mcp"], call, cwd=str(work))
        assert json.loads(refused.stdout)["isError"] is True
        call["Params"]["arguments"] = {"cmd": "ls docs/a.txt"}
        assert decide_hook(engine, HOSTS["docker-mcp"], call, cwd=str(work)).stdout == ""

    def test_the_serve_hook_route(self, tmp_path: Path, work: Path) -> None:
        import http.client

        from agent_airlock.doors.server import DoorServer, ServeOptions
        from agent_airlock.shell_command_policy import ShellCommandPolicy

        shell = ShellCommandPolicy(deny=("rm",), command_args=("cmd",), default="allow")
        engine = _engine(tmp_path, work, shell_command_policy=shell)
        token = "b" * 40
        door = DoorServer(engine, ServeOptions(port=0, tokens={token: None}), hooks=HOOK_HANDLERS)
        threading.Thread(target=door.serve_forever, daemon=True).start()
        try:
            port = door.server.server_address[1]  # type: ignore[index]
            connection = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
            body = json.dumps(_mcp({"cmd": "rm -rf /tmp/x"}, work))
            headers = {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}
            connection.request("POST", "/v1/hooks/claude-code", body=body, headers=headers)
            answer = json.loads(connection.getresponse().read())
            connection.close()
        finally:
            door.shutdown()
        assert answer["exit_code"] == 2


@dataclass
class _NoPathIn:
    """A policy evaluator that refuses any ``paths`` fact holding ``part``."""

    part: str

    def decide(self, facts: Mapping[str, Any]) -> tuple[bool, str]:
        met = any(self.part in path + "/" for path in facts["paths"])
        return (not met, "a path in a refused place" if met else "")


@dataclass
class _OnlyUnder:
    """A policy evaluator that allows only ``paths`` facts under ``root``."""

    root: Path

    def decide(self, facts: Mapping[str, Any]) -> tuple[bool, str]:
        outside = [p for p in facts["paths"] if not p.startswith(f"{self.root}/")]
        return (not outside, f"outside {self.root}: {outside}")


def _policy_engine(tmp_path: Path, paths_policy: bool) -> DecisionEngine:
    """A ``paths`` rule; with ``paths_policy``, a filesystem policy whose roots hold both the
    agent's directory and the door's, so only the rule can refuse."""
    binding = GuardBinding(ExternalPolicyGuard(_NoPathIn("/.ssh/")), tools=("*",))
    fs = FilesystemPolicy(allowed_roots=[tmp_path.resolve()], allow_symlinks=True)
    config = {"filesystem_policy": fs} if paths_policy else None
    return _engine(tmp_path, None, config, guards=(binding,))


class TestAPolicyEngineReadsAPathWhereTheHostOpensIt:
    @pytest.mark.parametrize("value", ["-x/config", "lnk:/config", "lnk/config"])
    @pytest.mark.parametrize("paths_policy", [False, True], ids=["no-path-policy", "path-policy"])
    def test_a_top_level_path(
        self, tmp_path: Path, work: Path, value: str, paths_policy: bool
    ) -> None:
        engine = _policy_engine(tmp_path, paths_policy)
        assert _exit(engine, _mcp({"path": value}, work)) == 2

    @pytest.mark.parametrize("value", ["-x/config", "lnk:/config"])
    def test_a_nested_path(self, tmp_path: Path, work: Path, value: str) -> None:
        engine = _policy_engine(tmp_path, True)
        assert _exit(engine, _mcp({"opts": {"path": value}}, work)) == 2

    def test_a_path_that_meets_nothing_is_allowed(self, tmp_path: Path, work: Path) -> None:
        engine = _policy_engine(tmp_path, False)
        assert _exit(engine, _mcp({"path": "docs/a.txt"}, work)) == 0
        assert _exit(engine, _mcp({"opts": {"path": "docs/a.txt"}}, work, "mcp__srv__u")) == 0

    def test_a_relative_path_with_no_working_directory_is_refused(
        self, tmp_path: Path, work: Path
    ) -> None:
        engine = _policy_engine(tmp_path, False)
        assert _exit(engine, _mcp({"path": "docs/a.txt"}, None)) == 2
        assert _exit(engine, _mcp({"path": str(work / "docs" / "a.txt")}, None)) == 0

    @pytest.mark.parametrize(
        "value",
        [
            " out/secret.txt",
            "\ufeffout/secret.txt",
            "out/secret.txt\n",
            " ../outside/secret.txt",
            "file:out/secret.txt",
            "file:///etc/passwd",
            "file://localhost/etc/passwd",
            "~/secret.txt",
        ],
    )
    @pytest.mark.parametrize("shape", ["top", "nested"])
    def test_every_form_a_tool_opens(
        self, tmp_path: Path, work: Path, value: str, shape: str
    ) -> None:
        # a host that trims opens ``out/secret.txt``; a file: reader the URI's path; a tool
        # that does not expand ``~`` opens ``~/secret.txt`` under its own directory
        outside = tmp_path / "outside"
        outside.mkdir()
        (outside / "secret.txt").write_text("s\n")
        (work / "out").symlink_to(outside)
        (work / "~").symlink_to(outside)
        binding = GuardBinding(ExternalPolicyGuard(_OnlyUnder(work)), tools=("*",))
        engine = _engine(tmp_path, None, guards=(binding,))
        arguments = {"path": value} if shape == "top" else {"opts": {"path": value}}
        assert _exit(engine, _mcp(arguments, work)) == 2

    @pytest.mark.parametrize("value", ["docs/a.txt", " docs/a.txt", "~/x.txt", "file:/x"])
    def test_a_form_inside_is_allowed(self, tmp_path: Path, work: Path, value: str) -> None:
        binding = GuardBinding(ExternalPolicyGuard(_OnlyUnder(work)), tools=("*",))
        engine = _engine(tmp_path, None, guards=(binding,))
        allowed = value != "file:/x"  # the URI names /x
        assert (_exit(engine, _mcp({"path": value}, work)) == 0) is allowed

    @pytest.mark.parametrize("host", ["claude-code", "amp"])
    def test_with_no_working_directory_the_refusal_says_so(
        self, tmp_path: Path, work: Path, host: str
    ) -> None:
        from agent_airlock._base_dir import RELATIVE_PATH_HINT

        engine = _policy_engine(tmp_path, False)
        payload = _mcp({"path": "docs/a.txt"}, None)
        if host == "amp":
            payload = {"hook_event_name": "tool.call", "tool": "mcp__srv__t",
                       "input": {"path": "docs/a.txt"}}  # fmt: skip
        answer = decide_hook(engine, HOSTS[host], payload)
        assert answer.exit_code == 2
        assert RELATIVE_PATH_HINT in answer.stderr + answer.stdout
        assert "could not decide" not in answer.stderr + answer.stdout

    def test_a_shadow_policy_still_refuses_it(self, tmp_path: Path, work: Path) -> None:
        binding = GuardBinding(ExternalPolicyGuard(_NoPathIn("/.ssh/")), tools=("*",))
        engine = _engine(tmp_path, None, guards=(binding,), enforcement="shadow")
        assert _exit(engine, _mcp({"path": "docs/a.txt"}, None)) == 2
        assert _exit(engine, _mcp({"path": "lnk/config"}, work)) == 0  # shadowed, as before


class TestWithNoWorkingDirectoryAKeyStepThreeReadsNoPathIn:
    """A door whose host named no directory refuses a relative ``paths`` fact, except a
    plain word (letters, digits, ``_``, ``-``) under a key the fact reads as a path's only
    because a path word sits inside a word that names none (``direction``, ``profile``,
    ``xpath``) or because ``url`` or ``uri`` ends the key (``file_url``, ``redirect_uri``).
    A word that ends with a path word names one (``keyfile``, ``workdir``), and so does a
    key that offers a path beside a URL (``path_or_url``)."""

    _PLAIN = (
        {"direction": "north"},
        {"profile": "dev"},
        {"file_url": "report"},
        {"redirect_uri": ["callback"]},
        {"o": {"redirectURI": "callback_2"}},
        {"fileURL": "report"},
        {"profiles": "dev"},
        {"directive": "strict"},
        {"xpath": "item"},
        {"filed_at": "monday"},  # a path word that starts a word names no path
        {"pathology": "benign"},
    )
    _REFUSED = (
        {"key_file": ".netrc"},
        {"ssh_dir": ".ssh"},
        {"work_dir": "."},
        {"cert_file": "server.pem"},
        {"key_path": "id_rsa"},
        {"config_path": "settings.toml"},
        {"home_dir": "~root"},
        {"o": {"keyFile": "id_rsa"}},
        {"image_file": "cover"},
        {"key_files": ["pgpass"]},
        {"cache_paths": ["build"]},
        {"log_directory": "logs"},
        {"direction": " north"},
        {"profile": "~root"},
        {"profile": "dev.yaml"},
        {"download_dir": "lnk/config"},
        {"o": {"profile": "lnk/config"}},
        {"image_file": ".env"},
        {"direction": "notes.txt"},
        {"profile": "a\\b"},
        {"image_file": "../../etc/passwd"},
        {"path": "notes.txt"},
        {"o": {"file": "notes.txt"}},
        {"profile": "~/notes.txt"},
        {"profile": "file:notes.txt"},
        {"profile": "file:notes"},  # a file: URI names a place whatever its shape
        {"file": "xy://creds"},
        # a path word that ends a word (``keyfile``, ``workdir``), and ``url`` or ``uri``
        # that does not end the key or sits beside ``or``
        *(
            {key: "id_rsa"}
            for key in (
                "keyfile",
                "KEYFILE",
                "certfile",
                "pidfile",
                "logfile",
                "outfile",
                "infile",
                "dotfile",
                "credsfile",
                "inputfile",
                "workdir",
                "tmpdir",
                "basedir",
                "homedir",
                "datadir",
                "outdir",
                "sshdir",
                "subdir",
                "fpath",
                "keypath",
                "savepath",
                "dirpath",
                "filedir",
                "SSL_KEYFILE",
                "url_file",
                "urls_file",
                "uri_path",
                "url_dir",
                "path_or_url",
                "file_or_uri",
            )
        ),
    )

    def _check(self, engine: DecisionEngine, arguments: dict[str, Any], i: int) -> str:
        from agent_airlock._base_dir import reading_under

        properties = {key: {} for key in arguments}  # each argument declared, so it is read
        schema = {"type": "object", "properties": properties}
        request = {
            "schema": "airlock.check/v1",
            "tool": {"name": f"t{i}", "input_schema": schema},
            "arguments": arguments,
        }
        with reading_under(""):  # a gateway, or serve with no X-Airlock-Cwd
            return engine.check(request).decision

    def test_plain_text_is_allowed(self, tmp_path: Path) -> None:
        engine = _policy_engine(tmp_path, False)
        for i, arguments in enumerate(self._PLAIN):
            assert self._check(engine, arguments, i) == "allow", arguments
            assert _exit(engine, _mcp(arguments, None, f"mcp__srv__p{i}")) == 0, arguments
        assert self._check(engine, {"direction": "xy://creds"}, 9) == "allow"  # a URL here

    def test_a_path_is_still_refused(self, tmp_path: Path) -> None:
        engine = _policy_engine(tmp_path, False)
        for i, arguments in enumerate(self._REFUSED):
            assert self._check(engine, arguments, i) == "deny", arguments
            assert _exit(engine, _mcp(arguments, None, f"mcp__srv__r{i}")) == 2, arguments

    def test_a_role_path(self, tmp_path: Path) -> None:
        from agent_airlock._base_dir import NoBaseDirectory, reading_under
        from agent_airlock.policy_engines import checked_facts

        call = GuardCall(
            tool="t",
            arguments={"profile": "dev"},
            roles={"profile": "path"},
            session_id=None,
            metadata={},
        )
        with reading_under(""), pytest.raises(NoBaseDirectory):
            checked_facts(call)

    def test_with_a_working_directory_nothing_changes(self, work: Path) -> None:
        from agent_airlock._base_dir import reading_under
        from agent_airlock.policy_engines import checked_facts

        for word in ("north", "dev"):
            call = GuardCall(tool="t", arguments={"direction": word}, session_id=None, metadata={})
            with reading_under(str(work)):
                assert checked_facts(call)["paths"] == [str(work / word)]
            assert checked_facts(call)["paths"] == [os.path.realpath(word)]


class TestStepThreeReadsARelativePathUnderTheWorkingDirectory:
    def test_inside_the_roots(self, tmp_path: Path, work: Path) -> None:
        # the door runs outside the roots; until 1.3.10 step 3 read a nested relative path
        # from the door's own directory
        engine = _engine(tmp_path, work)
        assert _exit(engine, _mcp({"path": "docs/a.txt"}, work)) == 0
        assert _exit(engine, _mcp({"opts": {"path": "docs/a.txt"}}, work, "mcp__srv__u")) == 0

    def test_outside_the_roots(self, tmp_path: Path, work: Path) -> None:
        engine = _engine(tmp_path, work)
        assert _exit(engine, _mcp({"path": "../elsewhere/a.txt"}, work)) == 2

    def test_through_a_link_into_a_denied_directory(self, tmp_path: Path, work: Path) -> None:
        fs = FilesystemPolicy(allowed_roots=[work], deny_patterns=["**/.ssh/**"])
        engine = _engine(tmp_path, work, {"filesystem_policy": fs})
        assert _exit(engine, _mcp({"path": "lnk/config"}, work)) == 2
        assert _exit(engine, _mcp({"opts": {"path": "lnk/config"}}, work, "mcp__srv__u")) == 2

    @pytest.mark.parametrize("text", ["~/config", " ~/config"])
    def test_a_home_path_is_never_read_where_the_door_runs(
        self, tmp_path: Path, work: Path, text: str
    ) -> None:
        # HOME is inside the roots and the door runs outside them: a tool opens ``~/config``
        # in HOME or, taken literally, under its own directory, never the door's
        engine = _engine(tmp_path, work)
        assert _exit(engine, _mcp({"files": text}, work)) == 0
        (work / "~").symlink_to(work / ".ssh")
        fs = FilesystemPolicy(allowed_roots=[work], deny_patterns=["**/.ssh/**"])
        engine = _engine(tmp_path / "denied", work, {"filesystem_policy": fs})
        assert _exit(engine, _mcp({"files": text}, work)) == 2

    @pytest.mark.parametrize(
        "arguments", [{"path": "docs/a.txt"}, {"opts": {"path": "docs/a.txt"}}]
    )
    @pytest.mark.parametrize("cwd", [None, "", "work"], ids=["none", "empty", "relative"])
    def test_with_no_working_directory_it_is_refused(
        self, tmp_path: Path, work: Path, arguments: dict[str, Any], cwd: str | None
    ) -> None:
        engine = _engine(tmp_path, work)
        assert _exit(engine, _mcp(arguments, cwd)) == 2

    def test_the_engine_refuses_a_nested_one_itself(self, tmp_path: Path, work: Path) -> None:
        engine = _engine(tmp_path, work)
        answer = decide_hook(engine, HOSTS["claude-code"], _mcp({"o": {"path": "a/b.txt"}}, None))
        assert answer.exit_code == 2
        assert "relative and the call names no working directory" in answer.stderr

    @pytest.mark.parametrize("host", ["claude-code", "codex"])
    def test_the_host_gets_its_own_arguments_back(
        self, tmp_path: Path, work: Path, host: str
    ) -> None:
        fs = FilesystemPolicy(allowed_roots=[work], bind_resolved_paths=True)
        engine = _engine(tmp_path, work, {"filesystem_policy": fs})
        answer = decide_hook(engine, HOSTS[host], _mcp({"path": "docs/a.txt"}, work))
        # rebinding to the place it resolved to would change the arguments, which every
        # host but Claude Code reads as a refusal
        assert answer.exit_code == 0
        assert "updatedInput" not in answer.stdout


class _Forwarding(DecisionEngine):
    """A subclass that passes on only the principal."""

    def check(self, request: Any, **kw: Any) -> Any:
        return super().check(request, principal=kw.get("principal"))


class _OldSignature(DecisionEngine):
    """A subclass written against 1.3.9's signature."""

    def check(self, request: Any, *, principal: str | None = None) -> Any:
        return super().check(request, principal=principal)


class TestAnEngineSubclassReadsUnderTheWorkingDirectory:
    @pytest.mark.parametrize("cls", [_Forwarding, _OldSignature])
    def test_a_policy_engine_fact(self, tmp_path: Path, work: Path, cls: type) -> None:
        binding = GuardBinding(ExternalPolicyGuard(_NoPathIn("/.ssh/")), tools=("*",))
        engine = cls(
            SecurityPolicy(allowed_tools=["*"], guards=(binding,)),
            config=AirlockConfig(),
            state_dir=tmp_path / "state",
        )
        assert _exit(engine, _mcp({"opts": {"path": "lnk/config"}}, work)) == 2
        assert _exit(engine, _mcp({"opts": {"path": "docs/a.txt"}}, work)) == 0
        assert _exit(engine, _mcp({"opts": {"path": "docs/a.txt"}}, None)) == 2

    @pytest.mark.parametrize("cls", [_Forwarding, _OldSignature])
    def test_step_three(self, tmp_path: Path, work: Path, cls: type) -> None:
        fs = FilesystemPolicy(allowed_roots=[work], deny_patterns=["**/.ssh/**"])
        engine = cls(
            SecurityPolicy(allowed_tools=["*"]),
            config=AirlockConfig(filesystem_policy=fs),
            state_dir=tmp_path / "state",
        )
        assert _exit(engine, _mcp({"opts": {"path": "docs/a.txt"}}, work)) == 0
        assert _exit(engine, _mcp({"opts": {"path": "lnk/config"}}, work)) == 2


_PATH_SCHEMA = {"type": "object", "properties": {"path": {"type": "string"}}}
_TOKEN = "t" * 40


def _fs_engine(tmp_path: Path, work: Path, **settings: Any) -> DecisionEngine:
    fs = FilesystemPolicy(allowed_roots=[work], deny_patterns=["**/.ssh/**"])
    return DecisionEngine(
        SecurityPolicy(allowed_tools=["*"]),
        config=AirlockConfig(filesystem_policy=fs),
        state_dir=tmp_path / "state",
        **settings,
    )


class _Serve:
    def __init__(self, engine: DecisionEngine) -> None:
        from agent_airlock.doors.server import DoorServer, ServeOptions

        self.door = DoorServer(
            engine, ServeOptions(port=0, tokens={_TOKEN: "alice"}), hooks=HOOK_HANDLERS
        )
        threading.Thread(target=self.door.serve_forever, daemon=True).start()

    def post_headers(self, route: str, body: Any, cwds: list[str]) -> tuple[int, dict[str, Any]]:
        """POST with each of ``cwds`` as its own X-Airlock-Cwd header line."""
        import http.client

        port = int(self.door.server.server_address[1])  # type: ignore[index]
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
        data = json.dumps(body).encode()
        conn.putrequest("POST", route)
        conn.putheader("Authorization", f"Bearer {_TOKEN}")
        conn.putheader("Content-Type", "application/json")
        conn.putheader("Content-Length", str(len(data)))
        for cwd in cwds:
            conn.putheader("X-Airlock-Cwd", cwd)
        conn.endheaders(data)
        response = conn.getresponse()
        return response.status, json.loads(response.read())

    def post(self, route: str, body: Any, cwd: str | None = None) -> tuple[int, dict[str, Any]]:
        import http.client

        port = int(self.door.server.server_address[1])  # type: ignore[index]
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
        headers = {"Authorization": f"Bearer {_TOKEN}", "Content-Type": "application/json"}
        if cwd is not None:
            headers["X-Airlock-Cwd"] = cwd
        conn.request("POST", route, body=json.dumps(body), headers=headers)
        response = conn.getresponse()
        return response.status, json.loads(response.read())


@pytest.fixture
def serve(tmp_path: Path, work: Path) -> Any:
    server = _Serve(_fs_engine(tmp_path, work))
    yield server
    server.door.shutdown()


def _check(path: str) -> dict[str, Any]:
    return {
        "schema": "airlock.check/v1",
        "tool": {"name": "read", "input_schema": _PATH_SCHEMA},
        "arguments": {"path": path},
    }


def _authzen(path: str) -> dict[str, Any]:
    return {
        "subject": {"type": "identity", "id": "alice@example.com"},
        "action": {"name": "tools/call"},
        "resource": {"type": "tool", "id": "read", "properties": {"input_schema": _PATH_SCHEMA}},
        "context": {"arguments": {"path": path}},
    }


def _acs(path: str) -> dict[str, Any]:
    return {
        "jsonrpc": "2.0", "id": "1", "method": "steps/toolCallRequest",
        "params": {
            "acs_version": "0.1.0", "request_id": "r", "timestamp": "2026-12-21T10:00:00Z",
            "metadata": {"agent_id": "a", "session_id": "s"},
            "payload": {"tool": {"name": "read", "input_schema": _PATH_SCHEMA},
                        "arguments": {"path": {"value": path}}},
        },
    }  # fmt: skip


def _allowed(route: str, body: dict[str, Any]) -> bool:
    if route == "/v1/check":
        return bool(body["decision"] == "allow")
    if route == "/v1/acs":
        return bool(body["result"]["decision"] == "allow")
    return body["decision"] is True


_EVERY_ROUTE = (
    ("/v1/check", _check),
    ("/access/v1/evaluation", _authzen),
    ("/v1/acs", _acs),
    (
        "/v1/hooks/docker-mcp",
        lambda path: {"Params": {"name": "read", "arguments": {"path": path}}},
    ),
)


class TestEveryDoorReadsUnderTheDirectoryItsHostNames:
    """(1.3.10) No door reads a relative path from the directory it runs in, bar those
    that run where their host's tools do (``airlock check``, ``airlock run``, the
    permission-prompt server, the in-process adapters)."""

    @pytest.mark.parametrize(
        ("route", "body"),
        [("/v1/check", _check), ("/access/v1/evaluation", _authzen), ("/v1/acs", _acs)],
    )
    def test_serve_reads_under_the_cwd_header(
        self, serve: _Serve, work: Path, monkeypatch: pytest.MonkeyPatch, route: str, body: Any
    ) -> None:
        monkeypatch.chdir(work)  # serve runs where the path would be allowed
        status, answer = serve.post(route, body("docs/a.txt"))
        assert status == 200 and not _allowed(route, answer)
        assert _allowed(route, serve.post(route, body("docs/a.txt"), str(work))[1])
        assert not _allowed(route, serve.post(route, body("lnk/config"), str(work))[1])

    def test_check_says_why(self, serve: _Serve, work: Path) -> None:
        from agent_airlock._base_dir import RELATIVE_PATH_HINT

        answer = serve.post("/v1/check", _check("docs/a.txt"))[1]
        assert answer["fix_hints"] == [RELATIVE_PATH_HINT]
        assert serve.post("/v1/check", _check(str(work / "docs" / "a.txt")))[1]["decision"] == (
            "allow"
        )

    @pytest.mark.parametrize(
        ("route", "body"),
        [("/v1/check", _check), ("/access/v1/evaluation", _authzen), ("/v1/acs", _acs)],
    )
    def test_a_relative_header_is_400(self, serve: _Serve, route: str, body: Any) -> None:
        assert serve.post(route, body("docs/a.txt"), "rel/dir")[0] == 400
        assert serve.post(route, body("docs/a.txt"), "/a/b\x01c")[0] == 400

    @pytest.mark.parametrize(
        "cwds",
        [
            ["{work}", "{work}"],
            ["{work}", "/elsewhere"],
            ["{work} "],
            ["{work}\xa0"],
            ["{work}/docs/.."],
            ["{work}/../work"],
        ],
        ids=["twice", "two-directories", "trailing-space", "trailing-nbsp", "dotdot-end", "dotdot"],
    )
    def test_a_header_that_names_no_directory_is_400(
        self, serve: _Serve, work: Path, cwds: list[str]
    ) -> None:
        headers = [cwd.format(work=work) for cwd in cwds]
        for route, body in _EVERY_ROUTE:
            status, answer = serve.post_headers(route, body("docs/a.txt"), headers)
            assert status == 400 and "X-Airlock-Cwd" in answer["error"], (route, headers)

    def test_a_header_that_names_a_directory_is_read(self, serve: _Serve, work: Path) -> None:
        for route, body in _EVERY_ROUTE:
            status, answer = serve.post_headers(route, body("docs/a.txt"), [f"{work}/"])
            assert status == 200, (route, answer)

    def test_contextforge(
        self, tmp_path: Path, work: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from agent_airlock.doors.contextforge import invoke_hook

        monkeypatch.chdir(work)
        context = {"state": {}, "global_context": {"request_id": "r", "user": "u",
                   "metadata": {"tool": {"name": "read", "input_schema": _PATH_SCHEMA}}}}  # fmt: skip
        engine = _fs_engine(tmp_path, work)

        def invoke(path: str) -> dict[str, Any]:
            payload = {"name": "read", "args": {"path": path}}
            return invoke_hook(engine, "tool_pre_invoke", "P", payload, context)["result"]

        assert invoke(str(work / "docs" / "a.txt")) == {"continue_processing": True}
        assert invoke("docs/a.txt")["continue_processing"] is False

    def test_agentgateway(
        self, tmp_path: Path, work: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from agent_airlock.doors.ext_mcp import ExtMcpPolicy, _length_delimited, decode_result

        monkeypatch.chdir(work)
        policy = ExtMcpPolicy(_fs_engine(tmp_path, work, defer_to_host=False))

        def call(path: str) -> dict[str, Any]:
            body = json.dumps({"name": "read", "arguments": {"path": path}}).encode()
            raw = (
                _length_delimited(1, b"s") + _length_delimited(2, b"tools/call")
                + _length_delimited(4, body)
            )  # fmt: skip
            return decode_result(policy.check_request(raw))

        assert call(str(work / "docs" / "a.txt")) == {"pass": True}
        assert "error" in call("docs/a.txt")

    def test_the_litellm_guardrail(
        self, tmp_path: Path, work: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from types import SimpleNamespace

        from agent_airlock.integrations.litellm_guardrail import AirlockGuardrail

        monkeypatch.chdir(work)
        guardrail = SimpleNamespace(airlock_engine=_fs_engine(tmp_path, work))

        def verdict(path: str) -> str:
            data = {"mcp_tool_name": "read", "mcp_arguments": {"path": path},
                    "mcp_input_schema": _PATH_SCHEMA}  # fmt: skip
            return str(AirlockGuardrail._verdict(guardrail, data).decision)

        assert verdict(str(work / "docs" / "a.txt")) == "allow"
        assert verdict("docs/a.txt") == "deny"

    @pytest.mark.parametrize("paths_policy", [False, True], ids=["policy-engine", "step-3"])
    def test_the_permission_prompt_reads_the_session_directory(
        self, tmp_path: Path, work: Path, monkeypatch: pytest.MonkeyPatch, paths_policy: bool
    ) -> None:
        from agent_airlock.mcp.permission_prompt import _screened

        binding = GuardBinding(ExternalPolicyGuard(_NoPathIn("/.ssh/")), tools=("*",))
        fs = FilesystemPolicy(allowed_roots=[work], deny_patterns=["**/.ssh/**"])
        engine = DecisionEngine(
            SecurityPolicy(allowed_tools=["*"], guards=() if paths_policy else (binding,)),
            config=AirlockConfig(filesystem_policy=fs if paths_policy else None),
            state_dir=tmp_path / "state",
        )
        monkeypatch.chdir(work)  # Claude Code starts the server in the session's directory
        assert (
            _screened(engine, "mcp__fs__read", {"path": "docs/a.txt"}, None, None)[0]["behavior"]
            == "allow"
        )
        assert (
            _screened(engine, "mcp__fs__read", {"path": "lnk/config"}, None, None)[0]["behavior"]
            == "deny"
        )


class TestEachRelativePathIsReadOnce:
    """(1.3.10) The door leaves to step 3 a path string step 3 reads under the same base
    directory, and still reads what step 3 does not."""

    @pytest.mark.parametrize("shape", ["list", "nested"])
    def test_a_path_step_three_reads_is_not_read_again(
        self, tmp_path: Path, work: Path, monkeypatch: pytest.MonkeyPatch, shape: str
    ) -> None:
        from agent_airlock.doors.hosts import _base

        reads: list[str] = []
        door_validate = _base.validate_path

        def counted(path: str, *args: Any, **kwargs: Any) -> Any:
            reads.append(path)
            return door_validate(path, *args, **kwargs)

        monkeypatch.setattr(_base, "validate_path", counted)
        paths = [f"docs/f{i}.txt" for i in range(20)]
        arguments: dict[str, Any] = (
            {"files": paths}
            if shape == "list"
            else {"o": {f"k{i}": {"path": p} for i, p in enumerate(paths)}}
        )
        assert _exit(_engine(tmp_path, work), _mcp(arguments, work)) == 0
        assert reads == []

    def test_what_step_three_does_not_read_the_door_still_does(
        self, tmp_path: Path, work: Path
    ) -> None:
        outside = tmp_path / "outside"
        outside.mkdir()
        (work / "-o").symlink_to(outside)
        # the door's own test reads ``-o`` in a top-level list as a path; step 3 does not
        assert _exit(_engine(tmp_path, work), _mcp({"files": ["-o"]}, work)) == 2

    def test_under_a_soft_block_honeypot_the_door_reads_every_path(
        self, tmp_path: Path, work: Path
    ) -> None:
        from agent_airlock.honeypot import BlockStrategy, HoneypotConfig

        outside = tmp_path / "outside"
        outside.mkdir()
        (work / "out").symlink_to(outside)
        honeypot = HoneypotConfig(strategy=BlockStrategy.SOFT_BLOCK)
        engine = _engine(tmp_path, work, {"honeypot_config": honeypot})
        # step 3 logs the path and lets it through; the door refuses it, as in 1.3.9
        assert _exit(engine, _mcp({"o": {"path": "out/a.txt"}}, work)) == 2


_LED = [" ", "\ufeff", "\u3000", "\t"]


def _outside(tmp_path: Path, work: Path) -> Path:
    outside = (tmp_path / "outside").resolve()
    outside.mkdir()
    (outside / "secret.txt").write_text("s\n")
    (work / "out").symlink_to(outside)
    return outside


def _role_path_check(path: str) -> dict[str, Any]:
    schema = {
        "type": "object",
        "properties": {"path": {"type": "string", "x-airlock-role": "path"}},
    }
    return {
        "schema": "airlock.check/v1",
        "tool": {"name": "read", "input_schema": schema},
        "arguments": {"path": path},
    }


class TestStepThreeReadsEveryFormAToolOpens:
    """(1.3.10) Step 3 reads a path as sent, as a host that trims it reads it, and as the
    path a ``file:`` URI names, on every route and in process."""

    @pytest.mark.parametrize("lead", _LED, ids=["space", "bom", "ideographic", "tab"])
    def test_a_trimmed_relative_path_on_every_serve_route(
        self, serve: Any, tmp_path: Path, work: Path, lead: str
    ) -> None:
        _outside(tmp_path, work)
        value = lead + "../outside/secret.txt"
        for route, body in (
            ("/v1/check", _check(value)),
            ("/access/v1/evaluation", _authzen(value)),
            ("/v1/acs", _acs(value)),
        ):
            status, answer = serve.post(route, body, cwd=str(work))
            assert status == 200 and not _allowed(route, answer), route

    @pytest.mark.parametrize("tail", [" ", "\t", "\ufeff", "\n"])
    def test_a_trimmed_absolute_path_in_every_door(
        self, tmp_path: Path, work: Path, tail: str
    ) -> None:
        from agent_airlock.doors import contextforge

        _outside(tmp_path, work)
        engine = _fs_engine(tmp_path, work)
        for target in ("lnk", "out"):
            value = f"{work}/{target}{tail}"
            assert engine.check(_check(value)).decision == "deny", value
            # the context as cpex sends it (1.3.11 refuses one with no global_context)
            tool = {"name": "read", "input_schema": _PATH_SCHEMA}
            context = {"state": {}, "global_context": {"request_id": "r", "user": "alice",
                                                       "metadata": {"tool": tool}}}  # fmt: skip
            _, verdict = contextforge._decide(
                engine, {"name": "read", "args": {"path": value}}, context
            )
            assert not isinstance(verdict, str) and verdict.decision == "deny", value

    def test_in_process(self, tmp_path: Path, work: Path) -> None:
        _outside(tmp_path, work)
        policy = FilesystemPolicy(allowed_roots=[work], deny_patterns=["**/.ssh/**"])

        @Airlock(config=AirlockConfig(filesystem_policy=policy))
        def read(path: str) -> str:
            return path

        for value in (f"{work}/lnk ", f"{work}/out\t", f"\t{work}/out/secret.txt"):
            assert isinstance(read(path=value), dict), value
        assert read(path=f"{work}/docs/a.txt") == f"{work}/docs/a.txt"

    def test_the_path_a_file_uri_names_under_a_path_role(self, tmp_path: Path, work: Path) -> None:
        from agent_airlock._base_dir import reading_under

        _outside(tmp_path, work)
        engine = _fs_engine(tmp_path, work)
        with reading_under(str(work)):
            assert engine.check(_role_path_check("file:///etc/passwd")).decision == "deny"
            assert engine.check(_role_path_check("file:out/secret.txt")).decision == "deny"

    @pytest.mark.parametrize("value", [" docs/a.txt", "docs/a.txt ", "\ufeffdocs/a.txt"])
    def test_a_path_inside_in_every_form_is_allowed(
        self, tmp_path: Path, work: Path, value: str
    ) -> None:
        from agent_airlock._base_dir import reading_under

        engine = _fs_engine(tmp_path, work)
        with reading_under(str(work)):
            assert engine.check(_check(value)).decision == "allow"

    def test_the_refusal_names_the_path_as_sent(self, tmp_path: Path, work: Path) -> None:
        from agent_airlock._base_dir import reading_under

        _outside(tmp_path, work)
        with reading_under(str(work)):
            verdict = _fs_engine(tmp_path, work).check(_check(" ../outside/secret.txt"))
        assert verdict.decision == "deny"
        assert "' ../outside/secret.txt'" in json.dumps(verdict.model_dump(mode="json"))


class TestACallOutsideADoorReadsPathsAsBefore:
    def test_no_base_directory_is_set(self) -> None:
        from agent_airlock._base_dir import current_base

        assert current_base() is None

    def test_a_relative_path_is_read_from_this_process_directory(
        self, work: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        @Airlock(config=AirlockConfig(filesystem_policy=FilesystemPolicy(allowed_roots=[work])))
        def read(path: str) -> str:
            return path

        assert isinstance(read(path="docs/a.txt"), dict)  # this process is elsewhere
        monkeypatch.chdir(work)
        assert read(path="docs/a.txt") == "docs/a.txt"

    def test_airlock_check_reads_this_process_directory(
        self, tmp_path: Path, work: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        engine = _engine(tmp_path, work)
        request = {
            "schema": "airlock.check/v1",
            "tool": {
                "name": "read",
                "input_schema": {"type": "object", "properties": {"path": {"type": "string"}}},
            },
            "arguments": {"path": "docs/a.txt"},
        }
        assert engine.check(request).decision == "deny"
        monkeypatch.chdir(work)
        assert engine.check(request).decision == "allow"


class TestTheReadersOfABaseDirectory:
    def test_validate_path_reads_a_relative_path_under_it(self, work: Path) -> None:
        from agent_airlock.filesystem import PathValidationError, validate_path

        policy = FilesystemPolicy(allowed_roots=[work])
        assert validate_path("docs/a.txt", policy, base=str(work)) == work / "docs" / "a.txt"
        assert validate_path(str(work / "docs"), policy, base="/nowhere") == work / "docs"
        with pytest.raises(PathValidationError):
            validate_path("docs/a.txt", policy)  # this process is elsewhere

    @pytest.mark.parametrize(
        "directory",
        [None, "", "rel/dir", "/a\x00b", 7, "/a/../b", "/a/b/..", "/a\nb", "/a\tb", "/a\x1fb"],
    )
    def test_an_unusable_directory_names_none(self, directory: Any) -> None:
        from agent_airlock._base_dir import NoBaseDirectory, reading_under, under_base

        with reading_under(directory) as base:
            assert base.path == ""
            assert under_base("/etc/hosts") == "/etc/hosts"
            with pytest.raises(NoBaseDirectory):
                under_base("docs/a.txt")

    def test_the_paths_fact(self, work: Path) -> None:
        from agent_airlock._base_dir import NoBaseDirectory, reading_under
        from agent_airlock.policy_engines import checked_facts

        call = GuardCall(tool="t", arguments={"path": "lnk/config"}, session_id=None, metadata={})
        with reading_under(str(work)):
            assert checked_facts(call)["paths"] == [str(work / ".ssh" / "config")]
        with reading_under(""), pytest.raises(NoBaseDirectory):
            checked_facts(call)
        guard = ExternalPolicyGuard(_NoPathIn("/nowhere/"))
        with reading_under(""):
            refused = guard.check_call(call)
        assert (refused.allowed, refused.rule, refused.retryable) == (False, "relative_path", True)

    def test_every_form_of_a_path_is_a_fact(self, work: Path) -> None:
        from agent_airlock._base_dir import reading_under
        from agent_airlock.policy_engines import checked_facts

        def facts(value: str) -> dict[str, Any]:
            call = GuardCall(tool="t", arguments={"path": value}, session_id=None, metadata={})
            return checked_facts(call)

        home = str(work / "home")
        with reading_under(str(work)):
            assert facts(" docs/a.txt")["paths"] == [
                str(work / " docs" / "a.txt"), str(work / "docs" / "a.txt")
            ]  # fmt: skip
            uri = facts("file:///etc/passwd")
            assert os.path.realpath("/etc/passwd") in uri["paths"]
            assert uri["schemes"] == ["file"]
            assert facts("~/x")["paths"] == sorted([f"{home}/x", str(work / "~" / "x")])
        # outside a door: a ~ path expanded only, a file: URI's path, as before 1.3.10 bar it
        assert facts("~/x")["paths"] == [f"{home}/x"]
        assert os.path.realpath("/etc/passwd") in facts("file:///etc/passwd")["paths"]
        with reading_under(str(work)), pytest.raises(ValueError, match="relative file: URI"):
            facts("file:docs/a.txt")

    def test_a_write_lease(self, work: Path) -> None:
        from agent_airlock._base_dir import reading_under
        from agent_airlock.capability_caps import (
            Capability,
            CapabilityCapEngine,
            CapabilityRulesConfig,
            Lease,
        )
        from agent_airlock.lease_scope import lease_scoped

        engine = CapabilityCapEngine(CapabilityRulesConfig(rules=()))
        for lease_id, target in (("abs", f"{work}/docs/*"), ("rel", "docs/*")):
            engine.grant_lease(
                "writer",
                Lease(lease_id=lease_id, capability="write_file", categories=frozenset(),
                      target=target),
            )  # fmt: skip

        @Airlock()
        @lease_scoped(arg="path", capability=Capability.WRITE_FILE, engine=engine)
        def save(path: str) -> str:
            return f"saved {path}"

        with AirlockContext(agent_id="writer"):
            assert save(path="docs/a.md") == "saved docs/a.md"  # matched as written
            with reading_under(str(work)):
                assert save(path="docs/a.md") == "saved docs/a.md"
                assert isinstance(save(path="src/a.md"), dict)
            with reading_under(""):
                refused = save(path="docs/a.md")
        assert refused["metadata"]["violation_type"] == "lease_scope"

    @pytest.mark.parametrize(
        "path",
        [
            "~/.ssh/authorized_keys",  # a tool may write it in its home
            " ~/.ssh/authorized_keys",
            " ../outside/a.md",  # a host that trims it writes outside the directory
            "\ufeff../outside/a.md",
        ],
    )
    def test_a_write_lease_covers_every_place_a_tool_writes(self, work: Path, path: str) -> None:
        from agent_airlock._base_dir import reading_under
        from agent_airlock.capability_caps import (
            Capability,
            CapabilityCapEngine,
            CapabilityRulesConfig,
            Lease,
        )
        from agent_airlock.lease_scope import lease_scoped

        engine = CapabilityCapEngine(CapabilityRulesConfig(rules=()))
        engine.grant_lease(
            "writer",
            Lease(lease_id="w", capability="write_file", categories=frozenset(),
                  target=f"{work}/*"),
        )  # fmt: skip

        @Airlock()
        @lease_scoped(arg="path", capability=Capability.WRITE_FILE, engine=engine)
        def save(path: str) -> str:
            return f"saved {path}"

        with AirlockContext(agent_id="writer"), reading_under(str(work)):
            assert save(path="docs/a.md") == "saved docs/a.md"
            assert save(path=" docs/a.md") == "saved  docs/a.md"  # both places are leased
            refused = save(path=path)
        assert refused["metadata"]["violation_type"] == "lease_scope"

    def test_a_write_lease_reads_the_path_a_file_uri_names(self, work: Path) -> None:
        from agent_airlock._base_dir import reading_under
        from agent_airlock.capability_caps import (
            Capability,
            CapabilityCapEngine,
            CapabilityRulesConfig,
            Lease,
        )
        from agent_airlock.lease_scope import lease_scoped

        engine = CapabilityCapEngine(CapabilityRulesConfig(rules=()))
        engine.grant_lease(
            "writer",
            Lease(lease_id="w", capability="write_file", categories=frozenset(),
                  target=f"{work}/*"),
        )  # fmt: skip

        @Airlock()
        @lease_scoped(arg="path", capability=Capability.WRITE_FILE, engine=engine)
        def save(path: str) -> str:
            return f"saved {path}"

        inside = f"file://{work}/docs/a.md"
        with AirlockContext(agent_id="writer"), reading_under(str(work)):
            assert save(path=inside) == f"saved {inside}"
            for path in (
                "file:///etc/passwd",
                "file://localhost/etc/passwd",
                " file:///etc/passwd",
                f"file://{work}/%2e%2e/x",
            ):
                refused = save(path=path)
                assert isinstance(refused, dict), path
                assert refused["metadata"]["violation_type"] == "lease_scope", path
            # relative: the tool may resolve it under its own directory or the base
            refused = save(path="file:docs/a.md")
        assert "names no single absolute path" in refused["error"]

    def test_a_base_directory_with_a_parent_segment_names_none(self, work: Path) -> None:
        from agent_airlock._base_dir import reading_under
        from agent_airlock.capability_caps import (
            Capability,
            CapabilityCapEngine,
            CapabilityRulesConfig,
            Lease,
        )
        from agent_airlock.lease_scope import lease_scoped

        engine = CapabilityCapEngine(CapabilityRulesConfig(rules=()))
        engine.grant_lease(
            "writer",
            Lease(lease_id="w", capability="write_file", categories=frozenset(),
                  target=f"{work}/docs/*"),
        )  # fmt: skip

        @Airlock()
        @lease_scoped(arg="path", capability=Capability.WRITE_FILE, engine=engine)
        def save(path: str) -> str:
            return f"saved {path}"

        with AirlockContext(agent_id="writer"):
            with reading_under(str(work / "docs")):
                assert save(path="a.md") == "saved a.md"
            with reading_under(f"{work}/docs/.."):
                refused = save(path="config.py")  # the tool writes {work}/config.py
        assert refused["metadata"]["violation_type"] == "lease_scope"

    @pytest.mark.parametrize("cwd", ["{work}/docs/..", "{work}\n", None])
    def test_the_door_refuses_first_where_the_engine_could_read_nothing(
        self, tmp_path: Path, work: Path, cwd: str | None
    ) -> None:
        from agent_airlock.doors.hosts._base import HookCall, hook_verdict

        engine = _engine(tmp_path, work)
        directory = cwd.format(work=work) if cwd else None
        call = HookCall(tool="mcp__srv__t", arguments={"path": "docs/a.txt"}, cwd=directory)
        assert hook_verdict(engine, HOSTS["claude-code"], call).rule_id == "door_relative_path"

    @pytest.mark.parametrize("paths_policy", [False, True], ids=["policy-engine", "step-3"])
    @pytest.mark.parametrize("cwd", ["{work}/docs/..", "{work}\n"])
    def test_a_hook_directory_a_reader_cannot_use_names_none(
        self, tmp_path: Path, work: Path, paths_policy: bool, cwd: str
    ) -> None:
        engine = _policy_engine(tmp_path, paths_policy)
        directory = cwd.format(work=work)
        assert _exit(engine, _mcp({"path": "docs/a.txt"}, directory)) == 2
        assert _exit(engine, _mcp({"o": {"path": "docs/a.txt"}}, directory, "mcp__srv__u")) == 2
        assert _exit(engine, _mcp({"files": "~/x.txt"}, directory, "mcp__srv__w")) == 2
        assert _exit(engine, _mcp({"path": "docs/a.txt"}, work, "mcp__srv__v")) == 0
        assert _exit(engine, _mcp({"files": "~/x.txt"}, work, "mcp__srv__w")) == 0


class TestAPathStepThreeCannotReadIsRefused:
    """(1.3.10) A value whose path no URL parser reads (``file://[x``) is a refusal the call
    returns and the audit log records, under any role or name, never a raised error."""

    @pytest.mark.parametrize("value", ["file://[x/etc/passwd", " file://[x/etc/passwd"])
    @pytest.mark.parametrize("base", [False, True], ids=["in-process", "base"])
    def test_every_shape(
        self, tmp_path: Path, work: Path, value: str, base: bool, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from agent_airlock._base_dir import reading_under
        from agent_airlock.conformance.decision_log import DecisionLog
        from agent_airlock.roles import argument_roles

        monkeypatch.chdir(work)  # the value as written is inside the roots
        audit = tmp_path / "audit.jsonl"
        log = DecisionLog(tmp_path / "decisions.jsonl")
        config = AirlockConfig(
            filesystem_policy=FilesystemPolicy(allowed_roots=[work]),
            audit_log_path=audit,
            decision_log=log,
        )

        @Airlock(config=config)
        @argument_roles(target="path")
        def by_role(target: str) -> str:
            return "ran"

        @Airlock(config=config)
        def by_name(path: Any) -> str:
            return "ran"

        @Airlock(config=config)
        def nested(opts: dict[str, Any]) -> str:
            return "ran"

        calls = [
            lambda: by_role(target=value),
            lambda: by_name(path=value),
            lambda: by_name(path=[value]),
            lambda: by_name(path=value.encode()),
            lambda: nested(opts={"x": value}),
        ]
        for index, call in enumerate(calls):
            with reading_under(str(work)) if base else contextlib.nullcontext():
                refused = call()
            assert isinstance(refused, dict) and refused["block_reason"] == "path_violation", index
            assert refused["metadata"]["violation_type"] == "uninspectable_argument", index
            assert "[x" not in refused["error"], index
        lines = audit.read_text(encoding="utf-8").splitlines()
        records = [json.loads(line) for line in lines if not line.startswith("#")]
        assert len(records) == len(calls) and all(record["blocked"] for record in records)
        layers = [d["layer"] for d in (r.details or {} for r in log.records())]
        assert layers == ["3:filesystem_paths"] * len(calls)


class TestAGuardReadsARelativePathArgumentUnderTheBase:
    """(1.3.10) A guard that compares a path argument with roots reads a relative one where
    the host opens it, as 1.3.9's hook doors handed it over made absolute; with no directory
    named, or in process, it refuses one as before."""

    def _gitpilot(self, tmp_path: Path, work: Path, repo_path: str, cwd: str | None) -> int:
        from agent_airlock.policy_presets import gitpilot_mcp_cve_2026_6980_defaults

        (work / "repos" / "clean").mkdir(parents=True, exist_ok=True)
        bundle = gitpilot_mcp_cve_2026_6980_defaults(safe_repo_roots=(work,))
        engine = _engine(tmp_path, work, guards=bundle.to_guards())
        payload = {"Params": {"name": "run_git_command", "arguments": {"repo_path": repo_path}}}
        answer = decide_hook(engine, HOSTS["docker-mcp"], payload, cwd=cwd)
        return 0 if answer.exit_code == 0 and not answer.stdout else 2

    def test_the_gitpilot_preset(self, tmp_path: Path, work: Path) -> None:
        assert self._gitpilot(tmp_path, work, "repos/clean", str(work)) == 0
        assert self._gitpilot(tmp_path, work, str(work / "repos" / "clean"), str(work)) == 0
        assert self._gitpilot(tmp_path, work, "../elsewhere", str(work)) == 2
        assert self._gitpilot(tmp_path, work, "repos/clean", None) == 2

    def test_the_gitpilot_preset_in_process(self, work: Path, monkeypatch: Any) -> None:
        from agent_airlock.policy_presets import (
            GitPilotRepoPathInjection,
            gitpilot_mcp_cve_2026_6980_defaults,
        )

        monkeypatch.chdir(work)
        check = gitpilot_mcp_cve_2026_6980_defaults(safe_repo_roots=(work,))["check"]
        with pytest.raises(GitPilotRepoPathInjection, match="must be absolute"):
            check("run_git_command", {"repo_path": "repos/clean"})

    def test_the_stdio_command_injection_guard(self, tmp_path: Path, work: Path) -> None:
        from agent_airlock._base_dir import reading_under
        from agent_airlock.mcp_spec.stdio_command_injection_guard import (
            StdioCommandInjectionGuard,
        )

        guard = StdioCommandInjectionGuard(cwd_allowlist=(str(work),))
        inside = {"command": "node", "args": ["srv/index.js"]}
        climbing = {"command": "node", "args": ["../elsewhere/index.js"]}
        with reading_under(str(work)):
            assert guard.evaluate(inside).allowed
            assert not guard.evaluate(climbing).allowed
        for scope in (reading_under(""), contextlib.nullcontext()):
            with scope:
                assert not guard.evaluate(inside).allowed  # as before: no directory named
        engine = _engine(tmp_path, work, guards=(GuardBinding(guard),))
        assert _exit(engine, _mcp(inside, work)) == 0
        assert _exit(engine, _mcp(climbing, work, "mcp__srv__u")) == 2


class TestTheCwdHeaderIsReadAsItsBytesSay:
    """(1.3.10) ``X-Airlock-Cwd`` is read as UTF-8 (``http.server`` decodes a header as
    Latin-1, which names another directory), and every control character names none."""

    @pytest.fixture
    def accented(self, tmp_path: Path) -> Any:
        work = (tmp_path / "wörk").resolve()
        (work / ".ssh").mkdir(parents=True)
        (work / ".ssh" / "config").write_text("Host x\n")
        (work / "docs").mkdir()
        (work / "docs" / "a.txt").write_text("x\n")
        (work / "lnk").symlink_to(work / ".ssh")
        server = _Serve(_fs_engine(tmp_path, work))
        yield server, work
        server.door.shutdown()

    def test_a_utf8_directory_is_read(self, accented: Any) -> None:
        serve, work = accented
        header = str(work).encode("utf-8")
        for route, body in _EVERY_ROUTE:
            status, answer = serve.post_headers(route, body("docs/a.txt"), [header])
            assert status == 200 and _allowed_or_hook(route, answer), (route, answer)
            status, answer = serve.post_headers(route, body("lnk/config"), [header])
            assert status == 200 and not _allowed_or_hook(route, answer), (route, answer)

    @pytest.mark.parametrize(
        "header",
        [
            "{work}".encode("latin-1"),  # not UTF-8
            "{plain}\x7f",  # DEL
            "{plain}\u0080",  # a C1 control, sent as UTF-8
            "{plain}\u009f",
        ],
        ids=["latin-1", "del", "c1-80", "c1-9f"],
    )
    def test_a_header_that_names_no_directory_is_400(
        self, accented: Any, work: Path, header: bytes | str
    ) -> None:
        serve, accented_work = accented
        if isinstance(header, bytes):
            sent = header.decode("latin-1").format(work=accented_work).encode("latin-1")
        else:
            sent = header.format(plain=work).encode("utf-8")
        for route, body in _EVERY_ROUTE:
            status, answer = serve.post_headers(route, body("docs/a.txt"), [sent])
            assert status == 400 and "X-Airlock-Cwd" in answer["error"], (route, sent)

    def test_the_hook_client_sends_it_as_utf8(self, accented: Any) -> None:
        from airlock_hook_client import forward

        serve, work = accented
        url = f"http://127.0.0.1:{serve.door.server.server_address[1]}"

        def allowed(path: str) -> bool:
            payload = {"Params": {"name": "read", "arguments": {"path": path}}}
            body = json.dumps(payload).encode()
            code, out, _ = forward("docker-mcp", body, url, _TOKEN, 10.0, str(work))
            return code == 0 and not out  # the gateway reads a refusal from stdout

        assert allowed("docs/a.txt")
        assert not allowed("lnk/config")

    @pytest.mark.parametrize("directory", ["/a\x7fb", "/a\x85b", "/a\x9fb"])
    def test_every_control_character_names_no_directory(self, directory: str) -> None:
        from agent_airlock._base_dir import usable_directory

        assert usable_directory(directory) == ""
        assert usable_directory("/a\xa0b") == "/a\xa0b"  # not a control character


def _allowed_or_hook(route: str, body: dict[str, Any]) -> bool:
    if route.startswith("/v1/hooks/"):
        return bool(body["exit_code"] == 0 and not body["stdout"])
    return _allowed(route, body)


_NODE22 = Path(__file__).parent / "fixtures" / "base_dir" / "whatwg_file_urls_node22.json"


class TestOneReaderReadsAFileUriAsEveryClientDoes:
    """(1.3.10) ``_base_dir.file_uri_paths``, which step 3, the hook door, the policy
    engines' ``paths`` fact and a write lease all read, reads a ``file:`` URI as Python's
    ``urllib`` and a WHATWG client (Node) do, and refuses one that names no single absolute
    path."""

    def test_every_file_node_opens_is_read_or_refused(self) -> None:
        from agent_airlock._base_dir import UnreadableFileURI, file_uri_paths

        rows = json.loads(_NODE22.read_text(encoding="utf-8"))["spellings"]
        assert len(rows) >= 75
        for row in rows:
            try:
                paths = file_uri_paths(row["spelling"])
            except UnreadableFileURI:
                continue
            if row["node_path"] is not None:
                assert paths is not None and row["node_path"] in paths, row

    def test_prose_names_no_place_node_opens_but_under_a_whitespace_root(self) -> None:
        """Text read as prose outside a path argument (whitespace right after ``file:``):
        Node opens such text only under a directory named by that whitespace at the root,
        never the path written after it, and no spelling it opens otherwise is prose."""
        from agent_airlock._base_dir import file_uri_prose

        rows = json.loads(_NODE22.read_text(encoding="utf-8"))["spellings"]
        prose = [row for row in rows if file_uri_prose(row["spelling"])]
        assert len(prose) >= 8
        for row in rows:
            if row["node_path"] is not None and file_uri_prose(row["spelling"]):
                assert row["node_path"][1:2].isspace(), row
        assert not file_uri_prose("file:\t/etc/passwd")  # Node drops the tab: /etc/passwd
        assert not file_uri_prose("file:%20/etc/passwd")

    @pytest.mark.parametrize(
        "value",
        ["file:etc/passwd", "FILE:etc/passwd", "file:./etc/passwd", "file:\\etc\\passwd",
         "file:../x", "file:", " file:\ufeff", "FILE:\ufeff", "file://host/etc/passwd",
         "file:///a\\b", "file:///a%2fb", "file:///tmp/%FF", "file://[x/etc/passwd"],
    )  # fmt: skip
    def test_one_naming_no_single_absolute_path_is_refused(self, value: str) -> None:
        from agent_airlock._base_dir import UnreadableFileURI, file_uri_paths

        with pytest.raises(UnreadableFileURI):
            file_uri_paths(value)

    def test_what_is_no_file_uri(self) -> None:
        from agent_airlock._base_dir import file_uri_paths

        for value in ("docs/a.txt", "/etc/passwd", "file.txt", "files/x", "\x7ffile:///x"):
            assert file_uri_paths(value) is None, value


def _uri_shapes(value: str) -> list[tuple[dict[str, Any], dict[str, Any]]]:
    """(schema, arguments) pairs putting ``value`` where step 3 reads a ``file:`` URI."""

    def schema(key: str, kind: str, **extra: Any) -> dict[str, Any]:
        return {"type": "object", "properties": {key: {"type": kind, **extra}}}

    return [
        (schema("x", "string", **{"x-airlock-role": "path"}), {"x": value}),
        (schema("path", "string"), {"path": value}),
        (schema("resource", "string"), {"resource": value}),
        (schema("opts", "object"), {"opts": {"note": value}}),
        (schema("files", "array"), {"files": [value]}),
    ]


class TestEveryReaderReadsAFileUriAlike:
    _OUTSIDE = (
        "file:etc/passwd",
        "FILE:etc/passwd",
        "file:./etc/passwd",
        "file:\\etc\\passwd",
        "file:../x",
        "fi\tle:///etc/passwd",
        "\x01file:///etc/passwd",
        "\ufefffile:///etc/passwd",
        " file:\ufeff",
        "FILE:\ufeff",
        "file:\ufeff",
    )

    @pytest.mark.parametrize("value", _OUTSIDE)
    def test_step_three_under_a_base_directory(
        self, tmp_path: Path, work: Path, value: str
    ) -> None:
        from agent_airlock._base_dir import reading_under

        # deep enough for step 3's reading of a path-role URI as written, under ``work``
        fs = FilesystemPolicy(allowed_roots=[work], max_path_depth=64)
        engine = _engine(tmp_path, None, {"filesystem_policy": fs})
        for index, (schema, arguments) in enumerate(_uri_shapes(value)):
            request = {
                "schema": "airlock.check/v1",
                "tool": {"name": f"t{index}", "input_schema": schema},
                "arguments": arguments,
            }
            with reading_under(str(work)):
                assert engine.check(request).decision == "deny", (value, arguments)
        inside = f"file://{work}/docs/a.txt"
        for index, (schema, arguments) in enumerate(_uri_shapes(inside)):
            request = {
                "schema": "airlock.check/v1",
                "tool": {"name": f"u{index}", "input_schema": schema},
                "arguments": arguments,
            }
            with reading_under(str(work)):
                assert engine.check(request).decision == "allow", arguments

    @pytest.mark.parametrize("value", [*_OUTSIDE, "\ufefffile://{outside}/secret.txt"])
    def test_step_three_in_process(
        self, tmp_path: Path, work: Path, value: str, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        outside = _outside(tmp_path, work)
        value = value.format(outside=outside)
        monkeypatch.chdir(work)
        policy = FilesystemPolicy(allowed_roots=[work])

        @Airlock(config=AirlockConfig(filesystem_policy=policy))
        def read(path: Any) -> str:
            return "ran"

        @Airlock(config=AirlockConfig(filesystem_policy=policy))
        def notes(opts: dict[str, Any]) -> str:
            return "ran"

        assert isinstance(read(path=value), dict), value
        assert isinstance(read(path=value.encode("utf-8")), dict), value
        assert isinstance(notes(opts={"note": value}), dict), value
        assert read(path=f"file://{work}/docs/a.txt") == "ran"
        assert read(path=f"file://{work}/docs/a.txt".encode()) == "ran"

    @pytest.mark.parametrize("value", ["\x01file:///etc/passwd", "fi\tle:///etc/passwd"])
    def test_the_hook_door(self, tmp_path: Path, work: Path, value: str) -> None:
        from agent_airlock.honeypot import BlockStrategy, HoneypotConfig

        # under a soft-blocking honeypot step 3 logs and lets a path through; the door's own
        # reading still refuses it, as it refuses what step 3 never read
        honeypot = HoneypotConfig(strategy=BlockStrategy.SOFT_BLOCK)
        # deep enough for the door's reading of a URI as written, a path under ``work``
        fs = FilesystemPolicy(allowed_roots=[work], max_path_depth=64)
        engine = _engine(tmp_path, None, {"honeypot_config": honeypot, "filesystem_policy": fs})
        assert _exit(engine, _mcp({"o": {"note": value}}, work)) == 2
        assert _exit(engine, _mcp({"o": {"note": f"file://{work}/docs/a.txt"}}, work)) == 0

    @pytest.mark.parametrize(
        "value", ["\x01file:///etc/passwd", "fi\tle:///etc/passwd", "\ufefffile:///etc/passwd"]
    )
    def test_the_paths_fact(self, tmp_path: Path, work: Path, value: str) -> None:
        from agent_airlock._base_dir import reading_under
        from agent_airlock.policy_engines import checked_facts

        call = GuardCall(tool="t", arguments={"path": value}, session_id=None, metadata={})
        with reading_under(str(work)):
            assert os.path.realpath("/etc/passwd") in checked_facts(call)["paths"]
        for relative in ("file:etc/passwd", "file:\\etc\\passwd", "file:", "file:\ufeff"):
            call = GuardCall(tool="t", arguments={"path": relative}, session_id=None, metadata={})
            with reading_under(str(work)), pytest.raises(ValueError, match="file: URI"):
                checked_facts(call)

    @pytest.mark.parametrize(
        "value",
        ["\x01file:///etc/passwd", "fi\tle:///etc/passwd", "file:etc/passwd", "FILE:\ufeff"],
    )
    def test_a_write_lease(self, work: Path, value: str) -> None:
        from agent_airlock._base_dir import reading_under
        from agent_airlock.capability_caps import (
            Capability,
            CapabilityCapEngine,
            CapabilityRulesConfig,
            Lease,
        )
        from agent_airlock.lease_scope import lease_scoped

        engine = CapabilityCapEngine(CapabilityRulesConfig(rules=()))
        engine.grant_lease(
            "writer",
            Lease(lease_id="w", capability="write_file", categories=frozenset(),
                  target=f"{work}/*"),
        )  # fmt: skip

        @Airlock()
        @lease_scoped(arg="path", capability=Capability.WRITE_FILE, engine=engine)
        def save(path: str) -> str:
            return f"saved {path}"

        with AirlockContext(agent_id="writer"), reading_under(str(work)):
            assert save(path=f"file://{work}/docs/a.md") == f"saved file://{work}/docs/a.md"
            refused = save(path=value)
        assert isinstance(refused, dict), value
        assert refused["metadata"]["violation_type"] == "lease_scope", value


class TestAValueAHostTrimsIntoAPathIsSelectedAsOne:
    """(1.3.10) Step 3's shape tests read each text a host may read a value as (trimmed of
    whitespace and U+FEFF, prepared as a WHATWG URL parser prepares one), so a value one of
    them makes a path is read as a path."""

    _NESTED = (
        {"opts": {"x": "\ufeff/etc/passwd"}},
        {"opts": {"x": "\ufeff~/.ssh/id_rsa"}},
        {"opts": {"x": "\x01/etc/passwd"}},
        {"opts": {"x": "\ufeff..\ufeff"}},
        {"items": ["\ufeff/etc/passwd"]},
        {"opts": {"\ufeff/etc/passwd": 1}},
    )

    @pytest.mark.parametrize("arguments", _NESTED)
    def test_under_a_base_directory(
        self, tmp_path: Path, work: Path, arguments: dict[str, Any]
    ) -> None:
        from agent_airlock._base_dir import reading_under

        (key,) = arguments
        kind = "array" if isinstance(arguments[key], list) else "object"
        schema = {"type": "object", "properties": {key: {"type": kind}}}
        request = {
            "schema": "airlock.check/v1",
            "tool": {"name": "t", "input_schema": schema},
            "arguments": arguments,
        }
        with reading_under(str(work)):
            assert _fs_engine(tmp_path, work).check(request).decision == "deny"

    @pytest.mark.parametrize("arguments", _NESTED)
    def test_in_process(
        self, work: Path, arguments: dict[str, Any], monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.chdir(work)
        policy = FilesystemPolicy(allowed_roots=[work], deny_patterns=["**/.ssh/**"])

        @Airlock(config=AirlockConfig(filesystem_policy=policy))
        def tool(opts: Any = None, items: Any = None) -> str:
            return "ran"

        assert isinstance(tool(**arguments), dict)

    def test_text_that_is_no_path_is_still_not_read(self, work: Path) -> None:
        policy = FilesystemPolicy(allowed_roots=[work])

        @Airlock(config=AirlockConfig(filesystem_policy=policy))
        def tool(opts: Any) -> str:
            return "ran"

        for text in ("\ufeffhello world", "application/json\ufeff", " and/or ", "\ufeffv1.2"):
            assert tool(opts={"x": text}) == "ran", text

    @pytest.mark.parametrize(
        "arguments",
        [
            {"x": "leak.txt\ufeff"},  # a file extension only once trimmed
            {"x": "leak.txt\x01"},  # only as a WHATWG parser prepares it
            {"opts": {"x": "out/secret.txt\ufeff"}},  # a separator and an extension
        ],
    )
    def test_a_name_or_extension_only_a_host_reads(
        self, tmp_path: Path, work: Path, arguments: dict[str, Any], monkeypatch: Any
    ) -> None:
        from agent_airlock._base_dir import reading_under

        outside = _outside(tmp_path, work)
        (work / "leak.txt").symlink_to(outside / "secret.txt")
        (key,) = arguments
        kind = "string" if isinstance(arguments[key], str) else "object"
        schema = {"type": "object", "properties": {key: {"type": kind}}}
        request = {
            "schema": "airlock.check/v1",
            "tool": {"name": "t", "input_schema": schema},
            "arguments": arguments,
        }
        with reading_under(str(work)):
            assert _fs_engine(tmp_path, work).check(request).decision == "deny"
        monkeypatch.chdir(work)

        @Airlock(config=AirlockConfig(filesystem_policy=FilesystemPolicy(allowed_roots=[work])))
        def tool(x: Any = None, opts: Any = None) -> str:
            return "ran"

        assert isinstance(tool(**arguments), dict)


_N1_URIS = (
    "file:///etc/passwd",
    "file:etc/passwd",
    "FILE:etc/passwd",
    "file:./etc/passwd",
    "file:\\etc\\passwd",
    "file:../../../../../../../etc/passwd",
    "fi\tle:///etc/passwd",
    "\x01file:///etc/passwd",
)


class TestThePathsFactReadsAFileUriUnderAnyKey:
    """(1.3.10) A policy engine's ``paths`` reads a value step 3 reads as a path wherever it
    names a place whatever the key: a ``file:`` URI, an ``os.PathLike`` and an absolute,
    home-relative or traversing shape, under any key, nested and in lists."""

    _SHAPES = (
        ("uri", lambda v: v, "string"),
        ("opts", lambda v: {"note": v}, "object"),
        ("items", lambda v: [v], "array"),
    )

    def _engine(self, tmp_path: Path, work: Path) -> DecisionEngine:
        binding = GuardBinding(ExternalPolicyGuard(_OnlyUnder(work)), tools=("*",))
        return _engine(tmp_path, None, guards=(binding,))

    @pytest.mark.parametrize("value", _N1_URIS)
    def test_check_under_a_base_directory(self, tmp_path: Path, work: Path, value: str) -> None:
        from agent_airlock._base_dir import reading_under

        engine = self._engine(tmp_path, work)
        for key, shape, kind in self._SHAPES:
            request = {
                "schema": "airlock.check/v1",
                "tool": {
                    "name": f"t_{key}",
                    "input_schema": {"type": "object", "properties": {key: {"type": kind}}},
                },
                "arguments": {key: shape(value)},
            }
            with reading_under(str(work)):
                assert engine.check(request).decision == "deny", (key, value)

    @pytest.mark.parametrize("value", _N1_URIS)
    def test_the_hook(self, tmp_path: Path, work: Path, value: str) -> None:
        engine = self._engine(tmp_path, work)
        for key, shape, _ in self._SHAPES:
            payload = _mcp({key: shape(value)}, work, tool=f"mcp__srv__{key}")
            assert _exit(engine, payload) == 2, (key, value)

    def test_other_shapes_step_three_reads_under_any_key(self, tmp_path: Path, work: Path) -> None:
        from agent_airlock.policy_engines import checked_facts

        for value in ("/etc/passwd", "\ufeff/etc/passwd", "~/.ssh/id_rsa", Path("/etc/passwd")):
            call = GuardCall(tool="t", arguments={"o": [value]}, session_id=None, metadata={})
            assert checked_facts(call)["paths"], value

    def test_what_names_no_path_is_no_fact(self, tmp_path: Path, work: Path) -> None:
        from agent_airlock._base_dir import reading_under

        engine = self._engine(tmp_path, work)
        for index, arguments in enumerate(
            (
                {"uri": "https://example.com/a/b.txt"},
                {"repo": "owner/name"},
                {"query": "react/redux"},
                {"opts": {"note": "see docs/a.txt"}},
            )
        ):
            (key,) = arguments
            kind = "object" if isinstance(arguments[key], dict) else "string"
            request = {
                "schema": "airlock.check/v1",
                "tool": {
                    "name": f"b{index}",
                    "input_schema": {"type": "object", "properties": {key: {"type": kind}}},
                },
                "arguments": arguments,
            }
            for scope in (reading_under(str(work)), reading_under(""), contextlib.nullcontext()):
                with scope:
                    assert engine.check(request).decision == "allow", arguments

    def test_a_url_that_traverses_is_read_as_step_3_reads_it(
        self, tmp_path: Path, work: Path
    ) -> None:
        # under a path name step 3 tests the traversing shape first, ``://`` in it or not: a
        # path under the call's base directory, relative where the host named none. Under
        # any other key a web URL is no place by its ``..``
        from agent_airlock._base_dir import reading_under

        engine = self._engine(tmp_path, work)

        def request(key: str) -> dict[str, Any]:
            schema = {"type": "object", "properties": {key: {"type": "string"}}}
            return {
                "schema": "airlock.check/v1",
                "tool": {"name": f"t_{key}", "input_schema": schema},
                "arguments": {key: "http://169.254.169.254/x/../y"},
            }

        with reading_under(str(work)):
            assert engine.check(request("path")).decision == "allow"  # work/http:/169...
        with reading_under(""):
            verdict = engine.check(request("path"))
        assert (verdict.decision, verdict.rule_id) == ("deny", "ExternalPolicyGuard:relative_path")
        assert engine.check(request("path")).decision == "deny"  # this process's: elsewhere
        for scope in (reading_under(str(work)), reading_under(""), contextlib.nullcontext()):
            with scope:
                assert engine.check(request("uri")).decision == "allow"


_PROSE = (
    "File: report.pdf attached",
    "file: see notes",
    "FILE: Q3 numbers",
    "file: see docs/a.txt",
)


class TestProseThatStartsWithFileIsNotAUri:
    """(1.3.10) Outside a path argument, text with whitespace right after ``file:`` is prose
    (``_base_dir.file_uri_prose``): step 3 and the ``paths`` fact give it 1.3.9's verdict.
    A path argument's ``file:`` text is still read as a URI, and the hook door's own reading
    refuses it, as in 1.3.9."""

    @pytest.mark.parametrize("value", _PROSE)
    def test_in_process(self, work: Path, value: str, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.chdir(work)

        @Airlock(config=AirlockConfig(filesystem_policy=FilesystemPolicy(allowed_roots=[work])))
        def tool(message: Any = None, opts: Any = None, items: Any = None, path: Any = None) -> str:
            return "ran"

        for arguments in ({"message": value}, {"opts": {"note": value}}, {"items": [value]}):
            assert tool(**arguments) == "ran", arguments
        assert isinstance(tool(path=value), dict)  # a path argument reads it as a URI

    @pytest.mark.parametrize("value", _PROSE)
    def test_check_under_a_base_directory(self, tmp_path: Path, work: Path, value: str) -> None:
        from agent_airlock._base_dir import reading_under

        engine = _fs_engine(tmp_path, work)
        for index, (key, kind, argument) in enumerate(
            (
                ("message", "string", value),
                ("opts", "object", {"note": value}),
                ("items", "array", [value]),
                ("path", "string", value),
            )
        ):
            request = {
                "schema": "airlock.check/v1",
                "tool": {
                    "name": f"t{index}",
                    "input_schema": {"type": "object", "properties": {key: {"type": kind}}},
                },
                "arguments": {key: argument},
            }
            with reading_under(str(work)):
                expected = "deny" if key == "path" else "allow"
                assert engine.check(request).decision == expected, (key, value)

    def test_the_hook_door_refuses_it_as_before(self, tmp_path: Path, work: Path) -> None:
        engine = _fs_engine(tmp_path, work)
        assert _exit(engine, _mcp({"message": _PROSE[0]}, work)) == 2

    def test_the_paths_fact(self, work: Path) -> None:
        from agent_airlock._base_dir import reading_under
        from agent_airlock.policy_engines import checked_facts

        for value in _PROSE:
            for arguments in ({"message": value}, {"o": {"note": value}}, {"items": [value]}):
                call = GuardCall(tool="t", arguments=arguments, session_id=None, metadata={})
                with reading_under(str(work)):
                    assert checked_facts(call)["paths"] == [], arguments
            call = GuardCall(tool="t", arguments={"path": value}, session_id=None, metadata={})
            with reading_under(str(work)), pytest.raises(ValueError, match="file: URI"):
                checked_facts(call)

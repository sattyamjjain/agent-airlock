"""More coding agents (0.18.0): Kiro, Factory Droid, Augment and Devin hooks, and Amp,
OpenCode and Kilo Code through Airlock's plugins. Each host's stdin is answered in its own
shape (golden exit status, stdout and stderr), what it cannot do is refused, the CVE door
vectors are replayed through each new host's hook route on a running ``airlock serve``,
and the plugins are run under Node against the real ``airlock hook``."""

from __future__ import annotations

import http.client
import io
import json
import os
import shutil
import socket
import stat
import subprocess
import sys
import threading
import time
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import pytest

import airlock_hook_client
from agent_airlock import AirlockConfig, SecurityPolicy
from agent_airlock.argument_secret_guard import ArgumentSecretGuard
from agent_airlock.cli import hook as hook_cli
from agent_airlock.cli.hook import main as hook_main
from agent_airlock.doors.engine import DecisionEngine
from agent_airlock.doors.hosts import HOOK_HANDLERS, HOSTS, decide_hook
from agent_airlock.doors.pins import PinStore
from agent_airlock.doors.schema import Verdict
from agent_airlock.doors.server import DoorServer, ServeOptions
from agent_airlock.filesystem import FilesystemPolicy
from agent_airlock.policy_file import PolicyFile

ROOT = Path(__file__).resolve().parents[2]
VECTORS = ROOT / "conformance" / "door_vectors" / "v1"
OPENCODE_PLUGIN = ROOT / "plugins" / "agent-airlock-opencode" / "index.js"
AMP_PLUGIN = ROOT / "docs" / "doors" / "amp-plugin.ts"
NODE = shutil.which("node")
TOKEN = "h" * 40

NEW_HOSTS = ("amp", "augment", "devin", "droid", "kilo", "kiro", "opencode")
OLD_HOSTS = ("claude-code", "codex", "copilot", "cursor", "gemini")

#: The key each new host's payload carries the call's arguments under, and a near miss.
ARGUMENT_KEYS = {"amp": "input", "kilo": "args", "opencode": "args"}
NEAR_MISSES = {"amp": "args", "kilo": "input", "opencode": "input"}


def _argument_key(host: str) -> str:
    return ARGUMENT_KEYS.get(host, "tool_input")


def _payload(host: str, tool: str, arguments: Any, cwd: str | None = "/w") -> dict[str, Any]:
    """``host``'s pre-tool-use stdin for one call, with the fields its documentation lists
    (Amp, OpenCode and Kilo: what Airlock's plugin writes)."""
    where = {} if cwd is None else {"cwd": cwd}
    if host == "amp":
        return {
            "hook_event_name": "tool.call",
            "tool": tool,
            "input": arguments,
            "toolUseID": "toolu_01",
            "thread": {"id": "T-1"},
            **where,
        }
    if host in ("opencode", "kilo"):
        return {
            "hook_event_name": "tool.execute.before",
            "tool": tool,
            "args": arguments,
            "sessionID": "ses_1",
            "callID": "call_1",
            "agent": "build",
            **where,
        }
    common: dict[str, Any] = {"hook_event_name": "PreToolUse", "tool_name": tool}
    common["tool_input"] = arguments
    if host == "augment":
        return {
            **common,
            "hook_type": "PreToolUse",
            "conversation_id": "conv-1",
            "workspace_roots": ["/w"],
            "is_mcp_tool": False,
            **where,
        }
    if host == "devin":
        return {**common, "session_id": "s-1", "prompt_id": "p-1"}
    if host == "droid":
        return {
            **common,
            "session_id": "s-1",
            "transcript_path": "/t.jsonl",
            "permission_mode": "default",
            **where,
        }
    return {**common, "session_id": "s-1", **where}  # kiro


def _engine(tmp_path: Path, policy: SecurityPolicy | None = None, **kwargs: Any) -> DecisionEngine:
    return DecisionEngine(
        policy or SecurityPolicy(allowed_tools=["*"]), state_dir=tmp_path / "state", **kwargs
    )


def _verdict(decision: str, **extra: Any) -> Verdict:
    return Verdict(request_id="r", decision=decision, input_digest="d", **extra)  # type: ignore[arg-type]


class TestTheRegistry:
    def test_every_new_host_is_registered_everywhere(self) -> None:
        assert set(NEW_HOSTS) <= set(HOSTS)
        assert set(NEW_HOSTS) <= set(HOOK_HANDLERS)
        assert set(hook_cli._HOSTS) == set(HOSTS)
        assert set(airlock_hook_client.HOSTS) == set(HOSTS)

    @pytest.mark.parametrize("host", NEW_HOSTS)
    def test_new_hosts_pin_their_tools(self, host: str) -> None:
        # No dated snapshot of these hosts' built-in tools yet: every tool is pinned.
        assert HOSTS[host].snapshot is None
        assert HOSTS[host].supports_ask is False


class TestParsing:
    @pytest.mark.parametrize(
        ("host", "session", "call_id", "cwd"),
        [
            ("amp", "T-1", "toolu_01", "/w"),
            ("augment", "conv-1", None, "/w"),
            ("devin", "s-1", None, None),
            ("droid", "s-1", None, "/w"),
            ("kilo", "ses_1", "call_1", "/w"),
            ("kiro", "s-1", None, "/w"),
            ("opencode", "ses_1", "call_1", "/w"),
        ],
    )
    def test_each_hosts_fields(
        self, host: str, session: str, call_id: str | None, cwd: str | None
    ) -> None:
        call = HOSTS[host].parse(_payload(host, "t", {"a": 1}))
        assert (call.tool, call.arguments) == ("t", {"a": 1})
        assert (call.session_id, call.tool_call_id, call.cwd) == (session, call_id, cwd)

    def test_devin_prompt_id_is_not_a_call_id(self) -> None:
        # Every call of one prompt shares prompt_id: an effect guard would read a reuse.
        call = HOSTS["devin"].parse({**_payload("devin", "exec", {}), "tool_use_id": "x"})
        assert call.tool_call_id is None

    @pytest.mark.parametrize("host", ["amp", "opencode", "kilo"])
    def test_plugin_arguments_may_be_a_json_string(self, host: str) -> None:
        as_text = HOSTS[host].parse({**_payload(host, "t", None), _argument_key(host): '{"a": 1}'})
        assert as_text.arguments == {"a": 1}

    @pytest.mark.parametrize("host", NEW_HOSTS)
    @pytest.mark.parametrize(
        "payload",
        [
            [],
            {"hook_event_name": "PostToolUse", "tool_name": "x", "tool": "x"},
            {"hook_event_name": "tool.execute.after", "tool": "x"},
            {"tool_name": "", "tool": ""},
            {"tool_name": "x", "tool": "x", "tool_input": [1], "input": [1], "args": [1]},
            {"tool": "x", "thread": "T-1", "tool_name": "x", "tool_input": "[1]", "args": "[1]"},
        ],
    )
    def test_an_unreadable_payload_is_refused(
        self, tmp_path: Path, host: str, payload: Any
    ) -> None:
        answer = decide_hook(_engine(tmp_path), HOSTS[host], payload)
        assert answer.exit_code == 2 and "could not read this hook call" in answer.stderr


class TestMissingArguments:
    """A payload with no arguments under its host's key was read as a call with none and
    allowed, while the host ran the arguments it held under another key (0.18.0)."""

    SECRET = {"command": "echo AKIAIOSFODNN7EXAMPLE"}

    def _blocking(self, tmp_path: Path) -> DecisionEngine:
        guard = ArgumentSecretGuard(mode="block")
        return _engine(tmp_path, SecurityPolicy(allowed_tools=["*"], argument_secret_guard=guard))

    @pytest.mark.parametrize("host", NEW_HOSTS)
    def test_arguments_under_another_key_are_refused(self, tmp_path: Path, host: str) -> None:
        key = _argument_key(host)
        engine = self._blocking(tmp_path)
        keyed = decide_hook(engine, HOSTS[host], _payload(host, "shell", self.SECRET))
        assert keyed.exit_code == 2  # the guard reads the secret where the host's key is
        misnamed = _payload(host, "shell", None)
        del misnamed[key]
        misnamed[NEAR_MISSES.get(host, "toolInput")] = self.SECRET
        answer = decide_hook(self._blocking(tmp_path / "fresh"), HOSTS[host], misnamed)
        assert answer.exit_code == 2
        assert f"{key} is missing" in answer.stderr
        assert "AKIA" not in answer.stderr

    @pytest.mark.parametrize("host", NEW_HOSTS)
    def test_a_missing_key_pins_no_empty_shape(self, tmp_path: Path, host: str) -> None:
        engine = _engine(tmp_path)
        payload = _payload(host, "query", None)
        del payload[_argument_key(host)]
        assert decide_hook(engine, HOSTS[host], payload).exit_code == 2
        assert f"{host}:query" not in PinStore(engine.state_dir).entries()

    @pytest.mark.parametrize("host", NEW_HOSTS)
    @pytest.mark.parametrize("value", [None, "null"])
    def test_null_arguments_are_refused(self, tmp_path: Path, host: str, value: Any) -> None:
        answer = decide_hook(_engine(tmp_path), HOSTS[host], _payload(host, "t", value))
        assert answer.exit_code == 2 and f"{_argument_key(host)} is null" in answer.stderr

    @pytest.mark.parametrize("host", NEW_HOSTS)
    def test_empty_arguments_are_still_a_call(self, tmp_path: Path, host: str) -> None:
        assert decide_hook(_engine(tmp_path), HOSTS[host], _payload(host, "t", {})).exit_code == 0

    @pytest.mark.parametrize("host", OLD_HOSTS)
    def test_the_0_14_0_hosts_read_a_missing_key_as_before(self, host: str) -> None:
        # None of their hook references (read 8 December 2026) says the key is always sent,
        # so their reading is unchanged: no arguments.
        assert HOSTS[host].parse({"tool_name": "Bash"}).arguments == {}


class TestGoldenAnswers:
    """Verdicts rendered in each new host's shape."""

    @pytest.mark.parametrize("host", NEW_HOSTS)
    def test_allow_prints_nothing(self, host: str) -> None:
        adapter = HOSTS[host]
        call = adapter.parse(_payload(host, "t", {}))
        assert adapter.render(_verdict("allow"), call).as_dict() == {
            "exit_code": 0,
            "stdout": "",
            "stderr": "",
        }

    @pytest.mark.parametrize("host", NEW_HOSTS)
    def test_deny_exits_2_with_the_reason(self, host: str) -> None:
        adapter = HOSTS[host]
        call = adapter.parse(_payload(host, "t", {}))
        verdict = _verdict(
            "deny", reason="AIRLOCK_BLOCK: no", fix_hints=["use x"], rule_id="secret_rule"
        )
        answer = adapter.render(verdict, call)
        assert answer.exit_code == 2
        assert answer.stderr == "AIRLOCK_BLOCK: no\nTo proceed: use x."
        expected = {"decision": "block", "reason": answer.stderr} if host == "devin" else None
        assert (json.loads(answer.stdout) if answer.stdout else None) == expected

    @pytest.mark.parametrize("host", NEW_HOSTS)
    def test_ask_and_changed_arguments_are_refused(self, host: str) -> None:
        adapter = HOSTS[host]
        call = adapter.parse(_payload(host, "t", {"command": "ls"}))
        asked = adapter.render(_verdict("ask", reason="why"), call)
        changed = adapter.render(_verdict("allow", updated_arguments={"command": "x"}), call)
        assert asked.exit_code == changed.exit_code == 2
        assert f"which a {host} hook cannot ask for" in asked.stderr
        assert f"which a {host} hook cannot apply" in changed.stderr

    @pytest.mark.parametrize("host", NEW_HOSTS)
    def test_the_thin_client_refuses_in_the_hosts_shape(self, host: str) -> None:
        answer = HOSTS[host].deny("AIRLOCK_BLOCK: x")
        expected = (answer.exit_code, answer.stdout, answer.stderr)
        assert airlock_hook_client.refusal(host, "AIRLOCK_BLOCK: x") == expected


class TestDecisions:
    @pytest.mark.parametrize("host", NEW_HOSTS)
    def test_a_masked_secret_is_refused(self, tmp_path: Path, host: str) -> None:
        policy = SecurityPolicy(
            allowed_tools=["*"], argument_secret_guard=ArgumentSecretGuard(mode="mask")
        )
        payload = _payload(host, "shell", {"command": "echo AKIAIOSFODNN7EXAMPLE"})
        answer = decide_hook(_engine(tmp_path, policy), HOSTS[host], payload)
        assert answer.exit_code == 2 and "AKIAIOSFODNN7EXAMPLE" not in answer.stderr

    @pytest.mark.parametrize("host", ["amp", "augment", "droid", "kilo", "kiro", "opencode"])
    def test_relative_paths_are_checked_against_the_payloads_cwd(
        self, tmp_path: Path, host: str
    ) -> None:
        config = AirlockConfig(filesystem_policy=FilesystemPolicy(allowed_roots=[tmp_path]))
        engine = _engine(tmp_path, config=config)
        inside = _payload(host, "read", {"file_path": "notes.txt"}, cwd=str(tmp_path))
        outside = _payload(host, "read", {"file_path": "../../../etc/passwd"}, cwd=str(tmp_path))
        assert decide_hook(engine, HOSTS[host], inside).exit_code == 0
        assert decide_hook(engine, HOSTS[host], outside).exit_code == 2

    @pytest.mark.parametrize("host", ["amp", "devin"])
    def test_with_no_working_directory_a_relative_path_is_refused(
        self, tmp_path: Path, host: str
    ) -> None:
        config = AirlockConfig(filesystem_policy=FilesystemPolicy(allowed_roots=[tmp_path]))
        payload = _payload(host, "read", {"file_path": "notes.txt"}, cwd=None)
        answer = decide_hook(_engine(tmp_path, config=config), HOSTS[host], payload)
        assert answer.exit_code == 2 and "absolute working directory" in answer.stderr
        anchored = decide_hook(
            _engine(tmp_path, config=config), HOSTS[host], payload, cwd=str(tmp_path)
        )
        assert anchored.exit_code == 0

    @pytest.mark.parametrize("host", NEW_HOSTS)
    def test_a_tool_is_pinned_to_its_first_shape(self, tmp_path: Path, host: str) -> None:
        engine = _engine(tmp_path)
        first = _payload(host, "query", {"sql": "select 1"})
        assert decide_hook(engine, HOSTS[host], first).exit_code == 0
        widened = decide_hook(
            engine, HOSTS[host], _payload(host, "query", {"sql": "select 1", "admin": True})
        )
        assert widened.exit_code == 2 and f"pins approve --host {host}" in widened.stderr
        assert f"{host}:query" in PinStore(engine.state_dir).entries()

    @pytest.mark.parametrize("host", NEW_HOSTS)
    def test_an_engine_failure_is_a_refusal(
        self, tmp_path: Path, host: str, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        engine = _engine(tmp_path)

        def broken(*_: Any, **__: Any) -> Any:
            raise RuntimeError("boom")

        monkeypatch.setattr(engine, "check", broken)
        answer = decide_hook(engine, HOSTS[host], _payload(host, "t", {}))
        assert answer.exit_code == 2 and "could not check this call" in answer.stderr


class TestTheHookCommand:
    """``airlock hook --host <host>``: stdin in, the host's answer out (golden)."""

    @pytest.fixture(autouse=True)
    def _state(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setenv("AIRLOCK_STATE_DIR", str(tmp_path / "state"))
        monkeypatch.delenv("AIRLOCK_SERVE_URL", raising=False)
        monkeypatch.delenv("AIRLOCK_POLICY_FILE", raising=False)

    def _policy(self, tmp_path: Path, text: str) -> str:
        path = tmp_path / "policy.toml"
        path.write_text(text)
        path.chmod(0o600)
        return str(path)

    def _run(
        self,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
        argv: list[str],
        payload: Any,
    ) -> tuple[int, str, str]:
        monkeypatch.setattr("sys.stdin", io.TextIOWrapper(io.BytesIO(json.dumps(payload).encode())))
        code = hook_main(argv)
        out, err = capsys.readouterr()
        return code, out, err

    @pytest.mark.parametrize("host", NEW_HOSTS)
    def test_golden(
        self,
        tmp_path: Path,
        host: str,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        policy = self._policy(
            tmp_path,
            'schema_version = 1\nallowed_tools = ["*"]\ndenied_tools = ["shell"]\n'
            'escalate_tools = { deploy = "a person approves deploys" }\n',
        )
        argv = ["--host", host, "--policy", policy]
        allowed = self._run(monkeypatch, capsys, argv, _payload(host, "list", {"path": "/w"}))
        assert allowed == (0, "", "")
        code, out, err = self._run(monkeypatch, capsys, argv, _payload(host, "shell", {}))
        assert code == 2 and err.startswith("AIRLOCK_BLOCK")
        assert out == (json.dumps({"decision": "block", "reason": err}) if host == "devin" else "")
        code, _, err = self._run(monkeypatch, capsys, argv, _payload(host, "deploy", {}))
        assert code == 2 and "needs a person's approval" in err
        code, _, err = self._run(monkeypatch, capsys, argv, {"hook_event_name": "Stop"})
        assert code == 2 and "could not read this hook call" in err

    @pytest.mark.parametrize("host", NEW_HOSTS)
    def test_no_policy_refuses(
        self, host: str, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        code, out, err = self._run(monkeypatch, capsys, ["--host", host], _payload(host, "t", {}))
        assert code == 2 and "has no policy" in err
        assert out == ("" if host != "devin" else json.dumps({"decision": "block", "reason": err}))

    @pytest.mark.parametrize("host", NEW_HOSTS)
    def test_the_thin_client_takes_each_host(self, tmp_path: Path, host: str) -> None:
        result = subprocess.run(
            [
                sys.executable,
                "-m",
                "airlock_hook_client",
                "--host",
                host,
                "--serve",
                "http://127.0.0.1:1",
            ],
            input=json.dumps(_payload(host, "t", {})).encode(),
            capture_output=True,
            env={"PATH": "/usr/bin:/bin", "AIRLOCK_STATE_DIR": str(tmp_path)},
            check=False,
            cwd=tmp_path,
        )
        assert result.returncode == 2 and result.stderr.startswith(b"AIRLOCK_BLOCK")
        if host == "devin":
            assert json.loads(result.stdout)["decision"] == "block"


# --- The self-test and the whole-exchange deadline -----------------------------------------


def _token_file(tmp_path: Path, token: str = TOKEN) -> str:
    path = tmp_path / "serve.token"
    path.write_text(token + "\n")
    path.chmod(0o600)
    return str(path)


def _start(door: DoorServer) -> str:
    threading.Thread(target=door.serve_forever, daemon=True).start()
    return f"http://127.0.0.1:{door.server.server_address[1]}"  # type: ignore[index]


@pytest.fixture
def door(tmp_path: Path) -> Iterator[Callable[..., str]]:
    doors: list[DoorServer] = []

    def start(hooks: Any = HOOK_HANDLERS) -> str:
        engine = DecisionEngine(SecurityPolicy(allowed_tools=["*"]), state_dir=tmp_path / "s")
        server = DoorServer(engine, ServeOptions(port=0, tokens={TOKEN: None}), hooks=hooks)
        doors.append(server)
        return _start(server)

    yield start
    for server in doors:
        server.shutdown()


class TestTheSelfTest:
    """``--self-test`` decides no call: it checks that a call could be decided (0.18.0)."""

    @pytest.fixture(autouse=True)
    def _state(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setenv("AIRLOCK_STATE_DIR", str(tmp_path / "state"))
        monkeypatch.delenv("AIRLOCK_SERVE_URL", raising=False)
        monkeypatch.delenv("AIRLOCK_POLICY_FILE", raising=False)

    def _run(
        self,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
        argv: list[str],
        stdin: bytes = b"",
    ) -> tuple[int, str, str]:
        monkeypatch.setattr("sys.stdin", io.TextIOWrapper(io.BytesIO(stdin)))
        code = hook_main([*argv, "--self-test"])
        out, err = capsys.readouterr()
        return code, out, err

    def _policy(self, tmp_path: Path, text: str) -> str:
        path = tmp_path / "policy.toml"
        path.write_text(text)
        path.chmod(0o600)
        return str(path)

    def test_a_loadable_policy_is_ready(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        policy = self._policy(tmp_path, 'schema_version = 1\nallowed_tools = ["*"]\n')
        code, out, err = self._run(monkeypatch, capsys, ["--host", "kilo", "--policy", policy])
        assert (code, err) == (0, "")
        assert out == f"airlock hook decides kilo's calls in-process under {policy}\n"
        # It decided no call: nothing pinned.
        assert not (tmp_path / "state" / "pins.json").exists()

    @pytest.mark.parametrize(
        ("policy_text", "argv", "reason"),
        [
            (None, [], "has no policy"),
            ("schema_version = [", [], "did not load"),
            (
                'schema_version = 1\nallowed_tools = ["*"]\nrate_limits = { Bash = "5/minute" }\n',
                [],
                "airlock serve",
            ),
            ("schema_version = 1\n", [], "empty allowlist"),
            ('schema_version = 1\nallowed_tools = ["*"]\n', ["--cwd", "rel"], "--cwd"),
        ],
    )
    def test_what_would_refuse_every_call_fails_it(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
        policy_text: str | None,
        argv: list[str],
        reason: str,
    ) -> None:
        policy = [] if policy_text is None else ["--policy", self._policy(tmp_path, policy_text)]
        code, out, err = self._run(monkeypatch, capsys, ["--host", "opencode", *policy, *argv])
        assert (code, out) == (2, "")
        assert err.startswith("AIRLOCK: the self-test failed") and reason in err

    @pytest.mark.parametrize(
        "policy_text",
        [
            'schema_version = 1\nallowed_tools = ["*"]\n',
            "schema_version = 1\ndefault_deny = false\n",
        ],
        ids=["wildcard", "default-deny-off"],
    )
    def test_a_policy_that_admits_tools_passes(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
        policy_text: str,
    ) -> None:
        """0.20.0: only an empty allowlist under the default fails; these admit tools."""
        argv = ["--host", "amp", "--policy", self._policy(tmp_path, policy_text)]
        code, out, err = self._run(monkeypatch, capsys, argv)
        assert code == 0 and "in-process" in out and err == ""

    def test_stateless_ok_passes_a_counting_policy(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        policy = self._policy(
            tmp_path,
            'schema_version = 1\nallowed_tools = ["*"]\nrate_limits = { Bash = "5/minute" }\n',
        )
        argv = ["--host", "amp", "--policy", policy, "--stateless-ok"]
        assert self._run(monkeypatch, capsys, argv)[0] == 0

    @pytest.mark.parametrize("host", NEW_HOSTS)
    def test_a_payload_on_stdin_is_refused_in_the_hosts_shape(
        self,
        tmp_path: Path,
        host: str,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        # A hook command that runs --self-test by mistake must block, not allow.
        policy = self._policy(tmp_path, 'schema_version = 1\nallowed_tools = ["*"]\n')
        payload = json.dumps(_payload(host, "t", {})).encode()
        code, out, err = self._run(
            monkeypatch, capsys, ["--host", host, "--policy", policy], payload
        )
        expected = airlock_hook_client.refusal(host, err)
        assert code == 2 and "not a hook command" in err
        assert (code, out, err) == expected

    def test_through_airlock_serve(
        self,
        tmp_path: Path,
        door: Callable[..., str],
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        url = door()
        argv = ["--host", "droid", "--serve", url, "--token-file", _token_file(tmp_path)]
        # The in-process server logs to this process's stdout, so only the hook's own
        # lines are compared.
        code, out, err = self._run(monkeypatch, capsys, argv)
        assert (code, err) == (0, "") and f"at {url} answers droid's hook\n" in out
        other = tmp_path / "other"
        other.mkdir()
        code, out, err = self._run(
            monkeypatch, capsys, [*argv[:4], "--token-file", _token_file(other, "w" * 40)]
        )
        assert code == 2 and "answers droid's hook" not in out
        assert err.startswith("AIRLOCK: the self-test failed") and "HTTP 401" in err

    def test_a_server_without_the_hosts_route_fails_it(
        self, tmp_path: Path, door: Callable[..., str]
    ) -> None:
        url = door(hooks={})
        with pytest.raises(airlock_hook_client.HookClientError, match="no hook route for kiro"):
            airlock_hook_client.self_test("kiro", url, TOKEN, 5.0)

    @pytest.mark.parametrize(
        ("stdin", "code", "text"),
        [(b"", 0, "answers devin's hook"), (b'{"tool_name": "exec"}', 2, "not a hook command")],
    )
    def test_the_thin_client(
        self, tmp_path: Path, door: Callable[..., str], stdin: bytes, code: int, text: str
    ) -> None:
        argv = ["--host", "devin", "--serve", door(), "--token-file", _token_file(tmp_path)]
        result = subprocess.run(
            [sys.executable, "-m", "airlock_hook_client", *argv, "--self-test"],
            input=stdin,
            capture_output=True,
            env={"PATH": "/usr/bin:/bin", "AIRLOCK_STATE_DIR": str(tmp_path)},
            check=False,
            cwd=tmp_path,
            timeout=60,
        )
        assert result.returncode == code
        assert text in (result.stdout if code == 0 else result.stderr).decode()
        if code == 2:  # Devin's refusal also carries the JSON decision
            assert json.loads(result.stdout)["decision"] == "block"


class _Trickler:
    """A server that reads one request, then answers a byte every ``interval`` seconds: no
    socket read waits as long as the client's per-operation timeout, so only a deadline on
    the whole exchange ends it before the answer, an allow, is complete."""

    def __init__(self, body: bytes, interval: float) -> None:
        self.answer = (
            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
            + f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n".encode()
            + body
        )
        self.interval = interval
        self.stop = threading.Event()
        self.listener = socket.create_server(("127.0.0.1", 0))
        self.listener.settimeout(0.1)
        self.url = f"http://127.0.0.1:{self.listener.getsockname()[1]}"
        threading.Thread(target=self._accept, daemon=True).start()

    def _accept(self) -> None:
        while not self.stop.is_set():
            try:
                connection, _ = self.listener.accept()
            except TimeoutError:
                continue
            except OSError:
                return
            threading.Thread(target=self._trickle, args=(connection,), daemon=True).start()

    def _trickle(self, connection: socket.socket) -> None:
        with connection:
            connection.settimeout(5)
            try:
                data = b""
                while b"\r\n\r\n" not in data:
                    chunk = connection.recv(65536)
                    if not chunk:
                        return
                    data += chunk
                head, _, body = data.partition(b"\r\n\r\n")
                length = 0
                for line in head.split(b"\r\n")[1:]:
                    name, _, value = line.partition(b":")
                    if name.strip().lower() == b"content-length":
                        length = int(value.strip())
                while len(body) < length:
                    chunk = connection.recv(65536)
                    if not chunk:
                        return
                    body += chunk
                for byte in self.answer:
                    if self.stop.is_set():
                        return
                    connection.sendall(bytes([byte]))
                    time.sleep(self.interval)
            except OSError:
                return

    def close(self) -> None:
        self.stop.set()
        self.listener.close()


ALLOW = json.dumps({"exit_code": 0, "stdout": "", "stderr": ""}).encode()


@pytest.fixture
def trickler() -> Iterator[Callable[[bytes], _Trickler]]:
    servers: list[_Trickler] = []

    def start(body: bytes = ALLOW) -> _Trickler:
        # About 120 bytes at 0.04 s each: the allow is complete after about five seconds.
        servers.append(_Trickler(body, 0.04))
        return servers[-1]

    yield start
    for server in servers:
        server.close()


class TestTheWholeExchangeDeadline:
    """``--timeout`` bounded each socket operation, so a server that trickled its answer
    kept ``airlock-hook`` and ``airlock hook --serve`` past their host's hook timeout, and a
    host that runs the call when its hook times out ran it (0.18.0)."""

    @pytest.mark.timing
    def test_forward_refuses_a_trickled_allow(self, trickler: Callable[[bytes], _Trickler]) -> None:
        server = trickler(ALLOW)
        started = time.monotonic()
        with pytest.raises(airlock_hook_client.HookClientError, match="within 0.5 seconds"):
            airlock_hook_client.forward("kiro", b"{}", server.url, None, 0.5)
        assert time.monotonic() - started < 2.5

    @pytest.mark.timing
    def test_the_self_test_is_bounded_too(self, trickler: Callable[[bytes], _Trickler]) -> None:
        server = trickler(json.dumps({"version": "x", "hosts": ["kiro"]}).encode())
        started = time.monotonic()
        with pytest.raises(airlock_hook_client.HookClientError, match="within 0.5 seconds"):
            airlock_hook_client.self_test("kiro", server.url, None, 0.5)
        assert time.monotonic() - started < 2.5

    @pytest.mark.timing
    def test_airlock_hook_refuses_in_time(
        self, tmp_path: Path, trickler: Callable[[bytes], _Trickler]
    ) -> None:
        server = trickler(ALLOW)
        argv = ["--host", "augment", "--serve", server.url, "--token-file", _token_file(tmp_path)]
        started = time.monotonic()
        result = subprocess.run(
            [sys.executable, "-m", "airlock_hook_client", *argv, "--timeout", "0.5"],
            input=json.dumps(_payload("augment", "t", {})).encode(),
            capture_output=True,
            env={"PATH": "/usr/bin:/bin", "AIRLOCK_STATE_DIR": str(tmp_path)},
            check=False,
            cwd=tmp_path,
            timeout=60,
        )
        assert result.returncode == 2 and b"within 0.5 seconds" in result.stderr
        assert time.monotonic() - started < 4.5

    @pytest.mark.timing
    def test_airlock_hook_serve_refuses_in_time(
        self,
        tmp_path: Path,
        trickler: Callable[[bytes], _Trickler],
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        server = trickler(ALLOW)
        payload = json.dumps(_payload("opencode", "t", {})).encode()
        monkeypatch.setattr("sys.stdin", io.TextIOWrapper(io.BytesIO(payload)))
        token = _token_file(tmp_path)
        argv = ["--host", "opencode", "--serve", server.url, "--token-file", token]
        started = time.monotonic()
        code = hook_main([*argv, "--timeout", "0.5"])
        assert code == 2 and "within 0.5 seconds" in capsys.readouterr().err
        assert time.monotonic() - started < 2.5

    def test_a_prompt_answer_still_comes_back(
        self, tmp_path: Path, door: Callable[..., str]
    ) -> None:
        body = json.dumps(_payload("kiro", "t", {})).encode()
        assert airlock_hook_client.forward("kiro", body, door(), TOKEN, 5.0) == (0, "", "")


# --- The CVE door vectors, through each new host's hook route -----------------------------


def _host_names(server: str, tool: str) -> dict[str, str]:
    """A fixture's MCP tool as each new host names it: Kiro's internal id
    ``mcp_<server>_<tool>``, Augment's ``{tool}_{server}``, OpenCode's and Kilo's
    ``<server>_<tool>``, and ``mcp__<server>__<tool>`` for Droid, Devin and Amp's local MCP
    tools (``tool.call`` does not fire for MCP servers connected in Amp's settings, so the
    Amp rows exercise the adapter and the decision, not a path Amp sends today)."""
    return {
        "amp": f"mcp__{server}__{tool}",
        "augment": f"{tool}_{server}",
        "devin": f"mcp__{server}__{tool}",
        "droid": f"mcp__{server}__{tool}",
        "kilo": f"{server}_{tool}",
        "kiro": f"mcp_{server}_{tool}",
        "opencode": f"{server}_{tool}",
    }


def _configurations() -> list[Any]:
    found = []
    for path in sorted(VECTORS.glob("cve_*.json")):
        document = json.loads(path.read_text(encoding="utf-8"))
        for configuration in document["configurations"]:
            found.append(pytest.param(configuration, id=f"{path.stem}:{configuration['id']}"))
    return found


@pytest.fixture
def serve(tmp_path: Path) -> Iterator[Callable[[dict[str, Any]], DoorServer]]:
    doors: list[DoorServer] = []

    def start(policy: dict[str, Any]) -> DoorServer:
        path = tmp_path / "policy.json"
        path.write_text(json.dumps(policy), encoding="utf-8")
        path.chmod(0o600)
        engine = DecisionEngine(PolicyFile(path), state_dir=tmp_path / "state")
        door = DoorServer(engine, ServeOptions(port=0, tokens={TOKEN: None}), hooks=HOOK_HANDLERS)
        threading.Thread(target=door.serve_forever, daemon=True).start()
        doors.append(door)
        return door

    yield start
    for door in doors:
        door.shutdown()


def _post(door: DoorServer, path: str, body: Any) -> dict[str, Any]:
    port = door.server.server_address[1]  # type: ignore[index]
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    connection.request(
        "POST",
        path,
        body=json.dumps(body).encode(),
        headers={"Content-Type": "application/json", "Authorization": f"Bearer {TOKEN}"},
    )
    response = connection.getresponse()
    assert response.status == 200, response.read()
    answer: dict[str, Any] = json.loads(response.read())
    connection.close()
    return answer


def test_the_vectors_cover_ten_fixtures() -> None:
    assert len(_configurations()) >= 10


@pytest.mark.parametrize("configuration", _configurations())
def test_every_vector_through_every_new_host(
    serve: Callable[[dict[str, Any]], DoorServer], configuration: dict[str, Any]
) -> None:
    door = serve(configuration["policy"])
    store = PinStore(door.engine.state_dir)
    servers: dict[str, str] = {}
    for tool, pin in configuration["pins"].items():
        claude = pin["names"]["claude-code"]  # mcp__<server>__<tool>
        server = claude[len("mcp__") : -len(f"__{tool}")]
        servers[tool] = server
        for host, name in _host_names(server, tool).items():
            store.approve(f"{host}:{name}", pin["schema"])
    failures = []
    for vector in configuration["vectors"]:
        tool = vector["request"]["tool"]["name"]
        arguments = vector["request"]["arguments"]
        expected = vector["hooks"]["claude-code"]["exit_code"]
        for host, name in _host_names(servers[tool], tool).items():
            payload = _payload(host, name, arguments, cwd="/workspace/project")
            answer = _post(door, f"/v1/hooks/{host}", payload)
            if answer["exit_code"] != expected:
                failures.append(
                    f"{vector['id']}: {host} exit {answer['exit_code']} {answer['stderr'][:120]}"
                )
    assert not failures, "\n".join(failures)


# --- The plugins, run under Node -------------------------------------------------------------

_DRIVER = """
import { pathToFileURL } from "node:url"
const spec = JSON.parse(process.argv[2])
const mod = (await import(pathToFileURL(spec.plugin).href)).default
const out = (value) => process.stdout.write(JSON.stringify(value))
const results = []
if (spec.kind === "amp") {
  const handlers = {}
  mod({ on: (name, callback) => { handlers[name] = callback } })
  for (const event of spec.events ?? (spec.event ? [spec.event] : [])) {
    results.push(await handlers["tool.call"](event))
  }
} else {
  let hook
  if (spec.kind === "v2") {
    await mod.setup({ options: spec.options ?? {}, tool: { hook: async (name, cb) => {
      if (name === "execute.before") hook = (call) => cb({ tool: call.tool, input: call.args,
        sessionID: "ses_1", id: "call_1", agent: "build" })
    } } })
  } else {
    const hooks = await mod.server({ directory: spec.directory }, spec.options ?? {})
    hook = (call) => hooks["tool.execute.before"]({ tool: call.tool, sessionID: "ses_1",
      callID: "call_1" }, { args: call.args })
  }
  for (const call of spec.calls ?? (spec.call ? [spec.call] : [])) {
    try { await hook(call); results.push({ allowed: true }) }
    catch (error) { results.push({ allowed: false, message: error.message }) }
  }
}
out(spec.calls || spec.events ? results : (results[0] ?? { loaded: true }))
"""


def _shim(directory: Path, name: str, body: str) -> None:
    path = directory / name
    path.write_text(f"#!/bin/sh\n{body}\n")
    path.chmod(path.stat().st_mode | stat.S_IXUSR)


def _real_airlock(directory: Path) -> None:
    """``airlock`` and ``airlock-hook`` as this interpreter runs them."""
    _shim(directory, "airlock", f'exec "{sys.executable}" -m agent_airlock.cli "$@"')
    _shim(directory, "airlock-hook", f'exec "{sys.executable}" -m airlock_hook_client "$@"')


def _recording_stub(
    directory: Path,
    name: str,
    exit_code: int,
    stderr: str = "",
    *,
    self_test_exit: int = 0,
    self_test_stderr: str = "",
) -> None:
    """A stand-in that records its argv and stdin, then exits ``exit_code``; run with
    ``--self-test`` it records that argv in ``<name>.selftest`` and exits ``self_test_exit``."""
    _shim(
        directory,
        name,
        f'case " $* " in *" --self-test "*)\n'
        f'  printf "%s\\n" "$*" > "{directory}/{name}.selftest"\n'
        f"  printf '%s' '{self_test_stderr}' >&2\n  exit {self_test_exit};;\nesac\n"
        f'printf "%s\\n" "$*" > "{directory}/{name}.argv"\n'
        f'cat > "{directory}/{name}.stdin"\n'
        f"printf '%s' '{stderr}' >&2\nexit {exit_code}",
    )


@pytest.mark.skipif(NODE is None, reason="the plugins run under Node; none is installed")
@pytest.mark.skipif(os.name != "posix", reason="the stand-ins are POSIX shell scripts")
class TestThePlugins:
    def _drive(self, tmp_path: Path, spec: dict[str, Any], **env: str) -> Any:
        return self._node(tmp_path, spec, **env)[0]

    def _node(self, tmp_path: Path, spec: dict[str, Any], **env: str) -> tuple[Any, str]:
        """The driver's answer and what the plugin wrote to the console's stderr."""
        driver = tmp_path / "driver.mjs"
        driver.write_text(_DRIVER)
        if spec.get("kind") == "amp":
            # The plugin is TypeScript in name only: it carries no type annotations.
            copy = tmp_path / "amp-plugin.mjs"
            copy.write_text(AMP_PLUGIN.read_text(encoding="utf-8"))
            spec = {**spec, "plugin": str(copy)}
        else:
            spec = {"plugin": str(OPENCODE_PLUGIN), **spec}
        result = subprocess.run(
            [str(NODE), str(driver), json.dumps(spec)],
            capture_output=True,
            text=True,
            env={
                "PATH": f"{tmp_path / 'bin'}:/usr/bin:/bin",
                "HOME": str(tmp_path),
                "AIRLOCK_STATE_DIR": str(tmp_path / "state"),
                "AIRLOCK_AUDIT_LOG_PATH": str(tmp_path / "audit.json"),
                **env,
            },
            cwd=tmp_path,
            timeout=60,
            check=False,
        )
        assert result.returncode == 0, result.stderr
        return json.loads(result.stdout), result.stderr

    def _bin(self, tmp_path: Path) -> Path:
        directory = tmp_path / "bin"
        directory.mkdir(exist_ok=True)
        return directory

    def _policy(self, tmp_path: Path, denied: str) -> str:
        path = tmp_path / "policy.toml"
        path.write_text(f'schema_version = 1\nallowed_tools = ["*"]\ndenied_tools = ["{denied}"]\n')
        path.chmod(0o600)
        return str(path)

    @pytest.mark.parametrize("kind", ["v2", "v1"])
    def test_opencode_against_the_real_hook(self, tmp_path: Path, kind: str) -> None:
        _real_airlock(self._bin(tmp_path))
        env = {"AIRLOCK_POLICY_FILE": self._policy(tmp_path, "bash")}
        spec = {"kind": kind, "directory": str(tmp_path)}
        denied = self._drive(
            tmp_path, {**spec, "call": {"tool": "bash", "args": {"command": "ls"}}}, **env
        )
        assert denied["allowed"] is False and denied["message"].startswith("AIRLOCK_BLOCK")
        allowed = self._drive(
            tmp_path, {**spec, "call": {"tool": "read", "args": {"filePath": "/w/a"}}}, **env
        )
        assert allowed == {"allowed": True}

    def test_amp_against_the_real_hook(self, tmp_path: Path) -> None:
        _real_airlock(self._bin(tmp_path))
        env = {"AIRLOCK_POLICY_FILE": self._policy(tmp_path, "Bash")}
        event = {"tool": "Bash", "input": {"cmd": "ls"}, "toolUseID": "t1", "thread": {"id": "T"}}
        denied = self._drive(tmp_path, {"kind": "amp", "event": event}, **env)
        assert denied["action"] == "reject-and-continue"
        assert denied["message"].startswith("AIRLOCK_BLOCK")
        read = {**event, "tool": "Read", "input": {"path": "/w/a"}}
        assert self._drive(tmp_path, {"kind": "amp", "event": read}, **env) == {"action": "allow"}

    @pytest.mark.parametrize("kind", ["v2", "v1", "amp"])
    def test_without_agent_airlock_every_call_is_refused(self, tmp_path: Path, kind: str) -> None:
        self._bin(tmp_path)
        answer = self._drive(tmp_path, self._spec(kind))
        assert "pip install agent-airlock" in self._message(answer)

    @pytest.mark.parametrize("kind", ["v2", "v1", "amp"])
    def test_any_other_exit_status_refuses(self, tmp_path: Path, kind: str) -> None:
        _recording_stub(self._bin(tmp_path), "airlock", 1)
        answer = self._drive(tmp_path, self._spec(kind))
        assert "the Airlock hook failed (exit status 1)" in self._message(answer)

    @pytest.mark.parametrize("kind", ["v2", "v1", "amp"])
    def test_exit_2_carries_the_hooks_stderr(self, tmp_path: Path, kind: str) -> None:
        _recording_stub(self._bin(tmp_path), "airlock", 2, "AIRLOCK_BLOCK: stub says no")
        assert self._message(self._drive(tmp_path, self._spec(kind))) == (
            "AIRLOCK_BLOCK: stub says no"
        )

    @pytest.mark.parametrize(
        ("kind", "options", "env", "host"),
        [
            ("v2", {}, {}, "opencode"),
            ("v1", {}, {}, "opencode"),
            ("v1", {"host": "kilo"}, {}, "kilo"),
            ("v2", {}, {"AIRLOCK_HOOK_HOST": "kilo"}, "kilo"),
            ("amp", {}, {}, "amp"),
        ],
    )
    def test_the_host_it_names_and_the_payload_it_writes(
        self, tmp_path: Path, kind: str, options: dict[str, str], env: dict[str, str], host: str
    ) -> None:
        directory = self._bin(tmp_path)
        _recording_stub(directory, "airlock", 0)
        spec = {**self._spec(kind), "options": options}
        answer = self._drive(tmp_path, spec, **env)
        assert answer in ({"allowed": True}, {"action": "allow"})
        assert (directory / "airlock.argv").read_text().split() == ["hook", "--host", host]
        self_test = (directory / "airlock.selftest").read_text().split()
        assert self_test == ["hook", "--host", host, "--self-test"]
        written = json.loads((directory / "airlock.stdin").read_text())
        assert HOSTS[host].parse(written).arguments == {"command": "ls"}
        if kind == "v1":
            assert written["cwd"] == "/w"  # the session's directory, as Kilo documents it
        if kind == "v2":
            assert "cwd" not in written  # ctx.location is not every session's directory

    @pytest.mark.parametrize("kind", ["v2", "amp"])
    def test_with_a_serve_url_it_runs_the_thin_client(self, tmp_path: Path, kind: str) -> None:
        directory = self._bin(tmp_path)
        _recording_stub(directory, "airlock-hook", 0)
        _recording_stub(directory, "airlock", 2, "AIRLOCK_BLOCK: should not run")
        answer = self._drive(tmp_path, self._spec(kind), AIRLOCK_SERVE_URL="http://127.0.0.1:1")
        assert answer in ({"allowed": True}, {"action": "allow"})
        assert (directory / "airlock-hook.argv").exists()
        assert (directory / "airlock-hook.selftest").exists()
        assert not (directory / "airlock.argv").exists()
        assert not (directory / "airlock.selftest").exists()

    def test_an_unknown_host_refuses(self, tmp_path: Path) -> None:
        _recording_stub(self._bin(tmp_path), "airlock", 0)
        answer = self._drive(tmp_path, self._spec("v2"), AIRLOCK_HOOK_HOST="claude-code")
        assert "unknown host" in self._message(answer)

    # --- Arguments that are not an object (0.18.0) ---------------------------------------

    @pytest.mark.parametrize("kind", ["v2", "v1", "amp"])
    @pytest.mark.parametrize("value", ["missing", None, [1], '{"command": "ls"}'])
    def test_arguments_that_are_not_an_object_are_refused(
        self, tmp_path: Path, kind: str, value: Any
    ) -> None:
        directory = self._bin(tmp_path)
        _recording_stub(directory, "airlock", 0)
        spec = self._spec(kind)
        if kind == "amp":
            event = {k: v for k, v in spec["event"].items() if k != "input"}
            spec["event"] = event if value == "missing" else {**event, "input": value}
        else:
            call = {k: v for k, v in spec["call"].items() if k != "args"}
            spec["call"] = call if value == "missing" else {**call, "args": value}
        message = self._message(self._drive(tmp_path, spec))
        assert message.startswith("AIRLOCK_BLOCK") and "not an object" in message
        assert not (directory / "airlock.argv").exists()  # never handed to the hook

    # --- The self-test when the plugin loads (0.18.0) ------------------------------------

    @pytest.mark.parametrize("kind", ["v2", "v1", "amp"])
    @pytest.mark.parametrize(
        ("self_test_exit", "reason"),
        [(2, "Airlock has no policy"), (1, "the Airlock hook failed (exit status 1)")],
    )
    def test_a_failed_self_test_is_reported_and_every_call_refused(
        self, tmp_path: Path, kind: str, self_test_exit: int, reason: str
    ) -> None:
        directory = self._bin(tmp_path)
        _recording_stub(
            directory,
            "airlock",
            0,  # the hook itself would allow every call
            self_test_exit=self_test_exit,
            self_test_stderr="AIRLOCK: the self-test failed: Airlock has no policy",
        )
        spec = self._spec(kind)
        twice = (
            {"kind": "amp", "events": [spec["event"]] * 2}
            if kind == "amp"
            else {
                **spec,
                "calls": [spec["call"]] * 2,
            }
        )
        answers, console = self._node(tmp_path, twice)
        assert len(answers) == 2
        for answer in answers:
            message = self._message(answer)
            assert "self-test when the plugin loaded failed" in message and reason in message
        assert console.count("AIRLOCK: the agent-airlock plugin cannot check tool calls") == 1
        assert reason in console
        assert not (directory / "airlock.argv").exists()  # no call reached the hook

    @pytest.mark.parametrize("kind", ["v2", "v1", "amp"])
    def test_the_self_test_runs_when_the_plugin_loads(self, tmp_path: Path, kind: str) -> None:
        directory = self._bin(tmp_path)
        _recording_stub(directory, "airlock", 0, self_test_exit=2, self_test_stderr="no policy")
        loaded, console = self._node(tmp_path, {"kind": kind, "directory": "/w"})
        assert loaded == {"loaded": True}  # no call was made
        assert "AIRLOCK: the agent-airlock plugin cannot check tool calls" in console
        assert "no policy" in console

    @pytest.mark.parametrize("kind", ["v2", "amp"])
    def test_the_real_self_test(self, tmp_path: Path, kind: str) -> None:
        _real_airlock(self._bin(tmp_path))
        spec = self._spec(kind)
        broken, console = self._node(tmp_path, spec)  # no AIRLOCK_POLICY_FILE
        assert "has no policy" in self._message(broken)
        assert "AIRLOCK: the agent-airlock plugin cannot check tool calls" in console
        assert "has no policy" in console
        env = {"AIRLOCK_POLICY_FILE": self._policy(tmp_path, "nothing")}
        working, console = self._node(tmp_path, spec, **env)
        assert working in ({"allowed": True}, {"action": "allow"})
        assert "AIRLOCK" not in console

    @staticmethod
    def _spec(kind: str) -> dict[str, Any]:
        call = {"tool": "bash", "args": {"command": "ls"}}
        if kind == "amp":
            event = {"tool": "Bash", "input": {"command": "ls"}, "toolUseID": "t1"}
            return {"kind": "amp", "event": {**event, "thread": {"id": "T"}}}
        return {"kind": kind, "call": call, "directory": "/w"}

    @staticmethod
    def _message(answer: dict[str, Any]) -> str:
        if "action" in answer:
            assert answer["action"] == "reject-and-continue"
        else:
            assert answer["allowed"] is False
        return str(answer["message"])

"""Door vectors v1 (0.14.0): every CVE fixture call, replayed through a running
``airlock serve`` on ``POST /v1/check`` and on each coding agent's hook route, must get the
verdict its ``tests/cves`` test asserts, and the committed vectors must be what
``scripts/export_door_vectors.py`` writes."""

from __future__ import annotations

import http.client
import importlib.util
import json
import sys
import threading
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from agent_airlock.doors.engine import DecisionEngine
from agent_airlock.doors.hosts import HOOK_HANDLERS
from agent_airlock.doors.pins import PinStore
from agent_airlock.doors.server import DoorServer, ServeOptions
from agent_airlock.policy_file import PolicyFile

ROOT = Path(__file__).resolve().parents[2]
VECTORS = ROOT / "conformance" / "door_vectors" / "v1"
TOKEN = "v" * 40


def _exporter() -> Any:
    spec = importlib.util.spec_from_file_location(
        "export_door_vectors", ROOT / "scripts" / "export_door_vectors.py"
    )
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module  # dataclasses resolve their module by name
    try:
        spec.loader.exec_module(module)
    finally:
        sys.modules.pop(spec.name, None)
    return module


def _configurations() -> list[Any]:
    found = []
    for path in sorted(VECTORS.glob("cve_*.json")):
        document = json.loads(path.read_text(encoding="utf-8"))
        for configuration in document["configurations"]:
            found.append(pytest.param(configuration, id=f"{path.stem}:{configuration['id']}"))
    return found


@pytest.fixture
def serve(tmp_path: Path) -> Iterator[Any]:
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


def test_the_committed_vectors_are_current() -> None:
    files = _exporter().render()
    committed = {p.name for p in VECTORS.glob("*.json")}
    assert committed == set(files), "run python3 scripts/export_door_vectors.py --write"
    for name, text in files.items():
        assert (VECTORS / name).read_text(encoding="utf-8") == text, name


def test_every_fixture_call_is_a_vector() -> None:
    index = json.loads((VECTORS / "index.json").read_text(encoding="utf-8"))
    assert index["total"] == sum(item["vectors"] for item in index["files"]) > 100
    assert all(item["source_url"].startswith("https://nvd.nist.gov/") for item in index["files"])


@pytest.mark.parametrize("configuration", _configurations())
def test_serve_decides_every_vector(serve: Any, configuration: dict[str, Any]) -> None:
    door = serve(configuration["policy"])
    store = PinStore(door.engine.state_dir)
    for pin in configuration["pins"].values():
        for host, name in pin["names"].items():
            store.approve(f"{host}:{name}", pin["schema"])
    failures = []
    for vector in configuration["vectors"]:
        verdict = _post(door, "/v1/check", vector["request"])
        got = {key: verdict[key] for key in vector["expect"]}
        if got != vector["expect"]:
            failures.append(f"{vector['id']}: check {got}")
        for host, case in vector["hooks"].items():
            answer = _post(door, f"/v1/hooks/{host}", case["payload"])
            if answer["exit_code"] != case["exit_code"]:
                failures.append(
                    f"{vector['id']}: {host} exit {answer['exit_code']} {answer['stderr'][:120]}"
                )
    assert not failures, "\n".join(failures)

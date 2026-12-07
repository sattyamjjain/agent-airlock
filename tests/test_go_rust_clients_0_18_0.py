"""The Go and Rust clients (0.18.0): what Python can see. Their own tests (clients/go,
clients/rust) run in CI's go and rust jobs against a real airlock serve."""

from __future__ import annotations

import tomllib
from pathlib import Path

import agent_airlock

ROOT = Path(__file__).resolve().parent.parent
CARGO = ROOT / "clients" / "rust" / "Cargo.toml"
GO_MOD = ROOT / "clients" / "go" / "go.mod"


class TestTheRustClient:
    def test_its_version_is_the_release(self) -> None:
        assert tomllib.loads(CARGO.read_text())["package"]["version"] == agent_airlock.__version__

    def test_it_depends_only_on_serde(self) -> None:
        assert set(tomllib.loads(CARGO.read_text())["dependencies"]) == {"serde", "serde_json"}

    def test_the_lockfile_is_committed(self) -> None:
        assert (CARGO.parent / "Cargo.lock").is_file()


class TestTheGoClient:
    def test_it_has_no_dependency(self) -> None:
        text = GO_MOD.read_text()
        assert text.startswith("module github.com/sattyamjjain/agent-airlock/clients/go\n")
        assert "require" not in text

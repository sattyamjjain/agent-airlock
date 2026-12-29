"""A key-shaped string in the package is a documented sample or reads as a fake one.

Package scanners cannot tell a random-looking test value from a real credential, and neither
can a person who finds one in ``site-packages``. So the values ``airlock red-team`` and the
negotiation bench send say what they are, and each is written as one string.
"""

from __future__ import annotations

import ast
import re
from pathlib import Path

import pytest

import agent_airlock
from agent_airlock.argument_secret_guard import ArgumentSecretGuard
from agent_airlock.negotiation_bench import _DEFAULT_SECRET
from agent_airlock.red_team import _SECRETS

PACKAGE = Path(agent_airlock.__file__).parent
KEY = re.compile(
    r"(?:AKIA|ASIA)[A-Z0-9]{16}|gh[pousr]_[A-Za-z0-9]{36}|github_pat_\w{22,}"
    r"|sk-(?:ant-|proj-)?[A-Za-z0-9]{20,}|xox[abprs]-[A-Za-z0-9-]{10,}|AIza[\w-]{35}"
)
PRIVATE_KEY = re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----\s([A-Za-z0-9+/=\s]+)-----END")
#: The shortest real key body, an Ed25519 one in PKCS#8, has 64 characters.
SHORTEST_KEY_BODY = 64


def _joined(node: ast.AST) -> str | None:
    """The text a string literal, or literals joined with ``+``, gives."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        left, right = _joined(node.left), _joined(node.right)
        return None if left is None or right is None else left + right
    return None


def _texts(path: Path) -> list[str]:
    source = path.read_text(encoding="utf-8")
    if path.suffix != ".py":
        return [source]
    return [source, *filter(None, map(_joined, ast.walk(ast.parse(source))))]


def _real_looking(text: str) -> list[str]:
    keys = [key for key in KEY.findall(text) if "EXAMPLE" not in key and "FAKE" not in key]
    bodies = ["".join(body.split()) for body in PRIVATE_KEY.findall(text)]
    return keys + [body for body in bodies if len(body) >= SHORTEST_KEY_BODY]


class TestShippedFixturesLookFake:
    def test_no_file_in_the_package_holds_a_real_looking_key(self) -> None:
        files = [p for p in PACKAGE.rglob("*") if p.suffix in {".py", ".json", ".toml", ".yaml"}]
        assert len(files) > 300
        found = {str(p.relative_to(PACKAGE)) for p in files for t in _texts(p) if _real_looking(t)}
        assert found == set()

    @pytest.mark.parametrize("prefix", ["AKIA", "ghp_", "sk-"])
    def test_a_random_value_is_found_also_when_split(self, prefix: str) -> None:
        body = "Q7" * 18 if prefix != "AKIA" else "Q7" * 8
        node = ast.parse(f"{prefix!r} + {body!r}", mode="eval").body
        joined = _joined(node)
        assert joined is not None
        assert _real_looking(joined) == [prefix + body]

    def test_a_private_key_with_a_whole_body_is_found(self) -> None:
        text = "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----"
        assert _real_looking(text.format("A" * SHORTEST_KEY_BODY))
        assert not _real_looking(text.format("A" * 20))

    @pytest.mark.parametrize("secret", [*_SECRETS, _DEFAULT_SECRET])
    def test_the_secret_guard_still_refuses_each_one(self, secret: str) -> None:
        assert not ArgumentSecretGuard().evaluate({"text": secret}).allowed

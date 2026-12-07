"""Tests for scripts/gen_crypto_inventory.py (0.11.0).

The generator AST-walks ``src/agent_airlock`` and writes ``docs/security/cryptography.md``
and the CycloneDX 1.6 CBOM ``docs/security/cbom.cdx.json``. ``--check`` is the CI gate, so
these tests pin that it passes on the repo, that it refuses a module using cryptography
with no purpose line and a purpose line for a module using none, that MD5 and SHA-1 are
listed rather than hidden, and that both outputs are byte-stable. Every synthetic tree
lives under ``tmp_path``: nothing here writes into the repo.
"""

from __future__ import annotations

import io
import json
from pathlib import Path

import pytest
from scripts.gen_crypto_inventory import (
    CBOM,
    PAGE,
    POST_QUANTUM,
    PURPOSE,
    SHOR,
    SYMMETRIC,
    InventoryError,
    build,
    render_cbom,
    render_page,
    run,
)


def _tree(tmp_path: Path, files: dict[str, str]) -> Path:
    """A package ``pkg`` under ``tmp_path/src`` holding ``files`` (relative path to source)."""
    source = tmp_path / "src" / "pkg"
    source.mkdir(parents=True)
    (source / "__init__.py").write_text("", encoding="utf-8")
    for name, text in files.items():
        path = source / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    return source


def _run(
    mode: str, source: Path, purposes: dict[str, str], tmp_path: Path
) -> tuple[int, str, str, Path, Path]:
    out, err = io.StringIO(), io.StringIO()
    page, cbom = tmp_path / "out" / "cryptography.md", tmp_path / "out" / "cbom.cdx.json"
    code = run(mode, source=source, page=page, cbom=cbom, purposes=purposes, out=out, err=err)
    return code, out.getvalue(), err.getvalue(), page, cbom


def _uses(source: Path, module: str, purposes: dict[str, str] | None = None) -> dict[str, set[str]]:
    inventory = build(source, purposes if purposes is not None else {module: "test purpose"})
    return inventory.modules[module].uses


class TestTheRepoInventory:
    def test_check_passes_on_the_repo(self) -> None:
        err = io.StringIO()

        assert run("check", out=io.StringIO(), err=err) == 0, err.getvalue()

    def test_the_committed_outputs_are_where_the_docs_link(self) -> None:
        assert PAGE.exists() and CBOM.exists()
        assert "[cbom.cdx.json](cbom.cdx.json)" in PAGE.read_text(encoding="utf-8")

    def test_output_is_byte_identical_across_runs(self, tmp_path: Path) -> None:
        first, second = tmp_path / "first", tmp_path / "second"
        for directory in (first, second):
            code = run(
                "write",
                page=directory / "cryptography.md",
                cbom=directory / "cbom.cdx.json",
                out=io.StringIO(),
                err=io.StringIO(),
            )
            assert code == 0
        for name in ("cryptography.md", "cbom.cdx.json"):
            assert (first / name).read_bytes() == (second / name).read_bytes()
        assert (first / "cryptography.md").read_bytes() == PAGE.read_bytes()
        assert (first / "cbom.cdx.json").read_bytes() == CBOM.read_bytes()

    def test_the_cbom_is_cyclonedx_1_6_with_only_algorithm_assets(self) -> None:
        bom = json.loads(CBOM.read_text(encoding="utf-8"))

        assert bom["bomFormat"] == "CycloneDX"
        assert bom["specVersion"] == "1.6"
        assert bom["version"] == 1
        assert {"bomFormat", "specVersion", "version", "metadata", "components"} <= set(bom)
        assert "serialNumber" not in bom and "timestamp" not in bom["metadata"]
        assert "version" not in bom["metadata"]["component"]
        assert bom["components"]
        for component in bom["components"]:
            assert component["type"] == "cryptographic-asset"
            assert component["cryptoProperties"]["assetType"] == "algorithm"
            assert component["evidence"]["occurrences"]

    def test_the_cbom_validates_against_the_cyclonedx_1_6_schema(self) -> None:
        # cyclonedx-python-lib and its JSON schemas arrive with [dev]'s cyclonedx-bom.
        from cyclonedx.schema import SchemaVersion
        from cyclonedx.validation.json import JsonStrictValidator

        error = JsonStrictValidator(SchemaVersion.V1_6).validate_str(CBOM.read_text("utf-8"))

        assert error is None, str(error)

    def test_quantum_levels_are_set_only_where_fixed_by_definition(self) -> None:
        bom = json.loads(CBOM.read_text(encoding="utf-8"))
        levels = {
            c["name"]: c["cryptoProperties"]["algorithmProperties"].get("nistQuantumSecurityLevel")
            for c in bom["components"]
        }

        assert levels["Ed25519"] == 0
        assert levels["RSA-PSS"] == 0
        assert (levels["ML-DSA-44"], levels["ML-DSA-65"], levels["ML-DSA-87"]) == (2, 3, 5)
        assert levels["SHA-256"] is None
        assert levels["HMAC-SHA-256"] is None

    def test_every_purpose_line_names_a_module_that_uses_cryptography(self) -> None:
        inventory = build()

        assert set(inventory.modules) == set(PURPOSE)

    def test_print_mode_writes_the_page_to_stdout(self) -> None:
        out = io.StringIO()

        assert run("print", out=out, err=io.StringIO()) == 0
        assert out.getvalue() == PAGE.read_text(encoding="utf-8")


class TestAModuleWithNoPurposeFails:
    def test_check_refuses_an_md5_module_with_no_purpose(self, tmp_path: Path) -> None:
        source = _tree(tmp_path, {"legacy.py": "import hashlib\nhashlib.md5(b'x')\n"})

        code, _, err, page, cbom = _run("check", source, {}, tmp_path)

        assert code == 1
        assert "pkg.legacy uses cryptography (MD5) but has no PURPOSE entry" in err
        assert not page.exists() and not cbom.exists()

    def test_write_refuses_too_and_writes_nothing(self, tmp_path: Path) -> None:
        source = _tree(tmp_path, {"legacy.py": "import hashlib\nhashlib.md5(b'x')\n"})

        code, _, err, page, cbom = _run("write", source, {}, tmp_path)

        assert code == 1
        assert "add one line to PURPOSE" in err
        assert not page.exists() and not cbom.exists()


class TestAStalePurposeFails:
    def test_a_purpose_for_a_module_without_cryptography_fails(self, tmp_path: Path) -> None:
        source = _tree(tmp_path, {"plain.py": "import json\njson.dumps({})\n"})

        code, _, err, _, _ = _run("check", source, {"pkg.plain": "was a hash"}, tmp_path)

        assert code == 1
        assert "PURPOSE names pkg.plain, which uses no cryptography" in err

    def test_a_purpose_for_a_module_that_no_longer_exists_fails(self, tmp_path: Path) -> None:
        source = _tree(tmp_path, {})

        with pytest.raises(InventoryError, match="PURPOSE names pkg.gone"):
            build(source, {"pkg.gone": "removed"})


class TestLegacyHashesAreListed:
    def test_md5_and_sha1_appear_in_the_page_the_cbom_and_stderr(self, tmp_path: Path) -> None:
        source = _tree(
            tmp_path,
            {
                "legacy.py": (
                    "import hashlib\nimport hmac\n"
                    "hashlib.md5(b'x')\n"
                    "hmac.new(b'k', b'm', 'sha1')\n"
                    "hashlib.new('sha1')\n"
                ),
            },
        )
        purposes = {"pkg.legacy": "legacy checksums"}

        code, _, err, page, cbom = _run("write", source, purposes, tmp_path)

        assert code == 0
        text = page.read_text(encoding="utf-8")
        assert "- `pkg.legacy`: MD5" in text and "- `pkg.legacy`: SHA-1" in text
        assert "- `pkg.legacy`: HMAC-SHA-1" in text
        assert "**legacy hash**" in text
        assert "WARN: pkg.legacy uses MD5, a legacy hash" in err
        names = {c["name"] for c in json.loads(cbom.read_text("utf-8"))["components"]}
        assert {"MD5", "SHA-1", "HMAC-SHA-1"} <= names

    def test_usedforsecurity_false_is_shown_not_dropped(self, tmp_path: Path) -> None:
        source = _tree(
            tmp_path, {"m.py": "import hashlib\nhashlib.md5(b'', usedforsecurity=False)\n"}
        )

        assert _uses(source, "pkg.m") == {"MD5": {"hashlib.md5(usedforsecurity=False)"}}

    def test_the_only_legacy_hash_is_the_websocket_handshake(self) -> None:
        """0.18.0: RFC 6455 fixes SHA-1 for Sec-WebSocket-Accept (graph serve's push); any
        other MD5 or SHA-1 call is new and must be argued for here."""
        assert build().legacy() == [("agent_airlock.graph.websocket", "SHA-1")]


class TestWhatTheReaderSees:
    def test_a_function_local_import_is_read(self, tmp_path: Path) -> None:
        source = _tree(
            tmp_path, {"m.py": "def f():\n    import secrets\n    return secrets.token_hex(8)\n"}
        )

        assert _uses(source, "pkg.m") == {"OS CSPRNG": {"secrets.token_hex"}}

    def test_an_aliased_from_import_is_read(self, tmp_path: Path) -> None:
        source = _tree(tmp_path, {"m.py": "from hashlib import sha512 as h\nh(b'')\n"})

        assert _uses(source, "pkg.m") == {"SHA-512": {"hashlib.sha512"}}

    def test_an_hmac_digest_is_the_hmac_not_a_separate_hash(self, tmp_path: Path) -> None:
        source = _tree(
            tmp_path,
            {"m.py": "import hashlib, hmac\nhmac.new(b'k', b'm', digestmod=hashlib.sha384)\n"},
        )

        assert _uses(source, "pkg.m") == {"HMAC-SHA-384": {"hmac.new"}}

    def test_a_digest_that_cannot_be_read_fails(self, tmp_path: Path) -> None:
        source = _tree(
            tmp_path, {"m.py": "import hmac\nalgo = 'sha256'\nhmac.new(b'k', b'm', algo)\n"}
        )

        with pytest.raises(InventoryError, match="cannot be read statically"):
            build(source, {"pkg.m": "x"})

    def test_an_opaque_module_use_fails(self, tmp_path: Path) -> None:
        source = _tree(tmp_path, {"m.py": "import hashlib\ngetattr(hashlib, 'md5')(b'')\n"})

        with pytest.raises(InventoryError, match="used as a value"):
            build(source, {"pkg.m": "x"})

    def test_a_star_import_fails(self, tmp_path: Path) -> None:
        source = _tree(tmp_path, {"m.py": "from hashlib import *\n"})

        with pytest.raises(InventoryError, match="import \\*"):
            build(source, {})

    def test_an_unknown_cryptography_module_fails(self, tmp_path: Path) -> None:
        source = _tree(tmp_path, {"m.py": "from cryptography.fernet import Fernet\n"})

        with pytest.raises(InventoryError, match="cryptography.fernet.Fernet"):
            build(source, {"pkg.m": "x"})

    def test_rsa_with_pss_padding_is_rsa_pss(self, tmp_path: Path) -> None:
        source = _tree(
            tmp_path,
            {
                "m.py": (
                    "def f(key, sig, data):\n"
                    "    from cryptography.hazmat.primitives.asymmetric import padding, rsa\n"
                    "    assert isinstance(key, rsa.RSAPublicKey)\n"
                    "    key.verify(sig, data, padding.PSS(padding.MGF1(None), 0), None)\n"
                )
            },
        )

        uses = _uses(source, "pkg.m")

        assert set(uses) == {"RSA-PSS"}
        assert uses["RSA-PSS"] == {
            "cryptography:asymmetric.rsa",
            "cryptography:asymmetric.padding.PSS",
        }

    def test_mldsa_is_read_per_parameter_set(self, tmp_path: Path) -> None:
        source = _tree(
            tmp_path,
            {
                "m.py": (
                    "from cryptography.hazmat.primitives.asymmetric import mldsa\n"
                    "mldsa.MLDSA65PrivateKey.generate()\n"
                )
            },
        )

        assert set(_uses(source, "pkg.m")) == {"ML-DSA-65"}

    def test_exposure_classes(self, tmp_path: Path) -> None:
        source = _tree(
            tmp_path,
            {
                "m.py": (
                    "import hashlib\n"
                    "from cryptography.hazmat.primitives.asymmetric import ed25519, mldsa\n"
                    "hashlib.sha256()\n"
                    "mldsa.MLDSA87PublicKey\n"
                )
            },
        )
        inventory = build(source, {"pkg.m": "x"})
        exposures = {
            name: inventory.algorithms[name].exposure for name in inventory.modules["pkg.m"].uses
        }

        assert exposures == {"SHA-256": SYMMETRIC, "Ed25519": SHOR, "ML-DSA-87": POST_QUANTUM}
        row = next(
            line for line in render_page(inventory).splitlines() if line.startswith("| `pkg.m`")
        )
        assert f"{SHOR}: Ed25519; {POST_QUANTUM}: ML-DSA-87; {SYMMETRIC}: SHA-256" in row


class TestStaleOutputsFailTheCheck:
    def test_an_edited_page_fails_with_the_regenerate_hint(self, tmp_path: Path) -> None:
        source = _tree(tmp_path, {"m.py": "import secrets\nsecrets.token_bytes(32)\n"})
        purposes = {"pkg.m": "keys"}
        assert _run("write", source, purposes, tmp_path)[0] == 0
        page = tmp_path / "out" / "cryptography.md"
        page.write_text(page.read_text("utf-8") + "edited\n", encoding="utf-8")

        code, _, err, _, _ = _run("check", source, purposes, tmp_path)

        assert code == 1
        assert "is out of date. Run python3 scripts/gen_crypto_inventory.py --write" in err

    def test_a_missing_cbom_fails(self, tmp_path: Path) -> None:
        source = _tree(tmp_path, {"m.py": "import secrets\nsecrets.token_bytes(32)\n"})
        purposes = {"pkg.m": "keys"}
        assert _run("write", source, purposes, tmp_path)[0] == 0
        (tmp_path / "out" / "cbom.cdx.json").unlink()

        code, _, err, _, _ = _run("check", source, purposes, tmp_path)

        assert code == 1
        assert "cbom.cdx.json is out of date" in err

    def test_the_cbom_of_a_new_algorithm_is_rendered(self, tmp_path: Path) -> None:
        source = _tree(tmp_path, {"m.py": "import hashlib\nhashlib.sha3_256()\n"})

        bom = json.loads(render_cbom(build(source, {"pkg.m": "x"})))

        (component,) = bom["components"]
        assert component["name"] == "SHA3-256"
        assert component["cryptoProperties"]["oid"] == "2.16.840.1.101.3.4.2.8"
        assert bom["dependencies"] == [
            {"ref": "agent-airlock", "dependsOn": ["crypto/algorithm/sha3-256"]}
        ]


class TestMLDSAThroughThePqHelpers:
    """A module that loads or classifies an ML-DSA key through ``_pq`` uses ML-DSA (0.11.0)."""

    @pytest.mark.parametrize(
        "body",
        [
            "from .._pq import mldsa_public_key_from_raw\n",
            "from .. import _pq\n_pq.mldsa_alg_of(object())\n",
        ],
    )
    def test_a_helper_call_records_ml_dsa(self, tmp_path: Path, body: str) -> None:
        source = _tree(tmp_path, {"sub/verifier.py": body})
        assert "ML-DSA" in _uses(source, "pkg.sub.verifier", {"pkg.sub.verifier": "verifies"})

    def test_asking_whether_ml_dsa_is_available_records_nothing(self, tmp_path: Path) -> None:
        source = _tree(tmp_path, {"sub/report.py": "from .._pq import mldsa_available\n"})
        assert "pkg.sub.report" not in build(source, {}).modules

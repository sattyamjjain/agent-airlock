#!/usr/bin/env python3
"""Generate the cryptography inventory and CBOM from what ``src/agent_airlock`` calls.

The page ``docs/security/cryptography.md`` and the CycloneDX 1.6 cryptography bill of
materials ``docs/security/cbom.cdx.json`` are both built from the source, never written by
hand. This script reads every ``.py`` file under ``src/agent_airlock`` with :mod:`ast`
(imports inside functions included) and records, per module, the primitives it reaches:

- ``hashlib.<algorithm>`` and ``hashlib.new("<algorithm>")``;
- ``hmac.new`` / ``hmac.HMAC`` / ``hmac.digest`` with the digest each passes, and
  ``hmac.compare_digest``;
- ``secrets.token_*`` and the other ``secrets`` draws, and ``secrets.compare_digest``;
- every name imported from, or reached through, ``cryptography.*``.

Each primitive is classified by quantum exposure: hashes, HMAC and the CSPRNG are not
exposed to Shor's algorithm; Ed25519, RSA, ECDSA and Diffie-Hellman are; ML-DSA, ML-KEM and
SLH-DSA are the FIPS 204/203/205 post-quantum algorithms. MD5 and SHA-1 are listed like any
other hash and flagged, never hidden.

Fail-closed in every mode, so ``--check`` (CI's ``docs`` job) refuses:

- a module that uses cryptography with no line in :data:`PURPOSE` (a human says what it is
  for: adding a module is one line);
- a :data:`PURPOSE` line for a module that no longer uses cryptography, or no longer exists;
- a primitive the tables below cannot classify (an unknown ``cryptography`` module, a
  ``hashlib`` attribute or an ``hmac`` digest that cannot be resolved statically, or a
  tracked module used opaquely, e.g. ``getattr(hashlib, name)``): teach the tables.

A module that reaches a primitive only through another module's helper is listed under the
helper. Adding an encryption primitive to the tables also means rewriting the page's intro,
which says airlock encrypts nothing.

Usage:
    python3 scripts/gen_crypto_inventory.py            # print the page to stdout
    python3 scripts/gen_crypto_inventory.py --write    # write the page and the CBOM
    python3 scripts/gen_crypto_inventory.py --check    # exit 1 if either is stale

Stdlib only: it never imports the package.
"""

from __future__ import annotations

import argparse
import ast
import json
import re
import sys
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import TextIO

ROOT = Path(__file__).resolve().parent.parent
SOURCE = ROOT / "src" / "agent_airlock"
PAGE = ROOT / "docs" / "security" / "cryptography.md"
CBOM = ROOT / "docs" / "security" / "cbom.cdx.json"

_REGENERATE = "Run python3 scripts/gen_crypto_inventory.py --write"

#: What each module uses cryptography for, one line each, keyed by dotted module name. A
#: module that uses a primitive needs a line here, and a line for a module that does not
#: fails the gate: both directions are checked.
PURPOSE: dict[str, str] = {
    "agent_airlock.access_review": (
        "The SHA-256 of the report file a person reviewed, recorded with the review "
        "(`airlock access-review record --report`)."
    ),
    "agent_airlock._pq": (
        "Probes once per process whether the installed backend can sign and verify ML-DSA "
        "(one ML-DSA-44 key and signature), names a key's parameter set and loads raw "
        "ML-DSA public keys."
    ),
    "agent_airlock.approvals": (
        "Binds an approval to the exact arguments with a SHA-256 digest of their canonical "
        "JSON, and derives a standing grant's id the same way."
    ),
    "agent_airlock.attest.envelope": "SHA-256 of an attestation envelope's canonical payload.",
    "agent_airlock.attest.receipt": "SHA-256 of a receipt's canonical inputs.",
    "agent_airlock.attest.signer": (
        "Signs and verifies `airlock attest` envelopes and receipts with HMAC-SHA-256 under "
        "a key of at least 32 bytes read from a file or the environment (or the "
        "development-only stub key), and, since 0.11.0, with ML-DSA-44/65/87 under a PKCS#8 "
        "private key, verifiable with the public key alone."
    ),
    "agent_airlock.attest.keyring": (
        "Signs and verifies receipts with Ed25519 (0.17.0), names each key by a SHA-256 of "
        "its raw public key, and reads and writes PKCS#8 / SubjectPublicKeyInfo PEM keys for "
        "a published JWKS."
    ),
    "agent_airlock.cli.attest": (
        "Reads an Ed25519 public key from PEM for `airlock attest keys add`."
    ),
    "agent_airlock.conformance.decision_log": (
        "Hash-chains decision records with SHA-256 and signs checkpoints of the chain head "
        "with HMAC-SHA-256 under the operator's checkpoint key."
    ),
    "agent_airlock.corpus": "Checks each wild-payload corpus entry against its recorded SHA-256.",
    "agent_airlock.delegation": "Random delegation lease ids.",
    "agent_airlock.done_receipt_guard": (
        "A random per-run token that receipts must carry, compared in constant time."
    ),
    "agent_airlock.effect_guard": (
        "Idempotency keys for at-most-once dispatch: SHA-256 of the tool name and the "
        "canonical arguments."
    ),
    "agent_airlock.graph.websocket": (
        "SHA-1 of the client's Sec-WebSocket-Key and RFC 6455's GUID, the handshake's "
        "Sec-WebSocket-Accept value; RFC 6455 fixes the hash (0.18.0)."
    ),
    "agent_airlock.handles": "Unguessable handle values and run ids.",
    "agent_airlock.honeypot": "A short SHA-256-derived tracking id embedded in honeypot data.",
    "agent_airlock.identity": (
        "Signs and verifies agent identities with Ed25519 (opt-in; nothing on the call path "
        "verifies one yet) and fingerprints a raw public key with SHA-256."
    ),
    "agent_airlock.integrations.claude_auto_memory": (
        "Signs and verifies Auto Memory entries with HMAC-SHA-256 under "
        "`AIRLOCK_MEMORY_HMAC_KEY`, and records SHA-256 of the content before and after "
        "redaction."
    ),
    "agent_airlock.integrations.litellm_guardrail": (
        "SHA-256 of a session id over 160 characters, the name of its run under the LiteLLM "
        "key (1.3.10); a tagged SHA-256 of the user, key, team, JWT subject or bearer LiteLLM "
        "authenticated, the tenant its runs are kept under (1.3.11)."
    ),
    "agent_airlock.integrations.langgraph": (
        "Approval tokens for LangGraph interrupts: HMAC-SHA-256 over the resumed call's "
        "binding (a SHA-256 digest), single-use random nonces, compared in constant time."
    ),
    "agent_airlock.kill_switch.signer": (
        "Signs and verifies kill-switch broadcasts with HMAC-SHA-256."
    ),
    "agent_airlock.mcp.cimd": (
        "Pins a client ID metadata document by the SHA-256 of its canonical form."
    ),
    "agent_airlock.mcp_proxy_guard": "Random MCP session ids.",
    "agent_airlock.mcp_spec.attested_admission": (
        "Verifies tool-server clearances (JWS compact) against a pinned Ed25519, RSA-PSS "
        "(2,048 bits or more) or, since 0.11.0, ML-DSA-44/65/87 key loaded from PEM or a "
        "JWK, and fingerprints each clearance with SHA-256."
    ),
    "agent_airlock.mcp_spec.manifest_only_mode": (
        "Signs and verifies registered stdio manifests with HMAC-SHA-256 under "
        "`AIRLOCK_MANIFEST_SIGNING_KEY`, and digests them with SHA-256."
    ),
    "agent_airlock.mcp_spec.oauth": (
        "PKCE: a random code verifier, its S256 challenge (SHA-256), compared in constant time."
    ),
    "agent_airlock.mcp_spec.reasoning_replay_guard": (
        "SHA-256 fingerprints of reasoning payloads bound to a session."
    ),
    "agent_airlock.mcp_spec.session_guard": (
        "Checks a session snapshot against its recorded SHA-256."
    ),
    "agent_airlock.mcp_spec.supply_chain": "SHA-256 of a canonical tool manifest.",
    "agent_airlock.mcp_spec.tool_definition_pin_guard": (
        "Pins tool definitions, and each pinned field, by the SHA-256 of their canonical encoding."
    ),
    "agent_airlock.mcp_spec.zero_click_config_guard": (
        "SHA-256 of MCP config files and of each server's spawn fingerprint."
    ),
    "agent_airlock.pack.lock": "SHA-256 of each preset's canonical form in a policy-bundle lock.",
    "agent_airlock.pack.manifest": "SHA-256 of a pack manifest's canonical bytes.",
    "agent_airlock.pack.signer": (
        "Signs and verifies pack manifests with HMAC-SHA-256 under `AIRLOCK_PACK_SIGNING_KEY`."
    ),
    "agent_airlock.doors.contextforge": (
        "A tagged SHA-256 of a ContextForge user and tenant, the name of their run when the "
        "plain name does not fit or a tenant is named (1.3.11)."
    ),
    "agent_airlock.doors.contract": (
        "SHA-256 of a tool's canonical JSON Schema, the key its contract is cached under (0.14.0)."
    ),
    "agent_airlock.doors.engine": (
        "SHA-256 of a checked call's tool name and arguments, reported as the verdict's "
        "input_digest (0.14.0)."
    ),
    "agent_airlock.doors.pins": (
        "SHA-256 of a pinned tool's argument shape, logged when it is pinned, changed or "
        "approved (0.14.0)."
    ),
    "agent_airlock.doors.runs": (
        "SHA-256 of a door call's principal, the fixed-length scope its effect record is "
        "kept under (1.3.10)."
    ),
    "agent_airlock.doors.stdio_proxy": (
        "SHA-256 of an MCP server's command line, naming its tool-definition pin file (0.16.0)."
    ),
    "agent_airlock.doors.server": (
        "airlock serve's bearer tokens: created from the OS CSPRNG (secrets.token_urlsafe) and "
        "compared in constant time (hmac.compare_digest) (0.14.0)."
    ),
    "agent_airlock.siem": (
        "SHA-256 of an audit record's canonical JSON, the stable event id of its OCSF and "
        "ASIM exports (0.15.0)."
    ),
    "agent_airlock.guards": (
        "SHA-256 of a guard's private settings, kept once per guard so the frozen policy "
        "digest records them (0.13.0)."
    ),
    "agent_airlock.policy": "The policy digest: SHA-256 of a policy's canonical bytes.",
    "agent_airlock.policy_file": (
        "SHA-256 of a policy file's bytes, reported with each load and check (0.13.0)."
    ),
    "agent_airlock.policy_compiler.cache": (
        "Compile-cache keys: SHA-256 of the prompt hash, the backend and the request text."
    ),
    "agent_airlock.policy_compiler.prompt": "SHA-256 of the compile prompt.",
    "agent_airlock.runtime.startup_hooks": (
        "SHA-256 of each startup hook file, so an allowlist entry pins the file's bytes."
    ),
    "agent_airlock.sanitizer": (
        "The HASH masking strategy: an HMAC-SHA-256 tag of each masked value, under the "
        "caller's key or a random 32-byte key drawn per call."
    ),
    "agent_airlock.sequence_guard": "SHA-256 of a call's argument shape.",
    "agent_airlock.trace_redaction": (
        "Tenant watermarks on redacted traces: a SHA-256 tenant fingerprint and an "
        "HMAC-SHA-256 over the trace, checked in constant time."
    ),
}

# ---------------------------------------------------------------------------
# Classification tables
# ---------------------------------------------------------------------------

SYMMETRIC = "not Shor-exposed (symmetric or hash)"
SHOR = "Shor-exposed (classical public key)"
POST_QUANTUM = "post-quantum (FIPS 204/203/205)"

#: Worst first, for ordering a module's primitives and its exposure cell.
_EXPOSURE_RANK = {SHOR: 0, POST_QUANTUM: 1, SYMMETRIC: 2, None: 3}

_SIGNATURE_FUNCTIONS = ("keygen", "sign", "verify")


@dataclass(frozen=True)
class Algorithm:
    """One algorithm as the page and the CBOM describe it.

    ``primitive`` is the CycloneDX 1.6 ``algorithmProperties.primitive``; ``None`` keeps an
    entry (a constant-time compare, key encoding) out of the CBOM. ``nist_level`` is set
    only where it is fixed by definition (0 for classical public key, the FIPS 203/204
    categories for ML-KEM/ML-DSA) and omitted for hashes and MACs rather than guessed.
    """

    name: str
    exposure: str | None
    primitive: str | None = None
    functions: tuple[str, ...] = ()
    parameter_set: str | None = None
    nist_level: int | None = None
    oid: str | None = None
    legacy: bool = False


def _hash(
    name: str, parameter_set: str | None, oid: str | None, *, legacy: bool = False
) -> Algorithm:
    return Algorithm(name, SYMMETRIC, "hash", ("digest",), parameter_set, None, oid, legacy)


#: ``hashlib`` constructor names (also the names ``hashlib.new`` and ``hmac`` accept).
_HASHES: dict[str, Algorithm] = {
    "md5": _hash("MD5", "128", "1.2.840.113549.2.5", legacy=True),
    "sha1": _hash("SHA-1", "160", "1.3.14.3.2.26", legacy=True),
    "sha224": _hash("SHA-224", "224", "2.16.840.1.101.3.4.2.4"),
    "sha256": _hash("SHA-256", "256", "2.16.840.1.101.3.4.2.1"),
    "sha384": _hash("SHA-384", "384", "2.16.840.1.101.3.4.2.2"),
    "sha512": _hash("SHA-512", "512", "2.16.840.1.101.3.4.2.3"),
    "sha3_224": _hash("SHA3-224", "224", "2.16.840.1.101.3.4.2.7"),
    "sha3_256": _hash("SHA3-256", "256", "2.16.840.1.101.3.4.2.8"),
    "sha3_384": _hash("SHA3-384", "384", "2.16.840.1.101.3.4.2.9"),
    "sha3_512": _hash("SHA3-512", "512", "2.16.840.1.101.3.4.2.10"),
    "shake_128": _hash("SHAKE128", "128", "2.16.840.1.101.3.4.2.11"),
    "shake_256": _hash("SHAKE256", "256", "2.16.840.1.101.3.4.2.12"),
    "blake2b": _hash("BLAKE2b", None, None),
    "blake2s": _hash("BLAKE2s", None, None),
}

#: HMAC OIDs (RFC 8018 / RFC 4231 hmacWithSHA*), only where certain.
_HMAC_OIDS = {
    "SHA-1": "1.2.840.113549.2.7",
    "SHA-224": "1.2.840.113549.2.8",
    "SHA-256": "1.2.840.113549.2.9",
    "SHA-384": "1.2.840.113549.2.10",
    "SHA-512": "1.2.840.113549.2.11",
}


def _hmac(hash_algorithm: Algorithm) -> Algorithm:
    return Algorithm(
        f"HMAC-{hash_algorithm.name}",
        SYMMETRIC,
        "mac",
        ("tag",),
        None,
        None,
        _HMAC_OIDS.get(hash_algorithm.name),
        hash_algorithm.legacy,
    )


_COMPARE = Algorithm("constant-time compare", SYMMETRIC)
_CSPRNG = Algorithm("OS CSPRNG", SYMMETRIC, "drbg", ("generate",))
_KEY_ENCODING = Algorithm("key encoding", None)


def _public_key(
    name: str,
    primitive: str,
    oid: str | None = None,
    functions: tuple[str, ...] = _SIGNATURE_FUNCTIONS,
) -> Algorithm:
    return Algorithm(name, SHOR, primitive, functions, None, 0, oid)


def _mldsa(level: str, nist_level: int, oid: str) -> Algorithm:
    return Algorithm(
        f"ML-DSA-{level}", POST_QUANTUM, "signature", _SIGNATURE_FUNCTIONS, level, nist_level, oid
    )


def _mlkem(level: str, nist_level: int, oid: str) -> Algorithm:
    functions = ("keygen", "encapsulate", "decapsulate")
    return Algorithm(f"ML-KEM-{level}", POST_QUANTUM, "kem", functions, level, nist_level, oid)


_KEY_AGREEMENT = ("keygen", "keyderive")
_PKE = ("keygen", "encrypt", "decrypt")

_ED25519 = _public_key("Ed25519", "signature", "1.3.101.112")
_ED448 = _public_key("Ed448", "signature", "1.3.101.113")
_X25519 = _public_key("X25519", "key-agree", "1.3.101.110", _KEY_AGREEMENT)
_X448 = _public_key("X448", "key-agree", "1.3.101.111", _KEY_AGREEMENT)
_RSA = _public_key("RSA", "unknown", "1.2.840.113549.1.1.1")
_RSA_PSS = _public_key("RSA-PSS", "signature", "1.2.840.113549.1.1.10")
_RSA_PKCS1 = _public_key("RSA-PKCS1v1.5", "signature")
_RSA_OAEP = _public_key("RSA-OAEP", "pke", "1.2.840.113549.1.1.7", _PKE)
_EC = _public_key("EC", "unknown")
_ECDSA = _public_key("ECDSA", "signature")
_ECDH = _public_key("ECDH", "key-agree", None, _KEY_AGREEMENT)
_DSA = _public_key("DSA", "signature", "1.2.840.10040.4.1")
_DH = _public_key("DH", "key-agree", None, _KEY_AGREEMENT)
_MLDSA = Algorithm("ML-DSA", POST_QUANTUM, "signature", _SIGNATURE_FUNCTIONS)
_MLDSA_SETS = {
    "44": _mldsa("44", 2, "2.16.840.1.101.3.4.3.17"),
    "65": _mldsa("65", 3, "2.16.840.1.101.3.4.3.18"),
    "87": _mldsa("87", 5, "2.16.840.1.101.3.4.3.19"),
}
_MLKEM = Algorithm("ML-KEM", POST_QUANTUM, "kem", ("keygen", "encapsulate", "decapsulate"))
_MLKEM_SETS = {
    "512": _mlkem("512", 1, "2.16.840.1.101.3.4.4.1"),
    "768": _mlkem("768", 3, "2.16.840.1.101.3.4.4.2"),
    "1024": _mlkem("1024", 5, "2.16.840.1.101.3.4.4.3"),
}

#: A generic entry a module's specific ones replace: ``asymmetric.rsa`` beside
#: ``padding.PSS`` is RSA-PSS, ``asymmetric.mldsa`` beside ``MLDSA65PublicKey`` is ML-DSA-65.
_SUBSUMED_BY: dict[str, tuple[str, ...]] = {
    "RSA": ("RSA-PSS", "RSA-PKCS1v1.5", "RSA-OAEP"),
    "EC": ("ECDSA", "ECDH"),
    "ML-DSA": tuple(a.name for a in _MLDSA_SETS.values()),
    "ML-KEM": tuple(a.name for a in _MLKEM_SETS.values()),
}

_PRIMITIVES = "cryptography.hazmat.primitives."
_ASYM = _PRIMITIVES + "asymmetric."


def _cryptography_names() -> dict[str, Algorithm | None]:
    """Dotted ``cryptography`` names, matched by longest prefix; None means no primitive."""
    names: dict[str, Algorithm | None] = {
        "cryptography.exceptions": None,
        "cryptography.hazmat.backends": None,
        _ASYM + "types": None,
        _ASYM + "ed25519": _ED25519,
        _ASYM + "ed448": _ED448,
        _ASYM + "x25519": _X25519,
        _ASYM + "x448": _X448,
        _ASYM + "rsa": _RSA,
        _ASYM + "padding": None,
        _ASYM + "padding.MGF1": None,
        _ASYM + "padding.PSS": _RSA_PSS,
        _ASYM + "padding.PKCS1v15": _RSA_PKCS1,
        _ASYM + "padding.OAEP": _RSA_OAEP,
        _ASYM + "ec": _EC,
        _ASYM + "ec.ECDSA": _ECDSA,
        _ASYM + "ec.ECDH": _ECDH,
        _ASYM + "dsa": _DSA,
        _ASYM + "dh": _DH,
        _ASYM + "mldsa": _MLDSA,
        _ASYM + "mlkem": _MLKEM,
        _PRIMITIVES + "serialization": _KEY_ENCODING,
        _PRIMITIVES + "hashes": None,
        _PRIMITIVES + "hashes.Hash": None,
        _PRIMITIVES + "hashes.HashAlgorithm": None,
    }
    for level, algorithm in _MLDSA_SETS.items():
        for kind in ("PublicKey", "PrivateKey"):
            names[f"{_ASYM}mldsa.MLDSA{level}{kind}"] = algorithm
    for level, algorithm in _MLKEM_SETS.items():
        for kind in ("PublicKey", "PrivateKey"):
            names[f"{_ASYM}mlkem.MLKEM{level}{kind}"] = algorithm
    hash_classes = {
        "MD5": "md5",
        "SHA1": "sha1",
        "SHA224": "sha224",
        "SHA256": "sha256",
        "SHA384": "sha384",
        "SHA512": "sha512",
        "SHA3_224": "sha3_224",
        "SHA3_256": "sha3_256",
        "SHA3_384": "sha3_384",
        "SHA3_512": "sha3_512",
        "SHAKE128": "shake_128",
        "SHAKE256": "shake_256",
        "BLAKE2b": "blake2b",
        "BLAKE2s": "blake2s",
    }
    for class_name, hashlib_name in hash_classes.items():
        names[f"{_PRIMITIVES}hashes.{class_name}"] = _HASHES[hashlib_name]
    return names


_CRYPTOGRAPHY = _cryptography_names()

#: ``cryptography`` names that carry no primitive, matched exactly (a prefix match on the
#: package root would wave every unknown submodule through).
_CRYPTOGRAPHY_EXACT = frozenset({"cryptography", "cryptography.__version__"})

_SECRETS_DRAWS = frozenset(
    {"token_bytes", "token_hex", "token_urlsafe", "choice", "randbelow", "randbits", "SystemRandom"}
)

#: The stdlib modules whose names are followed; ``cryptography`` is followed too.
_STDLIB_ROOTS = frozenset({"hashlib", "hmac", "secrets"})
_TRACKED_ROOTS = _STDLIB_ROOTS | {"cryptography"}

#: Calls whose algorithm is an argument: (positional index, keyword) of that argument.
_DIGEST_ARGUMENT = {
    "hmac.new": (2, "digestmod"),
    "hmac.HMAC": (2, "digestmod"),
    "hmac.digest": (2, "digest"),
    "hashlib.new": (0, "name"),
    "hashlib.file_digest": (1, "digest"),
}


class Unclassified(Exception):
    """A use the tables cannot classify; the message says where and what to add."""


# ---------------------------------------------------------------------------
# Reading the source
# ---------------------------------------------------------------------------


@dataclass
class ModuleUse:
    """What one module uses: algorithm name to the APIs it reached it through."""

    module: str
    location: str
    uses: dict[str, set[str]] = field(default_factory=dict)

    def add(self, algorithm: Algorithm, api: str) -> None:
        self.uses.setdefault(algorithm.name, set()).add(api)


def _aliases(tree: ast.AST) -> dict[str, str]:
    """Local names bound to tracked modules or their members, anywhere in the module."""
    aliases: dict[str, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                root = alias.name.split(".", 1)[0]
                if root not in _TRACKED_ROOTS:
                    continue
                if alias.asname:
                    aliases[alias.asname] = alias.name
                else:
                    aliases[root] = root
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
            if node.module.split(".", 1)[0] not in _TRACKED_ROOTS:
                continue
            for alias in node.names:
                if alias.name != "*":  # a star import is refused by _Reader
                    aliases[alias.asname or alias.name] = f"{node.module}.{alias.name}"
    return aliases


def _digest_algorithm(node: ast.AST | None, qualname: str | None) -> Algorithm | None:
    """The hash a digest argument names: a string literal or ``hashlib.<name>``."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return _HASHES.get(node.value.lower().replace("-", "_"))
    if qualname and qualname.startswith("hashlib."):
        return _HASHES.get(qualname.split(".", 1)[1])
    return None


def _call_argument(node: ast.Call, index: int, keyword: str) -> ast.expr | None:
    if len(node.args) > index:
        return node.args[index]
    for kw in node.keywords:
        if kw.arg == keyword:
            return kw.value
    return None


def _usedforsecurity_false(node: ast.Call) -> bool:
    return any(
        kw.arg == "usedforsecurity"
        and isinstance(kw.value, ast.Constant)
        and kw.value.value is False
        for kw in node.keywords
    )


def _classify(qualname: str) -> tuple[Algorithm, str] | None:
    """The algorithm and API label a dotted name reaches, None when it carries none.

    Raises:
        Unclassified: The name is under a tracked module but in none of the tables.
    """
    root, _, rest = qualname.partition(".")
    if root in _STDLIB_ROOTS and not rest:
        raise Unclassified(f"`{root}` used as a value, so what it calls cannot be read")
    attr = rest.split(".", 1)[0]
    if root == "hashlib":
        if attr in _HASHES:
            return _HASHES[attr], f"hashlib.{attr}"
        if attr in {"algorithms_available", "algorithms_guaranteed"}:
            return None
        if attr in {"new", "file_digest"}:
            raise Unclassified(f"`hashlib.{attr}` not called directly, so its algorithm is unknown")
        raise Unclassified(f"`hashlib.{attr}` is not in the inventory's tables")
    if root == "hmac":
        if attr == "compare_digest":
            return _COMPARE, "hmac.compare_digest"
        if attr in {"new", "HMAC", "digest"}:
            raise Unclassified(f"`hmac.{attr}` not called directly, so its digest is unknown")
        raise Unclassified(f"`hmac.{attr}` is not in the inventory's tables")
    if root == "secrets":
        if attr in _SECRETS_DRAWS:
            return _CSPRNG, f"secrets.{attr}"
        if attr == "compare_digest":
            return _COMPARE, "secrets.compare_digest"
        if attr == "DEFAULT_ENTROPY":
            return None
        raise Unclassified(f"`secrets.{attr}` is not in the inventory's tables")
    if qualname in _CRYPTOGRAPHY_EXACT:
        return None
    parts = qualname.split(".")
    for end in range(len(parts), 1, -1):
        prefix = ".".join(parts[:end])
        if prefix in _CRYPTOGRAPHY:
            algorithm = _CRYPTOGRAPHY[prefix]
            if algorithm is None:
                return None
            label = prefix.removeprefix(_PRIMITIVES).removeprefix("cryptography.")
            return algorithm, f"cryptography:{_api_label(label)}"
    raise Unclassified(f"`{qualname}` is not in the inventory's cryptography table")


def _api_label(label: str) -> str:
    """Name a ``cryptography`` API by its module, plus the class where that picks a variant."""
    parts = label.split(".")
    if parts[:2] in (["asymmetric", "mldsa"], ["asymmetric", "mlkem"]):
        return ".".join(parts[:2])
    return label


class _Reader(ast.NodeVisitor):
    """Collects one module's uses; problems are collected, not raised one at a time."""

    def __init__(self, use: ModuleUse, aliases: dict[str, str]) -> None:
        self.use = use
        self.aliases = aliases
        self.problems: list[str] = []
        self._consumed: set[int] = set()

    def _where(self, node: ast.AST) -> str:
        return f"{self.use.location}:{getattr(node, 'lineno', 0)}"

    def _problem(self, node: ast.AST, message: str) -> None:
        self.problems.append(f"{self._where(node)}: {message}")

    def _qualname(self, node: ast.AST) -> str | None:
        if isinstance(node, ast.Name):
            return self.aliases.get(node.id)
        if isinstance(node, ast.Attribute):
            base = self._qualname(node.value)
            return f"{base}.{node.attr}" if base else None
        return None

    def _record(self, node: ast.AST, qualname: str) -> None:
        try:
            found = _classify(qualname)
        except Unclassified as exc:
            self._problem(node, f"{exc}: add it to scripts/gen_crypto_inventory.py's tables")
            return
        if found is not None:
            self.use.add(*found)

    def visit_Import(self, node: ast.Import) -> None:
        for alias in node.names:
            if alias.name.split(".", 1)[0] == "cryptography" and "." in alias.name:
                self._record(node, alias.name)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        if node.level != 0 or not node.module:
            return
        if node.module.split(".", 1)[0] not in _TRACKED_ROOTS:
            return
        for alias in node.names:
            if alias.name == "*":
                self._problem(node, f"`from {node.module} import *` hides what is used")
                continue
            qualname = f"{node.module}.{alias.name}"
            if qualname in _DIGEST_ARGUMENT:
                continue  # judged where it is called
            self._record(node, qualname)

    def visit_Call(self, node: ast.Call) -> None:
        qualname = self._qualname(node.func)
        if qualname in _DIGEST_ARGUMENT:
            self._consumed.add(id(node.func))
            index, keyword = _DIGEST_ARGUMENT[qualname]
            argument = _call_argument(node, index, keyword)
            if argument is not None:
                self._consumed.add(id(argument))
            hashed = _digest_algorithm(argument, self._qualname(argument) if argument else None)
            if hashed is None:
                self._problem(
                    node,
                    f"`{qualname}` with a digest that cannot be read statically: pass "
                    "`hashlib.<name>` or a string literal",
                )
            elif qualname.startswith("hmac."):
                self.use.add(_hmac(hashed), qualname)
            else:
                self.use.add(hashed, qualname)
        elif (
            qualname
            and qualname.startswith("hashlib.")
            and qualname.split(".", 1)[1] in _HASHES
            and _usedforsecurity_false(node)
        ):
            self._consumed.add(id(node.func))
            self.use.add(_HASHES[qualname.split(".", 1)[1]], f"{qualname}(usedforsecurity=False)")
        self.generic_visit(node)

    def visit_Attribute(self, node: ast.Attribute) -> None:
        if id(node) in self._consumed:
            return
        qualname = self._qualname(node)
        if qualname is None:
            self.generic_visit(node)
            return
        if isinstance(node.ctx, ast.Load):
            self._record(node, qualname)

    def visit_Name(self, node: ast.Name) -> None:
        if id(node) in self._consumed or not isinstance(node.ctx, ast.Load):
            return
        qualname = self.aliases.get(node.id)
        if qualname is not None:
            self._record(node, qualname)


def _module_name(path: Path, source: Path) -> str:
    rel = path.relative_to(source).with_suffix("")
    parts = [source.name, *rel.parts]
    if parts[-1] == "__init__":
        parts.pop()
    return ".".join(parts)


def _subsume(uses: dict[str, set[str]]) -> dict[str, set[str]]:
    """Fold a generic entry into the specific ones beside it (RSA into RSA-PSS)."""
    out = {name: set(apis) for name, apis in uses.items()}
    for generic, specifics in _SUBSUMED_BY.items():
        present = [name for name in specifics if name in out]
        if generic in out and present:
            apis = out.pop(generic)
            for name in present:
                out[name] |= apis
    return out


#: ``agent_airlock._pq`` helpers that load or classify an ML-DSA key, so a module calling
#: one signs or verifies ML-DSA through it (0.11.0). ``mldsa_available`` only asks whether
#: the backend can, and the key-exchange names are lists, not primitives.
_PQ_MLDSA_HELPERS = frozenset({"mldsa_alg_of", "mldsa_public_key_from_raw"})


def _uses_pq_mldsa(tree: ast.AST) -> bool:
    """Whether a module reaches ML-DSA through the ``_pq`` helpers (``from .._pq import``
    one of :data:`_PQ_MLDSA_HELPERS`, or ``_pq.<helper>`` after ``from .. import _pq``)."""
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and node.level > 0 and node.module == "_pq":
            if any(alias.name in _PQ_MLDSA_HELPERS for alias in node.names):
                return True
        if (
            isinstance(node, ast.Attribute)
            and isinstance(node.value, ast.Name)
            and node.value.id == "_pq"
            and node.attr in _PQ_MLDSA_HELPERS
        ):
            return True
    return False


def scan(source: Path = SOURCE) -> tuple[dict[str, ModuleUse], list[str]]:
    """Read every module under ``source``.

    Returns:
        The modules that use at least one primitive, by dotted name, and the problems met.
    """
    modules: dict[str, ModuleUse] = {}
    problems: list[str] = []
    anchor = source.parent.parent
    for path in sorted(source.rglob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        use = ModuleUse(_module_name(path, source), path.relative_to(anchor).as_posix())
        reader = _Reader(use, _aliases(tree))
        reader.visit(tree)
        problems.extend(reader.problems)
        if use.module != "agent_airlock._pq" and _uses_pq_mldsa(tree):
            use.add(_MLDSA, "_pq ML-DSA helpers")
        use.uses = _subsume(use.uses)
        if use.uses:
            modules[use.module] = use
    return modules, problems


# ---------------------------------------------------------------------------
# The inventory
# ---------------------------------------------------------------------------


class InventoryError(Exception):
    """The source cannot be inventoried as it stands; ``problems`` says why."""

    def __init__(self, problems: list[str]) -> None:
        self.problems = problems
        super().__init__("\n".join(problems))


@dataclass(frozen=True)
class Inventory:
    modules: dict[str, ModuleUse]
    purposes: Mapping[str, str]
    algorithms: dict[str, Algorithm]

    def legacy(self) -> list[tuple[str, str]]:
        """(module, algorithm) for every MD5 or SHA-1 use, HMAC included."""
        return [
            (module, name)
            for module, use in sorted(self.modules.items())
            for name in sorted(use.uses)
            if self.algorithms[name].legacy
        ]


def _known_algorithms() -> dict[str, Algorithm]:
    known: dict[str, Algorithm] = {}
    for algorithm in _CRYPTOGRAPHY.values():
        if algorithm is not None:
            known[algorithm.name] = algorithm
    for algorithm in _HASHES.values():
        known[algorithm.name] = algorithm
        known[f"HMAC-{algorithm.name}"] = _hmac(algorithm)
    for algorithm in (_COMPARE, _CSPRNG, _KEY_ENCODING):
        known[algorithm.name] = algorithm
    return known


def build(source: Path = SOURCE, purposes: Mapping[str, str] = PURPOSE) -> Inventory:
    """Scan ``source`` and check it against ``purposes``.

    Raises:
        InventoryError: A primitive cannot be classified, a module that uses cryptography
            has no purpose line, or a purpose line names a module that uses none.
    """
    modules, problems = scan(source)
    for module, use in sorted(modules.items()):
        if module not in purposes:
            problems.append(
                f"{module} uses cryptography ({', '.join(sorted(use.uses))}) but has no "
                "PURPOSE entry: add one line to PURPOSE in scripts/gen_crypto_inventory.py "
                "saying what it is used for"
            )
    for module in sorted(set(purposes) - set(modules)):
        problems.append(
            f"PURPOSE names {module}, which uses no cryptography (or no longer exists): "
            "remove its entry from scripts/gen_crypto_inventory.py"
        )
    if problems:
        raise InventoryError(problems)
    return Inventory(modules, purposes, _known_algorithms())


# ---------------------------------------------------------------------------
# Rendering
# ---------------------------------------------------------------------------


def _ordered(names: set[str] | list[str], algorithms: dict[str, Algorithm]) -> list[str]:
    return sorted(names, key=lambda n: (_EXPOSURE_RANK[algorithms[n].exposure], n.casefold()))


def _render_api(api: str) -> str:
    if api.startswith("cryptography:"):
        return f"cryptography `{api.split(':', 1)[1]}`"
    return f"`{api}`"


def _primitives_cell(use: ModuleUse, algorithms: dict[str, Algorithm]) -> str:
    cells = []
    for name in _ordered(list(use.uses), algorithms):
        apis = ", ".join(_render_api(api) for api in sorted(use.uses[name]))
        flag = " **legacy hash**" if algorithms[name].legacy else ""
        cells.append(f"{name} ({apis}){flag}")
    return "; ".join(cells)


def _exposure_cell(use: ModuleUse, algorithms: dict[str, Algorithm]) -> str:
    by_exposure: dict[str, list[str]] = {}
    for name in _ordered(list(use.uses), algorithms):
        exposure = algorithms[name].exposure
        if exposure is not None:
            by_exposure.setdefault(exposure, []).append(name)
    if not by_exposure:
        return "n/a (no algorithm)"
    if len(by_exposure) == 1:
        return next(iter(by_exposure))
    return "; ".join(f"{exposure}: {', '.join(names)}" for exposure, names in by_exposure.items())


def _public_key_lines(inventory: Inventory) -> list[str]:
    users: dict[str, list[str]] = {}
    for module, use in sorted(inventory.modules.items()):
        for name in use.uses:
            if inventory.algorithms[name].exposure in (SHOR, POST_QUANTUM):
                users.setdefault(name, []).append(f"`{module}`")
    return [
        f"- {name}: {', '.join(users[name])}"
        for name in _ordered(list(users), inventory.algorithms)
    ]


def render_page(inventory: Inventory) -> str:
    """The markdown page, byte-stable for the same source."""
    algorithms = inventory.algorithms
    out = [
        "# Cryptography inventory",
        "",
        "<!-- Generated by scripts/gen_crypto_inventory.py from src/agent_airlock. "
        "Do not edit by hand: run python3 scripts/gen_crypto_inventory.py --write -->",
        "",
        "What agent-airlock does with cryptography, module by module, read from the source.",
        "",
        "## What it does and does not do",
        "",
        "Airlock hashes (canonical digests, pins, hash chains and fingerprints), computes and "
        "checks HMAC tags, and draws random tokens and keys from the operating system's "
        "CSPRNG through `secrets`. It encrypts nothing. The public-key algorithms it calls, "
        "and the modules that call them:",
        "",
        *(_public_key_lines(inventory) or ["- none"]),
        "",
        "It does not terminate TLS: outbound connections are made by the host's HTTP client "
        "over Python's `ssl` module, and `airlock doctor` reports what that module offers. It "
        "does not sign tokens: it reads claims an identity provider issued. It does not sign "
        "its own releases: the attestations on each PyPI release are made by PyPI Trusted "
        "Publishing with Sigstore (ECDSA P-256), outside this package.",
        "",
        "## Quantum exposure",
        "",
        f"- **{SHOR}**: RSA, elliptic-curve (Ed25519, ECDSA, X25519) and finite-field "
        "Diffie-Hellman algorithms, which Shor's algorithm breaks on a large enough quantum "
        "computer.",
        f"- **{POST_QUANTUM}**: the NIST standards ML-DSA (FIPS 204), ML-KEM (FIPS 203) and "
        "SLH-DSA (FIPS 205).",
        f"- **{SYMMETRIC}**: hashes, HMAC and the CSPRNG.",
        "",
        "## Inventory",
        "",
        "| Module | Primitives | Purpose | Quantum exposure |",
        "| --- | --- | --- | --- |",
    ]
    for module, use in sorted(inventory.modules.items()):
        out.append(
            f"| `{module}` | {_primitives_cell(use, algorithms)} | "
            f"{inventory.purposes[module]} | {_exposure_cell(use, algorithms)} |"
        )
    out += ["", "## Legacy hashes", ""]
    legacy = inventory.legacy()
    if legacy:
        out.append("These modules call MD5 or SHA-1:")
        out.append("")
        out += [f"- `{module}`: {name}" for module, name in legacy]
    else:
        out.append("None: no module calls MD5 or SHA-1.")
    out += [
        "",
        "## How this page is made",
        "",
        "`scripts/gen_crypto_inventory.py` reads every module under `src/agent_airlock` with "
        "Python's `ast`, imports inside functions included, and records what it reaches in "
        "`hashlib`, `hmac`, `secrets` and `cryptography`. A module that reaches a primitive "
        "only through another module's helper is listed under the helper. The purpose column "
        "is written by hand, one line per module, inside the script.",
        "",
        "The page is generated and gated in CI: `python3 scripts/gen_crypto_inventory.py "
        "--check` fails when this page or the CBOM differs from the source, when a module "
        "uses cryptography with no purpose line, when a purpose line names a module that "
        "uses none, and when the script meets a primitive it cannot classify.",
        "",
        "## CBOM",
        "",
        "[cbom.cdx.json](cbom.cdx.json) lists the same algorithms as a CycloneDX 1.6 "
        "cryptography bill of materials: one `cryptographic-asset` component per algorithm, "
        "with the modules that use it as evidence. It carries no timestamp, serial number or "
        "package version, so the gate can compare it byte for byte. "
        "`nistQuantumSecurityLevel` is given only where it is fixed by definition (0 for "
        "classical public key, the FIPS 204 category for ML-DSA) and omitted for hashes and "
        "HMAC. A component's `cryptoFunctions` are the algorithm's functions, as CycloneDX "
        "defines the field, not only the ones airlock calls: the purpose column above says "
        "which those are.",
    ]
    return "\n".join(out) + "\n"


def _slug(name: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")


def render_cbom(inventory: Inventory) -> str:
    """The CycloneDX 1.6 CBOM as JSON, sorted keys, trailing newline."""
    locations: dict[str, set[str]] = {}
    for use in inventory.modules.values():
        for name in use.uses:
            locations.setdefault(name, set()).add(use.location)
    components = []
    for name in sorted(locations):
        algorithm = inventory.algorithms[name]
        if algorithm.primitive is None:
            continue
        properties: dict[str, object] = {
            "primitive": algorithm.primitive,
            "executionEnvironment": "software-plain-ram",
            "implementationPlatform": "generic",
            "cryptoFunctions": list(algorithm.functions),
        }
        if algorithm.parameter_set is not None:
            properties["parameterSetIdentifier"] = algorithm.parameter_set
        if algorithm.nist_level is not None:
            properties["nistQuantumSecurityLevel"] = algorithm.nist_level
        crypto: dict[str, object] = {"assetType": "algorithm", "algorithmProperties": properties}
        if algorithm.oid is not None:
            crypto["oid"] = algorithm.oid
        components.append(
            {
                "type": "cryptographic-asset",
                "bom-ref": f"crypto/algorithm/{_slug(name)}",
                "name": name,
                "cryptoProperties": crypto,
                "evidence": {"occurrences": [{"location": loc} for loc in sorted(locations[name])]},
            }
        )
    components.sort(key=lambda c: str(c["bom-ref"]))
    bom = {
        "$schema": "http://cyclonedx.org/schema/bom-1.6.schema.json",
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "metadata": {
            "component": {
                "type": "library",
                "bom-ref": "agent-airlock",
                "name": "agent-airlock",
                "purl": "pkg:pypi/agent-airlock",
            }
        },
        "components": components,
        "dependencies": [
            {"ref": "agent-airlock", "dependsOn": [str(c["bom-ref"]) for c in components]}
        ],
    }
    return json.dumps(bom, indent=2, sort_keys=True, ensure_ascii=False) + "\n"


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------


def _shown(path: Path) -> str:
    try:
        return path.relative_to(ROOT).as_posix()
    except ValueError:
        return str(path)


def run(
    mode: str,
    *,
    source: Path = SOURCE,
    page: Path = PAGE,
    cbom: Path = CBOM,
    purposes: Mapping[str, str] = PURPOSE,
    out: TextIO | None = None,
    err: TextIO | None = None,
) -> int:
    """Generate, write or check. ``mode`` is ``"print"``, ``"write"`` or ``"check"``.

    Returns:
        0 on success, 1 when the source cannot be inventoried or an output is stale.
    """
    out = out if out is not None else sys.stdout
    err = err if err is not None else sys.stderr
    try:
        inventory = build(source, purposes)
    except InventoryError as exc:
        for problem in exc.problems:
            print(f"FAIL: {problem}", file=err)
        return 1
    for module, name in inventory.legacy():
        print(f"WARN: {module} uses {name}, a legacy hash", file=err)
    outputs = {page: render_page(inventory), cbom: render_cbom(inventory)}
    if mode == "check":
        stale = [
            path
            for path, content in outputs.items()
            if not path.exists() or path.read_text(encoding="utf-8") != content
        ]
        for path in stale:
            print(f"FAIL: {_shown(path)} is out of date. {_REGENERATE}", file=err)
        return 1 if stale else 0
    if mode == "write":
        for path, content in outputs.items():
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content, encoding="utf-8")
            print(f"wrote {_shown(path)}", file=err)
        return 0
    out.write(outputs[page])
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n", 1)[0])
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--write", action="store_true", help=f"write {_shown(PAGE)} and the CBOM")
    group.add_argument(
        "--check", action="store_true", help="exit 1 if either output differs from the source"
    )
    args = parser.parse_args(argv)
    mode = "write" if args.write else "check" if args.check else "print"
    return run(mode)


if __name__ == "__main__":
    raise SystemExit(main())

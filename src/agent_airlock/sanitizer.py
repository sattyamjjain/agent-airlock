"""Output sanitization for Agent-Airlock.

Provides PII detection, secret masking, and token truncation to prevent
sensitive data leakage back to LLMs and control output costs.
"""

from __future__ import annotations

import base64
import copy
import hashlib
import hmac
import json
import os
import re
import secrets
import warnings
from collections.abc import Iterable
from dataclasses import dataclass, field
from enum import Enum
from typing import Any
from urllib.parse import quote, quote_plus

from ._log import structlog

logger = structlog.get_logger("agent-airlock.sanitizer")


class SensitiveDataType(str, Enum):
    """Types of sensitive data that can be detected."""

    # PII
    EMAIL = "email"
    PHONE = "phone"
    SSN = "ssn"
    CREDIT_CARD = "credit_card"
    IP_ADDRESS = "ip_address"

    # India-specific PII
    AADHAAR = "aadhaar"  # 12-digit Indian ID
    PAN = "pan"  # Indian Permanent Account Number
    UPI_ID = "upi_id"  # Unified Payments Interface ID
    IFSC = "ifsc"  # Indian Financial System Code
    PERSONAL_NAME_DEVANAGARI = "personal_name_devanagari"  # v0.8.9 — Indic-script names
    INDIA_MOBILE = "india_mobile"  # v0.8.46 — +91 / trunk-0 prefixed 10-digit mobile

    # Secrets
    API_KEY = "api_key"
    PASSWORD = "password"  # nosec B105 - enum value name, not actual password
    AWS_KEY = "aws_key"
    PRIVATE_KEY = "private_key"
    JWT = "jwt"
    CONNECTION_STRING = "connection_string"
    # V0.10.29: three or more secret-named KEY=VALUE lines or JSON keys (an environment
    # dump). Their values are masked whatever they look like.
    ENV_DUMP = "env_dump"
    # V0.10.36: the token after ``Bearer`` (an Authorization header) that is not a JWT;
    # a JWT keeps the JWT rule's partial mask.
    BEARER_TOKEN = "bearer_token"  # nosec B105 - enum value name, not a token


class MaskingStrategy(str, Enum):
    """Strategies for masking sensitive data."""

    FULL = "full"  # Replace entirely with [REDACTED]
    PARTIAL = "partial"  # Keep first/last few chars: sk-****-abcd
    TYPE_ONLY = "type_only"  # Replace with [EMAIL], [SSN], etc.
    HASH = "hash"  # Replace with a keyed tag: [HMAC:<16 hex>]


@dataclass
class SanitizationResult:
    """Result of sanitizing content.

    ``detections`` holds each match's original value, so it is left out of the repr
    (V0.10.36): printing or logging a result showed the very values ``content`` masks.
    """

    original_length: int
    sanitized_length: int
    content: str
    was_truncated: bool = False
    detections: list[dict[str, Any]] = field(default_factory=list, repr=False)
    detection_count: int = 0

    def to_dict(self) -> dict[str, Any]:
        """Convert to dictionary."""
        return {
            "original_length": self.original_length,
            "sanitized_length": self.sanitized_length,
            "was_truncated": self.was_truncated,
            "detection_count": self.detection_count,
            "detections": self.detections,
        }


# Every whitespace character Python's Unicode ``\s`` matches. The ASCII-shaped detectors
# below compile with ``re.ASCII``, under which ``\s`` is ASCII whitespace only, so a
# separator a number may use is spelled out to stay as wide as it was (a no-break space
# between the groups of a phone number or an Aadhaar).
_WS = r"\s\x1c-\x1f\x85\xa0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000"

#: Words that make a following ``token`` a page cursor (``nextPageToken``,
#: ``continuation_token``, AWS's ``NextToken``), not a credential: masking one would stop an
#: agent reading the next page of a listing.
_PAGE_CURSOR_WORDS: tuple[str, ...] = ("page", "next", "continuation", "sync", "skip")

#: The labels a secret's value follows, matched at the end of a longer name too
#: (``client_secret``, ``OPENAI_API_KEY``, ``refreshToken``). Shared by the PASSWORD
#: pattern and the mapping-key rule of :func:`sanitize_structured_report` (V0.10.36).
#: ``secret_key`` since 0.10.37: ``AWS_SECRET_KEY=...`` ended in ``_KEY``, no label, and
#: was masked only inside an environment dump.
_SECRET_LABEL = (
    r"(?:password|passwd|pwd|secret[_-]?key|secret|"
    + "".join(f"(?<!{w})(?<!{w}_)(?<!{w}-)" for w in _PAGE_CURSOR_WORDS)
    + r"token|api[_-]?key|access[_-]?key|private[_-]?key|client[_-]?secret)"
)

#: A mapping key that names a secret: one ending with a :data:`_SECRET_LABEL` label.
_SECRET_KEY = re.compile(rf"(?i){_SECRET_LABEL}\Z")

# An unquoted labelled value (PASSWORD's group 3): its first character is neither a quote
# nor whitespace; after it, any non-whitespace character, a quote included unless what
# follows the quote (whitespace, the end, ``, ; ) ] } >``) shows it closes a string.
_UNQUOTED_VALUE_HEAD = r"[^\s'\"]"
_UNQUOTED_VALUE_CHAR = r"(?:[^\s'\"]|['\"](?![\s,;)\]}>]|$))"

#: The fewest characters a labelled secret value has, as in the PASSWORD pattern.
_SECRET_VALUE_MIN_CHARS = 8

# Compiled regex patterns for sensitive data detection.
#
# The ASCII-shaped detectors compile with ``re.ASCII`` (V0.10.29). Under Python's Unicode
# rules ``\b`` and ``\w`` treat a Devanagari, Arabic, Hebrew, Thai or Bengali letter as a
# word character, so there was no boundary between it and a Latin one, and an address,
# key or number written right next to such text (``ईमेलbob@example.com``,
# ``पैनABCPE1234F``) was not detected, while the space-separated form was
# (langchain-ai/langchain#40002).
PATTERNS: dict[SensitiveDataType, re.Pattern[str]] = {
    # PII Patterns. A chained ``local@domain@domain`` run is one match, masked whole: until
    # 0.10.29 ``bob-@list.dan@ex.org`` matched up to the second "@" and left "@ex.org" in
    # the clear. The TLD class was ``[A-Z|a-z]``, which also took "|".
    SensitiveDataType.EMAIL: re.compile(
        r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}(?:@[A-Za-z0-9.-]+\.[A-Za-z]{2,})*\b",
        re.ASCII,
    ),
    # The second alternative (V0.10.36) is an Indian mobile written in 5-5 groups after a
    # +91 / 91 / trunk-0 prefix, the common written form: the first one only ever matched
    # the 10 digits written as one run. It matches the digits after the prefix (fixed-width
    # lookbehinds), as the first does for ``+91 9876543210``, so INDIA_MOBILE's span, which
    # takes the prefix too, is the longer one and names the merged cluster under
    # ``pii_locales=["in"]``. The first digit is read before the lookbehinds so that most
    # positions fail on one character class: lookbehinds first made a 4 KB scan 3x slower.
    SensitiveDataType.PHONE: re.compile(
        rf"\b(?:\+?1[-.{_WS}]?)?\(?[0-9]{{3}}\)?[-.{_WS}]?[0-9]{{3}}[-.{_WS}]?[0-9]{{4}}\b"
        rf"|[6-9](?:(?<=(?<!\d)91[6-9])|(?<=(?<!\d)91[{_WS}-][6-9])|(?<=(?<!\d)0[6-9]))"
        rf"\d{{4}}[{_WS}-]\d{{5}}(?!\d)",
        re.ASCII,
    ),
    SensitiveDataType.SSN: re.compile(rf"\b\d{{3}}[-{_WS}]?\d{{2}}[-{_WS}]?\d{{4}}\b", re.ASCII),
    # Groups may be split by one consistent "-" or " " (the backreference): until 0.10.16
    # only contiguous digits matched, so "4111-1111-1111-1111" was never masked.
    SensitiveDataType.CREDIT_CARD: re.compile(
        r"\b(?:4[0-9]{12}|"  # Visa, 13 digits
        r"4[0-9]{3}([- ]?)[0-9]{4}\1[0-9]{4}\1[0-9]{4}|"  # Visa
        r"5[1-5][0-9]{2}([- ]?)[0-9]{4}\2[0-9]{4}\2[0-9]{4}|"  # Mastercard
        r"3[47][0-9]{2}([- ]?)[0-9]{6}\3[0-9]{5}|"  # Amex, 4-6-5
        r"6(?:011|5[0-9]{2})([- ]?)[0-9]{4}\4[0-9]{4}\4[0-9]{4})\b",  # Discover
        re.ASCII,
    ),
    SensitiveDataType.IP_ADDRESS: re.compile(
        r"\b(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}"
        r"(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\b",
        re.ASCII,
    ),
    # India-specific PII Patterns
    SensitiveDataType.AADHAAR: re.compile(
        rf"\b[2-9][0-9]{{3}}[{_WS}-]?[0-9]{{4}}[{_WS}-]?[0-9]{{4}}\b",  # 12 digits, 2-9 first
        re.ASCII,
    ),
    SensitiveDataType.PAN: re.compile(
        r"\b[A-Z]{5}[0-9]{4}[A-Z]\b",  # ABCDE1234F format
        re.ASCII,
    ),
    # NPCI UPI handle (PSP/bank) allowlist. Curated to real, widely-used
    # handles; expanded in v0.8.37 to cover WhatsApp Pay, the major private
    # banks, Paytm Payments Bank, Slice and CRED. Each is anchored to a word
    # boundary so longer handles (e.g. @axisbank) win over shorter prefixes.
    SensitiveDataType.UPI_ID: re.compile(
        r"\b[a-zA-Z0-9._-]+@(?:"
        # PhonePe / Google Pay / Paytm / Amazon / wallets
        r"ybl|ibl|axl|apl|paytm|okaxis|okicici|okhdfcbank|oksbi|phonepe|gpay|"
        r"airtel|jio|freecharge|mobikwik|amazonpay|"
        # WhatsApp Pay
        r"waicici|wahdfcbank|waaxis|wasbi|"
        # Axis Bank ecosystem
        r"axisbank|axisb|okbizaxis|naviaxis|"
        # HDFC / ICICI / IDFC / Kotak
        r"hdfcbank|payzapp|icici|pockets|idfcbank|idfcfirst|kotak|kmbl|kmb|"
        # Yes / Federal / IndusInd / RBL / DBS / AU / BoB
        r"yesbank|yapl|yesg|fbl|federal|indus|indusind|rbl|dbs|aubank|barodampay|"
        # Paytm Payments Bank handles
        r"ptsbi|ptaxis|pthdfc|ptyes|"
        # Slice / CRED
        r"superyes|timecosmos|cred|"
        # PSU / generic
        r"sbi|pnb|boi|cnrb|upi"
        r")\b",
        re.IGNORECASE | re.ASCII,
    ),
    SensitiveDataType.IFSC: re.compile(
        r"\b[A-Z]{4}0[A-Z0-9]{6}\b",  # 4 letters + 0 + 6 alphanumeric
        re.ASCII,
    ),
    # V0.8.9 Devanagari (Unicode U+0900–U+097F) personal-name span heuristic.
    # Matches 2+ Devanagari word characters surrounded by word boundaries.
    # The Hindi-noun allowlist further down filters common non-name words
    # (greetings, pronouns, interrogatives) to cut false positives.
    SensitiveDataType.PERSONAL_NAME_DEVANAGARI: re.compile(r"[ऀ-ॿ]{2,}(?:\s+[ऀ-ॿ]{2,})*"),
    # v0.8.46 India mobile. Deliberately REQUIRES an explicit country/trunk
    # prefix (``+91`` / ``91`` / leading ``0``) followed by a 10-digit number
    # starting 6-9. A *bare* 10-digit run is already caught by the (US-shaped)
    # PHONE pattern above.
    #
    # This comment used to end: "so the two never match the same span
    # (offset-based reverse-splice masking cannot corrupt)". The first half was
    # true and the conclusion did not follow from it. Distinct spans still
    # *overlap*: ``+91-9876543210`` is INDIA_MOBILE ``(0, 14)`` and PHONE
    # ``(4, 14)``, and overlap is all the old reverse-splice masker needed to
    # corrupt the text around them. Masking no longer depends on this property
    # either way — see :func:`merge_overlapping_detections`.
    # One separator may split the 10 digits into 5-5 groups (V0.10.36), the common written
    # form; a bare ``98765 43210`` with no prefix stays out, as two 5-digit numbers would.
    SensitiveDataType.INDIA_MOBILE: re.compile(
        rf"(?<!\d)(?:\+?91[{_WS}-]?|0)[6-9]\d{{4}}[{_WS}-]?\d{{5}}(?!\d)", re.ASCII
    ),
    # Secret Patterns
    SensitiveDataType.API_KEY: re.compile(
        r"\b(?:"
        r"sk-[a-zA-Z0-9]{20,}|"  # OpenAI, legacy
        # OpenAI project, service-account and admin keys, the default since 2024. Their
        # bodies hold "_" and "-", which the legacy form cannot match (until 0.10.16 they
        # passed through unmasked).
        r"sk-(?:proj|svcacct|admin)-[a-zA-Z0-9_-]{20,}|"
        # Anthropic. "_" is in the body too: until 0.10.16 the match stopped at the first one
        # and the rest of the key was left in the output.
        r"sk-ant-[a-zA-Z0-9_-]{20,}|"
        r"AIza[0-9A-Za-z_-]{35}|"  # Google
        # GitHub classic tokens (PAT, OAuth, user, server, refresh) and Slack tokens, their
        # prefix in any case and their body at least token-sized: until 0.10.29 only the
        # lowercase prefix and the exact length matched, so "GHO_..." and "XOXB-..." passed
        # (chenhz01/mem0-7283-conformance cases B07, B08).
        r"(?i:gh[pousr]_)[a-zA-Z0-9]{20,}|"
        r"github_pat_[a-zA-Z0-9]{22}_[a-zA-Z0-9]{59}|"  # GitHub fine-grained
        r"(?i:xox[baprs])-[a-zA-Z0-9-]{10,}"  # Slack
        r")\b",
        re.ASCII,
    ),
    # An AWS access key id is 4 prefix letters and 16 more. "AKIA", the common one, is also
    # matched in lowercase (V0.10.29); the other prefixes stay uppercase, where a lowercase
    # match would take ordinary words ("asia...").
    SensitiveDataType.AWS_KEY: re.compile(
        r"\b(?:(?:AKIA|ABIA|ACCA|ASIA)[0-9A-Z]{16}|(?i:akia)[0-9a-zA-Z]{16})\b", re.ASCII
    ),
    # The value (8+ characters) after a secret's label and ``=`` or ``:``. The label may
    # end a longer name (``client_secret``, ``OPENAI_API_KEY``, ``accessToken``) and be
    # followed by its closing quote: until 0.10.36 the quote after a JSON key stopped the
    # match, so ``{"password": "..."}`` and every dict result were returned unmasked. A
    # quoted value is read to its closing quote (spaces and JSON escapes included). An
    # unquoted one (0.10.37) runs to the next whitespace, quotes after its first character
    # included: until then it stopped at the first quote, so ``api_key=sk-abc"def...``
    # masked ``sk-abc`` and returned the rest, and ``password=Sup3r"S3cret...`` masked
    # nothing. A quote followed by whitespace, the end, or ``, ; ) ] } >`` still ends it:
    # that one closes the string the value sits in (``"cmd": "x --password=...",``).
    # Group 1, 2 or 3 is the value; only it is masked, so the label stays.
    SensitiveDataType.PASSWORD: re.compile(
        rf"(?i){_SECRET_LABEL}['\"]?\s*[=:]\s*"
        r"(?:\"((?:[^\"\\\n]|\\.){8,})\"|'((?:[^'\\\n]|\\.){8,})'|['\"]?"
        rf"(?={_UNQUOTED_VALUE_HEAD}{_UNQUOTED_VALUE_CHAR}{{7}})"
        rf"({_UNQUOTED_VALUE_HEAD}{_UNQUOTED_VALUE_CHAR}*)['\"]?)",
    ),
    # The whole PEM block, or the header and the base64 lines after it when the END line is
    # missing (truncated output). Until 0.10.16 only the BEGIN line was matched, so the key
    # material itself was returned unmasked.
    SensitiveDataType.PRIVATE_KEY: re.compile(
        r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----"
        r"(?:[\s\S]*?-----END (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----"
        r"|(?:\s*[A-Za-z0-9+/=]{4,})*)"
    ),
    SensitiveDataType.JWT: re.compile(
        r"\beyJ[A-Za-z0-9_-]*\.eyJ[A-Za-z0-9_-]*\.[A-Za-z0-9_-]*\b", re.ASCII
    ),
    # V0.10.36: an opaque bearer token (RFC 6750 ``b64token``, 16+ characters). Group 1
    # is the token; ``Bearer`` stays. A token the JWT rule matches is left to it.
    SensitiveDataType.BEARER_TOKEN: re.compile(
        r"\b(?i:bearer)\s+"
        r"(?!eyJ[A-Za-z0-9_-]*\.eyJ[A-Za-z0-9_-]*\.[A-Za-z0-9_-]*\b)"
        r"([A-Za-z0-9._~+/-]{16,}=*)",
        re.ASCII,
    ),
    SensitiveDataType.CONNECTION_STRING: re.compile(
        r"(?i)(?:"
        r"mongodb(?:\+srv)?://[^\s]+|"
        r"postgres(?:ql)?://[^\s]+|"
        r"mysql://[^\s]+|"
        r"redis://[^\s]+|"
        r"amqp://[^\s]+|"
        r"Server=[^;]+;.*(?:Password|Pwd)=[^;]+"
        r")"
    ),
}

# Default masking configuration
DEFAULT_MASK_CONFIG: dict[SensitiveDataType, MaskingStrategy] = {
    SensitiveDataType.EMAIL: MaskingStrategy.PARTIAL,
    SensitiveDataType.PHONE: MaskingStrategy.PARTIAL,
    SensitiveDataType.SSN: MaskingStrategy.FULL,
    SensitiveDataType.CREDIT_CARD: MaskingStrategy.PARTIAL,
    SensitiveDataType.IP_ADDRESS: MaskingStrategy.PARTIAL,
    # India-specific PII
    SensitiveDataType.AADHAAR: MaskingStrategy.PARTIAL,  # Show last 4 digits
    SensitiveDataType.PAN: MaskingStrategy.PARTIAL,  # Show first 2 + last 2
    SensitiveDataType.UPI_ID: MaskingStrategy.PARTIAL,  # Show @bank suffix
    SensitiveDataType.IFSC: MaskingStrategy.TYPE_ONLY,  # Bank codes are semi-public
    SensitiveDataType.PERSONAL_NAME_DEVANAGARI: MaskingStrategy.PARTIAL,  # v0.8.9
    SensitiveDataType.INDIA_MOBILE: MaskingStrategy.PARTIAL,  # v0.8.46 — reveal last 3
    # Secrets
    SensitiveDataType.API_KEY: MaskingStrategy.PARTIAL,
    SensitiveDataType.AWS_KEY: MaskingStrategy.PARTIAL,
    SensitiveDataType.PASSWORD: MaskingStrategy.FULL,
    SensitiveDataType.PRIVATE_KEY: MaskingStrategy.FULL,
    SensitiveDataType.JWT: MaskingStrategy.PARTIAL,
    SensitiveDataType.CONNECTION_STRING: MaskingStrategy.FULL,
    SensitiveDataType.ENV_DUMP: MaskingStrategy.FULL,
    SensitiveDataType.BEARER_TOKEN: MaskingStrategy.FULL,
}

#: Types whose pattern captures the value after a label (``password=``, ``Bearer``): the
#: detection's span is the value alone, so masking it never touches the label, even when
#: another detector's match inside the value merges with it.
_LABELLED_TYPES: frozenset[SensitiveDataType] = frozenset(
    {SensitiveDataType.PASSWORD, SensitiveDataType.BEARER_TOKEN}
)


#: Hex characters a HASH tag keeps: 64 bits of the HMAC (V0.10.29; the unkeyed sha256 kept 32).
HASH_TAG_CHARS = 16


def _hmac_tag(value: str, key: bytes) -> str:
    """The HASH strategy's tag for ``value`` under ``key``."""
    digest = hmac.new(key, value.encode("utf-8"), hashlib.sha256).hexdigest()
    return f"[HMAC:{digest[:HASH_TAG_CHARS]}]"


def _mask_value(
    value: str,
    data_type: SensitiveDataType,
    strategy: MaskingStrategy,
    hash_key: bytes | None = None,
) -> str:
    """Apply masking strategy to a sensitive value.

    Args:
        value: The sensitive value to mask.
        data_type: Type of sensitive data.
        strategy: Masking strategy to apply.
        hash_key: The request's key for the HASH strategy; a fresh one when None, so
            the tag cannot be recomputed from a guess.

    Returns:
        Masked value string.
    """
    if strategy == MaskingStrategy.FULL:
        return "[REDACTED]"

    if strategy == MaskingStrategy.TYPE_ONLY:
        return f"[{data_type.value.upper()}]"

    if strategy == MaskingStrategy.HASH:
        # HMAC-SHA256 under a per-request key (V0.10.29). The unkeyed sha256 cut to 8 hex
        # characters it replaced could be reversed by hashing every phone number, Aadhaar
        # or PAN.
        return _hmac_tag(value, hash_key if hash_key is not None else secrets.token_bytes(32))

    # PARTIAL masking - show first and last few characters
    if len(value) <= 8:
        return "*" * len(value)

    if data_type in (SensitiveDataType.EMAIL, SensitiveDataType.UPI_ID):
        # Show first char of local part and keep the domain / @bank suffix
        # (the bank handle is semi-public; the VPA / mailbox local part is the
        # identifying value, so it is masked).
        parts = value.split("@")
        if len(parts) == 2:
            local, domain = parts
            masked_local = local[0] + "***" if len(local) > 1 else "***"
            return f"{masked_local}@{domain}"
        if len(parts) > 2:
            # A chained run (``bob-@list.dan@ex.org``): which part is the domain is unclear,
            # so no part of it is kept.
            return parts[0][:1] + "***@***"

    if data_type == SensitiveDataType.CREDIT_CARD:
        # Show last 4 digits only
        return "**** **** **** " + value[-4:]

    if data_type == SensitiveDataType.AADHAAR:
        # UIDAI masked-Aadhaar standard: reveal only the last 4 digits
        # (the first 8 are never shown). The default first-3 + last-3 fall-
        # through would leak 6 of the 12 digits — too much for an Aadhaar.
        # Operate on the digit characters so separators (spaces / hyphens)
        # don't change the revealed count.
        digits = re.sub(r"\D", "", value)
        if len(digits) >= 4:
            return "*" * (len(digits) - 4) + digits[-4:]

    if data_type == SensitiveDataType.PAN:
        # Reveal first 2 + last 2 (PAN is ABCDE1234F; the 5-letter prefix and
        # the digits are the identifying part, so keep the revealed span minimal).
        return value[:2] + "*" * (len(value) - 4) + value[-2:]

    if data_type == SensitiveDataType.INDIA_MOBILE:
        # Reveal only the last 3 digits of the subscriber number. Operate on the
        # digit characters so the +91/0 prefix and separators don't change the
        # revealed count: +91-XXXXX-<last3>.
        digits = re.sub(r"\D", "", value)
        return f"+91-XXXXX-{digits[-3:]}" if len(digits) >= 3 else f"+91-XXXXX-{digits}"

    if data_type in (SensitiveDataType.API_KEY, SensitiveDataType.AWS_KEY):
        # Show prefix and last 4 chars
        return value[:7] + "..." + value[-4:]

    if data_type == SensitiveDataType.JWT:
        # Show just the header type
        return value[:10] + "...[JWT]"

    # Default partial: show first 3 and last 3
    return value[:3] + "***" + value[-3:]


# --- V0.8.9 Indic PII helpers --------------------------------------------
# The two arrays below are the standard Verhoeff dihedral-group tables.
# Provided in canonical form so the algorithm reads identically to the
# reference; no symmetry shortcuts. Verhoeff is the algorithm UIDAI uses
# to generate Aadhaar's last digit — a checksum gate cuts the regex's
# false-positive rate (any 12-digit number starting 2-9 currently passes
# the bare regex; only ~1 in 10 of those pass Verhoeff).
_VERHOEFF_D: tuple[tuple[int, ...], ...] = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9),
    (1, 2, 3, 4, 0, 6, 7, 8, 9, 5),
    (2, 3, 4, 0, 1, 7, 8, 9, 5, 6),
    (3, 4, 0, 1, 2, 8, 9, 5, 6, 7),
    (4, 0, 1, 2, 3, 9, 5, 6, 7, 8),
    (5, 9, 8, 7, 6, 0, 4, 3, 2, 1),
    (6, 5, 9, 8, 7, 1, 0, 4, 3, 2),
    (7, 6, 5, 9, 8, 2, 1, 0, 4, 3),
    (8, 7, 6, 5, 9, 3, 2, 1, 0, 4),
    (9, 8, 7, 6, 5, 4, 3, 2, 1, 0),
)
_VERHOEFF_P: tuple[tuple[int, ...], ...] = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9),
    (1, 5, 7, 6, 2, 8, 3, 0, 9, 4),
    (5, 8, 0, 3, 7, 9, 6, 1, 4, 2),
    (8, 9, 1, 6, 0, 4, 3, 5, 2, 7),
    (9, 4, 5, 3, 1, 2, 6, 8, 7, 0),
    (4, 2, 8, 6, 5, 7, 3, 9, 0, 1),
    (2, 7, 9, 3, 8, 0, 6, 4, 1, 5),
    (7, 0, 4, 6, 9, 1, 3, 2, 5, 8),
)


def _verhoeff_check(num: str) -> bool:
    """Return True if ``num`` (a digits-only string) passes Verhoeff.

    Reference: Verhoeff, J. (1969) "Error Detecting Decimal Codes".
    Used by UIDAI for Aadhaar's last-digit checksum. The function is
    deliberately tolerant of input length — Aadhaar is 12 digits but
    the algorithm itself works for any length.
    """
    if not num.isdigit():
        return False
    c = 0
    for i, ch in enumerate(reversed(num)):
        c = _VERHOEFF_D[c][_VERHOEFF_P[i % 8][int(ch)]]
    return c == 0


# v0.8.46 — valid PAN holder-type codes (the 4th character of a PAN encodes the
# assessee category). Any other letter in that position is not a real PAN, so
# gating on this set cuts false positives on random ``[A-Z]{5}[0-9]{4}[A-Z]``
# strings. Canonical Income-Tax set: P(individual) C(company) H(HUF) F(firm/LLP)
# A(AOP) T(trust) B(body of individuals) L(local authority) J(artificial
# juridical person) G(government).
_PAN_ENTITY_TYPES: frozenset[str] = frozenset("PCHFATBLJG")


def _pan_entity_char_valid(value: str) -> bool:
    """Return True if the PAN's 4th character is a valid holder-type code."""
    return len(value) >= 4 and value[3] in _PAN_ENTITY_TYPES


# Common high-frequency Devanagari tokens that are NOT personal names.
# This list is intentionally small — it covers the most-likely false
# positives (greetings, pronouns, common interrogatives, basic
# connectives) so the heuristic doesn't mask every line of Hindi prose.
# Production callers who need a proper NER should layer one on top.
_DEVANAGARI_NON_NAME_ALLOWLIST: frozenset[str] = frozenset(
    {
        # Greetings / pleasantries
        "नमस्ते",
        "नमस्कार",
        "धन्यवाद",
        "शुभ",
        "स्वागत",
        # Yes/no
        "हाँ",
        "हां",
        "जी",
        "नहीं",
        # Pronouns
        "मैं",
        "हम",
        "तुम",
        "आप",
        "वह",
        "वे",
        "यह",
        "ये",
        # Interrogatives
        "क्या",
        "कौन",
        "कब",
        "कहाँ",
        "कैसे",
        "क्यों",
        "कितना",
        "कितने",
        # Connectives / particles
        "और",
        "या",
        "लेकिन",
        "किन्तु",
        "परन्तु",
        "अगर",
        "तो",
        "भी",
        "ही",
        # Common verbs / copulas
        "है",
        "हैं",
        "था",
        "थी",
        "थे",
        "होगा",
        "होगी",
        "होंगे",
        # Common nouns
        "नाम",
        "घर",
        "देश",
        "दिन",
        "रात",
        "समय",
        "साल",
        "महीना",
        # Quality adjectives
        "अच्छा",
        "अच्छी",
        "बुरा",
        "बुरी",
        "बड़ा",
        "बड़ी",
        "छोटा",
        "छोटी",
    }
)


def _filter_devanagari_non_names(value: str) -> bool:
    """Return True if a Devanagari match should be KEPT as a name.

    Filters out tokens whose every word is in the common-noun allowlist;
    a multi-word span keeps if even one word is unrecognized (likely a
    proper noun). Single-word matches are kept unless they're in the
    allowlist.
    """
    words = value.split()
    if not words:
        return False
    # Drop if every word is a known non-name token
    return not all(w in _DEVANAGARI_NON_NAME_ALLOWLIST for w in words)


def _normalize_pii_locales(locales: list[str] | None) -> frozenset[str]:
    """Coerce ``pii_locales`` to a normalized frozenset of lowercase codes."""
    if not locales:
        return frozenset()
    return frozenset(loc.strip().lower() for loc in locales if loc)


# India-locale types that ``sanitize_output`` adds to the default PII set
# when ``pii_locales=["in"]`` is supplied. Existing callers who manually
# pass ``types=[...]`` continue to work unchanged.
_INDIA_LOCALE_PII_TYPES: tuple[SensitiveDataType, ...] = (
    SensitiveDataType.AADHAAR,
    SensitiveDataType.PAN,
    SensitiveDataType.UPI_ID,
    SensitiveDataType.IFSC,
    SensitiveDataType.PERSONAL_NAME_DEVANAGARI,
    SensitiveDataType.INDIA_MOBILE,
)


#: A secret-sounding variable or key name: ``*_KEY``, ``*_TOKEN``, ``*_SECRET``, ``*_PAT``,
#: or anything with ``PASSWORD`` in it, in any case.
_SECRET_NAME = re.compile(r"(?i)(?:.*_(?:KEY|TOKEN|SECRET|PAT)|.*PASSWORD.*)")
# An environment line's prefix: ``export``, or ``declare`` / ``typeset`` with a flag set
# holding ``x`` (``-x``, ``-rx``, ``-gx``, ``-r -x``), the form ``declare -x``, ``export -p``
# and ``typeset -x`` print. Until 0.10.37 only ``export`` was read, so a dump in bash's own
# format counted only the entries the PASSWORD label rule happened to mask. ``declare -a``
# or ``-i`` alone declares a shell variable, not an environment entry.
_ENV_PREFIX = (
    r"(?:export|(?:declare|typeset)(?:[ \t]+-[A-Za-z]+)*?[ \t]+-[A-Za-z]*x[A-Za-z]*"
    r"(?:[ \t]+-[A-Za-z]+)*)"
)
_ENV_LINE = re.compile(
    rf"(?m)^[ \t]*(?:{_ENV_PREFIX}[ \t]+)?([A-Za-z_][A-Za-z0-9_]*)[ \t]*=[ \t]*"
    r"(\S[^\r\n]*?)[ \t]*$"
)
_JSON_PAIR = re.compile(r'"([^"\\\r\n]{1,128})"[ \t]*:[ \t]*"((?:[^"\\\r\n]|\\.)*)"')

#: How many secret-named entries make an environment dump (V0.10.29).
ENV_DUMP_MIN_ENTRIES = 3


def _unquoted(content: str, start: int, end: int) -> tuple[int, int]:
    """``(start, end)`` without the quotes around an env value, when it has them."""
    if end - start >= 2 and content[start] in "'\"" and content[end - 1] == content[start]:
        return start + 1, end - 1
    return start, end


def _env_dump_detections(content: str) -> list[dict[str, Any]]:
    """The values of an environment dump's secret-named entries, when it has enough.

    An entry is a ``KEY=VALUE`` line (``export`` allowed) or a JSON ``"KEY": "VALUE"`` pair
    whose key :data:`_SECRET_NAME` matches. With at least :data:`ENV_DUMP_MIN_ENTRIES` of
    them every value is a detection, whatever it looks like: a dumped credential need not
    carry a known prefix (modelcontextprotocol/servers#4882).
    """
    spans: list[tuple[int, int]] = []
    for pattern in (_ENV_LINE, _JSON_PAIR):
        for match in pattern.finditer(content):
            if _SECRET_NAME.fullmatch(match.group(1)) and match.group(2):
                start, end = _unquoted(content, match.start(2), match.end(2))
                if end > start:
                    spans.append((start, end))
    if len(spans) < ENV_DUMP_MIN_ENTRIES:
        return []
    return [
        {
            "type": SensitiveDataType.ENV_DUMP.value,
            "value": content[start:end],
            "start": start,
            "end": end,
            "full_match": content[start:end],
        }
        for start, end in sorted(set(spans))
    ]


# A command-line flag named like a secret (``--token``, ``--api-key``, ``--client-secret``,
# ``-password``), then its value as the next word: after whitespace, or after a list
# separator when the argv is written as a JSON, TOML or Python list
# (``["--token", "..."]``). ``--token=...`` is the PASSWORD pattern's; ``-p`` names no
# secret. A value starting with ``-`` is the next flag, not a value (0.10.37).
_FLAG_SECRET = re.compile(
    rf"(?i)(?<![\w-])-{{1,2}}[a-z0-9_-]*?{_SECRET_LABEL}"
    r"(?:\"[ \t]*,[ \t]*\"(?!-)((?:[^\"\\\n]|\\.){8,})\""
    r"|'[ \t]*,[ \t]*'(?!-)((?:[^'\\\n]|\\.){8,})'"
    r"|[ \t]+\"(?!-)((?:[^\"\\\n]|\\.){8,})\""
    r"|[ \t]+'(?!-)((?:[^'\\\n]|\\.){8,})'"
    rf"|[ \t]+(?!-)(?={_UNQUOTED_VALUE_HEAD}{_UNQUOTED_VALUE_CHAR}{{7}})"
    rf"({_UNQUOTED_VALUE_HEAD}{_UNQUOTED_VALUE_CHAR}*))"
)
# ``Cookie:`` / ``Set-Cookie:`` as a header line, a curl ``-H`` value or a JSON header map
# key (``"cookie": "..."``), up to its first ``name=value`` pair.
_COOKIE_HEADER = re.compile(r"(?i)(?<![\w-])(set-)?cookie['\"]?[ \t]*:[ \t]*\[?[ \t]*['\"]?")
# One ``name=value`` pair; a value may be double-quoted (RFC 6265).
_COOKIE_PAIR = re.compile(r"[ \t]*([^=;,\s'\"]+)=(\"[^\"\r\n]*\"|[^;\r\n'\"]*)")
_COOKIE_NEXT = re.compile(r"[ \t]*;")
# A JSON object with no object inside it: an ``env`` entry (``{"name": ..., "value": ...}``).
_JSON_OBJECT = re.compile(r"\{[^{}]*\}")
# A YAML ``name:`` line and the ``value:`` line right after it, as ``kubectl -o yaml`` prints
# an env entry (``- name: DB_PASSWORD`` then ``  value: ...``).
_YAML_NAME_VALUE = re.compile(
    r"(?im)^([ \t]*)(?:-[ \t]+)?name:[ \t]*(['\"]?)([^'\"\s#]+)\2[ \t]*\r?\n"
    r"\1(?:[ \t]{2})?value:[ \t]*(['\"]?)([^\r\n]*?)\4[ \t]*$"
)


def _secret_named(name: str) -> bool:
    """Whether a variable or key name names a secret (``DB_PASSWORD``, ``api_key``)."""
    return bool(_SECRET_NAME.fullmatch(name) or _SECRET_KEY.search(name))


def _detection(kind: SensitiveDataType, content: str, start: int, end: int) -> dict[str, Any]:
    return {
        "type": kind.value,
        "value": content[start:end],
        "start": start,
        "end": end,
        "full_match": content[start:end],
    }


def _named_value_detections(content: str) -> list[dict[str, Any]]:
    """PASSWORD detections the pattern cannot make (0.10.37): a secret flag's next argv word
    (``--token VALUE``, ``["--token", "VALUE"]``), and the value of a name/value pair whose
    name names a secret (``{"name": "DB_PASSWORD", "value": ...}``, Kubernetes, Docker and
    many tool APIs' env lists, in JSON or as ``kubectl -o yaml`` prints them)."""
    found: list[dict[str, Any]] = []
    for match in _FLAG_SECRET.finditer(content):
        group = match.lastindex or 0
        found.append(_detection(SensitiveDataType.PASSWORD, content, *match.span(group)))
    for obj in _JSON_OBJECT.finditer(content):
        named: str | None = None
        value: tuple[int, int] | None = None
        for pair in _JSON_PAIR.finditer(content, obj.start(), obj.end()):
            key = pair.group(1).lower()
            if key in ("name", "key") and named is None:
                named = pair.group(2)
            elif key == "value" and value is None:
                value = pair.span(2)
        if named is not None and value is not None and value[1] > value[0]:
            if _secret_named(named):
                found.append(_detection(SensitiveDataType.PASSWORD, content, *value))
    for match in _YAML_NAME_VALUE.finditer(content):
        if match.group(5) and _secret_named(match.group(3)):
            found.append(_detection(SensitiveDataType.PASSWORD, content, *match.span(5)))
    return found


def _cookie_detections(content: str) -> list[dict[str, Any]]:
    """BEARER_TOKEN detections for cookie values (0.10.37): every value on a ``Cookie:``
    line, whatever it looks like (a session cookie need not look like a token), and the
    first pair's value on a ``Set-Cookie:`` line, its attributes kept. Names are kept."""
    found: list[dict[str, Any]] = []
    for header in _COOKIE_HEADER.finditer(content):
        position = header.end()
        while True:
            pair = _COOKIE_PAIR.match(content, position)
            if pair is None:
                break
            start, end = pair.span(2)
            if end - start >= 2 and content[start] == '"' and content[end - 1] == '"':
                start, end = start + 1, end - 1
            while end > start and content[end - 1] in " \t":
                end -= 1
            if end > start:
                found.append(_detection(SensitiveDataType.BEARER_TOKEN, content, start, end))
            following = _COOKIE_NEXT.match(content, pair.end())
            if header.group(1) or following is None:
                break  # Set-Cookie: the rest are attributes
            position = following.end()
    return found


#: The fewest characters a known secret value may have (0.10.38): a shorter one would mask
#: ordinary words and numbers wherever they appear.
KNOWN_SECRET_MIN_CHARS = 8

_PERCENT_ESCAPE = re.compile(r"%[0-9A-F]{2}")


class _KnownSecretForms(tuple[str, ...]):
    """Every form of the host's known secret values that is masked, longest first (0.10.38).

    A tuple of the forms (each value as given, URL-encoded with upper- and lower-case
    escapes, and base64 and URL-safe base64 with and without padding; since 0.20.0 also as
    ``repr``, ``ascii``, a JSON string and ``unicode_escape`` show it, and with surrounding
    whitespace stripped when that leaves 8 characters or more), so it can be passed
    on wherever ``known_secrets`` is taken without warning again. ``pattern`` matches any
    of them. Its repr shows how many forms it holds, never one of them.
    """

    pattern: re.Pattern[str] | None

    def __new__(cls, forms: Iterable[str]) -> _KnownSecretForms:
        ordered = sorted(set(forms), key=lambda form: (-len(form), form))
        made = super().__new__(cls, ordered)
        made.pattern = re.compile("|".join(map(re.escape, ordered))) if ordered else None
        return made

    def __repr__(self) -> str:
        return f"<{len(self)} known secret form(s)>"


def _raw_bytes(value: str) -> bytes:
    """``value`` as UTF-8, never raising (0.20.0). An environment value POSIX could not
    decode holds lone surrogates (``surrogateescape``): they turn back into the bytes the
    variable holds. Any other lone surrogate is written as ``surrogatepass`` writes it.
    Until 0.20.0 such a value raised ``UnicodeEncodeError`` from every guarded call."""
    try:
        return value.encode("utf-8", "surrogateescape")
    except UnicodeEncodeError:
        return value.encode("utf-8", "surrogatepass")


def _escaped_forms(value: str, raw: bytes) -> set[str]:
    """``value`` as a ``repr``, ``ascii``, JSON string body or ``unicode_escape`` shows it
    (0.20.0): an audit preview and a log line show a value through ``repr``, which escapes
    a backslash, a newline, a tab, a quote and a non-printable character, so the exact
    value is not in the text they mask. The quotes are left off; ``bytes`` shows it as
    ``repr`` of its UTF-8 bytes."""
    return {
        repr(value)[1:-1],
        ascii(value)[1:-1],
        json.dumps(value)[1:-1],
        json.dumps(value, ensure_ascii=False)[1:-1],
        value.encode("unicode_escape", "backslashreplace").decode("ascii", "backslashreplace"),
        repr(raw)[2:-1],
    }


def _encoded_forms(value: str) -> set[str]:
    raw = _raw_bytes(value)
    forms = {value}
    for encoded in (quote(raw, safe=""), quote_plus(raw, safe="")):
        forms.add(encoded)
        forms.add(_PERCENT_ESCAPE.sub(lambda m: m.group(0).lower(), encoded))
    for b64 in (base64.b64encode(raw), base64.urlsafe_b64encode(raw)):
        text = b64.decode("ascii")
        forms.add(text)
        forms.add(text.rstrip("="))
    forms |= _escaped_forms(value, raw)
    return {form for form in forms if len(form) >= KNOWN_SECRET_MIN_CHARS}


def _known_secret_forms(values: Iterable[str] | None) -> _KnownSecretForms | None:
    """The forms to mask for ``values``, or None when there are none.

    A value shorter than :data:`KNOWN_SECRET_MIN_CHARS` is ignored, with one warning for the
    whole call that counts them and names none. An already prepared set passes as it is.

    Raises:
        TypeError: ``values`` is a single string, or holds something that is not one.
    """
    if values is None:
        return None
    if isinstance(values, _KnownSecretForms):
        return values or None
    if isinstance(values, str | bytes):
        raise TypeError("known_secrets must be an iterable of str values, not one string")
    forms: set[str] = set()
    short = 0
    for value in values:
        if not isinstance(value, str):
            raise TypeError(f"known_secrets values must be str; got {type(value).__name__}")
        if len(value) < KNOWN_SECRET_MIN_CHARS:
            short += 1
            continue
        forms |= _encoded_forms(value)
        # 0.20.0: a value read from a file (a mounted secret, ``$(cat token)``) usually
        # ends in a newline the secret itself does not have; mask the bare value too.
        bare = value.strip()
        if bare != value and len(bare) >= KNOWN_SECRET_MIN_CHARS:
            forms |= _encoded_forms(bare)
    if short:
        warnings.warn(
            f"known_secrets: {short} value(s) shorter than {KNOWN_SECRET_MIN_CHARS} "
            "characters were ignored",
            UserWarning,
            stacklevel=3,
        )
    return _KnownSecretForms(forms) if forms else None


def _config_known_secrets(config: Any) -> _KnownSecretForms | None:
    """The known secret forms an ``AirlockConfig`` asks for on this call (0.10.38), or None.

    Its ``known_secrets`` plus the current value of each ``known_secret_env`` variable that
    is set, prepared once, so a value too short to mask warns once per call however many
    strings the result holds. None when ``mask_secrets`` is off. Never logged.
    """
    if not getattr(config, "mask_secrets", True):
        return None
    values = _config_known_secret_values(config)
    return _known_secret_forms(values) if values else None


def _config_known_secret_values(config: Any) -> list[str]:
    """An ``AirlockConfig``'s ``known_secrets`` plus the current value of each
    ``known_secret_env`` variable that is set, as given. Never logged."""
    values = list(getattr(config, "known_secrets", ()) or ())
    for name in getattr(config, "known_secret_env", ()) or ():
        value = os.environ.get(name)
        if value:
            values.append(value)
    return values


def _known_secret_detections(content: str, forms: _KnownSecretForms) -> list[dict[str, Any]]:
    """PASSWORD detections for each place a known secret form appears (0.10.38). They carry
    the type and span and ``known_secret``, never the value."""
    if forms.pattern is None:
        return []
    return [
        {
            "type": SensitiveDataType.PASSWORD.value,
            "start": match.start(),
            "end": match.end(),
            "known_secret": True,  # nosec B105 - a flag on the detection, not a password
        }
        for match in forms.pattern.finditer(content)
    ]


def detect_sensitive_data(
    content: str,
    types: list[SensitiveDataType] | None = None,
    pii_locales: list[str] | None = None,
    *,
    known_secrets: Iterable[str] | None = None,
) -> list[dict[str, Any]]:
    """Detect sensitive data in content.

    Args:
        content: Text content to scan.
        types: Types of sensitive data to detect. If None, detect all.
        pii_locales: V0.8.9 opt-in locale tags. When ``"in"`` is included,
            Aadhaar matches are filtered through a Verhoeff checksum
            (cuts false positives) and Devanagari name matches are
            filtered against the common-noun allowlist. Locale-gating is
            additive and does NOT change behavior for callers that pass
            ``types`` explicitly without the locale flag.
        known_secrets: 0.10.38. Values the host already holds (an environment variable it
            handed a tool, a vault read), found wherever they appear exactly, URL-encoded
            or base64-encoded, whatever ``types`` says. Each is a ``password`` detection
            with ``known_secret: True`` and no ``value`` or ``full_match``. Values shorter
            than :data:`KNOWN_SECRET_MIN_CHARS` are ignored with one warning.

    Returns:
        List of detection dictionaries with type, value, and position.

    Raises:
        TypeError: ``known_secrets`` is one string, or holds something that is not one.
    """
    forms = _known_secret_forms(known_secrets)
    types = types or list(SensitiveDataType)
    locales = _normalize_pii_locales(pii_locales)
    indic_gate = "in" in locales
    detections: list[dict[str, Any]] = []

    for data_type in types:
        if data_type is SensitiveDataType.ENV_DUMP:
            detections.extend(_env_dump_detections(content))
            continue
        if data_type is SensitiveDataType.PASSWORD:
            detections.extend(_named_value_detections(content))
        elif data_type is SensitiveDataType.BEARER_TOKEN:
            detections.extend(_cookie_detections(content))
        pattern = PATTERNS.get(data_type)
        if not pattern:  # pragma: no cover - all types have patterns
            continue

        for match in pattern.finditer(content):
            # A labelled type's value is the group that matched (one of several
            # alternatives); its span alone is masked, so the label stays.
            group = match.lastindex if data_type in _LABELLED_TYPES and match.lastindex else 0
            value = match.group(group)

            # V0.8.9: Aadhaar Verhoeff gate (opt-in). When the caller
            # signals India locale, drop matches that don't pass
            # the UIDAI Verhoeff checksum.
            if indic_gate and data_type == SensitiveDataType.AADHAAR:
                digits_only = re.sub(r"[\s-]", "", value)
                if not _verhoeff_check(digits_only):
                    continue

            # v0.8.46: PAN entity-char gate (opt-in). When the caller signals
            # India locale, drop PAN-shaped matches whose 4th character is not a
            # valid holder-type code (cuts false positives on random
            # [A-Z]{5}[0-9]{4}[A-Z] strings).
            if (
                indic_gate
                and data_type == SensitiveDataType.PAN
                and not _pan_entity_char_valid(value)
            ):
                continue

            # V0.8.9: Devanagari name allowlist (opt-in). Drop matches
            # that are entirely common Hindi non-name tokens.
            if (
                indic_gate
                and data_type == SensitiveDataType.PERSONAL_NAME_DEVANAGARI
                and not _filter_devanagari_non_names(value)
            ):
                continue

            detections.append(
                {
                    "type": data_type.value,
                    "value": value,
                    "start": match.start(group),
                    "end": match.end(group),
                    "full_match": match.group(0),
                }
            )

    if forms is not None:
        detections.extend(_known_secret_detections(content, forms))

    # Sort by position
    detections.sort(key=lambda d: d["start"])
    return detections


#: Declaration order of :class:`SensitiveDataType`, used only to break a tie
#: deterministically. It is not a specificity ranking and must not be read as one.
_TYPE_ORDER: dict[str, int] = {t.value: i for i, t in enumerate(SensitiveDataType)}


#: How much plaintext a strategy leaves behind, least protective first. A cluster
#: of overlapping detections is masked with the most protective strategy any of
#: its members asked for, so merging two spans can never reveal more than the
#: stricter of them would have on its own.
_STRATEGY_RANK: dict[MaskingStrategy, int] = {
    MaskingStrategy.PARTIAL: 0,
    MaskingStrategy.TYPE_ONLY: 1,
    MaskingStrategy.HASH: 2,
    MaskingStrategy.FULL: 3,
}


def merge_overlapping_detections(
    content: str,
    detections: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Merge each cluster of overlapping detections into one span covering their union.

    Patterns are matched independently per entity type, so the same characters
    are routinely claimed twice. ``+91-9876543210`` is both an ``india_mobile``
    span at ``(0, 14)`` and a ``phone`` span at ``(4, 14)``. Masking both is not
    merely redundant, it is incorrect: the second replacement indexes into a
    string the first one already resized.

    **The union, not the longest member.** Keeping only the longest span is safe
    when one span contains the other, which is the common case, but real inputs
    also produce *partial* overlaps. ``123-45-6789 4111-1111-1111-1111`` yields
    ``ssn`` at ``(0, 11)`` and ``aadhaar`` at ``(7, 21)``; neither contains the
    other. Keeping the longer one masks ``(7, 21)`` and leaves ``123-45-``
    standing, which converts a formatting bug into an unmasked SSN prefix.
    Covering the union cannot do that, and it makes the chain case safe too: if
    ``A`` overlaps ``B`` and ``B`` overlaps ``C``, all three collapse into one
    fully masked region rather than leaving the ends of ``A`` and ``C`` exposed.

    Args:
        content: The original text the offsets refer to.
        detections: Detections as returned by :func:`detect_sensitive_data`.

    Returns:
        A new list sorted by ``start``, one entry per overlapping cluster. A
        merged entry reports the longest member's ``type``, carries ``value``
        re-sliced to the union, and lists every contributing type in
        ``members``. Where a cluster merged more than one detection it also
        carries ``absorbed``, so a match that was folded in is still visible to
        an audit reader instead of vanishing from the record.
    """
    if not detections:
        return []

    clusters: list[list[dict[str, Any]]] = []
    for detection in sorted(detections, key=lambda d: (d["start"], d["end"])):
        if clusters and detection["start"] < max(m["end"] for m in clusters[-1]):
            clusters[-1].append(detection)
        else:
            clusters.append([detection])

    merged: list[dict[str, Any]] = []
    for cluster in clusters:
        # The longest member names the cluster; ties fall back to the type's
        # declaration order purely so the choice is stable. There is no
        # confidence score on a detection to break it on.
        primary = min(
            cluster,
            key=lambda d: (
                -(d["end"] - d["start"]),
                d["start"],
                _TYPE_ORDER.get(d["type"], len(_TYPE_ORDER)),
            ),
        )
        if len(cluster) == 1:
            merged.append(primary)
            continue

        start = min(m["start"] for m in cluster)
        end = max(m["end"] for m in cluster)
        entry = dict(primary)
        entry["start"] = start
        entry["end"] = end
        if any(m.get("known_secret") for m in cluster):
            # 0.10.38: a cluster holding a known secret carries no text at all.
            entry.pop("value", None)
            entry.pop("full_match", None)
            entry["known_secret"] = True
        else:
            entry["value"] = content[start:end]
            entry["full_match"] = content[start:end]
        entry["members"] = sorted({m["type"] for m in cluster})
        entry["absorbed"] = sorted({m["type"] for m in cluster if m["type"] != primary["type"]})
        merged.append(entry)

    merged.sort(key=lambda d: d["start"])
    return merged


def _cluster_strategy(
    detection: dict[str, Any],
    mask_config: dict[SensitiveDataType, MaskingStrategy],
) -> MaskingStrategy:
    """The most protective strategy any member of a merged cluster asked for."""
    members = detection.get("members")
    if not members:
        return mask_config.get(SensitiveDataType(detection["type"]), MaskingStrategy.FULL)
    strategies = []
    for name in members:
        try:
            strategies.append(mask_config.get(SensitiveDataType(name), MaskingStrategy.FULL))
        except ValueError:  # a workspace custom pattern, not a built-in type
            strategies.append(MaskingStrategy.FULL)
    return max(strategies, key=lambda s: _STRATEGY_RANK.get(s, len(_STRATEGY_RANK)))


def _render_masked(
    content: str,
    spans: list[tuple[int, int, str]],
) -> str:
    """Rebuild ``content`` with ``spans`` replaced, in one left-to-right pass.

    The replaced-in-place version of this walked the detections in reverse and
    did ``result[:start] + masked + result[end:]`` against a string it had
    already modified. Reverse order keeps *earlier* offsets valid, but both
    offsets of the span being applied are read against the mutated string, so
    any length change from a previous replacement shifted ``end`` and the slice
    ate or duplicated neighbouring characters.

    Appending to an accumulator removes the class rather than the symptom:
    every offset is read against the original ``content``, which is never
    modified.

    Args:
        content: The original, unmodified text.
        spans: ``(start, end, replacement)`` tuples. Must not overlap; run
            :func:`merge_overlapping_detections` first.

    Returns:
        The rebuilt string.
    """
    out: list[str] = []
    cursor = 0
    for start, end, replacement in sorted(spans, key=lambda s: s[0]):
        out.append(content[cursor:start])
        out.append(replacement)
        cursor = end
    out.append(content[cursor:])
    return "".join(out)


def mask_sensitive_data(
    content: str,
    types: list[SensitiveDataType] | None = None,
    mask_config: dict[SensitiveDataType, MaskingStrategy] | None = None,
    pii_locales: list[str] | None = None,
    *,
    hash_key: bytes | None = None,
    reverse_map: dict[str, str] | None = None,
    known_secrets: Iterable[str] | None = None,
) -> tuple[str, list[dict[str, Any]]]:
    """Mask sensitive data in content.

    Args:
        content: Text content to sanitize.
        types: Types of sensitive data to mask. If None, mask all.
        mask_config: Masking strategy per type. Uses defaults if not provided.
        pii_locales: V0.8.9 opt-in locale tags (forwarded to
            :func:`detect_sensitive_data`). When ``"in"`` is present,
            Aadhaar matches are Verhoeff-validated and Devanagari name
            matches are filtered through the common-noun allowlist.
        hash_key: The request's key for the HASH strategy, so one value has one tag
            for the whole request; one key is made for this call when None.
        reverse_map: When given, each HASH tag is recorded in it against the value it
            stands for. It is for the host, which can join tags back to values; never
            pass it, or anything built from it, to the model. A known secret's tag is
            never recorded: the host already holds the value.
        known_secrets: 0.10.38, as for :func:`detect_sensitive_data`.

    Returns:
        Tuple of (masked_content, list of detections).
    """
    mask_config = mask_config or DEFAULT_MASK_CONFIG
    detections = detect_sensitive_data(
        content, types, pii_locales=pii_locales, known_secrets=known_secrets
    )

    if not detections:
        return content, []

    # One detection per overlapping region, then a single left-to-right rebuild.
    # Both steps are required: resolving overlaps without the accumulator still
    # leaves correct-but-fragile index arithmetic, and the accumulator without
    # overlap resolution cannot represent two spans claiming the same characters.
    detections = merge_overlapping_detections(content, detections)

    key = hash_key if hash_key is not None else secrets.token_bytes(32)
    spans: list[tuple[int, int, str]] = []
    for detection in detections:
        data_type = SensitiveDataType(detection["type"])
        strategy = _cluster_strategy(detection, mask_config)

        # A labelled type's span is its value alone (``_LABELLED_TYPES``), so every
        # detection is masked the same way and the label is never in the span.
        value = content[detection["start"] : detection["end"]]
        masked_value = _mask_value(value, data_type, strategy, key)
        replacement = masked_value
        detection["masked_as"] = replacement
        known = bool(detection.get("known_secret"))
        if reverse_map is not None and strategy == MaskingStrategy.HASH and not known:
            reverse_map[masked_value] = value

        spans.append((detection["start"], detection["end"], replacement))

    return _render_masked(content, spans), detections


def truncate_output(
    content: str,
    max_chars: int = 20000,
    add_summary: bool = True,
) -> tuple[str, bool]:
    """Truncate content if it exceeds maximum length.

    Args:
        content: Content to potentially truncate.
        max_chars: Maximum character length.
        add_summary: If True, add truncation notice.

    Returns:
        Tuple of (content, was_truncated).
    """
    if len(content) <= max_chars:
        return content, False

    # Reserve space for truncation notice
    notice = f"\n\n[OUTPUT TRUNCATED: Showing {max_chars:,} of {len(content):,} characters]"
    truncate_at = max_chars - len(notice) if add_summary else max_chars

    # Try to truncate at a natural boundary
    truncated = content[:truncate_at]

    # Find last newline for cleaner truncation
    last_newline = truncated.rfind("\n")
    if last_newline > truncate_at * 0.8:  # Only use if reasonably close
        truncated = truncated[:last_newline]

    if add_summary:
        truncated += notice

    logger.info(
        "output_truncated",
        original_length=len(content),
        truncated_length=len(truncated),
    )

    return truncated, True


def _types_to_mask(
    mask_pii: bool, mask_secrets: bool, pii_locales: list[str] | None
) -> list[SensitiveDataType]:
    """The detectors :func:`sanitize_output` runs for these options."""
    types_to_mask: list[SensitiveDataType] = []

    if mask_pii:
        types_to_mask.extend(
            [
                SensitiveDataType.EMAIL,
                SensitiveDataType.PHONE,
                SensitiveDataType.SSN,
                SensitiveDataType.CREDIT_CARD,
                SensitiveDataType.IP_ADDRESS,
            ]
        )
        # V0.8.9: India locale opt-in. ``pii_locales=["in"]`` extends
        # the default PII set with Aadhaar / PAN / UPI / IFSC and the
        # new Devanagari name detector. Aadhaar matches are then
        # Verhoeff-gated inside ``detect_sensitive_data``.
        if "in" in _normalize_pii_locales(pii_locales):
            types_to_mask.extend(_INDIA_LOCALE_PII_TYPES)

    if mask_secrets:
        types_to_mask.extend(
            [
                SensitiveDataType.API_KEY,
                SensitiveDataType.PASSWORD,
                SensitiveDataType.AWS_KEY,
                SensitiveDataType.PRIVATE_KEY,
                SensitiveDataType.JWT,
                SensitiveDataType.CONNECTION_STRING,
                SensitiveDataType.ENV_DUMP,
                SensitiveDataType.BEARER_TOKEN,
            ]
        )
    return types_to_mask


def _count_detections(text: str, options: dict[str, Any]) -> int:
    """How many values :func:`sanitize_output` would mask in ``text``, masking nothing.

    ``options`` are :func:`sanitize_output`'s keyword arguments; ``mask_config`` among
    them does not change what is found, only how it would be masked.
    """
    pii_locales = options.get("pii_locales")
    mask_secrets = bool(options.get("mask_secrets", True))
    types = _types_to_mask(bool(options.get("mask_pii", True)), mask_secrets, pii_locales)
    if not types or not text:
        return 0
    known = options.get("known_secrets") if mask_secrets else None
    detections = detect_sensitive_data(text, types, pii_locales=pii_locales, known_secrets=known)
    if not detections:
        return 0
    return len(merge_overlapping_detections(text, detections))


def sanitize_output(
    content: Any,
    mask_pii: bool = True,
    mask_secrets: bool = True,
    max_chars: int | None = None,
    mask_config: dict[SensitiveDataType, MaskingStrategy] | None = None,
    pii_locales: list[str] | None = None,
    *,
    strip_hidden_html: bool = False,
    hash_key: bytes | None = None,
    reverse_map: dict[str, str] | None = None,
    known_secrets: Iterable[str] | None = None,
) -> SanitizationResult:
    """Sanitize output content.

    Converts content to string, masks sensitive data, and truncates if needed.

    Args:
        content: Content to sanitize (will be converted to string).
        mask_pii: If True, mask PII (email, phone, SSN, etc.).
        mask_secrets: If True, mask secrets (API keys, passwords, etc.).
        max_chars: Maximum output length. None for no limit.
        mask_config: Custom masking strategies per type.
        pii_locales: V0.8.9 opt-in locale tags. When ``"in"`` is present
            and ``mask_pii=True``, Aadhaar / PAN / UPI / IFSC / Devanagari
            name detection is added to the default PII set. The Aadhaar
            regex is gated with a Verhoeff checksum (cuts false positives
            on random 12-digit numbers) and Devanagari matches are
            filtered against a small common-noun allowlist. Existing
            callers that did not pass this argument get exactly the
            previous behavior — defaults are unchanged.
        strip_hidden_html: V0.10.29. Remove the HTML elements a person cannot see
            (:func:`agent_airlock.hidden_html.strip_hidden_html`) before masking, so
            instructions hidden in a page do not reach the model.
        hash_key: V0.10.29. The request's key for the HASH strategy
            (:func:`mask_sensitive_data`).
        reverse_map: V0.10.29. Filled with each HASH tag and the value it stands for,
            for the host only (:func:`mask_sensitive_data`).
        known_secrets: 0.10.38. Values the host already holds, masked with the PASSWORD
            strategy wherever they appear exactly, URL-encoded or base64-encoded, whatever
            they look like; applied with ``mask_secrets``. Each detection carries the type
            and span, never the value, and nothing logs one. Values shorter than
            :data:`KNOWN_SECRET_MIN_CHARS` are ignored with one warning per call.

    Returns:
        SanitizationResult with sanitized content and metadata.

    Raises:
        TypeError: ``known_secrets`` is one string, or holds something that is not one.
    """
    forms = _known_secret_forms(known_secrets) if mask_secrets else None
    # Convert to string
    if isinstance(content, str):
        text = content
    elif isinstance(content, dict | list):
        try:
            text = json.dumps(content, indent=2, default=str)
        except (TypeError, ValueError):
            text = str(content)
    else:
        text = str(content)
    if strip_hidden_html and "<" in text:
        from .hidden_html import strip_hidden_html as _strip

        text = _strip(text)

    original_length = len(text)
    detections: list[dict[str, Any]] = []

    # Determine which types to mask
    types_to_mask = _types_to_mask(mask_pii, mask_secrets, pii_locales)

    # Mask sensitive data
    if types_to_mask:
        text, detections = mask_sensitive_data(
            text,
            types_to_mask,
            mask_config,
            pii_locales=pii_locales,
            hash_key=hash_key,
            reverse_map=reverse_map,
            known_secrets=forms,
        )

        if detections:
            logger.info(
                "sensitive_data_masked",
                detection_count=len(detections),
                types=[d["type"] for d in detections],
            )

    # Truncate if needed
    was_truncated = False
    if max_chars is not None and len(text) > max_chars:
        text, was_truncated = truncate_output(text, max_chars)

    return SanitizationResult(
        original_length=original_length,
        sanitized_length=len(text),
        content=text,
        was_truncated=was_truncated,
        detections=detections,
        detection_count=len(detections),
    )


@dataclass
class SanitizationConfig:
    """Configuration for output sanitization.

    Attributes:
        enabled: If False, skip all sanitization.
        mask_pii: Mask personally identifiable information.
        mask_secrets: Mask API keys, passwords, etc.
        max_output_chars: Maximum output length in characters.
        mask_strategies: Custom masking strategies per data type.
        pii_types: Specific PII types to mask (None = all).
        secret_types: Specific secret types to mask (None = all).
    """

    enabled: bool = True
    mask_pii: bool = True
    mask_secrets: bool = True
    max_output_chars: int | None = 20000
    mask_strategies: dict[SensitiveDataType, MaskingStrategy] = field(
        default_factory=lambda: dict(DEFAULT_MASK_CONFIG)
    )
    pii_types: list[SensitiveDataType] | None = None
    secret_types: list[SensitiveDataType] | None = None


@dataclass
class WorkspacePIIConfig:
    """Workspace-specific PII handling configuration.

    Allows different workspaces/tenants to have customized PII masking rules.

    Attributes:
        workspace_id: Identifier for this workspace configuration.
        mask_email_domains: Only mask emails from these domains. Empty list = mask all.
        allow_email_domains: Never mask emails from these domains.
        mask_phone_prefixes: Only mask phones with these prefixes. Empty list = mask all.
        allow_phone_prefixes: Never mask phones with these prefixes.
        custom_patterns: Workspace-specific regex patterns to detect and mask.
            Keys are pattern names, values are regex patterns.
        custom_strategies: Masking strategies for custom patterns.
        disabled_types: Sensitive data types to NOT mask for this workspace.
        enabled_types: If set, ONLY mask these types (overrides disabled_types).

    Example:
        config = WorkspacePIIConfig(
            workspace_id="enterprise-123",
            mask_email_domains=["competitor.com"],  # Only mask competitor emails
            allow_email_domains=["company.com"],  # Never mask internal emails
            custom_patterns={
                "employee_id": r"EMP-\\d{6}",  # Custom employee ID format
            },
        )
    """

    workspace_id: str
    mask_email_domains: list[str] = field(default_factory=list)
    allow_email_domains: list[str] = field(default_factory=list)
    mask_phone_prefixes: list[str] = field(default_factory=list)
    allow_phone_prefixes: list[str] = field(default_factory=list)
    custom_patterns: dict[str, str] = field(default_factory=dict)
    custom_strategies: dict[str, MaskingStrategy] = field(default_factory=dict)
    disabled_types: list[SensitiveDataType] = field(default_factory=list)
    enabled_types: list[SensitiveDataType] | None = None

    def should_mask_email(self, email: str) -> bool:
        """Determine if an email should be masked based on workspace rules.

        Args:
            email: The email address to check.

        Returns:
            True if the email should be masked, False otherwise.
        """
        domain = email.split("@")[-1].lower() if "@" in email else ""

        # Never mask allowed domains
        if any(domain.endswith(allowed.lower()) for allowed in self.allow_email_domains):
            return False

        # If mask_email_domains is set, only mask those domains
        if self.mask_email_domains:
            return any(domain.endswith(masked.lower()) for masked in self.mask_email_domains)

        # Default: mask all emails
        return True

    def should_mask_phone(self, phone: str) -> bool:
        """Determine if a phone number should be masked based on workspace rules.

        Args:
            phone: The phone number to check.

        Returns:
            True if the phone should be masked, False otherwise.
        """
        # Normalize phone for prefix checking
        normalized = re.sub(r"[^\d+]", "", phone)

        # Never mask allowed prefixes
        if any(normalized.startswith(allowed) for allowed in self.allow_phone_prefixes):
            return False

        # If mask_phone_prefixes is set, only mask those prefixes
        if self.mask_phone_prefixes:
            return any(normalized.startswith(prefix) for prefix in self.mask_phone_prefixes)

        # Default: mask all phones
        return True

    def get_active_types(self) -> list[SensitiveDataType]:
        """Get the list of sensitive data types that should be checked.

        Returns:
            List of SensitiveDataType that should be active for this workspace.
        """
        if self.enabled_types is not None:
            return self.enabled_types

        return [t for t in SensitiveDataType if t not in self.disabled_types]

    def get_custom_compiled_patterns(self) -> dict[str, re.Pattern[str]]:
        """Get compiled regex patterns for custom patterns.

        Returns:
            Dict mapping pattern name to compiled regex.
        """
        compiled: dict[str, re.Pattern[str]] = {}
        for name, pattern in self.custom_patterns.items():
            try:
                compiled[name] = re.compile(pattern)
            except re.error as e:
                logger.warning(
                    "invalid_custom_pattern",
                    workspace_id=self.workspace_id,
                    pattern_name=name,
                    error=str(e),
                )
        return compiled


#: Containers :func:`sanitize_structured` walks into; anything else is a leaf.
_WALKED_CONTAINERS = (dict, list, tuple, set, frozenset)

#: Joins the text of the leaves of one type so that one scan reads them all. No detector
#: matches across a NUL between two line breaks, so no detection spans two leaves.
_LEAF_SEPARATOR = "\n\x00\n"

#: Strings up to this long are masked once per walk and the outcome reused: the keys of
#: a list of records, and their repeated values, are the same few strings.
_CACHED_TEXT_CHARS = 256

#: The fewest digits a detector matches with nothing around them: a US social security
#: number's nine. The text of an integer with fewer digits matches no detector.
_FEWEST_DIGITS_MATCHED = 9

#: The smallest integer with :data:`_FEWEST_DIGITS_MATCHED` digits.
_SMALLEST_MATCHABLE_INT: int = 10 ** (_FEWEST_DIGITS_MATCHED - 1)

#: Leaf types whose text no detector reads (:func:`_may_hold_detection`), by exact type.
_UNREAD_LEAF_TYPES = frozenset({bool, complex, type(None)})

#: The most of one leaf's text the walk reads for its report: the start of a large
#: ``bytes`` value (an image, a PDF) is read, not all of it.
_LEAF_SCAN_CHARS = 100_000


def _may_hold_detection(leaf: Any) -> bool:
    """Whether the text of a leaf the walk cannot rebuild could hold a detection.

    ``None`` and booleans are fixed words, and a complex number is never a stored
    identifier. A number shorter than :data:`_FEWEST_DIGITS_MATCHED` digits matches no
    detector, and neither does a float with a fractional part (a measurement, a
    timestamp). An integral float of nine digits or more is read: a float holds every
    integer up to 2**53 exactly, a 16-digit card number in a float64 column included.
    Until 0.10.28 every number was turned into text and scanned: 200,000 of them made
    the walk ten times slower.
    """
    if leaf is None or isinstance(leaf, bool | complex):
        return False
    if isinstance(leaf, float):  # the float's own methods, whatever a subclass overrides
        return float.is_integer(leaf) and float.__abs__(leaf) >= _SMALLEST_MATCHABLE_INT
    if isinstance(leaf, int):
        magnitude: int = int.__abs__(leaf)
        return magnitude >= _SMALLEST_MATCHABLE_INT
    return True


def _leaf_text(leaf: Any) -> str:
    """The text a leaf is scanned as, cut to :data:`_LEAF_SCAN_CHARS`.

    Bytes are decoded, not written out as their ``repr``: until 0.10.28 a 5 MB image in a
    returned dict was escaped into some 20 MB of text and scanned whole (2.4 seconds).
    """
    if isinstance(leaf, bytes | bytearray | memoryview):
        return bytes(leaf[:_LEAF_SCAN_CHARS]).decode("utf-8", "replace")
    return str(leaf)[:_LEAF_SCAN_CHARS]


@dataclass(frozen=True)
class StructuredSanitization:
    """What :func:`sanitize_structured_report` did to a structure.

    Attributes:
        value: The structure with every string in it masked, dictionary keys included.
            The structure itself when nothing was masked.
        masked_count: How many sensitive values were masked.
        unmasked: Values found in leaves the walk cannot rebuild (bytes, models,
            dataclasses, deques...), by the leaf's type name. Those leaves are returned
            as they are, so their values were *not* masked.
        unreadable: Leaves whose text could not be read (their ``str()`` raised), by type
            name: returned as they are and not checked. Until 0.10.28 the exception
            escaped the walk.
    """

    value: Any
    masked_count: int
    unmasked: dict[str, int] = field(default_factory=dict)
    unreadable: dict[str, int] = field(default_factory=dict)


def sanitize_structured(
    value: Any,
    *,
    mask_pii: bool = True,
    mask_secrets: bool = True,
    mask_config: dict[SensitiveDataType, MaskingStrategy] | None = None,
    pii_locales: list[str] | None = None,
    strip_hidden_html: bool = False,
    hash_key: bytes | None = None,
    known_secrets: Iterable[str] | None = None,
) -> tuple[Any, int]:
    """Mask sensitive data in every string inside a dict, list, tuple or set.

    :func:`sanitize_output` turns a container into JSON text: the right input for
    detection and length accounting, but not something a tool can hand back, because its
    caller needs the same type. This walks the structure instead, masks each string with
    the same detectors (dictionary keys included), and rebuilds only the containers that
    changed, so a tool returning ``{"content": [{"type": "text", "text": ...}]}`` still
    returns that shape. A container referenced twice is masked at both references, and
    a cycle is rebuilt with the masked copy at its back-reference.

    A leaf the walk cannot rebuild (bytes, a model, a dataclass, a deque...) is returned
    as it is; what was found in it is logged as not masked.
    :func:`sanitize_structured_report` returns that count as well.

    Args:
        value: A string, a container of them, or any other leaf.
        mask_pii: As for :func:`sanitize_output`.
        mask_secrets: As for :func:`sanitize_output`.
        mask_config: As for :func:`sanitize_output`.
        pii_locales: As for :func:`sanitize_output`.
        strip_hidden_html: As for :func:`sanitize_output`, for each string (V0.10.29).
        hash_key: As for :func:`sanitize_output`. One key covers the whole structure, so
            a value repeated in two leaves gets one HASH tag.
        known_secrets: As for :func:`sanitize_output` (0.10.38), with one warning for the
            whole structure.

    Returns:
        ``(sanitized, detection_count)``. ``value`` itself comes back when nothing was
        masked, so an untouched result keeps its identity.
    """
    report = sanitize_structured_report(
        value,
        mask_pii=mask_pii,
        mask_secrets=mask_secrets,
        mask_config=mask_config,
        pii_locales=pii_locales,
        strip_hidden_html=strip_hidden_html,
        hash_key=hash_key,
        known_secrets=known_secrets,
    )
    if report.unmasked:
        logger.warning("structured_sensitive_data_unmasked", detections=report.unmasked)
    if report.unreadable:
        logger.warning("structured_values_unreadable", values=report.unreadable)
    return report.value, report.masked_count


def sanitize_structured_report(
    value: Any,
    *,
    mask_pii: bool = True,
    mask_secrets: bool = True,
    mask_config: dict[SensitiveDataType, MaskingStrategy] | None = None,
    pii_locales: list[str] | None = None,
    strip_hidden_html: bool = False,
    hash_key: bytes | None = None,
    known_secrets: Iterable[str] | None = None,
) -> StructuredSanitization:
    """:func:`sanitize_structured`, also reporting what it found and could not mask.

    Until 0.10.28 the walk left dictionary keys alone and skipped every leaf that was
    not a string, without a word: a key holding an email, or a ``bytes`` value holding
    a key, was returned raw while a top-level object of the same kind was at least
    reported as not masked. A container referenced a second time was returned raw at
    that reference. Keys are now masked; when two masked keys come out the same, the
    later ones get a `` (2)``, `` (3)``... suffix, in insertion order, and no value is
    dropped. Leaves are scanned and reported in ``unmasked``.

    Args:
        value: A string, a container of them, or any other leaf.
        mask_pii: As for :func:`sanitize_output`.
        mask_secrets: As for :func:`sanitize_output`.
        mask_config: As for :func:`sanitize_output`.
        pii_locales: As for :func:`sanitize_output`.
        strip_hidden_html: As for :func:`sanitize_output`, for each string (V0.10.29).
        hash_key: As for :func:`sanitize_output`; one is made for the whole structure
            when None, so a value repeated in two leaves gets one HASH tag.
        known_secrets: As for :func:`sanitize_output` (0.10.38); prepared once, so a short
            value warns once for the whole structure.

    Returns:
        The masked structure, the number of values masked, and the values found in
        leaves that could not be rebuilt, by type name.
    """
    options: dict[str, Any] = {
        "mask_pii": mask_pii,
        "mask_secrets": mask_secrets,
        "mask_config": mask_config,
        "pii_locales": pii_locales,
        "strip_hidden_html": strip_hidden_html,
        "hash_key": hash_key if hash_key is not None else secrets.token_bytes(32),
        "known_secrets": _known_secret_forms(known_secrets) if mask_secrets else None,
    }
    walker = _StructureMasker(options)
    masked, count = walker.walk(value)
    if walker.cyclic and count:
        masked, count = walker.rebuild_cyclic(value)
    return StructuredSanitization(masked, count, walker.unmasked(), walker.unreadable())


class _StructureMasker:
    """One walk of :func:`sanitize_structured_report` over a structure."""

    def __init__(self, options: dict[str, Any]) -> None:
        self._options = options
        # Containers already walked, by id: their masked form and count, so a container
        # referenced twice is masked at both references and rebuilt once.
        self._done: dict[int, tuple[Any, int]] = {}
        # Containers on the path from the root to the current node.
        self._active: set[int] = set()
        # The text of every leaf that is neither a string nor a walked container.
        self._leaf_texts: dict[str, list[str]] = {}
        # Leaves whose text could not be read, counted by type name.
        self._unreadable: dict[str, int] = {}
        # Short strings already masked in this walk, with their outcome.
        self._texts: dict[str, tuple[str, int]] = {}
        #: Whether a container was reached again from inside itself.
        self.cyclic = False

    def walk(self, node: Any) -> tuple[Any, int]:
        """``node`` with its strings masked, and how many values were masked."""
        kind = type(node)
        if (
            kind in _UNREAD_LEAF_TYPES
            or (
                (kind is int or kind is float)
                and -_SMALLEST_MATCHABLE_INT < node < _SMALLEST_MATCHABLE_INT
            )
            or (kind is float and not node.is_integer())
        ):
            return node, 0  # the common numbers, answered without a call per leaf
        if isinstance(node, str):
            return self._mask_text(node)
        if not isinstance(node, _WALKED_CONTAINERS):
            self._note_leaf(node)
            return node, 0
        done = self._done.get(id(node))
        if done is not None:
            return done
        if id(node) in self._active:
            # A cycle: finished by rebuild_cyclic() when anything in it is masked.
            self.cyclic = True
            return node, 0
        self._active.add(id(node))
        try:
            walk_node = self._walk_mapping if isinstance(node, dict) else self._walk_items
            outcome = walk_node(node)
        finally:
            self._active.discard(id(node))
        self._done[id(node)] = outcome
        return outcome

    def _mask_text(self, text: str) -> tuple[str, int]:
        cacheable = len(text) <= _CACHED_TEXT_CHARS
        if cacheable and text in self._texts:
            masked, count = self._texts[text]
            return (masked, count) if count else (text, 0)  # keep this object if unmasked
        result = sanitize_output(text, **self._options)
        outcome = (result.content, result.detection_count) if result.detection_count else (text, 0)
        if cacheable:
            self._texts[text] = outcome
        return outcome

    def _note_leaf(self, leaf: Any) -> None:
        if not _may_hold_detection(leaf):
            return
        try:
            text = _leaf_text(leaf)
        except Exception:  # noqa: BLE001 - a leaf with no text is reported, never raised
            name = type(leaf).__name__
            self._unreadable[name] = self._unreadable.get(name, 0) + 1
            return
        self._leaf_texts.setdefault(type(leaf).__name__, []).append(text)

    def _walk_items(self, node: Any) -> tuple[Any, int]:
        walked = [self.walk(item) for item in node]
        total = sum(count for _new, count in walked)
        if not total:
            return node, 0
        return _rebuild_like(node, [new for new, _count in walked]), total

    def _labelled_secret(self, key: Any, item: Any) -> tuple[str, int] | None:
        """``item`` masked as a password when ``key`` names a secret (V0.10.36), else None.

        Each string is masked on its own, so ``{"password": "hunter2hunter2"}`` had no
        label next to its value and came back raw: every dict a tool returned through
        ``@Airlock``. A string of :data:`_SECRET_VALUE_MIN_CHARS` or more characters under
        a key ending with a :data:`_SECRET_LABEL` label is masked whole with the PASSWORD
        strategy, as the text pattern masks ``"password": "..."``.
        """
        if not self._options.get("mask_secrets", True):
            return None
        if not isinstance(key, str) or not isinstance(item, str):
            return None
        if len(item.strip()) < _SECRET_VALUE_MIN_CHARS or not _SECRET_KEY.search(key):
            return None
        mask_config = self._options.get("mask_config") or DEFAULT_MASK_CONFIG
        strategy = mask_config.get(SensitiveDataType.PASSWORD, MaskingStrategy.FULL)
        masked = _mask_value(
            item, SensitiveDataType.PASSWORD, strategy, self._options.get("hash_key")
        )
        return masked, 1

    def _walk_mapping(self, node: Any) -> tuple[Any, int]:
        entries: list[tuple[Any, bool, Any]] = []
        total = 0
        for key, item in node.items():
            new_key, key_count = self.walk(key)
            labelled = self._labelled_secret(key, item)
            new_item, item_count = labelled if labelled is not None else self.walk(item)
            total += key_count + item_count
            entries.append((new_key, key_count > 0, new_item))
        if not total:
            return node, 0
        return _refill_mapping(copy.copy(node), entries), total

    def unreadable(self) -> dict[str, int]:
        """How many leaves noted so far had no readable text, by type name."""
        return dict(self._unreadable)

    def unmasked(self) -> dict[str, int]:
        """What was found in the leaves noted so far, by type name."""
        counts: dict[str, int] = {}
        for type_name, texts in self._leaf_texts.items():
            found = _count_detections(_LEAF_SEPARATOR.join(texts), self._options)
            if found:
                counts[type_name] = found
        return counts

    def rebuild_cyclic(self, root: Any) -> tuple[Any, int]:
        """Rebuild every container reachable from ``root``, cycles included.

        :meth:`walk` returns a cycle's back-reference as it is, which would leave the
        unmasked original reachable from the masked copy. A list or dict is registered
        before its items are rebuilt, so a back-reference reaches the copy instead.
        """
        memo: dict[int, Any] = {}
        total = 0

        def rebuild(node: Any) -> Any:
            nonlocal total
            if isinstance(node, str):
                masked, count = self._mask_text(node)
                total += count
                return masked
            if not isinstance(node, _WALKED_CONTAINERS):
                return node
            if id(node) in memo:
                return memo[id(node)]
            if isinstance(node, dict):
                shell: Any = copy.copy(node)
                memo[id(node)] = shell
                entries = []
                for key, item in node.items():
                    new_key = rebuild(key)
                    labelled = self._labelled_secret(key, item)
                    if labelled is not None:
                        total += labelled[1]
                        entries.append((new_key, new_key is not key, labelled[0]))
                    else:
                        entries.append((new_key, new_key is not key, rebuild(item)))
                return _refill_mapping(shell, entries)
            if isinstance(node, list):
                shell = copy.copy(node)
                memo[id(node)] = shell
                shell[:] = [rebuild(item) for item in node]
                return shell
            rebuilt = _rebuild_like(node, [rebuild(item) for item in node])
            memo[id(node)] = rebuilt
            return rebuilt

        return rebuild(root), total


def _refill_mapping(rebuilt: Any, entries: list[tuple[Any, bool, Any]]) -> Any:
    """Empty ``rebuilt`` (a copy of the original mapping) and fill it with ``entries``.

    ``entries`` are ``(key, key_was_masked, value)`` in the original order. A key that
    was not masked keeps its spelling. A masked key that comes out equal to another key
    gets a `` (2)``, `` (3)``... suffix (a non-string key, ``(key, n)``), so no value
    is dropped and the result depends only on the order of the entries.
    """
    reserved = {key for key, masked, _value in entries if not masked}
    placed: set[Any] = set()
    rebuilt.clear()
    for key, masked, value in entries:
        final = key
        if masked and (final in reserved or final in placed):
            final = _distinct_key(key, reserved, placed)
        placed.add(final)
        rebuilt[final] = value
    return rebuilt


def _distinct_key(base: Any, reserved: set[Any], placed: set[Any]) -> Any:
    """The first of ``base (2)``, ``base (3)``... that no other key of the mapping uses."""
    number = 2
    while True:
        candidate = f"{base} ({number})" if isinstance(base, str) else (base, number)
        if candidate not in reserved and candidate not in placed:
            return candidate
        number += 1


def _rebuild_like(node: Any, items: list[Any]) -> Any:
    """A container of ``node``'s own type holding ``items``."""
    if isinstance(node, list):
        rebuilt = copy.copy(node)
        rebuilt[:] = items
        return rebuilt
    if isinstance(node, tuple) and hasattr(node, "_fields"):
        namedtuple_type: Any = type(node)
        return namedtuple_type._make(items)
    try:
        return type(node)(items)
    except TypeError:  # a subclass whose constructor takes something else
        return tuple(items) if isinstance(node, tuple) else set(items)


def sanitize_with_workspace_config(
    content: Any,
    workspace_config: WorkspacePIIConfig,
    mask_pii: bool = True,
    mask_secrets: bool = True,
    max_chars: int | None = None,
    mask_config: dict[SensitiveDataType, MaskingStrategy] | None = None,
    *,
    hash_key: bytes | None = None,
) -> SanitizationResult:
    """Sanitize output with workspace-specific PII rules.

    Args:
        content: Content to sanitize.
        workspace_config: Workspace-specific configuration.
        mask_pii: If True, mask PII.
        mask_secrets: If True, mask secrets.
        max_chars: Maximum output length.
        mask_config: Custom masking strategies.
        hash_key: The request's key for the HASH strategy (V0.10.29); one is made for
            this call when None.

    Returns:
        SanitizationResult with sanitized content.
    """
    # Convert to string
    if isinstance(content, str):
        text = content
    elif isinstance(content, dict | list):
        try:
            text = json.dumps(content, indent=2, default=str)
        except (TypeError, ValueError):
            text = str(content)
    else:
        text = str(content)

    original_length = len(text)
    detections: list[dict[str, Any]] = []
    result_text = text
    hash_key = hash_key if hash_key is not None else secrets.token_bytes(32)

    # Get active types based on workspace config
    active_types = workspace_config.get_active_types()

    # Filter by PII/secrets flags
    types_to_check: list[SensitiveDataType] = []
    pii_types = set(_types_to_mask(mask_pii=True, mask_secrets=False, pii_locales=None))
    # ENV_DUMP was missing from a hand-kept copy of this set until 0.10.36.
    secret_types = set(_types_to_mask(mask_pii=False, mask_secrets=True, pii_locales=None))

    if mask_pii:
        types_to_check.extend(t for t in active_types if t in pii_types)
    if mask_secrets:
        types_to_check.extend(t for t in active_types if t in secret_types)

    # Detect sensitive data
    mask_config = mask_config or DEFAULT_MASK_CONFIG
    all_detections = detect_sensitive_data(text, types_to_check)

    # Filter detections based on workspace rules
    filtered_detections: list[dict[str, Any]] = []
    for detection in all_detections:
        data_type = SensitiveDataType(detection["type"])

        # Apply workspace-specific filtering
        if data_type == SensitiveDataType.EMAIL and not workspace_config.should_mask_email(
            detection["value"]
        ):
            continue

        if data_type == SensitiveDataType.PHONE and not workspace_config.should_mask_phone(
            detection["value"]
        ):
            continue

        filtered_detections.append(detection)

    # Apply custom patterns
    custom_patterns = workspace_config.get_custom_compiled_patterns()
    for name, pattern in custom_patterns.items():
        for match in pattern.finditer(text):
            filtered_detections.append(
                {
                    "type": f"custom:{name}",
                    "value": match.group(0),
                    "start": match.start(),
                    "end": match.end(),
                    "full_match": match.group(0),
                }
            )

    # Same two steps as mask_sensitive_data, and required here for the same
    # reason. This path additionally mixes workspace custom patterns into the
    # built-in ones, so a custom pattern overlapping a built-in match is routine
    # rather than exotic.
    filtered_detections = merge_overlapping_detections(text, filtered_detections)

    spans: list[tuple[int, int, str]] = []
    for detection in filtered_detections:
        type_str = detection["type"]

        # Handle custom patterns
        if type_str.startswith("custom:"):
            pattern_name = type_str[7:]
            strategy = workspace_config.custom_strategies.get(pattern_name, MaskingStrategy.FULL)
            masked = (
                f"[{pattern_name.upper()}]"
                if strategy == MaskingStrategy.TYPE_ONLY
                else "[REDACTED]"
            )
            detection["masked_as"] = masked
        else:
            data_type = SensitiveDataType(type_str)
            strategy = _cluster_strategy(detection, mask_config)

            masked = _mask_value(detection["value"], data_type, strategy, hash_key)
            detection["masked_as"] = masked

        spans.append((detection["start"], detection["end"], masked))
        detections.append(detection)

    result_text = _render_masked(text, spans)

    # No reverse() here any more. The old loop walked the detections backwards,
    # so it appended them in descending position and had to flip the list to
    # restore document order. This loop walks forwards, so the list is already
    # in order and flipping it would be the bug the flip used to fix.

    # Truncate if needed
    was_truncated = False
    if max_chars is not None and len(result_text) > max_chars:
        result_text, was_truncated = truncate_output(result_text, max_chars)

    if detections:
        logger.info(
            "workspace_sensitive_data_masked",
            workspace_id=workspace_config.workspace_id,
            detection_count=len(detections),
        )

    return SanitizationResult(
        original_length=original_length,
        sanitized_length=len(result_text),
        content=result_text,
        was_truncated=was_truncated,
        detections=detections,
        detection_count=len(detections),
    )

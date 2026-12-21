"""A call guard for agent payments under an AP2 Payment Mandate (0.17.0).

AP2 (the Agent Payments Protocol, v0.2, https://ap2-protocol.org) has a user sign a Payment
Mandate on a trusted surface: a closed one for one payment (``vct`` ``mandate.payment.1``:
``payment_amount``, ``payee``, ``transaction_id``), or an open one an agent spends within
(``mandate.payment.open.1``: constraints such as ``payment.amount_range``,
``payment.allowed_payees`` and ``payment.budget``). The mandate is the user's word; the
agent's tool call is model output. :class:`AP2MandateGuard` holds the call to the mandate
(step 2.78):

- **Verification is the host's.** Mandates are SD-JWT credentials whose trust anchors only
  the host knows, so the guard calls ``verifier(mandate) -> claims`` and refuses when it
  raises or when no verifier is configured. It never trusts unverified claims.
- **Time**: a mandate needs a numeric ``exp``; one that has passed, or an ``iat`` in the
  future, is refused, as is either claim when it is not a finite number.
- **Shapes it cannot read refuse** (``ap2_malformed``): ``constraints`` that are not an
  object, a constraint of the wrong type (an ``amount_range`` or ``execution_date`` that is
  not an object, a list constraint that is not a list), a ``budget`` with no numeric
  ``max``, and a payee with no string ``id``.
- **A closed mandate pays once**: the call's amount, currency and payee must equal the
  mandate's, and a second payment under the same ``transaction_id`` is refused.
- **An open mandate's constraints** are enforced: ``amount_range`` (currency, min, max),
  ``allowed_payees``, ``allowed_payment_instruments``, ``allowed_pisps``, ``execution_date``
  (not_before / not_after) and ``budget`` (cumulative spend in minor units). A constraint
  this guard does not read (``agent_recurrence``, ``reference``) refuses the call unless it
  is listed in ``unchecked_constraints``: a limit Airlock cannot enforce is not waved through.
- Tool names match ``tools`` whatever their case (``createPayment``, ``initiate_transfer``).

Amounts are integers in minor units (``27999`` is 279.99), as the spec's ``payment_amount``
defines them. Spend is recorded when the call is admitted (at most once), in memory or in a
SQLite file (``store_path``) so a restart cannot reset it.
"""

from __future__ import annotations

import math
import sqlite3
import threading
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from fnmatch import fnmatchcase
from pathlib import Path
from typing import Any

from ._owner_only import create_owner_only
from .guards import GuardCall, GuardResult

__all__ = ["AP2MandateGuard", "MandateStore"]

CLOSED = "mandate.payment.1"
OPEN = "mandate.payment.open.1"
_READ_CONSTRAINTS = frozenset(
    {
        "amount_range",
        "allowed_payees",
        "allowed_payment_instruments",
        "allowed_pisps",
        "execution_date",
        "budget",
    }
)


class MandateStore:
    """Spend per mandate key: in memory, or in a SQLite file that survives restarts."""

    def __init__(self, path: str | Path | None = None) -> None:
        self._lock = threading.Lock()
        self._memory: dict[str, int] = {}
        self._path = Path(path) if path is not None else None
        if self._path is not None:
            with self._connect() as db:
                db.execute(
                    "CREATE TABLE IF NOT EXISTS spent (key TEXT PRIMARY KEY, amount INTEGER)"
                )

    def _connect(self, **options: Any) -> sqlite3.Connection:
        """A connection to the store file. Each spend connects: a file removed under a
        running process comes back owner-only rather than with the umask's mode."""
        assert self._path is not None  # nosec B101 - narrowing for mypy, set in __init__
        create_owner_only(self._path)
        db: sqlite3.Connection = sqlite3.connect(self._path, **options)
        return db

    def spend(self, key: str, amount: int, limit: int | None) -> bool:
        """Add ``amount`` to ``key``'s spend unless it would pass ``limit`` (None: no limit,
        and a key already spent is refused, for single-use mandates). True when recorded."""
        with self._lock:
            if self._path is None:
                return self._spend_memory(key, amount, limit)
            return self._spend_file(key, amount, limit)

    def _spend_memory(self, key: str, amount: int, limit: int | None) -> bool:
        spent = self._memory.get(key)
        if (limit is None and spent is not None) or (
            limit is not None and (spent or 0) + amount > limit
        ):
            return False
        self._memory[key] = (spent or 0) + amount
        return True

    def _spend_file(self, key: str, amount: int, limit: int | None) -> bool:
        assert self._path is not None  # nosec B101 - narrowing for mypy, set in __init__
        # BEGIN IMMEDIATE takes the write lock before the read: Python's default opens the
        # transaction only before a write, so two processes could both spend the same budget.
        db = self._connect(timeout=30.0, isolation_level=None)
        try:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT amount FROM spent WHERE key = ?", (key,)).fetchone()
            spent = row[0] if row else None
            if (limit is None and spent is not None) or (
                limit is not None and (spent or 0) + amount > limit
            ):
                db.execute("ROLLBACK")
                return False
            db.execute(
                "INSERT INTO spent (key, amount) VALUES (?, ?) "
                "ON CONFLICT(key) DO UPDATE SET amount = amount + excluded.amount",
                (key, amount),
            )
            db.execute("COMMIT")
            return True
        except BaseException:
            if db.in_transaction:
                db.execute("ROLLBACK")
            raise
        finally:
            db.close()


@dataclass
class AP2MandateGuard:
    """Holds a payment call to the AP2 Payment Mandate it presents (see the module docstring).

    Attributes:
        verifier: ``(mandate) -> claims``: verifies the mandate the call carries (signature,
            issuer, holder binding) and returns its claims; raises when it is not valid.
        tools: Tool-name globs that make payments.
        mandate_arg: The argument holding the mandate.
        amount_arg / currency_arg / payee_arg / instrument_arg / pisp_arg: The call's
            arguments that say what it pays.
        unchecked_constraints: Open-mandate constraints the operator accepts unenforced.
        store_path: A SQLite file for spend, so a restart cannot reset it.
        clock: Seconds since the epoch.
    """

    verifier: Callable[[Any], Mapping[str, Any]] | None = None
    tools: tuple[str, ...] = ("*pay*", "*checkout*", "*purchase*", "*transfer*")
    mandate_arg: str = "payment_mandate"
    amount_arg: str = "amount"
    currency_arg: str = "currency"
    payee_arg: str = "payee_id"
    instrument_arg: str = "payment_instrument"
    pisp_arg: str = "pisp"
    unchecked_constraints: frozenset[str] = frozenset()
    store_path: str | None = None
    clock: Callable[[], float] = time.time
    skew_seconds: float = 60.0
    _store: MandateStore = field(init=False, repr=False)

    def __post_init__(self) -> None:
        self.tools = tuple(self.tools)
        self.unchecked_constraints = frozenset(self.unchecked_constraints)
        self._store = MandateStore(self.store_path)

    def applies_to(self, tool: str) -> bool:
        """Whether ``tool`` makes payments by ``tools``, whatever its case."""
        name = tool.lower()
        return any(fnmatchcase(name, pattern.lower()) for pattern in self.tools)

    def check_call(self, call: GuardCall) -> GuardResult:
        if not self.applies_to(call.tool):
            return GuardResult.allow()
        claims_or_refusal = self._claims(call)
        if isinstance(claims_or_refusal, GuardResult):
            return claims_or_refusal
        claims = claims_or_refusal
        payment = _payment(call, self)
        if isinstance(payment, GuardResult):
            return payment
        refused = self._time(claims)
        if refused:
            return refused
        if claims.get("vct") == CLOSED:
            return self._closed(claims, payment)
        return self._open(claims, payment)

    def _claims(self, call: GuardCall) -> Mapping[str, Any] | GuardResult:
        mandate = call.arguments.get(self.mandate_arg)
        if mandate is None:
            return _deny("ap2_no_mandate", "This payment carries no Payment Mandate.", False)
        if self.verifier is None:
            return _deny(
                "ap2_no_verifier", "Airlock has no way to verify Payment Mandates here.", False
            )
        try:
            claims = self.verifier(mandate)
        except Exception as exc:  # noqa: BLE001 - any verifier failure refuses the payment
            return _deny(
                "ap2_invalid", "The Payment Mandate did not verify.", False, f"{type(exc).__name__}"
            )
        if not isinstance(claims, Mapping) or claims.get("vct") not in (CLOSED, OPEN):
            return _deny("ap2_not_payment", "That is not an AP2 Payment Mandate.", False)
        return claims

    def _time(self, claims: Mapping[str, Any]) -> GuardResult | None:
        now = self.clock()
        exp, iat = claims.get("exp"), claims.get("iat")
        if not _finite(exp) or (iat is not None and not _finite(iat)):
            return _malformed("exp (required) and iat must be numbers of seconds")
        assert isinstance(exp, int | float)  # nosec B101 - narrowing; _finite checked it
        if now > exp:
            return _deny("ap2_expired", "The Payment Mandate has expired.", False)
        if iat is not None and iat > now + self.skew_seconds:
            return _deny("ap2_not_yet_valid", "The Payment Mandate is not valid yet.", False)
        return None

    def _closed(self, claims: Mapping[str, Any], payment: _Payment) -> GuardResult:
        amount = claims.get("payment_amount")
        payee = claims.get("payee")
        if not isinstance(amount, Mapping) or not isinstance(payee, Mapping):
            return _deny("ap2_malformed", "The Payment Mandate does not say what it pays.", False)
        if not _id(payee.get("id")) or type(amount.get("amount")) is not int:
            return _malformed("payee.id must be a string and payment_amount.amount an integer")
        if (payment.amount, payment.currency) != (amount.get("amount"), amount.get("currency")):
            return _deny(
                "ap2_amount_mismatch", "The payment does not match the mandate's amount.", False
            )
        if payment.payee != payee.get("id"):
            return _deny(
                "ap2_payee_mismatch", "The payment does not go to the mandate's payee.", False
            )
        key = f"closed:{claims.get('transaction_id') or amount!r}"
        if not self._store.spend(key, payment.amount, None):
            return _deny("ap2_reused", "That Payment Mandate has already been used.", False)
        return GuardResult.allow()

    def _open(self, claims: Mapping[str, Any], payment: _Payment) -> GuardResult:
        given = claims.get("constraints")
        if given is not None and not isinstance(given, Mapping):
            return _malformed("constraints must be an object")
        constraints = (
            {str(k).removeprefix("payment."): v for k, v in given.items()}
            if given is not None
            else _flat(claims)
        )
        problem = _shape_problem(constraints)
        if problem:
            return _malformed(problem)
        unread = set(constraints) - _READ_CONSTRAINTS - self.unchecked_constraints
        if unread:
            return _deny(
                "ap2_unread_constraint",
                "The mandate sets a limit Airlock does not enforce, so the payment is refused.",
                False,
                f"constraints={sorted(unread)}",
            )
        refused = _open_constraints(constraints, payment, self.clock())
        if refused:
            return refused
        budget = constraints.get("budget")
        if budget is not None:
            if budget.get("currency") != payment.currency:
                return _deny("ap2_currency", "The payment's currency is not the mandate's.", False)
            key = f"open:{claims.get('jti') or claims.get('cnf') or repr(sorted(constraints))}"
            if not self._store.spend(key, payment.amount, int(budget["max"])):
                return _deny("ap2_budget", "This payment would pass the mandate's budget.", False)
        return GuardResult.allow()


@dataclass(frozen=True)
class _Payment:
    amount: int
    currency: str
    payee: Any
    instrument: Any
    pisp: Any


def _payment(call: GuardCall, guard: AP2MandateGuard) -> _Payment | GuardResult:
    amount = call.arguments.get(guard.amount_arg)
    currency = call.arguments.get(guard.currency_arg)
    if type(amount) is not int or amount < 0 or not isinstance(currency, str):
        return _deny(
            "ap2_amount_unreadable",
            "Send the amount as an integer in minor units and the currency as an ISO 4217 code.",
            True,
        )
    return _Payment(
        amount,
        currency,
        call.arguments.get(guard.payee_arg),
        call.arguments.get(guard.instrument_arg),
        call.arguments.get(guard.pisp_arg),
    )


def _flat(claims: Mapping[str, Any]) -> dict[str, Any]:
    """Open-mandate constraints written as top-level ``payment.<name>`` claims."""
    return {k.removeprefix("payment."): v for k, v in claims.items() if k.startswith("payment.")}


def _finite(value: Any) -> bool:
    return isinstance(value, int | float) and not isinstance(value, bool) and math.isfinite(value)


def _id(value: Any) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _malformed(detail: str) -> GuardResult:
    return _deny(
        "ap2_malformed",
        "The Payment Mandate has a field Airlock cannot read, so the payment is refused.",
        False,
        detail,
    )


def _shape_problem(constraints: Mapping[str, Any]) -> str | None:
    """Why an open mandate's constraints cannot be read, or None."""
    for name in ("amount_range", "execution_date", "budget"):
        if name in constraints and not isinstance(constraints[name], Mapping):
            return f"{name} must be an object"
    band = constraints.get("amount_range")
    if band is not None and (
        not isinstance(band.get("currency"), str)
        or any(k in band and not _finite(band[k]) for k in ("min", "max"))
    ):
        return "amount_range needs a currency and numeric min / max"
    budget = constraints.get("budget")
    if budget is not None and (not _finite(budget.get("max")) or budget["max"] < 0):
        return "budget needs a numeric max"
    for name in ("allowed_payees", "allowed_payment_instruments", "allowed_pisps"):
        if name in constraints and not isinstance(constraints[name], list):
            return f"{name} must be a list"
    return None


def _open_constraints(
    constraints: Mapping[str, Any], payment: _Payment, now: float
) -> GuardResult | None:
    band = constraints.get("amount_range")
    if isinstance(band, Mapping):
        if band.get("currency") != payment.currency:
            return _deny("ap2_currency", "The payment's currency is not the mandate's.", False)
        if payment.amount > band.get("max", payment.amount) or payment.amount < band.get("min", 0):
            return _deny(
                "ap2_amount_range", "The amount is outside what the mandate allows.", False
            )
    for name, value in (
        ("allowed_payees", payment.payee),
        ("allowed_payment_instruments", payment.instrument),
        ("allowed_pisps", payment.pisp),
    ):
        allowed = constraints.get(name)
        if allowed is not None and (not _id(value) or value not in _ids(allowed)):
            return _deny(
                f"ap2_{name}",
                f"The mandate's {name.replace('_', ' ')} do not include this one.",
                False,
            )
    window = constraints.get("execution_date")
    if isinstance(window, Mapping):
        today = time.strftime("%Y-%m-%d", time.gmtime(now))
        if (window.get("not_before") and today < str(window["not_before"])[:10]) or (
            window.get("not_after") and today > str(window["not_after"])[:10]
        ):
            return _deny("ap2_execution_date", "The mandate does not allow a payment today.", False)
    return None


def _ids(allowed: Any) -> set[str]:
    """The string ids a list constraint names; an entry with none names nothing."""
    if not isinstance(allowed, list):
        return set()
    found = (item.get("id") if isinstance(item, Mapping) else item for item in allowed)
    return {item for item in found if isinstance(item, str) and _id(item)}


def _deny(rule: str, message: str, retryable: bool, detail: str = "") -> GuardResult:
    return GuardResult.deny(rule, message, detail=detail, retryable=retryable)

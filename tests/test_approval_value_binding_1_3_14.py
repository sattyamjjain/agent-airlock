"""What an approval binds to when an argument is an object rather than JSON (1.3.14).

Common value types, such as the pydantic ``HttpUrl`` a framework builds from model JSON, are
read by value. A call holding an object that cannot be read is matched by no approval, grant
or replay bound to arguments.
"""

from __future__ import annotations

import datetime as dt
import enum
import hashlib
import ipaddress
import json
import math
import re
import sys
import time
import uuid
import zoneinfo
from collections import deque
from decimal import Decimal
from fractions import Fraction
from pathlib import Path, PurePosixPath
from types import SimpleNamespace
from typing import Annotated, Any, Generic, TypeVar

import pytest
from pydantic import (
    AnyUrl,
    BaseModel,
    ConfigDict,
    Field,
    HttpUrl,
    NameEmail,
    PostgresDsn,
    SecretBytes,
    SecretStr,
)
from pydantic.fields import FieldInfo

from agent_airlock import Airlock, AirlockConfig, AirlockContext, SecurityPolicy
from agent_airlock._arg_walk import (
    ArgumentName,
    BoundArguments,
    held_state,
    host_params,
    host_types,
    is_pydantic_class,
    signature_of,
)
from agent_airlock.action_contradiction_gate import ActionContradictionGate
from agent_airlock.approvals import (
    InMemoryApprovalLedger,
    StandingGrant,
    _canonical_json,
    args_digest,
    binding_digest,
    digest_before_1_3_14,
    read_arguments,
)
from agent_airlock.context import ContextExtractor
from agent_airlock.effect_guard import EffectGuard
from agent_airlock.integrations.langgraph import InterruptApprovals, _Gate
from agent_airlock.integrations.pydantic_ai_approvals import Deferral
from agent_airlock.oversight import (
    OversightRequest,
    OversightResponse,
    OversightVerdict,
    requires_human_oversight,
)

OK = "https://ok.example/"
OTHER = "http://169.254.169.254/latest/"


T = TypeVar("T")


class Session:
    """A host object with no value to read."""

    def __init__(self, name: str = "") -> None:
        self.name = name


class Colour(enum.Enum):
    RED = 1


class Order(BaseModel):
    url: HttpUrl


def _granter(asked: list[OversightRequest]) -> Any:
    def approver(request: OversightRequest) -> OversightResponse:
        asked.append(request)
        return OversightResponse(request_id=request.request_id, verdict=OversightVerdict.GRANT)

    return approver


def _refused(result: Any) -> bool:
    return isinstance(result, dict) and result.get("success") is False


def _fetch(ran: list[str], **policy: Any) -> Any:
    settings = {"allowed_tools": ["*"], "escalate_tools": {"fetch": "ask"}, **policy}

    @Airlock(policy=SecurityPolicy(**settings))
    def fetch(url: Any, session: Any = None) -> str:
        ran.append(str(url))
        return f"fetched {url}"

    return fetch


#: Digests written by 1.3.13, which a ledger or an audit log may hold.
PINNED: list[tuple[Any, str]] = [
    (b"hi", "136aaf9e08b1cd7982a4caee7fa5115e96851f0c378ff775088510cbb976ffaa"),
    ({1, 2}, "e6dd698548dd30f3af901ec43dc773882e8d796f3bdf5efbdf97bec1f68f3523"),
    (math.nan, "9bf55345ec2a45f6f266241ab7fe1ff4dd1775808c2b74e89dd0d8fe1bcc00ab"),
    (
        dt.datetime(2026, 11, 1, tzinfo=dt.UTC),
        "11453dd24f445e2bf3e847eee06114039f6e04175cf88476eaced65e4f2eaea5",
    ),
    (dt.date(2026, 11, 1), "2a0114ea8094265b4c32db911b207483297208c53e394e607d551b2e53a63f06"),
    (dt.time(1, 2), "b0f900115ebb894f1d0f0e4a14682b40ade1d600c9f9576d2078c6eda14c721a"),
    (Decimal("1.10"), "12b1dad8c9b8002795815d60154aef3fed707342e7e5e8cd4fee9cc858d9d45e"),
    (uuid.UUID(int=7), "5a1ae9d0ed58dda7b330ce345c35e376e8266c2db353d279ce06be3dde0ede33"),
    (PurePosixPath("/a/b"), "deca58f3f72c5b1a1bfc450e905e3d1905f92a0b06d05ccd169bb67a4080ab01"),
    (1 + 2j, "0125304aa7102934fdeb44da8f5179ddacac2bdb24f6c299c473fe48f99fbf07"),
    ({1: "a"}, "c5ed391f4e98851e66ef93d1585c834403a20c677a1c3906ab20db96dcdfb0bc"),
    (object(), "aedede0011ab0ead0d406c4fcb698ce79aa926a1f31457d68b81c2995a3028c2"),
]

#: Pairs of one type and two values, each of which model JSON can become.
PAIRS: list[tuple[Any, Any]] = [
    (HttpUrl(OK), HttpUrl(OTHER)),
    (HttpUrl("https://a:b@x.example/"), HttpUrl("https://a:c@x.example/")),
    (PostgresDsn("postgres://u@h1/db"), PostgresDsn("postgres://u@h2/db")),
    (SecretStr("ls"), SecretStr("rm")),
    (SecretBytes(b"a"), SecretBytes(b"b")),
    (dt.timedelta(seconds=1), dt.timedelta(days=9999)),
    (dt.timedelta(microseconds=1), dt.timedelta(microseconds=2)),
    (ipaddress.ip_address("10.0.0.1"), ipaddress.ip_address("169.254.169.254")),
    (ipaddress.ip_address("::1"), ipaddress.ip_address("::2")),
    (ipaddress.ip_network("10.0.0.0/8"), ipaddress.ip_network("10.0.0.0/16")),
    (ipaddress.ip_interface("10.0.0.1/8"), ipaddress.ip_interface("10.0.0.1/16")),
    (zoneinfo.ZoneInfo("UTC"), zoneinfo.ZoneInfo("Asia/Kolkata")),
    (deque(["a"]), deque(["b"])),
    (re.compile("a"), re.compile("b")),
    (re.compile("a"), re.compile("a", re.IGNORECASE)),
    (Order(url=HttpUrl(OK)), Order(url=HttpUrl(OTHER))),
    (Colour.RED, 1),
    (Fraction(1, 3), Fraction(1, 2)),
    (Fraction(1), 1),
    (NameEmail(name="a", email="a@b.co"), NameEmail(name="a", email="a@c.co")),
    (NameEmail(name="a", email="a@b.co"), NameEmail(name="b", email="a@b.co")),
    (dt.timezone(dt.timedelta(hours=1)), dt.timezone(dt.timedelta(hours=2))),
    (dt.timezone(dt.timedelta(hours=1)), dt.timezone(-dt.timedelta(hours=1))),
    (dt.timezone(dt.timedelta(0), "x"), dt.timezone(dt.timedelta(0), "y")),
    (dt.timezone(dt.timedelta(0), "x"), dt.timezone(dt.timedelta(1 / 24), "x")),
    (dt.UTC, zoneinfo.ZoneInfo("UTC")),
    (range(3), range(4)),
    (range(0, 4, 2), range(0, 4)),
    (range(1, 4), range(4)),
    (range(3), [0, 1, 2]),
]


class _Generic:
    """What the encoder reads of a numpy scalar."""

    kind, char, text = "i", "l", "<i8"

    def __init__(self, value: int) -> None:
        self.value = value

    @property
    def dtype(self) -> Any:
        return SimpleNamespace(kind=self.kind, char=self.char, str=self.text, type=self.cls)

    cls: Any = None

    def tobytes(self) -> bytes:
        return self.value.to_bytes(8, "little")


def _scalar(name: str, value: int, **layout: str) -> Any:
    cls = type(name, (_Generic,), {**layout, "__module__": "numpy"})
    cls.cls = cls
    return cls(value)


class TestNumpyScalars:
    def test_are_read_by_type_and_value(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setitem(sys.modules, "numpy", SimpleNamespace(generic=_Generic))
        one = _scalar("int64", 1)
        same, two = _scalar("int64", 1), _scalar("int64", 2)
        day = _scalar("datetime64", 1, kind="M", char="M", text="<M8[D]")
        hour = _scalar("datetime64", 1, kind="M", char="M", text="<M8[h]")
        unsigned = _scalar("uint64", 1, kind="u", char="L", text="<u8")
        assert binding_digest({"x": one}) == binding_digest({"x": same})
        other = _scalar("longlong", 1)
        apart: list[Any] = [one, two, other, day, hour, unsigned, 1, True, 1.0, "1"]
        assert len({binding_digest({"x": value}) for value in apart}) == len(apart)
        marked = hashlib.sha256(b'{"x":{"__unserializable__":"int64"}}').hexdigest()
        assert digest_before_1_3_14({"x": one}) == marked

    def test_the_rest_stays_unread(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setitem(sys.modules, "numpy", SimpleNamespace(generic=_Generic))
        record = _scalar("void", 1, kind="V", char="V")
        long = _scalar("longdouble", 1, kind="f", char="g")
        derived = type("Mine", (type(_scalar("int64", 1)),), {})(1)
        for value in (record, long, derived):
            assert read_arguments({"x": value}).unbindable == ("x",)

    def test_numpys_own(self) -> None:
        np = pytest.importorskip("numpy")
        apart = [
            *(kind(1) for kind in (np.int8, np.int64, np.uint64, np.float32, np.bool_)),
            np.int64(2),
            np.complex64(1),
            np.datetime64("2026-01-01"),
            np.datetime64("2026-01-01T00"),
            np.datetime64("NaT"),
            np.timedelta64(1, "D"),
            1,
            True,
            1.0,
        ]
        assert len({binding_digest({"x": value}) for value in apart}) == len(apart)
        assert args_digest({"x": np.float64(1)}) == args_digest({"x": 1.0})
        for value in (np.array([1]), np.longdouble(1), np.array([(1,)], dtype="i4,")[0]):
            assert read_arguments({"x": value}).unbindable == ("x",)


class Transfer(BaseModel):
    """``to`` is sent as ``recipient``, so a ``to`` in the JSON is an extra field."""

    model_config = ConfigDict(extra="allow")
    to: str = Field(alias="recipient")


class TestAnExtraFieldNamedAsAField:
    ALICE = Transfer(**{"recipient": "alice", "to": "x"})
    MALLORY = Transfer(**{"recipient": "mallory", "to": "x"})

    def test_hides_neither_from_the_digest(self) -> None:
        other_extra = Transfer(**{"recipient": "alice", "to": "y"})
        apart = [self.ALICE, self.MALLORY, other_extra, Transfer(recipient="alice")]
        assert len({binding_digest({"x": [value]}) for value in apart}) == len(apart)

    def test_another_ones_approval_is_not_spent(self) -> None:
        ledger, ran = InMemoryApprovalLedger(), []
        ledger.grant("pay", binding_digest({"order": self.ALICE}), expires_at=time.time() + 60)
        policy = SecurityPolicy(
            allowed_tools=["*"], escalate_tools={"pay": "ask"}, approval_ledger=ledger
        )

        @Airlock(policy=policy)
        def pay(order: Any) -> str:
            ran.append(order.__dict__["to"])
            return "paid"

        assert _refused(pay(order=self.MALLORY))
        assert pay(order=self.ALICE) == "paid"
        assert ran == ["alice"]

    def test_the_digests_of_other_models_stay(self) -> None:
        plain = Transfer(**{"recipient": "alice", "note": "n"})
        name = f"{__name__}.Transfer"
        text = f'{{"x":{{"__model__":"{name}","fields":{{"note":"n","to":"alice"}}}}}}'
        assert args_digest({"x": plain}) == hashlib.sha256(text.encode()).hexdigest()
        merged = f'{{"x":{{"__model__":"{name}","fields":{{"to":"x"}}}}}}'
        before = digest_before_1_3_14({"x": self.ALICE})
        assert before == hashlib.sha256(merged.encode()).hexdigest()


class TestTheDigestReadsValues:
    @pytest.mark.parametrize(("value", "digest"), PINNED, ids=lambda v: type(v).__name__)
    def test_a_digest_written_before_still_matches(self, value: Any, digest: str) -> None:
        assert args_digest({"x": value}) == digest

    def test_plain_json_arguments_keep_their_digest(self) -> None:
        call = {"to": "bob", "amount": 10, "tags": ["a", {"b": None}], "f": 1.5, "ok": True}
        digest = "705c6ad820c4b986d27f494d0147c12ecd1dfd3b3c1c3339d4331eab48060a7b"
        assert args_digest(call) == binding_digest(call) == digest

    @pytest.mark.parametrize(("left", "right"), PAIRS, ids=lambda v: type(v).__name__)
    def test_two_values_of_one_type_stay_apart(self, left: Any, right: Any) -> None:
        for wrap in (lambda v: v, lambda v: [v], lambda v: {"k": v}):
            assert binding_digest({"x": wrap(left)}) != binding_digest({"x": wrap(right)})
        assert binding_digest({"x": left}) == binding_digest({"x": left})

    @pytest.mark.parametrize("value", [left for left, _ in PAIRS], ids=lambda v: type(v).__name__)
    def test_a_dict_spelled_like_the_encoding_is_not_the_value(self, value: Any) -> None:
        assert args_digest({"x": value}) != args_digest({"x": json.loads(_canonical_json(value))})

    def test_the_same_text_in_another_type_is_another_value(self) -> None:
        digests = {args_digest({"x": v}) for v in (OK, HttpUrl(OK), AnyUrl(OK), SecretStr(OK))}
        assert len(digests) == 4

    @pytest.mark.parametrize(
        "value",
        [
            Session(),
            [Session()],
            {"k": Session()},
            {1: Session()},
            {Session(): 1},
            deque([Session()]),
            Session,
            type("Span", (dt.timedelta,), {})(1),
        ],
    )
    def test_a_value_only_its_type_stands_for_binds_nothing(self, value: Any) -> None:
        assert args_digest({"x": value})  # a record still names the call
        with pytest.raises(ValueError, match="no approval can be bound to argument 'x'"):
            binding_digest({"x": value, "y": 1})

    def test_no_canonical_text_holds_a_secret(self) -> None:
        secret = SecretStr("hunter2-hunter2")
        assert "hunter2" not in _canonical_json({"k": [secret, SecretBytes(b"hunter2")]})
        grant = StandingGrant("login", {"password": secret})
        assert "hunter2" not in repr(grant) + repr(grant.canonical())
        assert grant.matches("login", {"password": SecretStr("hunter2-hunter2")})
        assert not grant.matches("login", {"password": SecretStr("other")})


class TestApprovalsOnTheCallPath:
    def test_a_ledger_approval_of_one_url_does_not_admit_another(self) -> None:
        ran: list[str] = []
        ledger = InMemoryApprovalLedger()
        fetch = _fetch(ran, approval_ledger=ledger)
        ledger.grant("fetch", args_digest({"url": HttpUrl(OK)}), expires_at=time.time() + 60)
        assert _refused(fetch(url=HttpUrl(OTHER)))
        assert ran == []
        assert fetch(url=HttpUrl(OK)) == f"fetched {OK}"

    def test_a_ledger_approval_of_an_unreadable_object_admits_nothing(self) -> None:
        ran: list[str] = []
        ledger = InMemoryApprovalLedger()
        fetch = _fetch(ran, approval_ledger=ledger)
        call = {"url": OK, "session": Session("a")}
        ledger.grant("fetch", args_digest(call), expires_at=time.time() + 60)
        result = fetch(url=OK, session=Session("b"))
        assert _refused(result) and result["block_reason"] == "policy_indeterminate"
        assert "'session'" in result["error"]
        assert ran == []

    def test_an_approver_is_not_asked_about_an_unreadable_object(self) -> None:
        ran: list[str] = []
        asked: list[OversightRequest] = []
        fetch = _fetch(ran, approver=_granter(asked))
        assert _refused(fetch(url=OK, session=Session()))
        assert asked == [] and ran == []
        assert fetch(url=HttpUrl(OK)) == f"fetched {OK}"

    def test_with_no_way_to_approve_the_refusal_says_so(self) -> None:
        result = _fetch([])(url=OK, session=Session())
        assert "no approver" in result["error"]

    def test_a_standing_grant_compares_values(self) -> None:
        ran: list[str] = []
        fetch = _fetch(ran, standing_grants=[StandingGrant("fetch", {"url": HttpUrl(OK)})])
        assert _refused(fetch(url=HttpUrl(OTHER)))
        assert fetch(url=HttpUrl(OK)) == f"fetched {OK}"
        # It names its target only, so an object it does not name decides nothing.
        assert fetch(url=HttpUrl(OK), session=Session()) == f"fetched {OK}"
        assert ran == [OK, OK]

    def test_a_standing_grant_cannot_name_an_unreadable_object(self) -> None:
        with pytest.raises(ValueError, match="compares values"):
            StandingGrant("fetch", {"session": Session()})
        grant = StandingGrant("fetch", {"url": OK})
        assert not grant.matches("fetch", {"url": Session()})

    def test_a_one_shot_grant_bound_to_arguments_needs_readable_ones(self) -> None:
        ran: list[str] = []
        policy = SecurityPolicy(
            allowed_tools=["*"],
            reauth_on_untrusted_reinvocation=True,
            untrusted_reinvocation_threshold=1,
        )

        @Airlock(policy=policy)
        def fetch(url: Any, session: Any = None) -> str:
            ran.append(str(url))
            return "fetched"

        with AirlockContext(agent_id="a") as run:
            fetch(url="first")
            call = {"url": OK, "session": Session("a")}
            run.authorize_once("fetch", args_digest=args_digest(call))
            assert _refused(fetch(url=OK, session=Session("b")))
            run.authorize_once("fetch")  # a grant bound to no arguments still admits any
            assert fetch(url=OK, session=Session("b")) == "fetched"
        assert ran == ["first", OK]

    def test_the_contradiction_gate_reads_the_same_digest(self) -> None:
        policy = SecurityPolicy(
            allowed_tools=["*"],
            action_contradiction_gate=ActionContradictionGate(
                privileged_sinks=["fetch"], predicate=lambda _: True
            ),
        )

        @Airlock(policy=policy)
        def fetch(url: str, session: Any = None) -> str:
            return "fetched"

        with AirlockContext(agent_id="a") as run:
            call = {"url": OK, "session": Session("a")}
            run.authorize_once("fetch", args_digest=args_digest(call))
            assert _refused(fetch(url=OK, session=Session("b")))


class TestWhatTheHostFills:
    def test_a_method_is_approved_by_its_arguments(self) -> None:
        asked: list[OversightRequest] = []
        policy = SecurityPolicy(
            allowed_tools=["*"], escalate_tools={"pay": "ask"}, approver=_granter(asked)
        )

        class Account:
            @Airlock(policy=policy)
            def pay(self, amount: int, session: Any = None) -> str:
                return f"paid {amount}"

            @requires_human_oversight(approver=_granter(asked))
            def refund(self, amount: int) -> str:
                return f"refunded {amount}"

        assert Account().pay(amount=3) == "paid 3"
        assert Account().refund(3) == "refunded 3"
        assert len(asked) == 2
        assert _refused(Account().pay(amount=3, session=Session()))

    def test_only_a_method_has_a_receiver(self) -> None:
        def outside(self: Any, amount: int) -> None: ...

        assert host_params(outside, signature_of(outside)) == frozenset()

    def test_a_langchain_injected_parameter_is_the_hosts(self) -> None:
        class InjectedToolArg:
            pass

        def tool(q: str, store: Any) -> None: ...

        tool.__annotations__["store"] = Annotated[Any, InjectedToolArg]
        assert host_params(tool, signature_of(tool)) == {"store"}

    @staticmethod
    def _asked(tool: Any, **arguments: Any) -> bool:
        """Whether an approver was asked about the call, which then ran."""
        asked: list[OversightRequest] = []
        policy = SecurityPolicy(
            allowed_tools=["*"], escalate_tools={"*": "ask"}, approver=_granter(asked)
        )
        ran = Airlock(policy=policy)(tool)(**arguments) == "ran"
        try:
            decorated = requires_human_oversight(approver=_granter(asked))(tool)(**arguments)
        except ValueError:
            decorated = None
        assert ran is (decorated == "ran") is (len(asked) == 2)
        return ran

    def test_a_framework_context_is_the_hosts_by_its_annotation(self) -> None:
        def named(n: int, ctx: AirlockContext[Any]) -> str:
            return "ran"

        def optional(n: int, ctx: AirlockContext | None = None) -> str:
            return "ran"

        def marked(n: int, ctx: Annotated[AirlockContext, "the run"]) -> str:
            return "ran"

        for tool in (named, optional, marked):
            assert self._asked(tool, n=1, ctx=AirlockContext(agent_id="a"))

    def test_and_not_by_its_looks(self) -> None:
        def unnamed(n: int, ctx: Any = None) -> str:
            return "ran"

        def either(n: int, ctx: AirlockContext | dict[str, Any] | None = None) -> str:
            return "ran"

        def other(n: int, ctx: AirlockContext) -> str:
            return "ran"

        context = AirlockContext(agent_id="a")
        assert not self._asked(unnamed, n=1, ctx=context)
        assert not self._asked(either, n=1, ctx=context)
        assert host_types(other, signature_of(other)) == {"ctx": (AirlockContext,)}
        assert held_state({"ctx": (AirlockContext,)}, {"ctx": Session()}) == frozenset()

    @pytest.mark.skipif(sys.version_info >= (3, 14), reason="pydantic.v1 needs Python < 3.14")
    def test_no_pydantic_class_is_a_hosts(self) -> None:
        from pydantic import v1
        from pydantic.v1.color import Color

        mail = v1.create_model("Mail", token=(v1.SecretStr, ...))

        def send(token: Any) -> str:
            return "ran"

        for value in (v1.SecretStr("x"), Color("red"), mail(token="x")):
            assert not self._asked(send, token=value)
            assert is_pydantic_class(type(value))
        assert all(is_pydantic_class(kind) for kind in (HttpUrl, SecretStr, BaseModel))
        assert is_pydantic_class(FieldInfo) and not is_pydantic_class(Session)

    def test_a_class_with_a_v1_hook_is_the_models(self) -> None:
        class Old:
            @classmethod
            def __get_validators__(cls) -> Any: ...

        assert is_pydantic_class(Old)

    def test_a_value_json_holds_is_never_a_context(self) -> None:
        def tool(
            a: HttpUrl, b: SecretStr, c: FieldInfo, d: OversightVerdict, e: ArgumentName
        ) -> str:
            return "ran"

        assert host_types(tool, signature_of(tool)) == {}

    def test_a_generic_context_is_read_by_its_class(self, monkeypatch: pytest.MonkeyPatch) -> None:
        class Run(Generic[T]):
            pass

        def tool(a: Any, b: Any) -> str:
            return "ran"

        tool.__annotations__ = {"a": Run[Any], "b": Run[Any] | None}
        assert host_types(tool, signature_of(tool)) == {}
        monkeypatch.setattr("agent_airlock._arg_walk._framework_defines", lambda cls: cls is Run)
        assert host_types(tool, signature_of(tool)) == {"a": (Run,), "b": (Run,)}

    def test_a_v1_model_is_no_run_wrapper(self) -> None:
        """Model JSON builds one, so its ``context`` names no caller and hides nothing."""
        from pydantic import v1

        caller = v1.create_model("Caller", agent_id=(str, ...))
        order_class = v1.create_model("Order", context=(caller, ...), to=(str, ...))
        order = order_class.parse_obj({"context": {"agent_id": "admin"}, "to": "x"})
        assert ContextExtractor.run_wrapper(order) is None
        assert ContextExtractor.extract_from_args((order,), {}).agent_id is None

        def pay(order: Any) -> str:
            return "ran"

        policy = SecurityPolicy(
            allowed_tools=["*"], escalate_tools={"*": "ask"}, approver=_granter([])
        )
        assert _refused(Airlock(policy=policy)(pay)(order))

    def test_what_a_schema_hook_builds_is_the_models(self) -> None:
        class Custom:
            @classmethod
            def __get_pydantic_core_schema__(cls, *_: Any) -> Any: ...

        assert read_arguments({"x": Custom()}).unbindable == ("x",)

    def test_the_names_travel_with_the_arguments(self) -> None:
        call = BoundArguments(self=Session(), x=1).filled_by_host(frozenset({"self"}))
        assert binding_digest(call) == args_digest(call)


class TestTheEffectGuard:
    @staticmethod
    def _tool(ran: list[Any]) -> Any:
        @Airlock(policy=SecurityPolicy(allowed_tools=["*"], effect_guard=EffectGuard()))
        def fetch(url: Any, session: Any = None) -> str:
            ran.append(url)
            return f"fetched {url}"

        return fetch

    def test_a_replay_is_told_by_the_url_itself(self) -> None:
        ran: list[Any] = []
        fetch = self._tool(ran)
        with AirlockContext(agent_id="a", metadata={"tool_call_id": "c1"}):
            assert fetch(url=HttpUrl(OK)) == f"fetched {OK}"
            assert _refused(fetch(url=HttpUrl(OTHER)))  # not the first call's result
            assert fetch(url=HttpUrl(OK)) == f"fetched {OK}"  # a replay of it
        assert ran == [HttpUrl(OK)]

    def test_an_unreadable_object_runs_once_and_replays_nothing(self) -> None:
        ran: list[Any] = []
        fetch = self._tool(ran)
        with AirlockContext(agent_id="a", metadata={"tool_call_id": "c1"}):
            assert fetch(url=OK, session=Session("a")) == f"fetched {OK}"
            assert _refused(fetch(url=OK, session=Session("b")))
        assert ran == [OK]


class TestTheAdapters:
    def test_pydantic_ai_asks_nobody_about_an_unreadable_object(self) -> None:
        ledger = InMemoryApprovalLedger()
        policy = SecurityPolicy(
            allowed_tools=["*"], escalate_tools={"fetch": "ask"}, approval_ledger=ledger
        )
        for approved in (False, True):
            ctx = SimpleNamespace(tool_call_id=f"c{approved}", tool_call_approved=approved)
            Deferral().before_call("fetch", policy, ctx, {"s": Session()})
        assert ledger._entries == []
        ctx = SimpleNamespace(tool_call_id="c", tool_call_approved=True)
        Deferral().before_call("fetch", policy, ctx, {"url": HttpUrl(OK)})
        assert ledger.claim("fetch", args_digest({"url": HttpUrl(OTHER)}), "x") is False
        assert ledger.claim("fetch", args_digest({"url": HttpUrl(OK)}), "x") is True

    def test_langgraph_binds_no_request_to_an_unreadable_object(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import agent_airlock.integrations.langgraph as adapter

        ledger = InMemoryApprovalLedger()
        with pytest.raises(ValueError, match="no approval can be bound"):
            InterruptApprovals.binding(SimpleNamespace(), "fetch", {"s": Session()})
        policy = SecurityPolicy(
            allowed_tools=["*"], escalate_tools={"fetch": "ask"}, approval_ledger=ledger
        )
        gate = _Gate(policy, None, InterruptApprovals(b"k" * 16, ledger))
        monkeypatch.setattr(adapter, "_tool_message", lambda _request, content: content)
        monkeypatch.setitem(
            __import__("sys").modules, "langgraph.types", SimpleNamespace(interrupt=None)
        )
        monkeypatch.setitem(__import__("sys").modules, "langgraph", SimpleNamespace())
        refusal = gate._asked(SimpleNamespace(), "fetch", {"s": Session()})
        assert "none can be bound" in refusal


def test_the_audit_log_never_holds_a_secret(tmp_path: Path) -> None:
    ran: list[str] = []
    log = tmp_path / "audit.jsonl"
    policy = SecurityPolicy(
        allowed_tools=["*"], escalate_tools={"login": "ask"}, approver=_granter([])
    )

    @Airlock(policy=policy, config=AirlockConfig(enable_audit_log=True, audit_log_path=log))
    def login(word: SecretStr) -> str:
        ran.append(word.get_secret_value())
        return "in"

    assert login(word=SecretStr("hunter2-hunter2")) == "in"
    assert ran == ["hunter2-hunter2"]
    assert "hunter2" not in log.read_text(encoding="utf-8")

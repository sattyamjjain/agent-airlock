"""State a value carries beside what the approval digest writes (1.3.14).

The digest writes a model by its fields, a container by its items and a number by its text.
What else such an object holds, a tool can read: an approval binds to it as well where it
can be read (``test_bound_state_1_3_14.py``), and nothing rests on a digest that leaves it
out. Values with nothing more to them bind as they did.
"""

from __future__ import annotations

import collections
import collections.abc
import dataclasses
import datetime
import enum
import functools
import pathlib
import types
from decimal import Decimal
from typing import Any, Generic, NamedTuple, TypeVar

import pydantic
import pytest
from pydantic import AnyUrl, BaseModel, ConfigDict, PrivateAttr, RootModel, SecretBytes, SecretStr
from pydantic.dataclasses import dataclass as pydantic_dataclass

from agent_airlock import Airlock, AirlockContext, SecurityPolicy
from agent_airlock.approvals import (
    StandingGrant,
    args_digest,
    binding_digest,
    read_arguments,
    shown_state,
    unserializable_arguments,
)
from agent_airlock.effect_guard import EffectGuard
from agent_airlock.oversight import OversightRequest, OversightResponse, OversightVerdict

T = TypeVar("T")


class Text(str):
    pass


class Slotted(str):
    __slots__ = ("__mark",)

    def mark(self, value: Any) -> Slotted:
        self.__mark = value
        return self


class OneSlot(float):
    __slots__ = "unit"


class Amount(Decimal):
    pass


class Path(pathlib.PurePosixPath):
    pass


class Items(list):
    pass


class Table(dict):
    pass


class Users(collections.UserDict):
    pass


class Link(AnyUrl):
    pass


class Token(SecretStr):
    pass


class Point(NamedTuple):
    x: int


class Place(Point):
    pass


class Size(enum.Enum):
    BIG = (1, "b")

    def __init__(self, number: int, letter: str) -> None:
        self.number, self.letter = number, letter


@dataclasses.dataclass
class Row:
    a: Any

    @functools.cached_property
    def twice(self) -> Any:
        return self.a * 2


@dataclasses.dataclass(frozen=True, slots=True)
class Fixed:
    a: int


@dataclasses.dataclass
class Box(Generic[T]):
    a: T


@dataclasses.dataclass
class Tagged(dict):
    a: int = 0


@pydantic_dataclass
class Checked:
    a: int


@pydantic_dataclass(config=ConfigDict(extra="allow"))
class Open:
    a: int


class Report:
    @functools.cached_property
    def path(self) -> str:
        return "/reports/a"


@dataclasses.dataclass
class StandardReport(Report):
    a: int


@pydantic_dataclass
class ClosedReport(Report):
    a: int


@pydantic_dataclass(config=ConfigDict(extra="allow"))
class OpenReport(Report):
    a: int


@pydantic_dataclass(config=ConfigDict(extra="allow"))
class OpenBox(Generic[T]):
    a: T


class Holder(BaseModel):
    a: StandardReport


class OpenHolder(BaseModel):
    model_config = ConfigDict(extra="allow")
    a: Any = None
    standard: StandardReport | None = None
    closed: ClosedReport | None = None
    listed: list[dict[str, StandardReport]] = []

    @functools.cached_property
    def path(self) -> str:
        return "/reports/a"


@pydantic_dataclass(config=ConfigDict(extra="allow"))
class OpenParent:
    a: StandardReport


@pydantic_dataclass
class Seeded:
    a: int
    seed: dataclasses.InitVar[str]

    def __post_init__(self, seed: str) -> None:
        self.kept = seed


class Plain(BaseModel):
    a: int
    _count: int = PrivateAttr(default=1)
    _cache: dict[str, int] = PrivateAttr(default_factory=dict)
    _late: Any

    @functools.cached_property
    def _twice(self) -> int:
        return self.a * 2


class Loose(BaseModel):
    model_config = ConfigDict(extra="allow")
    a: Any = None


MADE: list[int] = []


def _make() -> int:
    MADE.append(1)
    return 1


class Stamped(BaseModel):
    _id: int = PrivateAttr(default_factory=_make)


class Conn:
    pass


class Linked(BaseModel):
    _conn: Any = PrivateAttr(default=Conn())


class Headers(collections.abc.Mapping):
    """A mapping of its own: the storage is private, and read through the items."""

    def __init__(self, **items: Any) -> None:
        self._items = items

    def __getitem__(self, key: str) -> Any:
        return self._items[key]

    def __iter__(self) -> Any:
        return iter(self._items)

    def __len__(self) -> int:
        return len(self._items)


class Roomy(str):
    __slots__ = ("__dict__", "__weakref__")


class Raw(SecretBytes):
    pass


class Numbers(RootModel[list[int]]):
    pass


def _with(value: Any, **attributes: Any) -> Any:
    for name, item in attributes.items():
        object.__setattr__(value, name, item)
    return value


def _private(model: BaseModel, **attributes: Any) -> BaseModel:
    for name, item in attributes.items():
        setattr(model, name, item)
    return model


def _used(value: Any, *names: str) -> Any:
    """``value`` once its cached properties ``names`` have been read."""
    for name in names:
        getattr(value, name)
    return value


BINDS: list[Any] = [
    Text("x"),
    Slotted("x"),
    OneSlot(1.5),
    Amount("5"),
    Path("/x"),
    Items([1]),
    Table(a=1),
    Users(a=1),
    Link("https://a.example"),
    Token("x"),
    Raw(b"x"),
    Headers(a=1),
    Roomy("x"),
    Place(1),
    Size.BIG,
    Fixed(1),
    Box[int](1),
    Checked(1),
    Open(1),
    Plain(a=1),
    _used(Plain(a=1), "_twice"),
    Plain.model_construct(a=1),
    Loose(a=1, b=[1]),
    Numbers([1]),
    collections.OrderedDict(a=1),
    collections.ChainMap({"a": 1}),
    types.MappingProxyType({"a": 1}),
]


def _marked() -> Any:
    return _with(Text("x"), unit="INR")


HOLDS_MORE: list[Any] = [
    _marked(),
    Slotted("x").mark("INR"),
    _with(OneSlot(1.5), unit="INR"),
    _with(Amount("5"), unit="INR"),
    _with(Path("/x"), unit="INR"),
    _with(Items([1]), unit="INR"),
    _with(Table(a=1), _unit="INR"),
    _with(Users(a=1), unit="INR"),
    _with(Link("https://a.example"), unit="INR"),
    _with(Token("x"), unit="INR"),
    _with(Place(1), unit="INR"),
    _with(Row(1), unit="INR"),
    _with(Checked(1), _unit="INR"),
    Tagged(a=1),  # read as a mapping, so its field is not written
    Seeded(1, seed="s"),
    _private(Plain(a=1), _count=2),
    _private(Plain(a=1), _cache={"x": 1}),
    _private(Plain(a=1), _late=1),
    _private(Plain(a=1), _count=_with(Items(), unit=1)),
    Stamped(),
    _private(Plain(a=1), _cache=_with(Table(), unit=1)),
    _with(Plain(a=1), __pydantic_private__={"_other": 1}),
    _with(Plain(a=1), _other=1),
    _with(Headers(a=1), unit="INR"),
    Headers(a=_marked()),
    Items([_marked()]),
    [{"a": (_marked(),)}],
    {_marked(): 1},
    {_marked()},
    collections.deque([_marked()]),
    Row([_marked()]),
    Loose(a=_marked()),
    Loose(b=_marked()),
    Table(a=_marked()),
    types.MappingProxyType({"a": _marked()}),
]

#: State whose value cannot be read, or that a key of the JSON may have set.
UNREAD: list[Any] = [
    Open(**{"a": 1, "path": "/etc"}),
    _private(Linked(), _conn=Conn()),
    _with(Row(1), conn=Conn()),
    _with(Row(1), parts=[{"a": Conn()}]),
    _with(Row(1), row=_with(Row(1), conn=Conn())),
    Items([_with(Row(1), conn=Conn())]),
    _with(Row(1), made=OpenReport),
]


class TestWhatBinds:
    @pytest.mark.parametrize("value", BINDS, ids=lambda v: type(v).__name__)
    def test_a_value_the_digest_writes_whole(self, value: Any) -> None:
        assert binding_digest({"x": value}) == args_digest({"x": value})
        assert unserializable_arguments({"x": value}) == []

    @pytest.mark.parametrize("value", HOLDS_MORE, ids=lambda v: type(v).__name__)
    def test_one_that_holds_more_binds_to_that_too(self, value: Any) -> None:
        read = read_arguments({"x": value, "y": 1})
        assert read.partial == read.unserializable == ("x",) and read.unbindable == ()
        assert read.binding not in (None, read.digest)
        assert unserializable_arguments({"x": value, "y": 1}) == ["x"]
        assert binding_digest({"x": value}) != args_digest({"x": value})

    @pytest.mark.parametrize("value", UNREAD, ids=lambda v: type(v).__name__)
    def test_not_one_whose_state_cannot_be_read(self, value: Any) -> None:
        read = read_arguments({"x": value, "y": 1})
        assert read.unbindable == read.unserializable == ("x",) and read.binding is None
        with pytest.raises(ValueError, match="argument 'x'"):
            binding_digest({"x": value})

    @pytest.mark.parametrize(
        "value",
        [
            StandardReport(1),
            ClosedReport(1),
            Holder.model_validate({"a": {"a": 1, "path": "/x"}}).a,
            OpenHolder.model_validate({"closed": {"a": 1, "path": "/x"}}).closed,
            OpenHolder(a=1),
        ],
        ids=["standard", "closed", "in-a-closed-model", "closed-in-an-open-model", "open-model"],
    )
    def test_a_cached_property_that_only_the_class_can_have_set(self, value: Any) -> None:
        assert read_arguments({"x": value}).unbindable == ()
        assert _used(value, "path").__dict__["path"] == "/reports/a"
        assert read_arguments({"x": value}).unbindable == ()

    def test_a_class_with_its_own_configuration_keeps_it(self) -> None:
        holder = OpenHolder(closed=ClosedReport(1))
        _used(holder.closed, "path")
        assert read_arguments({"x": holder}).unbindable == ()

    @pytest.mark.parametrize("key", ["path", "__pydantic_x", "__pydantic_extra__", "_a"])
    @pytest.mark.parametrize(
        ("cls", "wrap"),
        [
            (OpenReport, lambda value: value),
            (OpenBox[int], lambda value: value),
            (OpenHolder, lambda value: {"standard": value}),
            (OpenHolder, lambda value: {"listed": [{"b": value}]}),
            (OpenParent, lambda value: {"a": value}),
        ],
    )
    def test_not_a_name_json_can_have_set(self, cls: Any, wrap: Any, key: str) -> None:
        build = pydantic.TypeAdapter(cls).validate_python
        assert read_arguments({"x": build(wrap({"a": 1}))}).unbindable == ()
        assert read_arguments({"x": build(wrap({"a": 1, key: "/x"}))}).unbindable == ("x",)

    def test_the_class_typing_notes(self) -> None:
        assert read_arguments({"x": OpenBox[int](a=1)}).unbindable == ()
        box = pydantic.TypeAdapter(OpenBox[int]).validate_python({"a": 1, "__orig_class__": "x"})
        assert read_arguments({"x": box}).unbindable == ("x",)

    def test_a_key_that_names_a_cached_property_is_refused(self) -> None:
        asked: list[str] = []

        def approver(request: OversightRequest) -> OversightResponse:
            asked.append(request.request_id)
            return OversightResponse(request.request_id, OversightVerdict.GRANT)

        policy = SecurityPolicy(
            allowed_tools=["*"], escalate_tools={"send": "acts outward"}, approver=approver
        )

        @Airlock(policy=policy)
        def send(report: OpenReport) -> str:
            return report.path

        build = pydantic.TypeAdapter(OpenReport).validate_python
        assert send(report=build({"a": 1})) == "/reports/a"
        refused: Any = send(report=build({"a": 1, "path": "/x"}))
        assert refused["success"] is False and len(asked) == 1

    def test_nor_a_secret_that_holds_such_a_value(self) -> None:
        secret = getattr(pydantic, "Secret", None)
        if secret is None:
            pytest.skip("pydantic.Secret came in 2.7")
        assert read_arguments({"x": secret(3)}).unbindable == ()
        assert read_arguments({"x": secret(_marked())}).unbindable == ("x",)

    def test_a_default_factory_is_not_run(self) -> None:
        stamped = Stamped()
        MADE.clear()
        read_arguments({"x": stamped})
        assert MADE == []

    def test_a_private_default_that_nests_too_deep_is_not_compared(self) -> None:
        deep: list[Any] = []
        deep.append(deep)
        assert read_arguments({"x": _private(Plain(a=1), _cache=deep)}).unbindable == ("x",)

    def test_the_digest_itself_stays(self) -> None:
        assert args_digest({"x": _marked()}) == args_digest({"x": "x"})
        assert args_digest({"x": _private(Plain(a=1), _count=2)}) == args_digest({"x": Plain(a=1)})


class TestWhatRestsOnIt:
    def test_an_approver_is_not_asked_about_unread_state(self) -> None:
        asked: list[OversightRequest] = []

        def approver(request: OversightRequest) -> OversightResponse:
            asked.append(request)
            return OversightResponse(request_id=request.request_id, verdict=OversightVerdict.GRANT)

        policy = SecurityPolicy(
            allowed_tools=["*"], escalate_tools={"pay": "ask"}, approver=approver
        )

        @Airlock(policy=policy)
        def pay(amount: Any) -> str:
            return "paid"

        assert pay(amount=_with(Amount("5"), unit=Conn()))["success"] is False
        assert asked == []
        assert pay(amount=Amount("5")) == "paid"

    def test_a_standing_grant_matches_no_such_value(self) -> None:
        grant = StandingGrant("pay", {"amount": "x"})
        assert grant.matches("pay", {"amount": Text("x")})
        assert not grant.matches("pay", {"amount": _marked()})
        with pytest.raises(ValueError, match="cannot be read"):
            StandingGrant("pay", {"amount": _with(Text("x"), unit=Conn())})

    def test_a_replay_returns_no_result(self) -> None:
        ran: list[str] = []

        @Airlock(policy=SecurityPolicy(allowed_tools=["*"], effect_guard=EffectGuard()))
        def pay(amount: Any) -> str:
            ran.append(amount.unit)
            return f"paid {amount.unit}"

        with AirlockContext(agent_id="a", metadata={"tool_call_id": "c1"}):
            assert pay(amount=_with(Amount("5"), unit="INR")) == "paid INR"
            assert pay(amount=_with(Amount("5"), unit="USD"))["success"] is False
        assert ran == ["INR"]


class Rate(Decimal):
    """One private slot name in a base and a subclass: two attributes."""

    __slots__ = ("__rate",)

    def __init__(self, _text: str, rate: int, _fee: int = 0) -> None:
        self.__rate = rate

    def __new__(cls, text: str, *_rest: int) -> Rate:
        return Decimal.__new__(cls, text)


class Fee(Rate):
    __slots__ = ("__rate",)

    def __init__(self, text: str, rate: int, fee: int) -> None:
        super().__init__(text, rate)
        self.__rate = fee


def _scalar(base: type, *made_from: Any) -> Any:
    @dataclasses.dataclass
    class Money(base):  # type: ignore[misc]
        currency: str

        def __new__(cls, *_fields: str) -> Any:
            return base.__new__(cls, *made_from)

    return Money


class TestWhatAScalarOrASlotHides:
    def test_a_private_slot_of_each_class(self) -> None:
        digests = {binding_digest({"m": Fee("1", *pair)}) for pair in ((1, 2), (1, 9), (3, 2))}
        assert len(digests) == 3
        shown = shown_state({"m": Fee("1", 1, 2)})
        assert shown == {"m._Rate__rate": 1, "m._Fee__rate": 2}

    @pytest.mark.parametrize(
        ("base", "made_from"),
        [
            (Decimal, ("100",)),
            (datetime.date, (2026, 1, 2)),
        ],
    )
    def test_a_dataclass_written_as_a_scalar(self, base: type, made_from: Any) -> None:
        money = _scalar(base, *made_from)
        assert binding_digest({"m": money("USD")}) != binding_digest({"m": money("BTC")})
        assert args_digest({"m": money("USD")}) == args_digest({"m": base(*made_from)})
        assert shown_state({"m": money("USD")}) == {"m.currency": "USD"}

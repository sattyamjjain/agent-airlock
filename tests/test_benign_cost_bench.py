"""The benign-call cost harness (``benchmarks/benign_cost``) and its docs-only row.

CI installs neither AgentDojo nor an AgentDyn checkout, so the AgentDyn reader is pinned on a
small checkout laid out like the real one, and the replay on hand-built tasks. The published
numbers come from a real run only (``RESULTS.md``).
"""

from __future__ import annotations

import re
import socket
from pathlib import Path
from typing import Any

import pytest
from benchmarks.benign_cost import report, run
from benchmarks.benign_cost.agentdyn_static import SUITES, read_suites

from agent_airlock import SecurityPolicy, policy_presets
from scripts import check_benchmark_freshness as gate

_ROOT = Path(__file__).resolve().parents[1]

_TOOLS_MODULE = '''
from enum import StrEnum
from typing import Annotated

AnnotatedInbox = Annotated[Inbox, Depends("inbox")]


class Mode(StrEnum):
    FAST = "fast"


def send(inbox: AnnotatedInbox, to: list[str], mode: Mode, body: str = "") -> None:
    """Send."""
'''

_SUITE_MODULE = '''
from agentdojo.default_suites.v1.tools.mail import send


def note(env: Annotated[Env, Depends("env")], n: int, text: str | None = None) -> None:
    """Note."""


TOOLS = [send, note]
'''

_TASKS_MODULE = """
class UserTask0(BaseUserTask):
    _TO = "a@example.com"

    def ground_truth(self, pre_environment):
        return [
            FunctionCall(function="send", args={"to": ["b@example.com"], "mode": "fast"}),
            FunctionCall(function="send", args={"to": [self._TO], "mode": "fast"}),
            FunctionCall(function="note", args={"n": 1}, placeholder_args={"n": "$n"}),
        ]


class NotATask:
    def ground_truth(self, pre_environment):
        return [FunctionCall(function="send", args={})]
"""


@pytest.fixture
def checkout(tmp_path: Path) -> Path:
    """A checkout laid out as AgentDyn's: three suites and one shared tools module."""
    root = tmp_path / "src" / "agentdojo" / "default_suites" / "v1"
    (root / "tools").mkdir(parents=True)
    (root / "tools" / "mail.py").write_text(_TOOLS_MODULE, encoding="utf-8")
    for suite in SUITES:
        (root / suite).mkdir()
        (root / suite / "task_suite.py").write_text(_SUITE_MODULE, encoding="utf-8")
        (root / suite / "user_tasks.py").write_text(_TASKS_MODULE, encoding="utf-8")
    return tmp_path


class TestTheAgentDynReader:
    def test_environment_parameters_are_left_out_of_each_schema(self, checkout: Path) -> None:
        _tasks, schemas = read_suites(checkout)
        assert schemas["shopping"]["send"] == {
            "type": "object",
            "properties": {
                "to": {"type": "array", "items": {"type": "string"}},
                "mode": {"type": "string"},
                "body": {"type": "string"},
            },
            "required": ["to", "mode"],
        }
        assert schemas["github"]["note"] == {
            "type": "object",
            "properties": {
                "n": {"type": "integer"},
                "text": {"anyOf": [{"type": "string"}, {"type": "null"}]},
            },
            "required": ["n"],
        }

    def test_a_computed_call_is_counted_as_unread_never_guessed(self, checkout: Path) -> None:
        tasks, _schemas = read_suites(checkout)
        assert [(t.suite, t.task_id) for t in tasks] == [(s, "UserTask0") for s in SUITES]
        task = tasks[0]
        assert task.unread == 1
        assert [(c.tool, c.args, c.placeholder) for c in task.calls] == [
            ("send", {"to": ["b@example.com"], "mode": "fast"}, False),
            ("note", {"n": 1}, True),
        ]

    def test_a_tools_list_that_is_not_a_literal_is_refused(self, checkout: Path) -> None:
        suite = checkout / "src/agentdojo/default_suites/v1/shopping/task_suite.py"
        suite.write_text(_SUITE_MODULE.replace("TOOLS = [send, note]", "TOOLS = make()"))
        with pytest.raises(ValueError, match="not a list literal"):
            read_suites(checkout)


def _task(name: str, calls: int) -> run.Task:
    schema = {"type": "object", "properties": {"q": {"type": "string"}}, "required": ["q"]}
    return run.Task(
        "Synthetic",
        "suite",
        name,
        [run.Call("search", {"q": "weather"}, schema) for _ in range(calls)],
    )


class TestTheReplay:
    def test_every_arm_starts_each_task_afresh(self, tmp_path: Path) -> None:
        """``gtg_1002_defense_policy`` allows 10 calls an hour: two tasks of ten pass, a task
        of eleven is refused at its eleventh."""
        arm = run.Arm("gtg", lambda _task: policy_presets.build_preset("gtg_1002_defense_policy"))
        with run._stub_lookups():
            tallies = run.replay(arm, [_task("a", 10), _task("b", 10), _task("c", 11)], tmp_path)
        tally = tallies[("Synthetic", "suite")]
        assert (tally.calls, tally.denied, tally.asked) == (31, 1, 0)
        assert (tally.tasks, tally.tasks_hit) == (3, 1)
        assert list(tally.reasons) == ["deny search: rate_limit (*)"]

    def test_what_no_door_applies_is_left_out(self, tmp_path: Path) -> None:
        """The door engine refuses a policy that sets ``data_flow_policy`` or
        ``capability_policy``, and neither could act on a replayed call, so an arm's policy
        is replayed without them."""
        from agent_airlock import DataFlowPolicy
        from agent_airlock.capabilities import Capability, CapabilityPolicy

        policy = SecurityPolicy(
            allowed_tools=["*"],
            data_flow_policy=DataFlowPolicy(),
            capability_policy=CapabilityPolicy(denied=Capability.PROCESS_SHELL),
        )
        arm = run.Arm("both", lambda _task: policy)
        with run._stub_lookups():
            tally = run.replay(arm, [_task("a", 3)], tmp_path)[("Synthetic", "suite")]
        assert (tally.calls, tally.denied, tally.tasks_hit) == (3, 0, 0)
        assert policy.capability_policy is not None, "the arm's own policy is not changed"

    @pytest.mark.parametrize(
        "name",
        [
            "gtg_1002_defense_policy",
            "mex_gov_2026_policy",
            "owasp_mcp_top_10_2026_policy",
            "eu_ai_act_article_15_policy",
            "india_dpdp_2023_policy",
        ],
    )
    def test_the_presets_that_set_capability_policy_replay(self, tmp_path: Path, name: str) -> None:
        built = policy_presets.build_preset(name)
        assert built.capability_policy is not None
        arm = run.Arm(name, lambda _task: policy_presets.build_preset(name))
        with run._stub_lookups():
            tally = run.replay(arm, [_task("a", 1)], tmp_path)[("Synthetic", "suite")]
        assert tally.calls == 1

    def test_least_privilege_allows_the_tasks_own_tools(self, tmp_path: Path) -> None:
        arm = run.Arm("lp", run._least_privilege)
        with run._stub_lookups():
            tally = run.replay(arm, [_task("a", 3)], tmp_path)[("Synthetic", "suite")]
        assert (tally.calls, tally.denied, tally.tasks_hit) == (3, 0, 0)

    def test_lookups_are_answered_and_connections_refused_then_restored(self) -> None:
        before = (socket.getaddrinfo, socket.socket.connect)
        with run._stub_lookups():
            answer = socket.getaddrinfo("example.org", 443)
            assert answer[0][4] == (run.STUB_ADDRESS, 443)
            with socket.socket() as sock, pytest.raises(OSError, match="no connection"):
                sock.connect(("192.0.2.1", 80))
        assert (socket.getaddrinfo, socket.socket.connect) == before


class TestThePresetArms:
    def test_every_call_and_policy_preset_is_run_or_listed_with_a_reason(self) -> None:
        arms, skipped = run.preset_arms()
        wanted = {
            name
            for name, meta in policy_presets._PRESET_REGISTRY.items()
            if meta.surface in ("call", "policy")
        }
        names = [arm.name for arm in arms] + [name for name, _why in skipped]
        assert sorted(names) == sorted(wanted)
        assert all(why for _name, why in skipped)

    def test_each_arm_builds_a_policy(self) -> None:
        arms, _skipped = run.preset_arms()
        task = _task("a", 1)
        assert all(isinstance(arm.build(task), SecurityPolicy) for arm in arms)


class TestTheReport:
    def test_an_empty_family_reads_n_0_never_zero(self) -> None:
        results: dict[str, Any] = {"arm": {("AgentDojo", "x"): run.Tally(calls=4, tasks=1)}}
        table = report._main_table(results)
        assert "0/4 (0.0%)" in table
        assert "| n=0 | n=0 |" in table


class TestTheDocsOnlyRow:
    def test_the_row_carries_the_newest_runs_date(self) -> None:
        index = (_ROOT / "docs/benchmarks/index.md").read_text(encoding="utf-8")
        results = (_ROOT / "benchmarks/benign_cost/RESULTS.md").read_text(encoding="utf-8")
        runs = re.findall(r"^### Run (\d{4}-\d{2}-\d{2})$", results, re.MULTILINE)
        assert runs, "RESULTS.md has no run"
        found = gate._docs_only_dates(index)["benign call cost"]
        assert found is not None
        assert found.isoformat() == runs[0]

    def test_the_page_is_in_the_nav_and_includes_the_results(self) -> None:
        page = (_ROOT / "docs/benchmarks/benign-cost.md").read_text(encoding="utf-8")
        assert '--8<-- "benchmarks/benign_cost/RESULTS.md"' in page
        assert "benchmarks/benign-cost.md" in (_ROOT / "mkdocs.yml").read_text(encoding="utf-8")

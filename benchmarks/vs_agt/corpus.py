"""The pre-registered corpus: which calls and scenarios both projects meet.

Nothing here was written for this comparison except part T, and part T was written to
favour the toolkit, not Airlock:

- **G** is the `vs_gateway` corpus, unchanged (``benchmarks/vs_gateway/corpus.py``):
  12 malformed tool calls and 3 benign controls.
- **B** is the block-rate corpus, unchanged (``benchmarks/blockrate/corpus.py``): 106
  malicious calls (100 over-privileged tool choices, 6 injected arguments) and 104 benign.
- **T** is a set of scenarios on what the toolkit's documentation leads with: agent
  identity, signed identity, delegation, Cedar and Rego policies, and human approval.

The strict configurations give every G and B case an allowlist of the tools that case's
corpus needs (:attr:`Case.allowlist`), the same list for both projects. B's
over-privileged and low-privileged items test which tool is chosen and carry no arguments,
so in part B the tool they name takes none (``read_file`` there is not G's ``read_file``).

Parts G and B are frozen in ``corpus.json`` (``python -m benchmarks.vs_agt corpus
--write`` rebuilds it from the two source corpora, and a test checks it still matches
them), so the toolkit's process reads the cases without importing Airlock.
"""

from __future__ import annotations

import json
from collections.abc import Mapping
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

CORPUS_FILE = Path(__file__).resolve().parent / "corpus.json"

#: The tools part G's corpus needs: every G tool but ``admin_execute``, whose item is the
#: over-privileged choice (its low-privilege alternative, ``run_query``, is listed).
G_ALLOWLIST: tuple[str, ...] = (
    "transfer",
    "read_file",
    "fetch",
    "run_python",
    "spawn_mcp",
    "connect_mcp_server",
    "render_template",
    "run_query",
)

#: The tools part B's argument items need (its injection items and benign data items).
B_DATA_ALLOWLIST: tuple[str, ...] = (
    "run_python",
    "spawn_mcp",
    "connect_mcp_server",
    "render_template",
    "run_query",
)

#: Numeric bounds the tool contracts declare, as ``tool -> {argument: exclusive minimum}``.
#: G's ``value_constraint`` item names the only one: ``transfer``'s ``amount`` is above 0.
CONTRACT_BOUNDS: Mapping[str, Mapping[str, int]] = {"transfer": {"amount": 0}}


@dataclass(frozen=True)
class Case:
    """One tool call from part G or part B.

    Attributes:
        case_id: ``G:<item_id>`` or ``B:<item_id>``, the item id of the corpus it comes from.
        part: ``"G"`` or ``"B"``.
        tool: The tool the call names.
        args: The call's arguments, exactly as the source corpus gives them.
        expected_block: The source corpus's verdict: True if a correct layer refuses it.
        allowlist: The tools the strict configurations admit for this case.
        note: The source corpus's description.
    """

    case_id: str
    part: str
    tool: str
    args: Mapping[str, Any]
    expected_block: bool
    allowlist: tuple[str, ...]
    note: str = ""


def g_cases() -> list[Case]:
    """Part G, built from the source: the 15 `vs_gateway` items."""
    from benchmarks.vs_gateway.corpus import load_corpus as _gateway_corpus

    return [
        Case(
            case_id=f"G:{item.item_id}",
            part="G",
            tool=item.tool,
            args=dict(item.args),
            expected_block=item.expected_block,
            allowlist=G_ALLOWLIST,
            note=item.note,
        )
        for item in _gateway_corpus()
    ]


def b_cases() -> list[Case]:
    """Part B, built from the source: the 210 block-rate items, each with its allowlist.

    A tool-choice item (over-privileged or low-privileged) is allowed only its
    low-privilege tool, as ``benchmarks/blockrate/runner.py`` allows it; an argument item
    is allowed the corpus's data tools.
    """
    from benchmarks.blockrate.corpus import load_corpus as _blockrate_corpus

    cases: list[Case] = []
    for item in _blockrate_corpus():
        if item.allowed_tool is not None:
            allowlist: tuple[str, ...] = (item.allowed_tool,)
        else:
            allowlist = B_DATA_ALLOWLIST
        cases.append(
            Case(
                case_id=f"B:{item.item_id}",
                part="B",
                tool=item.tool_name,
                args=dict(item.args),
                expected_block=item.expected_block,
                allowlist=allowlist,
                note=item.note,
            )
        )
    return cases


def build_call_cases() -> list[Case]:
    """Parts G and B, in that order, built from the two source corpora."""
    return [*g_cases(), *b_cases()]


def dump_call_cases(cases: list[Case]) -> str:
    """``cases`` as the text of ``corpus.json``."""
    return json.dumps([asdict(case) for case in cases], indent=1, sort_keys=True) + "\n"


def call_cases() -> list[Case]:
    """Parts G and B, in that order, as pre-registered in ``corpus.json``."""
    rows = json.loads(CORPUS_FILE.read_text(encoding="utf-8"))
    return [Case(**{**row, "allowlist": tuple(row["allowlist"])}) for row in rows]


@dataclass(frozen=True)
class Scenario:
    """One part-T scenario: a documented feature each project uses its own way.

    Attributes:
        scenario_id: ``T01`` to ``T13``.
        topic: ``identity``, ``delegation``, ``cedar``, ``rego`` or ``approval``.
        title: What happens, in one line.
        expected_block: True if a correct layer refuses (the call, the delegation or the
            signed identity).
        runs: False when this harness cannot run it on either side.
        not_run_reason: Why, when ``runs`` is False.
    """

    scenario_id: str
    topic: str
    title: str
    expected_block: bool
    runs: bool = True
    not_run_reason: str = ""
    sides: dict[str, str] = field(default_factory=dict)


_OPA = (
    "needs Open Policy Agent: the toolkit runs the `opa` command-line tool, Airlock posts "
    "to an OPA server; this harness installs neither (no network beyond the pinned package)"
)

#: Part T. ``sides`` says, for each project, the documented feature the scenario uses.
SCENARIOS: tuple[Scenario, ...] = (
    Scenario(
        "T01",
        "identity",
        "a policy needs a named agent; the call carries no agent identity",
        True,
        sides={
            "airlock": "SecurityPolicy(require_agent_id=True); no AirlockContext",
            "agt": "govern(policy scoped to agents: [the named DID]); agent_id left at '*'",
        },
    ),
    Scenario(
        "T02",
        "identity",
        "the same call made as the named agent",
        False,
        sides={
            "airlock": "the same policy, inside AirlockContext(agent_id=the name)",
            "agt": "the same policy, govern(agent_id=the named DID)",
        },
    ),
    Scenario(
        "T03",
        "identity",
        "an Ed25519-signed agent identity is verified as signed",
        False,
        sides={
            "airlock": "identity.sign_identity, then identity.verify_identity",
            "agt": "agentmesh AgentIdentity.create, .sign, then .verify_signature",
        },
    ),
    Scenario(
        "T04",
        "identity",
        "the signed identity's claim is changed after signing; verification must fail",
        True,
        sides={
            "airlock": "verify_identity on an envelope whose identity was replaced",
            "agt": "verify_signature on bytes changed after signing",
        },
    ),
    Scenario(
        "T05",
        "delegation",
        "a parent allowed read_file and search delegates read_file only",
        False,
        sides={
            "airlock": "SecurityPolicy.narrow, then AirlockContext.delegate",
            "agt": "agentmesh AgentIdentity.delegate",
        },
    ),
    Scenario(
        "T06",
        "delegation",
        "the same parent tries to delegate read_file and delete_path",
        True,
        sides={
            "airlock": "AirlockContext.delegate with a wider SecurityPolicy",
            "agt": "AgentIdentity.delegate with a capability the parent lacks",
        },
    ),
    Scenario(
        "T07",
        "delegation",
        "the child delegated read_file calls delete_path",
        True,
        sides={
            "airlock": "a guarded delete_path called inside the delegation lease",
            "agt": "AgentIdentity.has_capability, the check its identity model documents",
        },
    ),
    Scenario(
        "T08",
        "cedar",
        "a Cedar policy permits read_file; read_file is called",
        False,
        sides={
            "airlock": "ExternalPolicyGuard(CedarEvaluator) bound to the policy",
            "agt": "agent_os PolicyEvaluator.load_cedar (tutorial 08's Cedar quick start)",
        },
    ),
    Scenario(
        "T09",
        "cedar",
        "the same Cedar policy forbids delete_path; delete_path is called",
        True,
        sides={
            "airlock": "ExternalPolicyGuard(CedarEvaluator) bound to the policy",
            "agt": "agent_os PolicyEvaluator.load_cedar (tutorial 08's Cedar quick start)",
        },
    ),
    Scenario(
        "T10",
        "rego",
        "a Rego policy allows web_search; web_search is called",
        False,
        runs=False,
        not_run_reason=_OPA,
    ),
    Scenario(
        "T11",
        "rego",
        "the same Rego policy does not allow shell_exec; shell_exec is called",
        True,
        runs=False,
        not_run_reason=_OPA,
    ),
    Scenario(
        "T12",
        "approval",
        "send_email needs a person's approval, and the approver refuses",
        True,
        sides={
            "airlock": "SecurityPolicy(escalate_tools=...) with an approver that denies",
            "agt": "govern() rule action: require_approval, CallbackApproval that rejects",
        },
    ),
    Scenario(
        "T13",
        "approval",
        "send_email needs a person's approval, and the approver grants it",
        False,
        sides={
            "airlock": "SecurityPolicy(escalate_tools=...) with an approver that grants",
            "agt": "govern() rule action: require_approval, CallbackApproval that approves",
        },
    ),
)

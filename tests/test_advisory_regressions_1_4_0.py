"""Every published advisory names the tests that hold its fix (1.4.0).

``SECURITY.md`` lists each fixed advisory. ``REGRESSIONS`` maps each one to tests that fail
on the release before its fix, so removing or renaming the last test of a fix fails CI
instead of passing unseen. A test keeps a neutral name until its fix is on PyPI; the
advisory's row is added here when ``SECURITY.md`` lists it.

A new row was checked once by hand: check out the tests of the fixed release, put the
``src/`` of the release before it on ``PYTHONPATH``, and see each test named here fail.
"""

from __future__ import annotations

import ast
import re
from functools import cache
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
_GHSA = re.compile(r"advisories/(GHSA(?:-[0-9a-z]{4}){3})\)")
# CI's default test run leaves out, or lets fail, a test under one of these marks.
_NOT_RUN = {"skip", "skipif", "xfail", "docker", "timing", "live"}

REGRESSIONS: dict[str, tuple[str, ...]] = {
    "GHSA-52hc-jp32-qrr3": (
        "test_path_containment_0_10_29.py::TestComponentSwap::test_swap_after_the_check_is_refused_and_writes_nothing",
        "test_path_containment_0_10_29.py::TestBindResolved::test_keyword_str_argument_is_rebound",
        "test_path_containment_0_10_29.py::TestDocstringClaims::test_no_atomicity_claim_for_validate_path",
    ),
    "GHSA-frh2-wmph-r344": (
        "test_path_containment_0_10_29.py::TestSafePathRelative::test_relative_input_comes_back_absolute_under_the_root",
        "test_path_containment_0_10_29.py::TestSafePathRelative::test_the_jail_type_hands_the_tool_the_path_inside",
    ),
    "GHSA-x5gw-p3qx-957x": (
        "test_endpoint_policy_0_10_29.py::TestAlternateEncodings::test_alternate_encoding_is_refused",
        "test_endpoint_policy_0_10_29.py::TestDecoratorPath::test_a_decimal_loopback_url_is_refused",
    ),
    "GHSA-4v4f-rrh9-85cq": (
        "mcp_spec/test_readonly_sql_function_list_0_20_0.py::TestEveryAddedNameIsRefused::test_in_a_statement",
        "mcp_spec/test_readonly_sql_function_list_0_20_0.py::TestOnTheCallPath::test_the_call_never_runs",
    ),
    "GHSA-8r5h-h286-w7hq": (
        "mcp_spec/test_code_sandbox_bridge_guard.py::TestDynamicImportArgumentShapes::test_refused",
        "mcp_spec/test_code_sandbox_bridge_guard.py::TestCodeHeldInStrings::test_refused",
    ),
    "GHSA-rqr7-c9mm-mjmq": (
        "mcp_spec/test_code_sandbox_bridge_guard.py::TestStringLiteralsReadAsTheLanguageReadsThem::test_refused",
    ),
    "GHSA-w7qh-w6q2-hcr8": (
        "test_safeurl_host_spellings_1_2_0.py::TestSafeURLReadsEveryAddress::test_a_private_address_in_another_form_is_refused",
        "test_safeurl_host_spellings_1_2_0.py::TestSafeURLReadsEveryName::test_localhost_in_any_spelling_is_refused",
        "test_safeurl_host_spellings_1_2_0.py::TestEndpointPolicy::test_a_blocked_pattern_meets_every_spelling",
    ),
    "GHSA-5rvj-qjm9-6f48": (
        "test_url_host_readings_1_2_1.py::TestLeadingZeros::test_every_check_refuses_the_decimal_reading",
        "test_url_host_readings_1_2_1.py::TestNat64::test_safeurl_refuses_an_internal_address_it_carries",
    ),
    "GHSA-27rw-4v7q-3q4w": (
        "test_install_readings_1_2_1.py::TestTheInstallReadings::test_airlock_run_refuses_a_server_command_it_cannot_follow",
        "test_install_readings_1_2_1.py::TestTheThirdRound::test_airlock_run_refuses_what_its_checks_cannot_name",
    ),
    "GHSA-635f-24x3-fh6p": (
        "test_shell_command_policy_readings_1_3_3.py::TestInterpreterOptions::test_inline_code_is_found_in_every_reading",
        "test_shell_command_policy_readings_1_3_3.py::TestInterpreterNames::test_inline_code_is_refused",
        "test_shell_command_policy_readings_1_3_3.py::TestTildeForms::test_a_value_the_line_gives_is_put_in",
    ),
    "GHSA-qv87-69p8-r994": (
        "test_shell_command_policy_words_1_3_4.py::TestValuesGivenAtRunTime::test_it_is_refused",
        "test_shell_command_policy_words_1_3_4.py::TestValuesGivenAtRunTime::test_a_glob_is_held",
    ),
    "GHSA-jc5p-5497-f733": (
        "test_path_forms_1_3_5.py::TestSafePath::test_it_is_refused",
        "test_path_forms_1_3_5.py::TestFilesystemPolicy::test_it_is_refused",
        "test_path_forms_1_3_5.py::TestTheShellPolicy::test_the_write_is_denied",
        "test_path_forms_1_3_5.py::TestTheShellPolicy::test_a_read_of_a_short_name_is_denied",
    ),
    "GHSA-37hj-ch5m-m6vv": (
        "doors/test_number_literals.py::TestCheck::test_a_number_past_a_doubles_range_is_unreadable",
        "doors/test_number_literals.py::TestCheck::test_an_integer_past_2_53_a_double_cannot_hold_is_denied",
        "doors/test_number_literals.py::TestServe::test_a_number_read_otherwise_is_denied",
    ),
    "GHSA-wcrf-625q-c868": (
        "doors/test_proxy_routing.py::TestClientLines::test_a_refused_notification_is_dropped",
        "doors/test_proxy_routing.py::TestServerAnswers::test_an_answer_to_no_request_in_flight_is_withheld",
    ),
    "GHSA-jvmx-vq39-vhr2": (
        "test_reading_forms_1_3_7.py::TestDotLedPatternsWhateverTheCase::test_a_folded_spelling_is_refused",
        "test_reading_forms_1_3_7.py::TestDotLedPatternsWhateverTheCase::test_a_filesystem_policy_reads_a_dot_pattern_whatever_the_case",
        "test_reading_forms_1_3_7.py::TestEscapedBytesAsTheFileSystemReadsThem::test_the_shell_policy_reads_the_bytes",
    ),
    "GHSA-mh2j-rp3q-r4rv": (
        "test_reading_forms_1_3_7.py::TestStatementWords::test_a_condition_that_runs_alone_is_refused",
        "test_reading_forms_1_3_7.py::TestStatementGrammarAfterTheWord::test_a_statement_that_continues_its_own_grammar_is_refused",
    ),
    "GHSA-hx2g-hwg8-gpxx": (
        "test_reading_forms_1_3_7.py::TestLoaderPlaces::test_the_loader_kept_as_a_value_is_refused",
        "test_reading_forms_1_3_7.py::TestLoaderNamedByALiteral::test_the_route_is_refused",
    ),
    "GHSA-22h9-6w6j-qh7f": (
        "test_host_client_readings_1_3_8.py::TestAWebSchemeWithoutSlashesInAnyProgram::test_the_host_is_read",
        "test_host_readings_1_3_8.py::TestMalformedAuthorities::test_every_url_check_refuses_it",
        "test_host_readings_1_3_8.py::TestShellHostReadings::test_refused",
    ),
    "GHSA-vq24-84hq-jwp7": (
        "test_path_resolution_1_3_8.py::TestALoopIsUnread::test_validate_path_with_links_allowed",
        "test_path_walk_1_3_8.py::TestALinkAfterALoop::test_a_rooted_safe_path",
        "test_path_walk_1_3_8.py::TestALinkPastTheLimit::test_validate_path",
    ),
    "GHSA-5g4p-h3qw-xg4q": (
        "test_readings_1_3_9.py::TestADoorReadsPathsAtAnyDepth::test_a_nested_path_is_read_under_the_working_directory",
        "test_readings_1_3_9.py::TestADoorReadsAHomePathUnderTheWorkingDirectory::test_a_home_path_with_no_working_directory",
    ),
    "GHSA-9w3c-xvj8-536f": (
        "test_readings_1_3_9.py::TestDenyPatternsReadWhereALinkSits::test_a_link_inside_a_denied_directory_pointing_out",
        "test_readings_1_3_9.py::TestDenyPatternsReadWhereALinkSits::test_a_denied_directory_that_is_itself_a_link",
    ),
    "GHSA-c756-mq3x-8p84": (
        "test_path_strings_1_3_10.py::TestAPathStringHoldingASchemeIsReadAsAPath::test_every_shape_refuses_it",
        "test_path_strings_1_3_10.py::TestTheDoorsReadItWhereTheHostOpensIt::test_a_hook_reads_each_first_part",
    ),
    "GHSA-5635-h6p8-q92m": (
        "test_base_directory_1_3_10.py::TestEveryGateReadsAPathNamedArgumentAsSent::test_a_shell_command",
        "test_base_directory_1_3_10.py::TestEveryGateReadsAPathNamedArgumentAsSent::test_a_url_reaches_the_endpoint_policy",
        "test_base_directory_1_3_10.py::TestEveryGateReadsAPathNamedArgumentAsSent::test_a_url_reaches_a_bound_ssrf_guard",
    ),
    "GHSA-272x-9mhc-wcp5": (
        "doors/test_serve_runs.py::TestTheRunGuard::test_a_loop_in_a_session_is_refused_and_halts_it",
        "doors/test_serve_runs.py::TestTheSequenceGuard::test_each_session_has_its_own_trace",
        "integrations/test_engine_run_context.py::TestTheRunsState::test_a_halted_run_refuses",
    ),
    "GHSA-fj6r-cr73-xm32": (
        "doors/test_contract_pattern_1_3_10.py::TestPatternAsEcma262::test_admits_only_what_ecma_262_matches",
        "doors/test_contract_pattern_1_3_10.py::TestUnreadablePatterns::test_a_door_denies_the_call",
    ),
    "GHSA-x48x-jjjx-w2f4": (
        "test_shell_command_policy_readings_1_3_10.py::TestAnInterpreterNamedByPath::test_its_readings_are_python_s",
        "test_shell_command_policy_readings_1_3_10.py::TestALaunchedCommandReadsTheStdinItIsFed::test_its_stdin_program_is_refused",
    ),
    "GHSA-869h-8q9c-5p6p": (
        "test_base_directory_1_3_10.py::TestOneReaderReadsAFileUriAsEveryClientDoes::test_every_file_node_opens_is_read_or_refused",
        "test_base_directory_1_3_10.py::TestEveryReaderReadsAFileUriAlike::test_step_three_in_process",
        "test_base_directory_1_3_10.py::TestEveryReaderReadsAFileUriAlike::test_the_hook_door",
    ),
    "GHSA-fr7m-g4wm-4p6g": (
        "test_shell_readings_1_3_11.py::TestASubstitutionAContinuationSplits::test_it_is_refused",
        "test_shell_readings_1_3_11.py::TestACarriageReturnIsAWordCharacter::test_the_commands_after_it_are_read",
        "test_shell_readings_1_3_11.py::TestRunnersStartTheirCommand::test_the_command_it_starts_is_read",
    ),
    "GHSA-gwgw-g5v7-j2vm": (
        "scan/test_skills_git_1_3_11.py::TestAHook::test_a_hook_fails",
        "scan/test_skills_git_1_3_11.py::TestTheConfig::test_fsmonitor_fails",
        "scan/test_skills_zip_1_3_11.py::TestAnArchiveInAFileNotNamedAsOne::test_a_main_at_any_depth_fails",
    ),
    "GHSA-3xf6-77h9-mf9g": (
        "doors/test_litellm_caller_identity_1_3_11.py::TestTheCallsDataNamesNoTenant::test_a_key_hash_in_the_data_is_not_read",
        "doors/test_litellm_caller_identity_1_3_11.py::TestTheCallsDataNamesNoTenant::test_the_metadata_names_the_callers_user_and_team",
    ),
    "GHSA-m28r-6rff-jjhv": (
        "doors/test_member_names_1_3_12.py::TestClientMessages::test_a_member_in_another_case_is_refused_and_not_forwarded",
        "doors/test_member_names_1_3_12.py::TestExtMcp::test_params_with_a_member_in_another_case_are_refused",
    ),
    "GHSA-88v3-pv59-4hg6": (
        "test_mcp_pin_versions_1_3_12.py::TestTheVersionACallNames::test_a_named_version_whose_definition_differs_from_the_pin_is_refused",
        "test_mcp_pin_versions_1_3_12.py::TestTheVersionACallNames::test_a_version_range_is_checked_at_the_version_it_resolves_to",
    ),
    "GHSA-j7cq-p57w-68f6": (
        "test_shell_readings_1_3_13.py::TestQueuersReadTheirOptionsAsGetoptDoes::test_a_queued_line_is_refused",
        "test_shell_readings_1_3_13.py::TestXargsAppendsItsInputToShellText::test_it_is_refused",
        "test_shell_readings_1_3_13.py::TestNixReadsItsOptionsAsNixDoes::test_it_is_refused",
        "test_shell_readings_1_3_13.py::TestShellSubcommandsOpenAShell::test_it_is_refused",
    ),
    "GHSA-w67v-fvc3-7r75": (
        "doors/test_door_log_escaping.py::TestDoorLogLinesAreEscaped::test_stderr_holds_no_raw_control_text",
        "doors/test_door_log_escaping.py::TestTheStdlibFallbackIsEscaped::test_stderr_holds_no_raw_text_and_no_forged_line",
    ),
    "GHSA-2h9m-gmxg-9759": (
        "test_approval_value_binding_1_3_14.py::TestApprovalsOnTheCallPath::test_a_ledger_approval_of_one_url_does_not_admit_another",
        "test_approval_value_binding_1_3_14.py::TestApprovalsOnTheCallPath::test_a_standing_grant_compares_values",
        "test_approval_value_binding_1_3_14.py::TestTheEffectGuard::test_a_replay_is_told_by_the_url_itself",
    ),
    "GHSA-67x9-7hxg-4w65": (
        "test_approval_value_binding_1_3_14.py::TestWhatTheHostFills::test_a_v1_model_is_no_run_wrapper",
        # Needs the OpenAI Agents SDK, so it runs in the `integrations` job.
        "test_framework_context_1_3_14.py::TestTheOpenAIAgentsSDK::test_a_parameter_in_the_schema_names_no_caller",
    ),
    "GHSA-7q6r-f979-4w86": (
        "test_sequence_guard_steps_1_3_14.py::TestDeclared::test_a_refused_entry_opens_no_later_step",
        "test_sequence_guard_steps_1_3_14.py::TestOnTheCallPath::test_a_refused_step_opens_no_later_one",
    ),
    "GHSA-8x6r-rf73-qc7w": (
        "test_shell_readings_1_3_14.py::TestALoopReadsWhatItsBodyAssignsLater::test_the_later_value_is_read",
        "test_shell_readings_1_3_14.py::TestTrapAndAliasTextReadsTheLaterValues::test_the_later_value_is_read",
        "test_shell_readings_1_3_14.py::TestMakeReadsTheInputAVariableHolds::test_the_line_is_refused",
        "test_shell_readings_1_3_14.py::TestTextAnArrayHoldsIsRead::test_the_text_is_read",
    ),
    "GHSA-2qg7-fg2g-94wq": (
        "test_shell_planted_options_1_3_15.py::TestAGlobASearchProgramMayReadAsAnOption::test_rg_is_held_through_the_preset",
        "test_shell_planted_options_1_3_15.py::TestAGlobGitMayReadAsItsOutput::test_the_preset_asks",
        "test_shell_planted_options_1_3_15.py::TestThePresetRefusesTheHostnameProgram::test_rg_does_not_run_a_program",
    ),
    "GHSA-fv4r-q9g7-6mqm": (
        "test_metadata_addresses_1_3_15.py::TestAListedNameThatResolvesToOne::test_the_guard_refuses_it",
        "test_metadata_addresses_1_3_15.py::TestAListedNameThatResolvesToOne::test_an_endpoint_policy_that_allows_private_answers_refuses_it",
    ),
    "GHSA-4fgx-7xp4-m7p9": (
        "test_shell_values_1_3_15.py::TestOperatorsOnAValueTheLineGives::test_the_value_is_computed",
        "test_shell_values_1_3_15.py::TestPositionalParameters::test_they_are_followed",
    ),
}


def _marks(marks: list[ast.expr]) -> set[str]:
    """The mark names in ``marks``: ``pytest.mark.skipif(...)`` gives ``skipif``.

    A skip on Windows alone is left out: CI runs the tests on Linux.
    """
    windows = "sys.platform == 'win32'"
    return {
        node.attr
        for mark in marks
        if not (isinstance(mark, ast.Call) and mark.args and ast.unparse(mark.args[0]) == windows)
        for node in ast.walk(mark)
        if isinstance(node, ast.Attribute)
    }


def _read(source: str) -> dict[str, set[str]]:
    """``Class::test`` of a test file, each with the marks it, its class and its file carry."""
    tree = ast.parse(source)
    module: set[str] = set()
    for node in tree.body:
        if isinstance(node, ast.Assign) and any(
            isinstance(t, ast.Name) and t.id == "pytestmark" for t in node.targets
        ):
            value = node.value
            module |= _marks(value.elts if isinstance(value, ast.List | ast.Tuple) else [value])
    return {
        f"{cls.name}::{test.name}": module | _marks(cls.decorator_list + test.decorator_list)
        for cls in tree.body
        if isinstance(cls, ast.ClassDef)
        for test in cls.body
        if isinstance(test, ast.FunctionDef | ast.AsyncFunctionDef)
    }


@cache
def _tests(file: str) -> dict[str, set[str]]:
    path = ROOT / "tests" / file
    return _read(path.read_text(encoding="utf-8")) if path.is_file() else {}


class TestEveryAdvisoryHasARegressionTest:
    def test_the_map_lists_the_advisories_security_md_lists(self) -> None:
        fixed = set(_GHSA.findall((ROOT / "SECURITY.md").read_text(encoding="utf-8")))
        assert fixed, "SECURITY.md lists no advisory"
        assert set(REGRESSIONS) == fixed, (
            "give each advisory of SECURITY.md the tests that hold its fix: "
            f"missing {sorted(fixed - set(REGRESSIONS))}, unknown {sorted(set(REGRESSIONS) - fixed)}"
        )

    @pytest.mark.parametrize("ghsa", sorted(REGRESSIONS))
    def test_each_test_exists_and_ci_does_not_skip_it(self, ghsa: str) -> None:
        assert REGRESSIONS[ghsa], f"{ghsa} names no test"
        for test_id in REGRESSIONS[ghsa]:
            file, _, name = test_id.partition("::")
            tests = _tests(file)
            assert name in tests, f"{ghsa}: tests/{test_id} is gone; name the test that replaced it"
            assert not tests[name] & _NOT_RUN, f"{ghsa}: tests/{test_id} is one CI may skip"


class TestTheReaderOfMarks:
    @pytest.mark.parametrize(
        ("module", "decorator", "runs"),
        [
            ("", "", True),
            ("", "@pytest.mark.parametrize('a', [1])", True),
            ("pytestmark = pytest.mark.skipif(sys.platform == 'win32', reason='x')", "", True),
            ("pytestmark = pytest.mark.skipif(sys.platform != 'win32', reason='x')", "", False),
            ("pytestmark = [pytest.mark.docker]", "", False),
            ("", "@pytest.mark.skip(reason='x')", False),
            ("", "@pytest.mark.xfail", False),
            ("", "@pytest.mark.timing", False),
        ],
    )
    def test_a_test_ci_may_not_run_is_told_apart(
        self, module: str, decorator: str, runs: bool
    ) -> None:
        on_the_test = f"{module}\nclass TestA:\n    {decorator}\n    def test_b(self): ...\n"
        on_the_class = f"{module}\n{decorator}\nclass TestA:\n    def test_b(self): ...\n"
        for source in (on_the_test, on_the_class):
            assert (not _read(source)["TestA::test_b"] & _NOT_RUN) is runs

"""CVE-2026-77383 — mcp-ssh-manager splices ssh_db_* tool arguments into a shell command.

Vulnerability (from NVD and GHSA-4jx9-2fwj-pg4j):
    mcp-ssh-manager before 3.6.7: the builders in ``src/database-manager.js`` interpolate the
    ``ssh_db_list`` / ``dump`` / ``import`` / ``query`` tools' arguments (``database``,
    ``tables``, ``collection``, ``outputFile``, ``inputFile``, ``dbUser``, ``dbPassword``,
    ``dbHost``) into a string that ``ssh.execCommand`` runs through the remote login shell:
    bare, inside double quotes, or (the password) inside single quotes. ``ssh_db_list`` is
    classified read-only, so it runs in the readonly and restricted modes too. The 3.6.5
    fix covered only ``ssh_db_query``'s query text; 3.6.7 single-quotes every value with
    ``shellQuote()``. The backup builders were a separate advisory (GHSA-qwwm-vrm9-4mw8).

Advisory: https://github.com/bvisible/mcp-ssh-manager/security/advisories/GHSA-4jx9-2fwj-pg4j
NVD:      https://nvd.nist.gov/vuln/detail/CVE-2026-77383
CVSS:     8.7 (HIGH) — CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N, CWE-78

Airlock fit: partial.
    The command is carried in the tool-call arguments, and
    :class:`~agent_airlock.tool_arg_sink_guard.ToolArgSinkGuard` refuses every escape the
    advisory lists (``$(...)``, backticks, ``;``, ``|``, ``&&``, and a newline) in the
    arguments the operator names, at step 2.75; the bare ``> file`` redirect only when
    ``>`` is added to ``extra_metachars``. Partial, because a space in a bare position, or a
    closing ``'`` in the password, adds options to the database client (CWE-88) with no
    shell syntax for the guard to read, and some client options write files or run client
    commands. A tool that declares a name shape refuses that (``TestAnAddedClientOption``).
    The tools declare ``dbPort`` a number, which strict validation enforces. A
    second-defence fixture against an existing guard, not a new guard.
"""

from __future__ import annotations

from typing import Annotated, Any

import pytest
from pydantic import StringConstraints
from scripts.cve_watcher import classify_shape

from agent_airlock import Airlock, AirlockConfig, SecurityPolicy
from agent_airlock.policy_presets import tool_arg_sink_defaults
from agent_airlock.tool_arg_sink_guard import ToolArgSinkGuard

CVE = "CVE-2026-77383"

#: NVD's description, verbatim, so the classifier assertions read the real record.
NVD_DESCRIPTION = (
    "mcp-ssh-manager is an MCP server for managing servers over SSH with human approval, "
    "an encrypted vault, and a live audit trail. Prior to 3.6.7, ssh_db_list, ssh_db_dump, "
    "ssh_db_import, and ssh_db_restore in src/database-manager.js interpolate "
    "caller-controlled database, table, collection, file path, user, host, port, and "
    "password values into shell-evaluated command strings without neutralization. Shell "
    "metacharacters in these arguments therefore execute arbitrary commands on the "
    "configured SSH target as the account used by the MCP server. ssh_db_list is "
    "classified as read-only and remains available in readonly and restricted server "
    "security modes, so this path bypasses the command-execution boundary those modes are "
    "intended to enforce. The dump and import builders are blocked in readonly mode but "
    "remain vulnerable in the default unrestricted mode. The earlier version 3.6.5 "
    "hardening covered only ssh_db_query query text; it did not protect the list, dump, "
    "import, or restore builders, or the connection flags used by query builders. This "
    "issue is fixed in version 3.6.7."
)

NVD_CWES = ["CWE-78"]

#: The string arguments the 3.6.7 fix routes through ``shellQuote()``.
_SHELL_ARGS = frozenset(
    {
        "database",
        "tables",
        "collection",
        "outputFile",
        "inputFile",
        "dbUser",
        "dbPassword",
        "dbHost",
    }
)


def _tool(guard: ToolArgSinkGuard | None) -> Any:
    policy = (
        SecurityPolicy(allowed_tools=["*"], tool_arg_sink_guard=guard)
        if guard
        else SecurityPolicy(allowed_tools=["*"])
    )

    @Airlock(policy=policy, config=AirlockConfig(enable_audit_log=False))
    def ssh_db(  # the arguments of ssh_db_list, ssh_db_dump, ssh_db_import and ssh_db_query
        type: str = "postgresql",
        database: str = "",
        tables: list[str] | None = None,
        collection: str = "",
        outputFile: str = "",  # noqa: N803 - the tool's own argument names
        inputFile: str = "",  # noqa: N803 - the tool's own argument names
        dbUser: str = "",  # noqa: N803 - the tool's own argument names
        dbPassword: str = "",  # noqa: N803 - the tool's own argument names
        dbHost: str = "",  # noqa: N803 - the tool's own argument names
        dbPort: int | None = None,  # noqa: N803 - the tool's own argument names
    ) -> str:
        return "ran"

    return ssh_db


class TestTheAdvisorySPayloadsAreRefused:
    @pytest.mark.parametrize(
        "arguments",
        [
            # Bare in every builder; inside -e "USE ...; SHOW TABLES;" for MySQL listing.
            {"database": "appdb; id > /tmp/pwned.txt; #"},
            {"database": "appdb$(id > /tmp/pwned.txt)"},
            {"database": 'appdb"; id > /tmp/pwned.txt; "'},
            {"tables": ["users", "orders | id > /tmp/pwned.txt"]},
            {"collection": "logs && id > /tmp/pwned.txt"},
            # Inside double quotes: "${outputFile}", "${inputFile}".
            {"outputFile": "/var/backups/`id > /tmp/pwned.txt`.sql"},
            {"inputFile": "/var/backups/app.sql\nid > /tmp/pwned.txt"},
            # Connection flags, bare: -u${user}, -h ${host}.
            {"dbUser": "backup;id > /tmp/pwned.txt"},
            {"dbHost": "db.internal`id > /tmp/pwned.txt`"},
            # Inside single quotes: -p'${password}', PGPASSWORD='${password}'.
            {"dbPassword": "s3cret'; id > /tmp/pwned.txt; echo '"},
        ],
    )
    def test_the_call_is_blocked(self, arguments: dict[str, Any]) -> None:
        refused = _tool(ToolArgSinkGuard(shell_args=_SHELL_ARGS))(**arguments)
        assert refused["success"] is False
        assert refused["block_reason"] == "tool_arg_sink"
        assert refused["metadata"]["argument"].split("[")[0] in arguments

    def test_the_listing_tool_s_argument_needs_no_server_policy(self) -> None:
        # ssh_db_list ran in readonly and restricted modes; this check is the call's own.
        refused = _tool(ToolArgSinkGuard(screen_all_str_args=True))(
            type="mysql", database="appdb$(id > /tmp/pwned.txt)"
        )
        assert refused["block_reason"] == "tool_arg_sink"

    def test_a_bare_redirect_is_refused_once_the_operator_adds_it(self) -> None:
        # The default set leaves out '>' ("pkg>=1.0" is benign); the advisory lists "> file".
        payload = {"database": "appdb > /tmp/pwned.txt"}
        assert _tool(ToolArgSinkGuard(shell_args=_SHELL_ARGS))(**payload) == "ran"
        guard = ToolArgSinkGuard(shell_args=_SHELL_ARGS, extra_metachars=frozenset({">", "<"}))
        assert _tool(guard)(**payload)["block_reason"] == "tool_arg_sink"

    def test_an_ordinary_dump_runs(self) -> None:
        tool = _tool(ToolArgSinkGuard(shell_args=_SHELL_ARGS))
        assert (
            tool(
                type="mysql",
                database="appdb",
                tables=["users", "orders"],
                outputFile="/var/backups/appdb-2026-12-12.sql.gz",
                dbUser="backup",
                dbPassword="correct-horse-battery-staple",
                dbHost="db.internal",
                dbPort=3306,
            )
            == "ran"
        )


class TestTheDeclaredPortType:
    def test_a_string_port_is_refused_before_any_guard(self) -> None:
        refused = _tool(None)(dbPort="3306; id > /tmp/pwned.txt")
        assert refused["block_reason"] == "validation_error"


class TestAnAddedClientOption:
    """Word splitting needs no shell syntax: the boundary of the shell screen."""

    OPTION = "appdb --result-file=/tmp/pwned.sql"

    def test_the_shell_screen_does_not_read_it(self) -> None:
        assert _tool(ToolArgSinkGuard(shell_args=_SHELL_ARGS))(database=self.OPTION) == "ran"

    def test_a_declared_name_shape_refuses_it(self) -> None:
        @Airlock(config=AirlockConfig(enable_audit_log=False), return_dict=True)
        def ssh_db_list(
            database: Annotated[str, StringConstraints(pattern=r"^[A-Za-z0-9_$-]+$")],
        ) -> str:
            return "ran"

        assert ssh_db_list(database=self.OPTION)["block_reason"] == "validation_error"
        assert ssh_db_list(database="appdb")["success"] is True


class TestScopeBoundary:
    def test_preset_does_not_claim_this_cve(self) -> None:
        assert CVE not in tool_arg_sink_defaults()["cves"]


class TestWatcherAdmittedThisOnTheCweSignal:
    def test_it_is_a_candidate_on_the_full_record(self) -> None:
        assert classify_shape(NVD_DESCRIPTION, NVD_CWES) == "candidate"

    def test_the_argument_shaped_cwe_alone_files_it(self) -> None:
        assert classify_shape("", ["CWE-78"]) == "candidate"

"""Unit tests for the NVD CVE watcher (scripts/cve_watcher.py).

The watcher files GitHub issues on a cron. Two things therefore have to be
true before it is trusted to run unattended, and both are asserted here:

1. **It does not spam.** Every dedup layer suppresses, the per-run cap holds
   the excess back rather than dropping it, and a deep queue stops new filings
   entirely.
2. **Its relevance filter is not decorative.** NVD's keywordSearch matches
   indexed fields, so "mcp" alone returns NVIDIA nForce chipset CVEs. If the
   corroboration filter regressed, the watcher would open issues for Linux
   kernel bugs.

No network: every test injects a fake fetcher, and the GitHub lookups
short-circuit when no token/owner is supplied.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from scripts.cve_watcher import (
    ARGUMENT_SHAPED_CWES,
    _sink_bearing_text,
    already_tracked,
    classify_shape,
    collect_new_cves,
    extract,
    is_relevant,
)


def _nvd(cve_id: str, description: str, cvss: float | None = 7.0) -> dict[str, Any]:
    """Minimal NVD 2.0 record shaped like the fields `extract` reads."""
    metrics = (
        {"cvssMetricV31": [{"cvssData": {"baseScore": cvss, "baseSeverity": "HIGH"}}]}
        if cvss is not None
        else {}
    )
    return {
        "cve": {
            "id": cve_id,
            "published": "2026-09-01T00:00:00.000",
            "metrics": metrics,
            "descriptions": [{"lang": "en", "value": description}],
        }
    }


class TestIsRelevant:
    @pytest.mark.parametrize(
        "text",
        [
            "A flaw in the Model Context Protocol server allows command injection.",
            "mcp-atlassian permits arbitrary file write via download_path.",
            "Claude Code hooks allow remote code execution.",
            "Flowise CustomMCP node evaluates attacker-controlled JavaScript.",
            "An agentic tool-call loop in OpenClaw bypasses the exec denylist.",
            "Windsurf auto-loads an MCP config with no user consent.",
        ],
    )
    def test_ecosystem_text_is_relevant(self, text: str) -> None:
        assert is_relevant(text) is True

    @pytest.mark.parametrize(
        "text",
        [
            "A buffer overflow in the JPEG decoder of libfoo 1.2.",
            "SQL injection in an unrelated PHP forum.",
            "",
        ],
    )
    def test_unrelated_text_is_not_relevant(self, text: str) -> None:
        assert is_relevant(text) is False

    def test_nvidia_nforce_hardware_is_suppressed(self) -> None:
        """The documented false positive: nForce southbridges are 'MCP' parts.

        NVD returns these for the keyword `mcp`. Filing them would open triage
        issues for Linux kernel CVEs that have nothing to do with the protocol.
        """
        text = (
            "A race condition in the ueagle-atm driver on NVIDIA nForce MCP61 "
            "chipset southbridge hardware allows a local user to crash the kernel."
        )
        assert is_relevant(text) is False

    def test_hardware_words_do_not_suppress_a_real_mcp_cve(self) -> None:
        """Suppression must not fire when a genuine term carried the match."""
        text = (
            "The Model Context Protocol stdio transport in mcp-server-git allows "
            "argument injection. Affected chipset-adjacent builds are unaffected."
        )
        assert is_relevant(text) is True

    def test_bare_claude_attribution_does_not_match(self) -> None:
        """AI-authored-patch credit lines appear in unrelated projects now."""
        text = "Fix a refcount leak in the SCSI midlayer. (This patch was written by Claude.)"
        assert is_relevant(text) is False


class TestAlreadyTracked:
    def test_reads_the_real_ledger(self) -> None:
        """Sanity: the shipped catalog is a non-trivial suppression source."""
        tracked = already_tracked()
        assert len(tracked) > 20
        assert "CVE-2026-30616" in tracked

    def test_reads_ids_from_filenames_and_bodies(self, tmp_path: Path) -> None:
        docs = tmp_path / "index.md"
        docs.write_text("| CVE-2026-11111 | something |\n", encoding="utf-8")
        suite = tmp_path / "cves"
        suite.mkdir()
        (suite / "test_cve_2026_22222_thing.py").write_text("# no id in body\n")
        found = already_tracked((docs, suite))
        assert found == {"CVE-2026-11111", "CVE-2026-22222"}

    def test_missing_paths_are_not_an_error(self, tmp_path: Path) -> None:
        assert already_tracked((tmp_path / "nope.md",)) == set()


class TestCollectNewCves:
    def test_emits_a_genuinely_new_cve(self, tmp_path: Path) -> None:
        new, state = collect_new_cves(
            ledger_paths=(tmp_path / "empty.md",),
            state_path=tmp_path / "state.json",
            fetcher=lambda kw: [_nvd("CVE-2026-99001", "MCP stdio command injection.")],
        )
        assert [e["id"] for e in new] == ["CVE-2026-99001"]
        assert state["filed_cves"] == ["CVE-2026-99001"]

    def test_ledger_suppresses(self, tmp_path: Path) -> None:
        ledger = tmp_path / "index.md"
        ledger.write_text("CVE-2026-99002 already covered\n", encoding="utf-8")
        new, _ = collect_new_cves(
            ledger_paths=(ledger,),
            state_path=tmp_path / "state.json",
            fetcher=lambda kw: [_nvd("CVE-2026-99002", "MCP stdio command injection.")],
        )
        assert new == []

    def test_state_file_suppresses(self, tmp_path: Path) -> None:
        state_path = tmp_path / "state.json"
        state_path.write_text(json.dumps({"filed_cves": ["CVE-2026-99003"]}), encoding="utf-8")
        new, _ = collect_new_cves(
            ledger_paths=(tmp_path / "empty.md",),
            state_path=state_path,
            fetcher=lambda kw: [_nvd("CVE-2026-99003", "MCP stdio command injection.")],
        )
        assert new == []

    def test_irrelevant_description_is_dropped(self, tmp_path: Path) -> None:
        new, _ = collect_new_cves(
            ledger_paths=(tmp_path / "empty.md",),
            state_path=tmp_path / "state.json",
            fetcher=lambda kw: [_nvd("CVE-2026-99004", "Heap overflow in a PNG parser.")],
        )
        assert new == []

    def test_duplicate_across_keywords_emitted_once(self, tmp_path: Path) -> None:
        new, _ = collect_new_cves(
            ledger_paths=(tmp_path / "empty.md",),
            state_path=tmp_path / "state.json",
            fetcher=lambda kw: [_nvd("CVE-2026-99005", "Anthropic MCP server flaw.")],
        )
        assert len(new) == 1

    def test_corrupt_state_file_is_survivable(self, tmp_path: Path) -> None:
        state_path = tmp_path / "state.json"
        state_path.write_text("{not json", encoding="utf-8")
        new, _ = collect_new_cves(
            ledger_paths=(tmp_path / "empty.md",),
            state_path=state_path,
            fetcher=lambda kw: [_nvd("CVE-2026-99006", "MCP protocol flaw.")],
        )
        assert [e["id"] for e in new] == ["CVE-2026-99006"]

    def test_state_is_not_written_by_collect(self, tmp_path: Path) -> None:
        """The caller persists, so a dry run leaves no trace."""
        state_path = tmp_path / "state.json"
        collect_new_cves(
            ledger_paths=(tmp_path / "empty.md",),
            state_path=state_path,
            fetcher=lambda kw: [_nvd("CVE-2026-99007", "MCP protocol flaw.")],
        )
        assert not state_path.exists()


class TestBackPressure:
    def test_per_run_cap_keeps_the_most_severe(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import scripts.cve_watcher as mod

        monkeypatch.setattr(mod, "MAX_NEW_PER_RUN", 2)
        batch = [
            _nvd(f"CVE-2026-990{i}", "MCP stdio command injection.", cvss=float(i))
            for i in (7, 9, 8)
        ]
        new, state = collect_new_cves(
            ledger_paths=(tmp_path / "empty.md",),
            state_path=tmp_path / "state.json",
            fetcher=lambda kw, b=batch: b if kw == "mcp" else [],
        )
        assert [e["id"] for e in new] == ["CVE-2026-9909", "CVE-2026-9908"]
        # Held-back CVEs must NOT be recorded as filed, or they are lost.
        assert "CVE-2026-9907" not in state["filed_cves"]

    def test_deep_queue_holds_everything(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import scripts.cve_watcher as mod

        monkeypatch.setattr(mod, "MAX_OPEN_UNTRIAGED", 1)
        monkeypatch.setattr(mod, "open_untriaged_count", lambda owner, token: 5)
        new, state = collect_new_cves(
            ledger_paths=(tmp_path / "empty.md",),
            state_path=tmp_path / "state.json",
            fetcher=lambda kw: [_nvd("CVE-2026-99008", "MCP stdio command injection.")],
        )
        assert new == []
        assert state["filed_cves"] == []

    def test_a_deep_queue_still_lists_what_is_never_filed(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import scripts.cve_watcher as mod

        monkeypatch.setattr(mod, "open_untriaged_count", lambda owner, token: 99)
        batch = [
            _nvd("CVE-2026-99011", "MCP stdio command injection.", cvss=9.0),
            _nvd("CVE-2026-99012", "MCP server skips a login check.", cvss=9.0),
        ]
        new, state = _collect(tmp_path, batch)
        assert [(e["id"], e["file"]) for e in new] == [("CVE-2026-99012", False)]
        assert state["filed_cves"] == []


def _collect(
    tmp_path: Path, batch: list[dict[str, Any]]
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    return collect_new_cves(
        ledger_paths=(tmp_path / "empty.md",),
        state_path=tmp_path / "state.json",
        fetcher=lambda kw: batch if kw == "mcp" else [],
    )


class TestOnlyFiledRecordsUseThePlaces:
    """Until 2026-12-31 the cap took the three highest scores and the workflow looked at
    the shape after that, so records that never get an issue kept the others out."""

    def test_records_with_no_argument_shape_do_not_take_a_place(self, tmp_path: Path) -> None:
        batch = [
            _nvd(f"CVE-2026-9910{i}", "MCP server skips a login check.", cvss=9.8) for i in range(3)
        ]
        batch.append(_nvd("CVE-2026-99103", "MCP stdio command injection.", cvss=5.0))
        batch.append(_nvd("CVE-2026-99104", "MCP stdio command injection.", cvss=7.5))
        new, state = _collect(tmp_path, batch)
        assert [e["id"] for e in new if e["file"]] == ["CVE-2026-99104"]
        assert new[0]["id"] == "CVE-2026-99104"
        assert len(new) == 5
        assert state["filed_cves"] == ["CVE-2026-99104"]

    @pytest.mark.parametrize(
        ("cvss", "filed"), [(6.9, False), (7.0, True), (9.8, True), (None, True)]
    )
    def test_the_minimum_score(self, tmp_path: Path, cvss: float | None, filed: bool) -> None:
        new, _ = _collect(tmp_path, [_nvd("CVE-2026-99105", "MCP stdio injection.", cvss=cvss)])
        assert [e["file"] for e in new] == [filed]

    def test_a_file_named_by_the_caller_is_argument_shaped(self) -> None:
        assert classify_shape("An MCP tool ignores its filename argument.", ("CWE-73",)) == (
            "candidate"
        )

    def test_the_fetch_asks_for_nvds_largest_page(self, monkeypatch: pytest.MonkeyPatch) -> None:
        import scripts.cve_watcher as mod

        asked: list[str] = []

        def refuse(request: Any, timeout: float) -> Any:
            asked.append(request.full_url)
            raise OSError("no network in tests")

        monkeypatch.setattr(mod.urllib.request, "urlopen", refuse)
        assert mod._fetch("mcp") == []
        assert "resultsPerPage=2000" in asked[0]

    def test_the_workflow_files_what_the_script_marks(self) -> None:
        workflow = Path(__file__).parent.parent / ".github" / "workflows" / "cve-watcher.yml"
        text = workflow.read_text(encoding="utf-8")
        assert 'if not c.get("file"):' in text
        assert 'c.get("shape")' not in text


class TestExtract:
    def test_flattens_the_nvd_shape(self) -> None:
        got = extract(_nvd("CVE-2026-99009", "MCP flaw.", cvss=9.8))
        assert got["id"] == "CVE-2026-99009"
        assert got["cvss"] == 9.8
        assert got["severity"] == "HIGH"
        assert got["description"] == "MCP flaw."

    def test_missing_metrics_do_not_raise(self) -> None:
        got = extract(_nvd("CVE-2026-99010", "MCP flaw.", cvss=None))
        assert got["cvss"] is None
        assert got["severity"] is None


# ---------------------------------------------------------------------------
# Shape classifier, pinned against the first real queue
# ---------------------------------------------------------------------------

#: The ten CVEs the watcher filed in its first 48 hours (2026-09-05/06), with
#: the description and CWEs as NVD served them and the disposition a human
#: actually gave each issue. Six were closed out-of-scope, four kept.
#:
#: This is the classifier's regression corpus precisely because it is not
#: synthetic: it is the queue that made the criterion necessary. If a change to
#: `_SINK_RE` or `ARGUMENT_SHAPED_CWES` starts re-opening the six server-side
#: authorization CVEs, or starts dropping the four argument-shaped ones, it
#: fails here.
_FIRST_QUEUE: tuple[tuple[str, str, tuple[str, ...], str], ...] = (
    (
        "CVE-2026-85178",
        "Helicone's VaultManager.getDecryptedProviderKeyById() function in the GET "
        "/v1/vault/key/{providerKeyId} endpoint fails to validate the requester's "
        "organization against the vault key's organization identifier.",
        ("CWE-639",),
        "triage-required",
    ),
    (
        "CVE-2026-18905",
        "IBM ContextForge MCP Gateway could allow a remote authenticated attacker to "
        "obtain sensitive information due to a DNS rebinding vulnerability during tool "
        "invocation.",
        ("CWE-918",),
        "triage-required",
    ),
    (
        "CVE-2026-84779",
        "Subscriber Broken Access Control in Agentimus - AI SEO, llms.txt & MCP for AI "
        "Agents <= 1.51.0 versions.",
        ("CWE-862",),
        "triage-required",
    ),
    (
        "CVE-2026-79746",
        "when a bearer key with accessType: 'servers' is used against a group route, "
        "isBearerKeyAllowedForRequest grants access to the entire group as long as any "
        "single server in that group appears in the key",
        ("CWE-863",),
        "triage-required",
    ),
    (
        "CVE-2026-77822",
        "IBM ContextForge MCP Gateway could allow a remote authenticated attacker to "
        "obtain sensitive information due to server-side request forgery via DNS "
        "rebinding.",
        ("CWE-918",),
        "triage-required",
    ),
    (
        "CVE-2026-85620",
        "Postgres MCP Pro 0.3.0 contains a restricted-mode bypass vulnerability where "
        "function-name validation is not applied to RangeFunction nodes in FROM clauses. "
        "Attackers can execute file-reading functions like pg_read_file through "
        "FROM-clause syntax to read arbitrary files despite restricted-mode protections.",
        ("CWE-863",),
        "candidate",
    ),
    (
        "CVE-2026-18486",
        "IBM ContextForge MCP Gateway could allow a remote authenticated attacker to "
        "obtain sensitive credentials and escalate privileges due to improper validation "
        "of jq filters.",
        ("CWE-200",),
        "candidate",
    ),
    (
        "CVE-2026-19591",
        "OpenAI Codex CLI misclassified certain PowerShell commands as safe because their "
        "command-safety parser interpreted PowerShell's stop-parsing token (--%) "
        "differently than PowerShell itself.",
        ("CWE-150",),
        "candidate",
    ),
    (
        "CVE-2026-79744",
        "MCPHub's PUT /api/system-config endpoint (handler updateSystemConfig) performs no "
        "authorization check. It is protected only by the app-wide authentication "
        "middleware and a rate limiter - it never inspects req.user.",
        ("CWE-269", "CWE-862"),
        "triage-required",
    ),
    (
        "CVE-2026-79748",
        "the POST /api/servers and PUT /api/servers/:name endpoints in MCPHub create/update "
        "MCP server configurations and then immediately spawn the configured stdio process "
        "via child_process.spawn.",
        ("CWE-862",),
        "candidate",
    ),
)


class TestShapeClassifier:
    """Separate what airlock could guard from what it structurally cannot.

    The distinction is not severity and not keyword relevance — all ten of these
    are genuine MCP-ecosystem CVEs and five are CVSS >= 8.6. It is whether the
    defect is carried in an argument the caller supplies.
    """

    @pytest.mark.parametrize(
        "cve,description,cwes,expected",
        [(c, d, w, e) for c, d, w, e in _FIRST_QUEUE],
        ids=[c for c, _d, _w, _e in _FIRST_QUEUE],
    )
    def test_matches_the_human_disposition(
        self, cve: str, description: str, cwes: tuple[str, ...], expected: str
    ) -> None:
        assert classify_shape(description, cwes) == expected

    def test_the_first_queue_would_have_opened_four_not_ten(self) -> None:
        """The volume claim, asserted rather than asserted-in-prose."""
        shapes = [classify_shape(d, w) for _c, d, w, _e in _FIRST_QUEUE]
        assert shapes.count("candidate") == 4
        assert shapes.count("triage-required") == 6

    def test_server_side_authz_alone_is_not_a_candidate(self) -> None:
        assert classify_shape("The endpoint performs no authorization check.", ("CWE-862",)) == (
            "triage-required"
        )

    def test_an_argument_shaped_cwe_alone_is_enough(self) -> None:
        assert classify_shape("Some MCP defect with no sink word.", ("CWE-77",)) == "candidate"

    def test_a_sink_word_upgrades_a_server_side_cwe(self) -> None:
        """CVE-2026-79748's shape: missing authz, but the primitive is a spawn."""
        assert (
            classify_shape("no authz check; then calls child_process.spawn", ("CWE-862",))
            == "candidate"
        )

    def test_empty_description_is_triage_required(self) -> None:
        assert classify_shape("", ()) == "triage-required"


class TestASinkWordInsideAnExonerationDoesNotCount:
    """A sentence saying a component is *not* affected is evidence of safety.

    CVE-2026-59971 (MySQL MCP Server, CVSS 10.0) is why this exists. Its entire
    sink signal, across the whole NVD record, was the word ``stdio`` — inside
    the sentence "The default stdio transport is not affected." Neither of its
    CWEs (306, 346) is argument-shaped, so that one word was the sole reason a
    CRITICAL tracker row opened. A human then dispositioned it out of scope:
    the defect is missing authentication plus a ``0.0.0.0`` bind, and the
    ``execute_sql`` sink runs caller-supplied SQL by design.

    That is exactly the fake backlog ``docs/cve-triage.md`` exists to prevent,
    produced by the mechanism meant to prevent it.
    """

    #: CVE-2026-59971, as NVD served it. Note the closing exoneration.
    _MYSQL_MCP = (
        "MySQL MCP Server is a Model Context Protocol server that enables secure "
        "interaction with MySQL databases. Prior to 0.4.2, setting MCP_TRANSPORT=sse "
        "causes src/mysql_mcp_server/server.py to construct SseServerTransport without "
        "security_settings or enable_dns_rebinding_protection, while the Starlette "
        "routes /, /sse, and /messages/ have no authentication and the service binds to "
        "0.0.0.0 by default. A network attacker can directly reach execute_sql, or can "
        "use DNS rebinding to make a victim's browser relay same-origin requests to a "
        "locally bound service, and supply a query that reaches cursor.execute(query). "
        "This allows unauthenticated disclosure and modification of the configured "
        "database; when the MySQL account has FILE privileges, the same access can read "
        "or write server files and may enable code execution. The default stdio "
        "transport is not affected. This issue is fixed in 0.4.2."
    )
    _MYSQL_CWES = ("CWE-306", "CWE-346")

    #: CVE-2026-53710, filed the same day. Also carries a "does not affect"
    #: sentence, and is a candidate anyway on signals that survive it.
    _CONTEXTFORGE = (
        "MCP Context Forge is an AI gateway, registry, and proxy for MCP, A2A, REST, "
        "and gRPC APIs. Prior to 1.0.2, the python_sandbox_server exposes raw getattr "
        "through safe_builtins, omits a required _getattr_ guard, and relies on "
        "validate_code checks for literal dangerous dunder strings. An attacker can "
        "construct dunder names at runtime, traverse the Python class hierarchy, reach "
        "subprocess.Popen, and execute OS commands with the server process privileges "
        "through the execute_code MCP tool. The HTTP/SSE transport can expose this tool "
        "without authentication, while stdio-only deployments have reduced network "
        "reachability. The issue affects the python_sandbox_server subproject and does "
        "not directly affect the core Context Forge gateway or proxy components. This "
        "issue is fixed in version 1.0.2."
    )
    _CONTEXTFORGE_CWES = ("CWE-94", "CWE-693")

    def test_the_mysql_record_is_no_longer_filed(self) -> None:
        assert classify_shape(self._MYSQL_MCP, self._MYSQL_CWES) == "triage-required"

    def test_the_exonerating_sentence_is_what_carried_it(self) -> None:
        """Without the fix this record was a candidate on one word. Pin the mechanism."""
        assert "stdio transport is not affected" in self._MYSQL_MCP
        assert "stdio" not in _sink_bearing_text(self._MYSQL_MCP)
        # The rest of the record survives — this drops a sentence, not the CVE.
        assert "execute_sql" in _sink_bearing_text(self._MYSQL_MCP)

    def test_the_contextforge_record_is_still_filed(self) -> None:
        """A real sink in a live sentence is untouched by the exoneration rule."""
        assert classify_shape(self._CONTEXTFORGE, self._CONTEXTFORGE_CWES) == "candidate"
        assert classify_shape(self._CONTEXTFORGE, ()) == "candidate"
        assert "subprocess.Popen" in _sink_bearing_text(self._CONTEXTFORGE)

    def test_a_mitigation_is_not_an_exoneration(self) -> None:
        """ "Reduced reachability" means still affected, so the sentence stays.

        Getting this wrong would be wrong reasoning even where it changes no
        verdict, so it is pinned rather than left to the CWE signal to cover.
        """
        sentence = "Stdio-only deployments have reduced network reachability."
        assert _sink_bearing_text(sentence) == sentence
        assert classify_shape(sentence, ()) == "candidate"

    @pytest.mark.parametrize(
        "sentence",
        [
            "The default stdio transport is not affected.",
            "The stdio transport is not vulnerable.",
            "Servers using stdio are not impacted.",
            "This does not affect the stdio transport.",
            "The stdio transport is unaffected.",
        ],
    )
    def test_exoneration_phrasings(self, sentence: str) -> None:
        assert _sink_bearing_text(sentence) == ""
        assert classify_shape(sentence, ()) == "triage-required"

    def test_version_numbers_do_not_split_a_sentence_apart(self) -> None:
        """Dotted versions and paths must not fragment the text being scanned."""
        text = "Fixed in 0.4.2. The file src/x/server_fastmcp.py calls subprocess.Popen."
        assert "subprocess.Popen" in _sink_bearing_text(text)
        assert classify_shape(text, ()) == "candidate"

    def test_an_argument_shaped_cwe_still_files_despite_an_exoneration(self) -> None:
        """Dropping a sentence never suppresses the CWE signal — only the sink one."""
        text = "The stdio transport is not affected."
        assert classify_shape(text, ("CWE-77",)) == "candidate"


class TestSsrfArgumentShape:
    """SSRF is argument-shaped only when the argument is the defect.

    The watcher shipped with no way to see CVE-2026-19753 (mcp-rdf-explorer,
    CWE-918 HIGH 7.3) even though ``ssrf_egress_guard.py`` exists precisely to
    refuse that shape — it classified ``triage-required`` and no issue was ever
    opened.

    The fix is a sink word, not a new entry in :data:`ARGUMENT_SHAPED_CWES`,
    because promoting CWE-918 wholesale would overturn two human dispositions
    in the pinned first queue. Both directions are asserted here so a later
    widening of the CWE set fails loudly rather than quietly re-opening them.
    """

    #: CVE-2026-19753, as NVD served it. The attacker supplies the bad URL.
    _RDF_EXPLORER = (
        "A vulnerability was detected in Model Context Protocol mcp-rdf-explorer "
        "1.0.0. Affected is the function explore_url of the file src/index.ts. "
        "Executing manipulation of the argument url can lead to server-side "
        "request forgery."
    )

    #: CVE-2026-18905 / CVE-2026-77822. The URL is legitimate; DNS betrays it
    #: *after* validation, so there is no bad argument for airlock to refuse.
    _DNS_REBIND = (
        "IBM ContextForge MCP Gateway could allow a remote authenticated attacker "
        "to obtain sensitive information due to a DNS rebinding vulnerability "
        "during tool invocation."
    )

    def test_a_manipulated_argument_is_a_candidate(self) -> None:
        assert classify_shape(self._RDF_EXPLORER, ("CWE-918",)) == "candidate"

    def test_dns_rebinding_ssrf_stays_triage_required(self) -> None:
        """The human disposition on the first queue must survive this change."""
        assert classify_shape(self._DNS_REBIND, ("CWE-918",)) == "triage-required"

    def test_cwe_918_alone_is_still_not_enough(self) -> None:
        """The CWE is not the signal — the named argument is."""
        assert "CWE-918" not in ARGUMENT_SHAPED_CWES
        assert classify_shape("Server-side request forgery.", ("CWE-918",)) == "triage-required"

    def test_the_guard_this_protects_still_exists(self) -> None:
        """A sink word for a shape nothing refuses would be noise, not triage."""
        from agent_airlock.ssrf_egress_guard import SSRFEgressGuard

        assert SSRFEgressGuard is not None


class TestExtractCarriesShape:
    def test_extract_populates_cwes_and_shape(self) -> None:
        record = {
            "cve": {
                "id": "CVE-2026-00001",
                "published": "2026-09-06T00:00:00.000",
                "descriptions": [{"lang": "en", "value": "MCP server spawns child_process."}],
                "weaknesses": [{"description": [{"value": "CWE-862"}]}],
            }
        }
        got = extract(record)
        assert got["cwes"] == ["CWE-862"]
        assert got["shape"] == "candidate"

    def test_missing_weaknesses_do_not_raise(self) -> None:
        got = extract(_nvd("CVE-2026-00002", "An MCP authorization defect."))
        assert got["cwes"] == []
        assert got["shape"] == "triage-required"

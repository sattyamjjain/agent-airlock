"""Regression tests for store-listing and plugin-manifest drift (v0.5.8+).

The listing copy lives in ``docs/distribution/listing.json`` since 0.12.1 (it was the
body of ``.claude-plugin/marketplace.json``, which Claude Code could not load); the
installable plugin is ``plugins/agent-airlock/``.

The same honesty-bug class that bit v0.5.2 / v0.5.4 / v0.5.7.1 — the
plugin marketplace listing claims numbers that drift the moment new
tests / CVE fixtures / presets land. This module locks the shape so
CI fails before the listing diverges.

Open issue #3 from the v0.5.8 daily prompt.
"""

from __future__ import annotations

import json
import re
import tomllib
from pathlib import Path

import agent_airlock
from agent_airlock import policy_presets
from agent_airlock.sanitizer import _INDIA_LOCALE_PII_TYPES, MaskingStrategy, SensitiveDataType
from tests._hosts import mentions_host

REPO_ROOT = Path(__file__).resolve().parent.parent
MARKETPLACE = REPO_ROOT / "docs" / "distribution" / "listing.json"
MARKETPLACE_MANIFEST = REPO_ROOT / ".claude-plugin" / "marketplace.json"
PLUGIN = REPO_ROOT / "plugins" / "agent-airlock" / ".claude-plugin" / "plugin.json"
PYPROJECT = REPO_ROOT / "pyproject.toml"
README = REPO_ROOT / "README.md"
PRESETS_FILE = REPO_ROOT / "src" / "agent_airlock" / "policy_presets.py"
CVE_DIR = REPO_ROOT / "tests" / "cves"
DIST_DIR = REPO_ROOT / "docs" / "distribution"

# The two docs whose job is to publish a *real* vulnerability-reporting channel.
# `example.com` is RFC-2606-reserved and used legitimately for illustration all
# over the tree (PII-masking examples, placeholder URLs), so this guard is scoped
# to the reporting docs rather than the whole repo — see the test below.
SECURITY_DOCS = [REPO_ROOT / "SECURITY.md", REPO_ROOT / "docs" / "SECURITY.md"]

SRC_DIR = REPO_ROOT / "src" / "agent_airlock"
CLI_DIR = SRC_DIR / "cli"
DOCS_DIR = REPO_ROOT / "docs"
# The not-filed NIST comment draft is a policy document, not a live product
# surface, so it is exempt from the self-branding scan.
_FIREWALL_SCAN_EXCLUDE = (DOCS_DIR / "nist-ai-rmf-v2-comment-2026.md",)
# Affirmative self-branding: phrasings that call agent-airlock ITSELF a firewall.
# Deliberately narrow so legitimate uses stay legal — third-party products
# (LlamaFirewall, Cloudflare/Docker/Azure gateways, "platform firewalls",
# "prompt-firewalls"), the anti-firewall wedge guidance ("not a firewall", "do
# not call it a firewall"), and the arXiv "Anti-Fabrication Firewall" paper title
# do NOT match.
_FIREWALL_SELF_BRAND = re.compile(
    r"\b("
    r"runtime firewall"
    r"|tool[\s-]?call firewall"
    r"|agent(?:ic)? firewall"
    r"|(?:our|my|the pydantic-based|default agent) firewall"
    r"|firewall for mcp"
    r")\b",
    re.IGNORECASE,
)


def _load_marketplace() -> dict:
    return json.loads(MARKETPLACE.read_text(encoding="utf-8"))


def _load_plugin() -> dict:
    return json.loads(PLUGIN.read_text(encoding="utf-8"))


def test_marketplace_file_exists() -> None:
    assert MARKETPLACE.exists(), "docs/distribution/listing.json missing — listing cannot ship"
    assert MARKETPLACE_MANIFEST.exists(), ".claude-plugin/marketplace.json missing"


def test_marketplace_parses_as_json() -> None:
    """Catches a corrupted listing file before submission."""
    _load_marketplace()


def test_proof_points_present() -> None:
    """proof_points must list test count + CVE count + preset count."""
    data = _load_marketplace()
    listing = data.get("listing", {})
    proof = listing.get("proof_points", [])
    joined = " ".join(proof)
    # We don't pin exact numbers (they drift fast) but we DO require
    # the three claims to be structurally present.
    assert re.search(r"\d+\s*tests?", joined, re.IGNORECASE), (
        f"proof_points missing a 'NN tests' claim: {proof!r}"
    )
    assert re.search(r"\d+\s*CVE", joined, re.IGNORECASE), (
        f"proof_points missing a 'NN CVE' claim: {proof!r}"
    )
    assert re.search(r"\d+\s*polic(?:y|ies)|\d+\s*presets?", joined, re.IGNORECASE), (
        f"proof_points missing a preset/policy count: {proof!r}"
    )


def _claimed_cve_count() -> int:
    data = _load_marketplace()
    proof = " ".join(data.get("listing", {}).get("proof_points", []))
    m = re.search(r"(\d+)\s*CVE", proof, re.IGNORECASE)
    return int(m.group(1)) if m else 0


# tests/cves/ modules that are NOT tied to a specific disclosed CVE / advisory.
# Everything else in the directory reproduces one external disclosure; the Metis
# corpus is an internal block-rate regression, so it must not inflate a "CVE /
# advisory" count.
_NON_DISCLOSURE_CVE_MODULES = {"test_metis_inspired_corpus_2026_05_18"}


def _cve_regression_module_count() -> int:
    """Canonical count of CVE / advisory regression modules under ``tests/cves/``.

    The old counter globbed only ``test_cve_*.py`` (30), silently dropping the
    ``test_ghsa_*`` / ``test_ox_*`` modules and CVE regressions named after their
    subject rather than the ``test_cve_`` prefix (e.g.
    ``test_vercel_contextai_oauth``, and ``test_azure_mcp_cve_2026_32211`` until it was
    renamed to ``test_cve_2026_32211_*`` in v0.10.10). Every
    ``test_*.py`` in the directory reproduces a disclosed CVE / advisory and
    asserts an airlock primitive blocks it, EXCEPT the internal-corpus modules in
    ``_NON_DISCLOSURE_CVE_MODULES``. This is the single number every published
    surface (marketplace proof point, README ASI04) is fenced against.
    """
    if not CVE_DIR.is_dir():
        return 0
    return sum(
        1
        for f in CVE_DIR.glob("test_*.py")
        if f.is_file() and f.stem not in _NON_DISCLOSURE_CVE_MODULES
    )


def _readme_cve_count() -> int:
    text = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
    m = re.search(r"(\d+)\s*CVE\s*/\s*advisory regression tests", text)
    return int(m.group(1)) if m else 0


def test_cve_count_is_honest() -> None:
    """One canonical CVE / advisory count, fenced across every published surface.

    The bug this replaces: three surfaces disagreed — README ASI04 said "11+ CVEs
    tracked", marketplace.json said "30 CVE regression tests", and the directory
    held 37 disclosed-CVE / advisory regression modules. The count is now derived
    programmatically (``_cve_regression_module_count``) and BOTH the marketplace
    proof point and the README ASI04 cell must carry exactly that number, so they
    cannot drift from each other or from the suite. Add a CVE regression module
    and this fails until both surfaces are bumped.
    """
    actual = _cve_regression_module_count()
    assert _claimed_cve_count() == actual, (
        f"marketplace CVE proof point ({_claimed_cve_count()}) != actual regression "
        f"modules ({actual}) under {CVE_DIR}. Update the proof point."
    )
    assert _readme_cve_count() == actual, (
        f"README ASI04 CVE count ({_readme_cve_count()}) != actual regression modules "
        f"({actual}). Say '{actual} CVE/advisory regression tests'."
    )


def _pyproject_fail_under() -> int:
    text = (REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8")
    m = re.search(r"fail_under\s*=\s*(\d+)", text)
    assert m, "pyproject.toml has no [tool.coverage.report] fail_under"
    return int(m.group(1))


def _ci_cov_fail_under() -> int:
    text = (REPO_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    m = re.search(r"--cov-fail-under=(\d+)", text)
    assert m, "ci.yml no longer passes --cov-fail-under"
    return int(m.group(1))


def _marketplace_claimed_floor() -> int:
    proof = " ".join(_load_marketplace().get("listing", {}).get("proof_points", []))
    m = re.search(r"floor\s*(\d+)\s*%", proof)
    return int(m.group(1)) if m else 0


def test_coverage_floor_is_consistent() -> None:
    """The published 'CI-enforced floor' must equal what CI actually enforces.

    Two floors disagreed: ``[tool.coverage.report] fail_under = 82`` (the intended
    floor from the v0.5.4 honesty sweep, applied locally) but ci.yml passed
    ``--cov-fail-under=80`` on the command line, which overrides the config for
    the CI run — so CI enforced 80 while the config claimed 82, and the
    marketplace repeated the stale 80. This binds all three: the pytest override
    in CI, the coverage config, and the marketplace 'floor NN%' proof point must
    be the same number.
    """
    ci = _ci_cov_fail_under()
    cfg = _pyproject_fail_under()
    claimed = _marketplace_claimed_floor()
    assert ci == cfg == claimed, (
        f"coverage floor disagreement: ci.yml --cov-fail-under={ci}, "
        f"pyproject fail_under={cfg}, marketplace proof point floor={claimed}%. "
        "All three must match (the CLI --cov-fail-under overrides the config, so it "
        "is the number CI truly enforces)."
    )


def _actual_preset_count() -> int:
    """The real registry size via the discovery API, not a regex.

    ``len(policy_presets.list_active())`` (policy_presets.py) is what discovery
    actually surfaces, so the count cannot drift from a hand-maintained regex that
    over- or under-matches ``def`` lines.
    """
    return len(policy_presets.list_active())


def test_preset_count_is_honest() -> None:
    """Two-sided honesty gate on the preset claim (see ``test_cve_count_is_honest``).

    The listing had been claiming 31 presets against a live registry of 61.
    """
    data = _load_marketplace()
    proof = " ".join(data.get("listing", {}).get("proof_points", []))
    m = re.search(r"(\d+)\s*(?:polic(?:y|ies)|presets?)", proof, re.IGNORECASE)
    assert m, f"proof_points missing a preset/policy count: {proof!r}"
    claimed = int(m.group(1))
    actual = _actual_preset_count()
    assert claimed <= actual, (
        f"marketplace over-claims presets: claims {claimed} but only {actual} live "
        f"in policy_presets.list_active()."
    )
    assert claimed >= 0.9 * actual, (
        f"marketplace under-claims presets: claims {claimed} against {actual} in "
        f"policy_presets.list_active() (>10% stale)."
    )


def test_plugin_version_matches_package() -> None:
    """The guard that would have caught the 0.5.0-vs-0.8.x drift months ago:
    plugin.json version must equal ``agent_airlock.__version__`` (single source of
    truth), so a version bump can never leave the published listing stale."""
    plugin = _load_plugin()
    assert plugin.get("version") == agent_airlock.__version__, (
        f"plugin.json version {plugin.get('version')!r} != "
        f"agent_airlock.__version__ {agent_airlock.__version__!r} — bump both together."
    )


def _self_describing_strings() -> list[str]:
    """Fields where the manifests describe agent-airlock ITSELF, not third parties."""
    plugin = _load_plugin()
    listing = _load_marketplace().get("listing", {})
    out: list[str] = []
    for key in ("summary", "description"):
        value = plugin.get(key)
        if isinstance(value, str):
            out.append(value)
    for key in ("keywords", "tags"):
        out.extend(str(x) for x in plugin.get(key, []))
    manifest = json.loads(MARKETPLACE_MANIFEST.read_text(encoding="utf-8"))
    description = manifest.get("metadata", {}).get("description")
    if isinstance(description, str):
        out.append(description)
    for entry in manifest.get("plugins", []):
        out.append(str(entry.get("description", "")))
        out.extend(str(x) for x in entry.get("tags", []))
    tagline = listing.get("tagline")
    if isinstance(tagline, str):
        out.append(tagline)
    for key in ("feature_bullets", "why_this_plugin"):
        out.extend(str(x) for x in listing.get(key, []))
    return out


def test_manifests_do_not_self_brand_as_firewall() -> None:
    """v0.8.55 dropped the 'firewall' self-branding (the term collides with what MCP
    gateways / WAFs do). The published manifests are the last surface that can
    silently reintroduce it. Referring to OTHER people's firewalls / gateways stays
    legal — this scans only agent-airlock's self-describing fields."""
    offenders = [s for s in _self_describing_strings() if "firewall" in s.lower()]
    assert not offenders, (
        f"manifest describes agent-airlock itself as a 'firewall' (dropped in v0.8.55): {offenders}"
    )


def test_self_description_makes_no_unqualified_deny_by_default_claim() -> None:
    """The library is not deny-by-default as it ships: a ``SecurityPolicy``, capability
    gates and the other layers are opt-in, and ``@Airlock()`` with no policy checks no tool
    name. Until 0.10.29 the manifests, the package docstring, CLAUDE.md and the listing
    drafts under ``docs/distribution/`` said "deny-by-default" anyway (corrected on
    scadastrangelove/awesome-ai-security-tools#154). Since 0.20.0 a ``SecurityPolicy`` is
    deny-by-default (its empty allowlist refuses every tool), so a self-description may use
    the phrase only in a string, or a draft's line, that names the policy: ``SecurityPolicy``
    or ``default_deny`` (until 0.20.0 only ``default_deny=True`` qualified it)."""
    pyproject = tomllib.loads(PYPROJECT.read_text(encoding="utf-8"))
    draft_lines = [
        line
        for draft in sorted(DIST_DIR.glob("*.md"))
        for line in draft.read_text(encoding="utf-8").splitlines()
    ]
    texts = [
        *_self_describing_strings(),
        agent_airlock.__doc__ or "",
        pyproject["project"]["description"],
        *draft_lines,
    ]
    offenders = [
        text
        for text in texts
        if re.search(r"deny[- ]by[- ]default", text, re.IGNORECASE) and not _names_the_policy(text)
    ]
    assert not offenders, (
        f"a self-description calls agent-airlock deny-by-default without naming "
        f"the SecurityPolicy it describes: {offenders}"
    )


def _names_the_policy(text: str) -> bool:
    return "SecurityPolicy" in text or "default_deny" in text


def test_the_deny_by_default_qualifier_needs_the_policy_named() -> None:
    """The gate's qualifier, both ways: a blanket claim fails, one naming the policy passes."""
    assert not _names_the_policy("agent-airlock is deny-by-default")
    assert not _names_the_policy("a deny-by-default contract layer for tool calls")
    assert _names_the_policy("a deny-by-default SecurityPolicy allowlist")
    assert _names_the_policy("deny-by-default with SecurityPolicy(default_deny=True)")


def test_manifests_make_no_unqualified_zero_dep_claim() -> None:
    """The plugin/marketplace manifests are registry pages too — rendered with no room
    for a footnote, exactly like the PyPI summary
    (test_public_metadata.py::test_summary_makes_no_unqualified_zero_dep_claim). A bare
    'zero-dep' must be qualified by 'Pydantic' in the same string, or not appear."""
    variants = ("zero-dep", "zero dep", "zerodep", "zero-dependency", "zero dependencies")
    offenders = [
        s
        for s in _self_describing_strings()
        if any(v in s.lower() for v in variants) and "pydantic" not in s.lower()
    ]
    assert not offenders, (
        "plugin/marketplace manifest carries an unqualified zero-dep claim (a registry "
        f"page has no footnote — say 'Pydantic-only'): {offenders}"
    )


def test_cli_copy_never_says_firewall() -> None:
    """Shipped CLI copy is agent-airlock describing itself to users — it must never
    use 'firewall'. v0.8.57 still printed 'Unsealed: No tool-call firewall' from
    ``airlock verify``. The CLI has no reason to name a third-party firewall, so
    the bare word is banned outright here."""
    offenders: list[str] = []
    for path in sorted(CLI_DIR.rglob("*.py")):
        for lineno, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            if "firewall" in line.lower():
                offenders.append(f"{path.relative_to(REPO_ROOT)}:{lineno}: {line.strip()}")
    assert not offenders, (
        "'firewall' in shipped CLI copy — rewrite onto the tool-call contract wedge:\n"
        + "\n".join(offenders)
    )


def test_shipped_source_and_docs_do_not_self_brand_as_firewall() -> None:
    """Extend the manifest guard to shipped source docstrings and docs/.

    The v0.8.55 rename dropped 'firewall' self-branding, but stragglers survived
    in module docstrings (``mcp_spec/session_guard.py``), a regulatory draft, and
    launch/benchmark docs. This scans ``src/agent_airlock`` and ``docs/`` for
    affirmative self-branding only (see ``_FIREWALL_SELF_BRAND``), so naming other
    people's firewalls/gateways and the anti-firewall wedge copy stay legal.
    """
    offenders: list[str] = []
    roots = [SRC_DIR.rglob("*.py"), DOCS_DIR.rglob("*.md")]
    for paths in roots:
        for path in sorted(paths):
            if any(str(path).startswith(str(ex)) for ex in _FIREWALL_SCAN_EXCLUDE):
                continue
            for lineno, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
                if _FIREWALL_SELF_BRAND.search(line):
                    offenders.append(f"{path.relative_to(REPO_ROOT)}:{lineno}: {line.strip()}")
    assert not offenders, (
        "agent-airlock self-brands as a 'firewall' in shipped source/docs — rewrite "
        "onto the tool-call contract / least-privilege wedge (see "
        "docs/distribution/README-WEDGE.md):\n" + "\n".join(offenders)
    )


def test_security_docs_publish_no_example_com_contact() -> None:
    """SECURITY.md / docs/SECURITY.md must give a *real* reporting channel.

    A fake ``example.com`` contact actually shipped: through v0.8.57 the security
    address was ``sattyamjain@example.com`` — an RFC-2606 reserved domain that
    nobody reads, so a responsibly-disclosed vulnerability would have bounced.
    This locks the reporting docs against that regression. It is scoped to those
    two files on purpose: ``example.com`` is legitimate illustration elsewhere in
    the tree (sanitizer/PII examples, placeholder URLs), so a repo-wide ban would
    flag ~30 correct uses. The reporting docs are the only surface where an
    ``example.com`` string is a bug rather than an example.
    """
    offenders: list[str] = []
    for doc in SECURITY_DOCS:
        if not doc.is_file():
            continue
        for lineno, line in enumerate(doc.read_text(encoding="utf-8").splitlines(), 1):
            if mentions_host(line, "example.com"):
                offenders.append(f"{doc.relative_to(REPO_ROOT)}:{lineno}: {line.strip()}")
    assert not offenders, (
        "fake example.com contact in a security-reporting doc — replace with the real "
        "channel (GitHub Security Advisories / maintainer email):\n" + "\n".join(offenders)
    )


def _exported_zero_arg_preset_factories() -> list[str]:
    """``__all__`` names that are module-level factories callable with no args.

    This is the set every enumeration surface (``airlock graph``, the OWASP
    coverage matrix) is *supposed* to see. Classes (``PresetMeta``,
    ``*Blocked``/``*Error``), eagerly-built default instances (``UPPER_SNAKE``),
    and check predicates that demand positional args (``*_check``,
    ``is_destructive_tool``) are excluded — they are not zero-arg factories.
    ``list_active`` itself is excluded.
    """
    import inspect

    out: list[str] = []
    for name in policy_presets.__all__:
        if name == "list_active":
            continue
        obj = getattr(policy_presets, name, None)
        if not inspect.isfunction(obj):
            continue
        try:
            sig = inspect.signature(obj)
        except (TypeError, ValueError):
            continue
        has_required_positional = any(
            p.kind in (inspect.Parameter.POSITIONAL_ONLY, inspect.Parameter.POSITIONAL_OR_KEYWORD)
            and p.default is inspect.Parameter.empty
            for p in sig.parameters.values()
        )
        if has_required_positional:
            continue
        out.append(name)
    return out


def test_all_exported_zero_arg_presets_are_registered() -> None:
    """Every ``__all__``-exported zero-arg preset factory must appear in
    ``list_active()``.

    v0.8.57 shipped a ``list_active`` that discovered presets by a name-suffix
    heuristic (admit ``*_policy`` / ``*_defaults`` / ``*_caps`` / ``*_2026_04``).
    Ten shipped, exported presets with off-pattern names — ``lan_unauth_mcp_guard``,
    ``apply_india_dpdp_2023``, ``mobile_mcp_intent_guard_2026_05``,
    ``oauth_state_injection_guard``, ``high_value_action_deny_by_default``, and
    five CVE presets — were silently dropped from ``airlock graph`` and the OWASP
    matrix despite the function calling itself the 'single source of truth'.

    ``list_active`` is now backed by an explicit ``@preset`` registry, so this
    guard binds the public surface to the enumerated surface: add a preset to
    ``__all__`` without ``@preset`` and this fails, rather than the preset
    quietly disappearing from every enumeration.
    """
    exported = set(_exported_zero_arg_preset_factories())
    active = {m.factory_name for m in policy_presets.list_active()}
    missing = sorted(exported - active)
    assert not missing, (
        f"{len(missing)} __all__-exported zero-arg preset factories are not in "
        f"list_active() — decorate them with @preset:\n" + "\n".join(missing)
    )


def _pyproject_description() -> str:
    with PYPROJECT.open("rb") as fh:
        return str(tomllib.load(fh)["project"]["description"])


def _badge_test_count() -> int:
    """The test count the README TEST-BADGE is generated from."""
    block = re.search(
        r"<!-- TEST-BADGE-START -->(.*?)<!-- TEST-BADGE-END -->",
        README.read_text(encoding="utf-8"),
        re.DOTALL,
    )
    assert block, "README TEST-BADGE block missing"
    m = re.search(r"\*\*Test suite:\*\*\s*([\d,]+)\s*tests", block.group(1))
    assert m, "could not parse the TEST-BADGE test count"
    return int(m.group(1).replace(",", ""))


def _wedge_pypi_quote() -> str:
    """The blockquote under '## PyPI description' in README-WEDGE.md, joined."""
    after = (DIST_DIR / "README-WEDGE.md").read_text(encoding="utf-8")
    after = after[after.index("## PyPI description") :]
    quote: list[str] = []
    for line in after.splitlines():
        if line.startswith(">"):
            quote.append(line.lstrip("> ").rstrip())
        elif quote:  # first blockquote after the heading has ended
            break
    return " ".join(quote)


def test_wedge_description_is_byte_identical_to_pyproject() -> None:
    """The description quoted in README-WEDGE.md must equal ``[project].description``
    verbatim.

    The drafts here get pasted into third-party awesome-* lists and then never
    updated. When the PyPI summary was sharpened to "Pydantic-only" (0.8.62) the
    wedge copy still said "zero-dep" — a retracted claim shipping to every listing.
    Same fencing as ``test_cve_count_is_honest``: lock the copy to the live source.
    """
    assert _wedge_pypi_quote() == _pyproject_description(), (
        "README-WEDGE.md PyPI-description quote has drifted from pyproject "
        f"[project].description.\n  quote:     {_wedge_pypi_quote()!r}\n  pyproject: "
        f"{_pyproject_description()!r}"
    )


def test_distribution_test_counts_match_the_badge() -> None:
    """Every test count in ``docs/distribution/*.md`` must equal the TEST-BADGE value.

    The drafts quoted a count from v0.8.47 (3,409) long after the badge moved on.
    The count appears there only as a comma-grouped integer, so this asserts every
    such number equals what the badge is generated from — fail until refreshed.
    """
    badge = _badge_test_count()
    count_re = re.compile(r"\b(\d{1,3}(?:,\d{3})+)\b")
    offenders: list[str] = []
    for md in sorted(DIST_DIR.glob("*.md")):
        for lineno, line in enumerate(md.read_text(encoding="utf-8").splitlines(), 1):
            for m in count_re.finditer(line):
                n = int(m.group(1).replace(",", ""))
                if n != badge:
                    offenders.append(
                        f"{md.relative_to(REPO_ROOT)}:{lineno}: {n:,} != badge {badge:,}"
                    )
    assert not offenders, (
        "docs/distribution test count(s) drifted from the README TEST-BADGE "
        f"({badge:,}); refresh to the badge value:\n" + "\n".join(offenders)
    )


def _badge_version() -> str:
    """The release the README TEST-BADGE names (``**vX.Y.Z**``)."""
    block = re.search(
        r"<!-- TEST-BADGE-START -->(.*?)<!-- TEST-BADGE-END -->",
        README.read_text(encoding="utf-8"),
        re.DOTALL,
    )
    assert block, "README TEST-BADGE block missing"
    m = re.search(r"\*\*v(\d+\.\d+\.\d+)\*\*", block.group(1))
    assert m, "could not parse the TEST-BADGE version"
    return m.group(1)


def test_distribution_test_count_versions_match_the_badge() -> None:
    """A release named beside a test count in ``docs/distribution/*.md`` must be the one
    the TEST-BADGE names. The count itself was gated, but README-WEDGE.md said "As of
    v1.3.2 it is 24,008" two releases after the badge moved to v1.3.4, since the parity
    test reads numbers only. Both spellings the drafts use are read: ``(vX.Y.Z = N)`` and
    ``As of vX.Y.Z it is N``, across a blockquote's line break."""
    version = _badge_version()
    label_re = re.compile(r"v(\d+\.\d+\.\d+)(?:\s*=\s*|[\s>]*it\s+is\s+)\**\d{1,3}(?:,\d{3})+")
    offenders: list[str] = []
    seen = 0
    for md in sorted(DIST_DIR.glob("*.md")):
        for m in label_re.finditer(md.read_text(encoding="utf-8")):
            seen += 1
            if m.group(1) != version:
                offenders.append(f"{md.relative_to(REPO_ROOT)}: v{m.group(1)} != v{version}")
    assert seen, "no versioned test count found in docs/distribution; the pattern is stale"
    assert not offenders, (
        f"a test count in docs/distribution names another release than the badge "
        f"(v{version}):\n" + "\n".join(offenders)
    )


def test_proof_point_test_count_matches_the_badge() -> None:
    """The marketplace test-count proof point must equal the README TEST-BADGE value.

    It read "3,749 tests passing at 86.85% measured coverage" while the badge said
    4,624 tests at 87.51%, and nothing compared the two. The measured-coverage figure
    moves on every release and is gone; the count is pinned the way the distribution
    drafts are. It said "N tests passing" until the suite gained strict xfails
    (CVE-2026-102911, deferred), which are collected and counted but do not pass, so
    it now says "N tests", as the badge does.
    """
    proof = " ".join(_load_marketplace().get("listing", {}).get("proof_points", []))
    m = re.search(r"([\d,]+)\s+tests\b", proof)
    assert m, f"proof_points missing an 'N tests' claim: {proof!r}"
    assert int(m.group(1).replace(",", "")) == _badge_test_count(), (
        "marketplace test count drifted from the README TEST-BADGE; refresh it"
    )


def test_feature_bullets_carry_no_test_or_cve_count() -> None:
    """Counts of tests or CVEs belong in the gated proof points, not the feature bullets.

    A bullet said "CVE regression suite: 30 tests" long after the gated proof point said
    47. No test read the bullets, so it never failed.
    """
    bullets = _load_marketplace().get("listing", {}).get("feature_bullets", [])
    offenders = [b for b in bullets if re.search(r"\d[\d,]*\s+(?:tests?|CVEs?)\b", b)]
    assert not offenders, f"move these counts into proof_points: {offenders}"


def test_sanitizer_bullet_counts_match_the_code() -> None:
    """The output-sanitisation bullet's numbers are read off the enums, not remembered.

    It said "12 PII / secret types" against 17 ``SensitiveDataType`` members.
    """
    bullets = " ".join(_load_marketplace().get("listing", {}).get("feature_bullets", []))
    m = re.search(
        r"(\d+) PII / secret types \((\d+) of them India-locale, opt-in\), "
        r"(\d+) masking strategies",
        bullets,
    )
    assert m, f"sanitisation bullet not found in: {bullets!r}"
    assert int(m.group(1)) == len(SensitiveDataType)
    assert int(m.group(2)) == len(_INDIA_LOCALE_PII_TYPES)
    assert int(m.group(3)) == len(MaskingStrategy)

"""Poll NVD for MCP-ecosystem CVEs that agent-airlock does not yet cover.

Writes a JSON list to stdout of CVEs that are **not** already recorded in
this repo's CVE ledger, in the persistent watcher state file, or in an
existing ``cve-response`` issue. Each entry carries ``file``: true for the
ones that open an issue (argument-shaped, and scored at least
``MIN_FILED_CVSS`` or not scored yet), which come first. The others are only
listed in the run summary. Exits 0 either way; the caller branches on whether
stdout is an empty list, and then on ``file``.

Used by ``.github/workflows/cve-watcher.yml``.

Uses NVD REST API 2.0. ``NVD_API_KEY`` is optional but recommended —
without it the rate limit is 5 requests / 30s, which is why the query
keyword list below is kept deliberately short.

Provenance
----------
The *mechanism* here — NVD keyword feed, layered dedup, a description
corroboration filter, back-pressure caps — is shared with the sibling
repo ``agent-audit-kit``'s watcher, which is where those lessons were
learned in production. The *content* is this repo's own:

* ``QUERY_KEYWORDS`` and ``_RELEVANCE_RE`` are derived from what
  ``docs/cves/`` actually tracks, not from audit-kit's rule set. Notably
  ``langchain``/``langgraph`` are **not** included: agent-airlock ships
  LangChain integrations but its CVE catalog contains no LangChain
  advisory, so querying for them would file issues for CVEs this repo has
  no guard story for.
* The ledger is ``docs/cves/index.md`` plus everything under ``tests/cves/``: the name of
  every file there, fixtures included, and the text of every ``.md`` and ``.py`` file, so
  an id in a test module's docstring (an umbrella module's included) or in the
  out-of-scope table of ``tests/cves/README.md`` counts, if written out in full (of
  ``CVE-2026-11111/22222`` only the first id counts). A CVE here is only really "covered"
  once it has a regression test or a recorded refusal.
* The issue checklist names this repo's artifacts (mcp_spec guard,
  ``@preset`` factory, ``tests/cves/`` regression, catalog regeneration).

Dedup strategy (three layers, any one suppresses):

1. The ledger — ``docs/cves/index.md``, and under ``tests/cves/`` every file name and the
   text of every ``.md`` and ``.py`` file.
2. ``.airlock/cve-watcher-state.json`` — every CVE the watcher has filed.
   The workflow neither caches nor commits this file, so it only helps where
   the checkout is kept between runs.
3. CVE ids found in ``cve-response`` issues, open **and** closed, so an
   untriaged CVE is not re-opened on every cron run and one closed as
   out-of-scope is not re-filed forever. In the workflow this is the layer
   that remembers what was filed.

A CVE that opens no issue is in none of the three, so every run finds it
again until it leaves the NVD window.
"""

from __future__ import annotations

import json
import os
import re
import sys
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

NVD_SEARCH = "https://services.nvd.nist.gov/rest/json/cves/2.0"

ROOT = Path(__file__).resolve().parent.parent

# Kept short on purpose: one NVD request per keyword per run, against a
# 5-req/30s unauthenticated limit. Breadth comes from _RELEVANCE_RE, which
# costs nothing — every advisory in docs/cves/ is MCP-adjacent, so "mcp"
# alone recovers most of them.
QUERY_KEYWORDS: tuple[str, ...] = (
    "mcp",
    "model context protocol",
    "claude code",
    "anthropic",
    "agentic",
)

LEDGER_PATHS: tuple[Path, ...] = (
    ROOT / "docs" / "cves" / "index.md",
    ROOT / "tests" / "cves",
)
STATE_PATH = ROOT / ".airlock" / "cve-watcher-state.json"

RESPONSE_LABEL = "cve-response"
DEFERRED_LABEL = "cve-deferred"

# Back-pressure. Unlike the sibling repo, agent-airlock's publish.yml has no
# gate that blocks a release on open cve-response issues, so these caps exist
# only to stop one vendor's advisory batch becoming forty issues in one cron
# run. They count only the CVEs that open an issue (`_opens_an_issue`): until
# 2026-12-31 the cap was applied before the shape was looked at, so high-scored
# records that never get an issue came back every run and used its places.
# `filed_cves` records only what is actually filed, so a held-back CVE is found
# again next run — which is also why the NVD window is 7 days rather than the
# cron interval.
MAX_NEW_PER_RUN = int(os.environ.get("AIRLOCK_CVE_MAX_NEW_PER_RUN", "3"))
MAX_OPEN_UNTRIAGED = int(os.environ.get("AIRLOCK_CVE_MAX_OPEN_UNTRIAGED", "10"))
WINDOW_HOURS = int(os.environ.get("AIRLOCK_CVE_WINDOW_HOURS", "168"))

# The lowest CVSS 3.1 base score that opens an issue. A record NVD has not
# scored yet is filed: a missing score says nothing about severity.
MIN_FILED_CVSS = float(os.environ.get("AIRLOCK_CVE_MIN_FILED_CVSS", "7.0"))

# NVD's maximum. It answers oldest first, so a smaller page hides the newest
# records: most weeks of December 2026 had 60 to 90 "mcp" records.
RESULTS_PER_PAGE = 2000

_CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}")

# NVD's keywordSearch matches indexed fields (CPE names, reference URLs), not
# only the description. "mcp" is three letters that collide with unrelated
# hardware: NVIDIA nForce chipsets are literally "MCP" parts, so Linux kernel
# CVEs touching them come back as hits. A match therefore has to corroborate
# in the description text before anything is filed.
#
# Two words need care rather than a bare match:
#
#   "claude" — AI-authored-patch attribution lines ("written by Claude...")
#              now appear in unrelated projects' commit messages, so `claude`
#              only counts next to a product word.
#   "agent"  — user agent, SNMP agent, agent process. Only compound forms.
#
# Product terms are the ones docs/cves/ actually tracks, ranked by how often
# they appear there. Kept broad: a missed CVE is worse than a filed irrelevant
# one, and the watcher logs what it dropped.
_RELEVANCE_RE = re.compile(
    r"\bmcp\b"
    r"|model[- ]context[- ]protocol"
    r"|claude[- ](?:code|desktop|agent|sdk|mcp)"
    r"|claude\.ai"
    r"|\banthropic\b"
    r"|\bwindsurf\b"
    r"|\bgitpilot\b"
    r"|\bmcpjam\b"
    r"|\bflowise\b"
    r"|\bopenclaw\b"
    r"|\bmcp-atlassian\b"
    r"|\bcontext7\b"
    r"|\bmcp-server-(?:git|kubernetes)\b"
    r"|\bnginx-ui\b"
    r"|\blitellm\b"
    r"|\blibrechat\b"
    r"|\bagentcore\b"
    r"|\blerobot\b"
    r"|\brepomix\b"
    r"|\bcodebase-mcp\b"
    r"|\bcline\b"
    r"|\bagentic\b"
    r"|\bai[- ]agent"
    r"|\btool[- ](?:call|poisoning)"
    r"|\bagent (?:framework|runtime|pipeline|orchestrat)",
    re.IGNORECASE,
)

# Documented false-positive source: NVIDIA nForce "MCP" southbridge parts.
# Only suppresses when the text shows the hardware sense and none of the
# ecosystem terms above carried it.
_HARDWARE_NOISE_RE = re.compile(
    r"nforce|\bmcp\d{2,}\b|southbridge|chipset",
    re.IGNORECASE,
)


# ---------------------------------------------------------------------------
# Shape classifier (added 2026-09-06 after the first live queue).
#
# The watcher's first 48 hours produced ten issues, of which six were
# dispositioned out-of-scope: five server-side authorization/authentication
# defects and one DNS-rebinding TOCTOU inside a gateway. None of those is
# something a tool-call contract layer can express a guard for, and ten open
# HIGH/CRITICAL issues on a security library's tracker reads as an unpatched
# backlog regardless of the truth.
#
# The fix is not a narrower keyword feed — every one of the ten was a genuine
# MCP-ecosystem CVE, so tightening `is_relevant` would drop true positives to
# solve a volume problem. What separates them is *shape*: whether the defect
# lives in an argument the caller supplies (which airlock can refuse) or in the
# server's own authorization logic (which it cannot see).
#
# The criterion is written down in docs/cve-triage.md, and
# tests/test_cve_watcher.py pins it against all ten of those first real CVEs
# with the disposition a human gave each one.

#: CWEs describing a defect carried *in an argument* — the seam this library
#: sits on. Injection, neutralization and deserialization classes, and a file
#: named by the caller. CWE-22 stays out: tests under ``tests/cves/`` pin that
#: it does not file a record by itself.
ARGUMENT_SHAPED_CWES: frozenset[str] = frozenset(
    {
        "CWE-73",  # external control of file name or path
        "CWE-77",  # command injection
        "CWE-78",  # OS command injection
        "CWE-88",  # argument injection
        "CWE-94",  # code injection
        "CWE-95",  # eval injection
        "CWE-116",  # improper encoding/escaping of output
        "CWE-150",  # improper neutralization of escape/meta characters
        "CWE-502",  # unsafe deserialization
        "CWE-1336",  # template injection
    }
)

#: Sink words that upgrade a record to a candidate regardless of its CWE. A
#: server-side authorization CVE can still hand the attacker an argument-shaped
#: primitive — CVE-2026-79748 is CWE-862 (missing authz) but the primitive is an
#: attacker-supplied stdio spawn config reaching child_process.spawn, which
#: McpSubprocessArgInjectionGuard already refuses. Deliberately excludes generic
#: authorization vocabulary so the six out-of-scope records stay out.
#:
#: ``manipulation of the argument`` is the VulDB-sourced NVD phrasing that names
#: the defective parameter outright ("Executing manipulation of the argument
#: ``url`` can lead to server-side request forgery" — CVE-2026-19753,
#: mcp-rdf-explorer, CWE-918). That record is argument-shaped by this module's
#: own definition and ``ssrf_egress_guard.py`` already refuses the shape, but it
#: classified ``triage-required`` and no issue was ever opened.
#:
#: It is matched here as a sink word rather than by adding **CWE-918** to
#: :data:`ARGUMENT_SHAPED_CWES`, and the distinction is the whole point. The two
#: CWE-918 records in the pinned first queue (CVE-2026-18905, CVE-2026-77822)
#: are IBM ContextForge **DNS rebinding**: the URL the caller supplies is
#: legitimate and the *network layer* betrays it after validation, so there is
#: no bad argument for airlock to refuse. A human dispositioned both
#: ``triage-required`` and was right. Promoting the CWE wholesale would overturn
#: those two decisions; matching the phrase that names a manipulated argument
#: separates the cases, which ``TestSsrfArgumentShape`` pins in both directions.
_SINK_RE = re.compile(
    r"child_process|\bspawn\b|subprocess|\bexec\b|\beval\b|\bargv\b"
    r"|command[- ]safety|\bmetachar|stop-parsing|\bshell\b|\bstdio\b"
    r"|deserializ|\bpickle\b|template injection|interpolat"
    r"|\bjq filter|\bfilters?\b(?=[^.]*validat)|execute .{0,40}function"
    r"|\bSQL\b|FROM[- ]clause|manipulation of the argument",
    re.IGNORECASE,
)

#: Sentences that say a component is **not** affected. A sink word inside one of
#: these is evidence of safety, not of an argument-shaped defect, so it must not
#: upgrade the record.
#:
#: This exists because of CVE-2026-59971 (MySQL MCP Server, CVSS 10.0). Its only
#: sink match in the whole NVD record was the word ``stdio`` — inside the
#: sentence *"The default stdio transport is not affected."* The classifier read
#: an exoneration as a sink and opened a CRITICAL tracker row for a CVE a human
#: then dispositioned out of scope, which is precisely the fake backlog
#: ``docs/cve-triage.md`` exists to prevent.
#:
#: Deliberately narrow. Only genuine non-applicability counts, never a
#: *mitigation*: CVE-2026-53710 says "stdio-only deployments have reduced
#: network reachability", which means stdio is still affected and merely harder
#: to reach. Treating that as exoneration would be wrong reasoning even though
#: that record stays a candidate on its ``subprocess`` match regardless.
_EXONERATION_RE = re.compile(
    r"\b(?:is|are|was|were)\s+not\s+(?:directly\s+)?(?:affected|vulnerable|impacted)"
    r"|\b(?:does|do|did)\s+not\s+(?:directly\s+)?(?:affect|impact)"
    r"|\bnot\s+(?:directly\s+)?(?:affected|vulnerable|impacted)\b"
    r"|\bunaffected\b",
    re.IGNORECASE,
)

#: Sentence boundary: a period/question/exclamation mark followed by whitespace.
#: Version strings ("fixed in 0.4.2.") and dotted paths ("server_fastmcp.py")
#: survive this because the split needs whitespace immediately after the mark.
_SENTENCE_SPLIT_RE = re.compile(r"(?<=[.!?])\s+")


def _sink_bearing_text(description: str) -> str:
    """Drop sentences that exonerate a component, then look for sinks in the rest.

    Returning text rather than a bool keeps :func:`classify_shape` readable and
    lets the tests assert on which sentences survived.
    """
    kept = [s for s in _SENTENCE_SPLIT_RE.split(description or "") if not _EXONERATION_RE.search(s)]
    return " ".join(kept)


CANDIDATE_LABEL = "cve-candidate"
TRIAGE_LABEL = "cve-triage-required"


def classify_shape(description: str, cwes: list[str] | tuple[str, ...] = ()) -> str:
    """Return ``"candidate"`` or ``"triage-required"`` for one NVD record.

    ``candidate`` means the defect is carried in an argument a caller supplies,
    so agent-airlock could plausibly express a deny-by-default guard for it.
    ``triage-required`` means it is not visible at the tool-call boundary on the
    evidence in the description — usually server-side authorization.

    This is a **triage prior, not a verdict**. A human still dispositions every
    issue; the label only decides, with the score (:func:`_opens_an_issue`), whether
    a tracker row is opened now or the record is listed in the run summary for a human
    to pull forward.
    """
    if _SINK_RE.search(_sink_bearing_text(description)):
        return "candidate"
    if any(c in ARGUMENT_SHAPED_CWES for c in cwes):
        return "candidate"
    return "triage-required"


def is_relevant(description: str) -> bool:
    """Does the CVE text itself mention the ecosystem this repo guards?

    Guards against NVD matching a keyword in a CPE name or reference URL
    rather than in the vulnerability text. See the note above
    ``_RELEVANCE_RE``.
    """
    text = description or ""
    if not _RELEVANCE_RE.search(text):
        return False
    # A hardware-sense hit only survives if something other than a bare
    # "mcp" carried it.
    if _HARDWARE_NOISE_RE.search(text):
        without_bare_mcp = re.sub(r"\bmcp\b", " ", text, flags=re.IGNORECASE)
        return bool(_RELEVANCE_RE.search(without_bare_mcp))
    return True


def already_tracked(paths: tuple[Path, ...] = LEDGER_PATHS) -> set[str]:
    """CVE ids already carried by the catalog or the regression suite."""
    found: set[str] = set()
    for path in paths:
        if path.is_dir():
            for child in sorted(path.rglob("*")):
                if child.is_file():
                    found |= set(_CVE_RE.findall(child.name.upper().replace("_", "-")))
                    if child.suffix in {".md", ".py"}:
                        found |= set(
                            _CVE_RE.findall(child.read_text(encoding="utf-8", errors="ignore"))
                        )
        elif path.is_file():
            found |= set(_CVE_RE.findall(path.read_text(encoding="utf-8", errors="ignore")))
    return found


def _load_state(state_path: Path) -> dict[str, Any]:
    if not state_path.is_file():
        return {"filed_cves": []}
    try:
        data = json.loads(state_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError:
        return {"filed_cves": []}
    if not isinstance(data, dict):
        return {"filed_cves": []}
    data.setdefault("filed_cves", [])
    return data


def _save_state(state_path: Path, state: dict[str, Any]) -> None:
    state_path.parent.mkdir(parents=True, exist_ok=True)
    state_path.write_text(json.dumps(state, indent=2, sort_keys=True), encoding="utf-8")


def _github_issues(owner_repo: str | None, token: str | None, state: str) -> list[dict[str, Any]]:
    """Paginated ``cve-response`` issue fetch. Empty list on any failure."""
    if not owner_repo or not token:
        return []
    out: list[dict[str, Any]] = []
    page = 1
    while page <= 20:  # hard cap: 20 x 100 = 2000 issues
        url = (
            f"https://api.github.com/repos/{owner_repo}/issues"
            f"?state={state}&labels={RESPONSE_LABEL}&per_page=100&page={page}"
        )
        req = urllib.request.Request(
            url,
            headers={
                "Authorization": f"Bearer {token}",
                "Accept": "application/vnd.github+json",
                "User-Agent": "agent-airlock cve-watcher",
            },
        )
        try:
            with urllib.request.urlopen(req, timeout=30) as resp:
                batch = json.loads(resp.read().decode("utf-8"))
        except (urllib.error.URLError, OSError, json.JSONDecodeError) as exc:
            sys.stderr.write(f"cve-watcher: issue fetch failed (page {page}): {exc}\n")
            return out
        if not batch:
            break
        out.extend(batch)
        if len(batch) < 100:
            break
        page += 1
    return out


def issue_cve_ids(owner_repo: str | None, token: str | None) -> set[str]:
    """CVE ids across **all** cve-response issues, open and closed."""
    found: set[str] = set()
    for issue in _github_issues(owner_repo, token, "all"):
        blob = f"{issue.get('title') or ''}\n{issue.get('body') or ''}"
        found |= set(_CVE_RE.findall(blob))
    return found


def open_untriaged_count(owner_repo: str | None, token: str | None) -> int:
    """Open ``cve-response`` issues carrying no ``cve-deferred`` label.

    Returns 0 when the API is unreachable: back-pressure must never be the
    reason a disclosure goes unfiled.
    """
    count = 0
    for issue in _github_issues(owner_repo, token, "open"):
        labels = {lbl.get("name") for lbl in (issue.get("labels") or [])}
        if DEFERRED_LABEL not in labels:
            count += 1
    return count


def _fetch(keyword: str, window_hours: int = WINDOW_HOURS) -> list[dict[str, Any]]:
    now = datetime.now(UTC)
    params = {
        "keywordSearch": keyword,
        "pubStartDate": (now - timedelta(hours=window_hours)).strftime("%Y-%m-%dT%H:%M:%S.000"),
        "pubEndDate": now.strftime("%Y-%m-%dT%H:%M:%S.000"),
        "resultsPerPage": RESULTS_PER_PAGE,
    }
    url = f"{NVD_SEARCH}?{urllib.parse.urlencode(params)}"
    req = urllib.request.Request(url, headers={"User-Agent": "agent-airlock cve-watcher"})
    api_key = os.environ.get("NVD_API_KEY")
    if api_key:
        req.add_header("apiKey", api_key)
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            data = json.loads(resp.read().decode("utf-8"))
    except (urllib.error.URLError, OSError, json.JSONDecodeError) as exc:
        sys.stderr.write(f"cve-watcher: NVD fetch failed for {keyword!r}: {exc}\n")
        return []
    vulns = data.get("vulnerabilities")
    return vulns if isinstance(vulns, list) else []


def extract(vuln: dict[str, Any]) -> dict[str, Any]:
    """Flatten one NVD record to the fields the issue template uses."""
    cve = vuln.get("cve") or {}
    cvss: float | None = None
    severity: str | None = None
    metrics = (cve.get("metrics") or {}).get("cvssMetricV31") or []
    if metrics:
        cvss_data = metrics[0].get("cvssData") or {}
        cvss = cvss_data.get("baseScore")
        severity = cvss_data.get("baseSeverity")
    desc = ""
    for d in cve.get("descriptions") or []:
        if d.get("lang") == "en":
            desc = d.get("value", "")
            break
    cwes = sorted(
        {
            d.get("value", "")
            for w in cve.get("weaknesses") or []
            for d in w.get("description") or []
            if str(d.get("value", "")).startswith("CWE-")
        }
    )
    return {
        "id": cve.get("id"),
        "published": cve.get("published"),
        "cvss": cvss,
        "severity": severity,
        "description": desc,
        "cwes": cwes,
        "shape": classify_shape(desc, cwes),
    }


def _opens_an_issue(entry: dict[str, Any]) -> bool:
    """Does this record get a tracker row, or only a line in the run summary?

    Argument-shaped, and scored at least :data:`MIN_FILED_CVSS` or not scored yet.
    """
    if entry.get("shape") != "candidate":
        return False
    cvss = entry.get("cvss")
    return cvss is None or cvss >= MIN_FILED_CVSS


def collect_new_cves(
    *,
    ledger_paths: tuple[Path, ...] = LEDGER_PATHS,
    state_path: Path = STATE_PATH,
    github_token: str | None = None,
    owner_repo: str | None = None,
    fetcher: Callable[[str], list[dict[str, Any]]] = _fetch,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Collect undocumented CVEs with layered dedup.

    Returns ``(new_entries, updated_state)``. Entries with ``file`` true open an
    issue and come first; the backlog limit, the per-run cap and ``filed_cves``
    apply to them alone. All the others follow, for the run summary. The caller
    persists the state, so a dry run leaves no trace.
    """
    state = _load_state(state_path)
    filed = set(state.get("filed_cves", []))
    suppressed = already_tracked(ledger_paths) | filed | issue_cve_ids(owner_repo, github_token)

    seen: set[str] = set()
    results: list[dict[str, Any]] = []
    dropped: list[str] = []
    for keyword in QUERY_KEYWORDS:
        for vuln in fetcher(keyword):
            entry = extract(vuln)
            cve_id = entry["id"]
            if not cve_id or cve_id in suppressed or cve_id in seen:
                continue
            seen.add(cve_id)
            if not is_relevant(entry.get("description") or ""):
                # NVD matched an indexed field, not the text. See is_relevant().
                dropped.append(cve_id)
                continue
            entry["file"] = _opens_an_issue(entry)
            results.append(entry)

    if dropped:
        sys.stderr.write(
            f"cve-watcher: dropped {len(dropped)} keyword hit(s) with no "
            f"ecosystem mention in the description: {', '.join(sorted(dropped))}\n"
        )

    to_file = [e for e in results if e["file"]]
    listed = [e for e in results if not e["file"]]

    # Applied here, not in the workflow's issue step: `filed_cves` below records
    # exactly the filed entries this function returns, so a cap applied afterwards
    # would mark held-back CVEs as filed and lose them.
    if to_file:
        backlog = open_untriaged_count(owner_repo, github_token)
        if backlog >= MAX_OPEN_UNTRIAGED:
            sys.stderr.write(
                f"cve-watcher: {backlog} untriaged {RESPONSE_LABEL} issue(s) already open "
                f"(limit {MAX_OPEN_UNTRIAGED}); holding {len(to_file)} CVE(s) until the "
                f"queue drains: {', '.join(e['id'] for e in to_file)}\n"
            )
            to_file = []
        elif len(to_file) > MAX_NEW_PER_RUN:
            to_file.sort(key=lambda e: e.get("cvss") or 0.0, reverse=True)
            held = to_file[MAX_NEW_PER_RUN:]
            to_file = to_file[:MAX_NEW_PER_RUN]
            sys.stderr.write(
                f"cve-watcher: capped at {MAX_NEW_PER_RUN} new issue(s) this run; holding "
                f"{len(held)} for later: {', '.join(e['id'] for e in held)}\n"
            )

    if to_file:
        state["filed_cves"] = sorted(filed | {str(e["id"]) for e in to_file})
    return to_file + listed, state


def main() -> int:
    state_path = Path(os.environ.get("AIRLOCK_CVE_WATCHER_STATE", str(STATE_PATH)))
    results, state = collect_new_cves(
        state_path=state_path,
        github_token=os.environ.get("GITHUB_TOKEN"),
        owner_repo=os.environ.get("GITHUB_REPOSITORY"),
    )
    sys.stdout.write(json.dumps(results, indent=2))
    # Only persist when about to file. The workflow branches on stdout, so if
    # it crashes between "stdout written" and "issue filed" the state must
    # already mark the CVE or the next run duplicates it.
    if any(e["file"] for e in results):
        _save_state(state_path, state)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

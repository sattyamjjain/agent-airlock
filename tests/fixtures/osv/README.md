# OSV query answers for the advisory check (0.19.3)

The bodies `POST https://api.osv.dev/v1/query` returns, served to the tests through a stub
opener, so no test reaches OSV.

| file | what | source |
|---|---|---|
| `circleci_mcp_server_0_19_0_2026_12_12.json` | npm `@circleci/mcp-server-circleci` 0.19.0: GHSA-4pxc-9x5p-39fc (HIGH, fixed 0.19.1) and GHSA-xv5j-cwgj-22r4 (CRITICAL, fixed 0.19.2) | recorded 2026-12-12T12:02Z, byte for byte |
| `circleci_mcp_server_0_19_1_2026_12_12.json` | 0.19.1: GHSA-xv5j-cwgj-22r4 (CVE-2026-95858) | recorded 2026-12-12T12:02Z |
| `circleci_mcp_server_0_19_2_2026_12_12.json` | 0.19.2: no records (`{}`) | recorded 2026-12-12T12:02Z |
| `hand_made_no_severity.json` | a PyPI record with no `database_specific.severity` | hand-made; its ids are not real |
| `hand_made_withdrawn.json` | a CRITICAL record withdrawn on 2026-01-01 | hand-made; its ids are not real |

To record again, send the query body the lookup sends (`{"package": {"name", "ecosystem"},
"version"}`) and save the answer under a new dated name; keep the old files while a test
reads them.

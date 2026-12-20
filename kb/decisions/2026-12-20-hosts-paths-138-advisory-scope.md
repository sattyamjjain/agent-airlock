---
date: 2026-12-20
decided_by: Claude session, under Sattyam Jain's standing approval
recorded_by: Sattyam Jain
area: argument-value-gates
status: accepted
source: session 2026-12-20, the 1.3.8 release
---
The 1.3.8 host and path readings shipped the way the 1.3.3 to 1.3.7 fixes did: two local
branches, three review rounds each, folded into the release PR as one commit under neutral
wording, with tests under neutral names (`tests/test_host_forms_1_3_8.py`,
`test_host_client_readings_1_3_8.py`, `test_path_walk_1_3_8.py`,
`test_path_resolution_1_3_8.py`). The docs and kb described them only after PyPI served
1.3.8, and two advisories were published then.

GHSA-22h9-6w6j-qh7f counts the URL hosts `SSRFEgressGuard`, `validate_endpoint` and the
shell policy read differently from the clients that connect (a web scheme with no `//`, an
unbracketed IPv6 address with a port, curl's readings of a bare host, `--resolve` and
`--connect-to` lists), the containers `SSRFEgressGuard.check` skipped, and shadow mode
waiving a URL no check could read.

GHSA-vq24-84hq-jwp7 counts the paths `SafePath` and `FilesystemPolicy` admitted through a
symlink loop, a link past `PATH_MAX` or a link that cannot be read, macOS's `/.resolve/<N>/`,
descriptor paths (written, resolved or reached through a link), an unrooted relative path
read only as written, the `RecursionError` on a long chain, and refusals that quoted the
operating system's text.

Not counted, and public: the deno, bun and tsx inline-code refusals (a reading the shell
policy already applied to `node -e`), the fixed refusal text, and the `PATH_MAX` length
refusal, all listed under Changed in the changelog. Where the walk cannot finish, the
refusal's reason can differ between Python 3.12 and 3.13; both refuse.

Why: the 2026-11-01 ruling sends a bypass of a stated check to a private advisory first. The
docs said the URL checks refuse internal hosts, shadow mode enforces input a gate cannot
read, and the deny patterns refuse listed files.

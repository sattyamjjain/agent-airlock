---
date: 2026-12-16
decided_by: Sattyam Jain (maintainer)
recorded_by: Sattyam Jain
area: package-install-checks
status: accepted
source: session 2026-12-15/16 (asked whether the `airlock run` fixes should go out in the public shell PR or with the private URL advisory); fixes released in 1.2.1
---
A server command that starts a malware-listed server past `airlock run`'s package check is a
way past a stated check, so its fix goes through a private advisory, like a `SafeURL`
spelling. The 1.2.1 `airlock run` and install-reading fixes were split out of the public
shell PR (#714), kept on a local branch, shipped inside the release PR (#715) under neutral
wording, and published as GHSA-27rw-4v7q-3q4w once 1.2.1 was on PyPI, beside the URL
readings (GHSA-5rvj-qjm9-6f48).

Why: `airlock run`'s documentation says it judges the packages a server command fetches and
the installed package it runs. On 1.2.0 a server it refused when started plainly started
behind `/usr/bin/xargs -a FILE -I{} {} serve`, `/usr/bin/time env PATH=DIR server` or
`/usr/bin/watch 'PATH=DIR server'`, which the default start-up check admits (it allows any
program under `/usr/bin/`). Shell-rule hardening still goes public
([2026-12-15](2026-12-15-safeurl-spellings-private-advisory-shell-public.md)). #712's public
body had already named the class in one line ("`installed_command` and `airlock run` read a
command they cannot analyze as no command"), so a next-release list should not name a way
past a stated check.

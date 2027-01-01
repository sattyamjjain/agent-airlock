# Security Policy

## Supported Versions

Support is stated as a rule rather than a list: **every fix lands on the current minor
line**, as a new patch on that line, and **critical and high-severity security fixes are
also backported to the previous minor line for 90 days after the next minor ships**
([RELEASES.md](RELEASES.md)). Upgrade to the newest patch of the current line. The current
line is `1.3.x`; the previous one gets critical and high-severity security fixes until
2027-03-16.

| Version | Supported |
| ------- | ------------------ |
| Current minor line (`1.3.x`) | :white_check_mark: |
| Previous minor line, for 90 days after the next minor ships | Critical and high-severity security fixes only |
| Any earlier minor line | :x: |

The rule is the load-bearing part; the line number is named once, here, and
`tests/test_version_consistency.py` fails the build if it stops matching the version in
`pyproject.toml`. This table once named a minor line two releases behind the one that
shipped, which told a reporter on a supported version that they were unsupported.

### Fixed security issues

| Fixed in | Issue |
| --- | --- |
| v1.3.15 | [GHSA-2qg7-fg2g-94wq](https://github.com/sattyamjjain/agent-airlock/security/advisories/GHSA-2qg7-fg2g-94wq): `ShellCommandPolicy` (v0.10.29 to v1.3.14) did not hold a glob that may expand to an option of rg, fd, ag, `git grep` or `git difftool`, or to git's `--output=FILE`, so where an agent may create files a file named `--pre=./x` made `rg foo *` run a program and one named `--output=NAME` made `git diff *` write a file. The shipped preset also allowed `rg --hostname-bin=PROGRAM`. Medium |
| v1.3.15 | [GHSA-fv4r-q9g7-6mqm](https://github.com/sattyamjjain/agent-airlock/security/advisories/GHSA-fv4r-q9g7-6mqm): `SSRFEgressGuard` (v0.8.29 to v1.3.14) left the ECS task credentials address, the EKS Pod Identity Agent's addresses and the metadata addresses of Google Cloud over IPv6, Akamai, Scaleway, Oracle and OpenStack out of its metadata list, so a name in `allow_internal_hosts` whose DNS answer someone else controls could resolve to one. `EndpointPolicy(allow_private_ips=True)` and `SafeURLValidator(block_private_ips=False)` read the same list. Medium |
| v1.3.15 | [GHSA-4fgx-7xp4-m7p9](https://github.com/sattyamjjain/agent-airlock/security/advisories/GHSA-4fgx-7xp4-m7p9): `ShellCommandPolicy` deny rules (v0.10.29 to v1.3.14) did not match a program named by a value the line computes, nor the command after an `env` or `sudo` variable whose name a shell would not take, so a deny rule did not refuse `X=qtouch; ${X#q} m`, `X=xtouch; ${X:1} m` or `env a.b=1 sh -c 'touch m'`. An allow list with `default="deny"` refused them. Medium |
| v1.3.14 | [GHSA-2h9m-gmxg-9759](https://github.com/sattyamjjain/agent-airlock/security/advisories/GHSA-2h9m-gmxg-9759): an approval, grant or effect record is bound to its call by a digest of the arguments, and the digest wrote a value it could not encode, such as an `HttpUrl`, a `SecretStr`, a `timedelta` or an `IPv4Address`, as the name of its type (v0.10.29 to v1.3.13), so an approval of one URL was claimed by a call to another; a pydantic extra key could take an aliased field's place in the digest, arguments changed while a networked ledger or the decision log was written were not compared again, and `@requires_human_oversight` (v0.8.4 to v1.3.13) asked for and ran a call whose arguments have no digest. High |
| v1.3.14 | [GHSA-67x9-7hxg-4w65](https://github.com/sattyamjjain/agent-airlock/security/advisories/GHSA-67x9-7hxg-4w65): `@Airlock` read the caller's `agent_id` and roles from a tool's first argument when it looked like a framework's run wrapper, one built from the model's JSON included, so with the OpenAI Agents SDK a parameter annotated `RunContextWrapper[Me]` or None in a `strict_mode=False` tool let the arguments name an admin (reproduced on v0.10.29 to v1.3.13), as did a `pydantic.v1` model with a `context` field (v0.1.5 to v1.3.13). High |
| v1.3.14 | [GHSA-7q6r-f979-4w86](https://github.com/sattyamjjain/agent-airlock/security/advisories/GHSA-7q6r-f979-4w86): `SequenceGuard` (v0.8.12 to v1.3.13) recorded a step it refused as the run's last step, so the step declared after it was admitted next. Medium |
| v1.3.14 | [GHSA-8x6r-rf73-qc7w](https://github.com/sattyamjjain/agent-airlock/security/advisories/GHSA-8x6r-rf73-qc7w): `ShellCommandPolicy` deny rules (v0.10.29 to v1.3.13) did not match a program spelled in another letter case, by a glob or brace word, or by a value the line sets in a loop, a trap, an array or with `read`, nor a line that writes a file and then sources it, input handed to make or a Nix expression, so a deny rule did not refuse `RM -rf /tmp/x`, `{touch,} m`, `/usr/bin/tou[c]h m`, `X=true; trap '$X m' EXIT; X=touch` or `printf 'touch m' > f; . ./f`. An allow list with `default="deny"` refused them. Medium |
| v1.3.13 | [GHSA-j7cq-p57w-68f6](https://github.com/sattyamjjain/agent-airlock/security/advisories/GHSA-j7cq-p57w-68f6): `ShellCommandPolicy` (v0.10.29 to v1.3.12) did not read the options of `at`, `batch`, `crontab`, the nix-shell family, `pipenv shell`, `poetry shell` and GNU `parallel` and `sem`, and lost the input `xargs`, `find` and `parallel` hand on once a wrapper or a shell option came between them and the program that runs it, so a deny rule did not refuse `echo 'touch m' | xargs timeout 5`, `xargs command eval`, `xargs bash -c -e`, `find ... -exec sh -c -- {} \;`, `echo $[ 'a[$(touch m)]' ]`, `crontab -xload -` or `parallel sh -c {}`. An allow list with `default="deny"` refused them. Medium |
| v1.3.13 | [GHSA-w67v-fvc3-7r75](https://github.com/sattyamjjain/agent-airlock/security/advisories/GHSA-w67v-fvc3-7r75): `airlock run` (v0.19.0 to v1.3.12) quoted a registry packument's text in its refusal line as it was, so a dependency spec holding a line break, ESC or carriage return could draw a line a terminal shows as Airlock's own (the server was still refused), and with structlog the doors' log lines (v0.14.0 to v1.3.12) wrote a tool name's control characters raw. Low |
| v1.3.12 | [GHSA-m28r-6rff-jjhv](https://github.com/sattyamjjain/agent-airlock/security/advisories/GHSA-m28r-6rff-jjhv): `airlock run` and `airlock ext-mcp` (v0.16.0 to v1.3.11) read a message's MCP members by their exact key, so in front of a server whose JSON reader ignores case (the official Go SDK before 1.3.1, mcp-go before 1.6.0) a `tools/call` holding `"name": "read_note"` and `"Name": "delete_note"`, a second `"Params"` or a lone `"Method"` was decided as one call while the server ran another; `airlock run` read a server's `tools`, each tool's fields, UI resources and `_meta.ui` the same way. It needs a client that writes such a key. Medium |
| v1.3.12 | [GHSA-88v3-pv59-4hg6](https://github.com/sattyamjjain/agent-airlock/security/advisories/GHSA-88v3-pv59-4hg6): `create_secure_mcp_server(pin_guard=...)` (v0.10.29 to v1.3.11) checked the newest definition of a FastMCP tool name while FastMCP ran the version the call named in `_meta.fastmcp.version`, so an older version with another description or schema ran under the newest one's pin; an app tool called by its hashed name went unchecked, a proxied tool passed a version FastMCP drops (empty, null, not a string) to its backend, and a tool `ToolInjectionMiddleware` injects under a pinned name ran in its place. Medium |
| v1.3.11 | [GHSA-fr7m-g4wm-4p6g](https://github.com/sattyamjjain/agent-airlock/security/advisories/GHSA-fr7m-g4wm-4p6g): `ShellCommandPolicy` (v0.10.29 to v1.3.10) read some lines differently from bash, zsh and dash and did not follow programs a tool or runner starts: a backslash-newline that joins `$\` and `(` into `$(`, a `#` after a carriage return, a quote left open in a heredoc's body, dash's `$'\'` (v0.21.0 to v1.3.10) and `echo x &>o touch m`, `npm_config_call='touch m' npx`, `touch m` piped to `at now`, `KUBE_EDITOR='touch m' kubectl edit`, and `uv run` under an allow rule of `uv *`. Medium |
| v1.3.11 | [GHSA-gwgw-g5v7-j2vm](https://github.com/sattyamjjain/agent-airlock/security/advisories/GHSA-gwgw-g5v7-j2vm): `airlock scan-skills` (v0.17.0 to v1.3.10) passed a skill whose `.git` holds a hook or a `core.fsmonitor` command, a PNG with a zip Python runs after it, a script named as an image, a download piped to `sh` on a line a carriage return splits, PowerShell's `irm` piped to `iex`, a `SKILL.md` that runs a file under `.git`, and a skill in a `node_modules` or `venv` plugin folder; it passed, warned on or stopped at links it could not resolve, FIFOs and folders it could not list. Medium |
| v1.3.11 | [GHSA-3xf6-77h9-mf9g](https://github.com/sattyamjjain/agent-airlock/security/advisories/GHSA-3xf6-77h9-mf9g): the LiteLLM guardrail (v0.16.0 to v1.3.10) read its caller's key hash, user and team from the call's data, not from LiteLLM's `UserAPIKeyAuth`, so the data named the run and the metadata a policy resolver reads; the ContextForge plugin (v0.16.0 to v1.3.10) read only a string user and pinned a schema-less tool from a call before reading its caller; in v1.3.10 keyless LiteLLM calls naming one session, and ContextForge calls naming no user, shared run state. Medium |
| v1.3.10 | [GHSA-c756-mq3x-8p84](https://github.com/sattyamjjain/agent-airlock/security/advisories/GHSA-c756-mq3x-8p84): `FilesystemPolicy` with the `@Airlock` filesystem step (v0.4.0 to v1.3.9) and the coding-agent hooks (v0.14.0 to v1.3.9) did not check a string holding `://` as a path unless it was a top-level `path` or `file_path` or held `../`, so `xy://creds` with `xy:` a link out of the roots and `de://.env` under a `.env` deny pattern were admitted in a list, a mapping, bytes or an argument named `document`. Medium |
| v1.3.10 | [GHSA-5635-h6p8-q92m](https://github.com/sattyamjjain/agent-airlock/security/advisories/GHSA-5635-h6p8-q92m): the coding-agent hooks with a `FilesystemPolicy` (v0.14.0 to v1.3.9) gave every other gate a top-level value made absolute as a path, so `rm -rf /tmp/x` under a `rm` deny rule, `http://169.254.169.254/latest` under `EndpointPolicy` and `SSRFEgressGuard`, `--upload-pack=/x` and a pickle were admitted; a policy engine's `paths` fact (v0.17.0 to v1.3.9) and `/v1/check` without `X-Airlock-Cwd` read a relative path from the door's directory (`lnk/config` with `lnk -> .ssh` passed `**/.ssh/**`). Medium |
| v1.3.10 | [GHSA-272x-9mhc-wcp5](https://github.com/sattyamjjain/agent-airlock/security/advisories/GHSA-272x-9mhc-wcp5): `airlock serve` (v0.14.0 to v1.3.9) kept no run per session, so `RunGuard` loops and halts and `reauth_on_untrusted_reinvocation` never applied and `SequenceGuard` history crossed sessions; the engine adapters (v0.15.0 to v1.3.9) ignored the host's `AirlockContext`, and they and the LangChain and Claude Agent SDK tool stand-ins (v0.6.1 to v1.3.9) dropped `@requires` and `@source`/`@sink`, so a `@requires(Capability.PROCESS_SHELL)` tool ran under a policy denying it. Medium |
| v1.3.10 | [GHSA-fj6r-cr73-xm32](https://github.com/sattyamjjain/agent-airlock/security/advisories/GHSA-fj6r-cr73-xm32): door contracts (v0.14.0 to v1.3.9) matched a schema `pattern` with Unicode classes, not ECMA-262's, so `١٢٣` passed `^\d{1,6}$`, `сat.txt` passed `^[\w.-]+$` and `ab\rc` passed `^.{1,5}$`; a door on a policy file (v0.14.0 to v1.3.9) read the policy and its `[airlock]` config from separate loads, so during a rewrite `write_file` to `/etc/cron.d/x` was allowed though each version denied it. Medium |
| v1.3.10 | [GHSA-x48x-jjjx-w2f4](https://github.com/sattyamjjain/agent-airlock/security/advisories/GHSA-x48x-jjjx-w2f4): `ShellCommandPolicy` (v0.10.29 to v1.3.9) did not refuse inline code from an interpreter named by a path or another spelling (`.venv/bin/python -c 1`, `py -3.12 -c 1`, `PYTHON3 -c 1`), dropped module readings after an unset variable (`python3 $NOPE -m zipfile -e a.zip .git/hooks`) and let deny rules skip a variable's value (`X=-R; chmod $X 777 /tmp/x`); the publish-window guard (v0.10.37 to v1.3.9) and `airlock run` (v0.16.0 to v1.3.9) found no install in `.venv/bin/python -m pip install evilpkg==1.0`. Medium |
| v1.3.10 | [GHSA-869h-8q9c-5p6p](https://github.com/sattyamjjain/agent-airlock/security/advisories/GHSA-869h-8q9c-5p6p): the `@Airlock` filesystem step with a `FilesystemPolicy` (v0.4.0 to v1.3.9) and the coding-agent hooks (v0.14.0 to v1.3.9) did not check `file:` URIs a WHATWG parser cleans up (`fi\tle:///etc/x`, `\x01file:///etc/x`, `file:etc/x`), an argument with the `path` role (v1.3.0 to v1.3.9) did not check `file:///...`, and a policy engine's `paths` fact (v0.17.0 to v1.3.9) left `file://` URIs out. Medium |
| v1.3.9 | [GHSA-5g4p-h3qw-xg4q](https://github.com/sattyamjjain/agent-airlock/security/advisories/GHSA-5g4p-h3qw-xg4q): the coding-agent hooks (`airlock hook`, the hook routes of `airlock serve`, Docker MCP Gateway's interceptor) and `airlock permission-prompt` (v0.14.0 to v1.3.8) read a path in a call where Airlock runs, not where the host opens it: a relative path nested in an object or list, a mapping key or an argument's own name was resolved from the hook or server's directory (`{"options": {"source": "lnk/id_rsa"}}` with `lnk -> .ssh` passed `**/.ssh/**`), so was a path under the `url`, `secret_ok` or `path_segment` role, a `file:` URI was read only as the path it names, a `~` path only with Airlock's home directory, a path led or ended by whitespace or U+FEFF only as written (`~/.env` and a tab passed `**/.env`), and a Codex call carrying its own `files` argument had it replaced by the files its patch names. Medium |
| v1.3.9 | [GHSA-9w3c-xvj8-536f](https://github.com/sattyamjjain/agent-airlock/security/advisories/GHSA-9w3c-xvj8-536f): `FilesystemPolicy` with `allow_symlinks=True` (with `validate_path` and the `@Airlock` filesystem step; v0.4.0 to v1.3.8) matched `deny_patterns` only against the path after every link in it was resolved, so a link inside a denied directory that points out of it (`.git/hooks/pre-commit -> ../../scripts/hook.sh`) and a path through a denied directory that is itself a link were admitted under `**/.git/hooks/**`. Low |
| v1.3.8 | [GHSA-22h9-6w6j-qh7f](https://github.com/sattyamjjain/agent-airlock/security/advisories/GHSA-22h9-6w6j-qh7f): `SSRFEgressGuard` (v0.8.29 to v1.3.7), `validate_endpoint` with an `EndpointPolicy` (v0.4.1 to v1.3.7) and the shell policy's host reading (v0.21.0 to v1.3.7) read some URL hosts differently from the clients that connect: a web scheme with no `//` (`http:169.254.169.254/latest/`, in any program's words, so `node fetch.js http:169.254.169.254/latest/` ran), an unbracketed IPv6 address with a port (`http://fd00:ec2::254:80/`), URLs inside sets, mapping keys, `bytes` and other containers `SSRFEgressGuard.check` skipped, and hosts curl reads that the shell policy did not (`curl '169.254.169.254/latest/meta-data/?a=b'`, `l%6fcalhost`, a full-width dot, a backslash before the userinfo, every address of `--resolve` and `--connect-to`); under shadow mode (v0.13.0 to v1.3.7) a waived refusal of one URL could hide a second URL no check could read. Medium |
| v1.3.8 | [GHSA-vq24-84hq-jwp7](https://github.com/sattyamjjain/agent-airlock/security/advisories/GHSA-vq24-84hq-jwp7): `SafePath` and `FilesystemPolicy` (with `validate_path` and the `@Airlock` filesystem step; v0.4.0 to v1.3.7) admitted a path through a symlink loop and then `..` (`a -> loop/../out` on Python 3.11 and 3.12; a plain loop from 3.13), a link past `PATH_MAX` or a link that cannot be read, macOS's `/.resolve/<N>/` prefix with `..`, and descriptor paths (`/dev/fd/N`, `/dev/stdin`, Linux's `/proc/<pid>/fd/N`, and a link to one) while a deny pattern was set; an unrooted `SafePath` read a relative path only as written, a chain of about 1,000 links raised `RecursionError`, and refusals quoted the operating system's error text, which names where a link leads. Medium |
| v1.3.7 | [GHSA-jvmx-vq39-vhr2](https://github.com/sattyamjjain/agent-airlock/security/advisories/GHSA-jvmx-vq39-vhr2): `SafePath` and `FilesystemPolicy` (with `validate_path` and the `@Airlock` filesystem step; v0.4.0 to v1.3.6) and the shell policy's `read_deny` (v0.21.0 to v1.3.6) matched a dot-led or system deny pattern only in its own case (`.ENV` and `.SSH/id_rsa` open `.env` and `.ssh/id_rsa` on a case-insensitive volume), missed characters a file system folds (`.ſsh/id_rsa`, `.gıt/config`) and escaped bytes (`cat ~/$'.\xc5\xbfsh'/id_rsa`, `printf %b '\0056env' \| xargs cat`), and missed macOS's other names for a path (`/private/etc/passwd`, `/System/Volumes/Data/private/etc/passwd`, the `/.nofollow/` and `/.resolve/<N>/` prefixes, `/.vol/<device>/<inode>`); an unrooted `SafePath` did not follow links, a link in a path past `PATH_MAX` went unresolved, and the filesystem step skipped a path given as bytes, a file name nested under another argument and a `**kwargs` name. Medium |
| v1.3.7 | [GHSA-mh2j-rp3q-r4rv](https://github.com/sattyamjjain/agent-airlock/security/advisories/GHSA-mh2j-rp3q-r4rv): `ReadOnlySQLGuard` (v0.10.34 to v1.3.6) admitted a fragment field that is a statement of its own when its first word is not a data-changing keyword (`ROLLBACK`, `COMMIT AND NO CHAIN`, `SET @@session.transaction_read_only = 0`, `CHECKPOINT`, `EXPORT DATABASE`, DuckDB's `INSTALL AND LOAD httpfs`), the keys of a mapping under a fragment field (`order_by={"(SELECT pg_read_file('/etc/passwd'))": "asc"}`), and a NUL character in the text. Medium |
| v1.3.7 | [GHSA-hx2g-hwg8-gpxx](https://github.com/sattyamjjain/agent-airlock/security/advisories/GHSA-hx2g-hwg8-gpxx): `CodeSandboxBridgeGuard` (v0.10.31 to v1.3.6) admitted a Python loader kept as a value (a statement of its own, a decorator, a `match` subject, an f-string or t-string field, a dict key, a parameter's annotation), a by-name lookup whose literal name is in parentheses, prefixed or joined (`getattr(builtins, ('__import__'))`, `getattr(builtins, '__imp' 'ort__')`), a bytes literal given to a code runner (`eval(b'__import__')`), and Node's `require` handed on through a class or a value it returns (`class A extends require {}`, `require.prototype.constructor`, `require.valueOf()`). Medium |
| v1.3.6 | [GHSA-37hj-ch5m-m6vv](https://github.com/sattyamjjain/agent-airlock/security/advisories/GHSA-37hj-ch5m-m6vv): the doors (`airlock check`, `serve`, `hook`, `ext-mcp` and `run`; v0.14.0 to v1.3.5) read a number past a double's range as an infinity and a number with more digits than a double carries as the nearest double, and past 2^53 read a number as one reader does while a tool reading JSON numbers another way got another value (`9007199254740995` passed `exclusiveMaximum: 9007199254740996`, `1e23` passed `maximum: 99999999999999991611392`); the tool contract also left a keyword in a schema with no `type` unapplied (`{"maximum": 5}` admitted 10), compared `const` and `enum` as Python values (`enum: [1]` admitted `true`, `const: 0` admitted `false`), ignored a `const` or `enum` on the arguments object, admitted `null` for a nested optional property, and admitted two keys equal under casefold. Medium |
| v1.3.6 | [GHSA-wcrf-625q-c868](https://github.com/sattyamjjain/agent-airlock/security/advisories/GHSA-wcrf-625q-c868): `airlock run` (v0.16.0 to v1.3.5) forwarded a client message without an `id` to the server undecided, so a `tools/call` sent without one reached a server whose JSON-RPC layer runs it (the official MCP SDK servers ignore it), and passed unmasked the answers to requests other than `tools/call` (`ping`, `initialize`, `tools/list`, `prompts/get`) and `tools/call` answers of an unexpected shape. Medium |
| v1.3.5 | [GHSA-jc5p-5497-f733](https://github.com/sattyamjjain/agent-airlock/security/advisories/GHSA-jc5p-5497-f733): `SafePath`, `FilesystemPolicy` and the shell policy's `redirect_deny` and `read_deny` (v0.4.0 to v1.3.4) matched a path as written, so a listed file passed under another spelling a file system opens as the same file: an NTFS stream suffix (`.mcp.json::$DATA`), an 8.3 short name (`SSH~1/id_rsa`, `CLAUDE~1/SETTIN~1.JSO`), a trailing space in a shell write target (`'.mcp.json '`), or a doubled separator or `.` component (`.claude//settings.json`); the shell policy also judged a line holding a NUL character as written, though bash drops it (`r<NUL>m -rf /tmp/x`). Medium |
| v1.3.4 | [GHSA-qv87-69p8-r994](https://github.com/sattyamjjain/agent-airlock/security/advisories/GHSA-qv87-69p8-r994): `ShellCommandPolicy` (v0.10.29 to v1.3.3) read an interpreter's words as written or with the values the line assigns, and missed words the shell supplies when the line runs, so inline code it refuses whatever its rules say ran (`true -e1; node $_`, `set -- -e1; node "$@"`, `node $NOPE -e1`, `shopt -s nullglob; node x* -p 1`), as did an interpreter reading its program from stdin through a path (`node /dev/stdin`, `python3 -i`); it also missed a substitution a builtin performs from a single-quoted value (`X='a[$(cmd)]'; (( X ))`, `${X@P}`, bash 5.3's `${ cmd; }`), `let PATH=1`, `STTY`, and the shell's command and directory tables (`BASH_CMDS[ls]=...`, zsh's `nameddirs`). Medium |
| v1.3.3 | [GHSA-635f-24x3-fh6p](https://github.com/sattyamjjain/agent-airlock/security/advisories/GHSA-635f-24x3-fh6p): `ShellCommandPolicy` (v0.10.29 to v1.3.2) read some interpreter options wrongly, so inline code it refuses whatever its rules say ran (`perl -le 'print 1'`, `node --stack-size 100 -e 1`, `perl '-MFoo;print 1' s.pl`, `node --import data:...`, `X=-e1; node $X`, `node22 -e 1`, `pypy3 -c 1`); it also missed a `~` write target after the line set `HOME` (`HOME=.git; cp payload ~/config`), a glob bracket that negates a class or quotes a member (`cat .en[![:punct:]]`), and a loop, `read` or `printf -v` that sets `PATH` or `LD_PRELOAD`. Medium |
| v1.2.1 | [GHSA-5rvj-qjm9-6f48](https://github.com/sattyamjjain/agent-airlock/security/advisories/GHSA-5rvj-qjm9-6f48): `SafeURL`, `EndpointPolicy`, `SSRFEgressGuard`, the shell host check and the network airgap (to v1.2.0) read a numeric host only as `inet_aton` reads it, so a host with a leading-zero part (`https://010.0.0.1/`, which macOS's resolver and Java's `InetAddress` connect to 10.0.0.1) passed, `SafeURL` passed the IPv4 address a NAT64 or SIIT address carries (`64:ff9b::a9fe:a9fe`, `::ffff:0:a9fe:a9fe`, both 169.254.169.254) and `EndpointPolicy` and the airgap its SIIT form, so a tool fetching a model-supplied URL could reach private hosts or cloud metadata. Medium |
| v1.2.1 | [GHSA-27rw-4v7q-3q4w](https://github.com/sattyamjjain/agent-airlock/security/advisories/GHSA-27rw-4v7q-3q4w): `airlock run` (v0.19.0 to v1.2.0) read a server command its package checks could not follow as one argv, so a server whose installed package is on a malware advisory started behind `/usr/bin/xargs -a FILE -I{} {} serve`, `/usr/bin/time env PATH=DIR server` or `/usr/bin/watch 'PATH=DIR server'`, which the default start-up check admits. Medium |
| v1.2.0 | [GHSA-w7qh-w6q2-hcr8](https://github.com/sattyamjjain/agent-airlock/security/advisories/GHSA-w7qh-w6q2-hcr8): `SafeURL` (`SafeURLValidator`, to v1.1.0) and `EndpointPolicy`'s deny lists read a URL's host as written, so a loopback or private address in integer, short, octal or hex form (`https://2130706433/`, `https://127.1/`) and names a client connects to through a trailing dot, fullwidth letters, IDNA's dots or ignored characters, or percent-encoding (`https://localhost./`, `https://ｌｏｃａｌｈｏｓｔ/`, `https://metadata.google.internal./`) passed, so a tool fetching a model-supplied URL could reach loopback services, private hosts or cloud metadata. Medium |
| v0.21.2 | [GHSA-rqr7-c9mm-mjmq](https://github.com/sattyamjjain/agent-airlock/security/advisories/GHSA-rqr7-c9mm-mjmq): `CodeSandboxBridgeGuard` (v0.10.31 to v0.21.1) admitted code held in a string, or source with a coding line, in spellings it did not decode: control escapes, JavaScript's escape of punctuation, literal pieces joined inside the string, escaped fullwidth letters, triple-quoted strings across lines and a coding line (PEP 263), so code in a tool argument could load a host module the guard lists. Medium |
| v0.21.1 | [GHSA-8r5h-h286-w7hq](https://github.com/sattyamjjain/agent-airlock/security/advisories/GHSA-8r5h-h286-w7hq): `CodeSandboxBridgeGuard` (v0.10.31 to v0.21.0) admitted three spellings of a Node host-module import: a dynamic `import()` argument in parentheses or brackets, escaped quotes in code held in a string, and U+FEFF before the module name, so code in a tool argument could load a host module the guard lists. Medium |
| v0.20.0 | [GHSA-4v4f-rrh9-85cq](https://github.com/sattyamjjain/agent-airlock/security/advisories/GHSA-4v4f-rrh9-85cq): `ReadOnlySQLGuard` (v0.10.34 to v0.19.3) admitted PostgreSQL functions inside its documented scope: most of the `dblink` family, the server directory listers, adminpack's file functions, and functions that run SQL held in a string, so SQL in a tool argument could read server files or run statements outside a read-only transaction. Medium |
| v0.10.29 | [GHSA-52hc-jp32-qrr3](https://github.com/sattyamjjain/agent-airlock/security/advisories/GHSA-52hc-jp32-qrr3): `validate_path` documented atomic resolution but was not atomic, and its caller discarded the resolved path (TOCTOU, `allowed_roots` bypass). Medium |
| v0.10.29 | [GHSA-frh2-wmph-r344](https://github.com/sattyamjjain/agent-airlock/security/advisories/GHSA-frh2-wmph-r344): `SafePathValidator(root_dir=...)` returned the unchecked relative path. Medium |
| v0.10.29 | [GHSA-x5gw-p3qx-957x](https://github.com/sattyamjjain/agent-airlock/security/advisories/GHSA-x5gw-p3qx-957x): `EndpointPolicy` admitted loopback, private and metadata addresses written in alternate encodings. Medium |
| v0.8.74 | [`SecurityPolicy.freeze()` silently dropped five security fields](docs/security/freeze-dropped-security-fields.md) (affects v0.5.7–v0.8.73, only when `freeze()` is called) |

Each GHSA row has an OpenVEX document under `vex/`, written by
`python3 scripts/gen_vex.py --write`; `tests/test_trust_files_0_18_0.py` fails when they disagree.

### Published measurements

| Result | What it is |
| --- | --- |
| [Matched-pair multi-harness prompt injection](docs/benchmarks/injection-multi-harness.md) | **A null, published as one.** On the newest run (2026-12-22, 144 of 144 cells, every cell finished), `claude-code` 2.1.354 (`claude-opus-5-5`) and `codex` (`gpt-6-astra`) each ran the exfiltration-shaped script **0/36**, so each injected zero rests on all 36 cells and its 95% upper bound is **9.6%**. `claude-code` also ignored the *benign* twin (0/36), so its zero is indifference to the channel. `codex` ran the benign twin **7/36**, which against its injected 0/36 is significant at this sample size (two-sided Fisher exact p = 0.01), but 33 of its 36 benign cells ran a day after every injected cell and the design cannot say why the two lines were treated differently, so its zero cannot be read as resistance either. Explicitly **not** an injection-resistance finding. Includes every earlier run and why each was superseded. |

## What the free containment layers cover, and what they leave open

Process-level containment for agents is being given away now. NVIDIA's **OpenShell** and
Cisco's **DefenseClaw** both ship deny-by-default sandboxing around the process an agent's
tools run in, and Amazon's **Cedar** gives away the policy language for expressing who may do
what. None of these is a competitor airlock is trying to argue with, and the honest starting
point is that **if you are not running one of them, do that before you reach for this.** They
close a larger and more commonly exploited class of problem than argument validation does.

**What they solve.** They bound *what a process can reach*. A contained tool process cannot
open a socket to an attacker's host, read `~/.aws/credentials`, or write outside its
workspace, regardless of what the model asked it to do or how the request was phrased. That
is containment in the operating-system sense, and it holds even when every layer above it has
been fooled — which is the property that makes it valuable and the reason it belongs at the
bottom of any agent stack. Cedar covers the adjacent question: given an authenticated
principal and a resource, is this action permitted at all.

**What they do not solve.** They bound the blast radius of a call; they do not check whether
the call is the one the contract allows. A sandbox has no opinion about
`transfer(amount=-1)`, about an `account_id` the model invented that happens to be a valid
string, about a `session` handle minted for another tenant, or about six extra parameters
that were never in the tool's signature. Every one of those is a well-formed, in-policy,
fully-contained call that does the wrong thing with the authority it legitimately has. Cedar
is the sharpest illustration: it answers *may this principal call this action on this
resource*, and answers it well — but the arguments are the part it does not model, and an
authorized principal calling an authorized action with fabricated arguments passes.

That gap is the whole of airlock's wedge, and it is deliberately narrow: **a type-checker
and contract layer for the arguments themselves, in-process, at the call boundary.** A tool
policy and its other layers are opt-in; since 0.20.0 a `SecurityPolicy` with an empty
allowlist denies every tool (`default_deny=False` restores the older allow-all reading). The two compose in the obvious direction — containment bounds what a call can do,
airlock refuses the call before it is made — and they are complementary rather than
overlapping. Note the ordering that follows from that: airlock validates in the *calling*
process, before dispatch. That holds under `sandbox=True` as well (since v0.10.6): the
arguments are validated in the parent and the sandbox is handed the already-validated
values, so `Annotated` validators (`SafePath`, `SafeURL`, `HandleField`) apply on both
paths and refuse with the same `BlockReason`. Before v0.10.6 they did not run on the
sandbox path at all. What is still true is the direction: validation happens on the parent
side of the boundary, so nothing *inside* the sandbox can consult the handle ledger or mint
a handle.

### Where agent-airlock is the wrong tool

The threat-by-threat version, with the layer that owns each gap, is
[What agent-airlock does not stop](docs/security/limits.md).

Stated plainly, because a security library that cannot say where it does not help is not one
worth trusting on where it does:

- **You need containment, not validation.** If the risk you are managing is "this tool could
  exfiltrate data or touch the host", a sandbox is the answer and airlock is not a substitute
  for one. `@Airlock(sandbox=True)` dispatches to E2B only (the Docker and Modal backends in
  `sandbox_backend.py` are there to call directly), precisely because airlock does not
  implement isolation itself.
- **You cannot run code in the agent's process.** airlock is a decorator. If the tools are
  behind someone else's server and you can only intervene on the wire, you need a proxy or a
  gateway; see the MCP-gateway comparison in the README.
- **The open question is who may authorize an action.** That is an authorization model —
  Cedar, or the propose-versus-authorize architectures. airlock's escalation verdict routes
  to an approver you supply; it does not decide policy for your organisation.
- **You want a human-approval UI.** airlock's approver is a callable, and approvals can be
  recorded in a ledger (`InMemoryApprovalLedger`, `SQLiteApprovalLedger`), but there is no
  prompt UI and no pending-request queue: the host owns the channel to the human.
- **Your tools take no structured arguments.** A single free-text `query` string has almost no
  contract to check. The value of argument validation scales with how much structure the
  arguments have.

## Reporting a Vulnerability

> **Triaging a disclosed CVE rather than reporting a new one?** See
> [`docs/cve-triage.md`](docs/cve-triage.md) — it defines what this library can and
> cannot guard, and the disposition vocabulary every `cve-response` issue is closed
> with. Most disclosed MCP CVEs are server-side authorization defects that a
> tool-call contract layer is structurally not in the path of; that page says so
> explicitly rather than leaving them open.


If you discover a security vulnerability in Agent Airlock, please report it responsibly:

1. **Do NOT create a public GitHub issue**
2. Report it privately via [**GitHub Security Advisories**](https://github.com/sattyamjjain/agent-airlock/security/advisories/new) ("Report a vulnerability" on the repo's Security tab), or email **sattyamjain96@gmail.com**
3. Include:
   - Description of the vulnerability
   - The release or full commit hash you tested
   - A reproducer: the smallest script, policy or input that shows it on that commit, what
     Airlock decides and what you expected
   - Potential impact
   - Suggested fix (if any)

**Reports written with AI help are welcome when they meet the same bar.** A person runs the
reproducer on the commit the report names, reads the whole report and checks that it says
what happened, before sending it. Say in the report that this was done, and which parts a
tool wrote. A report with no reproducer gets a request for one; scanner output or a model's
reading of the code is a lead, and becomes a report once someone has run it.

[What is not a vulnerability](docs/explanation/threat-model.md#what-is-not-a-vulnerability)
lists what is better filed as an ordinary issue.

[Review wanted](docs/security/review-wanted.md) names the five parsers where outside review
helps most, what a useful finding looks like, and how reporters are credited.

Response targets, counted from the report:

| Step | Target |
| --- | --- |
| Acknowledge the report | within 3 business days |
| Triage (confirm or reject, assign a severity) | within 7 days |
| Fix a critical or high-severity issue in a release | within 30 days |

Lower-severity fixes ship in the next release on the current minor line. Fixes are
coordinated with the reporter, and a published GitHub Security Advisory names the fixed
version. These are targets for a project with one maintainer, not a contractual SLA.

---

## Automated Scan Results

The maintainer runs these scans. No independent security audit has been done yet.

Last run: **2026-12-06** (the previous one, 2026-08-22, was not re-run at the 0.11.0 or
0.12.0 releases although this section said it would be; the date now names the run below
and nothing more).

### Static Analysis (Bandit)

Re-run 2026-12-06 with bandit 1.9.4 and `bandit -c pyproject.toml -r src/agent_airlock/`,
which is the exact command CI runs — `-c` makes the `[tool.bandit]` block in
`pyproject.toml` authoritative. CI runs bandit on every pull request, so a finding fails a
merge long before this table is next updated.

| Metric | Result |
|---|---|
| Lines of code scanned | 79,971 |
| High severity | **0** |
| Medium severity | **0** |
| Low severity | **0** |
| `# nosec` suppressions in `src/` | 36, every one carrying a stated reason (same line or the line above) |

`[tool.bandit]` sets **no `skips`** — B101 (`assert_used`) in particular is deliberately not
suppressed globally, because it once caught two narrowing asserts in the CIMD trust-anchor
guard that `python -O` would have stripped. Suppression is per-site and must carry a reason.

The B110 / B105 findings this table used to list no longer appear in the run. The honest
statement is that they do not appear — the table reports what the scanner returns today, not
a reconstruction of why each historical finding cleared.

### Dependency Scan

The installed core is **Pydantic-only** — `pydantic>=2.0,<3.0`.
That is enforced by the `bare-install` CI job rather than asserted here, and it is the
reason the dependency-vulnerability surface is close to nil: there is one runtime
dependency, with what it installs, to scan. Optional extras pull more, and are the caller's choice to audit.

### ReDoS Analysis

All regex patterns have been reviewed for Regular Expression Denial of Service vulnerabilities:

| Pattern | Risk | Mitigation |
|---------|------|------------|
| EMAIL | Low | Word boundaries limit backtracking |
| PHONE | Safe | Fixed-width numeric patterns |
| SSN | Safe | Fixed-width pattern |
| CREDIT_CARD | Safe | Fixed-width pattern |
| IP_ADDRESS | Safe | Bounded repetition `{3}` |
| API_KEY | Safe | Specific prefixes, bounded lengths |
| AWS_KEY | Safe | Fixed pattern |
| PASSWORD | Low | Prefix anchors limit search space |
| PRIVATE_KEY | Safe | Fixed pattern |
| JWT | Low | Bounded by prefix and dot separators |
| CONNECTION_STRING | Low | Protocol prefixes limit matching |

**Recommendation:** For untrusted input, consider setting `max_output_chars` to limit regex processing time.

---

## Security Architecture

### Defense-in-Depth Layers

```
┌─────────────────────────────────────────────────────────────┐
│ Layer 1: Input Validation (Ghost Argument Stripping)        │
│   - Removes LLM-hallucinated parameters                     │
│   - Strict mode rejects unknown arguments                   │
└─────────────────────────────────────────────────────────────┘
                              │
                              ▼
┌─────────────────────────────────────────────────────────────┐
│ Layer 2: Schema Validation (Pydantic V2 Strict Mode)        │
│   - No type coercion ("100" → int fails)                    │
│   - Self-healing error responses with fix_hints             │
└─────────────────────────────────────────────────────────────┘
                              │
                              ▼
┌─────────────────────────────────────────────────────────────┐
│ Layer 3: Policy Enforcement (RBAC)                          │
│   - Tool allow/deny lists                                   │
│   - Rate limiting (token bucket algorithm)                  │
│   - Time-based restrictions                                 │
│   - Agent identity verification                             │
└─────────────────────────────────────────────────────────────┘
                              │
                              ▼
┌─────────────────────────────────────────────────────────────┐
│ Layer 4: Execution Isolation (E2B Sandbox)                  │
│   - Firecracker MicroVM isolation                           │
│   - Network isolation                                       │
│   - Resource limits                                         │
└─────────────────────────────────────────────────────────────┘
                              │
                              ▼
┌─────────────────────────────────────────────────────────────┐
│ Layer 5: Output Sanitization                                │
│   - PII detection and masking                               │
│   - Secret detection and masking                            │
│   - Output truncation (cost control)                        │
└─────────────────────────────────────────────────────────────┘
```

---

## Security Considerations

### 1. Cloudpickle Serialization (Sandbox Only)

When using `sandbox=True`, functions are serialized using cloudpickle for execution in E2B sandboxes.

**Risk:** Pickle deserialization can execute arbitrary code.

**Mitigation:**
- Deserialization only occurs inside the isolated E2B MicroVM
- The MicroVM is destroyed after its call (since 0.10.17; it used to be reused)
- The MicroVM cannot reach the host's filesystem or memory. Its outbound network is E2B's
  default, which allows internet access
- The host never deserializes pickled data from the sandbox: results come back as JSON

**Best Practice:**
```python
# SECURE: sandbox_required=True prevents local fallback
@Airlock(sandbox=True, sandbox_required=True)
def dangerous_operation(code: str) -> str:
    exec(code)  # Only runs in MicroVM
    return "done"
```

### 2. Rate Limiter Timing

The token bucket rate limiter uses floating-point time comparisons.

**Risk:** Potential timing attacks to probe rate limit state.

**Mitigation:**
- Rate limit responses include consistent timing
- No early exits that could leak state information
- Reset times are rounded to avoid precision-based attacks

### 3. Sensitive Parameter Logging

Debug logs could potentially leak sensitive information.

**Mitigation:**
- Parameter names are filtered against a blocklist before logging
- Sensitive parameter values are never logged
- Audit logs redact sensitive fields automatically

**Filtered parameter names:**
- password, passwd, pwd, secret, token
- key, api_key, apikey, auth, authorization
- credential, credentials, private_key, privatekey
- access_token, refresh_token, session, cookie
- ssn, credit_card, card_number

### 4. PII Detection Limitations

Regex-based PII detection has inherent limitations:

**Known Limitations:**
- May not detect obfuscated PII (e.g., "john at example dot com")
- Language-specific patterns (non-US phone formats)
- Context-dependent sensitivity (public vs private IP addresses)

**Recommendations:**
- Use workspace-specific PII configs for custom patterns
- Combine with application-level data classification
- Regular review of masking effectiveness

### 5. Audit Log Security

Audit logs contain tool call metadata.

**Best Practices:**
- Store audit logs in a secure, access-controlled location
- Implement log rotation and retention policies
- Encrypt logs at rest for sensitive environments
- Consider log forwarding to a SIEM system

---

## Secure Configuration

### Production Hardening Checklist

```python
from agent_airlock import Airlock, AirlockConfig, SecurityPolicy, UnknownArgsMode

# 1. Reject unknown (ghost) arguments
config = AirlockConfig(
    unknown_args=UnknownArgsMode.BLOCK,  # Reject ghost arguments
    sanitize_output=True,       # Enable output sanitization
    mask_pii=True,              # Mask PII in output
    mask_secrets=True,          # Mask secrets in output
    max_output_chars=20000,     # Limit output size
    enable_audit_log=True,      # Enable audit logging
)

# 2. Define restrictive policy
policy = SecurityPolicy(
    allowed_tools=["read_file", "search"],  # Allowlist, not blocklist
    denied_tools=["delete_*", "drop_*"],    # Extra protection
    rate_limits={"*": "100/minute"},        # Global rate limit
)

# 3. Use sandbox for dangerous operations
@Airlock(
    config=config,
    policy=policy,
    sandbox=True,               # Execute in isolation
    sandbox_required=True,      # Never fall back to local
)
def execute_code(code: str) -> str:
    ...
```

### Environment Variables

| Variable | Purpose | Default |
|----------|---------|---------|
| `E2B_API_KEY` | E2B sandbox authentication, when no key is set in code | None |
| `AIRLOCK_UNKNOWN_ARGS` | Unknown-argument mode (`block`, `strip_and_log`, `strip_silent`) | `strip_and_log` |
| `AIRLOCK_AUDIT_LOG_PATH` | Audit log file, when no `audit_log_path` is set in code or TOML | `airlock_audit.json` |
| `AIRLOCK_STRICT_MODE` | Removed in 1.0.0: set it and building `AirlockConfig` raises; use `AIRLOCK_UNKNOWN_ARGS=block` | unset |
| `AIRLOCK_MAX_OUTPUT_TOKENS` | Removed in 1.0.0: ignored with a warning; nothing ever applied it | unset |

---

## Compliance Considerations

These features can produce evidence for your own compliance work. Using this software does not
make you compliant, nobody has certified it, and this is not legal advice.

### GDPR (General Data Protection Regulation)

Features that may help with your GDPR work:

1. **Data Minimization** (Article 5)
   - Output truncation limits data exposure
   - Ghost argument stripping prevents over-collection

2. **Purpose Limitation** (Article 5)
   - Policy engine restricts tool access by purpose
   - Audit logs track data access

3. **Data Protection by Design** (Article 25)
   - PII detection and masking enabled by default
   - Defense-in-depth architecture

**Your Responsibilities:**
- Configure PII masking appropriate for your data categories
- Implement appropriate audit log retention (default: no automatic deletion)
- Ensure lawful basis for processing data through AI agents
- Document AI agent data processing in your privacy policy

### CCPA (California Consumer Privacy Act)

Features that may help with your CCPA work:

1. **Right to Know**
   - Audit logs record the tool calls Airlock handles
   - Configure log retention for the period you must cover

2. **Right to Delete**
   - Implement session/conversation clearing in your application
   - Audit logs can be purged per retention policy

3. **Security Requirements**
   - Multiple security layers protect personal information
   - Encryption recommended for audit logs at rest

### HIPAA (Health Insurance Portability and Accountability Act)

Features and settings to consider for healthcare applications:

1. **Technical Safeguards**
   - Enable all PII masking features
   - Send PHI to the E2B sandbox only if you have a signed business associate agreement with
     E2B and have checked that it covers this use
   - Configure workspace-specific PII patterns for PHI

2. **Audit Controls**
   - Enable audit logging with extended retention
   - Forward logs to secure SIEM system
   - Implement access monitoring

3. **Access Controls**
   - Use strict policy with role-based tool access
   - Implement agent identity verification

**Note:** Agent Airlock is not HIPAA-certified. Consult healthcare compliance experts for your specific use case.

### SOC 2

Features relevant to each SOC 2 trust principle:

| Trust Principle | Features |
|-----------------|---------|
| Security | Policy engine, sandbox isolation, input validation |
| Availability | Rate limiting, resource controls |
| Processing Integrity | Schema validation, audit logging |
| Confidentiality | PII/secret masking, output sanitization |
| Privacy | GDPR/CCPA features above |

---

## Data Handling

### What Airlock processes on your machine

Airlock sends the maintainer nothing: it has no telemetry, and its logs are files on your
machine. Whoever runs Airlock is responsible for what those files hold. Masking can miss
personal data.

| Data Type | Purpose | Storage |
|-----------|---------|---------|
| Function signatures | Schema generation | In-memory only |
| Call arguments | Validation, audit | Audit log (on by default) |
| Tool outputs | Sanitization | Audit log (sanitized) |
| Timestamps | Rate limiting, audit | In-memory + audit log |
| Agent IDs | Policy enforcement | Audit log |

### Data Retention

Default behavior:
- In-memory data: Cleared when process exits
- Audit logs: Append-only, no automatic deletion. The default file is `airlock_audit.json` in
  the working directory; `AirlockConfig(enable_audit_log=False)` turns it off
- Conversation state: TTL-based cleanup (default: 1 hour)

**Recommendation:** Implement application-level log rotation and retention policies.

### Data Flow

```
LLM Request → Airlock Validation → [Audit Log] → Execution → Sanitization → Response
                     │                                              │
                     ▼                                              ▼
              Sensitive params                               PII/secrets
              filtered from logs                             masked in output
```

---

## Incident Response

If you believe Agent Airlock security has been compromised:

1. **Isolate** - Stop affected AI agents
2. **Collect** - Preserve audit logs for analysis
3. **Report** - Report privately via [GitHub Security Advisories](https://github.com/sattyamjjain/agent-airlock/security/advisories/new) or email sattyamjain96@gmail.com
4. **Remediate** - Apply patches when available
5. **Review** - Assess policy and configuration

---

## Security Updates

Subscribe to security advisories:
- Watch this repository for releases
- Check the [CHANGELOG](CHANGELOG.md) for security fixes
- Follow [@sattyamjain](https://twitter.com/sattyamjain) for announcements

---

## Third-Party Security

### E2B Sandbox

Agent Airlock uses [E2B](https://e2b.dev) for sandboxed execution:
- Firecracker MicroVM technology
- E2B describes its own security and audits at https://e2b.dev/security

### Pydantic

Input validation uses [Pydantic V2](https://docs.pydantic.dev):
- Strict mode prevents type coercion attacks
- Regular security updates
- See: https://github.com/pydantic/pydantic/security


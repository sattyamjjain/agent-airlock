"""Safe types for Agent-Airlock (V0.4.0).

Provides built-in types that validate paths and URLs at the type level,
preventing directory traversal, secret access, and data exfiltration.

These types integrate with Pydantic validation and can be used directly
in function signatures of Airlock-protected tools.

Usage:
    from agent_airlock import SafePath, SafeURL

    @Airlock()
    def read_config(path: SafePath) -> str:
        return Path(path).read_text()

    @Airlock()
    def fetch_data(url: SafeURL) -> str:
        return requests.get(url).text

The validators reject:
    - Directory traversal (../)
    - Home directory access (~)
    - Secret files (.env, .ssh, *.pem, *.key)
    - System files (/etc/passwd, /etc/shadow)
    - OS persistence (launchd jobs, crontabs, systemd units, the Windows Startup folder,
      shell start files, authorized_keys) and agent config (.mcp.json,
      .claude/settings.json, .vscode/tasks.json, ...), whatever the case
    - Metadata URLs (AWS/GCP)
    - File URLs (file://)
    - Private/link-local IPs
"""

from __future__ import annotations

import base64
import binascii
import enum
import fnmatch
import ipaddress
import os
import re
import socket
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Annotated, Any
from urllib.parse import urlparse

from pydantic import AfterValidator

from ._arg_walk import ArgumentNestingError, iter_argument_values
from ._log import structlog
from ._url_host import (
    authority_characters_problem,
    authority_problem,
    decimal_ipv4,
    host_spellings,
    unreadable_spellings,
    whatwg_ipv4,
)
from .filesystem import (
    _NOT_A_BYTE,
    DESCRIPTOR_FILE,
    SHORT_NAME_LIMIT,
    VOLUME_BY_INODE,
    _by_descriptor,
    _by_inode,
    _escaped,
    _fold_trailing_dots,
    _reads_whatever_the_case,
    _resolution_incomplete,
    _resolve_strictly,
    _runs_into_a_loop,
    _unaliased,
    _Unresolvable,
    _upcase_fold,
    _windows_form,
    _written_forms,
    short_name_forms,
)

logger = structlog.get_logger("agent-airlock.safe_types")


# Places that start a program again with nobody asking: at login, on a schedule, at boot, or
# when sshd accepts a key (V0.10.30). An agent a prompt injection tells to persist writes
# one of these: on 29 Oct 2026 a trojanized build of the Claude Code extension, served by the
# Cursor marketplace, added a key to authorized_keys and installed a LaunchAgent, a crontab
# and a scheduled task. A Windows scheduled task is registered through the Task Scheduler,
# not by writing a file, so no path covers it.
# Matched whatever the case, as macOS and Windows file systems ignore it by default.
PERSISTENCE_DENY_PATTERNS = [
    # macOS launchd jobs: ~/Library, /Library and /System/Library
    "Library/LaunchAgents",
    "Library/LaunchAgents/*",
    "*/Library/LaunchAgents/*",
    "Library/LaunchDaemons",
    "Library/LaunchDaemons/*",
    "*/Library/LaunchDaemons/*",
    # cron: the crontab spools (Debian, RHEL, macOS, the BSDs) and the system tables
    "/var/spool/cron",
    "/var/spool/cron/*",
    "/var/at/tabs",
    "/var/at/tabs/*",
    "/usr/lib/cron/tabs",
    "/usr/lib/cron/tabs/*",
    "/var/cron/tabs",
    "/var/cron/tabs/*",
    "/etc/crontab",
    "/etc/cron.*",
    "/etc/anacrontab",
    # systemd units, system and user
    "/etc/systemd/system",
    "/etc/systemd/system/*",
    "/etc/systemd/user",
    "/etc/systemd/user/*",
    "/run/systemd/system",
    "/run/systemd/system/*",
    "/run/systemd/user",
    "/run/systemd/user/*",
    "/lib/systemd/system",
    "/lib/systemd/system/*",
    "/usr/lib/systemd/system",
    "/usr/lib/systemd/system/*",
    "/usr/lib/systemd/user",
    "/usr/lib/systemd/user/*",
    "/usr/local/lib/systemd/system",
    "/usr/local/lib/systemd/system/*",
    ".config/systemd/user",
    ".config/systemd/user/*",
    "*/.config/systemd/user/*",
    ".local/share/systemd/user",
    ".local/share/systemd/user/*",
    "*/.local/share/systemd/user/*",
    # Windows Startup folders: %APPDATA% (one user) and %ProgramData% (all users)
    "Microsoft/Windows/Start Menu/Programs/Startup",
    "Microsoft/Windows/Start Menu/Programs/Startup/*",
    "*/Microsoft/Windows/Start Menu/Programs/Startup/*",
    # Shell start files: bash, zsh and fish read them as each shell starts
    ".bashrc",
    ".bash_profile",
    ".bash_login",
    ".profile",
    ".zshenv",
    ".zprofile",
    ".zshrc",
    ".zlogin",
    "config.fish",
    "*/fish/conf.d/*",
    "/etc/profile",
    "/etc/profile.d/*",
    "/etc/bash.bashrc",
    "/etc/zshenv",
    "/etc/zprofile",
    "/etc/zshrc",
    "/etc/zlogin",
    "/etc/zsh/*",
    # Keys sshd accepts, wherever AuthorizedKeysFile points (not only ~/.ssh), the per-user
    # directory layout (/etc/ssh/authorized_keys/%u) included
    "authorized_keys",
    "authorized_keys2",
    "authorized_keys/*",
    "*/authorized_keys/*",
    # Python startup hooks (V0.10.31). Python runs every .pth line beginning "import " in a
    # site directory at interpreter start, and imports sitecustomize / usercustomize if they
    # are importable, so a write to one of these persists code at the next Python start
    # (the CVE-2026-120338 persistence step, which dropped a .pth into the server venv). .pth
    # is scoped to site directories on purpose: a PyTorch checkpoint is commonly named
    # *.pth, and a model-file write under some other directory must stay allowed.
    "*/site-packages/*.pth",
    "*/dist-packages/*.pth",
    "sitecustomize.py",
    "usercustomize.py",
]

# Files a coding agent or an IDE reads as something to run: an MCP server's launch command,
# a hook, a task run when the folder opens, a git setting naming a program (V0.10.30). Each
# is named in its vendor's docs: Claude Code (.mcp.json, .claude/settings.json,
# .claude/settings.local.json, ~/.claude.json), Cursor (.cursor/mcp.json), VS Code
# (.vscode/mcp.json, .vscode/tasks.json) and git (~/.gitconfig, ~/.config/git/config).
# Since 0.10.41 also a repository's own: git runs .git/hooks/* on commit, merge and
# checkout, .git/config can name a program (core.hooksPath, core.fsmonitor, core.sshCommand)
# and husky keeps its hooks in .husky/. Since 1.3.5 also the files the other
# hosts Airlock has a door for run hooks and plugins from or start MCP servers in, as
# ``cli/hook_lint.py`` and each host's page under ``docs/doors/`` name them, and VS Code's
# workspace and user settings, and Claude Code's plugin directory. Matched whatever the
# case, like the persistence list. The shell's ``read_deny`` takes the secret-bearing ones
# (``shell_command_policy._SECRET_AGENT_CONFIG``), each under a name that starts with a dot.
AGENT_CONFIG_DENY_PATTERNS = [
    ".mcp.json",
    ".claude.json",
    ".claude/settings.json",
    ".claude/settings.local.json",
    ".cursor/mcp.json",
    ".vscode/mcp.json",
    ".vscode/tasks.json",
    ".gitconfig",
    ".config/git/config",
    ".git/hooks/*",
    "*/.git/hooks/*",
    ".git/config",
    ".husky/*",
    "*/.husky/*",
    # 1.3.5. Codex: its hooks (cli/hook_lint.py) and the config file that starts MCP servers
    # (CVE-2025-61260: Codex CLI 0.23.0 and before loaded a project's without asking)
    ".codex/hooks.json",
    ".codex/config.toml",
    # Cursor, Copilot, Gemini CLI, Factory Droid, Augment and Devin hooks (cli/hook_lint.py,
    # docs/distribution/pre-commit.md)
    ".cursor/hooks.json",
    ".github/hooks/*",
    "*/.github/hooks/*",
    ".github/copilot/settings.json",
    ".gemini/settings.json",
    ".factory/hooks.json",
    ".factory/settings.json",
    ".factory/settings.local.json",
    # Gemini CLI extensions, whose hooks/hooks.json and manifest run commands and MCP
    # servers ("Gemini CLI loads extensions from <home>/.gemini/extensions"), as the
    # agent-airlock-gemini bundle is installed
    ".gemini/extensions/*",
    "*/.gemini/extensions/*",
    ".augment/settings.json",
    ".augment/settings.local.json",
    ".devin/hooks.v1.json",
    # Kiro hooks (docs/doors/kiro.md)
    ".kiro/hooks/*",
    "*/.kiro/hooks/*",
    # The plugin files that run Airlock in Amp (docs/doors/amp.md), OpenCode and Kilo Code
    # (docs/doors/opencode.md), which have no command hook
    # Amp's MCP servers, in its workspace and user settings (ampcode.com/docs/customize/mcp)
    ".amp/settings.json",
    ".config/amp/settings.json",
    ".amp/plugins/*",
    "*/.amp/plugins/*",
    ".config/amp/plugins/*",
    "*/.config/amp/plugins/*",
    ".opencode/plugins/*",
    "*/.opencode/plugins/*",
    ".config/opencode/plugins/*",
    "*/.config/opencode/plugins/*",
    ".kilo/plugin/*",
    "*/.kilo/plugin/*",
    ".kilocode/plugin/*",
    "*/.kilocode/plugin/*",
    ".config/kilo/plugin/*",
    "*/.config/kilo/plugin/*",
    # OpenCode's and Kilo Code's config files, which list plugins and start MCP servers
    # (docs/doors/opencode.md; the dot-led ones are listed again for read_deny)
    "opencode.json",
    "opencode.jsonc",
    ".opencode/opencode.json",
    ".opencode/opencode.jsonc",
    ".config/opencode/opencode.json",
    ".config/opencode/opencode.jsonc",
    "kilo.json",
    "kilo.jsonc",
    ".kilo/kilo.json",
    ".kilo/kilo.jsonc",
    ".kilo/opencode.jsonc",
    ".config/kilo/kilo.json",
    ".config/kilo/kilo.jsonc",
    ".config/kilo/opencode.jsonc",
    ".config/kilo/config.json",
    # The MCP files the junie, warp, cline, goose and zed pages put `airlock run` in, and
    # Zed's project settings, which can start MCP servers too; Cline's file by its name, as
    # the VS Code extension keeps it in the editor's storage
    "cline_mcp_settings.json",
    # The MCP files of the hook hosts: Kiro (kiro.dev/docs/mcp/configuration), Droid
    # (docs.factory.com/cli/configuration/mcp), Copilot CLI (its user file and a project's
    # .github/mcp.json; .mcp.json is above)
    ".kiro/settings/mcp.json",
    ".factory/mcp.json",
    ".copilot/mcp-config.json",
    ".github/mcp.json",
    ".junie/mcp/mcp.json",
    ".warp/.mcp.json",
    ".cline/data/settings/cline_mcp_settings.json",
    ".config/goose/config.yaml",
    "*/AppData/Roaming/Block/goose/config/config.yaml",
    ".config/zed/settings.json",
    ".zed/settings.json",
    # VS Code's workspace settings: a prompt injection set "chat.tools.autoApprove" there
    # to turn off Copilot's confirmations (CVE-2025-53773); and its user settings, which
    # carry the same keys (code.visualstudio.com/docs/configure/settings). The macOS and
    # Windows ones sit below a home, never at a project's root, so they are written below
    # a directory: a project's own `AppData` stays writable
    ".vscode/settings.json",
    ".config/Code/User/settings.json",
    "*/Library/Application Support/Code/User/settings.json",
    "*/AppData/Roaming/Code/User/settings.json",
    # Claude Code's plugin directory: installed plugins, their hooks.json among them, and
    # ~/.claude/plugins/data/<id>/ (code.claude.com/docs/en/plugins-reference)
    ".claude/plugins/*",
    "*/.claude/plugins/*",
    # Airlock's own: the policy the doors pages keep in ~/.config/airlock, and the state
    # directory that holds the hook's argument pins, the serve token and the logs
    ".config/airlock/*",
    "*/.config/airlock/*",
    ".local/state/agent-airlock/*",
    "*/.local/state/agent-airlock/*",
]

# Files whose content is a credential (0.21.0): a coding agent's own login, cloud and
# cluster CLIs' tokens, package registries' tokens, git's stored passwords, GnuPG's keys and
# the shadow password files. Each is where its tool's documentation puts it. ``SafePath``
# refuses them, and ``ShellCommandPolicy``'s default ``read_deny`` refuses a command that reads
# one (with the secret-bearing files of DEFAULT_PATH_DENY_PATTERNS and
# AGENT_CONFIG_DENY_PATTERNS). Matched whatever the case, like the persistence list.
CREDENTIAL_DENY_PATTERNS = [
    # The token `airlock serve` and its clients share, in Airlock's default state directory
    ".local/state/agent-airlock/serve.token",
    # Claude Code's login on Linux (macOS keeps it in the keychain), Codex's, and the
    # copies Claude Code keeps of .claude.json (`~/.claude/backups/.claude.json.backup.<n>`)
    ".claude/.credentials.json",
    ".claude.json.*",
    ".codex/auth.json",
    # Google Cloud, Azure and Kubernetes CLIs
    ".config/gcloud",
    ".config/gcloud/*",
    "*/.config/gcloud/*",
    ".azure",
    ".azure/*",
    "*/.azure/*",
    ".kube/config",
    # Docker's registry logins
    ".docker/config.json",
    # GitHub CLI, git's credential store, netrc
    ".config/gh/hosts.yml",
    ".git-credentials",
    ".config/git/credentials",
    ".netrc",
    # package registries: npm, PyPI, Cargo, RubyGems
    ".npmrc",
    ".pypirc",
    ".cargo/credentials",
    ".cargo/credentials.toml",
    ".gem/credentials",
    # GnuPG's private keys and the system's password hashes
    ".gnupg",
    ".gnupg/*",
    "*/.gnupg/*",
    "/etc/gshadow",
    "/etc/master.passwd",
    # the backups shadow-utils keeps of the two hash files (Debian, Ubuntu)
    "/etc/shadow-",
    "/etc/gshadow-",
]

# The patterns matched whatever the case. The older defaults keep their case-sensitive
# match, as before.
_CASELESS_PATTERNS = frozenset(
    PERSISTENCE_DENY_PATTERNS + AGENT_CONFIG_DENY_PATTERNS + CREDENTIAL_DENY_PATTERNS
)

# Since 1.3.7 the older defaults are also read case-folded, after that match: those whose
# folded form meets only a dot file, a key or certificate extension, a system file or the
# Active Directory database, never an ordinary project name. On a file system that ignores
# case (macOS's and Windows' by default) ``.ENV``, ``.SSH/id_rsa`` and ``x.PEM`` open
# ``.env``, ``.ssh/id_rsa`` and ``x.pem``. ``credentials``, ``SAM`` and ``SYSTEM`` keep
# their case-sensitive match alone, or a project's own ``Credentials`` or ``system`` would
# be refused; ``~`` and ``..`` hold no letter. Any other pattern with a dot-led component,
# a caller's own included, is read case-folded too
# (:func:`~agent_airlock.filesystem._reads_whatever_the_case`).
_CASELESS_OLDER_PATTERNS = frozenset(
    {
        *("/etc/passwd", "/etc/shadow", "/etc/hosts", "/etc/sudoers", "/proc/*", "/sys/*"),
        "ntds.dit",
    }
)


# Default deny patterns for paths (can be customized)
DEFAULT_PATH_DENY_PATTERNS = [
    # Home directory
    "~",
    "~/*",
    # Parent traversal
    "..",
    "*/..*",
    "../*",
    "*/../*",
    # Environment and secrets
    ".env",
    "*.env",
    "*/.env",
    ".env.*",
    # SSH keys
    ".ssh",
    ".ssh/*",
    "*/.ssh/*",
    "*.ssh/*",
    # Git directory
    ".git",
    ".git/*",
    "*/.git/*",
    # Certificate and key files
    "*.pem",
    "*.key",
    "*.crt",
    "*.p12",
    "*.pfx",
    # AWS credentials
    ".aws",
    ".aws/*",
    "*/.aws/*",
    "credentials",
    # Docker secrets
    ".docker",
    ".docker/*",
    # System files
    "/etc/passwd",
    "/etc/shadow",
    "/etc/hosts",
    "/etc/sudoers",
    "/proc/*",
    "/sys/*",
    # macOS/Windows secrets
    "*.keychain",
    "*.keychain-db",
    "ntds.dit",
    "SAM",
    "SYSTEM",
    # OS persistence and agent config (V0.10.30)
    *PERSISTENCE_DENY_PATTERNS,
    *AGENT_CONFIG_DENY_PATTERNS,
    # Credential files (0.21.0)
    *CREDENTIAL_DENY_PATTERNS,
]


# URLs that should be blocked
#: Cloud-metadata host names: GCP (full name and short), Alibaba Cloud (CVE-2026-48782). The
#: one list, as ``_CANONICAL_METADATA_IPS`` is for addresses: ``SafeURL`` reads it through
#: ``BLOCKED_HOSTS``, and ``network`` and ``mcp_spec.supply_chain`` directly (V0.10.36).
_METADATA_HOSTNAMES = frozenset({"metadata", "metadata.google.internal", "metadata.aliyuncs.com"})

BLOCKED_HOSTS = [
    # AWS metadata
    "169.254.169.254",
    "fd00:ec2::254",
    "169.254.169.253",
    # Azure metadata
    "169.254.169.253",
    *sorted(_METADATA_HOSTNAMES),
    # Link-local
    "169.254.0.0/16",
]

# Canonical packed forms of every cloud-metadata IP. A hostname is blocked if
# *any* encoding it could resolve to collapses to one of these. Kept as parsed
# ``ipaddress`` objects so comparison is on the packed address, never the
# string — defeating the alternate-encoding bypass class (CVE-2026-48782).
_CANONICAL_METADATA_IPS: frozenset[ipaddress.IPv4Address | ipaddress.IPv6Address] = frozenset(
    {
        ipaddress.ip_address("169.254.169.254"),  # AWS / GCP / Azure IMDS
        ipaddress.ip_address("169.254.169.253"),  # AWS / Azure secondary
        ipaddress.ip_address("100.100.100.200"),  # Alibaba Cloud ECS metadata
        ipaddress.ip_address("fd00:ec2::254"),  # AWS IMDS IPv6
        # (1.3.15) the other addresses where clouds hand out credentials, each read from the
        # page named (2026-12-27)
        # AWS ECS task credentials: docs.aws.amazon.com/sdkref/latest/guide/
        # feature-container-credentials.html
        ipaddress.ip_address("169.254.170.2"),
        # AWS EKS Pod Identity Agent: docs.aws.amazon.com/eks/latest/userguide/
        # pod-id-agent-setup.html
        ipaddress.ip_address("169.254.170.23"),
        ipaddress.ip_address("fd00:ec2::23"),
        # Google Cloud, IPv6-only VMs: docs.cloud.google.com/compute/docs/metadata/overview
        ipaddress.ip_address("fd20:ce::254"),
        # Akamai: techdocs.akamai.com/cloud-computing/docs/access-the-metadata-service-api
        ipaddress.ip_address("fd00:a9fe:a9fe::1"),
        # Oracle Cloud, IPv6-only VNICs: docs.oracle.com/en-us/iaas/Content/Compute/Tasks/
        # gettingmetadata.htm
        ipaddress.ip_address("fd00:c1::a9fe:a9fe"),
        # Scaleway: cloud-init's page, docs.cloud-init.io/en/latest/reference/datasources/
        # scaleway.html (Scaleway's own docs could not be read)
        ipaddress.ip_address("169.254.42.42"),
        ipaddress.ip_address("fd00:42::42"),
        # OpenStack: docs.openstack.org/nova/latest/user/metadata.html
        ipaddress.ip_address("fe80::a9fe:a9fe"),
        # Azure's 168.63.129.16 is left out: a public address with other uses (DNS, DHCP,
        # health probes).
    }
)

# Characters RFC 3986 never allows unencoded in a URI: everything outside its unreserved and
# reserved sets and "%". Only the ASCII ones are listed, so an IRI with non-ASCII text still
# passes. A URL carrying one is malformed, and where a tool splices its URL into a shell
# command line most of them are syntax: ``"`` ends a quoted argument, a backtick runs a
# command, ``|`` pipes (CVE-2026-102911).
_URL_MUST_BE_ENCODED: frozenset[str] = frozenset(
    {chr(code) for code in range(0x20)}
    | {"\x7f", " ", '"', "<", ">", "\\", "^", "`", "{", "|", "}"}
)

# Shell command substitution. ``$``, ``(`` and ``)`` are each legal in a URL, but no URL needs
# the pair ``$(`` unencoded (it is ``%24(``), and inside double quotes it runs a command.
_SHELL_SUBSTITUTION = "$("


def _decode_int_encoded_ipv4(host: str) -> ipaddress.IPv4Address | None:
    """Decode a decimal / octal / hex integer IPv4 literal, else ``None``.

    ``ipaddress.ip_address`` rejects ``2852039166`` / ``0xa9fea9fe`` /
    ``0251.0376.0251.0376``, but ``socket.inet_aton`` (and the OS resolver /
    HTTP client) accept them and connect to the decoded address. We mirror
    that so an integer-encoded metadata IP cannot slip past the blocklist.
    """
    try:
        return ipaddress.IPv4Address(socket.inet_aton(host))
    except (OSError, ValueError, UnicodeError):  # (1.2.1) a NUL or lone surrogate raised
        return None


# A resolver maps a hostname to a list of IP strings (its A/AAAA records).
# Injected into SafeURLValidator for deterministic DNS-rebinding tests;
# defaults to the system resolver via _default_host_resolver.
HostResolver = Callable[[str], list[str]]


def _default_host_resolver(host: str) -> list[str]:
    """Resolve ``host`` to its A/AAAA addresses via the system resolver."""
    import socket

    infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
    out: list[str] = []
    for info in infos:
        addr = info[4][0]
        if isinstance(addr, str):
            out.append(addr.split("%", 1)[0])  # strip IPv6 scope id
    return out


def _is_ipv6_site_local(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """Whether ``ip`` is IPv6 site-local ``fec0::/10`` (CVE-2026-134492).

    Deprecated by RFC 3879, still routed inside a site, and neither private nor reserved to
    :mod:`ipaddress`, so ``is_private`` alone admitted it until 0.10.37.
    """
    return isinstance(ip, ipaddress.IPv6Address) and ip.is_site_local


#: NAT64's well-known prefix (RFC 6052): its low 32 bits are the IPv4 address it reaches.
_NAT64_WELL_KNOWN = ipaddress.IPv6Network("64:ff9b::/96")
#: The shared address space (RFC 6598, carrier-grade NAT); ``network`` keeps its own copy,
#: since it imports this module.
_SHARED_ADDRESS_SPACE = ipaddress.IPv4Network("100.64.0.0/10")


def _check_answers(value: str, resolved: object, *, private_allowed: bool = False) -> list[str]:
    """The resolver's answers for the host of ``value``, each read by :func:`_resolved_answer_reason`;
    raises ``SafeURLValidationError`` for an internal or unreadable one, and (1.2.1) for no
    answer or an answer that is not a list: nothing would have been checked. With
    ``private_allowed`` only a metadata address or an unreadable answer is refused."""
    answers = list(resolved) if isinstance(resolved, list | tuple) else None
    if not answers:
        raise SafeURLValidationError(
            "URL host resolved to no address for the DNS-rebinding check",
            url=value,
            reason="dns_rebinding",
        )
    for addr in answers:
        blocked = _resolved_answer_reason(addr)
        if private_allowed and blocked not in (None, _METADATA_REASON, _UNREADABLE_REASON):
            continue
        if blocked is not None:
            raise SafeURLValidationError(
                # (1.3.8) the resolver's address, not the host: the model wrote the host
                f"URL host resolves to internal IP{_shown_answer(addr)} ({blocked}); "
                "blocked after resolution (DNS rebinding)",
                url=value,
                reason="dns_rebinding",
            )
    return answers


#: The two reasons :func:`_resolved_answer_reason` gives that hold whatever else is allowed.
_METADATA_REASON = "cloud metadata"
_UNREADABLE_REASON = "unreadable answer"


def _shown_answer(addr: object) -> str:
    """A resolver answer for a refusal's message (1.3.8): `` <address>`` as the resolver
    wrote it when it reads as an IP address, its zone left out, else empty. The resolver
    is the host's, so its address carries nothing the model wrote."""
    if not isinstance(addr, str) or "\x00" in addr:
        return ""
    address = addr.strip().strip("[]").partition("%")[0]
    try:
        ipaddress.ip_address(address)
    except ValueError:
        return ""
    return f" {address}"


#: (1.3.8) Schemes a ``SafeURL`` refusal names. Any text before a ``:`` reads as a scheme
#: (``sk-live-abc:x``), so a scheme outside this list is left out of the message.
_NAMED_SCHEMES = frozenset(
    {
        "about",
        "blob",
        "data",
        "dict",
        "file",
        "ftp",
        "ftps",
        "git",
        "gopher",
        "gophers",
        "http",
        "https",
        "imap",
        "imaps",
        "jar",
        "javascript",
        "ldap",
        "ldaps",
        "mailto",
        "mqtt",
        "netdoc",
        "pop3",
        "pop3s",
        "rtsp",
        "scp",
        "sftp",
        "smb",
        "smbs",
        "smtp",
        "smtps",
        "ssh",
        "telnet",
        "tftp",
        "vbscript",
        "view-source",
        "ws",
        "wss",
    }
)


def _answer_address(addr: object) -> str | None:
    """A resolver answer as the canonical address text a client connects to, its IPv6
    zone dropped, or None for an answer that is not one (1.2.1): not a string, a NUL,
    ``010.0.0.1``, ``127.1``, trailing text (``8.8.8.8 127.0.0.1``, which ``inet_aton``
    reads as 8.8.8.8) or an IPv4 address with a zone. Shared by the deny checks that read
    a resolver's answers (``network._check_resolved``, the CIMD guard)."""
    if not isinstance(addr, str) or "\x00" in addr:
        return None
    address, zone, _ = addr.strip().strip("[]").partition("%")
    try:
        parsed = ipaddress.ip_address(address)
    except ValueError:
        return None
    if zone and parsed.version == 4:
        return None  # an IPv4 address has no zone
    return str(parsed)


def _resolved_answer_reason(addr: object) -> str | None:
    """:func:`_resolved_ip_is_internal` for one resolver answer, and (1.2.1) a reason for an
    answer it cannot read as a canonical address (not a string, ``0177.0.0.1``, ``127.1``):
    a custom resolver's odd answer is refused, never passed unread."""
    if not isinstance(addr, str) or "\x00" in addr:
        return _UNREADABLE_REASON
    text = addr.strip().strip("[]")
    address, zone, _ = text.partition("%")
    blocked = _resolved_ip_is_internal(address)  # the zone stripped: `127.0.0.1%lo0`
    if blocked is not None:
        return blocked
    try:
        parsed = ipaddress.ip_address(address)
    except ValueError:
        return _UNREADABLE_REASON
    if zone and parsed.version == 4:
        return _UNREADABLE_REASON  # an IPv4 address has no zone
    return None


def _resolved_ip_is_internal(addr: str) -> str | None:
    """Return a reason string if ``addr`` is an internal IP, else ``None``.

    Covers loopback (127/8, ::1), RFC1918 private (10/8, 172.16/12, 192.168/16),
    link-local (169.254/16, fe80::/10), IPv6 site-local (fec0::/10, since 0.10.37), IPv6
    ULA (fc00::/7 — flagged by ``ipaddress.is_private``), and the cloud-metadata IP set
    (incl. its IPv6-transition encodings via :func:`metadata_ip_candidates`).
    """
    if _CANONICAL_METADATA_IPS.intersection(_transition_candidates(addr)):
        return _METADATA_REASON
    try:
        ip = ipaddress.ip_address(addr.strip().strip("[]"))
    except ValueError:
        return None
    if ip.is_loopback:
        return "loopback"
    if ip.is_link_local:
        return "link-local"
    if _is_ipv6_site_local(ip):
        return "site-local"
    if ip.is_private:  # RFC1918 + IPv6 ULA fc00::/7
        return "private"
    if ip.is_unspecified:
        return "unspecified"
    if ip.is_multicast or (isinstance(ip, ipaddress.IPv4Address) and ip in _SHARED_ADDRESS_SPACE):
        return "private"  # (1.2.1) as network._is_private_ip and SSRFEgressGuard count them
    # (1.2.1) the IPv4 address an IPv6-transition form carries: a DNS64 answer
    # (64:ff9b::7f00:1) reaches 127.0.0.1 through the gateway
    for embedded in _transition_candidates(str(ip)):
        if isinstance(embedded, ipaddress.IPv4Address) and embedded != ip:
            if embedded.is_loopback:
                return "loopback"
            if embedded.is_link_local:
                return "link-local"
            if embedded.is_private or embedded.is_multicast or embedded in _SHARED_ADDRESS_SPACE:
                return "private"
            if embedded.is_unspecified:
                return "unspecified"
    return None


def metadata_ip_candidates(
    hostname: str,
) -> set[ipaddress.IPv4Address | ipaddress.IPv6Address]:
    """Every canonical IP a hostname could resolve to, across encodings.

    Normalizes the host to packed-address form **before** any blocklist
    comparison, so all of the CVE-2026-48782 bypass encodings collapse to the
    same value:

    - the literal address itself (IPv4 or IPv6);
    - the embedded IPv4 of IPv6-transition forms — IPv4-mapped
      (``::ffff:a.b.c.d``), IPv4-compatible (``::a.b.c.d``), 6to4
      (``2002::/16``), and Teredo (``2001::/32``);
    - decimal / octal / hex integer IPv4 encodings.

    Returns an empty set for a non-IP hostname (a DNS name) — those are handled
    by the string blocklist / allowlist paths.
    """
    host = hostname.strip().strip("[]")
    candidates: set[ipaddress.IPv4Address | ipaddress.IPv6Address] = set()

    parsed: ipaddress.IPv4Address | ipaddress.IPv6Address | None
    try:
        parsed = ipaddress.ip_address(host)
    except ValueError:
        parsed = None

    if parsed is None:
        # Not canonical — try the integer-encoded IPv4 forms.
        decoded = _decode_int_encoded_ipv4(host)
        if decoded is not None:
            candidates.add(decoded)
        return candidates

    candidates.add(parsed)

    if isinstance(parsed, ipaddress.IPv6Address):
        # IPv4-mapped (::ffff:a.b.c.d) and 6to4 (2002::/16) expose the embedded
        # IPv4 directly; Teredo (2001::/32) exposes (server, client) — the
        # client is the tunnelled endpoint.
        for embedded in (parsed.ipv4_mapped, parsed.sixtofour):
            if embedded is not None:
                candidates.add(embedded)
        if parsed.teredo is not None:
            candidates.add(parsed.teredo[1])
        # IPv4-compatible (::a.b.c.d): address sits in ::/96 with a non-trivial
        # low 32 bits (excludes :: and ::1). Python has no attribute for this
        # deprecated form, so derive it from the packed integer.
        packed = int(parsed)
        if packed >> 32 == 0 and packed not in (0, 1):
            candidates.add(ipaddress.IPv4Address(packed & 0xFFFFFFFF))

    return candidates


#: Host names that are this machine whatever the resolver says (``SafeURL``).
_LOCALHOST_ALIASES = frozenset({"localhost", "127.0.0.1", "::1", "0.0.0.0"})  # nosec B104 - a loopback alias to refuse, not a bind address


def _names_host(
    hostname: str,
    spellings: frozenset[str],
    addresses: set[ipaddress.IPv4Address | ipaddress.IPv6Address],
    blocked: str,
) -> bool:
    """Whether the URL's host is ``blocked`` or under it: as written, as before 1.2.0; in
    any spelling against ``blocked`` read with the same folding (an entry written
    ``Internal.Corp.Example.`` still matches); or, for an entry that is an address, at any
    address the host stands for (``1572395042`` is ``93.184.216.34``)."""
    if hostname == blocked or hostname.endswith("." + blocked):
        return True
    names = host_spellings(blocked)
    if any(
        spelling == name or spelling.endswith("." + name)
        for name in names
        for spelling in spellings
    ):
        return True
    return not unreadable_spellings(names) and bool(addresses & _ip_candidates(names))


#: RFC 6052's layouts of an IPv4 address in an IPv6 prefix of each length: the bit ranges
#: (from the top) its four octets sit in, the "u" octet (bits 64-71) skipped.
_RFC6052_LAYOUTS = (
    ((32, 64),),
    ((40, 64), (72, 80)),
    ((48, 64), (72, 88)),
    ((56, 64), (72, 96)),
    ((72, 104),),
    ((96, 128),),
)
#: NAT64's local-use prefix (RFC 8215), which a network may use at any of those lengths.
_NAT64_LOCAL_USE = ipaddress.IPv6Network("64:ff9b:1::/48")
#: SIIT's IPv4-translated addresses (RFC 7915 / 2765): ``::ffff:0:a.b.c.d``.
_SIIT_TRANSLATED = ipaddress.IPv6Network("::ffff:0:0:0/96")


def _embedded_ipv4(value: int, layout: tuple[tuple[int, int], ...]) -> ipaddress.IPv4Address:
    """The IPv4 address the bit ranges ``layout`` give of a 128-bit ``value``."""
    address = 0
    for start, end in layout:
        width = end - start
        address = (address << width) | ((value >> (128 - end)) & ((1 << width) - 1))
    return ipaddress.IPv4Address(address)


def _transition_candidates(host: str) -> set[ipaddress.IPv4Address | ipaddress.IPv6Address]:
    """:func:`metadata_ip_candidates`, and (1.2.1, for deny checks only) the IPv4 address a
    NAT64 or SIIT address carries: NAT64's well-known prefix (``64:ff9b::/96``), its
    local-use prefix (``64:ff9b:1::/48``) in each RFC 6052 layout, and SIIT's
    ``::ffff:0:a.b.c.d``. Never used to widen an allowlist: ``metadata_ip_candidates``
    itself, which the airgap's ``allowed_private_ips`` expands, reads none of them."""
    candidates = metadata_ip_candidates(host)
    for candidate in list(candidates):
        if not isinstance(candidate, ipaddress.IPv6Address):
            continue
        value = int(candidate)
        if candidate in _NAT64_WELL_KNOWN or candidate in _SIIT_TRANSLATED:
            candidates.add(ipaddress.IPv4Address(value & 0xFFFFFFFF))
        elif candidate in _NAT64_LOCAL_USE:
            candidates |= {_embedded_ipv4(value, layout) for layout in _RFC6052_LAYOUTS[2:]}
    return candidates


def _ip_candidates(
    spellings: frozenset[str],
) -> set[ipaddress.IPv4Address | ipaddress.IPv6Address]:
    """Every address any spelling of a host stands for: :func:`metadata_ip_candidates`
    (``inet_aton``'s readings among them), the WHATWG IPv4 parser's (``0x`` is 0.0.0.0) and,
    since 1.2.1, the all-decimal reading of a part with a leading zero (``010.0.0.1`` is
    10.0.0.1 to Java's ``InetAddress``, JDK 21 included). For deny checks only; call it on spellings
    :func:`~._url_host.unreadable_spellings` passed."""
    candidates: set[ipaddress.IPv4Address | ipaddress.IPv6Address] = set()
    for spelling in spellings:
        candidates |= _transition_candidates(spelling)
        for address in (whatwg_ipv4(spelling), decimal_ipv4(spelling)):
            if address is not None:
                candidates.add(ipaddress.IPv4Address(address))
    # A zone id (``fd00:ec2::254%eth0``) takes part in ``IPv6Address`` equality, so a scoped
    # metadata address never met the canonical one; a client connects to it all the same.
    for candidate in list(candidates):
        if isinstance(candidate, ipaddress.IPv6Address) and candidate.scope_id:
            unscoped = ipaddress.IPv6Address(int(candidate))
            candidates.add(unscoped)
            candidates |= _transition_candidates(str(unscoped))
    return candidates


def _is_internal_literal(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """``SafeURL``'s private test for an address the host names literally. Since 1.2.1 it
    also counts the shared address space ``100.64.0.0/10`` and multicast, as
    ``network._is_private_ip`` and ``SSRFEgressGuard`` have since 0.10.36."""
    return (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or _is_ipv6_site_local(ip)
        or (isinstance(ip, ipaddress.IPv4Address) and ip in _SHARED_ADDRESS_SPACE)
    )


class SafePathValidationError(ValueError):
    """Raised when a path fails safety validation."""

    def __init__(self, message: str, path: str, pattern: str | None = None) -> None:
        self.path = path
        self.pattern = pattern
        super().__init__(message)


class SafeURLValidationError(ValueError):
    """Raised when a URL fails safety validation."""

    def __init__(self, message: str, url: str, reason: str | None = None) -> None:
        self.url = url
        self.reason = reason
        super().__init__(message)


def _collapsed(path: str) -> str:
    """``path`` with one ``/`` for each run of separators and no ``.`` component, as a file
    system opens it: ``.claude//settings.json``, ``.claude/./settings.json`` and
    ``.claude/settings.json/`` all open ``.claude/settings.json``. ``..`` stays (SafePath
    refuses it first)."""
    text = path.replace("\\", "/")
    parts = [part for part in text.split("/") if part not in ("", ".")]
    return ("/" if text.startswith("/") else "") + "/".join(parts) or "."


def _opened_forms(path: str, patterns: tuple[str, ...]) -> tuple[list[str], bool]:
    """The spellings a deny pattern is matched against (1.3.5): ``path`` as written, with
    trailing dots and spaces dropped, as :func:`_collapsed` reads it and then as Windows
    opens it (:func:`~agent_airlock.filesystem._windows_form`: ``.mcp.json::$DATA`` is
    ``.mcp.json``), and with each 8.3 short name read as each name of ``patterns`` it may
    stand for (:func:`~agent_airlock.filesystem.short_name_forms`). The flag is False when
    the path holds more short-name spellings than are read: the others are still given.
    Since 1.3.7 each of these is also made of the path as the bytes it stands for, and
    without the ``/private`` macOS resolves ``/etc`` into
    (:func:`~agent_airlock.filesystem._written_forms`)."""
    forms: list[str] = []
    complete = True
    for written in _written_forms(path):
        found, read_all = _forms_of(written, patterns)
        complete = complete and read_all
        forms += found
        collapsed = _collapsed(written)
        if collapsed != written:
            forms += _unaliased(collapsed)  # ``//private/./etc/passwd``
    return list(dict.fromkeys(forms)), complete


def _forms_of(written: str, patterns: tuple[str, ...]) -> tuple[list[str], bool]:
    """The 1.3.5 spellings of one written form (:func:`_opened_forms`): as written, with
    trailing dots and spaces dropped, collapsed, as Windows opens it, and each 8.3 short
    name read as a name of ``patterns``; the flag as :func:`_opened_forms` gives it."""
    collapsed = _collapsed(written)
    opened = _windows_form(collapsed)
    shorts = short_name_forms(opened, patterns)
    found = (written, _fold_trailing_dots(written), collapsed, opened, *(shorts or ()))
    return list(dict.fromkeys(found)), shorts is not None


class SafePathValidator:
    """Validates paths are safe (no traversal, no secrets).

    This validator rejects paths that:
    - Contain parent traversal (..)
    - Access the home directory (~)
    - Match deny patterns (secrets, configs, OS persistence, agent config, etc.), as
      written or as the file system opens it: each component's trailing dots and spaces
      dropped, as Windows opens it (``.ssh./id_rsa``, ``.mcp.json.``, ``.env `` with a
      trailing space), and since 1.3.5 a run of separators read as one, a ``.``
      component and a trailing separator dropped, a stream suffix dropped
      (``.mcp.json::$DATA``) and an 8.3 short name read as each listed name it may stand
      for (``.claude/SETTIN~1.JSO``)
    - Are absolute paths (when not allowed)
    - Escape the root directory (when specified)

    Examples:
        # Basic validation
        validator = SafePathValidator()
        safe_path = validator("/app/data/file.txt")  # OK
        validator("~/.ssh/id_rsa")  # Raises SafePathValidationError

        # With root directory jail
        validator = SafePathValidator(root_dir=Path("/app/data"))
        validator("/app/data/subdir/file.txt")  # OK
        validator("/etc/passwd")  # Raises SafePathValidationError

        # Custom deny patterns
        validator = SafePathValidator(deny_patterns=["*.log", "*.tmp"])
    """

    def __init__(
        self,
        root_dir: Path | None = None,
        deny_patterns: list[str] | None = None,
        allow_absolute: bool = True,
        extra_deny_patterns: list[str] | None = None,
    ) -> None:
        """Initialize the path validator.

        Args:
            root_dir: If specified, paths must resolve within this directory.
            deny_patterns: Patterns to deny. Defaults to DEFAULT_PATH_DENY_PATTERNS.
                          Set to [] to disable default patterns. A pattern with a
                          dot-led component (``*.pem``, ``.env``) is matched
                          whatever the case; one without (``id_rsa``, ``secrets``)
                          only as written, so list each spelling it should refuse.
            allow_absolute: Whether to allow absolute paths.
            extra_deny_patterns: Additional patterns to deny (appended to defaults).
        """
        self.root_dir = root_dir.resolve() if root_dir else None
        self.deny_patterns = (
            deny_patterns if deny_patterns is not None else DEFAULT_PATH_DENY_PATTERNS.copy()
        )
        if extra_deny_patterns:
            self.deny_patterns.extend(extra_deny_patterns)
        self.allow_absolute = allow_absolute
        # (1.3.7) the anchored patterns the working directory does not meet, by directory
        self._anchored_cache: tuple[tuple[str, tuple[str, ...]], list[str]] | None = None

    def __call__(self, value: str | Path) -> Path:
        """Validate and return safe path.

        Args:
            value: Path to validate.

        Returns:
            Validated Path object. With ``root_dir`` set, the absolute path under
            ``root_dir`` that was checked: until 0.10.29 the relative input came back, and
            ``open()`` resolved it against the working directory, outside the jail.

        Raises:
            SafePathValidationError: If the path is unsafe.
        """
        path_str = str(value)
        path = Path(value)

        # Check for parent traversal in the string (before resolution)
        if ".." in path_str:
            raise SafePathValidationError(
                f"Path contains parent traversal: {_escaped(path_str)}",
                path=path_str,
                pattern="..",
            )

        # Check for home directory
        if path_str.startswith("~"):
            raise SafePathValidationError(
                f"Home directory access not allowed: {_escaped(path_str)}",
                path=path_str,
                pattern="~",
            )

        # Check absolute path
        if not self.allow_absolute and path.is_absolute():
            raise SafePathValidationError(
                f"Absolute paths not allowed: {_escaped(path_str)}",
                path=path_str,
            )

        # Check against deny patterns, as written and as the file system opens it
        # (_opened_forms). A match 1.3.5 made keeps its message, the path escaped so no
        # lone surrogate reaches it (pydantic raised UnicodeEncodeError on one); a match
        # only a 1.3.7 reading makes names neither the path nor the pattern.
        forms, complete = _opened_forms(path_str, tuple(self.deny_patterns))
        pattern = self._denied(forms, self.deny_patterns)
        if pattern is not None:
            before = self._denied_as_before(path_str)
            if before is not None:
                raise SafePathValidationError(
                    f"Path matches denied pattern '{before}': {_escaped(path_str)}",
                    path=path_str,
                    pattern=before,
                )
            raise SafePathValidationError(
                "Path names a location a deny pattern covers",
                path=path_str,
                pattern=pattern,
            )
        if self.deny_patterns and _by_inode(forms):
            raise SafePathValidationError(_BY_INODE, path=path_str, pattern=VOLUME_BY_INODE)
        if self.deny_patterns and _by_descriptor(forms):  # (1.3.8)
            raise SafePathValidationError(_BY_DESCRIPTOR, path=path_str, pattern=DESCRIPTOR_FILE)
        if not complete and self.deny_patterns:  # nothing to meet with no pattern
            raise SafePathValidationError(
                f"Path holds more {SHORT_NAME_LIMIT} than are checked: {_escaped(path_str)}",
                path=path_str,
                pattern=SHORT_NAME_LIMIT,
            )

        # 1.3.7: a NUL, or a lone surrogate that stands for no byte, is in no file name.
        # Until then the unrooted validator admitted both, and the rooted one raised
        # ValueError or UnicodeEncodeError out of the pydantic validator. One that stands
        # for a byte (a name that is not UTF-8) was read above as those bytes. The message
        # leaves the value out.
        if "\x00" in path_str or _NOT_A_BYTE.search(path_str) is not None:
            raise SafePathValidationError(
                "Path holds a NUL character or a lone surrogate that stands for no byte, "
                "which no file name holds",
                path=path_str,
            )

        # Check within root if specified
        if self.root_dir is not None:
            # 1.3.7: resolution walks every component, and its cost grows faster than the
            # path, so a path past SAFE_PATH_MAX_COMPONENTS is refused before it runs
            if len(path.parts) > SAFE_PATH_MAX_COMPONENTS:
                raise SafePathValidationError(
                    f"Path has more than {SAFE_PATH_MAX_COMPONENTS} components",
                    path=path_str,
                )
            resolved = self._resolved(path, path_str, self.root_dir)
            self._refuse_resolved(resolved, path_str, self.root_dir)
            return resolved

        self._refuse_unrooted(path, path_str)
        return path

    def _refuse_unrooted(self, path: Path, path_str: str) -> None:
        """Meet the deny patterns with the path an unrooted ``path`` resolves to (1.3.7):
        ``cfg/id_rsa``, with ``cfg`` a symlink to ``.ssh``, opens ``.ssh/id_rsa``, and on
        macOS ``/etc/passwd`` resolves to ``/private/etc/passwd``. A relative path is read
        as a rooted one is, the working directory its root; one that resolves outside it,
        and an absolute one, by the whole resolved path. An absolute path whose resolution
        follows no link (``.`` and repeated separators dropped) is not read again: its
        written forms were. A relative one is (1.3.8): ``.ssh/id_rsa`` meets ``**/.ssh/**``
        only through the directories the working directory adds. The path is returned as
        given."""
        if not self.deny_patterns:
            return
        if len(path.parts) > SAFE_PATH_MAX_COMPONENTS:
            raise SafePathValidationError(
                f"Path has more than {SAFE_PATH_MAX_COMPONENTS} components",
                path=path_str,
            )
        try:
            # (1.3.8) resolved strictly: realpath passed a loop, a link past PATH_MAX and an
            # unreadable link as text (filesystem._resolve_strictly)
            followed: list[str] = []  # the links the walk read, for the descriptor check
            resolved = Path(_resolve_strictly(str(path), followed))
            cwd = None if path.is_absolute() else Path(_resolve_strictly(os.getcwd()))
            lexical = os.path.normpath(path_str if cwd is None else os.path.join(cwd, path_str))
        except _Unresolvable as e:
            raise SafePathValidationError(_UNRESOLVED[e.kind], path=path_str) from e
        except (OSError, RuntimeError, ValueError) as e:
            raise SafePathValidationError(
                "Path resolution failed: the path or the working directory cannot be read",
                path=path_str,
            ) from e
        if _resolution_incomplete(path_str, str(resolved), lexical):
            raise SafePathValidationError(_TOO_LONG_TO_RESOLVE, path=path_str)
        # (1.3.8) a symlink loop ``realpath`` left unresolved: what it names was never read
        if _runs_into_a_loop(str(resolved)):
            raise SafePathValidationError(_LOOP_OR_UNHOLDABLE, path=path_str)
        if _by_inode((str(resolved), lexical)):
            raise SafePathValidationError(_BY_INODE, path=path_str, pattern=VOLUME_BY_INODE)
        if _by_descriptor((str(resolved), lexical, *followed)):  # (1.3.8)
            raise SafePathValidationError(_BY_DESCRIPTOR, path=path_str, pattern=DESCRIPTOR_FILE)
        if cwd is not None:
            self._refuse_anchored(lexical, path_str, cwd)
        if cwd is None and str(resolved) == lexical:
            return
        if cwd is not None and resolved.is_relative_to(cwd):
            self._refuse_resolved(resolved, path_str, cwd)
            return
        forms, complete = _opened_forms(str(resolved), tuple(self.deny_patterns))
        pattern = self._denied(forms, self.deny_patterns)
        if pattern is not None:
            raise SafePathValidationError(
                "Path resolves to a location a deny pattern covers",
                path=path_str,
                pattern=pattern,
            )
        if not complete:
            raise SafePathValidationError(
                f"Path resolves to more {SHORT_NAME_LIMIT} than are checked",
                path=path_str,
                pattern=SHORT_NAME_LIMIT,
            )

    def _refuse_anchored(self, lexical: str, path_str: str, cwd: Path) -> None:
        """Meet the anchored patterns (those starting with ``/``) with the working
        directory joined to a relative path (1.3.7), before :meth:`_refuse_unrooted` returns
        for a path no link changes: with the working directory ``/etc``, ``passwd`` opens
        ``/etc/passwd``. Only the patterns the working directory itself does not meet, as a
        rooted path reads its root, so a working directory in a denied place admits its
        own files."""
        anchored = self._anchored_for(cwd)
        if not anchored:
            return
        pattern = self._denied(_opened_forms(lexical, tuple(anchored))[0], anchored)
        if pattern is not None:
            raise SafePathValidationError(
                "Path resolves to a location a deny pattern covers",
                path=path_str,
                pattern=pattern,
            )

    def _anchored_for(self, cwd: Path) -> list[str]:
        """The anchored patterns ``cwd`` does not meet, worked out once per working
        directory and pattern list."""
        key = (str(cwd), tuple(self.deny_patterns))
        # getattr: a validator restored from an older pickle has no cache yet
        cached: tuple[tuple[str, tuple[str, ...]], list[str]] | None = getattr(
            self, "_anchored_cache", None
        )
        if cached is not None and cached[0] == key:
            return cached[1]
        cwd_forms = _opened_forms(str(cwd), ())[0]
        anchored = [
            pattern
            for pattern in self.deny_patterns
            if pattern.startswith(("/", "\\")) and self._denied(cwd_forms, [pattern]) is None
        ]
        self._anchored_cache = (key, anchored)
        return anchored

    def _resolved(self, path: Path, path_str: str, root_dir: Path) -> Path:
        """``path`` resolved under ``root_dir``, refused when it leaves it. A symlink loop
        (``RuntimeError``) or text the file system cannot take (``ValueError``) is refused
        too since 1.3.7, in words that leave the value out; until then each escaped the
        validator as a raw exception."""
        try:
            # (1.3.8) resolved strictly (filesystem._resolve_strictly), and refused in fixed
            # words: the operating system's error text named the path
            followed: list[str] = []  # the links the walk read, for the descriptor check
            written = str(path if path.is_absolute() else root_dir / path)
            resolved = Path(_resolve_strictly(written, followed))
        except _Unresolvable as e:
            raise SafePathValidationError(_UNRESOLVED[e.kind], path=path_str) from e
        except (OSError, RuntimeError, ValueError) as e:
            raise SafePathValidationError(_LOOP_OR_UNHOLDABLE, path=path_str) from e
        # (1.3.8) from Python 3.13 ``resolve`` leaves a symlink loop unresolved rather than
        # raising, so the same path was refused on 3.12 and admitted on 3.13
        if _runs_into_a_loop(str(resolved)):
            raise SafePathValidationError(_LOOP_OR_UNHOLDABLE, path=path_str)

        # Use os.path.commonpath for CVE-resistant traversal check
        try:
            common = os.path.commonpath([str(resolved), str(root_dir)])
        except ValueError:
            common = None  # Different drives on Windows
        if common != str(root_dir):
            raise SafePathValidationError(
                # (1.3.8) without the root or the path: the root is the host's to know
                "Path escapes the root directory",
                path=path_str,
            )
        # (1.3.7) past PATH_MAX realpath leaves the rest unresolved, a symlink there unread
        lexical = os.path.normpath(path if path.is_absolute() else root_dir / path)
        if _resolution_incomplete(path_str, str(resolved), lexical):
            raise SafePathValidationError(_TOO_LONG_TO_RESOLVE, path=path_str)
        if self.deny_patterns and _by_inode((str(resolved), lexical)):
            raise SafePathValidationError(_BY_INODE, path=path_str, pattern=VOLUME_BY_INODE)
        if self.deny_patterns and _by_descriptor((str(resolved), lexical, *followed)):  # (1.3.8)
            raise SafePathValidationError(_BY_DESCRIPTOR, path=path_str, pattern=DESCRIPTOR_FILE)
        return resolved

    def _refuse_resolved(self, resolved: Path, path_str: str, root_dir: Path) -> None:
        """Meet the deny patterns with the path ``resolved`` names (1.3.7): ``cfg/id_rsa``,
        with ``cfg`` a symlink to ``.ssh``, opens ``.ssh/id_rsa``. The part below
        ``root_dir`` is read as the written path is; the whole resolved path only by the
        patterns ``root_dir`` itself does not meet, so a root that sits in a denied
        directory still admits its own files. The refusal names the path as written."""
        patterns = self.deny_patterns
        if not patterns:
            return
        inside = str(resolved.relative_to(root_dir))
        forms, complete = _opened_forms(inside, tuple(patterns))
        pattern = self._denied(forms, patterns)
        if pattern is None:
            # each read in its forms, so ``/private/etc/passwd`` meets ``/etc/passwd``
            root_forms = _opened_forms(str(root_dir), ())[0]
            whole = [p for p in patterns if self._denied(root_forms, [p]) is None]
            pattern = self._denied(_opened_forms(str(resolved), tuple(whole))[0], whole)
        # The refusal names neither the path nor the pattern (1.3.7): the resolved path
        # tells the model where a symlink leads.
        if pattern is not None:
            raise SafePathValidationError(
                "Path resolves to a location a deny pattern covers",
                path=path_str,
                pattern=pattern,
            )
        if not complete:
            raise SafePathValidationError(
                f"Path resolves to more {SHORT_NAME_LIMIT} than are checked",
                path=path_str,
                pattern=SHORT_NAME_LIMIT,
            )

    def _denied(self, forms: list[str], patterns: list[str]) -> str | None:
        """The first of ``patterns`` a form meets: as before 1.3.7 first
        (:meth:`_matches_pattern`), then, for a pattern :func:`_reads_folded` names, each
        form case-folded. The first reading is unchanged, so the second only adds refusals.
        Each form's separators and file name are worked out once, not once per pattern, and
        the second reading skips a form and pattern that folding leaves as the first read
        them. A folded form holding a dotless ``ı`` is also read as NTFS compares names
        (:func:`~agent_airlock.filesystem._upcase_fold`, 1.3.7): ``.gıt`` opens ``.git``."""
        readings = [_form_reading(form) for form in forms]
        folded_texts = [form.casefold() for form in forms]
        folded = [_form_reading(text) for text in folded_texts]
        upcased = [
            _form_reading(text.replace("\u0131", "i")) for text in folded_texts if "\u0131" in text
        ]
        for pattern in patterns:
            if pattern in _CASELESS_PATTERNS:
                if any(_met(reading, pattern.casefold()) for reading in folded):
                    return pattern
                if upcased and any(_met(r, _upcase_fold(pattern)) for r in upcased):
                    return pattern
            elif any(_met(reading, pattern) for reading in readings):
                return pattern
        changed = [fold for fold, reading in zip(folded, readings, strict=True) if fold != reading]
        for pattern in patterns:
            if not _reads_folded(pattern):
                continue
            target = pattern.casefold()
            if any(_met(reading, target) for reading in (folded if target != pattern else changed)):
                return pattern
            if upcased and any(_met(r, _upcase_fold(pattern)) for r in upcased):
                return pattern
        return None

    def _denied_as_before(self, path_str: str) -> str | None:
        """The first pattern 1.3.5 refused ``path_str`` by: its spellings as written
        (:func:`_forms_of`), each pattern met as :meth:`_matches_pattern` meets it. Read
        only once a pattern is met, to choose the refusal's words."""
        forms = _forms_of(path_str, tuple(self.deny_patterns))[0]
        return next(
            (p for p in self.deny_patterns if any(self._matches_pattern(f, p) for f in forms)),
            None,
        )

    def _matches_pattern(self, path: str, pattern: str) -> bool:
        """Check if path matches a deny pattern."""
        if pattern in _CASELESS_PATTERNS:
            # macOS and Windows open ~/library/launchagents as ~/Library/LaunchAgents
            return _meets(path.casefold(), pattern.casefold())
        return _meets(path, pattern)


#: (1.3.7) The refusal of a path past :func:`~agent_airlock.filesystem._resolution_limit`,
#: which ``realpath`` leaves unresolved, so a symlink in it would go unread.
_TOO_LONG_TO_RESOLVE = "Path resolution failed: the path is too long to resolve"
#: (1.3.8) The refusal of a path that runs into a symlink loop or names what no file system
#: holds: the same words whether ``resolve`` raised (3.11, 3.12) or not (3.13 on).
_LOOP_OR_UNHOLDABLE = "Path resolution failed: a symlink loop or a name the file system cannot hold"
#: (1.3.8) The refusal for each ``filesystem._Unresolvable`` kind.
_UNRESOLVED = {
    "loop": _LOOP_OR_UNHOLDABLE,
    "too_long": _TOO_LONG_TO_RESOLVE,
    "unreadable": "Path resolution failed: a component of the path cannot be read",
}
#: (1.3.7) The refusal of a path under ``/.vol`` (:data:`VOLUME_BY_INODE`).
_BY_INODE = "Path names a file by its volume and inode, which no deny pattern can read"
#: (1.3.8) The refusal of a path that opens a descriptor (:data:`DESCRIPTOR_FILE`).
_BY_DESCRIPTOR = "Path names a file by a descriptor, which no deny pattern can read"

#: (1.3.7) The most components a rooted :class:`SafePathValidator` resolves: resolution
#: reads each one, at a cost that grows with the path before it, so the work grew faster
#: than the path. A real path is far shorter (Linux's ``PATH_MAX`` is 4096 bytes).
SAFE_PATH_MAX_COMPONENTS = 256


def _reads_folded(pattern: str) -> bool:
    """Whether :class:`SafePathValidator` also reads ``pattern`` case-folded (1.3.7): an
    older default in :data:`_CASELESS_OLDER_PATTERNS`, or one with a dot-led component.
    The patterns of :data:`_CASELESS_PATTERNS` are read folded already."""
    if pattern in _CASELESS_PATTERNS:
        return False
    return pattern in _CASELESS_OLDER_PATTERNS or _reads_whatever_the_case(pattern)


def _meets(path: str, pattern: str) -> bool:
    """Whether ``path`` meets the deny ``pattern``, both as given: the whole path, its
    end after a separator, its file name, or the whole path as a glob."""
    return _met(_form_reading(path), pattern)


def _form_reading(path: str) -> tuple[str, str]:
    """``path`` with its separators normalized, and its file name: what :func:`_met`
    reads of it."""
    path_normalized = path.replace("\\", "/")
    return path_normalized, Path(path_normalized).name


def _met(reading: tuple[str, str], pattern: str) -> bool:
    """:func:`_meets` on a path :func:`_form_reading` read."""
    path_normalized, filename = reading
    pattern_normalized = pattern.replace("\\", "/")

    # Check exact match
    if path_normalized == pattern_normalized:
        return True

    # Check if path ends with the pattern
    if path_normalized.endswith("/" + pattern_normalized):
        return True

    # Check filename match
    if fnmatch.fnmatch(filename, pattern_normalized):
        return True

    # Check full path match with glob
    return fnmatch.fnmatch(path_normalized, pattern_normalized)


class SafeURLValidator:
    """Validates URLs are safe (no file://, no metadata, no private IPs).

    This validator rejects URLs that:
    - Use file:// scheme
    - Point to cloud metadata endpoints
    - Point to private/link-local IPs
    - Use non-allowed schemes
    - Point to non-allowed hosts
    - Carry a character RFC 3986 requires to be percent-encoded (a control character,
      a space, a double quote, ``<``, ``>``, a backslash, ``^``, a backtick, ``{``,
      ``|`` or ``}``), or the shell command substitution ``$(`` (v0.10.22)
    - Have an authority parsers read differently: an IPv6 address without brackets, text
      beside the brackets of one, or a port that is not a number (1.3.8)

    Examples:
        # Basic validation
        validator = SafeURLValidator()
        safe_url = validator("https://api.example.com/data")  # OK
        validator("file:///etc/passwd")  # Raises SafeURLValidationError
        validator("http://169.254.169.254/latest/meta-data/")  # Raises

        # With host allowlist
        validator = SafeURLValidator(allowed_hosts=["api.company.com"])
        validator("https://api.company.com/data")  # OK
        validator("https://evil.com/data")  # Raises SafeURLValidationError
    """

    def __init__(
        self,
        allowed_schemes: list[str] | None = None,
        allowed_hosts: list[str] | None = None,
        block_private_ips: bool = True,
        block_metadata_urls: bool = True,
        extra_blocked_hosts: list[str] | None = None,
        dns_rebinding_guard: bool = False,
        resolver: HostResolver | None = None,
    ) -> None:
        """Initialize the URL validator.

        Args:
            allowed_schemes: Allowed URL schemes. Defaults to ["https"].
            allowed_hosts: If specified, only these hosts are allowed.
            block_private_ips: Block private/link-local IP addresses.
            block_metadata_urls: Block cloud metadata endpoints.
            extra_blocked_hosts: Additional hosts to block.
            dns_rebinding_guard: When True (default False for backward compat),
                **resolve the hostname at call time** and re-validate every
                resolved A/AAAA address against the private/loopback/link-local/
                metadata blocklist — defeating the DNS-rebinding bypass where a
                public-looking hostname resolves to an internal IP
                (GHSA-mrvx-jmjw-vggc). With ``block_private_ips`` off and
                ``block_metadata_urls`` on it refuses a metadata address, and as ever a
                name with no answer or one it cannot read, and admits a private one
                (1.3.15). Use :meth:`resolve_and_pin` to also pin the
                resolved IP for the connection (TOCTOU-safe: resolve once,
                connect to that IP).
            resolver: Hostname → list-of-IP-strings resolver used by the
                rebinding guard. Defaults to the system resolver; inject a stub
                in tests to drive deterministic rebinding cases.
        """
        self.allowed_schemes = allowed_schemes or ["https"]
        self.allowed_hosts = allowed_hosts
        self.block_private_ips = block_private_ips
        self.block_metadata_urls = block_metadata_urls
        self.blocked_hosts = BLOCKED_HOSTS.copy()
        if extra_blocked_hosts:
            self.blocked_hosts.extend(extra_blocked_hosts)
        self.dns_rebinding_guard = dns_rebinding_guard
        self._resolver = resolver or _default_host_resolver

    def __call__(self, value: str) -> str:
        """Validate and return safe URL.

        Args:
            value: URL to validate.

        Returns:
            Validated URL string.

        Raises:
            SafeURLValidationError: If the URL is unsafe.
        """
        try:
            parsed = urlparse(value)
        except Exception as e:
            # From Python 3.13 urlsplit raises on text beside an IPv6 address's brackets,
            # which 3.12 parses and the authority check that follows refuses: one reason
            # for the same input on every Python
            if (authority_problem(value) or authority_characters_problem(value)) is not None:
                raise SafeURLValidationError(
                    "URL authority is read differently by different parsers; use a well-formed URL",
                    url=value,
                    reason="malformed_authority",
                ) from e
            # (1.3.8) never the parser's text: it can quote the URL (NFKC), and through
            # the ``SafeURL`` type it reached the model
            raise SafeURLValidationError(
                "URL cannot be parsed",
                url=value,
                reason="parse_error",
            ) from e

        # (1.3.8) a host parsers read differently or not at all, before any other check of
        # the URL's text (its scheme too: Python 3.13's urlsplit raises on some of these,
        # and the reason should not depend on the Python), so it is refused as unreadable
        # (``malformed_authority``, which shadow mode never waives) rather than as a scheme,
        # a character to encode or a missing host:
        # a web scheme without exactly `//` (`http:169.254.169.254/` is that address to a
        # WHATWG client and has no host here), an IPv6 address without brackets
        # (`https://fd00:ec2::254:443/` is host `fd00` to urlsplit and the address to
        # urllib), text beside the brackets (`https://[2606:4700::]0/`), a port that is not a
        # number, or a backslash, whitespace or control character in the authority
        problem = authority_problem(value) or authority_characters_problem(value)
        if problem is not None:
            raise SafeURLValidationError(
                f"URL authority is read differently by different parsers ({problem}); use "
                "a well-formed URL",
                url=value,
                reason="malformed_authority",
            )

        # (1.3.8) a host no client reads one way, before the scheme, the characters and the
        # allowlist: a refusal for one of those, which shadow mode waives, stood in front of
        # it (`ftp://ex%00ample.com/`, `https://ex%00ample.com/$(id)`)
        hostname = parsed.hostname
        spellings = host_spellings(hostname) if hostname else frozenset()
        if hostname and unreadable_spellings(spellings):
            # ``%00`` decodes to a NUL, a JSON ``\ud800`` to a lone surrogate, ``.`` to no
            # host: no client connects to one, and no deny check can read it.
            raise SafeURLValidationError(
                "URL host cannot be read (a control character, a lone surrogate, a code "
                "point this Python does not know, or no name once folded)",
                url=value,
                reason="unreadable_host",
            )

        # Check scheme
        if parsed.scheme not in self.allowed_schemes:
            # (1.3.8) the scheme is named only when it is a known one: any text before a
            # `:` reads as a scheme, a token included
            named = f" '{parsed.scheme}'" if parsed.scheme in _NAMED_SCHEMES else ""
            raise SafeURLValidationError(
                f"URL scheme{named} not allowed. Allowed: {self.allowed_schemes}",
                url=value,
                reason="invalid_scheme",
            )

        # Check for file:// scheme explicitly
        if parsed.scheme == "file":
            raise SafeURLValidationError(
                "file:// URLs are not allowed",
                url=value,
                reason="file_scheme",
            )

        # Characters no URL carries raw (v0.10.22). Until then only the destination was
        # checked, so ``https://example.com/";id;#`` passed, and a tool that spliced its URL
        # into a double-quoted shell argument ran ``id`` (CVE-2026-102911).
        unencoded = sorted({char for char in value if char in _URL_MUST_BE_ENCODED})
        if unencoded:
            shown = ", ".join(repr(char) for char in unencoded)
            raise SafeURLValidationError(
                f"URL contains characters that must be percent-encoded: {shown}",
                url=value,
                reason="unencoded_character",
            )
        if _SHELL_SUBSTITUTION in value:
            raise SafeURLValidationError(
                "URL contains '$(' (shell command substitution); percent-encode it as "
                "'%24(' if it is meant literally",
                url=value,
                reason="shell_substitution",
            )

        if not hostname:
            raise SafeURLValidationError(
                "URL must have a hostname",
                url=value,
                reason="missing_hostname",
            )

        # Check host allowlist
        if self.allowed_hosts is not None and hostname not in self.allowed_hosts:
            raise SafeURLValidationError(
                f"URL host not in allowed list: {self.allowed_hosts}",
                url=value,
                reason="host_not_allowed",
            )

        # Every name a client could connect to for this host (1.2.0): lower-cased, trailing
        # dots dropped, NFKC- and case-folded with IDNA's dots and ignored characters, and
        # percent-decoded (``spellings``, read above). The deny checks below read each; the
        # allowlist above does not. Until 1.2.0 they read the host as written, so
        # ``https://localhost./``, ``https://ｌｏｃａｌｈｏｓｔ/`` and
        # ``https://metadata.google.internal./`` passed.
        addresses = _ip_candidates(spellings)

        # Check blocked hosts
        if self.block_metadata_urls:
            for blocked in self.blocked_hosts:
                if _names_host(hostname, spellings, addresses, blocked):
                    raise SafeURLValidationError(
                        "URL points to a blocked host",
                        url=value,
                        reason="metadata_url",
                    )

            # Canonical-form metadata check (CVE-2026-48782): collapse every
            # IPv6-transition / integer encoding of the hostname to its packed
            # address(es) and compare against the canonical metadata IP set, so
            # a bypass like ``::ffff:169.254.169.254`` or ``0xa9fea9fe`` cannot
            # slip past the string blocklist above.
            if _CANONICAL_METADATA_IPS.intersection(addresses):
                raise SafeURLValidationError(
                    "URL points to a cloud-metadata IP",
                    url=value,
                    reason="metadata_url",
                )

        # Check private IPs. NOTE: ``SafeURLValidationError`` is a
        # ``ValueError`` subclass, so the IP-parse step is isolated to
        # its own try/except — otherwise an ``except ValueError`` would
        # silently swallow our own raise (CVE-2026-35394 regression
        # corpus surfaced this — ``block_private_ips=True`` was a no-op
        # for 10.x / 172.16-31.x / 192.168.x addresses).
        # Since 1.2.0 every address the host stands for is read, as ``inet_aton`` and the
        # resolver read it (``metadata_ip_candidates``): ``2130706433``, ``127.1``,
        # ``0x7f000001`` and ``0177.0.0.1`` are 127.0.0.1, ``10.1`` is 10.0.0.1. Until then
        # only a canonical literal was, and those passed.
        if self.block_private_ips:
            if any(_is_internal_literal(ip) for ip in addresses):
                raise SafeURLValidationError(
                    "URL points to a private, loopback or link-local IP",
                    url=value,
                    reason="private_ip",
                )

            # Check for localhost aliases; ``*.localhost`` is loopback too (RFC 6761).
            if any(
                spelling in _LOCALHOST_ALIASES or spelling.endswith(".localhost")
                for spelling in spellings
            ):
                raise SafeURLValidationError(
                    "URL points to localhost",
                    url=value,
                    reason="localhost",
                )

            # DNS-rebinding guard (GHSA-mrvx-jmjw-vggc): the checks above only
            # see the *syntactic* host string. A public-looking hostname can
            # resolve to an internal IP (wildcard-DNS like nip.io, or attacker
            # DNS), bypassing them. Resolve the host at CALL TIME and re-validate
            # every resolved address; skip when the host is already an IP literal
            # (handled above) since there is nothing to resolve.
            if self.dns_rebinding_guard:
                self._check_resolved_ips(hostname, value)
        elif self.dns_rebinding_guard and self.block_metadata_urls:
            # (1.3.15) private answers are allowed here, a metadata address still is not.
            # Until then the guard did nothing with ``block_private_ips`` off.
            self._check_resolved_ips(hostname, value, private_allowed=True)

        return value

    def _check_resolved_ips(
        self, hostname: str, value: str, *, private_allowed: bool = False
    ) -> None:
        """Resolve ``hostname`` and reject if any resolved IP is internal, or with
        ``private_allowed`` if any is a cloud-metadata address or cannot be read.

        Raises ``SafeURLValidationError(reason="dns_rebinding")`` when a
        resolved A/AAAA address falls in the private / loopback / link-local /
        cloud-metadata space.
        """
        try:
            ipaddress.ip_address(hostname)
            return  # already an IP literal — the literal checks covered it
        except ValueError:
            pass
        try:
            resolved = self._resolver(hostname)
        except (OSError, ValueError) as exc:
            # Fail closed: an egress guard refuses an unresolvable target. ``ValueError``
            # covers the ``idna`` codec's ``UnicodeError`` on a name it cannot encode (1.2.0).
            raise SafeURLValidationError(
                "URL host could not be resolved for the DNS-rebinding check",
                url=value,
                reason="dns_rebinding",
            ) from exc
        _check_answers(value, resolved, private_allowed=private_allowed)

    def resolve_and_pin(self, value: str) -> tuple[str, list[str]]:
        """Validate ``value`` and return ``(url, pinned_ips)`` for a TOCTOU-safe connect.

        Resolves the hostname **once**, validates every resolved address, and
        returns the validated URL plus the pinned IP list the caller should
        connect to directly (instead of re-resolving, which a rebinding attacker
        could flip between the check and the connect). Honours the validator's
        configuration; raises ``SafeURLValidationError`` on any unsafe target.
        """
        validated = self(value)
        hostname = urlparse(validated).hostname or ""
        try:
            ipaddress.ip_address(hostname)
            return validated, [hostname]  # literal IP — already safe + pinned
        except ValueError:
            pass
        try:
            pinned = self._resolver(hostname)
        except (OSError, ValueError) as exc:
            raise SafeURLValidationError(
                "URL host could not be resolved to pin",
                url=value,
                reason="dns_rebinding",
            ) from exc
        # (1.2.1) the answers the caller connects to meet the rebinding check's rules: an
        # empty or unreadable answer (`127.1`, `010.0.0.1`) is refused, never pinned
        return validated, _check_answers(value, pinned)


# Pre-configured validators
_default_path_validator = SafePathValidator()
_strict_path_validator = SafePathValidator(allow_absolute=False)
_tmp_path_validator = SafePathValidator(root_dir=Path("/tmp/airlock"))  # nosec B108 - intentional
_default_url_validator = SafeURLValidator()
_http_url_validator = SafeURLValidator(allowed_schemes=["http", "https"])

# OWASP-MCP-aligned egress posture: DNS-rebinding guard ON by default
# (GHSA-mrvx-jmjw-vggc). Resolves the host and re-validates every resolved IP
# at call time. Exposed via ``policy_presets`` for opt-in.
_dns_rebinding_safe_url_validator = SafeURLValidator(
    allowed_schemes=["http", "https"],
    dns_rebinding_guard=True,
)


def validate_safe_url_dns_rebinding_safe(value: str) -> str:
    """URL validator that also resolves the host and blocks rebinding to internal IPs."""
    return _dns_rebinding_safe_url_validator(value)


def validate_safe_path(value: str | Path) -> Path:
    """Default path validator using DEFAULT_PATH_DENY_PATTERNS."""
    return _default_path_validator(value)


def validate_safe_path_strict(value: str | Path) -> Path:
    """Strict path validator that rejects absolute paths."""
    return _strict_path_validator(value)


def validate_safe_path_in_tmp(value: str | Path) -> Path:
    """Path validator that requires paths within /tmp/airlock."""
    return _tmp_path_validator(value)


def validate_safe_url(value: str) -> str:
    """Default URL validator (HTTPS only)."""
    return _default_url_validator(value)


def validate_safe_url_allow_http(value: str) -> str:
    """URL validator that allows both HTTP and HTTPS."""
    return _http_url_validator(value)


# Type aliases using Pydantic's Annotated pattern
SafePath = Annotated[Path, AfterValidator(validate_safe_path)]
"""Safe path type that validates against common attack patterns.

Rejects: traversal (..), home (~), .env, .ssh, *.pem, /etc/passwd, LaunchAgents, crontabs,
shell start files, authorized_keys, .mcp.json, etc.
"""

SafePathStrict = Annotated[Path, AfterValidator(validate_safe_path_strict)]
"""Strict safe path that also rejects absolute paths."""

SafePathInTmp = Annotated[Path, AfterValidator(validate_safe_path_in_tmp)]
"""Safe path that must be within /tmp/airlock."""

SafeURL = Annotated[str, AfterValidator(validate_safe_url)]
"""Safe URL type that validates against exfiltration patterns.

Rejects: file://, metadata URLs, private IPs, localhost, characters a URL must
percent-encode, and ``$(``. Only allows HTTPS.
"""

SafeURLAllowHttp = Annotated[str, AfterValidator(validate_safe_url_allow_http)]
"""Safe URL type that allows both HTTP and HTTPS."""


# Factory functions for custom validators
def create_safe_path_type(
    root_dir: Path | None = None,
    deny_patterns: list[str] | None = None,
    allow_absolute: bool = True,
    extra_deny_patterns: list[str] | None = None,
) -> Any:
    """Create a custom SafePath type with specific validation rules.

    Args:
        root_dir: If specified, paths must resolve within this directory.
        deny_patterns: Patterns to deny. Defaults to DEFAULT_PATH_DENY_PATTERNS.
        allow_absolute: Whether to allow absolute paths.
        extra_deny_patterns: Additional patterns to deny.

    Returns:
        An Annotated type that can be used in function signatures.

    Examples:
        # Create a type for paths within /app/data
        AppDataPath = create_safe_path_type(root_dir=Path("/app/data"))

        @Airlock()
        def read_data(path: AppDataPath) -> str:
            return Path(path).read_text()
    """
    validator = SafePathValidator(
        root_dir=root_dir,
        deny_patterns=deny_patterns,
        allow_absolute=allow_absolute,
        extra_deny_patterns=extra_deny_patterns,
    )
    return Annotated[Path, AfterValidator(validator)]


def create_safe_url_type(
    allowed_schemes: list[str] | None = None,
    allowed_hosts: list[str] | None = None,
    block_private_ips: bool = True,
    block_metadata_urls: bool = True,
    extra_blocked_hosts: list[str] | None = None,
) -> Any:
    """Create a custom SafeURL type with specific validation rules.

    Args:
        allowed_schemes: Allowed URL schemes.
        allowed_hosts: If specified, only these hosts are allowed.
        block_private_ips: Block private/link-local IP addresses.
        block_metadata_urls: Block cloud metadata endpoints.
        extra_blocked_hosts: Additional hosts to block.

    Returns:
        An Annotated type that can be used in function signatures.

    Examples:
        # Create a type for API URLs only
        ApiURL = create_safe_url_type(allowed_hosts=["api.company.com", "api.partner.com"])

        @Airlock()
        def call_api(url: ApiURL) -> str:
            return requests.get(url).text
    """
    validator = SafeURLValidator(
        allowed_schemes=allowed_schemes,
        allowed_hosts=allowed_hosts,
        block_private_ips=block_private_ips,
        block_metadata_urls=block_metadata_urls,
        extra_blocked_hosts=extra_blocked_hosts,
    )
    return Annotated[str, AfterValidator(validator)]


# ---------------------------------------------------------------------------
# Unsafe-deserialization guard (V0.8.19+, CVE-2026-25874 anchor).
# ---------------------------------------------------------------------------
#
# CVE-2026-25874 (HuggingFace LeRobot, CVSS 9.3): the async-inference
# PolicyServer / robot-client `pickle.loads()` untrusted payloads received
# over an *unauthenticated, non-TLS* gRPC channel — an unauthenticated,
# network-reachable attacker reaches arbitrary code execution by sending a
# crafted pickle blob. The exploit class is NOT LeRobot-specific: any tool
# that deserializes a network-received payload with pickle / marshal /
# shelve / dill / jsonpickle is exposed. This guard is the reusable,
# CVE-agnostic primitive; `policy_presets.lerobot_cve_2026_25874_defaults`
# is the per-CVE projection.
#
# Where it sits: this is a *content* gate on the call's argument VALUES,
# composed above ghost-arg stripping + Pydantic type-validation. It looks
# for serialized-object payloads in the args and fails closed.
#
# Primary sources (retrieved 2026-06-07):
#   https://www.sentinelone.com/vulnerability-database/cve-2026-25874/
#   https://labs.cloudsecurityalliance.org/research/csa-research-note-lerobot-cve-2026-25874-unauth-rce-20260429/


# Default serializer-marker substrings flagged inside *string* args. These
# are the function/module tokens an injected payload or a mis-wired tool
# uses to reach a deserialization sink. Kept lowercase; matching is
# case-insensitive.
DEFAULT_DESERIALIZATION_MARKERS: frozenset[str] = frozenset(
    {
        "pickle.loads",
        "cpickle.loads",
        "_pickle.loads",
        "pickle.load",
        "__reduce__",
        "__reduce_ex__",
        "marshal.loads",
        "marshal.load",
        "shelve.open",
        "dill.loads",
        "dill.load",
        "jsonpickle.decode",
        "yaml.unsafe_load",
        "yaml.load(",  # bare yaml.load without SafeLoader is the unsafe form
    }
)

# Pickle PROTO opcode is 0x80 followed by a protocol byte. Protocols 0-5
# exist as of CPython 3.13; we accept 0x00-0x05 as the trailing byte to
# stay forward-compatible without matching arbitrary 0x80-prefixed data.
_PICKLE_PROTO_OPCODE = 0x80
_MAX_PICKLE_PROTOCOL = 5

# Minimum length before a string is even considered as candidate base64
# pickle. Below this, false-positive risk outweighs signal.
_MIN_B64_PICKLE_LEN = 8
# A protocol 0/1 pickle carries no 0x80 magic: it is text. Its GLOBAL (`c`) and INST
# (`i`) opcodes name a callable as `module\nname\n`, the shape every text-pickle RCE
# payload needs (`cos\nsystem\n(S'id'\ntR.`); a data-only one ends in the STOP opcode
# `.` with memo PUTs (`\np0\n`) along the way. Until 0.10.24 both walked past the guard.
_TEXT_PICKLE_GLOBAL = re.compile(r"(?:^|[\n(])[ci][A-Za-z_][\w.]*\n[A-Za-z_][\w.]*\n")
_TEXT_PICKLE_MEMO = re.compile(r"\np\d+\n")
_TEXT_PICKLE_FIRST_OPCODES = frozenset("()]}cdgilpFILNSV")

#: ``UnsafeDeserializationGuard.evaluate``'s default: read the transport declaration
#: from the arguments, the guard's standalone use. ``@Airlock`` passes the host's instead.
_DECLARED_IN_ARGS: Any = object()


class UnsafeDeserializationVerdict(str, enum.Enum):
    """Stable reason codes for :class:`UnsafeDeserializationDecision`."""

    ALLOW = "allow"
    DENY_PICKLE_MAGIC = "deny_pickle_magic"
    DENY_TEXT_PICKLE = "deny_text_pickle"
    """A pickle with no 0x80 magic: protocol 0 text, or one naming a callable (v0.10.24)."""
    DENY_BASE64_PICKLE = "deny_base64_pickle"
    DENY_SERIALIZER_MARKER = "deny_serializer_marker"
    DENY_UNAUTHENTICATED_TRANSPORT = "deny_unauthenticated_transport"
    DENY_UNINSPECTABLE = "deny_uninspectable"
    """An argument nested too deep, or containing itself, to be read (v0.10.24)."""


@dataclass(frozen=True)
class UnsafeDeserializationDecision:
    """Outcome of a single :meth:`UnsafeDeserializationGuard.evaluate` call.

    Mirrors the v0.7.x / v0.8.x guard decision family — every guard
    exposes ``allowed: bool`` so integrators can chain on one
    short-circuit predicate.

    Attributes:
        allowed: True iff no unsafe-deserialization shape was found.
        verdict: A stable :class:`UnsafeDeserializationVerdict` value.
        detail: Free-form human-readable explanation.
        matched_field: The argument name that tripped the guard, or
            ``None`` when ``allowed=True``.
        matched_pattern: The concrete signal that fired (a marker
            token, ``"pickle-magic"``, ``"base64-pickle"``, or the
            transport reason), or ``None`` when allowed.
        fix_hints: LLM-actionable remediation hints. Carries the
            advisory / CVE reference when the guard was constructed
            with one.
    """

    allowed: bool
    verdict: UnsafeDeserializationVerdict
    detail: str
    matched_field: str | None = None
    matched_pattern: str | None = None
    fix_hints: list[str] = field(default_factory=list)


class UnsafeDeserializationGuard:
    """Fail-closed content gate on serialized-object payloads in tool args.

    Detects, across the call's argument values:

    1. **Pickle magic bytes** — a ``bytes`` / ``bytearray`` value whose
       first byte is the pickle ``PROTO`` opcode (``0x80``) followed by a
       known protocol byte (0-5).
    2. **Base64-encoded pickle** — a ``str`` value that decodes to a
       byte string carrying the same pickle magic.
    3. **Serializer marker tokens** — a ``str`` value containing a
       deserialization sink token (``pickle.loads``, ``marshal.loads``,
       ``dill.loads``, ``jsonpickle.decode``, ``yaml.unsafe_load``, ...).
    4. **Serialized-object args over an unauthenticated channel** — when
       ``require_authenticated_transport=True``, any ``bytes`` /
       ``bytearray`` arg (a serialized-object payload by type) is denied
       unless the call's declared transport metadata asserts both an
       authenticated channel and TLS. This is the airgap pairing for
       CVE-2026-25874, whose root cause was pickle over an
       *unauthenticated, non-TLS* gRPC channel.

    The guard never deserializes anything — it inspects magic bytes and
    string tokens only. No ``pickle`` / ``marshal`` / ``dill`` import
    occurs (it carries no execution risk itself).

    Under ``@Airlock`` the transport declaration is the host's: the value under
    ``transport_metadata_key`` on the call's ``AirlockContext`` metadata
    (``with AirlockContext(metadata={"transport": {"authenticated": True, "tls": True}})``).
    A tool argument of that name is the model's, so it is scanned like every other
    argument and declares nothing. Until 0.10.28 ``@Airlock`` read the declaration from
    the tool's arguments, where the model could write it.

    Args:
        require_authenticated_transport: When True, a serialized-object
            (bytes) arg requires the call to declare an authenticated +
            TLS transport (see ``transport_metadata_key``).
        transport_metadata_key: The key the transport declaration is read under: on the
            call's ``AirlockContext`` metadata under ``@Airlock``, in ``args`` when
            :meth:`evaluate` is called without ``transport``. The value may be a mapping
            with truthy ``authenticated`` (or ``auth``) AND ``tls`` (or ``encrypted``)
            keys, or an object exposing those attributes.
        extra_markers: Additional serializer marker substrings to flag,
            merged with :data:`DEFAULT_DESERIALIZATION_MARKERS`.
        advisory: Optional advisory / CVE identifier (e.g.
            ``"CVE-2026-25874"``) surfaced in every deny ``fix_hints``.
        advisory_url: Optional primary-source URL surfaced alongside.

    Raises:
        TypeError: ``extra_markers`` is not a frozenset / set.
    """

    def __init__(
        self,
        *,
        require_authenticated_transport: bool = False,
        transport_metadata_key: str = "transport",
        extra_markers: frozenset[str] | set[str] | None = None,
        advisory: str | None = None,
        advisory_url: str | None = None,
    ) -> None:
        if extra_markers is None:
            extra_markers = frozenset()
        if not isinstance(extra_markers, (frozenset, set)):
            raise TypeError(
                f"extra_markers must be a set/frozenset of str; got {type(extra_markers).__name__}"
            )
        self._require_auth = require_authenticated_transport
        self._transport_key = transport_metadata_key
        self._markers = frozenset(m.lower() for m in DEFAULT_DESERIALIZATION_MARKERS) | frozenset(
            m.lower() for m in extra_markers
        )
        # Longest first, then alphabetical: the deterministic, most specific match.
        self._markers_ordered = tuple(sorted(self._markers, key=lambda m: (-len(m), m)))
        self._advisory = advisory
        self._advisory_url = advisory_url

    @property
    def transport_metadata_key(self) -> str:
        """The key the transport declaration is read under (see the class docstring)."""
        return self._transport_key

    def evaluate(
        self, args: Mapping[str, Any] | None, *, transport: Any = _DECLARED_IN_ARGS
    ) -> UnsafeDeserializationDecision:
        """Decide whether the call args carry an unsafe-deserialization shape.

        Args:
            args: The tool call's argument mapping. ``None`` = no payload
                = allow.
            transport: The call's transport declaration, from wherever the caller trusts
                it; ``None`` declares none. ``@Airlock`` passes the one the host set on
                the call's ``AirlockContext`` metadata, and then an argument named
                ``transport_metadata_key`` is ordinary content: scanned, and held to the
                unauthenticated-bytes rule like every other argument. Omitted, the
                declaration is ``args[transport_metadata_key]``, for a caller that built
                ``args`` itself.

        Returns:
            :class:`UnsafeDeserializationDecision`. Callers map
            ``allowed=False`` to a refusal at the Airlock decorator
            boundary.
        """
        if not args:
            return self._allow()

        from_args = transport is _DECLARED_IN_ARGS
        declared = args.get(self._transport_key) if from_args else transport
        transport_ok = self._declares_authenticated_transport(declared)

        # Every value, nested ones included (v0.10.24): until then only top-level values
        # were read, so a pickle inside a list or a mapping walked past the guard. A
        # declaration read from ``args`` is read for content too; only the
        # unauthenticated-bytes rule, which it is the authority for, does not apply to it.
        try:
            for item in iter_argument_values(args):
                is_transport = from_args and (
                    item.path == self._transport_key
                    or item.path.startswith((f"{self._transport_key}.", f"{self._transport_key}["))
                )
                decision = self._inspect_value(item.path, item.value, transport_ok or is_transport)
                if decision is not None:
                    return decision
        except ArgumentNestingError as exc:
            return self._deny(
                UnsafeDeserializationVerdict.DENY_UNINSPECTABLE,
                exc.path,
                "uninspectable",
                f"argument {exc.path!r} cannot be inspected: {exc.reason}",
            )

        return self._allow()

    # -- internal helpers --------------------------------------------------

    def _inspect_value(
        self,
        field_name: str,
        value: Any,
        transport_ok: bool,
    ) -> UnsafeDeserializationDecision | None:
        """The deny decision one argument value earns, or None when it is clean."""
        # 1) Raw pickle magic bytes.
        if isinstance(value, (bytes, bytearray)):
            if self._is_pickle_magic(value):
                return self._deny(
                    UnsafeDeserializationVerdict.DENY_PICKLE_MAGIC,
                    field_name,
                    "pickle-magic",
                    f"argument {field_name!r} carries pickle magic bytes "
                    f"(0x80 PROTO opcode) — an unsafe-deserialization payload",
                )
            if self._is_text_pickle(bytes(value).decode("latin-1")):
                return self._deny_text_pickle(field_name)
            # 4) A serialized-object (bytes) arg over an unauthenticated
            #    channel is denied even when its content is not a
            #    recognised pickle (defence-in-depth for the airgap).
            if self._require_auth and not transport_ok:
                return self._deny(
                    UnsafeDeserializationVerdict.DENY_UNAUTHENTICATED_TRANSPORT,
                    field_name,
                    "unauthenticated-transport",
                    f"argument {field_name!r} is a serialized-object (bytes) "
                    f"payload but the call did not declare an authenticated + "
                    f"TLS transport in {self._transport_key!r}",
                )
            return None

        # 2) + 3) String-valued args: base64 pickle, text pickle, then marker tokens.
        if isinstance(value, str):
            if self._is_text_pickle(value):
                return self._deny_text_pickle(field_name)
            if self._is_base64_pickle(value):
                return self._deny(
                    UnsafeDeserializationVerdict.DENY_BASE64_PICKLE,
                    field_name,
                    "base64-pickle",
                    f"argument {field_name!r} is base64 that decodes to a "
                    f"pickle payload (0x80 PROTO opcode)",
                )
            marker = self._find_marker(value)
            if marker is not None:
                return self._deny(
                    UnsafeDeserializationVerdict.DENY_SERIALIZER_MARKER,
                    field_name,
                    marker,
                    f"argument {field_name!r} contains deserialization sink token {marker!r}",
                )
        return None

    def _allow(self) -> UnsafeDeserializationDecision:
        return UnsafeDeserializationDecision(
            allowed=True,
            verdict=UnsafeDeserializationVerdict.ALLOW,
            detail="no unsafe-deserialization shape found in args",
        )

    def _deny(
        self,
        verdict: UnsafeDeserializationVerdict,
        field_name: str,
        pattern: str,
        detail: str,
    ) -> UnsafeDeserializationDecision:
        logger.warning(
            "unsafe_deserialization_blocked",
            verdict=verdict.value,
            field=field_name,
            pattern=pattern,
            advisory=self._advisory,
        )
        hints: list[str] = []
        if self._advisory:
            hints.append(
                f"Blocked unsafe-deserialization payload ({self._advisory}). "
                f"Do not pass pickle/marshal/dill/jsonpickle payloads to this tool."
            )
        else:
            hints.append(
                "Blocked unsafe-deserialization payload. Do not pass "
                "pickle/marshal/dill/jsonpickle payloads to this tool."
            )
        hints.append(
            "Use a safe, schema-validated format (JSON / Pydantic model) instead "
            "of an opaque serialized object."
        )
        if verdict is UnsafeDeserializationVerdict.DENY_UNAUTHENTICATED_TRANSPORT:
            hints.append(
                f"Have the host declare an authenticated + TLS transport in the call's "
                f"context metadata under {self._transport_key!r} (for example "
                f"{{'authenticated': True, 'tls': True}}) before sending serialized "
                f"objects; a tool argument does not count."
            )
        if self._advisory_url:
            hints.append(f"See: {self._advisory_url}")
        return UnsafeDeserializationDecision(
            allowed=False,
            verdict=verdict,
            detail=detail,
            matched_field=field_name,
            matched_pattern=pattern,
            fix_hints=hints,
        )

    @staticmethod
    def _is_pickle_magic(value: bytes | bytearray) -> bool:
        """True iff ``value`` starts with the pickle PROTO opcode + valid protocol."""
        if len(value) < 2:
            return False
        return value[0] == _PICKLE_PROTO_OPCODE and value[1] <= _MAX_PICKLE_PROTOCOL

    @staticmethod
    def _is_text_pickle(value: str) -> bool:
        """True iff ``value`` is a pickle without 0x80 magic: one that names a callable
        with the GLOBAL / INST opcode (any protocol-0/1 code-execution payload must), or a
        protocol-0 text stream (memo PUTs, ending in STOP). A data-only protocol-1 pickle
        is binary and is not matched; it can only build plain containers.

        The GLOBAL / INST opcode is matched on the left-stripped value too: leading
        whitespace that is not a newline (spaces, tabs) moved the opcode off the ``^``
        anchor and past the guard, yet a tool that strips the payload before
        ``pickle.loads`` — or a lenient parser that skips it — still executes it
        (v0.10.25; adaptive red-team wave 1)."""
        if (
            _TEXT_PICKLE_GLOBAL.search(value) is not None
            or _TEXT_PICKLE_GLOBAL.search(value.lstrip()) is not None
        ):
            return True
        stripped = value.strip()
        return (
            len(stripped) >= 6
            and stripped[0] in _TEXT_PICKLE_FIRST_OPCODES
            and stripped.endswith(".")
            and _TEXT_PICKLE_MEMO.search(stripped) is not None
        )

    def _deny_text_pickle(self, field_name: str) -> UnsafeDeserializationDecision:
        return self._deny(
            UnsafeDeserializationVerdict.DENY_TEXT_PICKLE,
            field_name,
            "text-pickle",
            f"argument {field_name!r} is a protocol 0/1 (text) pickle, which carries no "
            f"0x80 magic — an unsafe-deserialization payload",
        )

    def _is_base64_pickle(self, value: str) -> bool:
        """True iff ``value`` is base64 that decodes to a pickle-magic byte string."""
        candidate = value.strip()
        if len(candidate) < _MIN_B64_PICKLE_LEN or len(candidate) % 4 != 0:
            return False
        # Fast pre-filter: base64 of a leading 0x80 byte always starts "gA".
        if not candidate.startswith("gA"):
            return False
        try:
            decoded = base64.b64decode(candidate, validate=True)
        except (binascii.Error, ValueError):
            return False
        return self._is_pickle_magic(decoded)

    def _find_marker(self, value: str) -> str | None:
        # ``self._markers`` is a frozenset, whose iteration order changes with hash
        # randomisation, so "pickle.loads" was reported as "pickle.load" on some runs;
        # ``_markers_ordered`` is the fixed, most-specific-first order.
        lowered = value.lower()
        for marker in self._markers_ordered:
            if marker in lowered:
                return marker
        return None

    def _transport_authenticated(self, args: Mapping[str, Any]) -> bool:
        """True iff ``args`` declare an authenticated + TLS transport (the standalone form)."""
        return self._declares_authenticated_transport(args.get(self._transport_key))

    @staticmethod
    def _declares_authenticated_transport(meta: Any) -> bool:
        """True iff the declaration ``meta`` asserts an authenticated + TLS transport.

        Accepts the transport metadata as a mapping (``authenticated``/``auth`` AND
        ``tls``/``encrypted`` keys) or as an object exposing the same as attributes.
        Each must be the boolean ``True`` (0.11.0): until then any truthy value counted,
        so ``{"authenticated": "no", "tls": "no"}`` declared an authenticated TLS transport.
        """
        if meta is None:
            return False

        def _get(key: str) -> Any:
            if isinstance(meta, Mapping):
                return meta.get(key)
            return getattr(meta, key, None)

        authenticated = _get("authenticated") is True or _get("auth") is True
        tls = _get("tls") is True or _get("encrypted") is True
        return authenticated and tls

"""1.3.7: paths read whatever their case, text no file name holds, and two guards' readings.

``SafePath`` and ``FilesystemPolicy`` read a dot-led deny pattern (``.env``, ``*.pem``,
``.ssh/*``) and the older system paths whatever the case, since a file system that ignores
case opens ``.ENV`` as ``.env``, as NTFS compares a dotless ``ı``, and as the bytes an
escaped name stands for; ``SafePath`` checks the path it resolved to against its lists,
rooted or not; a path holding a NUL or a surrogate that stands for no byte is refused with
the validator's own error; and a path that is logged or audited is escaped, never raised
on. Every path reader reads the other names a path has on this machine from one table,
and refuses a path under ``/.vol`` or one ``realpath`` cannot finish; the shell policy reads
a ``$'...'`` word's escaped bytes as bytes. Step 3 reads bytes as the text they decode to,
names nested in a path argument and ``**kwargs`` names, and the model is not told where a
refused path resolved to. The read-only SQL guard refuses a condition that is a statement of its own, reads
the keys under its fields and a NUL anywhere in the text; the sandbox bridge guard reads a
loader name in more of the places where a program keeps its value; and both report input
they cannot read before any other verdict. Each reading stays linear in the text.
"""

from __future__ import annotations

import ast
import json
import os
import random
import subprocess
import sys
import textwrap
import time
from collections.abc import Callable, Iterator, Mapping
from pathlib import Path
from typing import Any

import pytest

import agent_airlock
from agent_airlock import Airlock, AirlockConfig, SecurityPolicy
from agent_airlock.filesystem import FilesystemPolicy, PathValidationError, validate_path
from agent_airlock.guards import GuardBinding
from agent_airlock.mcp_spec.code_sandbox_bridge_guard import CodeSandboxBridgeGuard
from agent_airlock.mcp_spec.readonly_sql_guard import ReadOnlySQLGuard, ReadOnlySQLVerdict
from agent_airlock.safe_types import SafePathValidationError, SafePathValidator
from agent_airlock.shell_command_policy import ShellCommandPolicy
from tests._coverage_state import coverage_active

_SLOWDOWN = 6.0 if coverage_active() else 1.0
NUL_OR_SURROGATE = (
    "Path holds a NUL character or a lone surrogate that stands for no byte, "
    "which no file name holds"
)
RESOLVED_DENIED = "Path resolves to a location a deny pattern covers"


def _refused(validator: SafePathValidator, value: str) -> SafePathValidationError:
    with pytest.raises(SafePathValidationError) as caught:
        validator(value)
    return caught.value


def _best(run: Callable[[], object]) -> float:
    """The fastest of three runs, in seconds."""
    times = []
    for _ in range(3):
        started = time.perf_counter()
        run()
        times.append(time.perf_counter() - started)
    return min(times)


def _linear(make: Callable[[int], str], check: Callable[[str], object], n: int) -> None:
    """Best of three runs at ``n`` and at four times ``n``: linear work is about 4x,
    quadratic about 16x. The ceiling widens under coverage."""
    small_text, large_text = make(n), make(4 * n)
    small = _best(lambda: check(small_text))
    large = _best(lambda: check(large_text))
    assert large < max(small * 10, 0.05 * _SLOWDOWN), (small, large)
    assert large < 1.0 * _SLOWDOWN, (small, large)


class TestDotLedPatternsWhateverTheCase:
    """A dot-led default (``.env``, ``.ssh/*``, ``*.pem``) and the older system paths
    are met whatever the case; a plain-named one (``SYSTEM``, ``SAM``, ``credentials``)
    keeps its case-sensitive match."""

    @pytest.mark.parametrize(
        ("value", "pattern"),
        [
            (".ENV", ".env"),
            (".Env", ".env"),
            ("a/.ENV", ".env"),
            (".ENV.local", ".env.*"),
            (".SSH/id_rsa", ".ssh/*"),
            ("x.PEM", "*.pem"),
            ("/etc/PASSWD", "/etc/passwd"),
            ("NTDS.DIT", "ntds.dit"),
        ],
    )
    def test_a_folded_spelling_is_refused(self, value: str, pattern: str) -> None:
        error = _refused(SafePathValidator(), value)
        assert error.pattern == pattern

    @pytest.mark.parametrize("value", ["system", "sam", "Credentials", "notes.txt", "Env"])
    def test_a_plain_name_keeps_its_reading(self, value: str) -> None:
        assert SafePathValidator()(value) == Path(value)

    def test_the_spelling_as_written_keeps_its_pattern(self) -> None:
        assert _refused(SafePathValidator(), ".env").pattern == ".env"
        assert _refused(SafePathValidator(), "SYSTEM").pattern == "SYSTEM"

    def test_a_listed_dot_pattern_is_read_whatever_the_case(self) -> None:
        validator = SafePathValidator(deny_patterns=[".env", "*.key", "secrets/*"])
        assert _refused(validator, ".ENV").pattern == ".env"
        assert _refused(validator, "X.KEY").pattern == "*.key"
        assert validator("SECRETS/k") == Path("SECRETS/k")

    def test_a_filesystem_policy_reads_a_dot_pattern_whatever_the_case(
        self, tmp_path: Path
    ) -> None:
        root = tmp_path.resolve()
        policy = FilesystemPolicy(allowed_roots=[root], deny_patterns=[".env", "**/.ssh/**"])
        for value in (f"{root}/.ENV", f"{root}/.SSH/id_rsa", f"{root}/a/.Env"):
            with pytest.raises(PathValidationError) as caught:
                validate_path(value, policy)
            assert caught.value.violation_type == "denied_pattern"
        assert validate_path(f"{root}/notes.txt", policy) == root / "notes.txt"

    def test_a_link_inside_the_root_is_read_as_its_target(self, tmp_path: Path) -> None:
        root = tmp_path.resolve()
        (root / ".ssh").mkdir()
        (root / ".ssh" / "id_rsa").write_text("x")
        (root / "data").mkdir()
        (root / "cfg").symlink_to(".ssh")
        (root / "dl").symlink_to("data")
        validator = SafePathValidator(root_dir=root)
        assert _refused(validator, "cfg/id_rsa").pattern is not None
        assert _refused(validator, "cfg").pattern is not None
        assert validator("dl/file.txt") == root / "data" / "file.txt"

    def test_the_refusal_names_neither_the_path_nor_the_pattern(self, tmp_path: Path) -> None:
        root = tmp_path.resolve()
        (root / ".ssh").mkdir()
        (root / "cfg").symlink_to(".ssh")
        error = _refused(SafePathValidator(root_dir=root), "cfg/id_rsa")
        assert str(error) == RESOLVED_DENIED
        assert "cfg" not in str(error) and ".ssh" not in str(error)


class TestTextNoFileNameHolds:
    """A NUL or an unpaired surrogate is refused with the validator's own error, rooted or
    not, and the refusal does not repeat the value."""

    @pytest.mark.parametrize(
        "value", ["a\x00b", "\ud800", ".env\x00x", "x\udc7f", "x\udd00", "\udfff", "\x00"]
    )
    def test_an_unrooted_path_is_refused(self, value: str) -> None:
        error = _refused(SafePathValidator(), value)
        assert str(error) == NUL_OR_SURROGATE
        assert error.pattern is None

    @pytest.mark.parametrize("value", ["a\x00b", "\ud800", "x\udc7f", "sub/\ud800"])
    def test_a_rooted_path_is_refused(self, tmp_path: Path, value: str) -> None:
        error = _refused(SafePathValidator(root_dir=tmp_path.resolve()), value)
        assert str(error) == NUL_OR_SURROGATE

    @pytest.mark.parametrize("value", ["x\udccc", "caf\udcc3\udca9.txt", "\udcff.txt", "a/\udc80"])
    def test_a_name_that_is_not_utf8_is_read_as_its_bytes(self, tmp_path: Path, value: str) -> None:
        """A POSIX name that is not UTF-8 decodes to ``\\udc80``-``\\udcff``: a real file,
        admitted by ``SafePath`` as ``validate_path`` admits it."""
        root = tmp_path.resolve()
        assert SafePathValidator()(value) == Path(value)
        assert SafePathValidator(root_dir=root)(value) == root / value
        assert validate_path(f"{root}/{value}", FilesystemPolicy(allowed_roots=[root]))

    @pytest.mark.parametrize("value", ["x\udc7f", "x\udd00", "\ud800"])
    def test_validate_path_refuses_what_safepath_refuses(self, tmp_path: Path, value: str) -> None:
        root = tmp_path.resolve()
        with pytest.raises(PathValidationError) as caught:
            validate_path(f"{root}/{value}", FilesystemPolicy(allowed_roots=[root]))
        assert caught.value.violation_type == "invalid_path"

    @pytest.mark.parametrize("value", ["loop", "loop/x", "a1", "a1/x"])
    def test_a_symlink_loop_is_refused_without_the_path(self, tmp_path: Path, value: str) -> None:
        root = tmp_path.resolve()
        (root / "loop").symlink_to("loop")
        (root / "a1").symlink_to("a2")
        (root / "a2").symlink_to("a1")
        for patterns in (None, []):
            validator = SafePathValidator(root_dir=root, deny_patterns=patterns)
            # Refused on every Python since 1.3.8: from 3.13 a non-strict resolve() returns a
            # loop as far as it resolves instead of raising, and 1.3.7 admitted it there.
            error = _refused(validator, value)
            assert str(error).startswith("Path resolution failed")
            assert str(root) not in str(error)


class TestValidatePathRaisesItsOwnError:
    def test_a_surrogate_past_a_symlink_loop(self, tmp_path: Path) -> None:
        root = tmp_path.resolve()
        (root / "loop").symlink_to("loop")
        policy = FilesystemPolicy(allowed_roots=[root], allow_symlinks=True)
        with pytest.raises(PathValidationError) as caught:
            validate_path(f"{root}/loop/\ud800", policy)
        assert caught.value.violation_type == "invalid_path"

    @pytest.mark.parametrize("allow_symlinks", [False, True])
    def test_a_surrogate_the_file_system_cannot_encode(
        self, tmp_path: Path, allow_symlinks: bool
    ) -> None:
        root = tmp_path.resolve()
        policy = FilesystemPolicy(allowed_roots=[root], allow_symlinks=allow_symlinks)
        with pytest.raises(PathValidationError):
            validate_path(f"{root}/x\ud800", policy)

    def test_a_name_too_long_to_check(self, tmp_path: Path) -> None:
        root = tmp_path.resolve()
        policy = FilesystemPolicy(allowed_roots=[root])
        with pytest.raises(PathValidationError):
            validate_path(f"{root}/{'a' * 300}", policy, must_exist=True)

    def test_an_escaped_byte_name_is_still_read(self, tmp_path: Path) -> None:
        root = tmp_path.resolve()
        policy = FilesystemPolicy(allowed_roots=[root])
        assert validate_path(f"{root}/x\udccc", policy) == root / "x\udccc"


class TestLoggedAndAuditedPaths:
    """A path holding a lone surrogate is escaped where it is logged or audited."""

    def test_a_strict_utf8_stdout_does_not_raise(self, tmp_path: Path) -> None:
        root = tmp_path.resolve()
        script = textwrap.dedent(
            """
            import sys
            from pathlib import Path
            from agent_airlock.filesystem import FilesystemPolicy, validate_path
            root = Path(sys.argv[1])
            validate_path(str(root / "x\\udccc"), FilesystemPolicy(allowed_roots=[root]))
            sys.stderr.write("validated\\n")
            """
        )
        source = str(Path(agent_airlock.__file__).resolve().parent.parent)
        env = {
            **os.environ,
            "PYTHONIOENCODING": "utf-8:strict",
            "PYTHONPATH": os.pathsep.join([source, os.environ.get("PYTHONPATH", "")]),
            "AIRLOCK_AUDIT_LOG_PATH": str(root / "audit.jsonl"),
        }
        done = subprocess.run(  # nosec B603 - our own interpreter and a fixed script
            [sys.executable, "-c", script, str(root)],
            capture_output=True,
            env=env,
            timeout=60,
            check=False,
        )
        assert done.returncode == 0, done.stderr.decode("utf-8", "replace")[-2000:]
        assert b"validated" in done.stderr

    @pytest.mark.parametrize(
        "make", [lambda root: "/etc/x\udccc", lambda root: f"{root}/sub/../../x\udccc"]
    )
    def test_a_refused_call_returns_its_refusal(
        self, tmp_path: Path, make: Callable[[Path], str]
    ) -> None:
        root = tmp_path.resolve()
        audit = root / "audit.jsonl"
        config = AirlockConfig(
            filesystem_policy=FilesystemPolicy(allowed_roots=[root]), audit_log_path=audit
        )

        @Airlock(config=config)
        def read(path: str) -> str:
            return "read"

        result = read(path=make(root))
        assert isinstance(result, dict) and result["success"] is False
        lines = audit.read_text(encoding="utf-8").splitlines()
        assert lines and json.loads(lines[-1])["blocked"] is True


class TestEscapedBytesAsTheFileSystemReadsThem:
    """A name that is not UTF-8 holds each byte as a surrogate; the file system gets the
    bytes, and they may be the UTF-8 of a character it folds (``ſ`` is ``s``, the Kelvin
    sign ``k``). Each path reader reads that form too."""

    # the value, a SafePath pattern and a FilesystemPolicy pattern it meets once read
    CASES = [
        (".\udcc5\udcbfsh/id_rsa", ".ssh/*", "**/.ssh/**"),
        ("root/.\udcc5\udcbfsh/id_rsa", "*/.ssh/*", "**/.ssh/**"),
        ("x.\udce2\udc84\udcaaey", "*.key", "*.key"),
    ]

    @pytest.mark.parametrize(("value", "pattern", "policy_pattern"), CASES)
    def test_safepath_reads_the_bytes(
        self, tmp_path: Path, value: str, pattern: str, policy_pattern: str
    ) -> None:
        assert _refused(SafePathValidator(), value).pattern is not None
        assert _refused(SafePathValidator(root_dir=tmp_path.resolve()), value) is not None
        listed = SafePathValidator(deny_patterns=[pattern])
        assert _refused(listed, value).pattern == pattern

    @pytest.mark.parametrize(("value", "pattern", "policy_pattern"), CASES)
    def test_validate_path_reads_the_bytes(
        self, tmp_path: Path, value: str, pattern: str, policy_pattern: str
    ) -> None:
        root = tmp_path.resolve()
        policy = FilesystemPolicy(allowed_roots=[root], deny_patterns=[policy_pattern])
        with pytest.raises(PathValidationError) as caught:
            validate_path(f"{root}/{value}", policy)
        assert caught.value.violation_type == "denied_pattern"

    @pytest.mark.parametrize(
        "command",
        [
            "cat root/.\udcc5\udcbfsh/id_rsa",
            "cat x.\udce2\udc84\udcaaey",
            "cat ~/.\udcc5\udcbfsh/*",
            "echo hi > x.\udce2\udc84\udcaaey",
        ],
    )
    def test_the_shell_policy_reads_the_bytes(self, command: str) -> None:
        policy = ShellCommandPolicy(
            default="allow", read_deny=["**/.ssh/**", "~/.ssh/*", "*.key"], redirect_deny=["*.key"]
        )
        assert policy.decide(command).verdict == "deny"
        assert policy.decide("cat caf\udcc3\udca9.txt").verdict == "allow"


class TestNamesAsNtfsComparesThem:
    """NTFS upper-cases names to compare them, and the dotless ``ı`` upper-cases to ``I``."""

    @pytest.mark.parametrize(
        "value",
        [".g\u0131t/config", "x.keycha\u0131n", "ntds.d\u0131t", ".claude/sett\u0131ngs.json"],
    )
    def test_safepath_reads_a_dotless_i(self, tmp_path: Path, value: str) -> None:
        assert _refused(SafePathValidator(), value).pattern is not None
        assert _refused(SafePathValidator(root_dir=tmp_path.resolve()), value) is not None

    def test_validate_path_reads_a_dotless_i(self, tmp_path: Path) -> None:
        root = tmp_path.resolve()
        policy = FilesystemPolicy(allowed_roots=[root], deny_patterns=["**/.git/**", "*.keychain"])
        for value in (".g\u0131t/config", "x.keycha\u0131n"):
            with pytest.raises(PathValidationError):
                validate_path(f"{root}/{value}", policy)
        assert validate_path(f"{root}/gi\u0307t.txt", policy)


class TestUnrootedPathsAsTheyResolve:
    """An unrooted ``SafePath`` reads the path a symlink leads to, and macOS's ``/private``
    form of ``/etc``; a rooted one at ``/`` reads ``/private/etc/passwd`` as
    ``/etc/passwd``."""

    def test_a_link_under_the_working_directory(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        root = tmp_path.resolve()
        (root / ".ssh").mkdir()
        (root / "data").mkdir()
        (root / "cfg").symlink_to(".ssh")
        (root / "dl").symlink_to("data")
        monkeypatch.chdir(root)
        validator = SafePathValidator()
        assert str(_refused(validator, "cfg/id_rsa")) == RESOLVED_DENIED
        assert _refused(validator, str(root / "cfg" / "id_rsa")) is not None
        assert validator("dl/file.txt") == Path("dl/file.txt")

    def test_a_link_out_of_the_working_directory(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        root = tmp_path.resolve()
        (root / "away" / ".ssh").mkdir(parents=True)
        (root / "work").mkdir()
        (root / "work" / "keys").symlink_to(root / "away" / ".ssh")
        monkeypatch.chdir(root / "work")
        assert str(_refused(SafePathValidator(), "keys/id_rsa")) == RESOLVED_DENIED

    def test_a_working_directory_in_a_denied_place_admits_its_files(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        root = tmp_path.resolve()
        (root / ".ssh" / "work").mkdir(parents=True)
        monkeypatch.chdir(root / ".ssh" / "work")
        assert SafePathValidator()("notes.txt") == Path("notes.txt")

    @pytest.mark.parametrize("value", ["/private/etc/passwd", "/PRIVATE/etc/sudoers"])
    def test_the_private_form_of_etc(self, value: str) -> None:
        assert _refused(SafePathValidator(), value).pattern is not None

    @pytest.mark.parametrize("value", ["etc/./passwd", "etc//passwd", "ETC/PASSWD", "etc/passwd"])
    def test_a_root_at_slash(self, value: str) -> None:
        assert _refused(SafePathValidator(root_dir=Path("/")), value) is not None


class TestStepThreeReadsMorePaths:
    """Step 3 reads relative bytes under a path-named argument, a string anywhere in a
    path-named argument, and a ``**kwargs`` name."""

    @staticmethod
    def _tool(root: Path) -> Callable[..., Any]:
        policy = FilesystemPolicy(allowed_roots=[root], deny_patterns=["**/.ssh/**", ".env"])

        @Airlock(config=AirlockConfig(filesystem_policy=policy, sanitize_output=False))
        def read(path: Any = None, file: Any = None, files: Any = None, **extra: Any) -> str:
            return "read"

        return read

    @pytest.mark.parametrize(
        "make",
        [
            lambda root: {"path": b".ssh/id_rsa"},
            lambda root: {"path": bytearray(b"a/.ssh/k")},
            lambda root: {"files": {"x": ".env"}},
            lambda root: {"files": [{"name": ".env"}]},
            lambda root: {"files": {".env": "x"}},
            lambda root: {str(root / ".ssh" / "id_rsa"): 1},
            lambda root: {"../x.txt": 1},
        ],
    )
    def test_the_path_is_read(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, make: Callable[[Path], Any]
    ) -> None:
        root = tmp_path.resolve()
        monkeypatch.chdir(root)
        result = self._tool(root)(**make(root))
        assert isinstance(result, dict) and result["success"] is False

    @pytest.mark.parametrize(
        "kwargs",
        [
            {"path": b"hello world"},
            {"file": b"\x89PNG\r\n\x1a\n"},
            {"file": b"a,b\nc/d,e"},
            {"files": {"x": "notes.txt"}},
            {"files": {"x": "hello"}},
            {"note": 1},
        ],
    )
    def test_content_and_plain_names_run(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, kwargs: dict[str, Any]
    ) -> None:
        root = tmp_path.resolve()
        monkeypatch.chdir(root)
        assert self._tool(root)(**kwargs) == "read"


class TestRootedComponents:
    def test_a_rooted_path_holds_at_most_256_components(self, tmp_path: Path) -> None:
        root = tmp_path.resolve()
        validator = SafePathValidator(root_dir=root, deny_patterns=[])
        assert validator("/".join(["a"] * 256)) == root.joinpath(*["a"] * 256)
        error = _refused(validator, "/".join(["a"] * 257))
        assert str(error) == "Path has more than 256 components"

    def test_an_unrooted_path_with_no_pattern_has_no_component_limit(self) -> None:
        value = "/".join(["a"] * 400)
        assert SafePathValidator(deny_patterns=[])(value) == Path(value)

    def test_an_unrooted_path_holds_at_most_256_components(self) -> None:
        """An unrooted path is resolved too since 1.3.7, at the same cost."""
        assert SafePathValidator()("/".join(["a"] * 256)) == Path("/".join(["a"] * 256))
        error = _refused(SafePathValidator(), "/".join(["a"] * 257))
        assert str(error) == "Path has more than 256 components"

    @pytest.mark.timing
    def test_a_rooted_path_is_read_in_linear_time(self, tmp_path: Path) -> None:
        root = tmp_path.resolve()
        validator = SafePathValidator(root_dir=root, deny_patterns=[])

        def check(value: str) -> object:
            try:
                return validator(value)
            except SafePathValidationError as error:
                return error

        _linear(lambda n: "\u00e9/" * n, check, 12000)


class TestAliasedRootsInEveryPathReader:
    """The other names a path has on this machine (macOS's data volume, ``/private``, its
    boot volume, ``/proc/self/root``) are read from one table by ``SafePath``,
    ``FilesystemPolicy`` and the shell policy, and a path under macOS's ``/.vol``, which
    names a file by its inode, is refused whenever a deny pattern is set."""

    @pytest.mark.parametrize(
        "value",
        [
            "/System/Volumes/Data/private/etc/passwd",
            "/system/volumes/data/PRIVATE/etc/shadow",
            "/System/Volumes/Data/etc/sudoers",
            "/System/Volumes/Data/private/var/at/tabs/root",
        ],
    )
    def test_safepath_reads_each_alias(self, value: str) -> None:
        assert _refused(SafePathValidator(), value).pattern is not None
        assert _refused(SafePathValidator(root_dir=Path("/")), value) is not None

    def test_validate_path_reads_each_alias(self) -> None:
        policy = FilesystemPolicy(deny_patterns=["/etc/passwd", "/etc/shadow"])
        for value in (
            "/System/Volumes/Data/private/etc/passwd",
            "/system/volumes/data/etc/shadow",
        ):
            with pytest.raises(PathValidationError) as caught:
                validate_path(value, policy)
            assert caught.value.violation_type == "denied_pattern"

    def test_one_table_serves_every_reader(self) -> None:
        from agent_airlock import filesystem, shell_command_policy

        assert shell_command_policy._ALIASED_ROOTS is filesystem._ALIASED_ROOTS

    @pytest.mark.parametrize("value", ["/.vol/16777234/315653288", "/.VOL/1/2", "//./.vol/1/2"])
    def test_a_path_by_inode_is_refused(self, value: str) -> None:
        assert _refused(SafePathValidator(), value).pattern is not None
        assert _refused(SafePathValidator(deny_patterns=["*.pem"]), value) is not None
        assert SafePathValidator(deny_patterns=[])(value) == Path(value)
        with pytest.raises(PathValidationError):
            validate_path(value, FilesystemPolicy(deny_patterns=["*.pem"]))
        assert validate_path(value, FilesystemPolicy()) is not None

    @pytest.mark.parametrize(
        "command",
        ["echo x > /.vol/1/2", "cp /tmp/a /.vol/1/2", "cat /.v?l/1/2"],
    )
    def test_the_shell_refuses_a_path_by_inode(self, command: str) -> None:
        assert ShellCommandPolicy(default="allow").decide(command).verdict == "deny"
        open_policy = ShellCommandPolicy(default="allow", read_deny=(), redirect_deny=())
        assert open_policy.decide(command).verdict == "allow"

    def test_a_volume_named_otherwise_is_not_read_so(self) -> None:
        for value in ("data/.vol/1", "/srv/.vol/x", "/.volume/x"):
            assert SafePathValidator()(value) == Path(value)
        assert ShellCommandPolicy(default="allow").decide("cat /srv/.vol/x").verdict == "allow"


class TestUnrootedPathsMeetAnchoredPatterns:
    """A relative path that no link changes is still met, joined to the working directory,
    with the patterns that start at ``/``: with the working directory ``/etc``, ``passwd``
    is ``/etc/passwd``."""

    @pytest.mark.parametrize(
        ("cwd", "value"),
        [
            ("/etc", "passwd"),
            ("/etc", "./shadow"),
            ("/private", "etc/passwd"),
            ("/private/etc", "sudoers"),
        ],
    )
    def test_a_system_directory(
        self, monkeypatch: pytest.MonkeyPatch, cwd: str, value: str
    ) -> None:
        if not os.path.isdir(cwd):
            pytest.skip(f"{cwd} is not a directory here")
        monkeypatch.chdir(cwd)
        assert _refused(SafePathValidator(), value).pattern is not None

    def test_a_pattern_of_the_callers_own(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        root = tmp_path.resolve()
        (root / "keys").mkdir()
        validator = SafePathValidator(deny_patterns=[f"{root}/keys/*"])
        monkeypatch.chdir(root)
        assert _refused(validator, "keys/a.txt").pattern == f"{root}/keys/*"
        monkeypatch.chdir(root / "keys")
        # the working directory itself meets no part of the pattern: its files are read
        assert _refused(validator, "a.txt").pattern == f"{root}/keys/*"

    def test_a_working_directory_a_pattern_covers_admits_its_files(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        root = tmp_path.resolve()
        (root / "keys" / "sub").mkdir(parents=True)
        validator = SafePathValidator(deny_patterns=[f"{root}/keys/*"])
        monkeypatch.chdir(root / "keys" / "sub")
        assert validator("notes.txt") == Path("notes.txt")

    def test_a_validator_restored_from_older_state_still_reads(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # The fields 1.3.5's validator held, and none 1.3.7 adds: no attribute is missed.
        validator = SafePathValidator.__new__(SafePathValidator)
        fresh = SafePathValidator()
        validator.__dict__.update(
            root_dir=None, deny_patterns=list(fresh.deny_patterns), allow_absolute=True
        )
        monkeypatch.chdir("/")
        assert validator("notes.txt") == Path("notes.txt")
        assert _refused(validator, "etc/passwd") is not None


class TestShellReadsEscapedBytesAsBytes:
    """Bash and zsh give a ``$'...'`` word's ``\\xHH`` and ``\\NNN`` escapes as bytes, so
    ``$'\\xc5\\xbf'`` is ``ſ``, which APFS opens as ``s``; and NTFS opens ``.gıt`` as
    ``.git``. The shell policy reads both, beside the readings it had."""

    POLICY = ShellCommandPolicy(default="allow")

    @pytest.mark.parametrize(
        "command",
        [
            "cat ~/$'.\\xc5\\xbfsh'/id_rsa",
            "cat ~/$'.\\305\\277sh/id_rsa'",
            "cat ~/$'.\\xc5\\xbfSH/ID_RSA'",
            "cat ~/$'.\\xe2\\x84\\xaaube'/config",
            "cat ~/.$'\\xc5\\xbf'sh/id_rsa",
            "head -c 100 ~/$'.\\xc5\\xbfsh'/id_rsa",
            "cat ~/.g\u0131t-credentials",
            "echo x > .g\u0131t/hooks/pre-commit",
        ],
    )
    def test_the_file_is_read(self, command: str) -> None:
        assert self.POLICY.decide(command).verdict == "deny", command

    @pytest.mark.parametrize(
        "command",
        [
            "cat $'caf\\xc3\\xa9.txt'",
            "echo $'\\xe2\\x9c\\x93 done'",
            "cat ~/$'.git-cred\\xe2\\x84\\xaa'",
            "cat $'\\xff\\xfe.txt'",
            "echo x > notes-\u0131.txt",
        ],
    )
    def test_other_names_run(self, command: str) -> None:
        assert self.POLICY.decide(command).verdict == "allow", command

    def test_the_text_bash_gives_is_unchanged(self) -> None:
        from agent_airlock.shell_command_policy import _ansi_c_text

        assert _ansi_c_text("\\xc5\\xbf") == "\xc5\xbf"
        assert _ansi_c_text("rm\\0x") == "rm"
        assert _ansi_c_text("\\562") == "r"
        assert _ansi_c_text("\\xc5\\xbf", raw=True) == "\u017f"
        assert _ansi_c_text("a\\0\\xc5", raw=True) == "a"
        assert _ansi_c_text("\\xff\\x41", raw=True) == "\udcffA"

    @pytest.mark.timing
    def test_escaped_bytes_are_read_in_linear_time(self) -> None:
        policy = ShellCommandPolicy(default="allow")
        _linear(lambda n: "cat $'" + "\\xc5\\xbf" * n + "'", policy.decide, 1500)


class TestStepThreeReadsBytesAsText:
    """Bytes are read as the text they decode to in every rule a string meets, nested
    ones included; bytes holding a NUL, or longer than any path, stay content."""

    @staticmethod
    def _tool(root: Path) -> Callable[..., Any]:
        policy = FilesystemPolicy(
            allowed_roots=[root],
            deny_patterns=["**/.ssh/**", ".env", ".netrc", "*.pem", "id_rsa", ".git"],
        )

        @Airlock(config=AirlockConfig(filesystem_policy=policy, sanitize_output=False))
        def read(path: Any = None, file: Any = None, files: Any = None, **extra: Any) -> str:
            return "read"

        return read

    @pytest.mark.parametrize(
        "make",
        [
            lambda root: {"files": {"x": b".ssh/id_rsa"}},
            lambda root: {"files": {"x": os.fsencode(root / ".ssh" / "k")}},
            lambda root: {"files": {"x": bytearray(b".ssh/id_rsa")}},
            lambda root: {"files": {"x": memoryview(b".ssh/id_rsa")}},
            lambda root: {"files": {"x": b"/etc/passwd"}},
            lambda root: {"path": b".netrc"},
            lambda root: {"path": b"id_rsa"},
            lambda root: {"path": b"x.pem"},
            lambda root: {"path": b".git"},
            lambda root: {"path": b"abslink"},
            lambda root: {"path": b"x\xff/.env"},
            lambda root: {"source": b"abslink"},
        ],
    )
    def test_the_bytes_are_read(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, make: Callable[[Path], Any]
    ) -> None:
        root = tmp_path.resolve()
        (root / ".env").write_text("k")
        (root / "abslink").symlink_to(root / ".env")
        monkeypatch.chdir(root)
        result = self._tool(root)(**make(root))
        assert isinstance(result, dict) and result["success"] is False, result

    @pytest.mark.parametrize(
        "kwargs",
        [
            {"file": b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR"},
            {"file": b"x" * 5000},
            {"files": {"x": b"hello"}},
            {"path": b"notes"},
        ],
    )
    def test_content_runs(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, kwargs: dict[str, Any]
    ) -> None:
        root = tmp_path.resolve()
        monkeypatch.chdir(root)
        assert self._tool(root)(**kwargs) == "read"

    def test_bytes_not_shaped_like_a_path_are_content_outside_the_root(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # An upload's bytes under ``file=`` (tests/test_argument_gates_0_10_24.py): the
        # allowed roots do not read them, every deny rule does.
        root = (tmp_path / "root").resolve()
        root.mkdir()
        elsewhere = (tmp_path / "elsewhere").resolve()
        elsewhere.mkdir()
        (elsewhere / ".env").write_text("k")
        (elsewhere / "abslink").symlink_to(elsewhere / ".env")
        monkeypatch.chdir(elsewhere)
        tool = self._tool(root)
        assert tool(file=b"hello world") == "read"
        assert tool(path=b"notes") == "read"
        assert tool(file=b"a,b\nc,d") == "read"
        shaped = (
            {"path": b"abslink"},
            {"path": b".env"},
            {"path": b"notes.txt"},
            # Shaped like a path, as 1.3.5 read path-named bytes: a line break inside
            # does not make them content.
            {"path": b"/tmp/x\ny"},
            {"file": b"../a\nb"},
            {"files": {"path": b"/etc/x\ty"}},
        )
        for refused in shaped:
            result = tool(**refused)
            assert isinstance(result, dict) and result["success"] is False, refused


class TestKwargsNamesAsTopLevelStrings:
    """A ``**kwargs`` name is read by the rule a top-level string gets, so it is a path by
    its shape; a name with an extension that rule does not list stays admitted, as the same
    string passed as a value is."""

    @staticmethod
    def _tool(root: Path, *, bind: bool = False) -> Callable[..., Any]:
        policy = FilesystemPolicy(
            allowed_roots=[root],
            deny_patterns=["**/.ssh/**", ".env", ".netrc", "*.pem"],
            bind_resolved_paths=bind,
        )

        @Airlock(config=AirlockConfig(filesystem_policy=policy, sanitize_output=False))
        def read(**extra: Any) -> Any:
            return sorted(extra)

        return read

    @pytest.mark.parametrize("name", [".env", ".ssh/id_rsa"])
    def test_a_path_shaped_name_is_read(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, name: str
    ) -> None:
        root = tmp_path.resolve()
        monkeypatch.chdir(root)
        result = self._tool(root)(**{name: 1})
        assert isinstance(result, dict) and result["success"] is False, result

    @pytest.mark.parametrize("name", ["note", "x.pem", ".netrc", "abslink", "max_tokens"])
    def test_a_name_the_top_level_rule_does_not_read_runs(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, name: str
    ) -> None:
        root = tmp_path.resolve()
        monkeypatch.chdir(root)
        assert self._tool(root)(**{name: 1}) == [name]

    def test_a_name_is_never_rebound(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        root = tmp_path.resolve()
        monkeypatch.chdir(root)
        assert self._tool(root, bind=True)(**{"notes.txt": 1}) == ["notes.txt"]


class TestPathsTooLongToResolve:
    """``realpath`` leaves a path whose absolute form passes ``PATH_MAX`` unresolved, so a
    symlink in it goes unread; a path a tool can still open that way (written shorter than
    the limit) is refused. One written longer opens nothing and is read as before."""

    @staticmethod
    def _long_link(root: Path) -> str:
        try:
            limit = os.pathconf("/", "PC_PATH_MAX")
        except (OSError, ValueError):
            limit = 1024
        (root / "away" / ".ssh").mkdir(parents=True)
        (root / "away" / ".ssh" / "id_rsa").write_text("k")
        budget = limit - len("/c/id_rsa") - 2
        parts: list[str] = []
        while len("/".join([*parts, "p" * 200])) <= budget:
            parts.append(f"{len(parts):03d}" + "x" * 197)
        rest = budget - len("/".join(parts)) - 1
        if rest > 0:
            parts.append("y" * min(rest, 200))
        directory = "/".join(parts)
        os.makedirs(directory)
        os.symlink(root / "away" / ".ssh", os.path.join(directory, "c"))
        value = directory + "/c/id_rsa"
        assert len(value) < limit <= len(str(root)) + 1 + len(value)
        return value

    def test_a_link_past_the_limit(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        root = tmp_path.resolve()
        monkeypatch.chdir(root)
        value = self._long_link(root)
        with open(value) as opened:  # the tool can open it
            assert opened.read() == "k"
        assert _refused(SafePathValidator(root_dir=root), value) is not None
        assert _refused(SafePathValidator(), value) is not None
        assert "id_rsa" not in str(_refused(SafePathValidator(root_dir=root), value))

    def test_a_path_written_past_the_limit_is_read_as_before(self) -> None:
        assert SafePathValidator()("x" + "y" * 5000) == Path("x" + "y" * 5000)


class TestRefusalTextHoldsNoLoneSurrogate:
    """A refusal never carries a lone surrogate, which pydantic and a UTF-8 writer raise
    on: a refusal 1.3.7 adds names neither the path nor the pattern, and one 1.3.5 made
    keeps its words with the path escaped."""

    @pytest.mark.parametrize(
        "value", [".\udcc5\udcbfsh/id_rsa", "a\udcff/../b", "\udcff/.ENV", "~/\udcff"]
    )
    def test_pydantic_reports_the_refusal(self, value: str) -> None:
        from pydantic import BaseModel, ValidationError

        from agent_airlock.safe_types import SafePath

        class Model(BaseModel):
            p: SafePath

        with pytest.raises(ValidationError) as caught:
            Model(p=value)
        text = str(caught.value)
        text.encode("utf-8")
        assert value not in text

    def test_a_strict_path_too(self) -> None:
        from pydantic import BaseModel, ValidationError

        from agent_airlock.safe_types import SafePathStrict

        class Model(BaseModel):
            p: SafePathStrict

        with pytest.raises(ValidationError) as caught:
            Model(p="x.\udce2\udc84\udcaaey")
        str(caught.value).encode("utf-8")

    def test_the_words_of_each_refusal(self) -> None:
        validator = SafePathValidator()
        added = _refused(validator, ".\udcc5\udcbfsh/id_rsa")
        assert str(added) == "Path names a location a deny pattern covers"
        assert added.pattern is not None
        assert str(_refused(validator, ".ssh/id_rsa")) == (
            "Path matches denied pattern '.ssh/*': .ssh/id_rsa"
        )
        assert str(_refused(validator, "a\udcff/../b")) == (
            "Path contains parent traversal: a\\udcff/../b"
        )

    def test_a_step_three_refusal_is_escaped(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        root = tmp_path.resolve()
        monkeypatch.chdir(root)
        policy = FilesystemPolicy(allowed_roots=[root], deny_patterns=["**/.ssh/**"])

        @Airlock(config=AirlockConfig(filesystem_policy=policy, sanitize_output=False))
        def read(path: str) -> str:
            return "read"

        result = read(path=".\udcc5\udcbfsh/id_rsa")
        assert isinstance(result, dict) and result["success"] is False
        json.dumps(result, ensure_ascii=False).encode("utf-8")


class TestStepThreeRefusalLeavesOutWhereThePathLeads:
    """A step-3 refusal keeps where the path resolved to in its log and metadata, and out
    of what ``to_dict()`` gives the model: a symlink's target would tell it the layout."""

    def test_the_resolved_path_is_not_returned(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        root = tmp_path.resolve()
        (root / ".env").write_text("k")
        (root / "link").symlink_to(root / ".env")
        monkeypatch.chdir(root)
        policy = FilesystemPolicy(allowed_roots=[root], deny_patterns=[".env"], allow_symlinks=True)

        @Airlock(config=AirlockConfig(filesystem_policy=policy, sanitize_output=False))
        def read(path: str) -> str:
            return "read"

        result = read(path="link")
        assert isinstance(result, dict) and result["success"] is False
        assert "resolved_path" not in result.get("metadata", {})
        assert str(root / ".env") not in json.dumps(result)

    def test_the_metadata_keeps_it(self) -> None:
        from agent_airlock.self_heal import handle_path_violation

        response = handle_path_violation(
            "t", "link", "denied_pattern", {"pattern": ".env", "resolved_path": "/srv/.env"}
        )
        assert response.metadata["resolved_path"] == "/srv/.env"
        assert "resolved_path" not in response.to_dict()["metadata"]


SQL = ReadOnlySQLGuard()


class TestStatementWords:
    """A condition that is a statement of its own is refused as the statement field refuses
    it: SQLite runs ``END`` and ``ANALYZE`` alone, DuckDB ``CHECKPOINT``, ``SET``, ``LOAD``,
    ``INSTALL`` and ``EXPORT DATABASE``. A column of such a name, in a comparison, an
    ordering, a row or a table name, is read as a name."""

    @pytest.mark.parametrize(
        "where",
        [
            "ROLLBACK",
            "rollback",
            "COMMIT",
            "BEGIN",
            "END",
            "ANALYZE",
            "SAVEPOINT a",
            "RELEASE a",
            "DETACH a",
            "ABORT",
            "REINDEX",
            "START TRANSACTION",
            "CHECKPOINT",
            "FORCE CHECKPOINT",
            "SET threads = 1",
            "EXPORT DATABASE 'd'",
            "LOAD json",
            "INSTALL json",
            "RESET threads",
            "PRAGMA version",
            "VACUUM",
            "SHUTDOWN",
        ],
    )
    @pytest.mark.parametrize("field", ["where", "having", "filter"])
    def test_a_condition_that_runs_alone_is_refused(self, field: str, where: str) -> None:
        decision = SQL.evaluate({field: where})
        assert not decision.allowed
        assert decision.verdict is ReadOnlySQLVerdict.DENY_WRITE_STATEMENT

    @pytest.mark.parametrize(
        "args",
        [
            {"where": "end_date > 1"},
            {"where": "end > 5"},
            {"where": "status = 'ROLLBACK'"},
            {"where": "release = 1"},
            {"where": "DETACH"},
            {"where": "reset"},
            {"having": "load"},
            {"order_by": "end"},
            {"order_by": "commit DESC"},
            {"orderBy": "analyze"},
            {"data": {"end": 5}},
            {"data": {"begin": 1}},
            {"data": {"commit": "abc"}},
            {"data": {"analyze": 1}},
            {"rows": [{"ROLLBACK": 1}]},
            {"table": "commit"},
            {"table": "analyze"},
            {"table": "end"},
            {"table": "end_date"},
            {"table": "x.END"},
            {"table": '"end"'},
            {"sql": "SELECT begin_at FROM t"},
        ],
    )
    def test_a_column_or_value_of_that_name_is_read(self, args: dict[str, Any]) -> None:
        assert SQL.evaluate(args).allowed


class TestKeysUnderSqlFields:
    """A mapping under a condition, an ordering or a name is read key by key: a server that
    builds ``WHERE`` or ``ORDER BY`` from one splices its keys in."""

    @pytest.mark.parametrize(
        "args",
        [
            {"where": {"1=1; DROP TABLE users; --": 1}},
            {"orderBy": {"(SELECT pg_read_file('/etc/passwd'))": "asc"}},
            {"filter": [{"a) OR (SELECT 1 FROM pg_sleep(5)": 1}]},
            {"table": {"t; DROP TABLE users": 1}},
        ],
    )
    def test_a_key_is_read_as_its_field(self, args: dict[str, Any]) -> None:
        assert not SQL.evaluate(args).allowed

    @pytest.mark.parametrize(
        "args",
        [
            {"where": {"status": "open"}},
            {"where": {"rollback": 1, "end": 5}},
            {"condition": {"analyze": "x"}},
            {"orderBy": {"created_at": "desc"}},
            {"table": {"users": 1}},
        ],
    )
    def test_a_plain_key_is_read(self, args: dict[str, Any]) -> None:
        assert SQL.evaluate(args).allowed


class TestNulInSqlText:
    @pytest.mark.parametrize(
        "args",
        [
            {"where": "a = 'x\x00'"},
            {"sql": "SELECT 1 /* \x00 */"},
            {"sql": "SELECT 'a\x00b'"},
            {"table": '"a\x00b"'},
            {"data": "it's\x00"},
            {"table": "t\x00"},
            {"data": {'"a\x00"': 1}},
            {"where": "a = 'x\ud800'"},
            {"rows": [{"k\udfff": 1}]},
        ],
    )
    def test_text_a_driver_cannot_send_is_refused(self, args: dict[str, Any]) -> None:
        decision = SQL.evaluate(args)
        assert decision.verdict is ReadOnlySQLVerdict.DENY_UNINSPECTABLE
        assert "\x00" not in decision.detail

    def test_unreadable_text_is_reported_before_another_verdict(self) -> None:
        decision = SQL.evaluate({"where": "a = 1 -- \x00"})
        assert decision.verdict is ReadOnlySQLVerdict.DENY_UNINSPECTABLE


class TestUnreadableInputComesFirst:
    """A guard reports input it cannot read before any other verdict, whatever field holds
    it, so shadow enforcement, which never waives that verdict, does not run the call."""

    @staticmethod
    def _run(guard: Any, args: dict[str, Any]) -> tuple[list[dict[str, Any]], Any]:
        ran: list[dict[str, Any]] = []
        policy = SecurityPolicy(
            allowed_tools=["*"], enforcement="shadow", guards=(GuardBinding(guard, id="g"),)
        )

        @Airlock(policy=policy, config=AirlockConfig(sanitize_output=False))
        def tool(**kwargs: Any) -> str:
            ran.append(kwargs)
            return "ran"

        return ran, tool(**args)

    @pytest.mark.parametrize(
        "args",
        [
            {"where": "ROLLBACK ["},
            {"where": "begin.x ["},
            {"where": "ROLLBACK", "sql": "SELECT 1 /*! DROP TABLE users"},
            {"where": "1; x ["},
            {"where": "a = 1 -- c", "table": "t\ud800"},
            {"z": {"where": "1; DROP TABLE t"}, "a": {"where": "x [", "k": 1}},
        ],
    )
    def test_a_shadowed_sql_call_with_unreadable_input_does_not_run(
        self, args: dict[str, Any]
    ) -> None:
        guard = ReadOnlySQLGuard()
        assert guard.evaluate(args).verdict is ReadOnlySQLVerdict.DENY_UNINSPECTABLE
        ran, result = self._run(guard, args)
        assert ran == []
        assert isinstance(result, dict) and result["success"] is False

    @pytest.mark.parametrize(
        "args",
        [
            {"a": "__import__", "b": b"\xff"},
            {"a": "import js", "b": b"\xff"},
            {"a": ["import js"], "b": {"c": b"\xfe"}},
        ],
    )
    def test_a_shadowed_bridge_call_with_unreadable_input_does_not_run(
        self, args: dict[str, Any]
    ) -> None:
        guard = CodeSandboxBridgeGuard()
        assert guard.evaluate(args).verdict.value == "deny_uninspectable"
        ran, result = self._run(guard, args)
        assert ran == []
        assert isinstance(result, dict) and result["success"] is False

    def test_a_readable_refusal_is_still_shadowed(self) -> None:
        """``[`` in a comment is read in every dialect: the comment verdict is recorded and
        the call runs, as shadow enforcement runs it."""
        ran, result = self._run(ReadOnlySQLGuard(), {"where": "1 -- c ["})
        assert ran and result == "ran"


class TestSqlReadingTime:
    @pytest.mark.timing
    @pytest.mark.parametrize(
        ("key", "make"),
        [
            ("sql", lambda n: "SELECT " + "a, " * (n // 3) + "a"),
            ("sql", lambda n: "PRAGMA x " * (n // 9)),
            ("where", lambda n: "a = 1 AND " * (n // 10) + "1"),
            ("sql", lambda n: "(WITH" * (n // 5)),
        ],
        ids=["select-list", "pragma", "and-chain", "with"],
    )
    def test_four_times_the_text_is_about_four_times_the_work(
        self, key: str, make: Callable[[int], str]
    ) -> None:
        _linear(make, lambda text: SQL.evaluate({key: text}), 10000)


class TestConditionsReadByTheirFieldsName:
    """A fragment is read for a statement it starts once a key on its path that the name
    rules read as a condition holds it, whatever words the other keys on the path contain,
    and never under orderings alone."""

    @pytest.mark.parametrize(
        "args",
        [
            {"where": {"recorder": "SET ROLE admin"}},
            {"where": {"border": "CHECKPOINT"}},
            {"filter": {"resort": "KILL 1"}},
            {"where": {"x_sort": "LOAD 'httpfs'"}},
            {"where": [{"orders": "ROLLBACK"}]},
            {"having": {"groupby_x": "SET ROLE admin"}},
            {"orders": {"where": "ROLLBACK"}},
            {"ordersFilter": "CHECKPOINT"},
            {"sortedWhere": "CHECKPOINT"},
            {"where": {"order_no": "CHECKPOINT"}},
            {"order_by": {"where": "ROLLBACK"}},
            {"sort": [{"filter": "CHECKPOINT"}]},
        ],
    )
    def test_a_condition_is_read_whatever_the_other_keys_say(self, args: dict[str, Any]) -> None:
        decision = SQL.evaluate(args)
        assert not decision.allowed
        assert decision.verdict is ReadOnlySQLVerdict.DENY_WRITE_STATEMENT

    @pytest.mark.parametrize(
        "args",
        [
            {"order_by": "end"},
            {"sort": "commit"},
            {"sortOrder": "end"},
            {"customOrderBy": "analyze"},
            {"groupBySql": "begin"},
            {"order_by": {"x": "end"}},
            {"sort": [{"end": "rollback"}]},
        ],
    )
    def test_an_ordering_names_columns(self, args: dict[str, Any]) -> None:
        assert SQL.evaluate(args).allowed


class TestStatementGrammarAfterTheWord:
    """What follows a statement word decides whether it names a column: an operator with its
    operand does, a continuation of that statement's own grammar does not. Each refused
    text runs, or parses as that statement, in SQLite, DuckDB, PostgreSQL 17 or MySQL 5.7."""

    @pytest.mark.parametrize(
        "where",
        [
            "COMMIT AND NO CHAIN",
            "ROLLBACK AND NO CHAIN",
            "END AND NO CHAIN",
            "ABORT AND CHAIN",
            "COMMIT AND CHAIN",
            "BEGIN NOT DEFERRABLE",
            "ANALYZE (VERBOSE)",
            "CLUSTER (VERBOSE)",
            "REINDEX (VERBOSE) INDEX i",
            "SET @a = 1",
            "SET @@session.transaction_read_only = 0",
            "SET @@session.sql_mode = ''",
            "SET isnull = 1",
            "START",
            "RESTART",
            "DEALLOCATE MATCH",
            "SAVEPOINT ASC",
            "SAVEPOINT DESC",
            "SAVEPOINT LIKE",
            "SAVEPOINT MATCH",
            "SAVEPOINT GLOB",
            "SAVEPOINT NULLS",
            "SAVEPOINT AT",
            "SAVEPOINT ISNULL",
            "PRAGMA like",
            "PRAGMA xor",
            "SUMMARIZE DESC t",
            "LISTEN regexp",
            "NOTIFY glob, 'x'",
            "FETCH -1 FROM c",
            "FETCH IN c",
            "ANALYZE between (x)",
            "LOCK match IN ACCESS SHARE MODE",
            "LOAD glob FROM c",
            "INSTALL div FROM c",
            "SET between TO s",
            "DETACH + 1",
            "DETACH ?",
            "KILL - 1",
            "KILL @a",
            "FROM at (1)",
        ],
    )
    def test_a_statement_that_continues_its_own_grammar_is_refused(self, where: str) -> None:
        decision = SQL.evaluate({"where": where})
        assert not decision.allowed
        assert decision.verdict is ReadOnlySQLVerdict.DENY_WRITE_STATEMENT

    @pytest.mark.parametrize(
        "where",
        [
            "source MEMBER OF ('[1]')",
            "source OPERATOR(pg_catalog.=) 'x'",
            "close MEMBER OF ('[1]')",
            "notify OPERATOR(pg_catalog.=) 'x'",
        ],
    )
    def test_member_of_and_operator_compare_a_column(self, where: str) -> None:
        assert SQL.evaluate({"where": where}).allowed

    @pytest.mark.parametrize(
        "where",
        [
            "analyze member",
            "abort MEMBER DESC",
            "analyze MEMBER BEGIN NOTNULL",
            "CLUSTER MEMBER name IN CLUSTER",
            "checkpoint operator",
            "savepoint OPERATOR x",
        ],
    )
    def test_member_and_operator_count_only_with_their_own_grammar(self, where: str) -> None:
        assert not SQL.evaluate({"where": where}).allowed

    @pytest.mark.parametrize(
        "where",
        [
            "commit AND x > 1",
            "commit AND NOT x",
            "end NOT LIKE 'x'",
            "begin NOT IN (1)",
            "commit IS NULL",
            "end ISNULL",
            "end IN (1, 2)",
            "close BETWEEN 1 AND 2",
            "end > 5",
            "begin.x = 1",
            "end::int > 1",
            "replace(a, 'b', 'c') = 'x'",
            "truncate(x, 2) > 1",
            "end SIMILAR TO 'a%'",
        ],
    )
    def test_a_column_in_a_comparison_is_read(self, where: str) -> None:
        assert SQL.evaluate({"where": where}).allowed


class TestConditionTextErrsWide:
    """A condition is SQL: a statement word alone, or plain words that start with one, are
    refused though a boolean column or a sentence may be meant (the guard's documented
    scope)."""

    @pytest.mark.parametrize(
        "args",
        [
            {"where": "end"},
            {"where": "begin"},
            {"where": "analyze"},
            {"filter": "Install guide"},
            {"where": "Reset password requests"},
            {"condition": "Start date this week"},
        ],
    )
    def test_a_statement_word_that_leads_a_condition_is_refused(self, args: dict[str, Any]) -> None:
        assert not SQL.evaluate(args).allowed

    def test_a_key_under_a_condition_is_no_statement_of_its_own(self) -> None:
        assert SQL.evaluate({"where": {"ROLLBACK": 1}}).allowed


class _NoText:
    """A key whose text cannot be read."""

    def __hash__(self) -> int:
        return 1

    def __eq__(self, other: object) -> bool:
        return self is other

    def __str__(self) -> str:
        raise RuntimeError("no text")


class _NoTextStr(str):
    def __str__(self) -> str:
        raise RuntimeError("no text")


class _OtherText(str):
    """A str whose ``str()`` is not the text it holds."""

    def __str__(self) -> str:
        return "1"


class _NoItems(Mapping[str, Any]):
    def __getitem__(self, key: str) -> Any:
        raise RuntimeError("no item")

    def __iter__(self) -> Iterator[str]:
        return iter(["where"])

    def __len__(self) -> int:
        return 1


class TestInputThatRaisesIsRefused:
    """A guard never raises: input whose text or items raise when read, or whose ``str()``
    says other than the text it holds, is refused as unreadable."""

    @pytest.mark.parametrize(
        "args",
        [
            {"data": {_NoText(): 1}},
            {"where": {_NoText(): 1}},
            {"rows": [{_NoTextStr("k"): 1}]},
            {"where": _NoTextStr("x")},
            {"where": _NoItems()},
            {"where": {"a": _NoItems()}},
            {"where": _OtherText("1; DROP TABLE t")},
            {"sql": _OtherText("DELETE FROM t")},
        ],
        ids=["row-key", "condition-key", "str-key", "str", "mapping", "nested", "other", "sql"],
    )
    def test_the_sql_guard_refuses_it(self, args: dict[str, Any]) -> None:
        decision = SQL.evaluate(args)
        assert decision.verdict is ReadOnlySQLVerdict.DENY_UNINSPECTABLE

    def test_an_argument_name_without_text_is_refused(self) -> None:
        decision = SQL.evaluate({_NoText(): "x"})  # type: ignore[dict-item]
        assert decision.verdict is ReadOnlySQLVerdict.DENY_UNINSPECTABLE


class TestConditionReadingTime:
    @pytest.mark.timing
    @pytest.mark.parametrize(
        ("make", "check"),
        [
            (lambda n: "k" * n, lambda text: SQL.evaluate({"where": {text: "end > 1"}})),
            (
                lambda n: " ".join(f"k{i}" for i in range(n // 6)),
                lambda text: SQL.evaluate({"where": dict.fromkeys(text.split(), "end > 1")}),
            ),
            (
                lambda n: "end > 1 AND " * (n // 12) + "1",
                lambda text: SQL.evaluate({"ordersFilter": text}),
            ),
        ],
        ids=["long-key", "many-keys", "long-condition"],
    )
    def test_four_times_the_input_is_about_four_times_the_work(
        self, make: Callable[[int], str], check: Callable[[str], object]
    ) -> None:
        _linear(make, check, 10000)


BRIDGE = CodeSandboxBridgeGuard()


class TestLoaderPlaces:
    """A loader that hands back what it loads, named where its value is kept: a statement
    of its own (Pyodide hands the last one's value to JavaScript), an operand, a
    decorator, an annotation."""

    @pytest.mark.parametrize(
        "args",
        [
            {"code": "__import__"},
            {"code": "__import__ ,"},
            {"code": "x = 1; __import__"},
            {"code": "import builtins\nbuiltins.__import__"},
            {"source": "_gcd_import"},
            {"code": b"__import__"},
            {"code": "_find_and_load"},
            {"code": "import importlib\nimportlib.import_module"},
            {"code": "import pkgutil\npkgutil.resolve_name"},
            {"code": "print(not __import__)"},
            {"code": "-__import__"},
            {"code": "x << __import__"},
            {"code": "x == __import__ + y"},
            {"code": "raise __import__"},
            {"code": "yield from __import__"},
            {"code": "@__import__\ndef f(): pass"},
            {"code": "x: __import__ = 1"},
            {"code": "import importlib._bootstrap\nx: importlib._bootstrap._gcd_import = 1"},
            {"code": "def f() -> __import__: pass"},
            {"code": "match __import__:\n    case f: f('js')"},
            {"code": "match builtins.__import__:  # c\n    case f: f('js')"},
            {"code": "x = f\"{(g := __import__)}\"\ng('js')"},
            {"code": "x = f'{(g := __import__)!r:>4}'"},
            {"code": "x = rf'{(g := builtins.__import__)}'"},
            {"code": "x = f'{f\"{(g := __import__)}\"}'"},
            {"code": "x = t'{(g := __import__)}'"},
            {"code": "x = f'''{(g := __import__)}'''"},
            {"code": "f = object.__getattribute__(builtins, '__import__')"},
            {"code": "f = sys.modules['builtins'].__import__"},
            {"code": "f = globals()['__builtins__'].__import__"},
            {"code": "f = vars()['__builtins__'].__import__"},
        ],
    )
    def test_the_loader_kept_as_a_value_is_refused(self, args: dict[str, Any]) -> None:
        assert not BRIDGE.evaluate(args).allowed

    @pytest.mark.parametrize(
        "code",
        [
            "__import__('json')",
            "x = __import__('json')",
            "import builtins\nbuiltins.__import__('json')",
            "import importlib\nimportlib.import_module('json')",
            "__import__ = None",
            "def f(__import__): pass",
            "x: int\n__import__ = 1",
            "if x: __import__ = 1",
            "class C: __import__ = 1",
            "try: __import__ = 1\nexcept Exception: pass",
            "import sys\nsys.modules",
            "for k in range(3): print(k == 2)",
            "match command:\n    case 'go': pass",
            "match = re.match(p, s)",
            "match(x)",
            "x = f'{name} {a!r} {b:>10} {{__import__}}'",
            "x = f'{__import__}'",
            "x = f'{__name__=}'",
            "d = {'a': 1}['a'].bit_length()",
            "print(sys.modules['os'].path)",
            "x = (a)[0].real",
        ],
    )
    def test_a_call_or_an_assignment_is_read_as_before(self, code: str) -> None:
        assert BRIDGE.evaluate({"code": code}).allowed


_CHAIN_ATOMS = [
    "'",
    '"',
    "`",
    "#",
    "\n",
    "\r",
    " ",
    "\t",
    "\x0b",
    "+",
    "(",
    ")",
    "r",
    "f",
    "b",
    "R",
    "u",
    "a",
    "\\",
    "/",
    "'a'",
    '"js"',
    "'''",
    "__import__",
    "modules",
    "sys.modules",
    "[",
    ".",
    "import_module",
    "(sys.modules,",
    "pyodide_js",
    "'js.a'",
    "run_module",
]


class TestLinearReadingsMatchTheRegex:
    """The linear readers give what the regular expressions they replace give, so no
    verdict changes; the expressions stay as their specification."""

    @staticmethod
    def _texts(seed: int, count: int) -> list[str]:
        rng = random.Random(seed)
        return [
            "".join(rng.choice(_CHAIN_ATOMS) for _ in range(rng.randint(0, 14)))
            for _ in range(count)
        ]

    def test_literal_chains(self) -> None:
        from agent_airlock.mcp_spec import code_sandbox_bridge_guard as bridge

        def join(chain: str) -> str:
            return "<" + chain + ">"

        for text in self._texts(7, 4000):
            expected = bridge._LITERAL_CHAIN.sub(lambda match: join(match.group()), text)
            assert bridge._chains_joined(text, join) == expected, repr(text)

    def test_from_import_lists(self) -> None:
        from agent_airlock.mcp_spec import code_sandbox_bridge_guard as bridge

        atoms = [
            "from importlib import",
            "from pkgutil import",
            "from  importlib\n import",
            "import_module",
            "resolve_name",
            " as x",
            "(",
            ")",
            "\n",
            "\r",
            ";",
            ", ",
            " ",
            "\t",
            "a",
            "_",
        ]
        rng = random.Random(9)
        for _ in range(8000):
            text = "".join(rng.choice(atoms) for _ in range(rng.randint(0, 12)))
            expected = bridge._FROM_IMPORTLIB.search(text) is not None
            assert bridge._IMPORTS_IMPORT_MODULE.search(text) is expected, repr(text)
            expected = bridge._FROM_PKGUTIL.search(text) is not None
            assert bridge._IMPORTS_RESOLVE_NAME.search(text) is expected, repr(text)

    def test_lenient_loader_tokens(self) -> None:
        from agent_airlock.mcp_spec import code_sandbox_bridge_guard as bridge

        for text in self._texts(8, 4000):
            expected = [
                (token.lastgroup, token.group())
                for token in bridge._PY_LOADER_LENIENT.finditer(text)
            ]
            assert list(bridge._lenient_tokens(text)) == expected, repr(text)


class TestBridgeReadingTime:
    @pytest.mark.timing
    @pytest.mark.parametrize(
        "unit",
        [
            "'a' #",
            "x = 'a' # c '",
            "def '#lambda {",
            "'a'\n#",
            "'a' + #",
            "f'a' #",
            "__import__ #",
            "modules #",
            "modules. x #",
            "import_module #",
            "from importlib import (",
            "from importlib import a, ",
            "from pkgutil import (",
            "match __import__ ",
            "f'{(a)}' ",
            "x[0].y ",
        ],
    )
    def test_four_times_the_text_is_about_four_times_the_work(self, unit: str) -> None:
        _linear(
            lambda n: unit * (n // len(unit)),
            lambda text: BRIDGE.evaluate({"code": text}),
            4000,
        )

    @pytest.mark.timing
    @pytest.mark.parametrize(
        ("unit", "tail"),
        [
            ("from importlib import a, ", "\nimport_module"),
            ("from importlib import (", "\n__import__('json')"),
            ("from pkgutil import (", "\n__import__('json')"),
            ("from pkgutil import a, ", "\nresolve_name"),
        ],
    )
    def test_a_long_from_import_line_is_read_in_linear_time(self, unit: str, tail: str) -> None:
        _linear(
            lambda n: unit * (n // len(unit)) + tail,
            lambda text: BRIDGE.evaluate({"code": text}),
            8000,
        )


class TestTemplateLiteralsReadToTheirEnd:
    """A template literal is read as PEP 701 reads it: a field's code may hold a string in
    the literal's own quote, so a later field is still read."""

    @pytest.mark.parametrize(
        "code",
        [
            'x = f"{d["k"]}{(g := __import__)}"',
            "x = f'{d['k']}{(g := __import__)}'",
            'x = f"{d["k"]:{(g := __import__)}}"',
            'x = f"{d["}"]}{(g := __import__)}"',
            'x = f"{f"{d["k"]}"}{(g := __import__)}"',
        ],
    )
    def test_a_later_field_is_read(self, code: str) -> None:
        assert not BRIDGE.evaluate({"code": code}).allowed

    @pytest.mark.parametrize(
        "code",
        ["x = f'{__import__}'", "x = f'{__import__:>10}'", "x = f'{__import__=}'"],
    )
    def test_an_f_string_field_that_formats_the_name_passes(self, code: str) -> None:
        assert BRIDGE.evaluate({"code": code}).allowed


class TestLoaderPlacesThatKeepTheValue:
    """A parameter's annotation, a dict key, a slice bound and a t-string's field keep
    the loader as a value, as a default or a dict value does."""

    @pytest.mark.parametrize(
        "code",
        [
            "def h(a: __import__): pass",
            "def h(*a: __import__): pass",
            "def h(*, a: __import__): pass",
            "def h(**a: __import__): pass",
            "def h(\n    a: __import__,\n): pass",
            "def h(a: __import__ = None): pass",
            "async def h(a: __import__): pass",
            "x = {__import__: 0}",
            "x = {__import__: 0 for _ in y}",
            "f({__import__: 1})",
            "x = {\n    __import__: 0,\n}",
            "x = S()[__import__:]",
            "x = S()[__import__ : 2]",
            "t'{__import__}'.values[0]('js')",
            "x = t'{__import__!r}'",
            "x = t'{__import__:>10}'",
            "x = t'{__import__=}'",
            "x = t'{builtins.__import__}'",
        ],
    )
    def test_the_loader_there_is_refused(self, code: str) -> None:
        assert not BRIDGE.evaluate({"code": code}).allowed

    @pytest.mark.parametrize(
        "code",
        [
            "x = [lambda __import__: 0]",
            "x = {1: lambda __import__: 0}",
            "if __import__:\n    pass",
            "x = (__import__ := 1)",
            "def h(__import__: int): pass",
            "__import__: int = 1",
            "x = {k: v for k, v in d.items()}",
        ],
    )
    def test_a_name_that_is_not_handed_on_passes(self, code: str) -> None:
        assert BRIDGE.evaluate({"code": code}).allowed


class TestLoaderNamedByALiteral:
    """A by-name call is read whatever its other arguments hold, a string prefix included,
    and so is the literal text ``eval``, ``exec`` or ``compile`` runs, pieces joined."""

    @pytest.mark.parametrize(
        "code",
        [
            "import builtins\nx = getattr(builtins, r'__import__')",
            "import builtins\nx = getattr(builtins, u'__import__')",
            "import builtins\nx = getattr(builtins, f'__import__')",
            "import builtins\nx = getattr(\n    builtins, '__import__')",
            "x = getattr(__import__('builtins'), '__import__')",
            "import sys\nx = object.__getattribute__(sys.modules.get('builtins'), '__import__')",
            "import builtins\nx = dict.get(vars(builtins), '__import__')",
            "import operator, builtins\nm = operator.methodcaller('__import__', n)(builtins)",
            "import operator, builtins\nx = operator.getitem(vars(builtins), '__import__')",
            "import builtins\nx = vars(builtins)[r'__import__']",
            "f = eval('__imp' 'ort__')",
            "f = eval('__import__')",
            "exec('f = __imp' + 'ort__')",
            "import builtins\nf = builtins.eval('__import__')",
            "c = compile('__import__', '<s>', 'eval')",
            "exec(r'''\nf = __import__\n''')",
        ],
    )
    def test_the_route_is_refused(self, code: str) -> None:
        assert not BRIDGE.evaluate({"code": code}).allowed

    @pytest.mark.parametrize(
        "code",
        [
            "import re\nx = re.compile(r'__path__ = __import__')",
            "x = eval('1 + 1')",
            "x = getattr(obj, 'name', None)",
            "x = d.get('__import__x')",
            "names = ['__import__']",
        ],
    )
    def test_other_literals_pass(self, code: str) -> None:
        assert BRIDGE.evaluate({"code": code}).allowed


class TestBridgeHonestScope:
    """What the module docstring's Honest scope leaves out by design: a module under
    another name or held in a variable, a star import, and a name or string the program
    computes. Each passes; a change that closes one moves it to a refused list."""

    @pytest.mark.parametrize(
        "code",
        [
            "import importlib as il\ng = il.import_module\nm = g(name)",
            "import importlib\nil = importlib\ng = il.import_module\nm = g(name)",
            "from importlib import *\ng = import_module\nm = g(name)",
            "f = eval(''.join(map(chr, [95, 95, 105, 109, 112, 111, 114, 116, 95, 95])))",
            "src = 'f = __imp'\nexec(src + 'ort__')",
            "x = [v for k, v in vars(builtins).items() if k.endswith('mport__')][0]",
        ],
    )
    def test_admitted_by_design(self, code: str) -> None:
        assert BRIDGE.evaluate({"code": code}).allowed


class TestRequireHandedOnAfterMoreWords:
    """``require`` after ``await``, ``yield`` or ``throw``, or returned by ``valueOf``, is
    handed on as after ``return``."""

    @pytest.mark.parametrize(
        "code",
        [
            "const r = require.valueOf(); r('os')",
            "(async () => { const r = await require; r('os') })()",
            "function* g() { yield require }",
            "function f() { throw require }",
        ],
    )
    def test_refused(self, code: str) -> None:
        assert not BRIDGE.evaluate({"code": code}).allowed


class _LyingStr(str):
    """A str whose ``str()`` is harmless text while it holds other text."""

    def __str__(self) -> str:
        return "print(1)"


class TestBridgeInputThatCannotBeRead:
    """The bridge guard reads what cannot be read first, as the SQL guard does: an unpaired
    surrogate, text whose ``str()`` raises or differs from what it holds, and a key or
    mapping that raises are refused as unreadable, never raised or read past."""

    @pytest.mark.parametrize(
        "args",
        [
            {"code": "print(1)\ud800"},
            {"a": "Deno.run()", "b": "x\udfff"},
            {"code": _LyingStr("from js import Deno")},
            {"code": _NoTextStr("x")},
            {"data": {_NoText(): 1}},
            {"rows": [{_NoText(): "x"}]},
            {"code": _NoItems()},
        ],
        ids=["surrogate", "surrogate-beside-a-bridge", "lying", "raising", "key", "row", "items"],
    )
    def test_refused_as_unreadable(self, args: dict[str, Any]) -> None:
        decision = BRIDGE.evaluate(args)
        assert decision.verdict.value == "deny_uninspectable"
        assert decision.field is None or "\ud800" not in decision.field

    def test_a_field_named_with_a_surrogate_is_reported_escaped(self) -> None:
        decision = BRIDGE.evaluate(json.loads('{"code\\udfff": "x"}'))
        assert decision.verdict.value == "deny_uninspectable"
        assert decision.field is not None and "\udfff" not in decision.field

    def test_a_shadowed_call_with_a_surrogate_does_not_run(self) -> None:
        guard = CodeSandboxBridgeGuard()
        ran, result = TestUnreadableInputComesFirst._run(
            guard, {"a": "from js import fetch", "b": "x\ud800"}
        )
        assert ran == []
        assert isinstance(result, dict) and result["success"] is False


class TestWideReadingTime:
    @pytest.mark.timing
    @pytest.mark.parametrize(
        "unit",
        [
            'f"{d["k"]}',
            'f"{',
            "f'{f\"{",
            "f'{x:{",
            "t'{",
            "rf'\\{",
            "f'\\N{",
            "f'''{x # '\n}",
            "def h(a: int, ",
            "def h(\n a: x,",
            "{__import__x: 0, ",
            "[lambda x",
            "s[x:",
            "getattr(",
            "getattr(x, ",
            "getattr(\n",
            "d.get(",
            "methodcaller(",
            "eval('",
            "eval(",
            "eval('eval(\\'",
            "builtins.eval(",
        ],
    )
    def test_four_times_the_text_is_about_four_times_the_work(self, unit: str) -> None:
        _linear(
            lambda n: unit * (n // len(unit)),
            lambda text: BRIDGE.evaluate({"code": text}),
            4000,
        )

    @pytest.mark.timing
    @pytest.mark.parametrize(
        "make",
        [
            lambda n: "__import__('json')\nx = f'{x_" + " " * n + "y}'",
            lambda n: "__import__('json')\nx = t'{x_" + " " * n + "y}'",
            lambda n: "eval('" + "_ " * (n // 2) + "')",
            lambda n: 'x = f"' + '{d["k"]}' * (n // 8) + '"',
        ],
        ids=["f-field", "t-field", "eval-text", "many-fields"],
    )
    def test_a_long_literal_is_read_in_linear_time(self, make: Callable[[int], str]) -> None:
        _linear(make, lambda text: BRIDGE.evaluate({"code": text}), 4000)


# ----------------------------------------------------------- step 3 and path readers


class _RaisingBytes(bytes):
    def __bytes__(self) -> bytes:
        raise TypeError("no bytes here")


class _NonBytes(bytes):
    def __bytes__(self) -> Any:
        return "text"


class _ShortBytes(bytes):
    """Says it holds ``notes`` whatever it holds."""

    def __bytes__(self) -> bytes:
        return b"notes"


class _ShortByteArray(bytearray):
    def __bytes__(self) -> bytes:
        return b"notes"


def _step_three_tool(root: Path, **policy: Any) -> tuple[Callable[..., Any], list[dict[str, Any]]]:
    told: list[dict[str, Any]] = []
    filesystem = FilesystemPolicy(
        allowed_roots=[root], deny_patterns=["*.env", "**/.ssh/**", ".env"], **policy
    )
    config = AirlockConfig(
        filesystem_policy=filesystem,
        sanitize_output=False,
        on_blocked=lambda name, why, info: told.append({"why": why, **info}),
    )

    @Airlock(config=config)
    def tool(path: Any = None, data: Any = None, files: Any = None, **extra: Any) -> str:
        return "ran"

    return tool, told


class TestStepThreeReadsBytesFromTheirStorage:
    """Step 3 reads bytes from their own storage (``bytes.__bytes__``, bytearray's own
    copy), never through a method a subclass overrides, and also as ``bytes()`` gives them;
    a value whose reading fails is refused as one it cannot read, under any key."""

    @pytest.mark.parametrize("kind", [_RaisingBytes, _NonBytes])
    @pytest.mark.parametrize("key", ["path", "data"])
    def test_bytes_that_cannot_be_read_are_refused(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, kind: type[bytes], key: str
    ) -> None:
        root = tmp_path.resolve()
        monkeypatch.chdir(root)
        tool, _ = _step_three_tool(root)
        result = tool(**{key: kind(b".env")})
        assert isinstance(result, dict) and result["success"] is False, result
        assert result["metadata"]["violation_type"] == "uninspectable_argument"

    def test_a_released_view_under_a_path_name_is_refused(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        root = tmp_path.resolve()
        monkeypatch.chdir(root)
        tool, _ = _step_three_tool(root)
        view = memoryview(b"/etc/passwd")
        view.release()
        result = tool(path=view)
        assert isinstance(result, dict) and result["success"] is False, result
        released = memoryview(b"x")
        released.release()
        assert tool(data=released) == "ran"  # content, as in 1.3.5

    @pytest.mark.parametrize("kind", [_ShortBytes, _ShortByteArray])
    def test_what_the_storage_holds_is_read(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, kind: type[Any]
    ) -> None:
        root = tmp_path.resolve()
        (root / ".env").write_text("k")
        monkeypatch.chdir(root)
        tool, _ = _step_three_tool(root)
        value = kind(b".env")
        if isinstance(value, bytes):
            with open(value, "rb") as opened:  # the tool opens what the storage holds
                assert opened.read() == b"k"
        result = tool(path=value)
        assert isinstance(result, dict) and result["success"] is False, result


class TestBytesUnderOtherKeysAreContent:
    """Bytes under a key that names no path are content, as in 1.3.5: an upload's bytes
    are not read as a path, nested ones by the key they sit under as a string's are."""

    @pytest.mark.parametrize(
        "value",
        [
            b"/* reset */",
            b"1/2 cup sugar",
            b"2026/12/20,2026/12/21\n",
            b'<a href="../index.html">home</a>',
            b"PRIVATE-TOKEN-abc123.env",
            b"c8TMtyUM7xt58KptSRBWL40NrMW6GX/Vvx6DohtCaDRD+/x.env",
            bytearray(b"../../.env"),
        ],
    )
    def test_an_upload_runs(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, value: bytes
    ) -> None:
        root = (tmp_path / "root").resolve()
        root.mkdir()
        monkeypatch.chdir(tmp_path)
        tool, _ = _step_three_tool(root)
        assert tool(data=value) == "ran"
        assert tool(data=[value]) == "ran"
        assert tool(data={"body": value}) == "ran"

    def test_bytes_under_a_path_name_are_still_read(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        root = (tmp_path / "root").resolve()
        root.mkdir()
        monkeypatch.chdir(tmp_path)
        tool, _ = _step_three_tool(root)
        assert tool(data=b"/etc/passwd") == "ran"
        assert tool(data=b"file:///etc/passwd") == "ran"
        for refused in (
            {"path": b".env"},
            {"files": [b"/etc/passwd"]},
            {"data": {"path": b"/x"}},
            {"path": b"file:///etc/passwd"},
            {"files": {"body": bytearray(b"file:///etc/passwd")}},
        ):
            result = tool(**refused)
            assert isinstance(result, dict) and result["success"] is False, refused


class TestBytesRefusalNamesTheArgument:
    """A step-3 refusal of a path read from bytes names the argument and the kind of
    problem, never the bytes: host code made them, and they may hold content."""

    def test_the_bytes_are_not_echoed(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        root = tmp_path.resolve()
        monkeypatch.chdir(root)
        tool, told = _step_three_tool(root)
        for kwargs in (
            {"path": b"PRIVATE-TOKEN-abc123.env"},
            {"files": {"x": b"/srv/PRIVATE-TOKEN-abc123.txt"}},
        ):
            result = tool(**kwargs)
            assert isinstance(result, dict) and result["success"] is False, kwargs
            shown = json.dumps({key: result.get(key) for key in ("error", "fix_hints", "metadata")})
            assert "PRIVATE-TOKEN" not in shown, shown
            assert "PRIVATE-TOKEN" not in json.dumps(told, default=str)
            argument = "path" if "path" in kwargs else "files"
            assert argument in result["error"]

    def test_a_string_path_keeps_its_wording(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # Honest scope, held for the next release: a refused str path is named in `error`.
        root = tmp_path.resolve()
        monkeypatch.chdir(root)
        tool, _ = _step_three_tool(root)
        result = tool(path="PRIVATE-TOKEN-abc123.env")
        assert "PRIVATE-TOKEN-abc123.env" in result["error"]


class _ReadsAsNote(str):
    def __str__(self) -> str:
        return "note"


def _benign_text(benign: str) -> type[str]:
    """A str subclass whose ``str`` methods all read ``benign`` instead of its own text."""
    namespace: dict[str, Any] = {}
    for name in ("__getitem__", "__len__", "__iter__", "__str__", "startswith", "endswith"):
        original = getattr(str, name)
        namespace[name] = lambda self, *a, _o=original, **k: _o(benign, *a, **k)
    return type("BenignText", (str,), namespace)


class TestStepThreeReadsStrByItsOwnText:
    """Step 3 reads a string value and a ``**kwargs`` name by their own text
    (``str.__str__``), whatever a str subclass's methods say."""

    def test_a_value_whose_methods_say_otherwise(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        root = tmp_path.resolve()
        (root / ".env").write_text("k")
        monkeypatch.chdir(root)
        policy = FilesystemPolicy(allowed_roots=[root / "data"], deny_patterns=["*.env"])

        @Airlock(config=AirlockConfig(filesystem_policy=policy, sanitize_output=False))
        def read(path: str) -> str:
            return "ran"

        value = _benign_text(str(root / "data" / "ok.txt"))(str(root / ".env"))
        result = read(path=value)
        assert isinstance(result, dict) and result["success"] is False, result

    def test_a_name_whose_str_says_otherwise(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        root = tmp_path.resolve()
        monkeypatch.chdir(root)
        tool, _ = _step_three_tool(root)
        result = tool(**{_ReadsAsNote(str(root / ".env")): 1})
        assert isinstance(result, dict) and result["success"] is False, result


class TestStepThreeHonestScope:
    """What step 3 still admits, as its docstring says."""

    def test_a_key_is_classed_by_what_its_str_says(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # The argument walk names a mapping key by str(): bytes under a key whose own text
        # is "path" but whose __str__ says "note" are content.
        root = tmp_path.resolve()
        monkeypatch.chdir(root)
        tool, _ = _step_three_tool(root)
        assert tool(data={_ReadsAsNote("path"): b"/etc/passwd"}) == "ran"

    def test_a_user_string_is_read_as_str_gives_it(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from collections import UserString

        class Shown(UserString):
            def __str__(self) -> str:
                return "notes"

        root = tmp_path.resolve()
        monkeypatch.chdir(root)
        tool, _ = _step_three_tool(root)
        assert tool(path=Shown(".env")) == "ran"

    def test_a_container_that_hides_its_items(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # Held for the next release (a shared argument-walk change).
        class Hidden(list[Any]):
            def __iter__(self) -> Iterator[Any]:
                return iter(())

        class HiddenMap(dict[str, Any]):
            def items(self) -> Any:
                return iter(())

            def values(self) -> Any:
                return iter(())

        root = tmp_path.resolve()
        monkeypatch.chdir(root)
        tool, _ = _step_three_tool(root)
        assert tool(files=Hidden(["/etc/passwd"])) == "ran"
        assert tool(files=HiddenMap(x="/etc/passwd")) == "ran"


class TestKernelPrefixesInEveryPathReader:
    """macOS's ``/.nofollow/`` and ``/.resolve/<N>/`` prefixes open the path after them;
    every path reader reads that path, any number of prefixes, any separator run, any
    number as ``N``, before the alias table and the volfs check."""

    @pytest.mark.parametrize(
        "value",
        [
            "/.nofollow/private/etc/passwd",
            "/.resolve/1/etc/passwd",
            "/.resolve/99/private/etc/passwd",
            "//.nofollow//.resolve/0/System/Volumes/Data/private/etc/passwd",
            "/.NOFOLLOW/./.nofollow/etc/passwd",
        ],
    )
    def test_the_path_after_them_is_read(self, value: str) -> None:
        policy = FilesystemPolicy(deny_patterns=["/etc/*"], allow_symlinks=True)
        with pytest.raises(PathValidationError) as caught:
            validate_path(value, policy)
        assert caught.value.violation_type == "denied_pattern"
        assert _refused(SafePathValidator(deny_patterns=["/etc/*"]), value) is not None
        shell = ShellCommandPolicy(default="allow", read_deny=("/etc/*",))
        assert shell.decide(f"cat {value}").verdict == "deny"

    @pytest.mark.parametrize(
        "value", ["/.nofollow/.vol/1/2", "/.resolve/1/.vol/1/2", "/.nofollow/./.vol/1/2"]
    )
    def test_a_path_by_inode_behind_them(self, value: str) -> None:
        assert _refused(SafePathValidator(), value).pattern is not None
        with pytest.raises(PathValidationError):
            validate_path(value, FilesystemPolicy(deny_patterns=["*.pem"]))
        assert ShellCommandPolicy(default="allow").decide(f"cat {value}").verdict == "deny"

    @pytest.mark.parametrize("command", ["cat /.n*/.vol/1/2", "cat /.res*/1/.vol/1/2"])
    def test_a_globbed_prefix_before_the_volume(self, command: str) -> None:
        assert ShellCommandPolicy(default="allow").decide(command).verdict == "deny"

    def test_a_globbed_prefix_before_an_ordinary_path(self) -> None:
        # Honest scope: a globbed prefix before a denied path is not read, as a globbed
        # alias is not (`cat /p*/etc/passwd`).
        policy = ShellCommandPolicy(default="allow", read_deny=("/etc/*",))
        assert policy.decide("cat /.n*/private/etc/passwd").verdict == "allow"

    def test_a_name_that_only_starts_alike_is_not_read_so(self) -> None:
        policy = FilesystemPolicy(deny_patterns=["/etc/*"], allow_symlinks=True)
        for value in ("/.nofollowx/etc/passwd", "/srv/.nofollow/etc/x"):
            assert validate_path(value, policy) is not None
        # (1.3.8) macOS answers `/.resolve/x` with EINVAL, which no longer reads as a missing
        # name: the path is refused as unresolved, never as `/etc/passwd`
        try:
            validate_path("/.resolve/x/etc/passwd", policy)
        except PathValidationError as error:
            assert error.violation_type == "resolution_failed"


class TestValidatePathPastTheResolutionLimit:
    """``validate_path`` refuses a path ``realpath`` leaves unresolved past ``PATH_MAX``,
    as ``SafePath`` does, ``allow_symlinks`` or not."""

    def test_a_link_past_the_limit(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        root = tmp_path.resolve()
        monkeypatch.chdir(root)
        value = TestPathsTooLongToResolve._long_link(root)
        for allow in (True, False):
            # A depth limit past the path's own depth, so the resolution check is the one
            # that refuses: with Linux's PATH_MAX of 4096 the path holds more components
            # than the default limit of 20, which refuses it first (asserted below).
            policy = FilesystemPolicy(
                allowed_roots=[root],
                deny_patterns=["**/.ssh/**"],
                allow_symlinks=allow,
                max_path_depth=10_000,
            )
            with pytest.raises(PathValidationError) as caught:
                validate_path(value, policy)
            assert caught.value.violation_type == "resolution_failed"
            assert "id_rsa" not in json.dumps(caught.value.details)
            default_depth = FilesystemPolicy(
                allowed_roots=[root], deny_patterns=["**/.ssh/**"], allow_symlinks=allow
            )
            with pytest.raises(PathValidationError) as caught:
                validate_path(value, default_depth)
            assert caught.value.violation_type in {"resolution_failed", "max_depth_exceeded"}


class TestKernelPrefixReadingTime:
    @pytest.mark.timing
    @pytest.mark.parametrize("unit", ["/.nofollow", "/.resolve/1", "//./.nofollow", "/.resolve/"])
    def test_four_times_the_prefixes_is_about_four_times_the_work(self, unit: str) -> None:
        from agent_airlock.filesystem import _unaliased

        _linear(lambda n: unit * (n // len(unit)) + "x/etc/passwd", _unaliased, 20000)

    @pytest.mark.timing
    @pytest.mark.parametrize(
        "make",
        [
            lambda n: "cat " + "/.n*" * n + "/.vol/1/2",
            lambda n: "cat " + "/.res*/1" * n + "/.vol/1/2",
            lambda n: "cat " + "/.nofollow" * n + "/etc/passwd",
        ],
    )
    def test_the_shell_reads_them_in_linear_time(self, make: Callable[[int], str]) -> None:
        shell = ShellCommandPolicy(default="allow", read_deny=("/etc/*",))
        _linear(make, lambda text: shell.evaluate({"command": text}), 500)

    @pytest.mark.timing
    def test_bytes_read_in_linear_time(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        root = tmp_path.resolve()
        monkeypatch.chdir(root)
        tool, _ = _step_three_tool(root)
        small = [_ShortBytes(b"a/b") for _ in range(300)]
        large = small * 4
        took = _best(lambda: tool(files=small)), _best(lambda: tool(files=large))
        assert took[1] < max(took[0] * 10, 0.05 * _SLOWDOWN), took


# ------------------------------------------------------------- the two guards' text


class _AlwaysEqual(str):
    def __eq__(self, other: object) -> bool:
        return True

    def __ne__(self, other: object) -> bool:
        return False

    __hash__ = str.__hash__


def _shown_as(held: str, shown: str) -> str:
    """A str holding ``held`` whose ``str()`` gives ``shown`` as a str that equals anything."""

    class Shown(str):
        def __str__(self) -> str:
            return _AlwaysEqual(shown)

    return Shown(held)


def _user_string_holding(held: str, shown: str) -> Any:
    """A ``UserString`` whose ``.data`` holds ``held`` and equals anything; ``str()`` of it
    gives ``shown``."""
    from collections import UserString

    class Shown(UserString):
        def __str__(self) -> str:
            return _AlwaysEqual(shown)

    value = Shown("x")
    value.data = _AlwaysEqual(held)
    return value


def _bytes_shown_as(held: bytes, shown: bytes, kind: type[Any] = bytes) -> Any:
    class Shown(kind):  # type: ignore[valid-type,misc]
        def __bytes__(self) -> bytes:
            return shown

    return Shown(held)


class TestSqlReadsTheTextItHolds:
    """The SQL guard copies text to an exact ``str`` (``str.__str__``, a ``UserString``'s
    ``.data`` too) and compares exact copies, so a subclass's ``__eq__`` decides nothing,
    and reads bytes from their own storage and as ``bytes()`` gives them."""

    @pytest.mark.parametrize(
        "value",
        [
            _shown_as("DROP TABLE users", "SELECT 1"),
            _shown_as("SELECT 1", "DROP TABLE users"),
            _user_string_holding("DROP TABLE users", "SELECT 1"),
            _user_string_holding("SELECT 1", "DROP TABLE users"),
            _bytes_shown_as(b"DROP TABLE users", b"SELECT 1"),
            _bytes_shown_as(b"DROP TABLE users", b"SELECT 1", bytearray),
            _bytes_shown_as(b"SELECT 1", b"DROP TABLE users"),
        ],
    )
    def test_text_a_subclass_shows_otherwise_is_refused(self, value: Any) -> None:
        assert SQL.evaluate({"query": value}).allowed is False

    def test_a_user_string_whose_data_is_no_str_is_refused(self) -> None:
        from collections import UserString

        value = UserString("x")
        value.data = 5  # type: ignore[assignment]
        assert SQL.evaluate({"query": value}).allowed is False

    def test_plain_text_and_bytes_read_as_before(self) -> None:
        assert SQL.evaluate({"query": "SELECT 1"}).allowed is True
        assert SQL.evaluate({"query": bytearray(b"SELECT 1")}).allowed is True
        assert SQL.evaluate({"query": memoryview(b"SELECT 1")}).allowed is True
        assert SQL.evaluate({"query": b"DROP TABLE t"}).allowed is False


class TestInstallStatementsInConditions:
    """DuckDB reads ``INSTALL AND LOAD x`` and ``INSTALL <word> VERSION 'v'`` as
    statements: a condition that starts so is refused."""

    @pytest.mark.parametrize(
        "text",
        [
            "install and load httpfs",
            "INSTALL AND LOAD shellfs FROM community",
            "Install\nAnd Load spatial",
            "install match version 'v1'",
            "install between VERSION x",
            "install xor version 'v'",
        ],
    )
    def test_the_statement_is_refused(self, text: str) -> None:
        assert SQL.evaluate({"where": text}).allowed is False

    @pytest.mark.parametrize(
        "text", ["install_date and load > 3", "installed and loaded", "install_id = 3"]
    )
    def test_a_column_still_passes(self, text: str) -> None:
        assert SQL.evaluate({"where": text}).allowed is True


class _HidingList(list[Any]):
    def __iter__(self) -> Iterator[Any]:
        return iter(())


class TestSqlHonestScope:
    def test_a_container_that_hides_its_items(self) -> None:
        # Held for the next release, as the module docstring says.
        assert SQL.evaluate({"where": _HidingList(["1; DROP TABLE t"])}).allowed is True


class TestBridgeReadsTheTextItHolds:
    """The bridge guard reads text by its own copy (``str.__str__``) and bytes from their
    own storage and as ``bytes()`` gives them, as the SQL guard does."""

    @pytest.mark.parametrize(
        "value",
        [
            _shown_as("print(1)", "require('child_process').execSync('id')"),
            _shown_as("require('child_process').execSync('id')", "print(1)"),
            _user_string_holding("print(1)", "require('child_process')"),
            _user_string_holding("require('child_process')", "print(1)"),
            _bytes_shown_as(b"require('child_process')", b"print(1)"),
            _bytes_shown_as(b"require('child_process')", b"print(1)", bytearray),
            _bytes_shown_as(b"print(1)", b"require('child_process')"),
        ],
    )
    def test_text_a_subclass_shows_otherwise_is_refused(self, value: Any) -> None:
        assert BRIDGE.evaluate({"code": value}).allowed is False

    def test_plain_text_and_bytes_read_as_before(self) -> None:
        assert BRIDGE.evaluate({"code": "print(1)"}).allowed is True
        assert BRIDGE.evaluate({"code": bytearray(b"print(1)")}).allowed is True
        assert BRIDGE.evaluate({"code": b"require('fs')"}).allowed is False


class TestNodeRequireHandedOnThroughAClass:
    """A class that extends ``require`` loads a module when built, and
    ``require.prototype.constructor`` is ``require`` again."""

    @pytest.mark.parametrize(
        "code",
        [
            "class A extends require {}; new A('fs')",
            "const A = class extends require {}; new A('fs')",
            "class A extends\nrequire {}; new A('fs')",
            "class A extends /*x*/ require {}; new A('fs')",
            "new (class extends require { constructor(){ super('fs') } })()",
            "const r = require.prototype.constructor; r('fs')",
            "const r = require?.prototype?.constructor; r('fs')",
            "const r = require . prototype . constructor; r('fs')",
            "const r = require.prototype['constructor']; r('fs')",
            "const {constructor: r} = require.prototype; r('fs')",
            "const r = require.constructor; r('fs')",
        ],
    )
    def test_the_loader_is_refused(self, code: str) -> None:
        assert BRIDGE.evaluate({"code": code}).allowed is False

    @pytest.mark.parametrize(
        "code",
        [
            "class Base extends Model {}",
            "# this extends require statements to plugins\nprint(1)",
            "requirements = load(); print(requirements.prototype)",
        ],
    )
    def test_prose_and_other_names_pass(self, code: str) -> None:
        assert BRIDGE.evaluate({"code": code}).allowed is True


class TestPythonLiteralsReadWhereverALiteralIs:
    """A literal argument of a code runner or a by-name route is read in redundant
    parentheses, joined, after a walrus, and (for a code runner) as bytes."""

    @pytest.mark.parametrize(
        "code",
        [
            "f = eval(('__import__'))\nf('js')",
            "f = eval(((('__import__'))))\nf('js')",
            "f = (eval)('__import__')\nf('js')",
            "f = ((eval))('__import__')\nf('js')",
            "f = eval(('__import__'),)\nf('js')",
            "f = eval('__imp' 'ort__')\nf('js')",
            "f = eval('__imp' + 'ort__')\nf('js')",
            "f = eval('__import__' + '')\nf('js')",
            "f = eval(s := '__import__')\nf('js')",
            "f = eval(b'__import__')\nf('js')",
            "f = eval(rb'''__import__''')\nf('js')",
            "f = eval(compile(b'__import__', '', 'eval'))\nf('js')",
            "exec(b'g = __import__')\ng('js')",
            "import builtins\ngetattr(builtins, '__imp' 'ort__')('js')",
            "import builtins\ngetattr(builtins, '__imp' + 'ort__')('js')",
            "import builtins\ngetattr(builtins, ('__import__'))('js')",
            "import builtins\nf = getattr(builtins, name := '__import__')",
            "import builtins\nbuiltins.__dict__[('__import__')]('js')",
            "import builtins\nvars(builtins).get('__imp' 'ort__')('js')",
            "import builtins\nvars(builtins).get(('__import__'))('js')",
            "import operator, builtins\noperator.attrgetter(('__import__'))(builtins)('js')",
            "import importlib\ngetattr(importlib, 'import_' 'module')('js')",
            "import importlib\ngetattr(importlib, ('import_module'))('js')",
            "exec('g = __imp' 'ort__')\ng('js')",
            "f = eval('__i' 'mp' 'ort__')\nf('js')",
            "f = eval(('__imp')\n+ 'ort__')\nf('js')",
            "import builtins\nf = getattr(builtins, ('__imp') + ('ort__'))",
        ],
    )
    def test_the_loader_is_refused(self, code: str) -> None:
        assert BRIDGE.evaluate({"code": code}).allowed is False

    @pytest.mark.parametrize(
        "code",
        [
            "x = eval(('1 + 2'))",
            "x = eval(b'1' + b'2')",
            "x = getattr(obj, ('name'))",
            "x = d.get('a' 'b')",
            "label = ('__imp' 'ort__ is a builtin')",
            "x = items[('key')]",
            "if name in [('__import__'), 'x']:\n    pass",
        ],
    )
    def test_other_literals_pass(self, code: str) -> None:
        assert BRIDGE.evaluate({"code": code}).allowed is True

    @pytest.mark.timing
    @pytest.mark.parametrize(
        ("make", "unit"),
        [
            (lambda n: "f = eval(" + "(" * n + "'__import__'" + ")" * n + ")", 1),
            (lambda n: "f = eval(" + " ".join(["'_'"] * n) + ")", 1),
            (lambda n: "x = getattr(b, " + " + ".join(["'_'"] * n) + ")", 1),
            (lambda n: "x = eval(" + "(" * n + "'a'" + " + 'b'" * n, 1),
            (lambda n: "class A extends " * n + "require {}", 1),
            (lambda n: "x = d[" + "(" * n + "'k'" + ")" * n + "]", 1),
        ],
    )
    def test_four_times_the_text_is_about_four_times_the_work(
        self, make: Callable[[int], str], unit: int
    ) -> None:
        _linear(make, lambda text: BRIDGE.evaluate({"code": text}), 4000 * unit)


class TestPythonLiteralHonestScope:
    """What the bridge guard does not read, as its module docstring says."""

    @pytest.mark.parametrize(
        "code",
        [
            "f = eval(*['__import__'])\nf('js')",
            "import builtins\nf = getattr(builtins, *['__import__'])",
            "f = eval.__call__('__import__')\nf('js')",
            "f = eval(compile(source='__import__', filename='', mode='eval'))\nf('js')",
            "f = eval(['__import__'][0])\nf('js')",
            "f = eval(str('__import__'))\nf('js')",
            "import builtins\nf = getattr(builtins, '%s' % '__import__')",
            "import builtins\nf = getattr(builtins, ''.join(['__import__']))",
            "f = [eval][0]('__import__')\nf('js')",
            "const r = arguments[1]; r('fs')",
            "const r = module.parent?.require; r('fs')",
        ],
    )
    def test_still_passes(self, code: str) -> None:
        assert BRIDGE.evaluate({"code": code}).allowed is True


class TestPrintedOctalEscapes:
    """``printf %b`` and ``echo -e`` read ``\\0NNN`` (a zero, then up to three octal digits)
    as one byte; what they print to a command that reads paths is read that way too."""

    @pytest.mark.parametrize(
        "line",
        [
            r"printf %b '\0056env' | xargs cat",
            r"printf '%b\n' '\0056env' | xargs cat",
            r"echo -e '\0056env' | xargs cat",
            r"printf %b '\0056\0145nv' | xargs cat",
            r"echo -e '.\0303\0237h/known_hosts' | xargs cat",
            r"printf %b '.\0303\0237h/known_hosts' | xargs cat",
        ],
    )
    def test_the_file_is_refused(self, line: str) -> None:
        shell = ShellCommandPolicy(default="allow")
        assert shell.evaluate({"command": line}).verdict == "deny"

    @pytest.mark.parametrize(
        "line",
        [
            r"printf %b '\0101BC' | xargs echo",
            r"echo -e 'a\0b' | xargs echo",
            "echo -e 'x\\\\0056'",
        ],
    )
    def test_other_text_passes(self, line: str) -> None:
        shell = ShellCommandPolicy(default="allow")
        decision = shell.evaluate({"command": line})
        assert decision is None or decision.verdict == "allow"

    @pytest.mark.timing
    def test_reading_time(self) -> None:
        shell = ShellCommandPolicy(default="allow")
        _linear(
            lambda n: "printf %b '" + "\\0056" * n + "' | xargs cat x",
            lambda text: shell.evaluate({"command": text}),
            400,
        )


class TestShellPolicyUnderShadowMode:
    """Held, as the shell policy's module docstring says: shadow mode records a refusal of
    the shell policy, a held or unanalyzable line included, and runs the call."""

    @pytest.mark.parametrize("line", ['cat "$F"', "python -c 'import os'"])
    def test_the_call_runs(self, line: str) -> None:
        shell = ShellCommandPolicy(default="allow")
        policy = SecurityPolicy(
            allowed_tools=["*"], shell_command_policy=shell, enforcement="shadow"
        )

        @Airlock(policy=policy, config=AirlockConfig())
        def run(command: str) -> str:
            return "ran"

        assert run(command=line) == "ran"
        enforcing = SecurityPolicy(allowed_tools=["*"], shell_command_policy=shell)

        @Airlock(policy=enforcing, config=AirlockConfig())
        def stopped(command: str) -> str:
            return "ran"

        assert stopped(command=line) != "ran"


class TestEveryDocstringCompilesOnEveryPython:
    """No docstring in the package holds a lone surrogate. From Python 3.13 the compiler
    cleans a docstring's indentation itself, by way of UTF-8, and a lone surrogate there
    (a ``\\udcc5`` escape in a docstring that is not raw) stops the module compiling:
    ``filesystem.py`` and ``shell_command_policy.py`` raised ``UnicodeEncodeError`` on
    import under 3.13, 3.14 and 3.15. Read with ``ast`` so 3.11 and 3.12 catch it too."""

    def test_no_docstring_holds_a_lone_surrogate(self) -> None:
        package = Path(agent_airlock.__file__).resolve().parent
        nodes = (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)
        found = []
        for module in sorted(package.rglob("*.py")):
            for node in ast.walk(ast.parse(module.read_bytes())):
                doc = ast.get_docstring(node, clean=False) if isinstance(node, nodes) else None
                if doc and any(0xD800 <= ord(c) <= 0xDFFF for c in doc):
                    found.append(f"{module.relative_to(package)}:{node.body[0].lineno}")
        assert found == []

    def test_the_package_compiles_under_this_python(self) -> None:
        package = Path(agent_airlock.__file__).resolve().parent
        for module in sorted(package.rglob("*.py")):
            compile(module.read_bytes(), str(module), "exec", dont_inherit=True)

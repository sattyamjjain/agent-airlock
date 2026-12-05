"""Tests for cli/doctor.py module (V0.4.0)."""

from __future__ import annotations

import importlib
import json
import ssl
import sys
import tempfile
from pathlib import Path

import pytest

from agent_airlock import _pq
from agent_airlock.cli.doctor import (
    CryptoEnvironment,
    DoctorReport,
    DoctorScanner,
    Issue,
    crypto_environment,
    doctor,
    main,
)

# The module, not the function: agent_airlock.cli re-exports `doctor` under the same name.
doctor_module = importlib.import_module("agent_airlock.cli.doctor")


class TestIssue:
    """Test the Issue dataclass."""

    def test_basic_issue(self) -> None:
        """Test creating a basic issue."""
        issue = Issue(
            file=Path("/app/code.py"),
            line=42,
            severity="warning",
            code="AIRLOCK001",
            message="Test message",
        )
        assert issue.file == Path("/app/code.py")
        assert issue.line == 42
        assert issue.severity == "warning"
        assert issue.code == "AIRLOCK001"

    def test_issue_with_suggestion(self) -> None:
        """Test issue with suggestion."""
        issue = Issue(
            file=Path("/app/code.py"),
            line=42,
            severity="error",
            code="AIRLOCK002",
            message="Dangerous pattern detected",
            suggestion="Use Airlock with sandbox=True",
        )
        assert issue.suggestion == "Use Airlock with sandbox=True"


class TestDoctorReport:
    """Test the DoctorReport dataclass."""

    def test_empty_report(self) -> None:
        """Test empty report."""
        report = DoctorReport()
        assert report.files_scanned == 0
        assert report.protected_tools == 0
        assert report.unprotected_tools == 0
        assert report.issues == []

    def test_has_errors_false(self) -> None:
        """Test has_errors is False when no errors."""
        report = DoctorReport(
            issues=[
                Issue(
                    file=Path("test.py"),
                    line=1,
                    severity="warning",
                    code="AIRLOCK001",
                    message="Warning",
                )
            ]
        )
        assert report.has_errors is False

    def test_has_errors_true(self) -> None:
        """Test has_errors is True when errors exist."""
        report = DoctorReport(
            issues=[
                Issue(
                    file=Path("test.py"),
                    line=1,
                    severity="error",
                    code="AIRLOCK002",
                    message="Error",
                )
            ]
        )
        assert report.has_errors is True

    def test_has_warnings_false(self) -> None:
        """Test has_warnings is False when no warnings."""
        report = DoctorReport(issues=[])
        assert report.has_warnings is False

    def test_has_warnings_true(self) -> None:
        """Test has_warnings is True when warnings exist."""
        report = DoctorReport(
            issues=[
                Issue(
                    file=Path("test.py"),
                    line=1,
                    severity="warning",
                    code="AIRLOCK001",
                    message="Warning",
                )
            ]
        )
        assert report.has_warnings is True


class TestDoctorScanner:
    """Test the DoctorScanner class."""

    def test_scan_empty_directory(self) -> None:
        """Test scanning an empty directory."""
        with tempfile.TemporaryDirectory() as tmpdir:
            scanner = DoctorScanner(Path(tmpdir))
            report = scanner.scan()
            assert report.files_scanned == 0

    def test_scan_finds_unprotected_tool(self) -> None:
        """Test scanner finds unprotected tool decorator."""
        with tempfile.TemporaryDirectory() as tmpdir:
            # Create file with unprotected tool
            code = """
from some_lib import tool

@tool
def my_tool(x: int) -> int:
    return x * 2
"""
            (Path(tmpdir) / "tools.py").write_text(code)

            scanner = DoctorScanner(Path(tmpdir))
            report = scanner.scan()

            assert report.files_scanned == 1
            assert report.unprotected_tools == 1
            assert any(i.code == "AIRLOCK001" for i in report.issues)

    def test_scan_recognizes_protected_tool(self) -> None:
        """Test scanner recognizes protected tool."""
        with tempfile.TemporaryDirectory() as tmpdir:
            code = """
from some_lib import tool
from agent_airlock import Airlock

@Airlock()
@tool
def my_tool(x: int) -> int:
    return x * 2
"""
            (Path(tmpdir) / "tools.py").write_text(code)

            scanner = DoctorScanner(Path(tmpdir))
            report = scanner.scan()

            assert report.protected_tools == 1
            assert report.unprotected_tools == 0

    def test_scan_detects_subprocess_shell(self) -> None:
        """Test scanner detects subprocess with shell=True."""
        with tempfile.TemporaryDirectory() as tmpdir:
            code = """
import subprocess

def run_command(cmd: str) -> str:
    result = subprocess.run(cmd, shell=True, capture_output=True)
    return result.stdout.decode()
"""
            (Path(tmpdir) / "utils.py").write_text(code)

            scanner = DoctorScanner(Path(tmpdir))
            report = scanner.scan()

            assert any(i.code == "AIRLOCK002" for i in report.issues)

    def test_scan_detects_os_system(self) -> None:
        """Test scanner detects os.system()."""
        with tempfile.TemporaryDirectory() as tmpdir:
            code = """
import os

def run_command(cmd: str) -> int:
    return os.system(cmd)
"""
            (Path(tmpdir) / "utils.py").write_text(code)

            scanner = DoctorScanner(Path(tmpdir))
            report = scanner.scan()

            assert any(i.code == "AIRLOCK002" for i in report.issues)

    def test_scan_detects_eval(self) -> None:
        """Test scanner detects eval()."""
        with tempfile.TemporaryDirectory() as tmpdir:
            code = """
def dangerous(code: str):
    return eval(code)
"""
            (Path(tmpdir) / "utils.py").write_text(code)

            scanner = DoctorScanner(Path(tmpdir))
            report = scanner.scan()

            assert any(i.code == "AIRLOCK003" for i in report.issues)

    def test_scan_detects_exec(self) -> None:
        """Test scanner detects exec()."""
        with tempfile.TemporaryDirectory() as tmpdir:
            code = """
def dangerous(code: str):
    exec(code)
"""
            (Path(tmpdir) / "utils.py").write_text(code)

            scanner = DoctorScanner(Path(tmpdir))
            report = scanner.scan()

            assert any(i.code == "AIRLOCK003" for i in report.issues)

    def test_scan_detects_kwargs_in_tool(self) -> None:
        """Test scanner detects **kwargs in tool functions."""
        with tempfile.TemporaryDirectory() as tmpdir:
            code = """
from some_lib import tool

@tool
def my_tool(**kwargs):
    return kwargs
"""
            (Path(tmpdir) / "tools.py").write_text(code)

            scanner = DoctorScanner(Path(tmpdir))
            report = scanner.scan()

            assert any(i.code == "AIRLOCK004" for i in report.issues)

    def test_scan_detects_hardcoded_api_key(self) -> None:
        """Test scanner detects hardcoded API keys."""
        with tempfile.TemporaryDirectory() as tmpdir:
            code = """
api_key = "sk_test_FAKE_KEY_FOR_TESTING_1234567890"
"""
            (Path(tmpdir) / "config.py").write_text(code)

            scanner = DoctorScanner(Path(tmpdir))
            report = scanner.scan()

            assert any(i.code == "AIRLOCK005" for i in report.issues)

    def test_scan_detects_hardcoded_password(self) -> None:
        """Test scanner detects hardcoded passwords."""
        with tempfile.TemporaryDirectory() as tmpdir:
            code = """
password = "mysecretpassword"
"""
            (Path(tmpdir) / "config.py").write_text(code)

            scanner = DoctorScanner(Path(tmpdir))
            report = scanner.scan()

            assert any(i.code == "AIRLOCK005" for i in report.issues)

    def test_scan_skips_venv(self) -> None:
        """Test scanner skips venv directories."""
        with tempfile.TemporaryDirectory() as tmpdir:
            # Create venv directory with problematic code
            venv_dir = Path(tmpdir) / "venv" / "lib"
            venv_dir.mkdir(parents=True)
            code = """
import os
os.system("rm -rf /")
"""
            (venv_dir / "dangerous.py").write_text(code)

            scanner = DoctorScanner(Path(tmpdir))
            report = scanner.scan()

            # Should not find issues in venv
            assert report.files_scanned == 0

    def test_scan_skips_pycache(self) -> None:
        """Test scanner skips __pycache__ directories."""
        with tempfile.TemporaryDirectory() as tmpdir:
            pycache_dir = Path(tmpdir) / "__pycache__"
            pycache_dir.mkdir()
            (pycache_dir / "module.cpython-311.py").write_text("eval('bad')")

            scanner = DoctorScanner(Path(tmpdir))
            report = scanner.scan()

            assert report.files_scanned == 0


class TestDoctorFunction:
    """Test the doctor() function."""

    def test_doctor_returns_report(self) -> None:
        """Test doctor function returns a report."""
        with tempfile.TemporaryDirectory() as tmpdir:
            report = doctor(path=tmpdir)
            assert isinstance(report, DoctorReport)

    def test_doctor_text_output(self, capsys: pytest.CaptureFixture) -> None:
        """Test doctor function with text output."""
        with tempfile.TemporaryDirectory() as tmpdir:
            doctor(path=tmpdir, output_format="text")
            captured = capsys.readouterr()
            assert "Airlock Doctor Report" in captured.out

    def test_doctor_json_output(self, capsys: pytest.CaptureFixture) -> None:
        """Test doctor function with JSON output."""
        with tempfile.TemporaryDirectory() as tmpdir:
            doctor(path=tmpdir, output_format="json")
            captured = capsys.readouterr()
            assert "files_scanned" in captured.out
            assert "issues" in captured.out


class TestMultipleToolDecorators:
    """Test scanning with different tool decorator styles."""

    def test_function_tool_decorator(self) -> None:
        """Test scanning @function_tool decorator."""
        with tempfile.TemporaryDirectory() as tmpdir:
            code = """
from agents import function_tool

@function_tool
def my_tool(x: int) -> int:
    return x * 2
"""
            (Path(tmpdir) / "tools.py").write_text(code)

            scanner = DoctorScanner(Path(tmpdir))
            report = scanner.scan()

            assert report.unprotected_tools == 1

    def test_secure_tool_decorator(self) -> None:
        """Test scanning @secure_tool decorator."""
        with tempfile.TemporaryDirectory() as tmpdir:
            code = """
from agent_airlock.mcp import secure_tool

@secure_tool
def my_tool(x: int) -> int:
    return x * 2
"""
            (Path(tmpdir) / "tools.py").write_text(code)

            scanner = DoctorScanner(Path(tmpdir))
            report = scanner.scan()

            # secure_tool is detected as a tool but not protected by @Airlock
            # The scanner checks for explicit @Airlock decorator
            assert report.unprotected_tools == 1

    def test_mcp_tool_decorator(self) -> None:
        """Test scanning @mcp.tool decorator."""
        with tempfile.TemporaryDirectory() as tmpdir:
            code = """
from mcp import mcp

@mcp.tool
def my_tool(x: int) -> int:
    return x * 2
"""
            (Path(tmpdir) / "tools.py").write_text(code)

            scanner = DoctorScanner(Path(tmpdir))
            report = scanner.scan()

            assert report.unprotected_tools == 1


class TestCryptoEnvironment:
    """0.11.0: an always-on report of the interpreter's cryptography, exit code untouched."""

    _KEYS = {
        "python_version",
        "cryptography_version",
        "mldsa_available",
        "ssl_openssl_version",
        "ssl_openssl_3_5_or_newer",
        "ssl_hybrid_pq_key_exchange",
        "ssl_hybrid_pq_key_exchange_note",
    }

    @staticmethod
    def _openssl(monkeypatch: pytest.MonkeyPatch, version: str, info: tuple[int, ...]) -> None:
        monkeypatch.setattr(ssl, "OPENSSL_VERSION", version)
        monkeypatch.setattr(ssl, "OPENSSL_VERSION_INFO", info)

    def test_text_report_ends_with_the_section(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        doctor(path=str(tmp_path), output_format="text")
        out = capsys.readouterr().out

        assert "Airlock Doctor Report" in out
        assert out.index("Airlock Doctor Report") < out.index("=== Crypto environment ===")
        assert f"Python: {sys.version_info.major}.{sys.version_info.minor}." in out
        assert "ML-DSA in cryptography's backend:" in out
        assert f"ssl module links: {ssl.OPENSSL_VERSION}" in out

    def test_json_report_has_an_environment_object(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        doctor(path=str(tmp_path), output_format="json")
        data = json.loads(capsys.readouterr().out)

        assert {"files_scanned", "issues", "has_errors", "has_warnings"} <= set(data)
        assert set(data["environment"]) == self._KEYS
        assert data["environment"]["ssl_openssl_version"] == ssl.OPENSSL_VERSION
        assert isinstance(data["environment"]["mldsa_available"], bool)

    def test_the_wording_flips_with_the_probe_and_the_openssl_version(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        monkeypatch.setattr(doctor_module, "mldsa_available", lambda: False)
        self._openssl(monkeypatch, "OpenSSL 3.0.15 3 Sep 2024", (3, 0, 0, 15, 0))
        doctor(path=str(tmp_path), output_format="text")
        old = capsys.readouterr().out

        monkeypatch.setattr(doctor_module, "mldsa_available", lambda: True)
        self._openssl(monkeypatch, "OpenSSL 3.5.0 8 Apr 2025", (3, 5, 0, 0, 0))
        doctor(path=str(tmp_path), output_format="text")
        new = capsys.readouterr().out

        assert "ML-DSA in cryptography's backend: no (" in old
        assert "cryptography>=48" in old
        assert "does not offer the X25519MLKEM768 hybrid key exchange" in old
        assert "(OpenSSL older than 3.5)" in old
        assert "ML-DSA in cryptography's backend: yes" in new
        assert (
            "offers the X25519MLKEM768 hybrid key exchange by default on outbound TLS "
            "(OpenSSL 3.5+) unless a system crypto policy overrides it"
        ) in new

    def test_json_flags_follow_the_openssl_version(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(doctor_module, "mldsa_available", lambda: False)
        self._openssl(monkeypatch, "OpenSSL 3.4.1 11 Feb 2025", (3, 4, 0, 1, 0))
        old = crypto_environment().to_dict()
        self._openssl(monkeypatch, "OpenSSL 3.6.0 1 Oct 2025", (3, 6, 0, 0, 0))
        new = crypto_environment().to_dict()

        assert old["mldsa_available"] is False
        assert (old["ssl_openssl_3_5_or_newer"], old["ssl_hybrid_pq_key_exchange"]) == (
            False,
            False,
        )
        assert (new["ssl_openssl_3_5_or_newer"], new["ssl_hybrid_pq_key_exchange"]) == (True, True)

    def test_a_library_other_than_openssl_is_unknown(self, monkeypatch: pytest.MonkeyPatch) -> None:
        self._openssl(monkeypatch, "LibreSSL 3.3.6", (2, 8, 3, 0, 0))

        environment = crypto_environment()

        assert environment.ssl_hybrid_pq_key_exchange is None
        assert environment.ssl_hybrid_pq_key_exchange_note.startswith("unknown:")

    def test_cryptography_absent_is_not_installed_and_no_crash(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        # Block the package and every submodule already imported: a cached submodule would
        # otherwise import without its parent, and the probe would still say yes.
        for name in [
            n for n in sys.modules if n == "cryptography" or n.startswith("cryptography.")
        ]:
            monkeypatch.setitem(sys.modules, name, None)
        monkeypatch.setitem(sys.modules, "cryptography", None)
        _pq.mldsa_available.cache_clear()
        try:
            environment = crypto_environment()
            doctor(path=str(tmp_path), output_format="text")
            out = capsys.readouterr().out
            doctor(path=str(tmp_path), output_format="json")
            data = json.loads(capsys.readouterr().out)
        finally:
            _pq.mldsa_available.cache_clear()

        assert environment.cryptography_version is None
        assert environment.mldsa_available is False
        assert "cryptography: not installed" in out
        assert "ML-DSA in cryptography's backend: no (" in out
        assert data["environment"]["cryptography_version"] is None
        assert data["environment"]["mldsa_available"] is False

    def test_the_environment_never_changes_the_exit_code(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        monkeypatch.setattr(doctor_module, "mldsa_available", lambda: False)
        self._openssl(monkeypatch, "OpenSSL 1.1.1w 11 Sep 2023", (1, 1, 1, 23, 15))
        clean, dirty = tmp_path / "clean", tmp_path / "dirty"
        clean.mkdir()
        dirty.mkdir()
        (clean / "ok.py").write_text("x = 1\n", encoding="utf-8")
        (dirty / "bad.py").write_text("import os\nos.system('ls')\n", encoding="utf-8")

        assert main(["--path", str(clean)]) == 0
        assert main(["--path", str(dirty), "--json"]) == 1
        capsys.readouterr()

    def test_a_bare_report_has_no_environment(self) -> None:
        assert DoctorReport().environment is None
        assert isinstance(crypto_environment(), CryptoEnvironment)

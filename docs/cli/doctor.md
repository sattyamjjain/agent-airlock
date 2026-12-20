# `airlock doctor`: scan Python code for unsafe patterns

`airlock doctor` scans Python source files for patterns that may
indicate security issues, including unprotected tool decorators,
unsafe operations, tool functions accepting `**kwargs`, and
potential hardcoded secrets.

It uses regular expressions to identify these patterns. It does
not execute the scanned code or perform comprehensive security
analysis. Findings should be reviewed manually.

The command also reports information about the Python
interpreter's cryptography environment.

```console
$ airlock doctor --path examples
```

Use `--json` to generate machine-readable output:

```console
$ airlock doctor --path examples --json
```

## What it scans

Doctor recursively scans `.py` files under the specified path.
The current directory (`.`) is scanned by default.

It skips file paths containing any of these strings:

- `venv`
- `.venv`
- `__pycache__`
- `.git`
- `node_modules`

Files that cannot be read are skipped.

The scanner checks for:

- Tool decorators without nearby Airlock protection.
- Unsafe subprocess and system calls.
- Calls matching `eval()` or `exec()`.
- Tool functions accepting `**kwargs`.
- Potential hardcoded credentials and secrets.

These checks are based on source-code patterns. They do not
guarantee that every security issue will be detected.

## Options

| Option | |
| --- | --- |
| `--path` | Root directory to scan. Defaults to the current directory (`.`). |
| `--json` | Print the report as JSON instead of human-readable text. |

## Issue codes

Doctor reports five issue codes.

| Code | Severity | Description |
| --- | --- | --- |
| `AIRLOCK001` | warning | A recognized tool decorator without an Airlock decorator within the preceding five lines. |
| `AIRLOCK002` | error | `subprocess.call` or `subprocess.run` with `shell=True`, or `os.system()`. |
| `AIRLOCK003` | error | Calls matching `eval()` or `exec()`. |
| `AIRLOCK004` | warning | A function accepting `**kwargs` with a recognized tool decorator nearby. |
| `AIRLOCK005` | error | Patterns resembling hardcoded API keys, passwords, secrets, or AWS secret access keys. |

### Suggested improvements

For each detected issue, Doctor provides a suggestion:

| Code | Suggested improvement |
| --- | --- |
| `AIRLOCK001` | Add `@Airlock()` above the tool decorator. |
| `AIRLOCK002` | Use Airlock with `sandbox=True` for dangerous operations. |
| `AIRLOCK003` | Use Airlock with `sandbox=True` for dangerous operations. |
| `AIRLOCK004` | Define explicit parameters instead of `**kwargs`. |
| `AIRLOCK005` | Use environment variables or a secrets manager. |

## Text report

By default, Doctor prints a human-readable report containing:

- Number of files scanned.
- Number of protected tools.
- Number of unprotected tools.
- Detected issues grouped by severity.
- File paths and line numbers.
- Suggested improvements.
- Overall scan status.
- Cryptography environment information.

The scan status is:

- `FAILED` when at least one error is detected.
- `WARNING` when warnings are detected without errors.
- `PASSED` when no errors or warnings are detected.

## JSON report

Use `--json` to print a structured report:

```console
$ airlock doctor --path examples --json
```

The JSON report contains these top-level keys:

| Key | |
| --- | --- |
| `files_scanned` | Number of Python files successfully scanned. |
| `protected_tools` | Number of recognized tool decorators with nearby Airlock protection. |
| `unprotected_tools` | Number of recognized tool decorators without nearby Airlock protection. |
| `issues` | List of detected issues. |
| `has_errors` | `true` if at least one error was detected. |
| `has_warnings` | `true` if at least one warning was detected. |
| `environment` | Information about the interpreter's cryptography environment. |

Each object in `issues` contains:

| Key | |
| --- | --- |
| `file` | Path to the file containing the issue. |
| `line` | Line number of the finding. |
| `severity` | Severity of the finding: `error`, `warning`, or `info`. |
| `code` | Issue identifier, such as `AIRLOCK001`. |
| `message` | Description of the detected issue. |
| `suggestion` | Recommended improvement, or `null`. |

## Crypto environment

Since version 0.11.0, Doctor also reports information about
the interpreter's cryptography environment.

The text report includes a `Crypto environment` section.

In JSON output, the information appears under the
`environment` object.

| Key | |
| --- | --- |
| `python_version` | Version of the Python interpreter. |
| `cryptography_version` | Installed `cryptography` package version, or `null` when unavailable. |
| `mldsa_available` | Whether ML-DSA signing and verification are available through the cryptography backend. |
| `ssl_openssl_version` | OpenSSL version linked to Python's standard-library `ssl` module, or an indication that the module is unavailable. |
| `ssl_openssl_3_5_or_newer` | Whether the reported SSL version information indicates version 3.5 or newer. |
| `ssl_hybrid_pq_key_exchange` | Heuristic assessment of default hybrid post-quantum TLS key exchange support, or `null` for non-OpenSSL libraries. |
| `ssl_hybrid_pq_key_exchange_note` | Explanation of the assessment and its limitations. |

### Hybrid post-quantum TLS

Doctor checks the OpenSSL version linked to Python's
standard-library `ssl` module.

For OpenSSL 3.5 or newer, it reports that the
`X25519MLKEM768` hybrid key exchange is offered by default,
unless a system cryptographic policy overrides it.

For older OpenSSL versions, it reports that this hybrid
key exchange is not offered by default.

For SSL libraries other than OpenSSL, the assessment
is unknown.

This is a version-based heuristic, not an actual TLS
handshake test. System cryptographic policies and SSL
context settings may affect the groups offered.

The ML-DSA availability check uses the `cryptography`
package's backend, which may use a different OpenSSL
library from Python's standard-library `ssl` module.

**The crypto environment section is informational and
never changes the command's exit code.**

## Exit codes

| Code | |
| --- | --- |
| `0` | No errors were detected. Warnings may still be present. |
| `1` | At least one issue with severity `error` was detected. |

Exit codes depend on detected errors, not warnings.

The cryptography environment information does not affect
the exit code.
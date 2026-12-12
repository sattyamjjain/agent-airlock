---
date: 2026-11-18
decided_by: Claude Code session (stricter than the work order), reported to Sattyam Jain
recorded_by: Sattyam Jain
area: sandbox-and-execution
status: accepted
source: session 2026-11-18; PR #506 (0.10.36)
---
A startup hook counts as benign only when its content and place match and also: the module its line imports resolves to the file beside the hook, and no installed distribution's `RECORD` other than the expected owner claims those files (setuptools' hook only setuptools, an editable hook only an editable install, virtualenv's and the interpreter's none). An unreadable `RECORD` that could claim them fails closed. `sitecustomize` is judged by the directory it was found in.

Why: content and location alone are forgeable. A malicious wheel could ship both `_virtualenv.pth` and its own `_virtualenv.py`. Debian symlinks `sitecustomize` to `/etc`, so its resolved path would mislead.

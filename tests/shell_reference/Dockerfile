# syntax=docker/dockerfile:1
#
# The shells that tests/test_shell_policy_real_shells.py compares ShellCommandPolicy with.
# Each line runs under strace, and run_lines.py reports the programs and files it reached.
# `zzdeny` and `zzok` do nothing; the test denies the first by name.
#
#   docker build -t airlock-shell-reference:local tests/shell_reference
#   pytest -m docker tests/test_shell_policy_real_shells.py
#
# The base is pinned by digest; Dependabot's docker updates move it.
FROM python:3.11-slim@sha256:460ebf263e489b10d56154d7e3f4380623a3dbbb28c1c71d49a0a9766864801d

RUN apt-get update \
    && apt-get install -y --no-install-recommends bash busybox dash strace zsh \
    && for name in zzdeny zzok; do \
        printf '#!/bin/sh\nexit 0\n' > "/usr/local/bin/${name}"; \
        chmod 755 "/usr/local/bin/${name}"; \
    done

COPY run_lines.py /run_lines.py

USER 65534:65534
ENTRYPOINT ["python3", "-I", "/run_lines.py"]

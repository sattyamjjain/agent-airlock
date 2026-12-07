# syntax=docker/dockerfile:1
# airlock serve as a container (agent-airlock 0.14.0).
#
# Built from the repository root after the wheel is (`python -m build`); the publish
# workflow does both, signs the image and attests its provenance:
#   docker build -f deploy/serve/Dockerfile -t agent-airlock-serve .
#
# It runs as uid 65532 and will not start without its policy and token file:
#   docker run --rm -p 127.0.0.1:8765:8765 \
#     -v "$PWD/policy.toml:/etc/airlock/policy.toml:ro" \
#     -v "$PWD/serve.token:/run/secrets/airlock-token:ro" agent-airlock-serve
# The token file must be root's and writable by no one else (an orchestrator secret), or
# owned by the uid the container runs as with mode 0600. Inside the container it listens on
# all interfaces, which needs the token; publish the port on loopback as above, and pass
# --allowed-host for any Host header besides localhost:8765.
FROM python:3.15-slim@sha256:08a4c22c92b79ec821a7ad49768480039ee5b7accac3955228e75366e30abc8e

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    AIRLOCK_STATE_DIR=/var/lib/airlock

COPY deploy/serve/requirements.txt /tmp/requirements.txt
COPY dist/ /tmp/dist/
RUN pip install --require-hashes --only-binary=:all: -r /tmp/requirements.txt \
    && pip install --no-deps /tmp/dist/agent_airlock-*.whl \
    && rm -rf /tmp/dist /tmp/requirements.txt \
    && install -d -m 0700 -o 65532 -g 65532 /var/lib/airlock

USER 65532:65532
EXPOSE 8765
HEALTHCHECK --interval=30s --timeout=3s \
    CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8765/v1/healthz', timeout=2)"]
ENTRYPOINT ["airlock", "serve"]
CMD ["--host", "0.0.0.0", "--allow-remote", "--policy", "/etc/airlock/policy.toml", "--token-file", "/run/secrets/airlock-token"]

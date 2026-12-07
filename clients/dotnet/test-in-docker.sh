#!/bin/sh
# Build and test the .NET client in the official .NET 8 SDK image, on a machine with no
# .NET SDK. The checkout is mounted read-only; the build runs in a writable copy of
# clients/dotnet; agent-airlock is installed from the checkout inside the container, so the
# tests start a real `airlock serve` there (TCP on the container's loopback, and a Unix
# socket the container's own kernel serves: a socket on a macOS bind mount would not work).
#
# Usage: clients/dotnet/test-in-docker.sh [extra `dotnet test` arguments]
# Needs network access for apt (python3), PyPI (pydantic) and nuget.org.
set -eu

here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/../.." && pwd)
# mcr.microsoft.com/dotnet/sdk:8.0 (Debian 12), pinned by its multi-arch index digest.
image="mcr.microsoft.com/dotnet/sdk:8.0@sha256:1b955f179b02df4f0eb5fadedaa898cbe44d620a64aab52eec72c8e91d1355b5"

work=${AIRLOCK_DOTNET_WORK:-$(mktemp -d "${TMPDIR:-/tmp}/airlock-dotnet.XXXXXX")}
mkdir -p "$work"
tar -C "$here" --exclude=./bin --exclude=./obj --exclude='*/bin' --exclude='*/obj' -cf - . \
  | tar -C "$work" -xf -

docker run --rm \
  -v "$repo:/repo:ro" \
  -v "$work:/work" \
  -w /work \
  -e AIRLOCK_REPO=/repo \
  -e AIRLOCK_PYTHON=/opt/airlock/bin/python \
  -e DOTNET_CLI_TELEMETRY_OPTOUT=1 \
  -e DOTNET_NOLOGO=1 \
  "$image" sh -ec '
    apt-get update -qq
    DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends \
      python3 python3-venv >/dev/null
    python3 -m venv /opt/airlock
    mkdir -p /tmp/airlock-src
    tar -C /repo --exclude=./.git --exclude=./.venv --exclude=./clients --exclude=./site \
      --exclude="*/node_modules" --exclude="*/__pycache__" -cf - pyproject.toml README.md LICENSE src \
      | tar -C /tmp/airlock-src -xf -
    /opt/airlock/bin/pip install -q --disable-pip-version-check /tmp/airlock-src
    dotnet restore --locked-mode test/AgentAirlock.Client.Tests
    dotnet test test/AgentAirlock.Client.Tests -c Release --no-restore \
      --logger "console;verbosity=normal" "$@"
  ' sh "$@"

echo "built and tested in $work"

"""A stdio "server" for the ``airlock run`` tests that answers one line and exits 3."""

from __future__ import annotations

import sys

line = sys.stdin.readline()
sys.stdout.write('{"jsonrpc":"2.0","id":1,"result":{}}\n')
sys.stdout.flush()
sys.exit(3)

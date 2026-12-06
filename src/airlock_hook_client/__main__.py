"""``python -m airlock_hook_client``: the same as the ``airlock-hook`` script."""

from __future__ import annotations

import sys

from . import main

sys.exit(main())

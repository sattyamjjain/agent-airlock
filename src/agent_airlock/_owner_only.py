"""The opener every audit log and decision log writer passes to ``open()``.

An audit record names the tool, the agent, the session and a refused argument value, and
the decision log is the call path's tamper evidence, so a log file this process creates is
owner-only: mode 0600, less where the umask takes more away (it can only remove bits from
the mode ``os.open`` is given). ``os.open`` applies the mode only when it creates the file,
so a log that already exists keeps the mode its operator gave it. Imports nothing but
``os``, so the audit and decision log modules share it without importing each other.
"""

from __future__ import annotations

import os

#: The mode a log file is created with, before the umask.
OWNER_ONLY = 0o600


def owner_only(path: str | os.PathLike[str], flags: int) -> int:
    """``open(path, mode, opener=owner_only)``: open with ``open()``'s flags, creating the
    file with mode :data:`OWNER_ONLY`.

    Raises:
        OSError: As ``os.open`` does.
    """
    return os.open(path, flags, OWNER_ONLY)

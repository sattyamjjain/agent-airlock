"""Is coverage measuring this process? Used by wall-clock ceiling tests (0.12.1).

Timing tests widen their ceiling while coverage runs, because instrumentation inflates
per-call cost several-fold. They used to ask ``sys.gettrace()``, which only sees the
trace-function cores. From Python 3.14 coverage.py measures through ``sys.monitoring``
(PEP 669), where ``sys.gettrace()`` is None, so CI's 3.14 and 3.15 legs applied the
uninstrumented ceiling to an instrumented run and failed.
"""

from __future__ import annotations

import sys


def coverage_active() -> bool:
    """True when a trace function or a ``sys.monitoring`` coverage tool is installed."""
    if sys.gettrace() is not None:
        return True
    monitoring = getattr(sys, "monitoring", None)
    if monitoring is None:
        return False
    return monitoring.get_tool(monitoring.COVERAGE_ID) is not None

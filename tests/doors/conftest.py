"""Door tests run the CLIs in-process: put back the logging state they set."""

from __future__ import annotations

import logging
import warnings
from collections.abc import Iterator

import pytest


@pytest.fixture(autouse=True)
def _door_logging_does_not_leak() -> Iterator[None]:
    """``logs_to_file`` and ``logs_to_stderr`` repoint the ``agent-airlock`` and
    ``py.warnings`` loggers and capture warnings, which a hook process does once and a test
    process must undo (``tests/conftest.py`` restores structlog's own configuration)."""
    saved = {
        name: (list(logger.handlers), logger.propagate, logger.level)
        for name in ("agent-airlock", "py.warnings")
        for logger in [logging.getLogger(name)]
    }
    showwarning = warnings.showwarning
    yield
    logging.captureWarnings(False)
    warnings.showwarning = showwarning
    for name, (handlers, propagate, level) in saved.items():
        logger = logging.getLogger(name)
        for handler in logger.handlers:
            if handler not in handlers:
                handler.close()
        logger.handlers, logger.propagate = handlers, propagate
        logger.setLevel(level)

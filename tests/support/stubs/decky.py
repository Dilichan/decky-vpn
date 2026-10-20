"""
Stand-in for the `decky` module that Decky Loader injects into plugin
processes. The plugin only uses `decky.logger`; the path constants are
provided for completeness and read from the environment set by
tests/support/env.py.
"""

import logging
import os

logger = logging.getLogger("decky-vpn-tests")
logger.addHandler(logging.NullHandler())
logger.propagate = False

DECKY_PLUGIN_DIR = os.environ.get("DECKY_PLUGIN_DIR", "")
DECKY_PLUGIN_RUNTIME_DIR = os.environ.get("DECKY_PLUGIN_RUNTIME_DIR", "")
DECKY_PLUGIN_SETTINGS_DIR = os.environ.get("DECKY_PLUGIN_SETTINGS_DIR", "")


async def emit(event: str, *args) -> None:
    """Frontend event bus; a no-op in tests."""
    return None

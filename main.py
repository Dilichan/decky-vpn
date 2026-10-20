"""Decky Loader entrypoint for decky-vpn."""

import sys
from pathlib import Path

PLUGIN_DIR = Path(__file__).resolve().parent
if str(PLUGIN_DIR) not in sys.path:
    sys.path.insert(0, str(PLUGIN_DIR))

from decky_vpn_core.plugin import Plugin

__all__ = ["Plugin"]

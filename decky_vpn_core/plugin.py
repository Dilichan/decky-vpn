"""Decky Loader plugin composition for decky-vpn."""

import asyncio

from .config_api import ConfigApiMixin
from .control_api import ControlApiMixin
from .core import _teardown_plugin_tunnels, _proxy_running_names
from .proxy_engine import ProxyEngineMixin, _stop_proxy_process
from .lifecycle import LifecycleMixin
from .status_api import StatusApiMixin
from .tray_bridge import TrayBridgeMixin
from .tunnel_api import TunnelApiMixin
from .updates import UpdateMixin


class Plugin(
    TrayBridgeMixin,
    LifecycleMixin,
    ControlApiMixin,
    ConfigApiMixin,
    TunnelApiMixin,
    ProxyEngineMixin,
    StatusApiMixin,
    UpdateMixin,
):
    """Decky backend entry class composed from focused runtime mixins."""

    def _get_tunnel_lock(self) -> asyncio.Lock:
        """Return the process-local lock serializing all VPN tool calls."""
        lock = getattr(self, "_tunnel_lock", None)
        if lock is None:
            lock = asyncio.Lock()
            self._tunnel_lock = lock
        return lock

    async def _teardown_plugin_tunnels_locked(self, reason: str, quick: bool = False,
                                              keep_vpn_wanted: bool = False) -> set:
        """Serialize teardown with user/tray/watchdog connect-disconnect actions."""
        async with self._get_tunnel_lock():
            # Stop supervised proxy processes (Hysteria 2 / sing-box) first; they
            # own their TUN and tear it down on exit.
            for proxy_name in _proxy_running_names():
                _stop_proxy_process(proxy_name, reason=reason)
            return _teardown_plugin_tunnels(reason, quick=quick, keep_vpn_wanted=keep_vpn_wanted)


__all__ = ["Plugin"]

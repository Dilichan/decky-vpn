"""Status, tool-check, settings, and debug API methods."""

import json
import time

from .core import *


_LAST_STATUS_SIGNATURE = None

# A tunnel that is up but has had no handshake for this long after it came up:
# the server does not answer (wrong keys/protocol, server down, UDP blocked).
# Configs normally set PersistentKeepalive, which makes WireGuard handshake
# right away; without it the first packets do so within a second or two.
_NO_HANDSHAKE_AFTER_SEC = 15


class StatusApiMixin:
    """Read-only status helpers and user settings exposed to the frontend."""

    async def get_status(self) -> dict:
        """
        Return current VPN status.
        Matches active kernel interfaces back to saved config names, and sums
        it up for the UIs in `state`:
          disabled      plugin is off
          no_profiles   nothing to connect
          off           the VPN switch is off
          connecting    tunnel is up, waiting for the server's first answer
          connected     tunnel is up and the server answered
          no_response   tunnel is up but the server never answered
          reconnecting  the switch is on, the tunnel dropped, the watchdog brings it back
          blocked       another VPN is up, the plugin does not connect
        """
        configs = await self.list_configs()
        persisted_active = _setting_get("active_config")

        # Supervised proxy protocols (Hysteria 2 / sing-box) are detected by a
        # live process, not by interface name (sing-box auto-names its TUN).
        proxy_running = _proxy_running_names()
        if proxy_running:
            proxy_config = None
            for conf in configs:
                if _iface_from_name(conf) in proxy_running:
                    proxy_config = conf
                    break
            active_iface = _setting_get("active_iface")
            status = {
                "connected": True,
                "active_config": proxy_config or (persisted_active if persisted_active in configs else None),
                "active_ifaces": [active_iface] if active_iface else [],
                "external_ifaces": [],
                "has_wg": _tool_available("wg-quick"),
                "has_awg": _tool_available("awg-quick"),
            }
        else:
            system_active_ifaces = _get_active_ifaces()
            plugin_candidates = _plugin_iface_candidates(configs)
            active_ifaces = system_active_ifaces & plugin_candidates
            external_ifaces = system_active_ifaces - plugin_candidates

            active_config = None
            for conf in configs:
                if _config_iface_candidates(conf) & active_ifaces:
                    active_config = conf
                    break
            if active_config is None and active_ifaces and persisted_active in configs:
                active_config = persisted_active
            # Remember a plugin tunnel seen here even if nothing recorded it (a
            # half-failed teardown, a tunnel from before a restart): the watchdog
            # only looks at tunnels the plugin knows about.
            if active_ifaces and _setting_get("active_iface") not in active_ifaces:
                _setting_set("active_iface", sorted(active_ifaces)[0])

            status = {
                "connected": bool(active_ifaces),
                "active_config": active_config,
                "active_ifaces": sorted(active_ifaces),
                "external_ifaces": sorted(external_ifaces),
                "has_wg": _tool_available("wg-quick"),
                "has_awg": _tool_available("awg-quick"),
            }
        plugin_enabled = _plugin_enabled()
        vpn_on = _vpn_wanted()
        status["plugin_enabled"] = plugin_enabled
        status["vpn_on"] = vpn_on
        status["profile"] = self._selected_profile(configs, status["active_config"])
        status["state"] = self._summary_state(status, configs, proxy_running)

        global _LAST_STATUS_SIGNATURE
        signature = json.dumps(status, sort_keys=True)
        if signature != _LAST_STATUS_SIGNATURE:
            _LAST_STATUS_SIGNATURE = signature
            _debug("status.changed", status=status, configs=configs)
        return status

    def _summary_state(self, status: dict, configs: list, proxy_running: set) -> str:
        if status["connected"] and status["plugin_enabled"]:
            return self._tunnel_health(status, configs, proxy_running)
        if not configs:
            return "no_profiles"
        if not status["plugin_enabled"]:
            return "disabled"
        if status["external_ifaces"]:
            return "blocked"
        return "reconnecting" if status["vpn_on"] else "off"

    def _tunnel_health(self, status: dict, configs: list, proxy_running: set) -> str:
        """connected / connecting / no_response from the peer's latest handshake."""
        name = status.get("active_config")
        ifaces = status.get("active_ifaces") or []
        if proxy_running or not name or not ifaces:
            return "connected"
        try:
            content, _, _ = _normalize_config_content(_read_config(name))
        except Exception:
            return "connected"
        tool = "awg" if _quick_cmd_for(content) == "awg-quick" else "wg"
        iface = ifaces[0]
        handshake = _latest_handshake(iface, tool)
        if handshake is None:
            return "connected"  # cannot tell: do not claim a failure
        if handshake > 0:
            return "connected"
        seen = getattr(self, "_tunnel_up_since", None)
        if not isinstance(seen, dict):
            seen = self._tunnel_up_since = {}
        up_since = seen.setdefault(iface, time.monotonic())
        return "connecting" if time.monotonic() - up_since < _NO_HANDSHAKE_AFTER_SEC else "no_response"

    async def check_tools(self) -> dict:
        """Return which VPN tools are available in PATH."""
        tools = {
            "wg": _tool_available("wg"),
            "wg_quick": _tool_available("wg-quick"),
            "awg": _tool_available("awg"),
            "awg_quick": _tool_available("awg-quick"),
            "amneziawg_go": _tool_available("amneziawg-go"),
            "resolvconf": _tool_available("resolvconf"),
        }
        _debug("tools.check", tools=tools)
        return tools

    async def get_plugin_enabled(self) -> dict:
        """Return whether Decky VPN is allowed to manage tunnels/tray/watchdog."""
        enabled = _plugin_enabled()
        _debug("settings.plugin_enabled.get", enabled=enabled)
        return {"ok": True, "enabled": enabled}

    async def set_plugin_enabled(self, enabled: bool) -> dict:
        """
        Turn the whole plugin on or off. Off means nothing of it runs: the VPN
        goes down, the switch turns off, the tray icon goes away.
        """
        value = bool(enabled)
        if value:
            _setting_set(_PLUGIN_ENABLED_SETTING, True)
            _debug("settings.plugin_enabled.set", enabled=True)
            await self._ensure_tray_agent(_mode_evidence(), reason="setting.plugin_enabled")
        else:
            await self._disable_plugin("settings.plugin_disabled")
            self._stop_tray_agent(reason="setting.plugin_disabled")
        return {"ok": True, "enabled": value}

    async def _disable_plugin(self, reason: str):
        _setting_set(_PLUGIN_ENABLED_SETTING, False)
        owned_fast = _get_active_ifaces(timeout=1, include_tool_show=False) & _plugin_iface_candidates()
        wanted = _vpn_wanted()
        _debug("settings.plugin_enabled.set", enabled=False, reason=reason,
               owned_fast=sorted(owned_fast), vpn_wanted=wanted)
        if wanted or owned_fast:
            await self._teardown_plugin_tunnels_locked(reason, quick=True)
        _set_vpn_wanted(False)

    async def debug_log(self, event: str, details: dict | None = None) -> dict:
        """Allow the frontend to write sanitized UI actions into plugin logs."""
        _debug(f"ui.{event}", **(details or {}))
        return {"ok": True}

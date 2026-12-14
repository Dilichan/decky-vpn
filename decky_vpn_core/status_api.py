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
        return self._status_for_configs(await self.list_configs())

    def _status_for_configs(self, configs: list) -> dict:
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
            active_ifaces = _owned_vpn_ifaces(system_active_ifaces)
            external_ifaces = system_active_ifaces - active_ifaces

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
        status["update"] = self._update_status()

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
        """connected / connecting / no_response from the peer's handshake and traffic (SPEC-9.6, 9.7)."""
        name = status.get("active_config")
        ifaces = status.get("active_ifaces") or []
        if proxy_running or not name or not ifaces:
            return "connected"
        iface = ifaces[0]
        stats = self._sample_tunnel(iface)
        if stats is not None:
            handshake = stats["handshake"]
            if handshake > 0:
                return "no_response" if self._tunnel_stalled(iface, stats) else "connected"
        else:
            handshake = self._kernel_handshake(iface, name)
            if handshake is None or handshake > 0:
                return "connected"  # None: cannot tell, so do not claim a failure
        seen = getattr(self, "_tunnel_up_since", None)
        if not isinstance(seen, dict):
            seen = self._tunnel_up_since = {}
        up_since = seen.setdefault(iface, time.monotonic())
        return "connecting" if time.monotonic() - up_since < _NO_HANDSHAKE_AFTER_SEC else "no_response"

    # ── Tunnel health samples ─────────────────────────────────────────────────
    # A userspace daemon (amneziawg-go) reports its peer's last handshake and
    # byte counters over UAPI without any process. The plugin keeps, per
    # interface, when the server last sent anything (rx changed) and how much
    # went out since then; that tells a dead tunnel from a quiet one.

    def _health_tracks(self) -> dict:
        tracks = getattr(self, "_health_track", None)
        if not isinstance(tracks, dict):
            tracks = self._health_track = {}
        return tracks

    def _sample_tunnel(self, iface: str) -> dict | None:
        """UAPI stats of `iface`, recorded for _tunnel_stalled(); a reading under 2 s old is reused."""
        tracks = self._health_tracks()
        now = time.monotonic()
        index = _iface_index(iface)
        track = tracks.get(iface)
        if track is not None and track["index"] != index:
            track = None  # the interface was recreated: its counters start from zero
        if track is not None and now - track["sampled_at"] < _HEALTH_CACHE_SEC:
            return track["stats"]
        stats = _tunnel_stats(iface)
        if stats is None:
            tracks.pop(iface, None)
            return None
        if track is None or stats["rx"] != track["rx"] or stats["tx"] < track["tx_at_rx"]:
            track = {"index": index, "rx": stats["rx"], "rx_at": now, "tx_at_rx": stats["tx"]}
        track["stats"] = stats
        track["sampled_at"] = now
        tracks[iface] = track
        return stats

    def _tunnel_stalled(self, iface: str, stats: dict) -> bool:
        """
        The tunnel worked (a handshake happened) but the server no longer
        answers: nothing came back for _STALL_RX_SILENCE_SEC while packets kept
        going out — at least _STALL_TX_MIN_BYTES, or any amount once the last
        handshake is older than the session keys can live.
        """
        track = self._health_tracks().get(iface)
        if not track or stats.get("handshake", 0) <= 0:
            return False
        silent_for = time.monotonic() - track["rx_at"]
        sent = stats["tx"] - track["tx_at_rx"]
        if silent_for < _STALL_RX_SILENCE_SEC or sent <= 0:
            return False
        if sent >= _STALL_TX_MIN_BYTES:
            return True
        keys_live = ((stats.get("reject_after") or _WG_REJECT_AFTER_SEC)
                     + 2 * (stats.get("rekey_timeout") or _WG_REKEY_TIMEOUT_SEC)
                     + _STALL_HANDSHAKE_SLACK_SEC)
        return time.time() - stats["handshake"] > keys_live

    def _stall_details(self, iface: str, stats: dict) -> dict:
        """What the stall decision saw, for debug.log (no keys, no endpoint)."""
        track = self._health_tracks().get(iface) or {}
        now = time.monotonic()
        return {
            "iface": iface,
            "handshake_age": int(time.time() - stats["handshake"]) if stats.get("handshake") else None,
            "silent_for": int(now - track["rx_at"]) if "rx_at" in track else None,
            "sent_since_rx": stats["tx"] - track["tx_at_rx"] if "tx_at_rx" in track else None,
            "reject_after": stats.get("reject_after"),
        }

    def _kernel_handshake(self, iface: str, name: str) -> int | None:
        """
        Handshake of a kernel WireGuard interface through `wg/awg show` — only
        until the first handshake of this interface is seen; after that no
        process is started for it (the kernel module re-handshakes by itself,
        after a sleep as well).
        """
        seen = getattr(self, "_kernel_handshake_seen", None)
        if not isinstance(seen, dict):
            seen = self._kernel_handshake_seen = {}
        index = _iface_index(iface)
        if iface in seen and seen[iface] == index:
            return 1
        try:
            content, _, _ = _normalize_config_content(_read_config(name))
        except Exception:
            return None
        tool = "awg" if _quick_cmd_for(content) == "awg-quick" else "wg"
        handshake = _latest_handshake(iface, tool)
        if handshake:
            seen[iface] = index
        return handshake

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
        owned_fast = _owned_vpn_ifaces(_get_active_ifaces(timeout=1, include_tool_show=False))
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

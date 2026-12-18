"""The user-level VPN switch shared by the Gaming Mode panel and the tray.

The user only turns the VPN on or off, picks a profile and turns the plugin on
or off. Everything else follows from that here and in the watchdog: turning the
VPN on also turns the plugin on, picking a profile while the VPN is on
switches the tunnel to it, and the plugin steps aside when another VPN starts.
"""

from pathlib import Path

import decky

from .core import *


class ControlApiMixin:
    """vpn_on / vpn_off / select_profile and the watchdog's automatic actions."""

    def _selected_profile(self, configs: list, active_config: str | None = None) -> str | None:
        """The profile the switch uses: the saved choice, else the one that is up, else the first."""
        chosen = _setting_get("active_config")
        if chosen in configs:
            return chosen
        if active_config in configs:
            return active_config
        return configs[0] if configs else None

    async def vpn_on(self, name: str | None = None) -> dict:
        """User turned the VPN on: turn the plugin on if needed, then connect `name` (or the selected profile)."""
        if not _plugin_enabled():
            await self.set_plugin_enabled(True)
        configs = await self.list_configs()
        requested = Path(str(name)).name if name else None
        target = requested if requested in configs else self._selected_profile(configs)
        _debug("control.vpn_on", requested=name, target=target)
        if not target:
            return {"ok": False, "error": "Нет профилей — сначала добавьте профиль"}
        _setting_set("active_config", target)
        self._reset_auto_backoff()
        if _config_active(target):
            # Already up (e.g. the switch was off over a live tunnel): no restart.
            _set_vpn_wanted(True)
            return {"ok": True, "name": target}
        res = await self.vpn_up(target)
        if not res.get("ok"):
            # An explicit attempt that failed leaves the VPN off, not retrying in the background.
            _set_vpn_wanted(False)
        return {**res, "name": target}

    async def vpn_off(self) -> dict:
        """User turned the VPN off: forget the switch and bring the plugin's tunnel down."""
        _set_vpn_wanted(False)
        self._reset_auto_backoff()
        status = await self.get_status()
        name = status.get("active_config")
        _debug("control.vpn_off", active_config=name, connected=status.get("connected"))
        if not status.get("connected"):
            return {"ok": True}
        res = await self.vpn_down(name) if name else {"ok": False}
        if not res.get("ok"):
            remaining = await self._teardown_plugin_tunnels_locked("control.vpn_off")
            if remaining:
                return {"ok": False, "error": res.get("error") or "Не удалось отключить VPN"}
        return {"ok": True}

    async def select_profile(self, name: str) -> dict:
        """
        User picked a profile. With the VPN on, the tunnel switches to it; if the
        new profile fails, the previous one is brought back.
        """
        configs = await self.list_configs()
        safe_name = Path(str(name)).name
        if safe_name not in configs:
            return {"ok": False, "error": f"Профиль не найден: {safe_name}"}
        previous = self._selected_profile(configs)
        switching = _plugin_enabled() and _vpn_wanted() and not _config_active(safe_name)
        _debug("control.select_profile", name=safe_name, previous=previous, switching=switching)
        self._reset_auto_backoff()
        if not switching:
            _setting_set("active_config", safe_name)
            return {"ok": True, "name": safe_name, "switched": False}

        # Switch and fall back under one hold of the tunnel lock: the watchdog
        # must not retry the new profile in between.
        async with self._get_tunnel_lock():
            _setting_set("active_config", safe_name)
            res = await self._vpn_up_locked(safe_name)
            if res.get("ok"):
                return {"ok": True, "name": safe_name, "switched": True}
            error = res.get("error") or "Не удалось подключить профиль"
            if previous and previous != safe_name and previous in configs:
                back = await self._vpn_up_locked(previous)
                if back.get("ok"):
                    _setting_set("active_config", previous)
                    _debug("control.select_profile.restored", name=safe_name, restored=previous)
                    return {"ok": False, "error": error, "name": previous, "restored": previous}
            _set_vpn_wanted(False)
            return {"ok": False, "error": error, "name": safe_name}

    # ── Automatic actions (watchdog) ──────────────────────────────────────────

    def _reset_reconnect_backoff(self):
        self._reconnect_fails = 0
        self._reconnect_skip_until = 0.0

    def _reset_stall_backoff(self):
        self._stall_restarts = 0
        self._stall_next_restart = 0.0

    def _reset_auto_backoff(self):
        """A fresh start for every automatic retry: after a user action, a mode switch, a resume."""
        self._reset_reconnect_backoff()
        self._reset_stall_backoff()

    async def _clear_offline_tunnel_after_resume(self, name: str):
        """Remove the stale tunnel's routes and DNS while the uplink is down."""
        async with self._get_tunnel_lock():
            if not (_plugin_enabled() and _vpn_wanted()) or _setting_get("active_config") != name:
                return
            active = _get_active_ifaces()
            ours = _owned_vpn_ifaces(active)
            if not (_config_iface_candidates(name) & ours) or active - ours:
                return
            if _network_up(exclude=active) is False:
                _teardown_plugin_tunnels("watchdog.resume.offline", keep_vpn_wanted=True)

    async def _restart_tunnel(self, name: str, reason: str) -> dict | None:
        """
        Bring the wanted tunnel down and up again: after a sleep, or when it
        stopped getting answers. None if that is no longer needed or allowed.
        """
        async with self._get_tunnel_lock():
            # Re-checked under the lock, as in _auto_reconnect.
            if not (_plugin_enabled() and _vpn_wanted()) or _setting_get("active_config") != name:
                return None
            if not _config_active(name) or _foreign_vpn_ifaces():
                return None
            decky.logger.info(f"Watchdog: restarting {name} ({reason})")
            _debug("watchdog.restart", name=name, reason=reason)
            # A proper down first, then up (SPEC-8.10): fresh keys, sockets and routes.
            res = await self._vpn_up_locked(name)
            _debug("watchdog.restart.result", name=name, reason=reason, ok=bool(res.get("ok")),
                   error=res.get("error"))
            return res

    async def _auto_reconnect(self, name: str) -> dict | None:
        """Bring the wanted tunnel back; None if that is no longer needed or allowed."""
        async with self._get_tunnel_lock():
            # Re-checked under the lock: the user may have turned the VPN off,
            # picked another profile, or another VPN may have started, while
            # the watchdog waited.
            if not (_plugin_enabled() and _vpn_wanted()) or _setting_get("active_config") != name:
                return None
            if _config_active(name):
                return None
            if _foreign_vpn_ifaces():
                return None
            decky.logger.info(f"Watchdog: VPN dropped, reconnecting {name}")
            return await self._vpn_up_locked(name)

    async def _step_aside(self, foreign: set, reason: str, tunnel_up: bool = True):
        """
        Another VPN is up: never run two at once. The plugin's tunnel goes down
        without touching the other VPN, and the switch turns off.
        """
        _debug("control.step_aside", reason=reason, foreign=sorted(foreign), tunnel_up=tunnel_up)
        decky.logger.info(f"Another VPN is active ({', '.join(sorted(foreign))}): turning the plugin VPN off")
        if tunnel_up:
            await self._teardown_plugin_tunnels_locked(reason, quick=True)
        _set_vpn_wanted(False)
        self._reset_auto_backoff()

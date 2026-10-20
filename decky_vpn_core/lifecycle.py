"""Backend lifecycle and watchdog for decky-vpn."""

import asyncio
import time

import decky

from .core import *
from .proxy_engine import _stop_proxy_process

# Cap for exponential backoff of watchdog auto-reconnect on repeated failures.
_RECONNECT_BACKOFF_MAX_SEC = 300


class LifecycleMixin:
    """Decky Loader lifecycle hooks and mode-change watchdog."""

    async def _main(self):
        try:
            _ensure_state_dirs()
        except Exception as e:
            _debug("startup.state_dir_fail", error=str(e))
        _remove_legacy_state()
        self._tunnel_lock = asyncio.Lock()
        self._tray_process = None
        self._tray_server = None
        self._tunnel_up_since = {}
        self._reconnect_fails = 0
        self._reconnect_skip_until = 0.0
        # Proxy protocols paused: stop any proxy left running from before the
        # pause — its config is hidden now, so the UI could not stop it.
        if not PROXY_PROTOCOLS_ENABLED:
            for proxy_name in _proxy_running_names():
                _stop_proxy_process(proxy_name, reason="startup.proxy_paused")
        await self._start_tray_server()
        decky.logger.info(
            f"decky-vpn started | configs: {CONFIGS_DIR} | bin: {_BIN_DIR} | "
            f"settings: {'ok' if _HAS_SETTINGS else 'unavailable'} | "
            f"safe_env: on | quick_alias: on | amnezia_uri: on | "
            f"debug_log: last {_DEBUG_LOG_MAX_LINES} lines"
        )
        mode = _mode_evidence()
        gaming = bool(mode["gaming"])
        desktop = _is_desktop_mode(mode)
        plugin_enabled = _plugin_enabled()
        _debug(
            "backend.start",
            configs_dir=CONFIGS_DIR,
            run_configs_dir=RUN_CONFIGS_DIR,
            bin_dir=_BIN_DIR,
            command_path=_COMMAND_PATH,
            settings_ok=_HAS_SETTINGS,
            gaming_mode=gaming,
            desktop_mode=desktop,
            plugin_enabled=plugin_enabled,
            vpn_wanted=_vpn_wanted(),
            mode=mode,
            tools={
                "wg": _tool_available("wg"),
                "wg_quick": _tool_available("wg-quick"),
                "awg": _tool_available("awg"),
                "awg_quick": _tool_available("awg-quick"),
                "amneziawg_go": _tool_available("amneziawg-go"),
                "resolvconf": _tool_available("resolvconf"),
            },
        )

        # With the plugin on, the watchdog brings the VPN back if the switch is
        # on (e.g. after a Decky restart or a reboot). With it off, nothing of
        # the plugin may keep running.
        if not plugin_enabled:
            owned_on_start = _get_active_ifaces(timeout=1, include_tool_show=False) & _plugin_iface_candidates()
            _debug("startup.plugin_disabled", owned_on_start=sorted(owned_on_start), vpn_wanted=_vpn_wanted())
            if _vpn_wanted() or owned_on_start:
                await self._teardown_plugin_tunnels_locked("startup.plugin_disabled", quick=True)

        self._watchdog_task = asyncio.create_task(self._vpn_watchdog(mode))
        if gaming != desktop:
            await self._ensure_tray_agent(mode, reason="main")

    async def _unload(self):
        task = getattr(self, "_watchdog_task", None)
        if task:
            task.cancel()
            try:
                await task
            except asyncio.CancelledError:
                _debug("watchdog.cancelled")
            except Exception as e:
                _debug("watchdog.cancel_error", error=str(e))
            self._watchdog_task = None
        self._stop_tray_agent(reason="unload")
        await self._stop_tray_server()
        owned_fast = _get_active_ifaces(timeout=1, include_tool_show=False) & _plugin_iface_candidates()
        wanted = _vpn_wanted()
        _debug(
            "unload.start",
            active_config=_setting_get("active_config"),
            active_iface=_setting_get("active_iface"),
            owned_fast=sorted(owned_fast),
            vpn_wanted=wanted,
        )
        # Nothing of the plugin outlives it. The switch stays as the user left
        # it, so the VPN comes back when the plugin starts again.
        if wanted or owned_fast:
            decky.logger.info("decky-vpn unload: cleaning up plugin VPN tunnels")
            await self._teardown_plugin_tunnels_locked("unload", quick=True, keep_vpn_wanted=True)
        else:
            _debug("unload.skip", reason="no_plugin_owned_tunnel")
        remaining_owned = _get_active_ifaces(timeout=1, include_tool_show=False) & _plugin_iface_candidates()
        _debug("unload.finish", remaining_owned=sorted(remaining_owned))
        decky.logger.info("decky-vpn unloaded")

    async def _vpn_watchdog(self, initial_mode: dict | None = None):
        """
        Keep reality in line with the user's switch: bring a dropped tunnel back
        (with backoff), step aside when another VPN starts, keep the Desktop
        Mode tray icon running. With the plugin off it does no work at all.
        """
        # The mode is first read here only if _main passed it; otherwise on the
        # first pass with the plugin on, so a disabled plugin runs no commands.
        stable_signature = _mode_signature(initial_mode) if initial_mode is not None else None
        observed_signature = stable_signature
        observed_count = _MODE_STABLE_SAMPLES
        _debug("watchdog.start", stable_samples=_MODE_STABLE_SAMPLES, mode=initial_mode)
        last_error = None
        await asyncio.sleep(3)
        while True:
            try:
                if not _plugin_enabled():
                    if getattr(self, "_tray_process", None):
                        self._stop_tray_agent(reason="watchdog.plugin_disabled")
                    await asyncio.sleep(_WATCHDOG_INTERVAL_SEC)
                    continue

                mode = _mode_evidence()
                signature = _mode_signature(mode)
                if stable_signature is None:
                    stable_signature = observed_signature = signature
                if signature == observed_signature:
                    observed_count += 1
                else:
                    observed_signature = signature
                    observed_count = 1
                    _debug(
                        "watchdog.mode_observed",
                        previous_stable=stable_signature,
                        observed=signature,
                        samples=observed_count,
                        mode=mode,
                    )

                if signature != stable_signature and observed_count < _MODE_STABLE_SAMPLES:
                    await asyncio.sleep(_WATCHDOG_INTERVAL_SEC)
                    continue

                if signature != stable_signature:
                    _debug(
                        "watchdog.mode_changed",
                        previous=stable_signature,
                        current=signature,
                        samples=observed_count,
                        mode=mode,
                    )
                    stable_signature = signature
                    # Fresh start for auto-reconnect and tray backoff after a mode switch.
                    self._reset_reconnect_backoff()
                    self._reset_tray_backoff()

                gaming = bool(mode["gaming"])
                desktop = _is_desktop_mode(mode)
                if gaming == desktop:
                    _debug("watchdog.mode_ambiguous", gaming_mode=gaming, desktop_mode=desktop, mode=mode)
                    await asyncio.sleep(_WATCHDOG_INTERVAL_SEC)
                    continue

                await self._ensure_tray_agent(mode, reason="watchdog")
                await self._watchdog_tunnel_step()
                last_error = None
            except asyncio.CancelledError:
                raise
            except Exception as e:
                # A persistent fault would repeat every tick: log it once, not
                # 1200 times an hour over the useful lines of the 100-line log.
                error = f"{type(e).__name__}: {e}"
                if error != last_error:
                    _debug("watchdog.error", error=error)
                    last_error = error
            await asyncio.sleep(_WATCHDOG_INTERVAL_SEC)

    async def _watchdog_tunnel_step(self):
        """One pass of the switch-vs-reality check (same rules in Gaming and Desktop Mode)."""
        wanted = _vpn_wanted()
        if not wanted and not _setting_get("active_iface") and not _proxy_running_names():
            self._reset_reconnect_backoff()
            return  # nothing of the plugin is or should be up: no commands to run

        configs = await self.list_configs()
        active = _get_active_ifaces()
        candidates = _plugin_iface_candidates(configs)
        ours = active & candidates
        foreign = active - candidates
        if foreign and (ours or wanted):
            await self._step_aside(foreign, "watchdog.other_vpn", tunnel_up=bool(ours))
            return
        if not wanted:
            return

        name = _setting_get("active_config")
        if not name or name not in configs:
            return
        if (_config_iface_candidates(name) & active) or _iface_from_name(name) in _proxy_running_names():
            # Tunnel healthy → reset backoff.
            self._reset_reconnect_backoff()
            return

        now = time.monotonic()
        if now < self._reconnect_skip_until:
            # Backing off after repeated reconnect failures so a bad config or
            # an unreachable server can't pin the tunnel lock and respawn
            # awg-quick every few seconds forever.
            return
        _debug("watchdog.reconnect", config=name, fails=self._reconnect_fails)
        res = await self._auto_reconnect(name)
        if res is None:
            return
        if res.get("ok"):
            self._reset_reconnect_backoff()
            return
        self._reconnect_fails = min(self._reconnect_fails + 1, 32)  # the delay is capped long before
        backoff = min(_WATCHDOG_INTERVAL_SEC * (2 ** self._reconnect_fails), _RECONNECT_BACKOFF_MAX_SEC)
        self._reconnect_skip_until = now + backoff
        _debug("watchdog.reconnect.backoff", fails=self._reconnect_fails, backoff=backoff, error=res.get("error"))

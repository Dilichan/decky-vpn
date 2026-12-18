"""Backend lifecycle and watchdog for decky-vpn."""

import asyncio
import json
import time

import decky

from .core import *
from .proxy_engine import _stop_proxy_process

# Cap for exponential backoff of watchdog auto-reconnect on repeated failures.
_RECONNECT_BACKOFF_MAX_SEC = 300


class LifecycleMixin:
    """Decky Loader lifecycle hooks and mode-change watchdog."""

    # Watchdog state; instances overwrite these as they go.
    _suspend_offset_seen = None   # last CLOCK_BOOTTIME − CLOCK_MONOTONIC reading
    _resume_pending = False       # woke up with the switch on: restart once the network is back
    _resume_cleanup_attempted = False
    _waiting_for_network = False  # a reconnect waits for a default route
    _health_checked_at = None     # monotonic time of the last stall check
    _stall_restarts = 0
    _stall_next_restart = 0.0
    _stall_last_at = None
    _last_note = None             # last "waiting" line in debug.log (written once)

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
            owned_on_start = _owned_vpn_ifaces(_get_active_ifaces(timeout=1, include_tool_show=False))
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
        owned_fast = _owned_vpn_ifaces(_get_active_ifaces(timeout=1, include_tool_show=False))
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
        remaining_owned = _owned_vpn_ifaces(_get_active_ifaces(timeout=1, include_tool_show=False))
        _debug("unload.finish", remaining_owned=sorted(remaining_owned))
        decky.logger.info("decky-vpn unloaded")

    async def _vpn_watchdog(self, initial_mode: dict | None = None):
        """
        Keep reality in line with the user's switch: bring a dropped tunnel back
        (with backoff), restart it after a sleep and when it stops getting
        answers, step aside when another VPN starts, keep the Desktop Mode tray
        icon running. With the plugin off it does no work at all.
        """
        # The mode is first read here only if _main passed it; otherwise on the
        # first pass with the plugin on, so a disabled plugin runs no commands.
        stable_signature = _mode_signature(initial_mode) if initial_mode is not None else None
        observed_signature = stable_signature
        observed_count = _MODE_STABLE_SAMPLES
        _debug("watchdog.start", stable_samples=_MODE_STABLE_SAMPLES, mode=initial_mode)
        last_error = None
        self._suspend_offset_seen = _suspend_offset()
        await asyncio.sleep(3)
        while True:
            try:
                enabled = _plugin_enabled()
                self._check_resume(enabled)
                if not enabled:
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
                    # The next sample comes sooner, so the tray follows a switch quickly.
                    await asyncio.sleep(_MODE_CONFIRM_SEC)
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
                    # Fresh start for automatic retries and tray backoff after a mode switch.
                    self._reset_auto_backoff()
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

    def _check_resume(self, enabled: bool):
        """
        Notice a system sleep: CLOCK_BOOTTIME ran ahead of CLOCK_MONOTONIC by
        the time spent asleep. With the switch on, the tunnel is then restarted
        as soon as the network is back (_watchdog_tunnel_step); every backoff
        starts over, since its monotonic deadlines stood still during the sleep.
        """
        offset = _suspend_offset()
        last = self._suspend_offset_seen
        self._suspend_offset_seen = offset
        if offset is None or last is None or not enabled:
            return
        slept = offset - last
        if slept < _RESUME_MIN_SLEEP_SEC:
            return
        wanted = _vpn_wanted()
        _debug("watchdog.resume", slept=round(slept), vpn_wanted=wanted)
        decky.logger.info(f"decky-vpn: resumed after {slept:.0f} s of sleep")
        self._reset_auto_backoff()
        self._resume_pending = wanted
        self._resume_cleanup_attempted = False

    def _watchdog_note(self, event: str, **fields):
        """A debug.log line for a waiting state: written once, until the state changes."""
        key = (event, json.dumps(fields, sort_keys=True, default=str))
        if self._last_note != key:
            self._last_note = key
            _debug(event, **fields)

    async def _watchdog_tunnel_step(self):
        """One pass of the switch-vs-reality check (same rules in Gaming and Desktop Mode)."""
        wanted = _vpn_wanted()
        if not wanted:
            self._resume_pending = False
        if not wanted and not _setting_get("active_iface") and not _proxy_running_names():
            self._reset_reconnect_backoff()
            return  # nothing of the plugin is or should be up: no commands to run

        configs = await self.list_configs()
        active = _get_active_ifaces()
        ours = _owned_vpn_ifaces(active)
        foreign = active - ours
        if foreign and (ours or wanted):
            self._resume_pending = False
            await self._step_aside(foreign, "watchdog.other_vpn", tunnel_up=bool(ours))
            return
        if not wanted:
            return

        name = _setting_get("active_config")
        if not name or name not in configs:
            return
        proxy_up = _iface_from_name(name) in _proxy_running_names()
        tunnel_ifaces = _config_iface_candidates(name) & ours

        if self._resume_pending:
            # After a sleep a userspace tunnel keeps its old session, which the
            # server has long dropped, and can stay silent for minutes: restart
            # it once the network is back (the kernel module does the same by
            # clearing its keys on suspend).
            if _network_up(exclude=active) is False:
                if tunnel_ifaces and not proxy_up and not self._resume_cleanup_attempted:
                    self._resume_cleanup_attempted = True
                    await self._clear_offline_tunnel_after_resume(name)
                self._watchdog_note("watchdog.resume.wait_network", config=name)
                return
            self._resume_pending = False
            self._last_note = None
            if tunnel_ifaces and not proxy_up:
                await self._restart_tunnel(name, "resume")
                return

        if tunnel_ifaces or proxy_up:
            # Tunnel up → reset backoff, and make sure it still gets answers.
            self._reset_reconnect_backoff()
            if tunnel_ifaces and not proxy_up:
                await self._watchdog_health_step(name, tunnel_ifaces, active)
            return

        if _network_up(exclude=active) is False:
            # No network at all: an attempt cannot succeed. Wait without running
            # commands; when the network comes back the attempt is made at once.
            self._waiting_for_network = True
            self._watchdog_note("watchdog.reconnect.wait_network", config=name)
            return
        if self._waiting_for_network:
            self._waiting_for_network = False
            self._last_note = None
            self._reset_reconnect_backoff()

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

    async def _watchdog_health_step(self, name: str, tunnel_ifaces: set, active: set):
        """
        Every _HEALTH_SAMPLE_SEC: restart the tunnel if it stopped getting
        answers (status_api._tunnel_stalled). Only with a network to reach the
        server through, and backing off (60 s, 120 s … 30 min), so a server
        that is down cannot keep the plugin restarting it.
        """
        now = time.monotonic()
        if self._health_checked_at is not None and now - self._health_checked_at < _HEALTH_SAMPLE_SEC:
            return
        self._health_checked_at = now
        iface = sorted(tunnel_ifaces)[0]
        stats = self._sample_tunnel(iface)
        if stats is None or not self._tunnel_stalled(iface, stats):
            self._last_note = None
            return
        if _network_up(exclude=active) is False:
            self._watchdog_note("watchdog.stall.wait_network", config=name)
            return
        if self._stall_last_at is not None and now - self._stall_last_at > _STALL_RESTART_MAX_SEC:
            self._reset_stall_backoff()  # the last stall was long ago: start counting again
        self._stall_last_at = now
        if now < self._stall_next_restart:
            self._watchdog_note("watchdog.stall.backoff", config=name, restarts=self._stall_restarts)
            return
        restarts = self._stall_restarts
        self._stall_restarts = min(restarts + 1, 32)
        self._stall_next_restart = now + min(_STALL_RESTART_BASE_SEC * 2 ** restarts, _STALL_RESTART_MAX_SEC)
        self._last_note = None
        _debug("watchdog.stall", config=name, restarts=self._stall_restarts, **self._stall_details(iface, stats))
        await self._restart_tunnel(name, "no answer from the server")

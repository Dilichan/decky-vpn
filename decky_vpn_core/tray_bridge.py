"""Desktop Mode tray bridge for decky-vpn."""

import asyncio
import json
import os
import socket
import struct
import subprocess
import time
from pathlib import Path

from .core import *


_TRAY_CLIENT_READ_TIMEOUT_SEC = 30
_TRAY_CLIENT_WRITE_TIMEOUT_SEC = 5
_TRAY_CLIENT_MAX_REQUEST_BYTES = 64 * 1024
# A tray agent that dies within this time of its start crashed (no D-Bus, no
# PyGObject on this system, a bug): the next start waits 10 s, 20 s, 40 s …
# up to 10 min instead of respawning on every 3 s watchdog tick forever.
_TRAY_CRASH_WINDOW_SEC = 60
_TRAY_RETRY_BASE_SEC = 10
_TRAY_RETRY_MAX_SEC = 600


class TrayBridgeMixin:
    """Unix-socket bridge and tray agent lifecycle."""

    async def _start_tray_server(self):
        """Start a local unix-socket bridge used by the Desktop Mode tray agent."""
        if getattr(self, "_tray_server", None):
            return
        try:
            _ensure_state_dirs()
            if os.path.lexists(_TRAY_SOCKET):
                _TRAY_SOCKET.unlink()
            # The desktop user's tray agent connects to it: created 0666 via
            # the umask, with no chmod by path afterwards.
            old_umask = os.umask(0o111)
            try:
                self._tray_server = await asyncio.start_unix_server(
                    self._handle_tray_client,
                    path=str(_TRAY_SOCKET),
                )
            finally:
                os.umask(old_umask)
            _debug("tray.server.start", socket=_TRAY_SOCKET)
        except Exception as e:
            self._tray_server = None
            _debug("tray.server.fail", socket=_TRAY_SOCKET, error=str(e))

    async def _stop_tray_server(self):
        """Stop the tray unix-socket bridge."""
        server = getattr(self, "_tray_server", None)
        if server:
            try:
                server.close()
                await server.wait_closed()
            except Exception as e:
                _debug("tray.server.stop_error", error=str(e))
        self._tray_server = None
        try:
            if os.path.lexists(_TRAY_SOCKET):
                _TRAY_SOCKET.unlink()
        except Exception:
            pass
        _debug("tray.server.stop")

    def _tray_should_run(self, mode: dict | None = None) -> bool:
        """The tray icon is there in Desktop Mode whenever the plugin is on."""
        current = mode if mode is not None else _mode_evidence()
        return _is_desktop_mode(current) and _plugin_enabled()

    def _deck_desktop_env(self) -> dict:
        """Build the desktop user's GUI environment for launching the tray agent."""
        runtime_dir = f"/run/user/{_desktop_uid()}"
        bus = f"unix:path={runtime_dir}/bus"
        env = {
            "HOME": _DESKTOP_HOME,
            "USER": _DESKTOP_USER,
            "LOGNAME": _DESKTOP_USER,
            "PATH": _SYSTEM_PATH,
            "XDG_RUNTIME_DIR": runtime_dir,
            # The tray icon is a StatusNotifierItem on the session bus.
            "DBUS_SESSION_BUS_ADDRESS": bus,
        }

        rc, out, _ = _run(
            [
                "runuser",
                "-u", _DESKTOP_USER,
                "--",
                "env",
                f"XDG_RUNTIME_DIR={runtime_dir}",
                f"DBUS_SESSION_BUS_ADDRESS={bus}",
                "systemctl",
                "--user",
                "show-environment",
            ],
            timeout=2,
            debug=False,
        )
        if rc == 0:
            allowed = {
                "DISPLAY",
                "WAYLAND_DISPLAY",
                "XDG_CURRENT_DESKTOP",
                "XDG_SESSION_DESKTOP",
                "KDE_FULL_SESSION",
                "XAUTHORITY",
            }
            for line in out.splitlines():
                key, sep, value = line.partition("=")
                if sep and key in allowed and value:
                    env[key] = value

        if "DISPLAY" not in env and Path("/tmp/.X11-unix/X0").exists():
            env["DISPLAY"] = ":0"
        xauthority = Path(_DESKTOP_HOME) / ".Xauthority"
        if "XAUTHORITY" not in env and xauthority.exists():
            env["XAUTHORITY"] = str(xauthority)
        return env

    def _reset_tray_backoff(self):
        self._tray_failures = 0
        self._tray_retry_after = 0.0

    async def _ensure_tray_agent(self, mode: dict | None = None, reason: str = "watchdog"):
        """Start or stop the Desktop Mode tray agent according to current settings."""
        should_run = self._tray_should_run(mode)
        proc = getattr(self, "_tray_process", None)
        running = bool(proc and proc.poll() is None)
        if proc and not running:
            lived = time.monotonic() - getattr(self, "_tray_started_at", 0.0)
            if lived < _TRAY_CRASH_WINDOW_SEC:
                failures = getattr(self, "_tray_failures", 0) + 1
                delay = min(_TRAY_RETRY_BASE_SEC * 2 ** min(failures - 1, 10), _TRAY_RETRY_MAX_SEC)
                self._tray_failures = failures
                self._tray_retry_after = time.monotonic() + delay
            else:
                failures, delay = 0, 0
                self._reset_tray_backoff()
            _debug("tray.agent.exited", reason=f"{reason}.ensure", rc=proc.returncode,
                   lived_sec=round(lived, 1), failures=failures, retry_in_sec=delay)
            self._tray_process = None

        if not should_run:
            if running:
                self._stop_tray_agent(reason=f"{reason}.not_needed")
            return

        if running:
            return
        if time.monotonic() < getattr(self, "_tray_retry_after", 0.0):
            return
        if not _TRAY_AGENT.exists():
            _debug("tray.agent.missing", path=_TRAY_AGENT)
            return
        if not getattr(self, "_tray_server", None):
            await self._start_tray_server()
        if not getattr(self, "_tray_server", None):
            _debug("tray.agent.no_server")
            return

        env = self._deck_desktop_env()
        cmd = [
            "runuser",
            "-u", _DESKTOP_USER,
            "--",
            "env",
            *[f"{key}={value}" for key, value in env.items()],
            "python3",
            str(_TRAY_AGENT),
            "--socket",
            str(_TRAY_SOCKET),
        ]
        try:
            self._tray_process = subprocess.Popen(
                cmd,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                start_new_session=True,
                env=_command_env(),
            )
            self._tray_started_at = time.monotonic()
            _debug(
                "tray.agent.start",
                reason=reason,
                pid=self._tray_process.pid,
                display=env.get("DISPLAY"),
                wayland_display=env.get("WAYLAND_DISPLAY"),
                desktop=env.get("XDG_CURRENT_DESKTOP"),
            )
        except Exception as e:
            self._tray_process = None
            failures = getattr(self, "_tray_failures", 0) + 1
            delay = min(_TRAY_RETRY_BASE_SEC * 2 ** min(failures - 1, 10), _TRAY_RETRY_MAX_SEC)
            self._tray_failures = failures
            self._tray_retry_after = time.monotonic() + delay
            _debug("tray.agent.start_fail", reason=reason, error=str(e), failures=failures, retry_in_sec=delay)

    def _stop_tray_agent(self, reason: str = "stop"):
        """Terminate the tray agent if it is running."""
        proc = getattr(self, "_tray_process", None)
        if not proc:
            return
        if proc.poll() is not None:
            _debug("tray.agent.exited", reason=reason, rc=proc.returncode)
            self._tray_process = None
            return
        _debug("tray.agent.stop", reason=reason, pid=proc.pid)
        try:
            proc.terminate()
            proc.wait(timeout=2)
        except subprocess.TimeoutExpired:
            try:
                proc.kill()
                proc.wait(timeout=2)
            except Exception:
                pass
        except Exception as e:
            _debug("tray.agent.stop_error", reason=reason, error=str(e))
        self._tray_process = None

    async def _tray_status(self) -> dict:
        configs = await self.list_configs()
        status = self._status_for_configs(configs)
        return {
            "ok": True,
            "configs": configs,
            "selected": status.get("profile"),
            "status": status,
            "plugin_enabled": status.get("plugin_enabled"),
        }

    async def _tray_select_config(self, name: str) -> dict:
        res = await self.select_profile(name)
        _debug("tray.select_config", name=Path(name).name, ok=res.get("ok"), switched=res.get("switched"))
        return {**res, "state": await self._tray_status()}

    async def _tray_import_config(self, path: str) -> dict:
        if not Path(path).is_absolute():
            return {"ok": False, "error": "Выберите файл профиля."}
        result = await self.import_config_from_path(path)
        state = await self._tray_status()
        if result.get("ok") and result.get("name"):
            status = state["status"]
            if not status["vpn_on"] and not status["connected"]:
                await self.set_active_config(result["name"])
                state = await self._tray_status()
        return {**result, "state": state}

    async def _tray_delete_config(self, name: str) -> dict:
        if name not in await self.list_configs():
            return {"ok": False, "error": "Профиль не найден", "state": await self._tray_status()}
        result = await self.delete_config(name)
        return {**result, "name": name, "state": await self._tray_status()}

    async def _tray_disable_plugin(self) -> dict:
        """Turn the plugin off from the tray; the tray agent then quits by itself."""
        await self._disable_plugin("tray.disable_plugin")
        return {"ok": True, "enabled": False, "state": await self._tray_status()}

    async def _tray_toggle(self) -> dict:
        status = await self.get_status()
        turn_off = bool(status.get("vpn_on") or status.get("connected"))
        _debug("tray.toggle.start", turn_off=turn_off, state=status.get("state"), profile=status.get("profile"))
        result = await (self.vpn_off() if turn_off else self.vpn_on(status.get("profile")))
        after = await self._tray_status()
        _debug("tray.toggle.finish", turned_off=turn_off, result=result)
        return {
            "ok": bool(result.get("ok")),
            "target": result.get("name") or status.get("profile"),
            "error": result.get("error"),
            "result": result,
            "state": after,
        }

    async def _handle_tray_client(self, reader, writer):
        """Handle one tray JSON-lines client connection."""
        try:
            peer = writer.get_extra_info("socket")
            if peer is None:
                return
            try:
                credentials = peer.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
                _, uid, _ = struct.unpack("3i", credentials)
            except (OSError, struct.error):
                return
            if uid not in (0, _desktop_uid()):
                await self._send_tray_response(writer, {"ok": False, "error": "Нет доступа к Decky VPN."})
                return

            while not reader.at_eof():
                try:
                    line = await asyncio.wait_for(reader.readline(), timeout=_TRAY_CLIENT_READ_TIMEOUT_SEC)
                except asyncio.TimeoutError:
                    _debug("tray.client.read_timeout")
                    break
                except ValueError as e:
                    _debug("tray.client.read_error", error=str(e))
                    await self._send_tray_response(writer, {"ok": False, "error": "request too large"})
                    break
                if not line:
                    break
                if len(line) > _TRAY_CLIENT_MAX_REQUEST_BYTES:
                    _debug("tray.client.request_too_large", bytes=len(line))
                    response = {"ok": False, "error": "request too large"}
                else:
                    try:
                        request = json.loads(line.decode("utf-8"))
                        action = request.get("action")
                        if action == "status":
                            response = await self._tray_status()
                        elif action == "toggle":
                            response = await self._tray_toggle()
                        elif action == "select_config":
                            response = await self._tray_select_config(str(request.get("name", "")))
                        elif action == "import_config":
                            response = await self._tray_import_config(str(request.get("path", "")))
                        elif action == "delete_config":
                            response = await self._tray_delete_config(str(request.get("name", "")))
                        elif action == "disable_plugin":
                            response = await self._tray_disable_plugin()
                        elif action == "enable_plugin":
                            if not _plugin_enabled():
                                # The previous tray agent may still be finishing its disable request.
                                self._stop_tray_agent(reason="launcher.reenable")
                                self._reset_tray_backoff()
                            response = await self.set_plugin_enabled(True)
                        elif action == "check_updates":
                            response = await self.check_updates()
                        elif action == "install_update":
                            response = await self.install_update(str(request.get("version", "")))
                        elif action == "log":
                            event = str(request.get("event", "event"))
                            details = request.get("details")
                            _debug(f"tray.{event}", **(details if isinstance(details, dict) else {}))
                            response = {"ok": True}
                        else:
                            response = {"ok": False, "error": f"unknown action: {action}"}
                    except Exception as e:
                        response = {"ok": False, "error": str(e)}
                if not await self._send_tray_response(writer, response):
                    break
        finally:
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass

    async def _send_tray_response(self, writer, response: dict) -> bool:
        try:
            writer.write((json.dumps(response, ensure_ascii=False) + "\n").encode("utf-8"))
            await asyncio.wait_for(writer.drain(), timeout=_TRAY_CLIENT_WRITE_TIMEOUT_SEC)
            return True
        except (asyncio.TimeoutError, OSError):
            return False

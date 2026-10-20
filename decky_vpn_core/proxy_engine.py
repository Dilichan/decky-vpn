"""
Supervised proxy-protocol engine for decky-vpn (Hysteria 2 / sing-box).

Unlike WireGuard/AmneziaWG (fire-and-forget wg-quick/awg-quick), these
protocols run as a long-lived child process that owns a TUN device for the
lifetime of the connection. This mixin starts, supervises and stops them.
"""

import os
import re
import signal
import socket
import subprocess
import time
from pathlib import Path

import decky

from .core import *


# TUN address pool for injected Hysteria configs (RFC6598 CGNAT space).
_HYSTERIA_TUN_ADDR4 = "100.100.100.101/30"
_PROXY_READY_TIMEOUT_SEC = 8
_PROXY_STOP_TIMEOUT_SEC = 5


def _resolve_ipv4(host: str) -> list:
    """Resolve a hostname to its IPv4 addresses (best effort)."""
    try:
        infos = socket.getaddrinfo(host, None, family=socket.AF_INET)
        return sorted({info[4][0] for info in infos})
    except Exception:
        return []


def _hysteria_server_host(content: str) -> str | None:
    """Extract the bare server host from a Hysteria YAML (strip scheme/port)."""
    m = re.search(r"(?im)^\s*server\s*:\s*[\"']?([^\"'\s]+)", content)
    if not m:
        return None
    server = m.group(1).strip()
    server = re.sub(r"^[a-z0-9]+://", "", server, flags=re.I)  # drop scheme if any
    host = server.rsplit(":", 1)[0] if ":" in server and not server.endswith(":") else server
    return host.strip("[]") or None


def _prepare_hysteria_config(content: str, iface: str) -> str:
    """
    Return Hysteria YAML in TUN mode.

    If the user's config already declares a `tun:` block it is used as-is.
    Otherwise a system-VPN tun block is injected (full route, server excluded to
    avoid a routing loop) and the socks5/http proxy listeners are removed so a
    busy local port can never kill the tunnel.
    """
    if re.search(r"(?im)^\s*tun\s*:", content):
        return content

    server_ips = []
    host = _hysteria_server_host(content)
    if host:
        server_ips = _resolve_ipv4(host)

    exclude_lines = "".join(f"      - {ip}/32\n" for ip in server_ips)
    tun_block = (
        "\ntun:\n"
        f"  name: \"{iface}\"\n"
        "  mtu: 1500\n"
        "  timeout: 5m\n"
        "  address:\n"
        f"    ipv4: {_HYSTERIA_TUN_ADDR4}\n"
        "  route:\n"
        "    ipv4:\n"
        "      - 0.0.0.0/0\n"
    )
    if exclude_lines:
        tun_block += "    ipv4Exclude:\n" + exclude_lines

    # Pure text transform — no PyYAML dependency, so the plugin stays portable
    # regardless of which Python the Decky host runs the backend under. Drop the
    # socks5/http listener blocks (a busy local port must never kill the tunnel)
    # and append the TUN block. Verified to produce valid YAML for the native
    # Hysteria client config schema (flat top-level keys).
    stripped = re.sub(
        r"(?im)^[ \t]*(socks5|http)[ \t]*:[ \t]*\n(?:[ \t]+\S.*\n|[ \t]*\n)*",
        "",
        content,
    )
    return stripped.rstrip() + "\n" + tun_block


def _prepare_proxy_config(name: str, protocol: str, content: str) -> Path:
    """Write the run-time config the proxy process will use; return its path."""
    PROXY_STATE_DIR.mkdir(parents=True, exist_ok=True)
    PROXY_STATE_DIR.chmod(0o700)
    iface = _iface_from_name(name)
    if protocol == "hysteria":
        prepared = _prepare_hysteria_config(content, iface)
        suffix = ".yaml"
    else:  # singbox — already a full TUN config
        prepared = content
        suffix = ".json"
    run_path = PROXY_STATE_DIR / f"{iface}{suffix}"
    run_path.write_text(prepared)
    run_path.chmod(0o600)
    return run_path


def _is_our_proxy_process(pid: int) -> bool:
    """The PID runs the plugin's own hysteria/sing-box binary (a pidfile is never trusted alone)."""
    try:
        exe = Path(os.readlink(f"/proc/{pid}/exe"))
    except OSError:
        return False
    return exe.name in ("hysteria", "sing-box") and _PLUGIN_DIR.resolve() in exe.parents


def _stop_proxy_process(name: str, reason: str = "stop") -> bool:
    """Terminate the supervised proxy process for `name` if running."""
    pid = _proxy_read_pid(name)
    pidfile = _proxy_pidfile(name)
    if pid is None or not _is_our_proxy_process(pid):
        if pid is not None:
            _debug("proxy.stop.not_ours", name=name, pid=pid, reason=reason)
        try:
            pidfile.unlink()
        except Exception:
            pass
        return False
    _debug("proxy.stop", name=name, pid=pid, reason=reason)
    for sig in (signal.SIGTERM, signal.SIGKILL):
        try:
            # Its own process group only (started with start_new_session).
            if os.getpgid(pid) == pid:
                os.killpg(pid, sig)
            else:
                os.kill(pid, sig)
        except ProcessLookupError:
            break
        except Exception:
            break
        deadline = time.monotonic() + _PROXY_STOP_TIMEOUT_SEC
        while time.monotonic() < deadline:
            if not _pid_alive(pid):
                break
            time.sleep(0.2)
        if not _pid_alive(pid):
            break
    try:
        pidfile.unlink()
    except Exception:
        pass
    return True


class ProxyEngineMixin:
    """Start/stop/supervise Hysteria 2 and sing-box TUN tunnels."""

    async def _proxy_up(self, name: str, protocol: str, content: str) -> dict:
        if not PROXY_PROTOCOLS_ENABLED:
            return {"ok": False, "error": PROXY_PAUSED_ERROR}
        tool = _proxy_tool_for(protocol)
        if not _tool_available(tool):
            return {"ok": False, "error": f"{tool} not found — check bin/ directory"}

        # Refuse if an unrelated external VPN interface is up.
        active = _get_active_ifaces()
        external = active - _plugin_iface_candidates()
        if external:
            msg = "Another VPN interface is active: " + ", ".join(sorted(external))
            _debug("proxy.up.external_active", name=name, error=msg)
            return {"ok": False, "error": msg}

        # Only one plugin tunnel at a time: stop any other proxy + wg/awg.
        for other in _proxy_running_names():
            if other != _iface_from_name(name):
                _stop_proxy_process(other, reason="proxy.up.replace")
        _stop_proxy_process(name, reason="proxy.up.restart")

        try:
            run_path = _prepare_proxy_config(name, protocol, content)
        except Exception as e:
            _debug("proxy.up.prepare_fail", name=name, error=str(e))
            return {"ok": False, "error": f"failed to prepare config: {_sanitize_output(str(e))}"}

        iface = _iface_from_name(name)
        cmd = _resolve_cmd(_proxy_cmd_for(protocol, run_path))
        logfile = _proxy_logfile(name)
        _debug("proxy.up.start", name=name, protocol=protocol, tool=tool, cmd=cmd)
        try:
            log_fh = open(logfile, "w")
            proc = subprocess.Popen(
                cmd,
                stdout=log_fh,
                stderr=subprocess.STDOUT,
                start_new_session=True,
                env=_command_env(),
            )
        except Exception as e:
            _debug("proxy.up.spawn_fail", name=name, error=str(e))
            return {"ok": False, "error": f"failed to start {tool}: {_sanitize_output(str(e))}"}

        _proxy_pidfile(name).write_text(str(proc.pid))

        # Wait until the process is up: for hysteria the TUN appears only after a
        # successful handshake, so a live process + tun (or a short grace) means
        # connected; an early exit means failure (read the log tail for why).
        deadline = time.monotonic() + _PROXY_READY_TIMEOUT_SEC
        while time.monotonic() < deadline:
            if proc.poll() is not None:
                tail = _proxy_log_tail(name)
                _debug("proxy.up.exited_early", name=name, rc=proc.returncode, log=tail)
                _stop_proxy_process(name, reason="proxy.up.failed")
                return {"ok": False, "error": tail or f"{tool} exited with code {proc.returncode}"}
            if iface in _get_active_ifaces() or _proxy_tun_for(name, protocol) in _get_active_ifaces():
                break
            time.sleep(0.3)

        if proc.poll() is not None:
            tail = _proxy_log_tail(name)
            _stop_proxy_process(name, reason="proxy.up.failed")
            return {"ok": False, "error": tail or f"{tool} exited with code {proc.returncode}"}

        _setting_set("active_config", name)
        _setting_set("active_iface", _proxy_tun_for(name, protocol))
        _set_vpn_wanted(True)
        decky.logger.info(f"proxy_up OK: {name} ({protocol})")
        _debug("proxy.up.ok", name=name, protocol=protocol, pid=proc.pid)
        return {"ok": True, "output": ""}

    async def _proxy_down(self, name: str) -> dict:
        stopped = _stop_proxy_process(name, reason="proxy.down")
        _set_vpn_wanted(False)
        _setting_set("active_iface", None)
        decky.logger.info(f"proxy_down OK: {name} (stopped={stopped})")
        _debug("proxy.down.ok", name=name, stopped=stopped)
        return {"ok": True, "output": ""}


def _proxy_tun_for(name: str, protocol: str) -> str:
    """Best-effort TUN interface name for a proxy config."""
    # Hysteria uses the injected tun name (= iface). sing-box auto-names its tun
    # (often tunN); we fall back to the config-derived iface for settings only.
    return _iface_from_name(name)


def _proxy_log_tail(name: str, limit: int = 400) -> str:
    try:
        text = _proxy_logfile(name).read_text(errors="replace")
        return _sanitize_output(text.strip()[-limit:])
    except Exception:
        return ""

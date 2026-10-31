"""Low-level tunnel up/down, serialized by the tunnel lock.

The UIs use the user-level switch in control_api.py; these methods only bring
one profile's tunnel up or down.
"""

import time
from pathlib import Path

import decky

from .core import *


class TunnelApiMixin:
    """Serialized connect and disconnect operations."""

    async def vpn_up(self, name: str) -> dict:
        """Serialized public connect entrypoint used by QAM/tray/watchdog."""
        async with self._get_tunnel_lock():
            return await self._vpn_up_locked(name)

    def _load_profile(self, name: str, event: str) -> tuple[str, str] | dict:
        """(raw text, protocol) of a saved profile, or an error result for the caller."""
        label = _profile_label(Path(name).name)
        try:
            # Regular files only, never through a symlink (see _configs_dir).
            raw = _read_config(name)
        except FileNotFoundError:
            _debug(f"{event}.not_found", name=name)
            return {"ok": False, "error": f"Профиль не найден: {label}"}
        except Exception as e:
            _debug(f"{event}.read_fail", name=name, error=str(e))
            return {"ok": False, "error": f"Не удалось прочитать профиль «{label}»"}
        return raw, _config_protocol(raw, name)

    def _normalized_profile(self, name: str, raw: str, event: str) -> str | dict:
        """Normalized INI text; the file is rewritten (atomically) if normalizing changed it."""
        try:
            content, source_kind, removed_empty = _normalize_config_content(raw)
        except Exception as e:
            _debug(f"{event}.decode_fail", name=name, error=str(e))
            return {"ok": False, "error": f"Профиль «{_profile_label(name)}» повреждён — добавьте его заново"}
        _debug(
            f"{event}.config",
            name=name,
            source_kind=source_kind,
            before_summary=_config_summary(raw),
            after_summary=_config_summary(content),
            removed_empty_awg_keys=removed_empty,
        )
        if content != raw:
            try:
                _write_config(name, content)
                _invalidate_config_cache(name)
                decky.logger.info(f"{event}: normalized config {name}")
            except Exception as e:
                _debug(f"{event}.normalize_write_fail", name=name, error=str(e))
        return content

    async def _vpn_up_locked(self, name: str) -> dict:
        """
        Bring up the tunnel for `name`.
        Any other plugin tunnel goes down first (two WireGuard interfaces must
        not run at once); if this profile's own tunnel is up, it is restarted
        with a proper `down`, so its routing rules do not pile up.
        """
        if not _plugin_enabled():
            _debug("vpn.up.plugin_disabled", name=name)
            return {"ok": False, "error": "Плагин выключен"}
        _debug("vpn.up.request", name=name, persisted_active=_setting_get("active_config"), mode=_mode_evidence())
        loaded = self._load_profile(name, "vpn.up")
        if isinstance(loaded, dict):
            return loaded
        raw, protocol = loaded

        # Dispatch supervised proxy protocols (Hysteria 2 / sing-box) before the
        # WireGuard/AmneziaWG path — they use a long-running process, not wg-quick.
        if _is_proxy_protocol(protocol):
            if not PROXY_PROTOCOLS_ENABLED:
                _debug("vpn.up.proxy_paused", name=name, protocol=protocol)
                return {"ok": False, "error": PROXY_PAUSED_ERROR}
            return await self._proxy_up(name, protocol, raw)

        content = self._normalized_profile(name, raw, "vpn.up")
        if isinstance(content, dict):
            return content
        tool = _quick_cmd_for(content)
        target_iface = _iface_from_name(name)
        _debug(
            "vpn.up.tool_selected",
            name=name,
            tool=tool,
            target_iface=target_iface,
            tool_available=_tool_available(tool),
        )

        if not _tool_available(tool):
            return {"ok": False, "error": f"Не найден {tool} — переустановите плагин"}

        configs = await self.list_configs()
        active_ifaces = _get_active_ifaces()
        plugin_candidates = _plugin_iface_candidates(configs)
        external_ifaces = active_ifaces - plugin_candidates
        _debug(
            "vpn.up.active_ifaces",
            active_ifaces=sorted(active_ifaces),
            plugin_candidates=sorted(plugin_candidates),
            external_ifaces=sorted(external_ifaces),
            target_iface=target_iface,
        )
        if external_ifaces:
            msg = f"Работает другой VPN ({', '.join(sorted(external_ifaces))}). Выключите его, чтобы подключиться."
            _debug("vpn.up.external_active", error=msg)
            return {"ok": False, "error": msg}

        for conf_name in configs:
            ifaces = _config_iface_candidates(conf_name)
            if not (ifaces & active_ifaces):
                continue
            try:
                other_content, _, _ = _normalize_config_content(_read_config(conf_name))
                other_tool = _quick_cmd_for(other_content)
                decky.logger.info(f"vpn_up: tearing down existing tunnel {conf_name}")
                _debug("vpn.up.teardown_existing", conf_name=conf_name, ifaces=sorted(ifaces), tool=other_tool,
                       restart=(conf_name == Path(name).name))
                with _quick_config(conf_name, other_content) as other_quick_path:
                    _run([other_tool, "down", str(other_quick_path)], timeout=20)
            except Exception as e:
                _debug("vpn.up.teardown_fail", conf_name=conf_name, error=str(e))

        for leftover in (_get_active_ifaces() & (plugin_candidates | {target_iface})):
            _debug("vpn.up.force_del", iface=leftover, is_target=(leftover == target_iface))
            _release_dns_for_iface(leftover)
            _run(["ip", "link", "delete", "dev", leftover], timeout=10)

        # AmneziaVPN's Linux client supplies MTU=1376 when no MTU is set.
        # Make the same choice in the temporary AWG config; never change
        # the saved profile or the system Wi-Fi MTU.
        runtime_content = _awg_runtime_config(content) if tool == "awg-quick" else content
        if runtime_content != content:
            _debug("vpn.up.awg_default_mtu", name=name, mtu=_AWG_DESKTOP_DEFAULT_MTU)
        with _quick_config(name, runtime_content) as quick_path:
            _debug("vpn.up.quick_path", name=name, quick_path=quick_path)
            rc, out, err = _run([tool, "up", str(quick_path)], timeout=20)
        if rc == 0:
            _setting_set("active_config", name)
            _setting_set("active_iface", target_iface)
            _set_vpn_wanted(True)
            self._tunnel_up_since = {target_iface: time.monotonic()}
            # A new tunnel: its health is judged afresh (status_api).
            self._health_tracks().pop(target_iface, None)
            getattr(self, "_kernel_handshake_seen", {}).pop(target_iface, None)
            decky.logger.info(f"vpn_up OK: {name}")
            _debug("vpn.up.ok", name=name, output=out)
            return {"ok": True, "output": out}
        decky.logger.error(f"vpn_up FAIL {name}: {err}")
        _debug("vpn.up.fail", name=name, rc=rc, stdout=out, stderr=err)
        return {"ok": False, "error": _up_error_text(name, err or out), "details": _sanitize_output(err or out)}

    async def vpn_down(self, name: str) -> dict:
        """Serialized public disconnect entrypoint used by QAM/tray/watchdog."""
        async with self._get_tunnel_lock():
            return await self._vpn_down_locked(name)

    async def _vpn_down_locked(self, name: str) -> dict:
        """Tear down the VPN tunnel for the given config filename."""
        _debug("vpn.down.request", name=name, persisted_active=_setting_get("active_config"))
        loaded = self._load_profile(name, "vpn.down")
        if isinstance(loaded, dict):
            return loaded
        raw, protocol = loaded

        # Dispatch supervised proxy protocols (Hysteria 2 / sing-box).
        if _is_proxy_protocol(protocol):
            return await self._proxy_down(name)

        content = self._normalized_profile(name, raw, "vpn.down")
        if isinstance(content, dict):
            return content
        tool = _quick_cmd_for(content)
        _debug(
            "vpn.down.tool_selected",
            name=name,
            tool=tool,
            iface=_iface_from_name(name),
            tool_available=_tool_available(tool),
        )

        if not _tool_available(tool):
            return {"ok": False, "error": f"Не найден {tool} — переустановите плагин"}

        foreign = _foreign_vpn_ifaces()
        with _quick_config(name, content, keep_shared_rules=bool(foreign)) as quick_path:
            _debug("vpn.down.quick_path", name=name, quick_path=quick_path, foreign=sorted(foreign))
            rc, out, err = _run([tool, "down", str(quick_path)], timeout=20)
        if rc != 0:
            candidates = _config_iface_candidates(name) | {_setting_get("active_iface")}
            remaining = _get_active_ifaces() & {iface for iface in candidates if iface}
            _debug("vpn.down.fallback", failed_rc=rc, stderr=err, remaining=sorted(remaining))
            for ext_iface in remaining:
                _release_dns_for_iface(ext_iface)
                rc2, _, err2 = _run(["ip", "link", "delete", "dev", ext_iface], timeout=10)
                _debug("vpn.down.force_del", iface=ext_iface, rc=rc2, err=err2)
            if not (_get_active_ifaces() & {iface for iface in candidates if iface}):
                rc = 0
                out = f"force-removed: {sorted(remaining)}"
                err = ""
        if rc == 0:
            _set_vpn_wanted(False)
            _setting_set("active_iface", None)
            decky.logger.info(f"vpn_down OK: {name}")
            _debug("vpn.down.ok", name=name, output=out)
            return {"ok": True, "output": out}
        decky.logger.error(f"vpn_down FAIL {name}: {err}")
        _debug("vpn.down.fail", name=name, rc=rc, stdout=out, stderr=err)
        return {"ok": False, "error": "Не удалось отключить VPN", "details": _sanitize_output(err or out)}


def _profile_label(name: str) -> str:
    return name[:-5] if name.lower().endswith(".conf") else name


def _up_error_text(name: str, output: str) -> str:
    """Recognize network failures; do not misdiagnose them as corrupt profiles.

    In particular, low DHCP-provided Wi-Fi MTU can force awg-quick's automatic
    tunnel MTU below IPv6's 1280 minimum. The IPv6 default route then fails
    even if an IPv4 handshake would otherwise be possible. Do not silently
    strip IPv6 AllowedIPs: doing so changes the user's routing/security policy.
    """
    profile = _profile_label(Path(name).name)
    low = (output or "").lower()
    if "name or service not known" in low or "temporary failure in name resolution" in low:
        return f"Нет интернета: не удаётся найти сервер профиля «{profile}»"
    if "network is unreachable" in low:
        return "Нет интернета"
    if "rt netlink" in low or "rtnetlink" in low:
        if "ip -6 route add" in low and ("no such device" in low or "invalid argument" in low):
            match = re.search(r"(?im)\bip link set mtu (\d+) up dev\b", output or "")
            if match and int(match.group(1)) < 1280:
                return ("Не удалось настроить IPv6: MTU VPN меньше 1280. "
                        "Проверьте MTU Wi-Fi и значение MTU, выданное роутером через DHCP. "
                        "IPv6 в профиле не изменён.")
            return ("Не удалось создать IPv6-маршрут VPN. "
                    "Проверьте IPv6 на устройстве и сетевые настройки; профиль не изменён.")
    return f"Не удалось подключить профиль «{profile}». Проверьте файл профиля."

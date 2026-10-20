"""Config-management API methods exposed to the Decky frontend."""

import os
import re
import stat
from pathlib import Path

from .core import *

# A WireGuard/AmneziaWG profile as wg-quick reads it: both section headers
# (parse_options in wg-quick/linux.bash matches "[Interface]" exactly).
_SECTION_RE = {name: re.compile(rf"(?m)^[ \t]*\[{name}\][ \t]*$") for name in ("Interface", "Peer")}


def _looks_like_profile(content: str) -> bool:
    return all(regex.search(content) for regex in _SECTION_RE.values())


class ConfigApiMixin:
    """Saved config import, selection, and deletion methods."""

    async def list_configs(self) -> list:
        """Return sorted list of saved config filenames."""
        return _saved_config_names()

    async def list_configs_typed(self) -> list:
        """Return sorted [{name, is_awg, protocol}] for each saved config."""
        result = []
        for name in _saved_config_names():
            try:
                protocol = _config_protocol(_read_config(name), name)
            except Exception:
                protocol = "wg"
            result.append({"name": name, "is_awg": protocol == "awg", "protocol": protocol})
        return result

    async def add_config(self, name: str, content: str) -> dict:
        """
        Save a profile (mode 600: it holds a private key). Only WireGuard /
        AmneziaWG configs and Amnezia vpn:// links are accepted. The result says
        `replaced: True` when a profile of that name existed and was updated.
        """
        name = str(name or "")
        content = str(content or "")
        # Base name only, no path characters, no leading dot (hidden files are not listed).
        safe_name = re.sub(r"[^\w\-.]", "_", Path(name).name).lstrip(".") or "profile"
        protocol = _config_protocol(content, safe_name)
        _debug(
            "config.add.start",
            requested_name=name,
            safe_name=safe_name,
            protocol=protocol,
            input_summary=_config_summary(content) if not _is_proxy_protocol(protocol) else {"bytes": len(content)},
        )

        # Supervised proxy protocols (Hysteria 2 / sing-box): stored verbatim
        # with their native extension; no WireGuard normalization.
        if _is_proxy_protocol(protocol) and not PROXY_PROTOCOLS_ENABLED:
            _debug("config.add.proxy_paused", requested_name=name, protocol=protocol)
            return {"ok": False, "error": PROXY_PAUSED_ERROR}
        if _is_proxy_protocol(protocol):
            ext = ".yaml" if protocol == "hysteria" else ".json"
            base = safe_name
            for e in (".conf", ".yaml", ".yml", ".json"):
                if base.lower().endswith(e):
                    base = base[: -len(e)]
                    break
            return self._save_profile((base or "config") + ext, content, {"protocol": protocol})

        try:
            content, source_kind, removed_empty = _normalize_config_content(content)
        except Exception as e:
            _debug("config.add.decode_fail", requested_name=name, error=_sanitize_output(str(e)))
            return {"ok": False, "error": "Не удалось прочитать ссылку vpn:// — скопируйте её заново"}
        if not _looks_like_profile(content):
            _debug("config.add.not_a_profile", requested_name=name, summary=_config_summary(content))
            return {"ok": False, "error": "Это не профиль WireGuard или AmneziaWG: нет секций [Interface] и [Peer]"}

        if source_kind == "amnezia_vpn":
            lower_name = safe_name.lower()
            if lower_name.endswith(".vpn.conf"):
                safe_name = safe_name[:-9] + ".conf"
            elif lower_name.endswith(".vpn"):
                safe_name = safe_name[:-4]
        if not safe_name.endswith(".conf"):
            safe_name += ".conf"
        return self._save_profile(safe_name, content, {
            "source_kind": source_kind,
            "removed_empty_awg_keys": removed_empty,
            "output_summary": _config_summary(content),
        })

    def _save_profile(self, safe_name: str, content: str, details: dict) -> dict:
        try:
            existing = _config_file_stat(safe_name)
        except OSError:
            existing = None
        # Only a regular file was a profile (a symlink there is not, SPEC-6.12).
        replaced = bool(existing and stat.S_ISREG(existing.st_mode))
        try:
            # Atomic and never through a symlink: root writes into a dir the
            # desktop user owns.
            _write_config(safe_name, content)
            _invalidate_config_cache(safe_name)
        except Exception as e:
            _debug("config.add.write_fail", name=safe_name, error=str(e))
            return {"ok": False, "error": "Не удалось сохранить профиль"}
        _debug("config.add.saved", name=safe_name, replaced=replaced, **details)
        return {"ok": True, "name": safe_name, "replaced": replaced}

    async def delete_config(self, name: str) -> dict:
        """
        Delete a saved config. If its tunnel is up it goes down first; deleting
        the selected profile clears the selection and turns the VPN switch off.
        """
        name = _profile_file_name(name)
        try:
            present = bool(name) and _config_file_stat(name) is not None
        except OSError:
            present = False
        if not present:
            _debug("config.delete.not_found", name=name)
            return {"ok": False, "error": "Профиль не найден"}
        if _config_active(name):
            _debug("config.delete.active_down", name=name)
            down = await self.vpn_down(name)
            if not down.get("ok"):
                return {"ok": False, "error": "Не удалось отключить VPN перед удалением профиля"}
        try:
            _debug("config.delete.start", name=name, active_config=_setting_get("active_config"))
            _cleanup_quick_config(name)
            _unlink_config(name)  # a symlink itself, never its target
            _invalidate_config_cache(name)
            if _setting_get("active_config") == name:
                _setting_set("active_config", None)
                _set_vpn_wanted(False)
            _debug("config.delete.ok", name=name)
            return {"ok": True}
        except Exception as e:
            _debug("config.delete.fail", name=name, error=str(e))
            return {"ok": False, "error": "Не удалось удалить профиль"}

    async def import_config_from_path(self, path: str) -> dict:
        """
        Import the file the user picked. The plugin runs as root, so it reads
        only what the desktop user could read themselves: a regular file (no
        FIFO, device or directory) of at most 256 KiB, with read permission for
        that user. Never raises: the file picker gets {"ok": False, ...}.
        """
        source_path = Path(str(path or ""))
        _debug("config.import.start", basename=source_path.name, suffixes=source_path.suffixes)
        try:
            fd = os.open(source_path, os.O_RDONLY | os.O_NONBLOCK | getattr(os, "O_CLOEXEC", 0))
        except FileNotFoundError:
            return {"ok": False, "error": "Файл не найден"}
        except (OSError, ValueError, TypeError) as e:  # ValueError: a NUL byte in the path
            _debug("config.import.fail", basename=source_path.name, error=str(e))
            return {"ok": False, "error": "Не удалось открыть файл"}
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode):
                return {"ok": False, "error": "Это не файл профиля"}
            if not _readable_by_desktop_user(info):
                _debug("config.import.denied", basename=source_path.name, uid=info.st_uid, mode=oct(info.st_mode))
                return {"ok": False, "error": "Нет доступа к файлу"}
            # Read through the descriptor that was checked (/proc/self/fd/N),
            # so the file cannot be swapped after the check.
            content = _read_text_file(Path(f"/proc/self/fd/{fd}"), follow_symlinks=True)
        except ConfigFileError as e:
            _debug("config.import.fail", basename=source_path.name, error=str(e))
            message = "Файл слишком большой для профиля" if "large" in str(e) else "Это не текстовый файл профиля"
            return {"ok": False, "error": message}
        except Exception as e:
            _debug("config.import.fail", basename=source_path.name, error=str(e))
            return {"ok": False, "error": "Не удалось прочитать файл"}
        finally:
            os.close(fd)
        result = await self.add_config(source_path.name, content)
        _debug("config.import.result", basename=source_path.name, result=result)
        return result

    async def get_import_dir(self) -> dict:
        """Where the file picker starts: the desktop user's home."""
        return {"ok": True, "path": _DESKTOP_HOME}

    async def set_active_config(self, name: str) -> dict:
        """Persist the selected config name across plugin restarts."""
        _debug("config.active.set", previous=_setting_get("active_config"), next=name)
        _setting_set("active_config", name)
        return {"ok": True}

    async def get_active_config(self) -> dict:
        """Return the persisted active config name."""
        name = _setting_get("active_config")
        _debug("config.active.get", name=name)
        return {"ok": True, "name": name}

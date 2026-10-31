"""
decky-vpn backend — runs as root under Decky Loader.
Manages WireGuard and AmneziaWG tunnels via wg-quick / awg-quick.
"""

import decky
import asyncio
import contextlib
import errno
import fnmatch
import os
import pwd
import socket
import stat
import subprocess
import signal
import re
import secrets
import shutil
import hashlib
import base64
import json
import time
import zlib
from datetime import datetime
from pathlib import Path


# ── Paths ────────────────────────────────────────────────────────────────────

# DECKY_PLUGIN_RUNTIME_DIR  →  /home/deck/homebrew/data/<plugin-name>
_RUNTIME_DIR = Path(os.environ.get("DECKY_PLUGIN_RUNTIME_DIR", "/tmp/decky-vpn"))
CONFIGS_DIR = _RUNTIME_DIR / "configs"

# Root-owned runtime state: per-command wg-quick configs (key copies), proxy
# pidfiles and the tray socket. Not in the plugin data dir above: Decky gives
# that dir to the desktop user, who could swap anything in it for a symlink
# (or a pidfile naming another process) for root to follow. /run is tmpfs, so
# key copies never outlive a reboot.
_STATE_DIR = Path(os.environ.get("DECKY_VPN_STATE_DIR", "/run/decky-vpn"))
RUN_CONFIGS_DIR = _STATE_DIR / "run"
# Where versions up to 1.2.0 kept that state (removed on start).
_LEGACY_STATE_PATHS = (_RUNTIME_DIR / "run", _RUNTIME_DIR / "proxy", _RUNTIME_DIR / "tray.sock")

# The desktop user Decky runs for (decky.pyi: DECKY_USER, DECKY_USER_HOME).
_DESKTOP_USER = os.environ.get("DECKY_USER") or "deck"
_DESKTOP_HOME = os.environ.get("DECKY_USER_HOME") or f"/home/{_DESKTOP_USER}"

# System state read directly instead of spawning ip/wg/awg/loginctl every few
# seconds (tests point these at fake trees).
_SYS_NET_DIR = Path("/sys/class/net")
_UAPI_SOCKET_DIRS = (Path("/var/run/wireguard"), Path("/var/run/amneziawg"))
_LOGIND_SESSIONS_DIR = Path("/run/systemd/sessions")
_PROC_DIR = Path("/proc")

# DECKY_PLUGIN_SETTINGS_DIR → /home/deck/homebrew/settings/<plugin-name>
# Used by SettingsManager to persist active config selection across restarts.
SETTINGS_DIR = os.environ.get("DECKY_PLUGIN_SETTINGS_DIR", "/tmp/decky-vpn-settings")

# bin/ bundled inside the plugin — wg, wg-quick, awg, awg-quick live here.
# Prepend to PATH so subprocess calls find bundled tools first.
_PLUGIN_DIR = Path(os.environ.get("DECKY_PLUGIN_DIR", str(Path(__file__).parent)))
_BIN_DIR = _PLUGIN_DIR / "bin"
_SYSTEM_PATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
_COMMAND_PATH = str(_BIN_DIR) + ":" + _SYSTEM_PATH
os.environ["PATH"] = _COMMAND_PATH
_VERBOSE_LOGS = os.environ.get("DECKY_VPN_VERBOSE", "1") != "0"
_DEBUG_MIRROR_TO_DECKY = os.environ.get("DECKY_VPN_MIRROR_DEBUG", "0") == "1"
_DEBUG_SEQ = 0
_LAST_STATUS_SIGNATURE = None
_DEBUG_LOG_FILE = _RUNTIME_DIR / "debug.log"
_DEBUG_LOG_MAX_LINES = 100
_DEBUG_LINES = None
_TOOL_PATH_CACHE: dict[str, str | None] = {}
_CONFIG_CANDIDATE_CACHE: dict[str, tuple[tuple[int, int], tuple[str, ...]]] = {}
_PLUGIN_ENABLED_SETTING = "plugin_enabled"
# The user's VPN switch: True while they want the plugin's VPN on. Kept under
# its historic key, so settings from older versions keep their meaning.
_VPN_WANTED_SETTING = "vpn_was_active"
_TRAY_SOCKET = _STATE_DIR / "tray.sock"
_TRAY_AGENT = _PLUGIN_DIR / "tray_agent.py"
_MODE_STABLE_SAMPLES = 2
_WATCHDOG_INTERVAL_SEC = 3
# While a new Gaming/Desktop mode waits for its second sample, sample sooner,
# so the tray appears or goes away about a second after the switch.
_MODE_CONFIRM_SEC = 1

# Sleep and tunnel health (lifecycle.py, status_api.py).
# A jump of CLOCK_BOOTTIME over CLOCK_MONOTONIC at least this big is a resume.
_RESUME_MIN_SLEEP_SEC = 2
# The watchdog reads a userspace tunnel's counters at most this often; status
# calls reuse a reading younger than _HEALTH_CACHE_SEC.
_HEALTH_SAMPLE_SEC = 10
_HEALTH_CACHE_SEC = 2
# A tunnel that has worked is stalled when nothing came back from the server
# for _STALL_RX_SILENCE_SEC while at least _STALL_TX_MIN_BYTES went out (more
# than persistent keepalives), or while anything went out and the last
# handshake is older than the session keys can live (RejectAfterTime + two
# RekeyTimeouts + _STALL_HANDSHAKE_SLACK_SEC). WireGuard's own retry fires
# after KeepaliveTimeout + RekeyTimeout (15 s by default, ≤ 22 s for AWG
# timings), so a tunnel that heals itself is never restarted.
_STALL_RX_SILENCE_SEC = 40
_STALL_TX_MIN_BYTES = 1024
_STALL_HANDSHAKE_SLACK_SEC = 15
_WG_REJECT_AFTER_SEC = 180   # WireGuard protocol defaults (device/constants.go)
_WG_REKEY_TIMEOUT_SEC = 5
# Restarts of a stalled tunnel back off: 60 s, 120 s, 240 s … up to 30 min;
# 30 min without a stall start the count again.
_STALL_RESTART_BASE_SEC = 60
_STALL_RESTART_MAX_SEC = 1800

# ── Files ─────────────────────────────────────────────────────────────────────
# The plugin runs as root but its data and settings dirs belong to the desktop
# user. Root never writes through, chmods or reads configs via a symlink there.

_MAX_CONFIG_BYTES = 256 * 1024


class ConfigFileError(ValueError):
    """A file that cannot be a VPN profile (not a regular file, too big, not text)."""


_O_CLOEXEC = getattr(os, "O_CLOEXEC", 0)
_DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | _O_CLOEXEC


def _open_dir_nofollow(path: Path, create: bool = False, mode: int = 0o755) -> int:
    """An fd of directory `path`; a symlink there is refused (OSError), never followed."""
    try:
        return os.open(path, _DIR_FLAGS)
    except FileNotFoundError:
        if not create:
            raise
        try:
            os.mkdir(path, mode)  # fails on an existing symlink, never follows it
        except FileExistsError:
            pass
        return os.open(path, _DIR_FLAGS)


def _write_file_at(dir_fd: int, name: str, data: str, mode: int = 0o600, durable: bool = True):
    """Replace `name` in the directory `dir_fd` with `data`: temp file + rename,
    so a symlink at `name` is replaced, never followed, and readers see the old
    or the new file, never half. A regular file being replaced keeps its owner."""
    try:
        old = os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
        owner = (old.st_uid, old.st_gid) if stat.S_ISREG(old.st_mode) else None
    except FileNotFoundError:
        owner = None
    for _ in range(100):
        tmp = f".{name}.{secrets.token_hex(6)}.tmp"
        try:
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | _O_CLOEXEC, 0o600,
                         dir_fd=dir_fd)
            break
        except FileExistsError:
            continue
    else:
        raise FileExistsError(f"no free temp name for {name}")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(data)
            f.flush()
            os.fchmod(f.fileno(), mode)
            if owner:
                try:
                    os.fchown(f.fileno(), *owner)
                except PermissionError:
                    pass
            if durable:
                os.fsync(f.fileno())
        os.replace(tmp, name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
    except BaseException:
        try:
            os.unlink(tmp, dir_fd=dir_fd)
        except OSError:
            pass
        raise


def _write_file_atomic(path: Path, data: str, mode: int = 0o600, durable: bool = True):
    """_write_file_at for a path whose directory must not be a symlink either."""
    parent = _open_dir_nofollow(path.parent)
    try:
        _write_file_at(parent, path.name, data, mode, durable)
    finally:
        os.close(parent)


def _read_text_at(dir_fd: int | None, name, limit: int = _MAX_CONFIG_BYTES, follow_symlinks: bool = False) -> str:
    """Read a small text file without blocking (FIFOs) and, by default, without
    following a symlink. Raises ConfigFileError for anything that is not one."""
    flags = os.O_RDONLY | os.O_NONBLOCK | _O_CLOEXEC
    if not follow_symlinks:
        flags |= os.O_NOFOLLOW
    try:
        fd = os.open(name, flags, dir_fd=dir_fd)
    except OSError as e:
        if e.errno == errno.ELOOP:
            raise ConfigFileError("symlink") from e
        raise
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise ConfigFileError("not a regular file")
        if info.st_size > limit:
            raise ConfigFileError("file too large")
        chunks, total = [], 0
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            total += len(chunk)
            if total > limit:
                raise ConfigFileError("file too large")
            chunks.append(chunk)
    finally:
        os.close(fd)
    try:
        # Plain utf-8: a BOM stays in the text, so normalization can see and drop it.
        return b"".join(chunks).decode("utf-8")
    except UnicodeDecodeError as e:
        raise ConfigFileError("not a text file") from e


def _read_text_file(path: Path, limit: int = _MAX_CONFIG_BYTES, follow_symlinks: bool = False) -> str:
    """_read_text_at for a path; without follow_symlinks its directory must not be a symlink either."""
    if follow_symlinks:
        return _read_text_at(None, str(path), limit, follow_symlinks=True)
    parent = _open_dir_nofollow(path.parent)
    try:
        return _read_text_at(parent, path.name, limit)
    finally:
        os.close(parent)


@contextlib.contextmanager
def _configs_dir():
    """
    The profiles directory as an fd, reached without following a symlink at
    the plugin data dir or at configs/ — both belong to the desktop user, who
    could otherwise point configs/ at e.g. /etc/modprobe.d and have root write
    a *.conf there. All profile reads and writes go through this fd.
    """
    base = _open_dir_nofollow(_RUNTIME_DIR, create=True)
    try:
        try:
            fd = os.open("configs", _DIR_FLAGS, dir_fd=base)
        except FileNotFoundError:
            try:
                os.mkdir("configs", 0o755, dir_fd=base)
            except FileExistsError:
                pass
            fd = os.open("configs", _DIR_FLAGS, dir_fd=base)
    finally:
        os.close(base)
    try:
        yield fd
    finally:
        os.close(fd)


def _profile_file_name(name) -> str:
    """The base name a profile may have inside the configs dir ('' if none)."""
    base = Path(str(name or "")).name
    return "" if base in (".", "..") else base


def _read_config(name: str) -> str:
    """Text of a saved profile: a regular file in the configs dir, never via a symlink."""
    base = _profile_file_name(name)
    if not base:
        raise FileNotFoundError(name)
    with _configs_dir() as fd:
        return _read_text_at(fd, base)


def _write_config(name: str, text: str):
    """Save a profile atomically, mode 0600 from creation, never through a symlink."""
    base = _profile_file_name(name)
    if not base:
        raise ValueError("empty profile name")
    with _configs_dir() as fd:
        _write_file_at(fd, base, text, 0o600)


def _config_file_stat(name: str):
    """lstat of a profile name in the configs dir, None if nothing is there."""
    base = _profile_file_name(name)
    if not base:
        return None
    try:
        with _configs_dir() as fd:
            return os.stat(base, dir_fd=fd, follow_symlinks=False)
    except FileNotFoundError:
        return None


def _unlink_config(name: str):
    """Remove a profile entry (a symlink itself, never its target)."""
    base = _profile_file_name(name)
    if not base:
        raise FileNotFoundError(name)
    with _configs_dir() as fd:
        os.unlink(base, dir_fd=fd)


def _ensure_private_dir(path: Path, mode: int):
    """Create (if needed) a directory owned by this process with exactly `mode`."""
    path.mkdir(mode=mode, parents=True, exist_ok=True)
    info = os.lstat(path)
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid():
        raise RuntimeError(f"unsafe state directory: {path}")
    if stat.S_IMODE(info.st_mode) != mode:
        os.chmod(path, mode)


def _ensure_state_dirs():
    """/run/decky-vpn (0711: the tray connects to its socket), run/ and proxy/ (0700)."""
    _ensure_private_dir(_STATE_DIR, 0o711)
    _ensure_private_dir(RUN_CONFIGS_DIR, 0o700)
    _ensure_private_dir(PROXY_STATE_DIR, 0o700)


def _remove_legacy_state():
    """Drop run/, proxy/ and tray.sock that 1.2.0 and older kept in the data dir.
    Nothing in them is acted on: the files only get unlinked (never followed)."""
    for path in _LEGACY_STATE_PATHS:
        try:
            info = os.lstat(path)
        except FileNotFoundError:
            continue
        except OSError:
            continue
        try:
            if stat.S_ISDIR(info.st_mode):
                # rmtree walks by fd and never follows a symlink inside the tree.
                shutil.rmtree(path, ignore_errors=True)
            else:
                os.unlink(path)
        except OSError:
            pass


def _desktop_uid() -> int:
    try:
        return pwd.getpwnam(_DESKTOP_USER).pw_uid
    except KeyError:
        return 1000


def _readable_by_desktop_user(info: os.stat_result) -> bool:
    """Whether the desktop user could read a file with this stat (owner, group or other bits)."""
    try:
        entry = pwd.getpwnam(_DESKTOP_USER)
        uid, groups = entry.pw_uid, set(os.getgrouplist(_DESKTOP_USER, entry.pw_gid))
    except KeyError:
        uid, groups = 1000, {1000}
    mode = info.st_mode
    if info.st_uid == uid:
        return bool(mode & stat.S_IRUSR)
    if info.st_gid in groups:
        return bool(mode & stat.S_IRGRP)
    return bool(mode & stat.S_IROTH)


# ── Settings ──────────────────────────────────────────────────────────────────

try:
    from settings import SettingsManager

    class _SafeSettingsManager(SettingsManager):
        """Decky's SettingsManager whose commit cannot be redirected or torn.

        The stock commit() rewrites the file in place with open("w+"): it
        follows a symlink at that path (the settings dir belongs to the desktop
        user, the plugin runs as root) and leaves a truncated file if power is
        lost mid-write. Same file, same JSON layout, written atomically.
        """

        def commit(self):
            _write_file_atomic(Path(self.path), json.dumps(self.settings, indent=4, ensure_ascii=False), 0o644)

    _settings = _SafeSettingsManager(name="settings", settings_directory=SETTINGS_DIR)
    _settings.read()
    _HAS_SETTINGS = True
except Exception:
    _HAS_SETTINGS = False

def _setting_get(key: str, default=None):
    if _HAS_SETTINGS:
        try:
            return _settings.getSetting(key, default)
        except Exception:
            pass
    return default

def _setting_set(key: str, value):
    if _HAS_SETTINGS:
        try:
            _settings.setSetting(key, value)
            _settings.commit()
        except Exception:
            pass


def _plugin_enabled() -> bool:
    return bool(_setting_get(_PLUGIN_ENABLED_SETTING, True))


def _vpn_wanted() -> bool:
    return bool(_setting_get(_VPN_WANTED_SETTING, False))


def _set_vpn_wanted(value: bool):
    _setting_set(_VPN_WANTED_SETTING, bool(value))

# ── Helpers ──────────────────────────────────────────────────────────────────

# Full set of AmneziaWG-specific config keys: the key_match() list of
# amneziawg-tools v3.1.20260812 src/config.c minus the stock WireGuard keys.
AWG_KEYS = {
    "Jc", "Jmin", "Jmax",
    "S1", "S2", "S3", "S4",
    "H1", "H2", "H3", "H4",
    "I1", "I2", "I3", "I4", "I5",
    "AdvancedSecurity",
    # AWG 3+
    "HeaderProtectionKey", "ContentPaddingAddition",
    "RekeyAfterTime", "RekeyTimeout", "RejectAfterTime",
    "KeepaliveTimeout", "MaxHandshakeAttempts",
    "RandomTrailers", "DisableCookies",
}
# awg matches config keys case-insensitively (strncasecmp), so we do too.
_AWG_KEYS_LOWER = {key.lower() for key in AWG_KEYS}


def _is_awg_key(key: str) -> bool:
    return key.lower() in _AWG_KEYS_LOWER


def _is_awg_config(text: str) -> bool:
    """Return True if the config contains AmneziaWG-specific keys."""
    return any(_is_awg_key(key) for key in re.findall(r"^\s*(\w+)\s*=", text, re.MULTILINE))


# Secret keys: config form `Key = value` and `awg show` form `key name: value`.
# HeaderProtectionKey (AWG 3) is generated by `awg genkey`, so it's a key too.
_SECRET_INI_RE = re.compile(r"(?i)\b(PrivateKey|PresharedKey|HeaderProtectionKey)([ \t]*=[ \t]*)[^\s'\"`]+")
_SECRET_SHOW_RE = re.compile(r"(?i)\b(private key|preshared key|header protection key)([ \t]*:[ \t]*)[^\s'\"`]+")


def _sanitize_output(text: str) -> str:
    """Remove config secrets/native import payloads from command output.

    Matches anywhere in a line, not only at its start: awg echoes bad config
    lines inside messages like "Line unrecognized: `PrivateKey=...'".
    """
    if not text:
        return text
    text = re.sub(r"vpn://[A-Za-z0-9_=+/.-]+", "vpn://<redacted>", text)
    text = _SECRET_INI_RE.sub(r"\1\2<redacted>", text)
    text = _SECRET_SHOW_RE.sub(r"\1\2<redacted>", text)
    return text


def _output_text(value) -> str:
    if value is None:
        return ""
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")
    return str(value)


def _safe_log_value(value):
    """Return a JSON-safe, secret-safe, compact value for debug logs."""
    if isinstance(value, (bytes, bytearray)):
        # Decode first: str(b"...") would fold newlines into "\n" escapes and
        # hide `private key: …` lines from the line-based redaction.
        value = bytes(value).decode("utf-8", errors="replace")
    if isinstance(value, str):
        safe = _sanitize_output(value)
        return safe if len(safe) <= 8000 else safe[:8000] + "...<truncated>"
    if isinstance(value, (int, float, bool)) or value is None:
        return value
    if isinstance(value, Path):
        return str(value)
    if isinstance(value, (list, tuple, set)):
        return [_safe_log_value(item) for item in value]
    if isinstance(value, dict):
        return {str(key): _safe_log_value(val) for key, val in value.items()}
    return _safe_log_value(str(value))


def _debug(event: str, /, **fields):
    """Emit structured verbose diagnostics to Decky plugin logs and rotating file.

    `event` is positional-only: callers forward arbitrary detail dicts as
    **fields (the tray's "log" action), and one of them may be named "event".
    """
    if not _VERBOSE_LOGS:
        return
    global _DEBUG_SEQ, _DEBUG_LINES
    _DEBUG_SEQ += 1
    # The UI and the tray pass event names through: one event is one line.
    event = re.sub(r"[\x00-\x1f\x7f]", "?", str(event))[:120]
    safe_fields = {key: _safe_log_value(value) for key, value in fields.items()}
    try:
        payload = json.dumps(safe_fields, ensure_ascii=False, sort_keys=True)
    except Exception:
        payload = str(safe_fields)
    # json.dumps leaves NEL and the Unicode line/paragraph separators raw; text
    # tools (and str.splitlines) treat them as line breaks.
    payload = (payload.replace("\x85", "\\u0085").replace("\u2028", "\\u2028")
               .replace("\u2029", "\\u2029").replace("\n", "\\n").replace("\r", "\\r"))
    msg = f"debug#{_DEBUG_SEQ} {event}: {payload}"
    if _DEBUG_MIRROR_TO_DECKY:
        decky.logger.info(msg)
    # Rotating file — keep last _DEBUG_LOG_MAX_LINES lines
    try:
        _DEBUG_LOG_FILE.parent.mkdir(parents=True, exist_ok=True)
        ts = datetime.now().strftime("%m-%d %H:%M:%S")
        new_line = f"[{ts}] #{_DEBUG_SEQ} {event}: {payload}\n"
        if _DEBUG_LINES is None:
            try:
                previous = _read_text_file(_DEBUG_LOG_FILE, limit=4 * 1024 * 1024)
            except Exception:
                previous = ""
            # One entry per "\n": str.splitlines() would also split at U+2028 & co.
            _DEBUG_LINES = [line + "\n" for line in previous.split("\n") if line][-_DEBUG_LOG_MAX_LINES:]
        _DEBUG_LINES.append(new_line)
        if len(_DEBUG_LINES) > _DEBUG_LOG_MAX_LINES:
            _DEBUG_LINES = _DEBUG_LINES[-_DEBUG_LOG_MAX_LINES:]
        _write_file_atomic(_DEBUG_LOG_FILE, "".join(_DEBUG_LINES), 0o644, durable=False)
    except Exception:
        pass  # log failure must never crash the plugin


def _config_summary(content: str) -> dict:
    """Summarize a config without logging any values."""
    sections = []
    keys = []
    awg_keys = []
    empty_keys = []
    for idx, line in enumerate(content.splitlines(), 1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if stripped.startswith("[") and stripped.endswith("]"):
            sections.append(stripped)
            continue
        m = re.match(r"^\s*([A-Za-z0-9_]+)\s*=\s*(.*)$", line)
        if not m:
            continue
        key, value = m.group(1), m.group(2).strip()
        keys.append(key)
        if _is_awg_key(key):
            awg_keys.append(key)
        if value == "":
            empty_keys.append({"line": idx, "key": key})

    return {
        "bytes": len(content.encode("utf-8", errors="replace")),
        "lines": len(content.splitlines()),
        "sections": sections,
        "keys": keys,
        "awg_keys": awg_keys,
        "empty_keys": empty_keys,
        "type": "awg" if awg_keys else "wg",
        "has_interface": "[Interface]" in sections,
        "has_peer": "[Peer]" in sections,
        "starts_vpn_uri": content.lstrip().startswith("vpn://"),
    }


def _strip_empty_awg_keys(content: str) -> tuple[str, list]:
    """Drop blank AmneziaWG advanced keys, which awg setconf rejects."""
    removed = []
    kept_lines = []
    for idx, line in enumerate(content.splitlines(), 1):
        m = re.match(r"^(\s*)([A-Za-z0-9_]+)(\s*=\s*)(.*)$", line)
        if m and _is_awg_key(m.group(2)) and m.group(4).strip() == "":
            removed.append({"line": idx, "key": m.group(2)})
            continue
        kept_lines.append(line)
    return "\n".join(kept_lines).strip() + "\n", removed


def _decode_amnezia_vpn_payload(content: str) -> dict:
    """Decode Amnezia native vpn:// payload into its JSON object."""
    text = content.strip()
    if not text.startswith("vpn://"):
        raise ValueError("not an Amnezia vpn:// config")

    payload = text[len("vpn://"):].strip()
    compressed = base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4))

    # Amnezia uses Qt qCompress: 4-byte uncompressed size + zlib stream.
    try:
        decoded = zlib.decompress(compressed[4:])
    except Exception:
        decoded = zlib.decompress(compressed)
    return json.loads(decoded.decode("utf-8"))


def _amnezia_vpn_to_conf(content: str) -> str:
    """Convert Amnezia native vpn:// config into wg-quick/awg-quick .conf text."""
    data = _decode_amnezia_vpn_payload(content)

    for container in data.get("containers", []):
        for protocol in ("awg", "wireguard", "wg"):
            proto_data = container.get(protocol)
            if not isinstance(proto_data, dict):
                continue

            last_config = proto_data.get("last_config")
            if isinstance(last_config, str):
                last_config = json.loads(last_config)
            if isinstance(last_config, dict) and isinstance(last_config.get("config"), str):
                config = last_config["config"].strip()
                if "[Interface]" in config and "[Peer]" in config:
                    return config + "\n"

            config = proto_data.get("config")
            if isinstance(config, str) and "[Interface]" in config and "[Peer]" in config:
                return config.strip() + "\n"

    raise ValueError("Amnezia vpn:// payload does not contain WireGuard/AWG config")


def _normalize_config_content(content: str) -> tuple[str, str, list]:
    """Return normalized config text and its source kind.

    Line endings become LF and a UTF-8 BOM is dropped: wg-quick reads lines
    with bash `read`, so a trailing CR ends up inside every value.
    """
    content = content.lstrip("\ufeff").replace("\r\n", "\n").replace("\r", "\n")
    if content.lstrip().startswith("vpn://"):
        normalized, removed = _strip_empty_awg_keys(_amnezia_vpn_to_conf(content))
        return normalized, "amnezia_vpn", removed
    normalized, removed = _strip_empty_awg_keys(content.strip() + "\n")
    return normalized, "plain", removed


def _command_env() -> dict:
    """Return a clean environment for launching system VPN tools."""
    keep = {
        "HOME",
        "LANG",
        "LC_CTYPE",
        "LOGNAME",
        "TERM",
        "USER",
        "XDG_RUNTIME_DIR",
    }
    env = {key: value for key, value in os.environ.items() if key in keep and value}
    env["PATH"] = _COMMAND_PATH
    env["LC_ALL"] = "C"

    # Decky/CEF can carry library paths that make /bin/bash load incompatible
    # readline/ncurses libraries. wg-quick/awg-quick are bash scripts, so they
    # must run outside that inherited dynamic-loader environment.
    for key in list(env):
        if key.startswith("LD_"):
            env.pop(key, None)
    env.pop("BASH_ENV", None)
    env.pop("ENV", None)
    return env


def _resolve_cmd(cmd: list) -> list:
    """Resolve bundled tools to absolute paths while leaving args untouched."""
    if not cmd:
        return cmd
    resolved = list(cmd)
    executable = resolved[0]
    if "/" not in executable:
        tool_path = _tool_path(executable)
        if tool_path:
            resolved[0] = tool_path
    return resolved


def _tool_path(name: str) -> str | None:
    if name not in _TOOL_PATH_CACHE:
        _TOOL_PATH_CACHE[name] = shutil.which(name, path=_COMMAND_PATH)
    return _TOOL_PATH_CACHE[name]


def _tool_available(name: str) -> bool:
    return _tool_path(name) is not None


def _run(cmd: list, timeout: int = 15, debug: bool = True) -> tuple:
    """Run a command, return (returncode, stdout, stderr)."""
    resolved_cmd = _resolve_cmd(cmd)
    if debug:
        _debug("cmd.start", cmd=resolved_cmd, timeout=timeout)
    stdout_raw = ""
    stderr_raw = ""
    try:
        proc = subprocess.Popen(
            resolved_cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            env=_command_env(),
            start_new_session=True,
        )
        stdout_raw, stderr_raw = proc.communicate(timeout=timeout)
        stdout = _sanitize_output(_output_text(stdout_raw).strip())
        stderr = _sanitize_output(_output_text(stderr_raw).strip())
        if debug or proc.returncode != 0:
            _debug("cmd.finish", cmd=resolved_cmd, rc=proc.returncode, stdout=stdout, stderr=stderr)
        return proc.returncode, stdout, stderr
    except subprocess.TimeoutExpired as e:
        stdout_raw = e.stdout or stdout_raw
        stderr_raw = e.stderr or stderr_raw
        try:
            os.killpg(proc.pid, signal.SIGTERM)
        except Exception:
            pass
        try:
            stdout_raw, stderr_raw = proc.communicate(timeout=2)
        except subprocess.TimeoutExpired as e:
            stdout_raw = e.stdout or stdout_raw
            stderr_raw = e.stderr or stderr_raw
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except Exception:
                pass
            try:
                stdout_raw, stderr_raw = proc.communicate(timeout=2)
            except subprocess.TimeoutExpired as e:
                stdout_raw = e.stdout or stdout_raw
                stderr_raw = e.stderr or stderr_raw
                # Per official subprocess docs: after communicate() raises
                # TimeoutExpired, do NOT call wait() (pipe-deadlock risk) — use
                # another communicate() to reap the process and set returncode.
                # SIGKILL was already sent above, so this returns promptly.
                try:
                    proc.communicate(timeout=1)
                except Exception:
                    for stream in (getattr(proc, "stdout", None), getattr(proc, "stderr", None)):
                        try:
                            if stream:
                                stream.close()
                        except Exception:
                            pass
        stdout = _sanitize_output(_output_text(stdout_raw).strip())
        stderr = _sanitize_output(_output_text(stderr_raw).strip())
        _debug("cmd.timeout", cmd=resolved_cmd, timeout=timeout, stdout=stdout, stderr=stderr)
        return -1, stdout, "command timed out" + (f": {stderr}" if stderr else "")
    except Exception as e:
        err = _sanitize_output(str(e))
        _debug("cmd.exception", cmd=resolved_cmd, error=err)
        return -1, "", err


def _iface_from_name(name: str) -> str:
    """Config filename → kernel interface name (max 15 chars)."""
    stem = Path(name).stem
    iface = re.sub(r"[^a-zA-Z0-9_=+.-]", "_", stem).strip(".")
    if not iface:
        iface = "vpn"
    # Hash whenever the name had to be altered (e.g. Cyrillic "Дека" → "____"),
    # is too long, or isn't a WireGuard/AmneziaWG .conf (home.yaml must not take
    # home.conf's interface), so different configs never share one name.
    # Valid .conf stems stay as they are: tunnels already up keep their name.
    if len(iface) <= 15 and iface == stem and Path(name).suffix.lower() in ("", ".conf"):
        return iface
    digest = hashlib.sha1(name.encode("utf-8")).hexdigest()[:6]
    return f"{iface[:8]}-{digest}"


def _iface_candidates_for_config(name: str, content: str | None = None) -> set:
    """Return possible runtime interface names for a saved config."""
    candidates = {_iface_from_name(name)}
    if not content:
        return candidates

    for key in ("Name", "InterfaceName"):
        for match in re.finditer(rf"(?im)^\s*{key}\s*=\s*([A-Za-z0-9_=+.-]{{1,15}})\s*$", content):
            candidates.add(match.group(1).strip())
    return candidates


def _table_off(content: str) -> str | None:
    """The config with `Table = off` as the only Table line of [Interface] (None without [Interface])."""
    text = re.sub(r"(?im)^[ \t]*Table[ \t]*=.*\n?", "", content)
    text, found = re.subn(r"(?im)^([ \t]*\[Interface\][ \t]*)$", r"\1\nTable = off", text, count=1)
    return text if found else None


# Match the official AmneziaVPN Linux desktop client's default tunnel MTU.
# Mobile builds use 1280; Linux desktop uses 1376. Do not let awg-quick
# derive an unusable IPv6 MTU from a malformed DHCP Wi-Fi MTU option.
_AWG_DESKTOP_DEFAULT_MTU = 1376


def _awg_runtime_config(content: str) -> str:
    """Apply the desktop default MTU only to an AWG runtime config for 'up'.

    Respect an explicit MTU in [Interface], do not touch saved profiles,
    physical interfaces or IPv6 routing policy.
    """
    if not _is_awg_config(content):
        return content
    header = re.search(r"(?im)^[ \t]*\[Interface\][ \t]*(?:\r?\n|$)", content)
    if header is None:
        return content
    start = header.end()
    remaining = content[start:]
    next_section = re.search(r"(?m)^[ \t]*\[[^]\r\n]+\][ \t]*(?:\r?\n|$)", remaining)
    interface_body = remaining[:next_section.start()] if next_section else remaining
    if re.search(r"(?im)^[ \t]*MTU[ \t]*=", interface_body):
        return content
    newline = "\r\n" if "\r\n" in content else "\n"
    separator = "" if header.group().endswith("\n") else newline
    return content[:start] + separator + f"MTU = {_AWG_DESKTOP_DEFAULT_MTU}{newline}" + remaining


@contextlib.contextmanager
def _quick_config(name: str, content: str, keep_shared_rules: bool = False):
    """
    A private config file for one wg-quick/awg-quick command, removed afterwards.

    The tools name the interface after the file (basename without .conf, at
    most 15 characters), while profiles have friendly names, so the file is
    RUN_CONFIGS_DIR/<iface>.conf. It holds exactly the text the plugin read and
    checked, in a root-only dir, so nothing can be swapped in between.

    keep_shared_rules: another VPN is up. With a default route and
    `Table = auto`, `wg-quick down` deletes every `lookup <its table>` rule and
    every `suppress_prefixlength 0` rule (del_if in wg-quick/linux.bash),
    including identical rules that VPN relies on. With `Table = off` down only
    removes the interface, its DNS entry and its firewall table.
    """
    _ensure_state_dirs()
    path = RUN_CONFIGS_DIR / f"{_iface_from_name(name)}.conf"
    text = (_table_off(content) if keep_shared_rules else None) or content
    _write_file_atomic(path, text, 0o600, durable=False)
    try:
        yield path
    finally:
        _cleanup_quick_config(name)


def _uapi_range_hi(value: str) -> int | None:
    """Upper bound of an AmneziaWG timing value: "150-180" → 180, "180" → 180 (UintRange.ToString)."""
    parts = value.split("-")
    if len(parts) > 2 or not all(part.isdigit() for part in parts):
        return None
    return int(parts[-1])


def _uapi_stats(sock_path: Path) -> dict | None:
    """Peer state of a userspace WireGuard/AmneziaWG daemon, read over its UAPI socket.

    Cross-platform interface (wireguard.com/xplatform): send "get=1\n\n", read
    key=value lines up to the blank line after errno=. Returns
      handshake      the newest last_handshake_time_sec of the peers (0 = never)
      rx, tx         rx_bytes and tx_bytes summed over the peers
      reject_after   upper bound of AmneziaWG's reject_after_time (None: the default)
      rekey_timeout  upper bound of rekey_timeout (None: the default)
    or None unless the daemon answered errno=0. A socket error raises. Nothing
    of the reply is kept or logged (it contains the private key).
    """
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
        sock.settimeout(1)
        sock.connect(str(sock_path))
        sock.sendall(b"get=1\n\n")
        data = b""
        while not data.endswith(b"\n\n") and len(data) < 1024 * 1024:
            chunk = sock.recv(65536)
            if not chunk:
                break
            data += chunk
    stats = {"handshake": 0, "rx": 0, "tx": 0, "reject_after": None, "rekey_timeout": None}
    errno_seen = None
    for line in data.decode("utf-8", errors="replace").splitlines():
        key, _, value = line.partition("=")
        if key == "last_handshake_time_sec" and value.isdigit():
            stats["handshake"] = max(stats["handshake"], int(value))
        elif key in ("rx_bytes", "tx_bytes") and value.isdigit():
            stats[key[:2]] += int(value)
        elif key == "reject_after_time":
            stats["reject_after"] = _uapi_range_hi(value)
        elif key == "rekey_timeout":
            stats["rekey_timeout"] = _uapi_range_hi(value)
        elif key == "errno":
            errno_seen = value
    return stats if errno_seen == "0" else None


def _uapi_latest_handshake(sock_path: Path) -> int | None:
    """Newest peer handshake (unix time, 0 = never) from a UAPI socket; None unless errno=0."""
    stats = _uapi_stats(sock_path)
    return stats["handshake"] if stats else None


def _tunnel_stats(iface: str) -> dict | None:
    """_uapi_stats() of the userspace daemon serving `iface`.

    None for a kernel interface (no UAPI socket) and on any error. Starts no
    process, so the watchdog can ask every few seconds.
    """
    for directory in _UAPI_SOCKET_DIRS:
        sock_path = directory / f"{iface}.sock"
        try:
            if stat.S_ISSOCK(os.lstat(sock_path).st_mode):
                return _uapi_stats(sock_path)
        except FileNotFoundError:
            continue
        except Exception:
            return None
    return None


def _latest_handshake(iface: str, tool: str) -> int | None:
    """Newest peer handshake of `iface` (unix time, 0 = never), None if unknown.

    A userspace daemon (amneziawg-go, wireguard-go) answers on its UAPI socket
    without starting a process; a kernel interface is asked through `tool show`.
    """
    for directory in _UAPI_SOCKET_DIRS:
        sock_path = directory / f"{iface}.sock"
        try:
            if stat.S_ISSOCK(os.lstat(sock_path).st_mode):
                return _uapi_latest_handshake(sock_path)
        except FileNotFoundError:
            continue
        except Exception:
            return None
    if not _tool_available(tool):
        return None
    rc, out, _ = _run([tool, "show", iface, "latest-handshakes"], timeout=2, debug=False)
    if rc != 0:
        return None
    stamps = []
    for line in out.splitlines():
        parts = line.split()
        if len(parts) >= 2 and parts[-1].isdigit():
            stamps.append(int(parts[-1]))
    return max(stamps) if stamps else None


def _cleanup_quick_config(name: str):
    quick_path = RUN_CONFIGS_DIR / f"{_iface_from_name(name)}.conf"
    try:
        if quick_path.exists() or quick_path.is_symlink():
            quick_path.unlink()
    except Exception:
        pass


def _is_gaming_mode() -> bool:
    """Return True if SteamOS is currently in the gamescope session."""
    return bool(_mode_evidence().get("gaming"))


def _proc_mode_evidence() -> dict:
    """Return compact process evidence for the current SteamOS mode."""
    gamescope = []
    desktop = []
    steam = []
    gaming_names = {"gamescope", "gamescope-session", "start-gamescope"}
    desktop_names = {
        "plasmashell",
        "kwin_x11",
        "kwin_wayland",
        "startplasma-x11",
        "startplasma-wayland",
    }
    cmdline_names = {
        "sddm-helper",
        "sddm-helper-sta",
        "systemctl",
        "sh",
        "bash",
        "start-gamescope",
        "startplasma-x11",
        "startplasma-wayland",
    }
    try:
        for entry in _PROC_DIR.iterdir():
            if not entry.name.isdigit():
                continue
            try:
                comm = (entry / "comm").read_text().strip()
            except OSError:
                continue

            pid_comm = f"{entry.name}:{comm}"
            cmdline = ""
            if comm in cmdline_names:
                try:
                    cmdline = (entry / "cmdline").read_bytes().replace(b"\0", b" ").decode("utf-8", errors="replace")
                except OSError:
                    cmdline = ""

            gaming_comm = comm in gaming_names or comm.startswith("gamescope")
            desktop_comm = comm in desktop_names or comm.startswith("startplasma")
            if gaming_comm or "start-gamescope" in cmdline or "gamescope-session" in cmdline:
                gamescope.append(pid_comm)
            if desktop_comm or "startplasma" in cmdline:
                desktop.append(pid_comm)
            if comm in ("steam", "steamwebhelper") and len(steam) < 4:
                steam.append(pid_comm)
    except Exception:
        pass
    return {
        "gaming": bool(gamescope),
        "gamescope": gamescope[:4],
        "desktop": desktop[:6],
        "steam": steam[:4],
    }


def _loginctl_mode_evidence() -> dict:
    """
    Return SteamOS session evidence from systemd-logind.

    SteamOS selects Gaming Mode through gamescope-wayland.desktop
    (DesktopNames=gamescope) and Desktop Mode through Plasma session files.
    This follows those session names first, with /proc scanning kept as fallback.
    """
    rc, out, err = _run(["loginctl", "list-sessions", "--no-legend"], timeout=1, debug=False)
    if rc != 0:
        return {"available": False, "error": err, "sessions": [], "gaming": [], "desktop": [], "decisive": False}

    rows = []
    for line in out.splitlines():
        parts = line.split()
        if not parts:
            continue
        sid = parts[0]
        rc, props_out, _ = _run(
            [
                "loginctl",
                "show-session",
                sid,
                "-p", "Id",
                "-p", "Class",
                "-p", "Type",
                "-p", "State",
                "-p", "Active",
                "-p", "Service",
                "-p", "Desktop",
                "-p", "Leader",
            ],
            timeout=1,
            debug=False,
        )
        if rc != 0:
            continue  # the session ended between the two calls
        props = {"Id": sid}
        for prop_line in props_out.splitlines():
            key, _, value = prop_line.partition("=")
            props[key] = value
        rows.append(props)
    return _classify_sessions(rows)


def _classify_sessions(rows: list) -> dict:
    """Gaming/Desktop from logind session properties (as `loginctl show-session` names them)."""
    sessions, gaming, desktop = [], [], []
    decisive = False
    for props in rows:
        if props.get("Class") != "user":
            continue
        if props.get("Active") != "yes" and props.get("State") != "active":
            continue
        item = {
            "id": props.get("Id", ""),
            "desktop": props.get("Desktop", ""),
            "type": props.get("Type", ""),
            "service": props.get("Service", ""),
            "leader": props.get("Leader", ""),
        }
        sessions.append(item)
        label = f"{item['desktop']} {item['type']} {item['service']}".lower()
        if "gamescope" in label:
            gaming.append(item)
            decisive = True
        elif "kde" in label or "plasma" in label:
            desktop.append(item)
            decisive = True
    return {
        "available": True,
        "sessions": sessions[:4],
        "gaming": gaming[:4],
        "desktop": desktop[:4],
        "decisive": decisive,
    }


def _session_file_mode_evidence() -> dict:
    """
    The same session properties straight from logind's state files.

    sd-login (sd_session_get_desktop() and friends) reads /run/systemd/sessions/<id>
    files of KEY=VALUE lines; loginctl shows the same data. Reading them costs no
    process at all, which matters on a 3 s tick. If the files are missing or say
    nothing decisive, the caller asks loginctl itself.
    """
    rows = []
    try:
        entries = sorted(os.scandir(_LOGIND_SESSIONS_DIR), key=lambda e: e.name)
    except OSError:
        return {"available": False, "decisive": False, "sessions": [], "gaming": [], "desktop": []}
    for entry in entries:
        if entry.name.endswith(".ref") or not entry.is_file(follow_symlinks=False):
            continue
        try:
            text = _read_text_file(Path(entry.path), limit=64 * 1024)
        except Exception:
            continue
        values = dict(line.partition("=")[::2] for line in text.splitlines() if "=" in line)
        rows.append({
            "Id": entry.name,
            "Class": values.get("CLASS", ""),
            "Type": values.get("TYPE", ""),
            "State": values.get("STATE", ""),
            "Active": "yes" if values.get("ACTIVE") == "1" else "no",
            "Service": values.get("SERVICE", ""),
            "Desktop": values.get("DESKTOP", ""),
            "Leader": values.get("LEADER", ""),
        })
    return _classify_sessions(rows)


def _mode_evidence() -> dict:
    """
    Return current SteamOS mode, preferring logind session names.

    logind is the canonical session source. Its state files are read directly
    (no process); only if they say nothing decisive is loginctl asked, and only
    if that is not decisive either does a full /proc scan run. Scanning every
    PID's comm (measured ~18 ms) or spawning loginctl several times on the 3 s
    watchdog tick is wasted CPU/battery on a handheld.
    """
    session = _session_file_mode_evidence()
    if not session.get("decisive"):
        session = _loginctl_mode_evidence()
    if session.get("decisive"):
        return {
            "gaming": bool(session.get("gaming")),
            "gamescope": [],
            "desktop": session.get("desktop", []),
            "steam": [],
            "source": "loginctl",
            "session": session,
        }
    proc = _proc_mode_evidence()
    return {
        "gaming": bool(proc.get("gaming")),
        "gamescope": proc.get("gamescope", []),
        "desktop": proc.get("desktop", []),
        "steam": proc.get("steam", []),
        "source": "proc",
        "session": session,
    }


def _is_desktop_mode(evidence: dict | None = None) -> bool:
    """Return True when the KDE/Plasma desktop session is visible."""
    mode = evidence if evidence is not None else _mode_evidence()
    return bool(mode.get("desktop"))


def _mode_signature(evidence: dict) -> str:
    """Return a compact signature used to debounce Gaming/Desktop switches."""
    return json.dumps(
        {
            "gaming": bool(evidence.get("gaming")),
            "desktop": _is_desktop_mode(evidence),
            "source": evidence.get("source"),
        },
        sort_keys=True,
    )


_VPN_IFACE_NAME_RE = re.compile(r"(?i)^(wg|awg|amn|amnezia|vpn)[A-Za-z0-9_=+.-]{0,14}$")
_WG_DEVTYPE_RE = re.compile(r"(?m)^DEVTYPE=(wireguard|amneziawg)$")


def _get_active_ifaces(timeout: int | float = 2, include_tool_show: bool = True) -> set:
    """
    Return the set of VPN-like network interfaces that exist now.

    Read from sysfs and the UAPI socket dirs, without starting any process
    (the old way ran `wg show`, `awg show` and `ip addr` on every call — several
    times a second with the UI open). An interface counts when:
      * a userspace daemon serves it: /var/run/{wireguard,amneziawg}/<if>.sock
        (where `wg/awg show` find userspace interfaces), or
      * it is a kernel WireGuard/AmneziaWG device: DEVTYPE=wireguard|amneziawg
        in /sys/class/net/<if>/uevent (the module's device_type), or
      * its name looks like a VPN: wg*, awg*, amn*, amnezia*, vpn*.
    The arguments are kept for callers; detection is the same everywhere.
    """
    try:
        names = set(os.listdir(_SYS_NET_DIR))
    except OSError:
        return set()
    active = {name for name in names if _VPN_IFACE_NAME_RE.match(name)}
    for directory in _UAPI_SOCKET_DIRS:
        try:
            for entry in os.scandir(directory):
                if entry.name.endswith(".sock") and entry.name[:-5] in names:
                    active.add(entry.name[:-5])
        except OSError:
            continue
    for name in names - active:
        try:
            uevent = (_SYS_NET_DIR / name / "uevent").read_text(errors="replace")
        except OSError:
            continue
        if _WG_DEVTYPE_RE.search(uevent):
            active.add(name)
    return active


def _iface_index(iface: str) -> int | None:
    """The kernel's index of `iface` (sysfs ifindex). A recreated interface gets a new one."""
    try:
        return int((_SYS_NET_DIR / iface / "ifindex").read_text().strip())
    except (OSError, ValueError):
        return None


# route(7) / ipv6_route flags: RTF_UP, RTF_REJECT (the kernel's "unreachable" default via lo).
_RTF_UP = 0x0001
_RTF_REJECT = 0x0200


def _default_route_ifaces() -> set | None:
    """
    Interfaces that carry a usable default route, read from the kernel's
    routing tables: /proc/net/route (IPv4 main table: Iface, Destination, …,
    Flags, …, Mask in hex) and /proc/net/ipv6_route (IPv6, every table:
    destination, prefix length, …, flags, device). wg-quick's own default
    route lives in IPv6 table 51820 and shows up here too, so callers leave
    the VPN interfaces out. None if neither file can be read.
    """
    found, readable = set(), False
    try:
        lines = (_PROC_DIR / "net" / "route").read_text(errors="replace").splitlines()[1:]
        readable = True
    except OSError:
        lines = []
    for line in lines:
        fields = line.split()
        if len(fields) < 8 or fields[1] != "00000000" or fields[7] != "00000000":
            continue
        try:
            flags = int(fields[3], 16)
        except ValueError:
            continue
        if flags & _RTF_UP and not flags & _RTF_REJECT:
            found.add(fields[0])
    try:
        lines = (_PROC_DIR / "net" / "ipv6_route").read_text(errors="replace").splitlines()
        readable = True
    except OSError:
        lines = []
    for line in lines:
        fields = line.split()
        if len(fields) < 10 or fields[0] != "0" * 32 or fields[1] != "00":
            continue
        try:
            flags = int(fields[8], 16)
        except ValueError:
            continue
        if flags & _RTF_UP and not flags & _RTF_REJECT:
            found.add(fields[9])
    return found if readable else None


def _network_up(exclude=()) -> bool | None:
    """
    True if an interface other than `exclude` (the VPN tunnels) and lo has a
    default route: there is a network to reach the VPN server through. None
    if the routing tables cannot be read — callers then act as if it is up.
    """
    ifaces = _default_route_ifaces()
    if ifaces is None:
        return None
    return bool(ifaces - set(exclude) - {"lo"})


def _suspend_offset() -> float | None:
    """
    Seconds the system has spent suspended since boot, None if unknown.
    CLOCK_MONOTONIC stops while the system sleeps, CLOCK_BOOTTIME does not
    (clock_gettime(2)): their difference grows by exactly the time asleep.
    """
    try:
        return time.clock_gettime(time.CLOCK_BOOTTIME) - time.clock_gettime(time.CLOCK_MONOTONIC)
    except (AttributeError, OSError, ValueError):
        return None


def _quick_cmd_for(content: str) -> str:
    """Return 'awg-quick' or 'wg-quick' depending on config type."""
    return "awg-quick" if _is_awg_config(content) else "wg-quick"


# ── Protocol detection ─────────────────────────────────────────────────────────
# Supported config kinds and how each is recognised / run:
#   wg / awg  → WireGuard / AmneziaWG  (.conf INI or vpn://)  → wg-quick/awg-quick
#   hysteria  → native Hysteria 2      (.yaml: server+auth)   → hysteria binary
#   singbox   → sing-box               (.json: outbounds/...)  → sing-box binary
# The proxy engines (hysteria/singbox) are long-running supervised processes,
# unlike the fire-and-forget wg-quick/awg-quick tools.

# Hysteria 2 / sing-box support is paused. The engine code is kept so it can be
# resumed by flipping this flag (and restoring bin/hysteria + bin/sing-box from
# bin-paused/). While paused, proxy configs are hidden from the list and refused
# on import/connect; stopping an already-running proxy still works.
PROXY_PROTOCOLS_ENABLED = False
PROXY_PAUSED_ERROR = "Hysteria 2 и sing-box временно не поддерживаются"

CONFIG_GLOBS = ("*.conf", "*.yaml", "*.yml", "*.json") if PROXY_PROTOCOLS_ENABLED else ("*.conf",)
PROXY_PROTOCOLS = ("hysteria", "singbox")
PROXY_STATE_DIR = _STATE_DIR / "proxy"


def _config_protocol(content: str, name: str = "") -> str:
    """Classify a config as 'awg' | 'wg' | 'hysteria' | 'singbox'.

    Detection is content-first (robust) with the filename extension only as a
    tie-breaker, so Amnezia and Hysteria/sing-box configs never get confused.
    """
    text = content.lstrip("\ufeff").lstrip()
    # Amnezia native share URI.
    if text.startswith("vpn://"):
        return "awg"
    # sing-box: a JSON object with sing-box top-level structure.
    if text.startswith("{"):
        try:
            data = json.loads(text)
            if isinstance(data, dict) and any(k in data for k in ("outbounds", "inbounds", "route")):
                return "singbox"
        except Exception:
            pass
    # WireGuard / AmneziaWG INI.
    if "[Interface]" in content or "[Peer]" in content:
        return "awg" if _is_awg_config(content) else "wg"
    # Native Hysteria 2 YAML: requires both server: and auth: top-level keys.
    if re.search(r"(?im)^\s*server\s*:", content) and re.search(r"(?im)^\s*auth\s*:", content):
        return "hysteria"
    # Fallback to the filename extension.
    low = name.lower()
    if low.endswith((".yaml", ".yml")):
        return "hysteria"
    if low.endswith(".json"):
        return "singbox"
    return "wg"


def _is_proxy_protocol(protocol: str) -> bool:
    return protocol in PROXY_PROTOCOLS


def _proxy_cmd_for(protocol: str, config_path: Path) -> list:
    """Return the supervised-process command line for a proxy protocol."""
    if protocol == "hysteria":
        return ["hysteria", "client", "-c", str(config_path)]
    if protocol == "singbox":
        return ["sing-box", "run", "-c", str(config_path)]
    raise ValueError(f"not a proxy protocol: {protocol}")


def _proxy_tool_for(protocol: str) -> str:
    return "hysteria" if protocol == "hysteria" else "sing-box"


def _proxy_pidfile(name: str) -> Path:
    return PROXY_STATE_DIR / f"{_iface_from_name(name)}.pid"


def _proxy_logfile(name: str) -> Path:
    return PROXY_STATE_DIR / f"{_iface_from_name(name)}.log"


def _pid_alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True  # exists but owned by another uid — still alive
    except Exception:
        return False


def _proxy_read_pid(name: str) -> int | None:
    try:
        pid = int(_proxy_pidfile(name).read_text().strip())
        return pid if _pid_alive(pid) else None
    except Exception:
        return None


def _proxy_running_names() -> set:
    """Return saved-config names whose supervised proxy process is alive."""
    running = set()
    try:
        for pidfile in PROXY_STATE_DIR.glob("*.pid"):
            try:
                pid = int(pidfile.read_text().strip())
            except Exception:
                continue
            if _pid_alive(pid):
                running.add(pidfile.stem)
    except Exception:
        pass
    return running


def _config_active(name: str) -> bool:
    """True if the tunnel for `name` is currently up (proxy process or wg/awg iface)."""
    if not name:
        return False
    if _iface_from_name(name) in _proxy_running_names():
        return True
    return bool(_config_iface_candidates(name) & _get_active_ifaces())


def _saved_config_names() -> list:
    """Profile file names: regular files only (a symlink is never a profile)."""
    names = set()
    try:
        with _configs_dir() as fd:
            for entry in os.scandir(fd):
                if entry.name.startswith(".") or not entry.is_file(follow_symlinks=False):
                    continue
                if any(fnmatch.fnmatchcase(entry.name.lower(), pattern) for pattern in CONFIG_GLOBS):
                    names.add(entry.name)
    except OSError as e:
        _debug("config.list.fail", error=str(e))
    return sorted(names)


def _invalidate_config_cache(name: str):
    _CONFIG_CANDIDATE_CACHE.pop(Path(name).name, None)


def _config_iface_candidates(name: str) -> set:
    base = _profile_file_name(name)
    try:
        info = _config_file_stat(base)
        if info is None:
            raise FileNotFoundError(base)
        cache_key = (info.st_mtime_ns, info.st_size)
        cached = _CONFIG_CANDIDATE_CACHE.get(base)
        if cached and cached[0] == cache_key:
            return set(cached[1])

        content, _, _ = _normalize_config_content(_read_config(base))
        candidates = _iface_candidates_for_config(name, content)
        _CONFIG_CANDIDATE_CACHE[base] = (cache_key, tuple(sorted(candidates)))
        return candidates
    except FileNotFoundError:
        content = ""
    except Exception as e:
        _debug("config.iface_candidates.fail", name=name, error=str(e))
        content = ""
    return _iface_candidates_for_config(name, content)


def _plugin_iface_candidates(configs: list | None = None) -> set:
    """Return interface names that this plugin may own."""
    candidates = set()
    active_iface = _setting_get("active_iface")
    active_config = _setting_get("active_config")

    if isinstance(active_iface, str) and active_iface:
        candidates.add(active_iface)

    try:
        for quick_path in RUN_CONFIGS_DIR.glob("*.conf"):
            candidates.add(quick_path.stem)
    except Exception:
        pass

    names = list(configs if configs is not None else _saved_config_names())
    if active_config and active_config not in names:
        names.append(active_config)
    for name in names:
        candidates.update(_config_iface_candidates(name))

    return {iface for iface in candidates if re.match(r"^[A-Za-z0-9_=+.-]{1,15}$", iface)}


def _foreign_vpn_ifaces(active: set | None = None, configs: list | None = None) -> set:
    """VPN interfaces that are up but not the plugin's (e.g. AmneziaVPN's amn0)."""
    current = active if active is not None else _get_active_ifaces()
    return current - _plugin_iface_candidates(configs)


def _release_dns_for_iface(iface: str, timeout: int | float = 2):
    if not iface or not _tool_available("resolvconf"):
        return
    for name in (iface, f"tun.{iface}"):
        _run(["resolvconf", "-d", name, "-f"], timeout=timeout)


def _delete_ifaces(ifaces, reason: str, timeout: int | float = 3):
    for iface in sorted(set(ifaces)):
        _debug("teardown.force_del.start", iface=iface, reason=reason)
        _release_dns_for_iface(iface, timeout=timeout)
        rc, out, err = _run(["ip", "link", "delete", "dev", iface], timeout=timeout)
        _release_dns_for_iface(iface, timeout=timeout)
        _debug("teardown.force_del.finish", iface=iface, reason=reason, rc=rc, stdout=out, stderr=err)


def _teardown_config_quick(name: str, reason: str, timeout: int = 4, keep_shared_rules: bool = False):
    try:
        raw = _read_config(name)
    except FileNotFoundError:
        _debug("teardown.quick.not_found", name=name, reason=reason)
        return
    except Exception as e:
        _debug("teardown.quick.read_fail", name=name, reason=reason, error=str(e))
        return
    try:
        content, _, _ = _normalize_config_content(raw)
        tool = _quick_cmd_for(content)
        if not _tool_available(tool):
            _debug("teardown.quick.tool_missing", name=name, reason=reason, tool=tool)
            return
        with _quick_config(name, content, keep_shared_rules) as quick_path:
            _debug("teardown.quick.start", name=name, reason=reason, tool=tool, quick_path=quick_path,
                   keep_shared_rules=keep_shared_rules)
            rc, out, err = _run([tool, "down", str(quick_path)], timeout=timeout)
        _debug("teardown.quick.finish", name=name, reason=reason, rc=rc, stdout=out, stderr=err)
    except Exception as e:
        _debug("teardown.quick.exception", name=name, reason=reason, error=str(e))


def _teardown_plugin_tunnels(reason: str, quick: bool = False, keep_vpn_wanted: bool = False) -> set:
    """
    Stop only interfaces owned by this plugin.

    External Desktop Mode AmneziaVPN normally uses names like amn0 and can be
    running at the same time; deleting every WireGuard interface would break it,
    and so would wg-quick's own rule cleanup (see _quick_config).

    keep_vpn_wanted: the user's VPN switch stays on (plugin unload), so the VPN
    comes back when the plugin starts again.
    """
    scan_timeout = 1 if quick else 2
    command_timeout = 2 if quick else 4
    include_tool_show = not quick

    active_before = _get_active_ifaces(timeout=scan_timeout, include_tool_show=include_tool_show)
    configs = _saved_config_names()
    candidates = _plugin_iface_candidates(configs)
    owned_before = active_before & candidates
    foreign = active_before - candidates
    active_config = _setting_get("active_config")

    _debug(
        "teardown.start",
        reason=reason,
        active_before=sorted(active_before),
        candidates=sorted(candidates),
        owned_before=sorted(owned_before),
        active_config=active_config,
        foreign=sorted(foreign),
        quick=quick,
    )

    if active_config:
        _teardown_config_quick(active_config, reason, timeout=command_timeout, keep_shared_rules=bool(foreign))

    active_after_quick = _get_active_ifaces(timeout=scan_timeout, include_tool_show=include_tool_show)
    remaining_owned = active_after_quick & candidates
    if remaining_owned:
        _delete_ifaces(remaining_owned, reason, timeout=scan_timeout)

    active_after = _get_active_ifaces(timeout=scan_timeout, include_tool_show=include_tool_show)
    owned_after = active_after & candidates
    if not keep_vpn_wanted:
        _set_vpn_wanted(False)
    # A plugin interface that survived stays recorded, so the watchdog keeps
    # an eye on it (e.g. steps aside when another VPN starts).
    _setting_set("active_iface", sorted(owned_after)[0] if owned_after else None)

    _debug(
        "teardown.finish",
        reason=reason,
        active_after=sorted(active_after),
        owned_after=sorted(owned_after),
    )
    return owned_after


__all__ = [name for name in globals() if not name.startswith("__")]

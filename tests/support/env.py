"""
Test bootstrap. Import it FIRST in every backend test, before decky_vpn_core:

    from tests.support import env   # noqa: F401  (must stay the first import)

What it does:
  * points the plugin's runtime/settings dirs at a throwaway temp dir, so tests
    never read or write the real ~/homebrew state;
  * does the same for the system state the plugin reads directly — its root
    state dir (/run/decky-vpn), /sys/class/net, the WireGuard/AmneziaWG UAPI
    socket dirs, logind's session files and /proc — so results never depend on
    which interfaces or sessions the machine running the tests has (all empty
    unless a test fills them);
  * puts the Decky stubs (tests/support/stubs) on sys.path;
  * installs a guard: plugin code cannot spawn ANY external process. Without it
    a test that reaches vpn_up() could run awg-quick for real — and with a warm
    sudo cache that would bring up a tunnel and rewrite the routing table.
    Blocked attempts are recorded in BLOCKED_CALLS; plugin code sees them as a
    failed command (its _run() turns the exception into rc=-1).

Helpers:
  reset_state()           wipe configs/run/proxy dirs, settings and caches (use in setUp)
  patched(name, value)    replace a name in every decky_vpn_core module
  make_plugin()           fresh Plugin instance with the attributes _main() would set
  run(coro)               asyncio.run() shortcut
"""

import asyncio
import contextlib
import getpass
import os
import shutil
import subprocess as _real_subprocess
import sys
import tempfile
import types
from pathlib import Path

PROJECT_DIR = Path(__file__).resolve().parents[2]
STUBS_DIR = Path(__file__).resolve().parent / "stubs"

_TMP = Path(tempfile.mkdtemp(prefix="deckyvpn-tests-"))
RUNTIME_DIR = _TMP / "data"
SETTINGS_DIR = _TMP / "settings"
RUNTIME_DIR.mkdir(parents=True)

STATE_DIR = _TMP / "state"            # stands in for /run/decky-vpn
SYS_NET_DIR = _TMP / "sys-class-net"  # /sys/class/net
UAPI_DIRS = (_TMP / "run-wireguard", _TMP / "run-amneziawg")  # /var/run/{wireguard,amneziawg}
SESSIONS_DIR = _TMP / "systemd-sessions"  # /run/systemd/sessions
PROC_DIR = _TMP / "proc"              # /proc
USER_HOME = _TMP / "home"
for _d in (SYS_NET_DIR, SESSIONS_DIR, PROC_DIR, USER_HOME, *UAPI_DIRS):
    _d.mkdir(parents=True)

os.environ["DECKY_PLUGIN_RUNTIME_DIR"] = str(RUNTIME_DIR)
os.environ["DECKY_PLUGIN_SETTINGS_DIR"] = str(SETTINGS_DIR)
os.environ["DECKY_PLUGIN_DIR"] = str(PROJECT_DIR)
os.environ["DECKY_VPN_STATE_DIR"] = str(STATE_DIR)
os.environ["DECKY_USER"] = getpass.getuser()
os.environ["DECKY_USER_HOME"] = str(USER_HOME)
os.environ["DECKY_VPN_VERBOSE"] = "1"

for p in (str(PROJECT_DIR), str(STUBS_DIR)):
    if p in sys.path:
        sys.path.remove(p)
    sys.path.insert(0, p)

import atexit  # noqa: E402

atexit.register(shutil.rmtree, _TMP, True)

import decky_vpn_core  # noqa: E402,F401  (imports every submodule via plugin.py)
from decky_vpn_core import core  # noqa: E402

# ── Guard: no external processes from plugin code ─────────────────────────────


class SystemCallBlocked(RuntimeError):
    """Plugin code tried to start a real process during a test."""


BLOCKED_CALLS: list = []
_SPAWNERS = {"Popen", "run", "call", "check_call", "check_output", "getoutput", "getstatusoutput"}


class _GuardedSubprocess(types.ModuleType):
    def __getattr__(self, name):
        attr = getattr(_real_subprocess, name)
        if name in _SPAWNERS:
            def blocked(*args, **kwargs):
                cmd = args[0] if args else kwargs.get("args")
                BLOCKED_CALLS.append(cmd)
                raise SystemCallBlocked(f"plugin code tried to run {cmd!r}; patch it via env.patched()")
            return blocked
        return attr


_GUARD = _GuardedSubprocess("subprocess")


def _plugin_modules():
    return [m for n, m in list(sys.modules.items())
            if m is not None and (n == "decky_vpn_core" or n.startswith("decky_vpn_core."))]


for _m in _plugin_modules():
    if getattr(_m, "subprocess", None) is _real_subprocess:
        _m.subprocess = _GUARD

# System state read straight from the filesystem (see the module docstring).
_SYSTEM_PATHS = {
    "_SYS_NET_DIR": SYS_NET_DIR,
    "_UAPI_SOCKET_DIRS": UAPI_DIRS,
    "_LOGIND_SESSIONS_DIR": SESSIONS_DIR,
    "_PROC_DIR": PROC_DIR,
}
for _m in _plugin_modules():
    for _name, _value in _SYSTEM_PATHS.items():
        if hasattr(_m, _name):
            setattr(_m, _name, _value)


# ── Helpers ───────────────────────────────────────────────────────────────────


@contextlib.contextmanager
def patched(name, value):
    """Replace `name` in every decky_vpn_core module that defines it.

    The plugin modules do `from .core import *`, so each holds its own reference
    to shared helpers (_run, _get_active_ifaces, flags...). Patching only `core`
    would miss the copies in tunnel_api, status_api and friends.
    """
    saved = [(m, getattr(m, name)) for m in _plugin_modules() if hasattr(m, name)]
    if not saved:
        raise AttributeError(f"no decky_vpn_core module defines {name!r}")
    for m, _ in saved:
        setattr(m, name, value)
    try:
        yield value
    finally:
        for m, old in saved:
            setattr(m, name, old)


# Simulate only the fixed hook the plugin puts in private quick configs.
OWNERSHIP_HOOK = "PreUp = ip link set dev %i alias io.github.Dilichan.DeckyVPN"


def simulate_quick_ownership(path, iface):
    if OWNERSHIP_HOOK in Path(path).read_text().splitlines():
        (SYS_NET_DIR / iface / "ifalias").write_text(OWNERSHIP_HOOK.rsplit(" ", 1)[-1])



def reset_state():
    """Return the plugin to a clean first-run state."""
    for d in (core.CONFIGS_DIR, core.RUN_CONFIGS_DIR, core.PROXY_STATE_DIR):
        shutil.rmtree(d, ignore_errors=True)
    core.CONFIGS_DIR.mkdir(parents=True, exist_ok=True)
    if core._HAS_SETTINGS:
        core._settings.settings = {}
        core._settings.commit()
    core._CONFIG_CANDIDATE_CACHE.clear()
    core._TOOL_PATH_CACHE.clear()
    BLOCKED_CALLS.clear()


def make_plugin():
    """A Plugin instance without running _main() (no tray server, no watchdog)."""
    from decky_vpn_core.plugin import Plugin

    plugin = Plugin()
    plugin._tunnel_lock = asyncio.Lock()
    plugin._tray_process = None
    plugin._tray_server = None
    plugin._tray_hidden = False
    plugin._reconnect_fails = 0
    plugin._reconnect_skip_until = 0.0
    return plugin


def run(coro):
    return asyncio.run(coro)

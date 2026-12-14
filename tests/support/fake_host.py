"""
Simulated host and virtual clock for the backend behaviour tests.

    from tests.support import env  # noqa: F401  (must stay the first import)
    from tests.support.fake_host import FakeHost, HostTestCase, ...

FakeHost answers the plugin's system calls the way the real tools behave and
records every call, so a test can say what ran and what did not:

  * wg-quick(8) / awg-quick `up|down ARG`, resolved like parse_options in
    wg-quick/linux.bash (bin/wg-quick, bin/awg-quick): a bare name of up to 15
    characters means /etc/wireguard/NAME.conf (never a plugin profile here);
    otherwise ARG is the config file, it must exist, and its basename must be
    `IFACE.conf` with IFACE matching ^[a-zA-Z0-9_=+.-]{1,15}$ — IFACE is the
    interface. `up` of an interface that exists fails, `down` of one that does
    not exist fails ("is not a WireGuard interface"). The file's text is read
    at the moment the command runs (QuickCall.content).
  * `ip link delete dev IFACE`.
  * `wg|awg show IFACE latest-handshakes` (wg(8): one `<public key>\\t<unix
    time>` line per peer, 0 = no handshake yet), answered from
    FakeHost.handshakes; an interface that is not up -> error.
  * core._get_active_ifaces (which interfaces are up) and core._mode_evidence
    (Gaming/Desktop). The real functions run `ip`, `wg show` and `loginctl`, so
    every call is counted (interface_scans, mode_polls) as commands too.

VirtualClock replaces asyncio.sleep and the time module inside the plugin
modules: a sleep moves virtual time forward by exactly the requested amount,
nothing waits for real. Once virtual time passes `clock.end`, sleep raises
HorizonReached, which is how watchdog_for() ends the endless watchdog loop.
"""

from tests.support import env  # noqa: F401  (must stay the first import)

import asyncio
import contextlib
import math
import os
import re
import time
import unittest
from dataclasses import dataclass
from pathlib import Path

GAMING_MODE = {
    "gaming": True, "gamescope": ["1200:gamescope"], "desktop": [],
    "steam": ["1300:steam"], "source": "test", "session": {},
}
DESKTOP_MODE = {
    "gaming": False, "gamescope": [], "desktop": ["2400:plasmashell"],
    "steam": ["1300:steam"], "source": "test", "session": {},
}

PRIVATE_KEY = "oK56DE9Ue9zK76rAc8pBl6opph+1v36lm7cXXsQKrQM="
PEER_PUBLIC_KEY = "GtL7fZc/bLnqZldpVofMCD6hDjrK28SsdLxevJ+qtKU="

WG_CONF = f"""\
[Interface]
Address = 10.200.100.8/24
DNS = 10.200.100.1
PrivateKey = {PRIVATE_KEY}

[Peer]
PublicKey = {PEER_PUBLIC_KEY}
AllowedIPs = 0.0.0.0/0
Endpoint = demo.wireguard.com:51820
"""

# The same profile with AmneziaWG obfuscation keys (SPEC-2.1): an awg-quick profile (SPEC-1.6).
AWG_CONF = f"""\
[Interface]
Address = 10.200.100.8/24
DNS = 10.200.100.1
PrivateKey = {PRIVATE_KEY}
Jc = 4
Jmin = 40
Jmax = 70
S1 = 0
S2 = 0
H1 = 1
H2 = 2
H3 = 3
H4 = 4

[Peer]
PublicKey = {PEER_PUBLIC_KEY}
AllowedIPs = 0.0.0.0/0
Endpoint = demo.wireguard.com:51820
"""

CYRILLIC = re.compile("[А-Яа-яЁё]")

# wg-quick/linux.bash, parse_options
_BARE_NAME = re.compile(r"^[a-zA-Z0-9_=+.-]{1,15}$")
_CONFIG_NAME = re.compile(r"(^|/)([a-zA-Z0-9_=+.-]{1,15})\.conf$")


def quick_target(tool, arg):
    """(config file, interface or None) for `wg-quick up|down ARG`, as parse_options resolves ARG."""
    if _BARE_NAME.match(arg):
        base = "/etc/amnezia/amneziawg" if tool == "awg-quick" else "/etc/wireguard"
        return f"{base}/{arg}.conf", None  # never one of the plugin's profiles
    m = _CONFIG_NAME.search(arg)
    return arg, (m.group(2) if m else None)


def is_read_only(argv):
    """Commands that only look: `wg|awg show ...`, `ip ... show|list`, `loginctl list-sessions|show-session`."""
    tool = os.path.basename(argv[0]) if argv else ""
    if tool in ("wg", "awg"):
        return len(argv) >= 2 and argv[1] == "show"
    if tool == "ip":
        return any(word in ("show", "list", "ls") for word in argv[1:])
    if tool == "loginctl":
        return len(argv) >= 2 and argv[1] in ("list-sessions", "show-session")
    return False


@dataclass
class QuickCall:
    """One wg-quick/awg-quick `up`/`down` as the fake host saw it."""
    tool: str               # "wg-quick" or "awg-quick"
    action: str             # "up" or "down"
    arg: str                # the argument as given
    iface: str | None       # the interface it names (None: not a valid IFACE.conf)
    content: str | None     # the config file's text when the command ran (None: no such file)
    rc: int
    at: float               # virtual monotonic time


class HorizonReached(BaseException):
    """VirtualClock.sleep past clock.end: ends the endless watchdog loop (a BaseException, so
    the watchdog's own `except Exception` does not swallow it)."""


class RunawayLoop(BaseException):
    """The plugin keeps calling the host or sleeping without end."""


class FakeHost:
    QUICK_TOOLS = ("wg-quick", "awg-quick")
    SHOW_TOOLS = ("wg", "awg")
    # What `wg setconf` prints (and wg-quick passes on, exit 1) when the endpoint does not resolve.
    UNREACHABLE = "Name or service not known: `demo.wireguard.com:51820'\nConfiguration parsing error"
    MAX_CALLS = 1_000_000

    def __init__(self, clock=None):
        self.clock = clock
        self.reset()

    def reset(self):
        self.ifaces = set()          # interfaces that are up
        self.owned_ifaces = set()    # aliases installed by the plugin's PreUp hook
        self.drop_at = {}            # iface -> virtual time at which it goes away by itself
        self.events = []             # (virtual time, action) — see at()
        self.commands = []           # argv of every _run() call
        self.quick_calls = []        # QuickCall for every wg-quick/awg-quick up/down
        self.interface_scans = 0     # core._get_active_ifaces() calls
        self.mode_polls = 0          # core._mode_evidence() calls
        self.mode = GAMING_MODE      # a mode dict, or a zero-argument callable returning one
        self.fail_up = set()         # interfaces whose `up` fails (server unreachable)
        self.fail_down = False       # every `down` fails
        self.fail_link_delete = False  # every `ip link delete` fails
        self.up_script = None        # callable(n) -> bool: does the n-th scripted `up` connect
        self.up_script_count = 0
        self.up_lifetime = None      # seconds an interface stays up after `up` (None: until taken down)
        self.on_up = None            # callable(n, now) before the n-th scripted `up` is answered
        self.on_command = None       # callable(argv, rc) after every _run()
        self.handshakes = {}         # (show tool, iface) -> (rc, stdout) for `show IFACE latest-handshakes`
        self._calls = 0

    # ── what the plugin calls ────────────────────────────────────────────────

    def run(self, cmd, *args, **kwargs):
        self._tick()
        argv = [str(part) for part in cmd]
        self.commands.append(argv)
        rc, out, err = self._answer(argv)
        if self.on_command:
            self.on_command(argv, rc)
        return rc, out, err

    def active_ifaces(self, *args, **kwargs):
        self._tick()
        self.interface_scans += 1
        return set(self.ifaces)

    def mode_evidence(self, *args, **kwargs):
        self._tick()
        self.mode_polls += 1
        mode = self.mode() if callable(self.mode) else self.mode
        return dict(mode)

    def install(self, stack):
        stack.enter_context(env.patched("_run", self.run))
        stack.enter_context(env.patched("_get_active_ifaces", self.active_ifaces))
        stack.enter_context(env.patched("_is_owned_vpn_iface", lambda iface: iface in self.owned_ifaces and iface in self.ifaces))
        stack.enter_context(env.patched("_mode_evidence", self.mode_evidence))
        stack.enter_context(env.patched("_tool_available", lambda *a, **k: True))
        return self

    # ── scripting ────────────────────────────────────────────────────────────

    def now(self):
        return self.clock.now if self.clock is not None else 0.0

    def at(self, when, action):
        """Run action() once virtual time reaches `when` (checked on every call from the plugin)."""
        self.events.append((when, action))

    def drop(self, iface):
        """The interface goes away without the plugin (the tunnel dropped, the other VPN quit)."""
        self.ifaces.discard(iface)
        self.owned_ifaces.discard(iface)
        self.drop_at.pop(iface, None)

    # ── what the tests look at ───────────────────────────────────────────────

    def ups(self):
        return [c for c in self.quick_calls if c.action == "up"]

    def downs(self):
        return [c for c in self.quick_calls if c.action == "down"]

    def touching(self, name):
        return [c for c in self.commands if any(name in part for part in c)]

    def tunnel_commands(self, mark=None):
        """wg-quick/awg-quick commands and `ip link delete` (since `mark`): everything that changes a tunnel."""
        commands = self.commands[mark[0]:] if mark else self.commands
        return [c for c in commands if self._is_quick(c) or self._is_link_delete(c)]

    @classmethod
    def takes_down(cls, argv, rc, iface):
        """True if this successful command removed `iface` (`wg-quick down` of it, `ip link delete` of it)."""
        if rc != 0 or not argv:
            return False
        tool = os.path.basename(argv[0])
        if tool in cls.QUICK_TOOLS and len(argv) >= 3 and argv[1] == "down":
            return quick_target(tool, argv[2])[1] == iface
        return cls._is_link_delete(argv) and iface in argv[2:]

    def not_read_only(self, mark=None):
        """Commands (since `mark`) that do more than look (see is_read_only)."""
        commands = self.commands[mark[0]:] if mark else self.commands
        return [c for c in commands if not is_read_only(c)]

    def mark(self):
        return len(self.commands), len(self.quick_calls), self.interface_scans, self.mode_polls

    def activity_since(self, mark):
        return {
            "commands": self.commands[mark[0]:],
            "interface_scans": self.interface_scans - mark[2],
            "mode_polls": self.mode_polls - mark[3],
        }

    def ups_since(self, mark):
        return [c for c in self.quick_calls[mark[1]:] if c.action == "up"]

    def downs_since(self, mark):
        return [c for c in self.quick_calls[mark[1]:] if c.action == "down"]

    # ── internals ────────────────────────────────────────────────────────────

    def _tick(self):
        self._calls += 1
        if self._calls > self.MAX_CALLS:
            raise RunawayLoop("the plugin keeps calling the host without end")
        now = self.now()
        for iface, when in list(self.drop_at.items()):
            if now >= when:
                self.drop(iface)
        due = [event for event in self.events if now >= event[0]]
        if due:
            self.events = [event for event in self.events if now < event[0]]
            for _, action in due:
                action()

    @classmethod
    def _is_quick(cls, argv):
        return bool(argv) and os.path.basename(argv[0]) in cls.QUICK_TOOLS

    @staticmethod
    def _is_link_delete(argv):
        return (bool(argv) and os.path.basename(argv[0]) == "ip" and "link" in argv
                and ("delete" in argv or "del" in argv))

    def _answer(self, argv):
        tool = os.path.basename(argv[0]) if argv else ""
        if tool in self.QUICK_TOOLS and len(argv) >= 3 and argv[1] in ("up", "down"):
            return self._quick(tool, argv[1], argv[2])
        if tool in self.SHOW_TOOLS and len(argv) == 4 and argv[1] == "show" and argv[3] == "latest-handshakes":
            iface = argv[2]
            if iface not in self.ifaces:
                return 1, "", "Unable to access interface: No such device"
            rc, out = self.handshakes.get((tool, iface), (0, ""))
            return rc, out, "" if rc == 0 else "Unable to access interface: Protocol not supported"
        if self._is_link_delete(argv):
            iface = argv[argv.index("dev") + 1] if "dev" in argv[:-1] else argv[-1]
            if self.fail_link_delete:
                return 2, "", "RTNETLINK answers: Operation not permitted (simulated)"
            if iface not in self.ifaces:
                return 1, "", f'Cannot find device "{iface}"'
            self.drop(iface)
            return 0, "", ""
        return 0, "", ""

    def _quick(self, tool, action, arg):
        path, iface = quick_target(tool, arg)
        content = None
        if not path.startswith("/etc/"):
            try:
                content = Path(path).read_text()
            except OSError:
                content = None
        rc, out, err = self._quick_result(tool, action, path, iface, content)
        self.quick_calls.append(QuickCall(tool, action, arg, iface, content, rc, self.now()))
        return rc, out, err

    def _quick_result(self, tool, action, path, iface, content):
        if content is None:
            return 1, "", f"{tool}: `{path}' does not exist"
        if iface is None:
            return 1, "", f"{tool}: The config file must be a valid interface name, followed by .conf"
        if action == "up":
            if iface in self.ifaces:
                return 1, "", f"{tool}: `{iface}' already exists"
            if self.up_script is not None:
                self.up_script_count += 1
                if self.on_up:
                    self.on_up(self.up_script_count, self.now())
                connects = bool(self.up_script(self.up_script_count))
            else:
                connects = iface not in self.fail_up
            if not connects:
                return 1, "", self.UNREACHABLE
            self.ifaces.add(iface)
            if env.OWNERSHIP_HOOK in content.splitlines():
                self.owned_ifaces.add(iface)
            if self.up_lifetime is not None:
                self.drop_at[iface] = self.now() + self.up_lifetime
            return 0, "", ""
        if self.fail_down:
            return 1, "", "RTNETLINK answers: Operation not permitted (simulated)"
        if iface not in self.ifaces:
            return 1, "", f"{tool}: `{iface}' is not a WireGuard interface"
        self.drop(iface)
        return 0, "", ""


class _ModuleProxy:
    """A module stand-in that overrides a few attributes and delegates the rest."""

    def __init__(self, real, **overrides):
        self._real = real
        self.__dict__.update(overrides)

    def __getattr__(self, name):
        return getattr(self._real, name)


class VirtualClock:
    MONOTONIC_START = 10_000.0
    WALL_START = 1_790_000_000.0  # a plausible unix time (2026) for handshake stamps

    def __init__(self):
        self.now = self.MONOTONIC_START
        self.end = math.inf
        self.sleeps = 0

    def monotonic(self):
        return self.now

    def wall(self):
        return self.WALL_START + (self.now - self.MONOTONIC_START)

    def elapsed(self):
        return self.now - self.MONOTONIC_START

    def advance(self, seconds):
        self.now += seconds

    async def sleep(self, delay, result=None):
        self.sleeps += 1
        if self.sleeps > 1_000_000:
            raise RunawayLoop("runaway sleep loop")
        self.now += max(0.0, float(delay))
        if self.now > self.end:
            raise HorizonReached()
        return result

    def blocking_sleep(self, delay):
        self.now += max(0.0, float(delay))

    def install(self, stack):
        stack.enter_context(env.patched("asyncio", _ModuleProxy(asyncio, sleep=self.sleep)))
        try:
            stack.enter_context(env.patched("time", _ModuleProxy(
                time, monotonic=self.monotonic, time=self.wall, perf_counter=self.monotonic,
                sleep=self.blocking_sleep)))
        except AttributeError:
            pass  # no plugin module imports time
        return self


async def watchdog_for(plugin, clock, horizon, *initial_mode):
    """Run plugin._vpn_watchdog(*initial_mode) until `horizon` virtual seconds have passed."""
    clock.end = clock.now + horizon
    try:
        await plugin._vpn_watchdog(*initial_mode)
    except HorizonReached:
        pass
    finally:
        clock.end = math.inf


async def settle(rounds=50):
    """Let every other ready task run until it blocks (real event-loop turns, no virtual time)."""
    for _ in range(rounds):
        await asyncio.sleep(0)


async def _no_tray(*args, **kwargs):
    return None


class HostTestCase(unittest.TestCase):
    """A first-run plugin on a FakeHost, with plugin time on a VirtualClock.

    The Desktop Mode tray agent and its socket server are stubbed out on the
    plugin instance (new_plugin()): they are covered by SPEC-15.8 on their own.
    """

    START_MODE = GAMING_MODE

    def setUp(self):
        self.clock = VirtualClock()
        self.host = FakeHost(self.clock)
        stack = contextlib.ExitStack()
        self.addCleanup(stack.close)
        self.clock.install(stack)
        self.host.install(stack)
        self.fresh()

    def fresh(self):
        """Back to a first-run plugin on an empty host (for subtests that need their own start)."""
        env.reset_state()
        self.host.reset()
        self.host.mode = self.START_MODE
        self.plugin = self.new_plugin()

    def new_plugin(self):
        plugin = env.make_plugin()
        plugin._ensure_tray_agent = _no_tray
        plugin._start_tray_server = _no_tray
        return plugin

    # ── helpers ──────────────────────────────────────────────────────────────

    def add(self, name, content=WG_CONF, plugin=None):
        res = env.run((plugin or self.plugin).add_config(name, content))
        self.assertIs(res.get("ok"), True, f"precondition: add_config({name!r}) -> {res}")
        return res["name"]

    def status(self, plugin=None):
        st = env.run((plugin or self.plugin).get_status())
        self.assertIsInstance(st, dict)
        return st

    def connect(self, name, plugin=None):
        """Bring a profile up through the public vpn_up(); return the interface it created."""
        before = set(self.host.ifaces)
        res = env.run((plugin or self.plugin).vpn_up(name))
        self.assertIs(res.get("ok"), True, f"precondition: vpn_up({name!r}) -> {res}")
        created = self.host.ifaces - before
        self.assertEqual(len(created), 1, f"precondition: vpn_up({name!r}) brought up {sorted(created)}")
        return created.pop()

    def run_watchdog(self, horizon, *initial_mode, plugin=None):
        env.run(watchdog_for(plugin or self.plugin, self.clock, horizon, *initial_mode))

    def assert_untouched(self, *names):
        for name in names:
            self.assertIn(name, self.host.ifaces, f"foreign interface {name} was removed")
            self.assertEqual(self.host.touching(name), [],
                             f"the plugin ran commands against foreign interface {name}")

    def assert_russian(self, text, what="error"):
        self.assertIsInstance(text, str, f"{what} is not a text: {text!r}")
        self.assertRegex(text, CYRILLIC, f"{what} is not in Russian: {text!r}")

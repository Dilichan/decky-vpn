"""
Sleep and the stalled tunnel: SPEC-20.1 ... SPEC-20.8 and the revised SPEC-8.5
(the reconnect backoff also starts over after a resume; while there is no
network there are no attempts and no failures are counted) — tests/SPEC.md
sections 8 and 20. Context: SPEC-9.6/9.7 (what "stalled" means), SPEC-17.4 ...
17.6, SPEC-8.10 (a restart is a proper `down`, then `up`), SPEC-15 (the
switch) and SPEC-19 (loops, the debug log).

Plugin._vpn_watchdog() runs on the simulated host and the virtual clock of
tests/support/fake_host.py: a pass every 3 virtual seconds, wg-quick/awg-quick
answered by FakeHost (for `home.conf` the interface is `home`, SPEC-5.3).

How the tests model the world:

* A sleep. CLOCK_MONOTONIC stands still while the system is suspended and
  CLOCK_BOOTTIME runs on (clock_gettime(2)), so core._suspend_offset()
  (SPEC-17.6) grows by the time spent asleep, while plugin time (monotonic)
  just goes on after the wake-up. SuspendClock replaces _suspend_offset() by a
  function of the virtual clock that grows by N seconds at the chosen moment
  of waking up. _vpn_watchdog() takes its first reading when it starts
  (SPEC-20.1), so a sleep always happens during one continuous watchdog run.
* The network. Network replaces core._network_up(exclude) (SPEC-17.5): False
  during the outages a test sets, True otherwise; it records `exclude`. Where
  noted, the real function reads routing tables written to the fake /proc.
* The userspace daemon's counters (SPEC-9.7, SPEC-17.3). DaemonModel replaces
  core._tunnel_stats(iface): every successful `up` the fake host answers
  starts a new daemon whose handshake time, rx and tx follow a script on the
  virtual clock and, like a new amneziawg-go process, start from zero.
  SPEC-20.6 and the key check of SPEC-20.8 use real UAPI sockets instead
  (FakeUapiDaemon of test_system_state.py), with ProcessSpy recording every way
  plugin code could start a process.
* User actions "while the watchdog runs" (vpn_on, vpn_off, select_profile ...)
  are awaited in the watchdog's pause between two passes (between_passes), so
  a scenario stays one continuous run.
* debug.log is core._DEBUG_LOG_FILE (100 lines at most, SPEC-19.3); only lines
  written after the test's own marker line count (LogWindow).

The expected times are the SPEC's: a pass every 3 s (section 17), a resume is
a jump of 2 s or more, counters at most every 10 s, stalled = rx still for 40 s
while tx grew by 1024 bytes or more, stall restarts 60, 120, 240 ... <= 1800 s
apart and a fresh count after 30 minutes without a stall, reconnects 6, 12,
24 ... <= 300 s apart, the second mode sample 1 s after the first. On 3 s
passes "every 10 s" is every 12 s, so a restart that is due comes within the
next two counter checks (STALL_SLACK).
"""

from tests.support import env  # noqa: F401  (must stay the first import)

import asyncio
import contextlib
import errno
import itertools
import json
import math
import os
import re
import shutil
import subprocess
import unittest
import uuid
from dataclasses import dataclass
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from decky_vpn_core import core, tray_bridge
from tests.backend.test_system_state import (
    AMNEZIAWG_DIR, HEADER_PROTECTION_HEX, PEERS, PRESHARED_HEX, PRIVATE_HEX, WIREGUARD_DIR,
    AliveProcess, FakeSysfs, FakeUapiDaemon, ProcessSpy, clear_system_dirs, gamescope_session,
    plasma_session, uapi_body, write_session,
)
from tests.support.fake_host import (
    AWG_CONF, DESKTOP_MODE, GAMING_MODE, PEER_PUBLIC_KEY, PRIVATE_KEY, WG_CONF,
    FakeHost, HostTestCase, VirtualClock, _ModuleProxy, quick_target, settle, watchdog_for,
)
from tests.support.fs_probes import wg_quick_entries

# ── expected values (tests/SPEC.md) ──────────────────────────────────────────

PASS = 3                    # section 17: the watchdog runs every 3 s
RESUME_MIN = 2              # SPEC-20.1: growth of _suspend_offset() by 2 s or more is a resume
SAMPLE_MIN = 10             # SPEC-20.4: the counters are read at most once per 10 s ...
CHECK_EVERY = 12            # ... which on 3 s passes is every 12 s
SILENCE = 40                # SPEC-9.7: rx unchanged for at least 40 s ...
TX_MIN = 1024               # ... while tx grew by at least 1024 bytes
STALL_DELAYS = (60, 120, 240, 480, 960, 1800, 1800)  # SPEC-20.4: 60, 120, 240 ... at most 1800 s
STALL_RESET = 30 * 60       # SPEC-20.4: 30 minutes without a stall start the count again
RECONNECT_DELAYS = (6, 12, 24, 48, 96, 192, 300)      # SPEC-8.5: 6, 12, 24 ... capped at 300 s
MODE_CONFIRM = 1            # SPEC-20.7: the next sample of a new mode comes after 1 s

STALL_SLACK = 2 * CHECK_EVERY  # a stall restart that is due comes at one of the next two counter checks
EPS = 1e-6
HOUR = 3600
NOTHING = {"commands": [], "interface_scans": 0, "mode_polls": 0}

PROFILES = (("home.conf", WG_CONF, "home", "wg-quick"), ("awghome.conf", AWG_CONF, "awghome", "awg-quick"))

REAL_NETWORK_UP = core._network_up
REAL_TUNNEL_STATS = core._tunnel_stats


def most_events(horizon, delays):
    """How many events fit into `horizon` seconds when the k-th gap is at least delays[k] (the last repeats)."""
    count, used = 1, 0.0
    for k in itertools.count():
        delay = delays[min(k, len(delays) - 1)]
        if used + delay > horizon:
            return count
        used += delay
        count += 1


# ── a sleep: CLOCK_BOOTTIME − CLOCK_MONOTONIC on the virtual clock ───────────


class SuspendClock:
    """core._suspend_offset() (SPEC-17.6): grows by the time asleep at the moment of each wake-up."""

    BASE = 3.25  # some sleep before the test

    def __init__(self, clock):
        self.clock = clock
        self.wakes = []   # (virtual time of the wake-up, seconds asleep)
        self.reads = []   # virtual time of every reading

    def sleep(self, wake_at, seconds):
        self.wakes.append((wake_at, seconds))

    def __call__(self):
        now = self.clock.now
        self.reads.append(now)
        return self.BASE + sum(seconds for when, seconds in self.wakes if now >= when)


# ── the network: core._network_up(exclude) ───────────────────────────────────


class Network:
    """core._network_up(exclude) (SPEC-17.5): False (no default route) during an outage, True otherwise.
    Every call is recorded with `exclude` and the VPN interfaces that were up at that moment."""

    def __init__(self, clock, host):
        self.clock = clock
        self.host = host
        self.outages = []
        self.calls = []   # (virtual time, set(exclude), set of VPN interfaces up)

    def outage(self, start, end):
        self.outages.append((start, end))

    def __call__(self, exclude=()):
        now = self.clock.now
        self.calls.append((now, set(exclude), set(self.host.ifaces)))
        return not any(start <= now < end for start, end in self.outages)


ROUTE_HEADER = "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT"
ZERO4, ZERO6 = "00000000", "0" * 32
WIFI_DEFAULT = ("wlan0", ZERO4, "0101A8C0", 0x0003, ZERO4)       # default via 192.168.1.1: RTF_UP|RTF_GATEWAY
WIFI_SUBNET = ("wlan0", "0001A8C0", ZERO4, 0x0001, "00FFFFFF")    # 192.168.1.0/24, the link alone
LO_UNREACHABLE6 = ("lo", ZERO6, 0x00, 0x00200200, 0xFFFFFFFF)    # the kernel's "unreachable" ::/0 (RTF_REJECT)


def tunnel_default6(iface):
    """wg-quick's own ::/0 in table 51820 — visible in /proc/net/ipv6_route (all tables)."""
    return (iface, ZERO6, 0x00, 0x0001, 1024)


def write_routes(ipv4=(), ipv6=()):
    """The fake /proc/net/route (IPv4 main table, header first) and /proc/net/ipv6_route (no header), in the
    formats SPEC-17.5 describes. ipv4 rows: (iface, destination, gateway, flags, mask); ipv6 rows:
    (iface, destination, prefix length, flags, metric)."""
    net = env.PROC_DIR / "net"
    net.mkdir(parents=True, exist_ok=True)
    rows = [ROUTE_HEADER] + [f"{iface}\t{dest}\t{gateway}\t{flags:04X}\t0\t0\t600\t{mask}\t0\t0\t0"
                             for iface, dest, gateway, flags, mask in ipv4]
    (net / "route").write_text("\n".join(rows) + "\n")
    rows6 = [f"{dest} {plen:02x} {ZERO6} 00 {ZERO6} {metric:08x} 00000001 00000000 {flags:08x} {iface:>8}"
             for iface, dest, plen, flags, metric in ipv6]
    (net / "ipv6_route").write_text("".join(row + "\n" for row in rows6))


# ── the userspace daemon's counters ──────────────────────────────────────────

TX_RATE = 1500      # bytes/s the client keeps sending (traffic, keepalives, handshake initiations)
RX_RATE = 3000      # bytes/s the server sends back while it answers
HANDSHAKE_RX = 92   # a handshake response (WireGuard message type 2)
REKEY = 120         # REKEY_AFTER_TIME: a working tunnel handshakes again every 2 minutes

HEALTHY = (1, None)               # handshakes within a second, the server always answers
DEAD_AFTER_HANDSHAKE = (1, 0)     # handshakes, then the server sends nothing more
NEVER_ANSWERS = (None, None)      # never a handshake


def unix_time(monotonic):
    """fake_host.VirtualClock's wall clock at virtual monotonic time `monotonic`."""
    return VirtualClock.WALL_START + (monotonic - VirtualClock.MONOTONIC_START)


def script_of(*first, then=HEALTHY):
    """script(n) for the n-th daemon: first[n - 1], and `then` for every later one."""
    return lambda n: first[n - 1] if n <= len(first) else then


@dataclass
class Daemon:
    """One userspace daemon (amneziawg-go, wireguard-go) from its `up` on. Like a new process, its counters
    start from zero.

    handshake_after  seconds from `up` to the first handshake (None: the server never answers)
    answers_for      seconds after that handshake during which the server answers (None: always)
    """
    up_at: float
    handshake_after: float | None
    answers_for: float | None

    def counters(self, now):
        """(last handshake as unix time, 0 = never; rx_bytes; tx_bytes) at virtual time `now`."""
        age = max(0.0, now - self.up_at)
        tx = int(TX_RATE * age)
        if self.handshake_after is None or age < self.handshake_after:
            return 0, 0, tx
        answered = age - self.handshake_after
        if self.answers_for is not None:
            answered = min(answered, self.answers_for)
        last = self.up_at + self.handshake_after + REKEY * math.floor(answered / REKEY)
        return int(unix_time(last)), HANDSHAKE_RX + int(RX_RATE * answered), tx

    @property
    def silent_from(self):
        """Virtual time from which nothing comes back from the server any more (None: it always answers)."""
        if self.handshake_after is None:
            return self.up_at
        if self.answers_for is None:
            return None
        return self.up_at + self.handshake_after + self.answers_for


class DaemonModel:
    """core._tunnel_stats(iface) — the counters the userspace daemon reports over UAPI (SPEC-17.3) — on the
    virtual clock. The n-th successful `up` the fake host answers starts Daemon(*script(n)); a successful
    `down` or the interface going away ends it (no socket any more: None)."""

    def __init__(self, clock, host, script):
        self.clock = clock
        self.host = host
        self.script = script
        self.daemons = {}
        self.started = 0
        self.reads = []   # (virtual time, iface, stats or None) of every call

    def start(self, iface, handshake_after, answers_for):
        self.daemons[iface] = Daemon(self.clock.now, handshake_after, answers_for)
        return self.daemons[iface]

    def on_command(self, argv, rc):
        tool = os.path.basename(argv[0]) if argv else ""
        if rc != 0 or tool not in FakeHost.QUICK_TOOLS or len(argv) < 3:
            return
        iface = quick_target(tool, argv[2])[1]
        if argv[1] == "up":
            self.started += 1
            self.start(iface, *self.script(self.started))
        elif argv[1] == "down":
            self.daemons.pop(iface, None)

    def stats(self, iface):
        daemon = self.daemons.get(iface)
        if daemon is None or iface not in self.host.ifaces:
            result = None
        else:
            handshake, rx, tx = daemon.counters(self.clock.now)
            result = {"handshake": handshake, "rx": rx, "tx": tx, "reject_after": None, "rekey_timeout": None}
        self.reads.append((self.clock.now, iface, result))
        return result


# ── debug.log ────────────────────────────────────────────────────────────────

LOG_ENTRY = re.compile(r"^\[[^\]]*\]\s*(?:#\d+\s+)?(\S+?):\s(.*)$")


@dataclass
class Entry:
    line: str
    event: str | None
    fields: dict


def parse_entry(line):
    match = LOG_ENTRY.match(line)
    if not match:
        return Entry(line, None, {})
    try:
        fields = json.loads(match.group(2))
    except ValueError:
        fields = {}
    return Entry(line, match.group(1), fields if isinstance(fields, dict) else {})


def log_lines():
    try:
        text = core._DEBUG_LOG_FILE.read_text(encoding="utf-8")
    except FileNotFoundError:
        return []
    return [line for line in text.split("\n") if line]


class LogWindow:
    """The debug.log lines written after this window was opened (it writes a marker line). Once the
    marker has scrolled out of the 100-line log, every line still in it is newer than the marker."""

    def __init__(self):
        self.tag = f"window-{uuid.uuid4().hex[:12]}"
        core._debug("test.window", tag=self.tag)

    def entries(self):
        lines = log_lines()
        for i in range(len(lines) - 1, -1, -1):
            if self.tag in lines[i]:
                lines = lines[i + 1:]
                break
        return [parse_entry(line) for line in lines]

    def events(self, name):
        return [entry for entry in self.entries() if entry.event == name]


def numbers_in(value):
    """Every number in a log line's fields (nested lists and dicts included), booleans left out."""
    if isinstance(value, bool):
        return []
    if isinstance(value, (int, float)):
        return [value]
    if isinstance(value, dict):
        return [n for item in value.values() for n in numbers_in(item)]
    if isinstance(value, (list, tuple)):
        return [n for item in value for n in numbers_in(item)]
    return []


# ── the test base on the fake host ───────────────────────────────────────────


class SleepTestCase(HostTestCase):
    """HostTestCase with a SuspendClock, a Network, an optional DaemonModel, user actions between passes,
    a record of every command with its virtual time, and a debug.log window per scenario."""

    def setUp(self):
        super().setUp()
        stack = contextlib.ExitStack()
        self.addCleanup(stack.close)
        stack.enter_context(env.patched("_suspend_offset", lambda: self.suspend()))
        stack.enter_context(env.patched("_network_up", lambda exclude=(): self.network(exclude)))
        stack.enter_context(env.patched("_tunnel_stats", self._tunnel_stats))
        stack.enter_context(env.patched("asyncio", _ModuleProxy(asyncio, sleep=self._sleep)))

    def fresh(self):
        super().fresh()
        self.t0 = self.clock.now
        self.suspend = SuspendClock(self.clock)
        self.network = Network(self.clock, self.host)
        self.model = None
        self.command_log = []        # (virtual time, argv, rc) of every _run() call
        self.successful_ups = 0
        self._up_hooks = {}
        self._actions = []
        self.action_errors = []
        self.user_calls = set()      # indexes into host.quick_calls of the commands user actions ran
        self.host.on_command = self._on_command
        self.window = LogWindow()

    # plumbing ---------------------------------------------------------------

    def _tunnel_stats(self, iface):
        return self.model.stats(iface) if self.model is not None else REAL_TUNNEL_STATS(iface)

    def _on_command(self, argv, rc):
        self.command_log.append((self.clock.now, list(argv), rc))
        if self.model is not None:
            self.model.on_command(argv, rc)
        if rc == 0 and FakeHost._is_quick(argv) and len(argv) >= 3 and argv[1] == "up":
            self.successful_ups += 1
            hook = self._up_hooks.pop(self.successful_ups, None)
            if hook is not None:
                hook(self.clock.now)

    async def _sleep(self, delay, result=None):
        value = await self.clock.sleep(delay, result)
        while True:
            due = [item for item in self._actions if self.clock.now >= item[0]]
            if not due:
                return value
            for item in due:
                self._actions.remove(item)
            for _, action in due:
                before = len(self.host.quick_calls)
                try:
                    await action()
                except Exception as e:  # reported after the run: inside the loop it would be swallowed
                    self.action_errors.append(e)
                self.user_calls.update(range(before, len(self.host.quick_calls)))

    def run_watchdog(self, horizon, *initial_mode, plugin=None):
        super().run_watchdog(horizon, *initial_mode, plugin=plugin)
        if self.action_errors:
            raise AssertionError(f"a user action failed: {self.action_errors[0]!r}") from self.action_errors[0]

    # scripting --------------------------------------------------------------

    def between_passes(self, when, action):
        """Await action() (a coroutine function: what the user does) in the watchdog's first pause that ends
        at or after virtual time `when` — between two passes."""
        self._actions.append((when, action))

    def after_up(self, n, hook):
        """Call hook(now) when the n-th successful wg-quick/awg-quick `up` of this scenario has run."""
        self._up_hooks[n] = hook

    def use_daemons(self, script):
        """From now on the plugin's tunnels are userspace daemons whose counters follow script(n)."""
        self.model = DaemonModel(self.clock, self.host, script)
        return self.model

    # looking ----------------------------------------------------------------

    def restarts(self, iface, since=None):
        """Restarts of `iface` the watchdog made: a successful `down` of it followed by an `up` of it
        (SPEC-8.10), as [(down, up)] QuickCall pairs. Commands of user actions do not count."""
        first = since[1] if since else 0
        pairs, pending = [], None
        for index in range(first, len(self.host.quick_calls)):
            call = self.host.quick_calls[index]
            if call.iface != iface or index in self.user_calls:
                continue
            if call.action == "down":
                pending = call if call.rc == 0 else None
            elif pending is not None:
                pairs.append((pending, call))
                pending = None
        return pairs

    def restart_times(self, *ifaces, since=None):
        return sorted(down.at for iface in ifaces for down, _ in self.restarts(iface, since))

    def race_for_the_lock(self, change, horizon, when):
        """Like test_watchdog_rules.ReconnectRace: the test holds the tunnel lock (the one vpn_up uses) while the
        watchdog runs for `horizon` s; once the watchdog waits for the lock, change() — None, or an awaitable
        (a plugin call that then runs concurrently) — and the lock is let go. Sets self.mark."""
        lock = self.plugin._tunnel_lock
        self.mark = self.host.mark()
        found = {}

        async def scenario():
            task = None
            await lock.acquire()
            try:
                watchdog = asyncio.ensure_future(watchdog_for(self.plugin, self.clock, horizon, dict(GAMING_MODE)))
                await settle()
                found["waiting"] = not watchdog.done()
                found["while_held"] = self.host.tunnel_commands(self.mark)
                pending = change()
                if pending is not None:
                    task = asyncio.ensure_future(pending)
                await settle()
            finally:
                lock.release()
            if task is not None:
                found["result"] = await asyncio.wait_for(task, 10)
            await watchdog

        env.run(scenario())
        self.assertEqual(found["while_held"], [], "the watchdog ran tunnel commands while the tunnel lock was held")
        self.assertTrue(found["waiting"], f"precondition: {when} the watchdog waits for the tunnel lock{self.story()}")
        return found

    def t(self, moment):
        """Seconds into the scenario, for messages."""
        return round(moment - self.t0, 1)

    def ts(self, moments):
        return [self.t(moment) for moment in moments]

    def story(self, since=None):
        """What happened, for failure messages: the tunnel commands and the watchdog's errors."""
        calls = self.host.quick_calls[since[1]:] if since else self.host.quick_calls
        shown = [f"{self.t(c.at)}s {c.tool} {c.action} {c.iface} rc={c.rc}" for c in calls]
        if len(shown) > 16:
            shown = shown[:4] + ["..."] + shown[-11:]
        errors = [entry.fields.get("error") for entry in self.window.events("watchdog.error")]
        return f"\n  tunnel commands: {shown}\n  watchdog.error: {errors[:3]}"

    def assert_gap(self, gap, delay, what):
        self.assertGreaterEqual(gap, delay - EPS, f"{what}: {gap:g} s apart, the backoff is {delay} s")
        self.assertLessEqual(gap, delay + STALL_SLACK, f"{what}: {gap:g} s apart, expected about {delay} s")

    def assert_gaps(self, times, delays, what):
        gaps = [b - a for a, b in zip(times, times[1:])]
        self.assertGreaterEqual(len(gaps), len(delays), f"{what}: restarts at {self.ts(times)}")
        for k, (gap, delay) in enumerate(zip(gaps, delays), 1):
            self.assert_gap(gap, delay, f"{what}, restart {k} -> {k + 1} (restarts at {self.ts(times)})")


# ── SPEC-20.1 ─────────────────────────────────────────────────────────────────


class Resume(SleepTestCase):
    """SPEC-20.1: how a sleep is noticed, and what a resume resets."""

    def resume_lines(self):
        return self.window.events("watchdog.resume")

    def test_a_jump_of_2_seconds_or_more_is_a_resume(self):
        """SPEC-20.1: _suspend_offset() 2 s or more above the previous pass -> a resume: one `watchdog.resume`
        line in debug.log with `slept` in seconds, with the VPN switch off or on."""
        for slept in (RESUME_MIN, 2.5, 45, 600, 7 * HOUR):
            for switch_on in (False, True):
                with self.subTest(slept=slept, switch_on=switch_on):
                    self.fresh()
                    home = self.add("home.conf")
                    if switch_on:
                        self.connect(home)
                    self.suspend.sleep(self.clock.now + 30.5, slept)
                    self.run_watchdog(90, dict(GAMING_MODE))
                    lines = self.resume_lines()
                    self.assertEqual(len(lines), 1, f"`watchdog.resume` lines after a {slept} s sleep: "
                                                    f"{[e.line for e in lines]}{self.story()}")
                    value = lines[0].fields.get("slept")
                    self.assertTrue(isinstance(value, (int, float)) and not isinstance(value, bool),
                                    f"no `slept` in seconds: {lines[0].line}")
                    self.assertLessEqual(abs(value - slept), 1, f"slept {slept} s, the line says {lines[0].line}")

    def test_a_jump_under_2_seconds_is_no_resume(self):
        """SPEC-20.1: growth under 2 s from one pass to the next is no resume, also when such jumps add up over
        many passes (13.4 s in all): no `watchdog.resume` line, the tunnel is not restarted."""
        iface = self.connect(self.add("home.conf"))
        mark = self.host.mark()
        for i, seconds in enumerate((0.5, 1.0, 1.9, 1.9, 1.9, 1.9, 1.9, 1.9)):  # each between other passes
            self.suspend.sleep(self.clock.now + 10.5 + 10 * i, seconds)
        self.run_watchdog(150, dict(GAMING_MODE))
        self.assertEqual([e.line for e in self.resume_lines()], [])
        self.assertEqual(self.host.tunnel_commands(mark), [], f"the tunnel was restarted{self.story(mark)}")
        self.assertIn(iface, self.host.ifaces)

    def test_the_first_reading_is_taken_when_the_watchdog_starts(self):
        """SPEC-20.1: the first reading is taken when _vpn_watchdog() starts, before its first pause, so a sleep
        during that pause is a resume on the first pass (and, with the switch on, the tunnel is restarted)."""
        iface = self.connect(self.add("home.conf"))
        mark = self.host.mark()
        start = self.clock.now
        self.suspend.sleep(start + 1.5, 600)
        self.run_watchdog(30, dict(GAMING_MODE))
        self.assertTrue(self.suspend.reads, "_suspend_offset() was never read")
        self.assertEqual(self.t(self.suspend.reads[0]), self.t(start),
                         "the first reading was not taken when the watchdog started")
        self.assertEqual(len(self.resume_lines()), 1, f"a sleep in the first pause went unnoticed{self.story(mark)}")
        restarts = self.restarts(iface, mark)
        self.assertEqual(len(restarts), 1, self.story(mark))
        self.assertLessEqual(restarts[0][0].at, start + PASS + EPS, f"not restarted on the first pass{self.story(mark)}")

    def test_with_the_plugin_off_only_the_reading(self):
        """SPEC-20.1 (SPEC-15.6): with the plugin off the watchdog still reads _suspend_offset() on every pass and
        does nothing else: a resume starts nothing (no command, no interface scan, no mode poll) and writes
        nothing to debug.log."""
        self.connect(self.add("home.conf"))
        env.run(self.plugin.set_plugin_enabled(False))
        self.assertEqual(self.host.ifaces, set(), "precondition: turning the plugin off took the tunnel down")
        env.BLOCKED_CALLS.clear()
        mark = self.host.mark()
        window = LogWindow()
        start = self.clock.now
        self.suspend.sleep(start + 30.5, 600)
        self.run_watchdog(120, dict(GAMING_MODE))
        self.assertEqual(self.host.activity_since(mark), NOTHING)
        self.assertEqual(env.BLOCKED_CALLS, [], "a process was started")
        written = [e.line for e in window.entries() if e.event != "watchdog.start"]
        self.assertEqual(written, [], "with the plugin off the watchdog wrote to debug.log")
        reads = self.suspend.reads
        self.assertTrue(reads and reads[0] == start, f"first reading at {self.ts(reads[:1])}, the start was at 0")
        gaps = sorted({round(b - a, 3) for a, b in zip(reads, reads[1:])})
        self.assertTrue(gaps and gaps[-1] <= PASS + EPS, f"not read on every pass: gaps between readings {gaps}")
        self.assertGreaterEqual(reads[-1], start + 120 - PASS, "the readings stopped")

    def test_a_sleep_while_the_plugin_was_off_is_no_resume_later(self):
        """SPEC-20.1: the plugin off still takes the reading on every pass, so a sleep while it was off is not
        taken for a resume once the user turns the VPN on (vpn_on also turns the plugin on, SPEC-15.1): no
        `watchdog.resume` line, and after the connect no restart."""
        home = self.add("home.conf")
        env.run(self.plugin.set_plugin_enabled(False))
        start = self.clock.now
        self.suspend.sleep(start + 30.5, 600)
        mark = self.host.mark()
        answers = []

        async def turn_on():
            answers.append(await self.plugin.vpn_on(home))

        self.between_passes(start + 60, turn_on)
        self.run_watchdog(180, dict(GAMING_MODE))
        self.assertEqual(len(answers), 1, "precondition: the user turned the VPN on")
        self.assertIs(answers[0].get("ok"), True, f"precondition: vpn_on -> {answers[0]}")
        self.assertEqual([e.line for e in self.resume_lines()], [])
        self.assertEqual([(c.action, c.iface) for c in self.host.quick_calls[mark[1]:]], [("up", "home")],
                         f"the connect was followed by a restart{self.story(mark)}")

    def test_no_reading_no_resume(self):
        """SPEC-20.1 with SPEC-17.6: _suspend_offset() is None (the clocks are not available) -> no resume and the
        watchdog works as before: a dropped tunnel is brought back (SPEC-8.5), no `watchdog.error`."""
        iface = self.connect(self.add("home.conf"))
        self.host.drop(iface)
        mark = self.host.mark()
        self.suspend = lambda: None
        self.run_watchdog(60, dict(GAMING_MODE))
        self.assertEqual([e.line for e in self.resume_lines()], [])
        self.assertEqual([e.line for e in self.window.events("watchdog.error")], [])
        self.assertEqual([(c.action, c.rc) for c in self.host.quick_calls[mark[1]:]], [("up", 0)], self.story(mark))
        self.assertIn(iface, self.host.ifaces)

    def test_a_resume_starts_the_reconnect_backoff_over(self):
        """SPEC-20.1 with SPEC-8.5: the tunnel dropped and every reconnect fails — 6, 12, 24, 48, 96 s apart, the
        next one would wait 192 s. After a resume the next attempt comes on the first pass, and when it fails
        the one after it 6 s later: the count starts over."""
        iface = self.connect(self.add("home.conf"))
        self.host.drop(iface)
        mark = self.host.mark()
        wake = {}

        def on_up(n, now):
            if n == 6:
                wake["at"] = now + 20.5
                self.suspend.sleep(wake["at"], 900)

        self.host.up_script = lambda n: False   # the server is unreachable: every `up` fails
        self.host.on_up = on_up
        self.run_watchdog(400, dict(GAMING_MODE))
        attempts = [c.at for c in self.host.ups_since(mark)]
        self.assertIn("at", wake, f"precondition: six attempts{self.story(mark)}")
        before = [t for t in attempts if t < wake["at"]]
        after = [t for t in attempts if t >= wake["at"]]
        self.assertEqual(len(before), 6, f"attempts at {self.ts(attempts)}")
        for k, (a, b) in enumerate(zip(before, before[1:]), 1):
            self.assertTrue(RECONNECT_DELAYS[k - 1] - EPS <= b - a <= RECONNECT_DELAYS[k - 1] + PASS,
                            f"precondition: the backoff grows (SPEC-8.5); attempts at {self.ts(attempts)}")
        self.assertGreaterEqual(len(after), 2, f"attempts at {self.ts(attempts)}, resume at {self.t(wake['at'])}")
        self.assertLessEqual(after[0] - wake["at"], PASS + EPS,
                             f"after the resume the old backoff was waited for: attempts at {self.ts(attempts)}, "
                             f"resume at {self.t(wake['at'])}")
        gap = after[1] - after[0]
        self.assertTrue(RECONNECT_DELAYS[0] - EPS <= gap <= RECONNECT_DELAYS[0] + PASS,
                        f"after the resume a failure was retried {gap:g} s later, not 6 s: the count did not start over")

    def test_a_resume_starts_the_stall_backoff_over(self):
        """SPEC-20.1 with SPEC-20.4: a tunnel that keeps stalling was restarted three times (60 s, then 120 s
        apart; the next restart would wait 240 s). The system sleeps; after the resume (and its restart,
        SPEC-20.2) the stall restarts start over: the next one comes before the old 240 s are up, and the one
        after it 60 s later."""
        self.use_daemons(script_of((1, 300), then=DEAD_AFTER_HANDSHAKE))
        iface = self.connect(self.add("home.conf"))
        mark = self.host.mark()
        wake = {}

        def fall_asleep(now):
            wake["at"] = now + 30.5
            self.suspend.sleep(wake["at"], 900)

        self.after_up(4, fall_asleep)  # up 1 is the connect, ups 2-4 are the three stall restarts
        self.run_watchdog(1200, dict(GAMING_MODE))
        self.assertIn("at", wake, f"precondition: three stall restarts{self.story(mark)}")
        times = self.restart_times(iface, since=mark)
        before = [t for t in times if t < wake["at"]]
        after = [t for t in times if t >= wake["at"]]
        self.assertEqual(len(before), 3, f"restarts at {self.ts(times)}")
        self.assert_gaps(before, STALL_DELAYS[:2], "precondition: before the sleep")
        self.assertGreaterEqual(len(after), 3, f"expected the resume restart and two stall restarts after the "
                                               f"wake-up at {self.t(wake['at'])}: restarts at {self.ts(times)}")
        self.assertLessEqual(after[0] - wake["at"], PASS + EPS, f"no restart right after the resume{self.story(mark)}")
        self.assertLess(after[1], before[-1] + STALL_DELAYS[2],
                        f"after the resume the stall restart waited for the old backoff: restarts at {self.ts(times)}")
        self.assert_gap(after[2] - after[1], STALL_DELAYS[0], f"the stall restarts after the resume ({self.ts(times)})")


# ── SPEC-20.2 ─────────────────────────────────────────────────────────────────


class RestartAfterResume(SleepTestCase):
    """SPEC-20.2: woke up with the switch on and the selected profile's tunnel up -> one restart (down, then
    up) as soon as there is a network."""

    def wake_up(self, sleep=1800, outage=0, after=30.5):
        """The system wakes up `after` s from now after `sleep` s asleep; the network comes back `outage` s
        after the wake-up. Returns (wake-up, network back)."""
        wake = self.clock.now + after
        self.suspend.sleep(wake, sleep)
        if outage:
            self.network.outage(wake, wake + outage)
        return wake, wake + outage

    def test_one_restart_once_the_network_is_back(self):
        """SPEC-20.2 with SPEC-8.10: exactly one restart — `down` of that profile with its own config, then `up` —
        on the first pass once _network_up() is not False: at once, after 10 s, after 4 hours without a
        network. Until then no command at all, and afterwards nothing more (10 minutes)."""
        for name, content, iface, tool in PROFILES:
            for outage in (0, 10, 4 * HOUR):
                with self.subTest(profile=name, network_back_after=outage):
                    self.fresh()
                    saved = self.add(name, content)
                    self.assertEqual(self.connect(saved), iface)
                    profile = (core.CONFIGS_DIR / saved).read_text()
                    mark = self.host.mark()
                    wake, back = self.wake_up(outage=outage)
                    self.run_watchdog(back - self.clock.now + 600, dict(GAMING_MODE))
                    waiting = [argv for when, argv, rc in self.command_log if wake <= when < back]
                    self.assertEqual(waiting, [], "commands while there was no network")
                    restarts = self.restarts(iface, mark)
                    self.assertEqual(len(restarts), 1, self.story(mark))
                    self.assertEqual(len(self.host.tunnel_commands(mark)), 2,
                                     f"more than the restart's down and up{self.story(mark)}")
                    down, up = restarts[0]
                    self.assertGreaterEqual(down.at, back - EPS, "restarted before the network was back")
                    self.assertLessEqual(down.at, back + PASS + EPS,
                                         f"restarted {down.at - back:g} s after the network was back")
                    self.assertEqual((down.tool, up.tool), (tool, tool))
                    self.assertEqual(wg_quick_entries(down.content or ""), wg_quick_entries(profile),
                                     "the down did not get the profile's config")
                    self.assertEqual(up.rc, 0)
                    self.assertIn(iface, self.host.ifaces)

    def test_switch_turned_off_while_waiting(self):
        """SPEC-20.2: woke up without a network and the user turns the VPN off before it is back -> nothing to
        wait for: no `up` at all (only vpn_off's own down), the tunnel stays down."""
        iface = self.connect(self.add("home.conf"))
        mark = self.host.mark()
        wake, back = self.wake_up(outage=300)
        answers = []

        async def turn_off():
            answers.append(await self.plugin.vpn_off())

        self.between_passes(wake + 60, turn_off)
        self.run_watchdog(back - self.clock.now + 300, dict(GAMING_MODE))
        self.assertEqual([a.get("ok") for a in answers], [True], f"precondition: vpn_off -> {answers}")
        self.assertEqual(self.host.ups_since(mark), [], f"the tunnel was brought up again{self.story(mark)}")
        self.assertEqual([(c.action, c.iface) for c in self.host.quick_calls[mark[1]:]], [("down", iface)],
                         self.story(mark))
        self.assertNotIn(iface, self.host.ifaces)
        self.assertIs(self.status()["vpn_on"], False)

    def test_another_vpn_means_no_restart(self):
        """SPEC-20.2 with SPEC-15.4: another VPN (amn0) is up at the wake-up, or starts while the plugin waits for
        the network -> no restart (no `up`); the plugin steps aside: its tunnel down, the switch off, amn0
        untouched."""
        for when in ("at the wake-up", "while waiting for the network"):
            with self.subTest(amn0=when):
                self.fresh()
                iface = self.connect(self.add("home.conf"))
                mark = self.host.mark()
                if when == "at the wake-up":
                    wake, back = self.wake_up()
                    self.host.at(wake, lambda: self.host.ifaces.add("amn0"))
                else:
                    wake, back = self.wake_up(outage=120)
                    self.host.at(wake + 30, lambda: self.host.ifaces.add("amn0"))
                self.run_watchdog(back - self.clock.now + 300, dict(GAMING_MODE))
                self.assertEqual(self.host.ups_since(mark), [], f"restarted next to another VPN{self.story(mark)}")
                self.assertNotIn(iface, self.host.ifaces, "the plugin did not step aside")
                self.assert_untouched("amn0")
                st = self.status()
                self.assertIs(st["vpn_on"], False)
                self.assertEqual(st["state"], "blocked")

    def test_a_tunnel_that_dropped_meanwhile_comes_back_by_the_reconnect(self):
        """SPEC-20.2 with SPEC-8.5, SPEC-20.3 and SPEC-20.8: woke up without a network, and the tunnel dropped
        meanwhile -> when the network is back the ordinary reconnect brings it up on the next pass: one `up`, no
        `down`, and no separate restart (no `watchdog.restart` line)."""
        iface = self.connect(self.add("home.conf"))
        mark = self.host.mark()
        wake, back = self.wake_up(outage=120)
        self.host.at(wake + 30, lambda: self.host.drop(iface))
        self.run_watchdog(back - self.clock.now + 300, dict(GAMING_MODE))
        self.assertEqual([(c.action, c.iface, c.rc) for c in self.host.quick_calls[mark[1]:]], [("up", iface, 0)],
                         self.story(mark))
        self.assertEqual(len(self.host.tunnel_commands(mark)), 1, "more tunnel commands than the reconnect")
        self.assertEqual([e.line for e in self.window.events("watchdog.restart")], [],
                         "the dropped tunnel was brought back by a restart, not by the ordinary reconnect")
        up = self.host.ups_since(mark)[0]
        self.assertTrue(back - EPS <= up.at <= back + PASS + EPS,
                        f"reconnected at {self.t(up.at)}, the network was back at {self.t(back)}")
        self.assertIn(iface, self.host.ifaces)

    def test_unknown_network_counts_as_up(self):
        """SPEC-20.2 with SPEC-17.5: _network_up() is None (the routing tables cannot be read; also the real
        function with no tables in the fake /proc) -> not False: the restart comes on the first pass."""
        shutil.rmtree(env.PROC_DIR / "net", ignore_errors=True)
        for variant in ("returns None", "real, no tables"):
            with self.subTest(network_up=variant):
                self.fresh()
                self.network = (lambda exclude=(): None) if variant == "returns None" else REAL_NETWORK_UP
                iface = self.connect(self.add("home.conf"))
                mark = self.host.mark()
                wake, _ = self.wake_up()
                self.run_watchdog(120, dict(GAMING_MODE))
                restarts = self.restarts(iface, mark)
                self.assertEqual(len(restarts), 1, self.story(mark))
                self.assertLessEqual(restarts[0][0].at, wake + PASS + EPS, self.story(mark))

    def test_the_network_check_leaves_the_vpn_interfaces_out(self):
        """SPEC-20.2: the check is _network_up(exclude=<all VPN interfaces up>): each call while the restart
        waits has every VPN interface that is up in `exclude`."""
        iface = self.connect(self.add("home.conf"))
        mark = self.host.mark()
        wake, back = self.wake_up(outage=60)
        self.run_watchdog(back - self.clock.now + 60, dict(GAMING_MODE))
        self.assertEqual(len(self.restarts(iface, mark)), 1, f"precondition: the restart{self.story(mark)}")
        waiting = [call for call in self.network.calls if wake <= call[0] < back]
        self.assertTrue(waiting, "the network was not checked while the restart waited")
        for when, exclude, up in waiting:
            self.assertLessEqual(up, exclude, f"at {self.t(when)} s: exclude={sorted(exclude)}, VPN up: {sorted(up)}")

    def test_the_tunnels_own_default_route_is_no_network(self):
        """SPEC-20.2 with SPEC-17.5 (the real _network_up on routing tables in the fake /proc): after the wake-up
        Wi-Fi has no default route yet; the tunnel's own default route (wg-quick's table 51820, seen in
        ipv6_route) is still there -> no restart until Wi-Fi's default route is back."""
        self.addCleanup(shutil.rmtree, env.PROC_DIR / "net", True)
        self.network = REAL_NETWORK_UP
        iface = self.connect(self.add("home.conf"))
        write_routes(ipv4=[WIFI_SUBNET, WIFI_DEFAULT], ipv6=[tunnel_default6(iface), LO_UNREACHABLE6])
        mark = self.host.mark()
        wake, _ = self.wake_up()
        back = wake + 90
        self.host.at(wake - 10, lambda: write_routes(ipv4=[WIFI_SUBNET],
                                                     ipv6=[tunnel_default6(iface), LO_UNREACHABLE6]))
        self.host.at(back, lambda: write_routes(ipv4=[WIFI_SUBNET, WIFI_DEFAULT],
                                                ipv6=[tunnel_default6(iface), LO_UNREACHABLE6]))
        self.run_watchdog(back - self.clock.now + 120, dict(GAMING_MODE))
        restarts = self.restarts(iface, mark)
        self.assertEqual(len(restarts), 1, self.story(mark))
        self.assertGreaterEqual(restarts[0][0].at, back - EPS,
                                f"restarted at {self.t(restarts[0][0].at)} s over the tunnel's own route; Wi-Fi was "
                                f"back at {self.t(back)} s")
        self.assertLessEqual(restarts[0][0].at, back + PASS + EPS, self.story(mark))


class RestartRecheck(SleepTestCase):
    """SPEC-20.2: the restart runs under the tunnel lock and checks again there — switch and plugin on, the same
    profile selected, its tunnel up, no other VPN — and otherwise runs no command. Staged like
    test_watchdog_rules.ReconnectRace: the test holds the tunnel lock (the one vpn_up uses), the system sleeps
    during the watchdog's first pause, so the first pass wants to restart and waits for the lock; then the
    situation changes and the lock is let go."""

    def setUp(self):
        super().setUp()
        self.home = self.add("home.conf")
        self.work = self.add("work.conf")
        self.iface = self.connect(self.home)

    def race(self, change, horizon=4):
        """The system sleeps during the watchdog's first pause, then race_for_the_lock()."""
        self.suspend.sleep(self.clock.now + 1.5, 900)
        return self.race_for_the_lock(change, horizon, "after the wake-up")

    def test_switch_turned_off(self):
        """SPEC-20.2: the switch went off (vpn_off) while the restart waited for the lock -> no restart, no `up`."""
        found = self.race(lambda: self.plugin.vpn_off())
        self.assertIs(found["result"].get("ok"), True, f"precondition: vpn_off -> {found['result']}")
        self.assertEqual(self.host.ups_since(self.mark), [], self.story(self.mark))
        self.assertNotIn(self.iface, self.host.ifaces)

    def test_plugin_turned_off(self):
        """SPEC-20.2: the plugin went off while the restart waited for the lock -> no restart, no `up`."""
        self.race(lambda: self.plugin.set_plugin_enabled(False))
        self.assertEqual(self.host.ups_since(self.mark), [], self.story(self.mark))
        self.assertNotIn(self.iface, self.host.ifaces)

    def test_another_profile_selected(self):
        """SPEC-20.2: another profile was selected (set_active_config) while the restart waited for the lock ->
        no restart: no tunnel command in that pass."""
        self.race(lambda: self.plugin.set_active_config(self.work))
        self.assertEqual(self.host.tunnel_commands(self.mark), [], self.story(self.mark))
        self.assertIn(self.iface, self.host.ifaces)

    def test_the_tunnel_dropped(self):
        """SPEC-20.2 (with SPEC-20.8): the tunnel dropped while the restart waited for the lock -> no restart (no
        `watchdog.restart` line); the next pass brings it back by the ordinary reconnect: one `up`, no `down`."""
        self.race(lambda: self.host.drop(self.iface), horizon=10)
        self.assertEqual([(c.action, c.iface, c.rc) for c in self.host.quick_calls[self.mark[1]:]],
                         [("up", self.iface, 0)], self.story(self.mark))
        self.assertEqual([e.line for e in self.window.events("watchdog.restart")], [],
                         "the dropped tunnel was brought back by a restart, not by the ordinary reconnect")

    def test_another_vpn_started(self):
        """SPEC-20.2: another VPN (amn0) came up while the restart waited for the lock -> no restart, no `up`;
        amn0 is not touched."""
        self.race(lambda: self.host.ifaces.add("amn0"), horizon=10)
        self.assertEqual(self.host.ups_since(self.mark), [], self.story(self.mark))
        self.assert_untouched("amn0")
        self.assertNotIn(self.iface, self.host.ifaces, "the plugin did not step aside (SPEC-15.4)")


class StallRestartRecheck(SleepTestCase):
    """SPEC-20.4 ("restarts it as in SPEC-20.2") with SPEC-20.2: a stall restart, too, runs under the tunnel lock
    and checks again there. The tunnel handshakes and then gets no answer; the test holds the tunnel lock, so
    once the watchdog finds the tunnel stalled (after 40 s of silence) it waits for the lock; then the situation
    changes and the lock is let go."""

    HORIZON = 120

    def setUp(self):
        super().setUp()
        self.use_daemons(script_of(DEAD_AFTER_HANDSHAKE, then=HEALTHY))
        self.home = self.add("home.conf")
        self.work = self.add("work.conf")
        self.iface = self.connect(self.home)

    def race(self, change):
        return self.race_for_the_lock(change, self.HORIZON, "once the tunnel is stalled")

    def test_switch_turned_off(self):
        """SPEC-20.4 / SPEC-20.2: the switch went off (vpn_off) while the stall restart waited for the lock -> no
        restart, no `up`."""
        found = self.race(lambda: self.plugin.vpn_off())
        self.assertIs(found["result"].get("ok"), True, f"precondition: vpn_off -> {found['result']}")
        self.assertEqual(self.host.ups_since(self.mark), [], self.story(self.mark))
        self.assertNotIn(self.iface, self.host.ifaces)

    def test_plugin_turned_off(self):
        """SPEC-20.4 / SPEC-20.2: the plugin went off while the stall restart waited for the lock -> no `up`."""
        self.race(lambda: self.plugin.set_plugin_enabled(False))
        self.assertEqual(self.host.ups_since(self.mark), [], self.story(self.mark))
        self.assertNotIn(self.iface, self.host.ifaces)

    def test_another_profile_selected(self):
        """SPEC-20.4 / SPEC-20.2: another profile was selected (set_active_config) while the stall restart waited
        for the lock -> the stalled tunnel is not restarted: no `up` of it (the selected profile is then brought
        up by the reconnect, SPEC-8.5)."""
        self.race(lambda: self.plugin.set_active_config(self.work))
        self.assertEqual([c for c in self.host.ups_since(self.mark) if c.iface == self.iface], [],
                         self.story(self.mark))

    def test_the_tunnel_dropped(self):
        """SPEC-20.4 / SPEC-20.2 (with SPEC-20.8): the tunnel dropped while the stall restart waited for the lock
        -> no restart (no `watchdog.restart` line); the ordinary reconnect brings it back: one `up`, no `down`."""
        self.race(lambda: self.host.drop(self.iface))
        self.assertEqual([(c.action, c.iface, c.rc) for c in self.host.quick_calls[self.mark[1]:]],
                         [("up", self.iface, 0)], self.story(self.mark))
        self.assertEqual([e.line for e in self.window.events("watchdog.restart")], [],
                         "the dropped tunnel was brought back by a restart, not by the ordinary reconnect")

    def test_another_vpn_started(self):
        """SPEC-20.4 / SPEC-20.2: another VPN (amn0) came up while the stall restart waited for the lock -> no
        `up`; amn0 is not touched, and the plugin steps aside (SPEC-15.4)."""
        self.race(lambda: self.host.ifaces.add("amn0"))
        self.assertEqual(self.host.ups_since(self.mark), [], self.story(self.mark))
        self.assert_untouched("amn0")
        self.assertNotIn(self.iface, self.host.ifaces, "the plugin did not step aside (SPEC-15.4)")


# ── SPEC-20.3 and the revised SPEC-8.5 ───────────────────────────────────────


class ReconnectWaitsForTheNetwork(SleepTestCase):
    """SPEC-20.3 and SPEC-8.5: the switch is on, the tunnel is gone, and _network_up() is False."""

    def dropped(self):
        iface = self.connect(self.add("home.conf"))
        self.host.drop(iface)
        return iface, self.host.mark()

    def test_no_attempt_without_a_network_however_long(self):
        """SPEC-20.3 / SPEC-8.5: no network for 4 hours -> no `up` at all, in Gaming and in Desktop Mode; once
        the network is back the attempt comes on the next pass and connects."""
        for label, mode in (("Gaming", GAMING_MODE), ("Desktop", DESKTOP_MODE)):
            with self.subTest(mode=label):
                self.fresh()
                self.host.mode = mode
                iface, mark = self.dropped()
                back = self.clock.now + 4 * HOUR
                self.network.outage(self.clock.now, back)
                self.run_watchdog(4 * HOUR + 120, dict(mode))
                ups = self.host.ups_since(mark)
                self.assertEqual(self.ts(c.at for c in ups if c.at < back), [], "`up` without a network")
                self.assertEqual(len(ups), 1, self.story(mark))
                self.assertTrue(back - EPS <= ups[0].at <= back + PASS + EPS,
                                f"reconnected at {self.t(ups[0].at)}, the network was back at {self.t(back)}")
                self.assertEqual(ups[0].rc, 0)
                self.assertIn(iface, self.host.ifaces)

    def test_the_attempt_comes_on_the_next_pass_even_during_a_backoff(self):
        """SPEC-20.3: every reconnect fails (6, 12, 24, 48 s ... SPEC-8.5); after the fifth failure the next try
        would wait 96 s. The network is gone for 30 s meanwhile: no attempt while it is gone, and the next
        one comes on the first pass after it is back, not at the end of the 96 s."""
        iface, mark = self.dropped()
        outage = {}

        def on_up(n, now):
            if n == 5:
                outage["from"], outage["to"] = now + 10, now + 40
                self.network.outage(now + 10, now + 40)

        self.host.up_script = lambda n: False
        self.host.on_up = on_up
        self.run_watchdog(400, dict(GAMING_MODE))
        attempts = [c.at for c in self.host.ups_since(mark)]
        self.assertIn("to", outage, f"precondition: five attempts{self.story(mark)}")
        self.assertEqual(self.ts(t for t in attempts if outage["from"] <= t < outage["to"]), [],
                         "`up` without a network")
        later = [t for t in attempts if t >= outage["to"]]
        self.assertTrue(later, f"no attempt after the network came back: {self.ts(attempts)}")
        self.assertLessEqual(later[0] - outage["to"], PASS + EPS,
                             f"the next attempt came {later[0] - outage['to']:g} s after the network was back "
                             f"(attempts at {self.ts(attempts)}, network back at {self.t(outage['to'])})")

    def test_waiting_for_the_network_is_no_failure(self):
        """SPEC-20.3 / SPEC-8.5: three failed attempts (the next would wait 24 s), then no network for 30 minutes:
        no attempts and no failures counted meanwhile. After it is back the next attempt comes on the next
        pass; when it fails as well, the one after it waits no longer than a fourth failure in a row allows
        (48 s) — not the 300 s cap that counting the waiting passes as failures would give."""
        iface, mark = self.dropped()
        outage = {}

        def on_up(n, now):
            if n == 3:
                outage["from"], outage["to"] = now + 2, now + 2 + 1800
                self.network.outage(now + 2, now + 2 + 1800)

        self.host.up_script = lambda n: False
        self.host.on_up = on_up
        self.run_watchdog(2000, dict(GAMING_MODE))
        attempts = [c.at for c in self.host.ups_since(mark)]
        self.assertIn("to", outage, f"precondition: three attempts{self.story(mark)}")
        self.assertEqual(self.ts(t for t in attempts if outage["from"] <= t < outage["to"]), [],
                         "`up` without a network")
        later = [t for t in attempts if t >= outage["to"]]
        self.assertGreaterEqual(len(later), 2, f"attempts at {self.ts(attempts)}")
        self.assertLessEqual(later[0] - outage["to"], PASS + EPS, f"attempts at {self.ts(attempts)}")
        gap = later[1] - later[0]
        self.assertGreaterEqual(gap, RECONNECT_DELAYS[0] - EPS, "a failed attempt was retried without a delay")
        self.assertLessEqual(gap, RECONNECT_DELAYS[3] + PASS,
                             f"after the network was back a failure was retried {gap:g} s later: the waiting "
                             f"passes were counted as failures")


# ── SPEC-20.4 ─────────────────────────────────────────────────────────────────


class StalledTunnel(SleepTestCase):
    """SPEC-20.4 with SPEC-9.7: a userspace tunnel that had a handshake gets no answers any more."""

    def test_a_stalled_tunnel_is_restarted(self):
        """SPEC-20.4 (SPEC-9.7, SPEC-8.10): the server answers for 5 minutes, then nothing comes back while the
        client keeps sending -> one restart (down with the profile's config, then up), not before rx has been
        still for 40 s and within two counter checks after that; the new tunnel works and is left alone."""
        for name, content, iface, tool in PROFILES:
            with self.subTest(profile=name):
                self.fresh()
                model = self.use_daemons(script_of((1, 300)))
                saved = self.add(name, content)
                self.connect(saved)
                profile = (core.CONFIGS_DIR / saved).read_text()
                mark = self.host.mark()
                silent = model.daemons[iface].silent_from
                self.run_watchdog(1800, dict(GAMING_MODE))
                restarts = self.restarts(iface, mark)
                self.assertEqual(len(restarts), 1, self.story(mark))
                self.assertEqual(len(self.host.tunnel_commands(mark)), 2, self.story(mark))
                down, up = restarts[0]
                self.assertGreaterEqual(down.at, silent + SILENCE - EPS,
                                        f"restarted {down.at - silent:g} s after the last answer (SPEC-9.7: 40 s)")
                self.assertLessEqual(down.at, silent + SILENCE + STALL_SLACK + PASS,
                                     f"restarted only {down.at - silent:g} s after the last answer")
                self.assertEqual((down.tool, up.tool), (tool, tool))
                self.assertEqual(wg_quick_entries(down.content or ""), wg_quick_entries(profile),
                                 "the down did not get the profile's config")
                self.assertEqual(up.rc, 0)

    def test_the_counters_are_read_at_most_every_10_seconds(self):
        """SPEC-20.4: the watchdog reads the counters (core._tunnel_stats, over UAPI) at most once per 10 s — over
        an hour with a tunnel that works for 20 minutes, stalls, is restarted and works again."""
        model = self.use_daemons(script_of((1, 1200)))
        iface = self.connect(self.add("home.conf"))
        mark = self.host.mark()
        self.run_watchdog(HOUR, dict(GAMING_MODE))
        self.assertEqual(len(self.restarts(iface, mark)), 1, f"precondition: the stall was restarted{self.story(mark)}")
        times = [when for when, _, _ in model.reads]
        self.assertGreaterEqual(len(times), 2, "the counters were not read")
        gaps = [b - a for a, b in zip(times, times[1:])]
        self.assertGreaterEqual(min(gaps), SAMPLE_MIN - EPS, f"counters read {min(gaps):g} s apart")

    def test_no_restart_with_the_switch_off(self):
        """SPEC-20.4: only with the switch on: a stalled tunnel that is up while the switch is off (found up and
        reported by get_status, SPEC-15.5) is not restarted — no tunnel command in an hour."""
        model = self.use_daemons(script_of())
        self.add("home.conf")
        self.host.ifaces.add("home")
        self.host.owned_ifaces.add("home")
        model.start("home", 1, 30)   # handshakes, answers for 30 s, then nothing
        st = self.status()
        self.assertTrue(st["connected"] and not st["vpn_on"], f"precondition: found up, switch off: {st}")
        mark = self.host.mark()
        self.run_watchdog(HOUR, dict(GAMING_MODE))
        self.assertEqual(self.host.tunnel_commands(mark), [], self.story(mark))

    def test_no_restart_without_a_network(self):
        """SPEC-20.4 (the network check as in SPEC-20.2): the tunnel stalls while _network_up() is False -> no
        restart for the hour without a network (each check has the tunnel in `exclude`); once it is back the
        stalled tunnel is restarted at the next counter check."""
        model = self.use_daemons(script_of((1, 300)))
        iface = self.connect(self.add("home.conf"))
        mark = self.host.mark()
        silent = model.daemons[iface].silent_from
        back = silent - 10 + HOUR
        self.network.outage(silent - 10, back)
        self.run_watchdog(back - self.clock.now + 300, dict(GAMING_MODE))
        restarts = self.restarts(iface, mark)
        self.assertEqual(self.ts(down.at for down, _ in restarts if down.at < back), [], "restarted without a network")
        self.assertEqual(len(restarts), 1, self.story(mark))
        self.assertLessEqual(restarts[0][0].at, back + CHECK_EVERY + PASS,
                             f"restarted {restarts[0][0].at - back:g} s after the network was back")
        checks = [call for call in self.network.calls if call[0] < back]
        self.assertTrue(checks, "the network was never checked")
        for when, exclude, up in checks:
            self.assertLessEqual(up, exclude, f"at {self.t(when)} s: exclude={sorted(exclude)}, VPN up: {sorted(up)}")


class StallBackoff(SleepTestCase):
    """SPEC-20.4: restarts of a tunnel that keeps stalling are deferred: 60, 120, 240 ... at most 1800 s."""

    def keeps_stalling(self, *first):
        """The first tunnel works for 5 minutes (or as `first` says); every later one handshakes and then gets
        no answer at all."""
        self.use_daemons(script_of(*(first or ((1, 300),)), then=DEAD_AFTER_HANDSHAKE))
        self.add("work.conf")
        iface = self.connect(self.add("home.conf"))
        return iface, self.host.mark()

    def test_restarts_back_off_60_120_240_up_to_1800(self):
        """SPEC-20.4: the tunnel stalls again after every restart -> the restarts come 60, 120, 240, 480, 960 s
        apart, then 1800 s (the cap) and 1800 s again; not sooner, and not later than the next counter checks."""
        iface, mark = self.keeps_stalling()
        self.run_watchdog(400 + sum(STALL_DELAYS) + 100, dict(GAMING_MODE))
        times = self.restart_times(iface, since=mark)
        self.assertGreaterEqual(len(times), len(STALL_DELAYS) + 1, f"restarts at {self.ts(times)}{self.story(mark)}")
        self.assert_gaps(times, STALL_DELAYS, "a tunnel that keeps stalling")

    def test_30_minutes_without_a_stall_start_the_count_again(self):
        """SPEC-20.4: three restarts (60 s, then 120 s apart). The new tunnel then works for 31 minutes before it
        stalls: after the restart for that stall the next one comes 60 s later again. After only 20 minutes of
        work the count goes on: 480 s."""
        for works_for, delay in ((31 * 60, STALL_DELAYS[0]), (20 * 60, STALL_DELAYS[3])):
            with self.subTest(works_for_minutes=works_for // 60):
                self.fresh()
                iface, mark = self.keeps_stalling((1, 300), DEAD_AFTER_HANDSHAKE, DEAD_AFTER_HANDSHAKE, (1, works_for))
                self.run_watchdog(300 + 60 + 120 + works_for + 120 + delay + 200, dict(GAMING_MODE))
                times = self.restart_times(iface, since=mark)
                self.assertGreaterEqual(len(times), 5, f"restarts at {self.ts(times)}{self.story(mark)}")
                self.assert_gaps(times[:3], STALL_DELAYS[:2], "precondition: the first three")
                self.assertGreater(times[3] - times[2], works_for, f"precondition: restarts at {self.ts(times)}")
                self.assert_gap(times[4] - times[3], delay,
                                f"after {works_for // 60} minutes without a stall (restarts at {self.ts(times)})")

    def test_a_mode_switch_starts_the_count_again(self):
        """SPEC-20.4: after three restarts the next one would wait 240 s; 20 s after the third the Deck goes from
        Gaming to Desktop Mode: the tunnel is restarted as soon as it is stalled again (before the 240 s are
        up), and the restart after that comes 60 s later (not 480 s)."""
        iface, mark = self.keeps_stalling()
        switch = {}
        self.after_up(4, lambda now: switch.setdefault("at", now + 20))
        self.host.mode = lambda: DESKTOP_MODE if self.clock.now >= switch.get("at", math.inf) else GAMING_MODE
        self.run_watchdog(1600, dict(GAMING_MODE))
        times = self.restart_times(iface, since=mark)
        self.assertIn("at", switch, f"precondition: three restarts{self.story(mark)}")
        self.assertGreaterEqual(len(times), 5, f"restarts at {self.ts(times)}{self.story(mark)}")
        self.assert_gaps(times[:3], STALL_DELAYS[:2], "precondition: the first three")
        self.assertLess(times[3] - times[2], STALL_DELAYS[2],
                        f"after the mode switch at {self.t(switch['at'])} the old backoff was waited for: "
                        f"restarts at {self.ts(times)}")
        self.assert_gap(times[4] - times[3], STALL_DELAYS[0], f"after the mode switch (restarts at {self.ts(times)})")

    def test_user_actions_start_the_count_again(self):
        """SPEC-20.4: after three restarts the next one would wait 240 s; 20 s after the third the user calls
        vpn_on() (the VPN is on already: nothing to do), select_profile() of the selected profile,
        select_profile() of another one (the tunnel switches to it), or vpn_off() — followed by vpn_up(), the
        low-level call, which is none of these actions: the next restart comes as soon as the tunnel is
        stalled (before the 240 s are up), and the one after it 60 s later (not 480 s)."""
        async def off_then_up(plugin):
            res = await plugin.vpn_off()
            if not res.get("ok"):
                return res
            return await plugin.vpn_up("home.conf")

        actions = {
            "vpn_on()": lambda plugin: plugin.vpn_on(),
            "select_profile(selected)": lambda plugin: plugin.select_profile("home.conf"),
            "select_profile(other)": lambda plugin: plugin.select_profile("work.conf"),
            "vpn_off(), then vpn_up()": off_then_up,
        }
        for label, action in actions.items():
            with self.subTest(action=label):
                self.fresh()
                iface, mark = self.keeps_stalling()
                answers, when = [], {}

                async def act(action=action):
                    answers.append(await action(self.plugin))

                def schedule(now):
                    when["at"] = now + 20
                    self.between_passes(now + 20, act)

                self.after_up(4, schedule)
                self.run_watchdog(1600, dict(GAMING_MODE))
                self.assertEqual([a.get("ok") for a in answers], [True], f"precondition: {label} -> {answers}")
                times = self.restart_times(iface, "work", since=mark)
                self.assertGreaterEqual(len(times), 5, f"restarts at {self.ts(times)}{self.story(mark)}")
                self.assert_gaps(times[:3], STALL_DELAYS[:2], "precondition: the first three")
                self.assertLess(times[3] - times[2], STALL_DELAYS[2],
                                f"after {label} at {self.t(when['at'])} the old backoff was waited for: "
                                f"restarts at {self.ts(times)}")
                self.assert_gap(times[4] - times[3], STALL_DELAYS[0], f"after {label} (restarts at {self.ts(times)})")


# ── SPEC-20.5 and the anti-loop property ─────────────────────────────────────


class NoEndlessRestarts(SleepTestCase):
    """SPEC-20.5: a server that does not answer does not keep the plugin restarting; and, end to end, a broken
    server costs a bounded number of commands."""

    def test_a_tunnel_without_a_handshake_is_never_restarted(self):
        """SPEC-20.5 (SPEC-9.6): the server never answers (handshake 0) while the client sends 1500 B/s: six hours
        of the watchdog bring no restart at all, and the state is no_response."""
        model = self.use_daemons(script_of(then=NEVER_ANSWERS))
        iface = self.connect(self.add("awghome.conf", AWG_CONF))
        mark = self.host.mark()
        self.run_watchdog(6 * HOUR, dict(GAMING_MODE))
        self.assertEqual(self.host.tunnel_commands(mark), [], self.story(mark))
        self.assertTrue(model.reads, "precondition: the counters were checked")
        self.assertIn(iface, self.host.ifaces)
        self.assertEqual(self.status()["state"], "no_response")

    def test_after_a_restart_the_new_tunnel_must_handshake_first(self):
        """SPEC-20.5: after a stall restart the new tunnel gets no handshake for 2 hours while tx keeps growing:
        no further restart in that time. Then it handshakes, the server falls silent again, and the next
        restart comes after 40 s of silence."""
        self.use_daemons(script_of((1, 300), (2 * HOUR, 0)))
        iface = self.connect(self.add("home.conf"))
        mark = self.host.mark()
        self.run_watchdog(300 + 120 + 2 * HOUR + 300, dict(GAMING_MODE))
        restarts = self.restarts(iface, mark)
        self.assertGreaterEqual(len(restarts), 1, self.story(mark))
        handshake = restarts[0][1].at + 2 * HOUR
        self.assertEqual(self.ts(down.at for down, _ in restarts[1:] if down.at < handshake), [],
                         f"restarted before the new tunnel's first handshake at {self.t(handshake)}")
        self.assertEqual(len(restarts), 2, self.story(mark))
        second = restarts[1][0].at
        self.assertGreaterEqual(second, handshake + SILENCE - EPS)
        self.assertLessEqual(second, handshake + SILENCE + STALL_SLACK + PASS,
                             f"restarted {second - handshake:g} s after the handshake")

    def test_a_broken_server_costs_a_bounded_number_of_commands(self):
        """Anti-loop (SPEC-8.5, SPEC-20.4, SPEC-20.5) over six hours of the watchdog:
        - every `up` fails -> reconnects 6, 12 ... 192 s apart, then every 300 s (the cap): at most 77
          attempts (and the plugin keeps trying: at least one per 300 s);
        - the tunnel comes up, but the server never answers (handshake 0) -> no tunnel command at all;
        - the server handshakes and then never answers -> restarts 60, 120 ... 960 s apart, then every
          1800 s (the cap): at most 17 restarts, 34 tunnel commands (and at least one per 1800 s)."""
        horizon = 6 * HOUR
        reconnects = most_events(horizon, RECONNECT_DELAYS)
        restarts = most_events(horizon - SILENCE, STALL_DELAYS)
        with self.subTest(server="every up fails"):
            self.fresh()
            iface = self.connect(self.add("home.conf"))
            self.host.drop(iface)
            mark = self.host.mark()
            self.host.fail_up = {iface}
            self.run_watchdog(horizon, dict(GAMING_MODE))
            ups = self.host.ups_since(mark)
            self.assertLessEqual(len(ups), reconnects, f"{len(ups)} attempts in 6 h")
            self.assertLessEqual(len(self.host.tunnel_commands(mark)), reconnects)
            self.assertGreaterEqual(len(ups), (horizon - sum(RECONNECT_DELAYS[:-1])) // (RECONNECT_DELAYS[-1] + PASS),
                                    "the plugin stopped retrying")
        with self.subTest(server="never answers"):
            self.fresh()
            self.use_daemons(script_of(then=NEVER_ANSWERS))
            self.connect(self.add("home.conf"))
            mark = self.host.mark()
            self.run_watchdog(horizon, dict(GAMING_MODE))
            self.assertEqual(self.host.tunnel_commands(mark), [], self.story(mark))
        with self.subTest(server="handshakes, then never answers"):
            self.fresh()
            self.use_daemons(script_of(then=DEAD_AFTER_HANDSHAKE))
            iface = self.connect(self.add("home.conf"))
            mark = self.host.mark()
            self.run_watchdog(horizon, dict(GAMING_MODE))
            made = self.restarts(iface, mark)
            self.assertLessEqual(len(made), restarts, f"{len(made)} restarts in 6 h{self.story(mark)}")
            self.assertLessEqual(len(self.host.tunnel_commands(mark)), 2 * restarts, self.story(mark))
            self.assertGreaterEqual(len(made), (horizon - sum(STALL_DELAYS[:5])) // (STALL_DELAYS[-1] + STALL_SLACK),
                                    "the plugin stopped restarting the stalled tunnel")


# ── SPEC-20.6 (real UAPI sockets) ─────────────────────────────────────────────


def uapi_reply_body(daemon, now, awg):
    """The key=value lines of the daemon's `get` reply at virtual time `now` (keys and endpoint included)."""
    handshake, rx, tx = daemon.counters(now)
    peer = {**PEERS[0], "sec": handshake, "nsec": 123_456_789 if handshake else 0, "tx": tx, "rx": rx}
    return uapi_body(peers=(peer,), awg=awg)


class UapiTunnels:
    """`wg-quick|awg-quick up|down FILE` for userspace daemons with real UAPI sockets: `up` makes a TUN
    interface in the fake /sys/class/net and serves /var/run/wireguard|amneziawg/IFACE.sock (FakeUapiDaemon),
    whose counters follow script(n) like DaemonModel; `down` ends it. FILE is resolved like wg-quick's
    parse_options (fake_host.quick_target)."""

    def __init__(self, sysfs, clock, script):
        self.sysfs = sysfs
        self.clock = clock
        self.script = script
        self.daemons = {}   # iface -> (Daemon, FakeUapiDaemon)
        self.started = 0

    def answer(self, argv):
        tool = os.path.basename(argv[0]) if argv else ""
        if tool not in ("wg-quick", "awg-quick") or len(argv) < 3 or argv[1] not in ("up", "down"):
            return 0, "", ""
        path, iface = quick_target(tool, argv[2])
        if iface is None or not Path(path).is_file():
            return 1, "", f"{tool}: `{path}' does not exist"
        if argv[1] == "up":
            if iface in self.daemons:
                return 1, "", f"{tool}: `{iface}' already exists"
            self.started += 1
            daemon = Daemon(self.clock.now, *self.script(self.started))
            self.sysfs.add(iface, devtype="tun")
            env.simulate_quick_ownership(path, iface)
            directory = AMNEZIAWG_DIR if tool == "awg-quick" else WIREGUARD_DIR
            awg = tool == "awg-quick"
            socket = FakeUapiDaemon(directory / f"{iface}.sock",
                                    body=lambda: uapi_reply_body(daemon, self.clock.now, awg))
            self.daemons[iface] = (daemon, socket)
            return 0, "", ""
        entry = self.daemons.pop(iface, None)
        if entry is None:
            return 1, "", f"{tool}: `{iface}' is not a WireGuard interface"
        entry[1].stop()
        self.sysfs.remove(iface)
        return 0, "", ""

    def stop(self):
        for _, socket in self.daemons.values():
            socket.stop()
        self.daemons.clear()


async def _nothing(*args, **kwargs):
    return None


class UapiTestCase(unittest.TestCase):
    """A plugin whose VPN was switched on through vpn_on(), with a userspace daemon on a real UAPI socket and
    the system state read from the fake /sys, /run and /proc (no FakeHost)."""

    def setUp(self):
        env.reset_state()
        clear_system_dirs()
        self.addCleanup(clear_system_dirs)
        self.sysfs = FakeSysfs()
        self.addCleanup(self.sysfs.cleanup)

    @contextlib.contextmanager
    def connected(self, profile, content, script, sid="2", session=None):
        """Yields (plugin, spy, tunnels, clock, suspend); the spy is cleared after the connect."""
        env.reset_state()
        clear_system_dirs()
        # No <id>.ref FIFO: vpn_on reads the mode on this thread (see test_system_state.SteadyState).
        write_session(sid, session or gamescope_session(sid), fifo=False)
        with contextlib.ExitStack() as stack:
            clock = VirtualClock()
            clock.install(stack)
            suspend = SuspendClock(clock)
            stack.enter_context(env.patched("_suspend_offset", suspend))
            tunnels = UapiTunnels(self.sysfs, clock, script)
            stack.callback(tunnels.stop)
            spy = ProcessSpy(tunnels.answer).install(stack)
            stack.enter_context(env.patched("_tool_available", lambda name: True))
            plugin = env.make_plugin()
            plugin._start_tray_server = _nothing
            res = env.run(plugin.add_config(profile, content))
            self.assertIs(res.get("ok"), True, f"precondition: add_config -> {res}")
            res = env.run(plugin.vpn_on(res["name"]))
            self.assertIs(res.get("ok"), True, f"precondition: vpn_on -> {res}")
            self.assertEqual(len(tunnels.daemons), 1, "precondition: one userspace tunnel is up")
            spy.clear()
            yield SimpleNamespace(plugin=plugin, spy=spy, tunnels=tunnels, clock=clock, suspend=suspend)


class SteadyState(UapiTestCase):
    def test_a_long_run_starts_no_process(self):
        """SPEC-20.6 (SPEC-17.4): a working userspace tunnel (handshake renewed every 2 minutes, rx and tx flowing)
        and the switch on: an hour of the watchdog, stall checks included, starts no process — in Gaming Mode,
        and in Desktop Mode with the tray agent running. The counters come over the UAPI socket, at most once
        per 10 s."""
        modes = (("Gaming Mode", "2", gamescope_session("2"), None),
                 ("Desktop Mode", "3", plasma_session("3"), AliveProcess))
        for label, sid, session, tray in modes:
            with self.subTest(label), self.connected("home.conf", AWG_CONF, script_of(), sid, session) as world:
                if tray:
                    world.plugin._tray_process = tray()
                    world.plugin._tray_server = object()
                (iface, (_, socket)), = world.tunnels.daemons.items()
                env.run(watchdog_for(world.plugin, world.clock, HOUR))
                self.assertEqual(world.spy.commands(), [], f"the watchdog started processes ({label})")
                gets = socket.gets()
                self.assertTrue(gets, "the watchdog did not read the counters over UAPI")
                self.assertLessEqual(len(gets), HOUR // SAMPLE_MIN + 1, f"{len(gets)} UAPI requests in an hour")
                self.assertEqual(set(gets), {b"get=1\n\n"})
                self.assertIn(iface, world.tunnels.daemons, "the tunnel went down")
                status = env.run(world.plugin.get_status())
                self.assertEqual(status["state"], "connected", status)
                self.assertEqual(world.spy.commands(), [])


# ── SPEC-20.7 ─────────────────────────────────────────────────────────────────


class FakeTrayAgent:
    """A tray agent "process" that runs until terminate(); never a real process."""

    _pids = itertools.count(4_194_304 + 50_000)  # above Linux PID_MAX_LIMIT (2^22): no real process has it

    def __init__(self, clock):
        self.clock = clock
        self.pid = next(self._pids)
        self.returncode = None
        self.started_at = clock.now
        self.stopped_at = None

    def poll(self):
        return self.returncode

    def wait(self, timeout=None):
        return self.returncode

    def communicate(self, input=None, timeout=None):
        return "", ""

    def terminate(self):
        if self.returncode is None:
            self.returncode = -15
            self.stopped_at = self.clock.now

    kill = terminate

    def send_signal(self, sig):
        self.terminate()


class TrayLauncher:
    """Stands in for `subprocess` in the tray bridge: Popen of tray_agent.py gives a FakeTrayAgent, anything
    else fails."""

    def __init__(self, clock):
        self.clock = clock
        self.agents = []
        self.other = []

    def module(self):
        def blocked(*args, **kwargs):
            self.other.append(args[0] if args else kwargs.get("args"))
            raise OSError(errno.EPERM, "blocked by the test")
        return _ModuleProxy(subprocess, Popen=self.Popen, run=blocked, call=blocked, check_call=blocked,
                            check_output=blocked, getoutput=blocked, getstatusoutput=blocked)

    def Popen(self, args, *more, **kwargs):
        argv = args.split() if isinstance(args, str) else [str(arg) for arg in args]
        if not any(Path(arg).name == "tray_agent.py" for arg in argv):
            self.other.append(argv)
            raise OSError(errno.EPERM, "blocked by the test")
        agent = FakeTrayAgent(self.clock)
        self.agents.append(agent)
        return agent


class ModeSwitch(SleepTestCase):
    """SPEC-20.7 (with SPEC-15.8): sampling a Gaming/Desktop switch. The class's _ensure_tray_agent runs; the tray
    agent's Popen is a fake."""

    def new_plugin(self):
        plugin = super().new_plugin()
        del plugin._ensure_tray_agent   # the class's own: it starts and stops the tray agent
        plugin._tray_server = object()  # the tray socket "runs" (_start_tray_server stays stubbed)
        return plugin

    def setUp(self):
        super().setUp()
        self.launcher = TrayLauncher(self.clock)
        stack = contextlib.ExitStack()
        self.addCleanup(stack.close)
        stack.enter_context(mock.patch.object(tray_bridge, "subprocess", self.launcher.module()))
        self.polls = []

    def mode_from(self, *schedule):
        """host.mode: Gaming Mode, then each (from, mode) of `schedule` from its time on; polls are recorded."""
        def mode():
            self.polls.append(self.clock.now)
            current = GAMING_MODE
            for start, value in schedule:
                if self.clock.now >= start:
                    current = value
            return current
        return mode

    def samples_after(self, moment):
        return [when for when in self.polls if when >= moment]

    def test_the_next_sample_comes_after_1_second(self):
        """SPEC-20.7: after the first sample of the other mode the next one comes 1 s later (not 3 s); with two
        equal samples in a row the switch is taken: the tray agent starts (Gaming -> Desktop) or stops
        (Desktop -> Gaming) on that second sample, about one pass plus a second after the switch."""
        start = self.clock.now
        to_desktop, to_gaming = start + 30.5, start + 90.5
        self.host.mode = self.mode_from((to_desktop, DESKTOP_MODE), (to_gaming, GAMING_MODE))
        self.run_watchdog(150, dict(GAMING_MODE))
        taken = {}
        for label, moment in (("Gaming -> Desktop", to_desktop), ("Desktop -> Gaming", to_gaming)):
            samples = self.samples_after(moment)
            self.assertGreaterEqual(len(samples), 3, f"{label}: samples at {self.ts(self.polls)}")
            first, second, third = samples[:3]
            self.assertLessEqual(first - moment, PASS + EPS, f"{label}: first sample {first - moment:g} s after the switch")
            self.assertAlmostEqual(second - first, MODE_CONFIRM, delta=1e-6,
                                   msg=f"{label}: the next sample came {second - first:g} s after the first")
            self.assertAlmostEqual(third - second, PASS, delta=1e-6,
                                   msg=f"{label}: after the switch was taken the samples are not 3 s apart")
            taken[label] = second
        agents = self.launcher.agents
        self.assertEqual(len(agents), 1, f"tray agent starts: {self.ts(a.started_at for a in agents)}")
        self.assertAlmostEqual(agents[0].started_at, taken["Gaming -> Desktop"], delta=1e-6,
                               msg="the tray agent did not start on the second Desktop Mode sample")
        self.assertIsNotNone(agents[0].stopped_at, "the tray agent was not stopped in Gaming Mode")
        self.assertAlmostEqual(agents[0].stopped_at, taken["Desktop -> Gaming"], delta=1e-6,
                               msg="the tray agent did not stop on the second Gaming Mode sample")

    def test_a_single_sample_is_no_switch(self):
        """SPEC-20.7: one sample of Desktop Mode followed by one of Gaming Mode is no switch (two equal samples in
        a row are needed): the tray agent does not start."""
        start = self.clock.now
        self.host.mode = self.mode_from((start + 29.75, DESKTOP_MODE), (start + 30.25, GAMING_MODE))
        self.run_watchdog(90, dict(GAMING_MODE))
        seen = [when for when in self.polls if start + 29.75 <= when < start + 30.25]
        self.assertEqual(len(seen), 1, f"precondition: one sample saw Desktop Mode: {self.ts(self.polls)}")
        self.assertEqual(self.launcher.agents, [], "a single Desktop Mode sample started the tray agent")


# ── SPEC-20.8 ─────────────────────────────────────────────────────────────────


class WatchdogLog(SleepTestCase):
    """SPEC-20.8: what the watchdog writes to debug.log while it waits and when it restarts."""

    def count(self, event):
        return len(self.window.events(event))

    def test_the_resume_waiting_for_the_network_is_one_line(self):
        """SPEC-20.8: the restart after a resume waits 10 minutes for the network (200 passes) -> one
        `watchdog.resume.wait_network` line, not one per pass; a second sleep with another 10 minutes without a
        network -> one line more."""
        iface = self.connect(self.add("home.conf"))
        mark = self.host.mark()
        first = self.clock.now + 30.5
        second = first + 900
        for wake in (first, second):
            self.suspend.sleep(wake, 1800)
            self.network.outage(wake, wake + 600)
        self.run_watchdog(second + 660 - self.clock.now, dict(GAMING_MODE))
        self.assertEqual(len(self.restarts(iface, mark)), 2, f"precondition: a restart after each sleep{self.story(mark)}")
        self.assertEqual(self.count("watchdog.resume.wait_network"), 2)

    def test_the_reconnect_waiting_for_the_network_is_one_line(self):
        """SPEC-20.8: the tunnel is gone and there is no network for 10 minutes -> one
        `watchdog.reconnect.wait_network` line; the same once more later -> one line more."""
        iface = self.connect(self.add("home.conf"))
        self.host.drop(iface)
        mark = self.host.mark()
        start = self.clock.now
        self.network.outage(start, start + 600)
        self.host.at(start + 900, lambda: self.host.drop(iface))
        self.network.outage(start + 900, start + 1500)
        self.run_watchdog(1560, dict(GAMING_MODE))
        self.assertEqual([c.rc for c in self.host.ups_since(mark)], [0, 0], f"precondition: two reconnects{self.story(mark)}")
        self.assertEqual(self.count("watchdog.reconnect.wait_network"), 2)

    def test_the_stall_restart_waiting_for_the_network_is_one_line(self):
        """SPEC-20.8: the tunnel stalls while there is no network for 10 minutes (50 counter checks) -> one
        `watchdog.stall.wait_network` line."""
        model = self.use_daemons(script_of((1, 300)))
        iface = self.connect(self.add("home.conf"))
        mark = self.host.mark()
        silent = model.daemons[iface].silent_from
        self.network.outage(silent - 10, silent + 600)
        self.run_watchdog(silent + 660 - self.clock.now, dict(GAMING_MODE))
        self.assertEqual(len(self.restarts(iface, mark)), 1, f"precondition: restarted once the network was back{self.story(mark)}")
        self.assertEqual(self.count("watchdog.stall.wait_network"), 1)

    def test_a_deferred_restart_is_one_line_per_wait(self):
        """SPEC-20.8: while a restart of the stalled tunnel waits for its backoff, `watchdog.stall.backoff` is
        written once per wait, not on every counter check: at most one line between two `watchdog.stall` lines,
        and one during the 240 s wait before the fourth restart."""
        self.use_daemons(script_of((1, 300), then=DEAD_AFTER_HANDSHAKE))
        iface = self.connect(self.add("home.conf"))
        mark = self.host.mark()
        fourth = {}
        self.after_up(5, lambda now: fourth.setdefault("at", now))
        self.run_watchdog(900, dict(GAMING_MODE))
        self.assertIn("at", fourth, f"precondition: four restarts{self.story(mark)}")
        entries = self.window.entries()
        stalls = [i for i, entry in enumerate(entries) if entry.event == "watchdog.stall"]
        self.assertEqual(len(stalls), 4, f"`watchdog.stall` lines: {[entries[i].line for i in stalls]}")
        between = [sum(entry.event == "watchdog.stall.backoff" for entry in entries[a + 1:b])
                   for a, b in zip(stalls, stalls[1:])]
        self.assertTrue(all(n <= 1 for n in between), f"`watchdog.stall.backoff` lines between the restarts: {between}")
        self.assertEqual(between[2], 1, f"`watchdog.stall.backoff` lines between the restarts: {between}")

    def test_restart_lines_say_why(self):
        """SPEC-20.8: each restart writes `watchdog.restart` with a `reason` — for a stalled tunnel and after a
        resume; the stall restart also writes `watchdog.stall` with the handshake's age, how long nothing has
        come back and how many bytes went out meanwhile (seconds and bytes, as the counters showed them)."""
        model = self.use_daemons(script_of((1, 200)))
        iface = self.connect(self.add("home.conf"))
        mark = self.host.mark()
        wake = self.clock.now + 600.5
        self.suspend.sleep(wake, 1800)
        self.run_watchdog(700, dict(GAMING_MODE))
        times = self.restart_times(iface, since=mark)
        self.assertEqual(len(times), 2, f"precondition: a stall restart and a resume restart{self.story(mark)}")
        restart_lines = self.window.events("watchdog.restart")
        self.assertEqual(len(restart_lines), 2, f"`watchdog.restart` lines: {[e.line for e in restart_lines]}")
        for entry in restart_lines:
            reason = entry.fields.get("reason")
            self.assertTrue(isinstance(reason, str) and reason.strip(), f"no `reason`: {entry.line}")
        stall_lines = self.window.events("watchdog.stall")
        self.assertEqual(len(stall_lines), 1, f"`watchdog.stall` lines: {[e.line for e in stall_lines]}")
        # What the plugin saw (SPEC-9.7): rx last changed at the first reading that showed its final value.
        at = times[0]
        reads = [(when, stats) for when, name, stats in model.reads if name == iface and stats and when <= at + EPS]
        final_rx = reads[-1][1]["rx"]
        changed = next((when, stats) for when, stats in reads if stats["rx"] == final_rx)
        expected = {
            "the handshake's age": unix_time(at) - reads[-1][1]["handshake"],
            "the time without an answer": at - changed[0],
            "the bytes sent since": reads[-1][1]["tx"] - changed[1]["tx"],
        }
        numbers = numbers_in(stall_lines[0].fields)
        for what, value in expected.items():
            tolerance = max(2, 0.01 * value)
            self.assertTrue(any(abs(n - value) <= tolerance for n in numbers),
                            f"{what} ({value:g}) is not in the line: {stall_lines[0].line}")
        for line in [e.line for e in restart_lines + stall_lines]:
            for secret in (PRIVATE_KEY, PEER_PUBLIC_KEY, "demo.wireguard.com"):
                self.assertNotIn(secret, line)


class RestartLinesWithUapi(UapiTestCase):
    def test_restart_lines_carry_no_keys_or_server_address(self):
        """SPEC-20.8 (SPEC-4.6, SPEC-17.3): a stall restart and a resume restart of a userspace tunnel whose UAPI
        replies carry the private, preshared and header protection keys, the peer's public key and endpoint:
        the `watchdog.restart` and `watchdog.stall` lines have none of them, nor the profile's keys or server
        address."""
        with self.connected("home.conf", AWG_CONF, script_of((1, 200))) as world:
            window = LogWindow()
            world.suspend.sleep(world.clock.now + 600.5, 1800)
            env.run(watchdog_for(world.plugin, world.clock, 700))
            quick = [argv[1] for argv in world.spy.runs
                     if argv and os.path.basename(argv[0]) in FakeHost.QUICK_TOOLS and len(argv) >= 3]
            self.assertEqual(quick, ["down", "up", "down", "up"],
                             f"precondition: a stall restart and a resume restart; commands: {world.spy.runs}")
            entries = [e for e in window.entries()
                       if e.event and (e.event.startswith("watchdog.restart") or e.event.startswith("watchdog.stall"))]
            self.assertIn("watchdog.stall", [e.event for e in entries], "precondition: the stall restart's line")
            self.assertEqual([e.event for e in entries].count("watchdog.restart"), 2, "precondition: two restarts")
            secrets = {
                "the profile's private key": PRIVATE_KEY, "the peer's public key": PEER_PUBLIC_KEY,
                "the private key (UAPI)": PRIVATE_HEX, "the preshared key (UAPI)": PRESHARED_HEX,
                "the header protection key (UAPI)": HEADER_PROTECTION_HEX, "the peer's key (UAPI)": PEERS[0]["key"],
                "the profile's server": "demo.wireguard.com", "the endpoint (UAPI)": PEERS[0]["endpoint"].split(":")[0],
            }
            for what, secret in secrets.items():
                leaked = [e.line for e in entries if secret in e.line]
                self.assertEqual(leaked, [], f"{what} is in debug.log")


if __name__ == "__main__":
    unittest.main()

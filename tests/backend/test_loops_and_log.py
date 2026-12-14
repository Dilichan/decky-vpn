"""
Loops and the debug log: SPEC-19.1, SPEC-19.2, SPEC-19.3. Also how the tray
agent is started, SPEC-18.4 (tests/SPEC.md sections 18 and 19).

The backend starts the tray agent with subprocess.Popen in
decky_vpn_core/tray_bridge.py. Here that module's `subprocess` is replaced by a
launcher that records each start and returns a fake process. poll() of the
fake is None while it "runs" and its exit code once it has ended, on virtual
time (fake_host.VirtualClock replaces the time module in the plugin modules).
No process is ever started. The fake PIDs are above Linux's PID_MAX_LIMIT
(2^22), so they can never name a real process.

SPEC-19.1 is driven two ways:
* Plugin._ensure_tray_agent(mode) is called every virtual second, so the
  delays are exact to 1 s;
* the reset on a Gaming/Desktop switch, which the watchdog detects, is driven
  through the watchdog loop on a FakeHost whose mode changes (3 s ticks; a
  switch is taken once it has been seen twice).
"Not before 10 s" counts from the moment the tray ended (or from the failed
start). "10, 20, 40 … до 600 с" is the schedule and 600 s is its cap, not a
reason to stop: each restart must also come no later than its delay plus the
polling step.

SPEC-18.4: the started command is read the way runuser(1) and env(1) would run
it. util-linux su-common.c: without --login, runuser keeps the environment and
sets HOME, SHELL, USER and LOGNAME. "The bus in that directory" means either
DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/<uid>/bus, or no
DBUS_SESSION_BUS_ADDRESS at all; then GDBus and libdbus use
$XDG_RUNTIME_DIR/bus (gdbusaddress.c, get_session_address_xdg). The backend
runs as root, so in that test getuid()/geteuid() return 0 in the plugin
modules, and the backend's own environment carries root's XDG_RUNTIME_DIR and
DBUS_SESSION_BUS_ADDRESS, which must not reach the tray.

SPEC-19.2/19.3: debug.log is core._DEBUG_LOG_FILE (inside the test temp dir); a
line is what ends in "\\n".
"""

from tests.support import env  # noqa: F401  (must stay the first import)

import asyncio
import contextlib
import errno
import itertools
import json
import os
import struct
import pwd
import re
import shlex
import signal
import subprocess
import sys
import tempfile
import textwrap
import unittest
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from unittest import mock
from urllib.parse import unquote

from decky_vpn_core import core, tray_bridge
from tests.support.fake_host import DESKTOP_MODE, GAMING_MODE, HostTestCase, VirtualClock, _ModuleProxy

STEP = 1.0                     # seconds between _ensure_tray_agent() calls in the direct tests
CRASH = 0.5                    # how long a crashing tray agent lives
BACKOFF = (10, 20, 40, 80, 160, 320, 600, 600, 600)  # SPEC-19.1: 10, 20, 40 … up to 600 s
CRASH_WINDOW = 60              # SPEC-19.1: ended in under 60 s = crashed
PID_BASE = 4_194_304 + 1_000   # above Linux PID_MAX_LIMIT (2^22): no real process has such a PID


# ── fake tray agent processes ────────────────────────────────────────────────


class FakeTrayProcess:
    """A tray agent "process": runs for `lifetime` virtual seconds (None: until stopped), then exits with `rc`."""

    _pids = itertools.count(PID_BASE)

    def __init__(self, clock, args, lifetime, rc=1):
        self.clock = clock
        self.args = args
        self.started = clock.now
        self.lifetime = lifetime
        self.rc = rc
        self.pid = next(self._pids)
        self.returncode = None
        self.stopped_at = None

    @property
    def ended_at(self):
        if self.stopped_at is not None:
            return self.stopped_at
        return None if self.lifetime is None else self.started + self.lifetime

    def _ended(self):
        return self.ended_at is not None and self.clock.now >= self.ended_at

    def poll(self):
        if self.returncode is None and self._ended():
            self.returncode = -signal.SIGTERM if self.stopped_at is not None else self.rc
        return self.returncode

    def wait(self, timeout=None):
        if self.poll() is None:
            raise subprocess.TimeoutExpired(self.args, timeout)
        return self.returncode

    def communicate(self, input=None, timeout=None):
        self.wait(timeout)
        return "", ""

    def terminate(self):
        if self.stopped_at is None and not self._ended():
            self.stopped_at = self.clock.now

    kill = terminate

    def send_signal(self, sig):
        self.terminate()


class FinishedProcess:
    """Any other command started through the tray bridge's subprocess: it has already failed."""

    pid = PID_BASE - 1
    returncode = 1

    def poll(self):
        return 1

    def wait(self, timeout=None):
        return 1

    def communicate(self, input=None, timeout=None):
        return "", ""

    def terminate(self):
        pass

    kill = terminate


@dataclass
class TrayStart:
    n: int
    at: float                       # virtual time of the Popen call
    argv: list
    kwargs: dict
    error: BaseException | None = None
    proc: FakeTrayProcess | None = None

    @property
    def ended_at(self):
        """When this tray agent ended: its exit, or the failed start itself (None: still running)."""
        return self.at if self.error is not None else self.proc.ended_at


class TrayLauncher:
    """Stands in for `subprocess` in the tray bridge. Each Popen of tray_agent.py is recorded and
    gets script(n): a lifetime in seconds (None: runs until stopped) or an exception, which Popen raises."""

    def __init__(self, clock, script):
        self.clock = clock
        self.script = script
        self.starts: list[TrayStart] = []
        self.other: list = []

    def module(self):
        def blocked(*args, **kwargs):
            self.other.append(args[0] if args else kwargs.get("args"))
            raise OSError(errno.EPERM, "blocked by the test")
        return _ModuleProxy(subprocess, Popen=self.Popen, run=blocked, call=blocked, check_call=blocked,
                            check_output=blocked, getoutput=blocked, getstatusoutput=blocked)

    def Popen(self, args, *more, **kwargs):
        argv = shlex.split(args) if isinstance(args, str) else [str(arg) for arg in args]
        if not any(Path(arg).name == "tray_agent.py" for arg in argv):
            self.other.append(argv)
            return FinishedProcess()
        start = TrayStart(n=len(self.starts) + 1, at=self.clock.now, argv=argv, kwargs=kwargs)
        self.starts.append(start)
        outcome = self.script(start.n)
        if isinstance(outcome, BaseException):
            start.error = outcome
            raise outcome
        start.proc = FakeTrayProcess(self.clock, argv, outcome)
        return start.proc

    def gaps(self, starts=None):
        """Seconds from each tray agent's end (exit or failed start) to the next start."""
        starts = self.starts if starts is None else starts
        return [later.at - earlier.ended_at for earlier, later in zip(starts, starts[1:])]


class FakeTrayServer:
    def close(self):
        pass

    async def wait_closed(self):
        pass


def tray_plugin():
    """A Plugin whose tray socket server "runs" (no real socket); the tray agent start itself is real."""
    plugin = env.make_plugin()

    async def start_tray_server():
        plugin._tray_server = FakeTrayServer()

    plugin._start_tray_server = start_tray_server
    return plugin


def no_session_environment(cmd, *args, **kwargs):
    """Every other command (`runuser … systemctl --user show-environment`): fails, nothing is learned."""
    return 1, "", "Failed to connect to bus: No medium found"


def start_failure(n=None):
    return FileNotFoundError(errno.ENOENT, "No such file or directory", "runuser")


# ── SPEC-18.4 ────────────────────────────────────────────────────────────────


def runuser_effect(argv, popen_env):
    """(user, environment, command) for `runuser -u USER [--] COMMAND...`, as util-linux runuser(1) and,
    if COMMAND is env(1), env would set them up. (None, popen_env, argv) if argv is not runuser."""
    environment = dict(os.environ if popen_env is None else popen_env)
    if not argv or os.path.basename(argv[0]) != "runuser":
        return None, environment, list(argv)
    user, login, preserve, i = None, False, False, 1
    with_value = {"-g", "--group", "-G", "--supp-group", "-s", "--shell", "-w", "--whitelist-environment"}
    while i < len(argv):
        arg = argv[i]
        if arg == "--":
            i += 1
            break
        if arg in ("-u", "--user") and i + 1 < len(argv):
            user = argv[i + 1]
            i += 2
            continue
        if arg.startswith("--user="):
            user = arg.split("=", 1)[1]
        elif arg.startswith("-u") and len(arg) > 2:
            user = arg[2:]
        elif arg in ("-l", "--login", "-"):
            login = True
        elif arg in ("-m", "-p", "--preserve-environment"):
            preserve = True
        elif arg in with_value:
            i += 2
            continue
        elif not arg.startswith("-"):
            break
        i += 1
    command = list(argv[i:])
    entry = pwd.getpwnam(user) if user else None
    if login:
        environment = {key: value for key, value in environment.items() if key == "TERM"}
    if entry and (login or not preserve):
        environment.update(HOME=entry.pw_dir, SHELL=entry.pw_shell)
        if entry.pw_uid != 0 or login:
            environment.update(USER=entry.pw_name, LOGNAME=entry.pw_name)
    if command and os.path.basename(command[0]) == "env":
        j = 1
        while j < len(command):
            arg = command[j]
            if arg in ("-i", "--ignore-environment", "-"):
                environment = {}
            elif arg in ("-u", "--unset") and j + 1 < len(command):
                environment.pop(command[j + 1], None)
                j += 1
            elif arg.startswith("--unset="):
                environment.pop(arg.split("=", 1)[1], None)
            elif arg.startswith("-u") and len(arg) > 2:
                environment.pop(arg[2:], None)
            elif arg == "--":
                pass
            elif "=" in arg and not arg.startswith("="):
                key, value = arg.split("=", 1)
                environment[key] = value
            else:
                break
            j += 1
        command = command[j:]
    return user, environment, command


def bus_path(address):
    """The socket path of the first unix:path= transport of a D-Bus address (values are %-escaped)."""
    for transport in (address or "").split(";"):
        kind, _, params = transport.partition(":")
        if kind != "unix":
            continue
        for param in params.split(","):
            key, _, value = param.partition("=")
            if key == "path":
                return unquote(value)
    return None


class TrayRunsAsDesktopUser(unittest.TestCase):
    def test_runuser_with_the_users_runtime_dir_and_bus(self):
        """SPEC-18.4: the tray agent runs as DECKY_USER (`runuser -u <user>`), with
        XDG_RUNTIME_DIR=/run/user/<uid> (uid from the user database) and the session bus in that
        directory, even though the backend is root with root's runtime dir and bus in its environment."""
        env.reset_state()
        user = os.environ["DECKY_USER"]
        uid = pwd.getpwnam(user).pw_uid
        runtime = f"/run/user/{uid}"
        clock = VirtualClock()
        launcher = TrayLauncher(clock, lambda n: None)
        root = {name: (lambda: 0) for name in ("getuid", "geteuid", "getgid", "getegid")}
        with contextlib.ExitStack() as stack:
            clock.install(stack)
            stack.enter_context(env.patched("_run", no_session_environment))
            stack.enter_context(env.patched("os", _ModuleProxy(core.os, **root)))
            stack.enter_context(mock.patch.dict(os.environ, {"XDG_RUNTIME_DIR": "/run/user/0",
                                                             "DBUS_SESSION_BUS_ADDRESS": "unix:path=/run/user/0/bus"}))
            stack.enter_context(mock.patch.object(tray_bridge, "subprocess", launcher.module()))
            plugin = tray_plugin()
            env.run(plugin._ensure_tray_agent(dict(DESKTOP_MODE), reason="test"))
            plugin._stop_tray_agent(reason="test")
        self.assertEqual(len(launcher.starts), 1, f"expected one start of tray_agent.py (other: {launcher.other})")
        start = launcher.starts[0]
        who, environment, command = runuser_effect(start.argv, start.kwargs.get("env"))
        self.assertEqual(os.path.basename(start.argv[0]), "runuser", f"not started through runuser: {start.argv}")
        self.assertEqual(who, user, f"the tray agent runs as {who!r}, not as DECKY_USER {user!r}: {start.argv}")
        self.assertTrue(any(Path(arg).name == "tray_agent.py" for arg in command),
                        f"runuser does not run tray_agent.py: {command}")
        self.assertEqual(environment.get("XDG_RUNTIME_DIR"), runtime, f"the tray's environment: {environment}")
        address = environment.get("DBUS_SESSION_BUS_ADDRESS")
        if address is not None:  # unset: GDBus/libdbus take $XDG_RUNTIME_DIR/bus
            self.assertEqual(bus_path(address), f"{runtime}/bus", f"the tray's session bus: {address!r}")


# ── SPEC-19.1 ────────────────────────────────────────────────────────────────


class TrayBackoff(unittest.TestCase):
    """SPEC-19.1 with _ensure_tray_agent() called every STEP virtual seconds in Desktop Mode."""

    SLACK = 2 * STEP

    def setUp(self):
        self.fresh()

    def fresh(self):
        """A first-run plugin, a new clock and launcher (the previous ones' patches are undone)."""
        if getattr(self, "_stack", None) is not None:
            self._stack.close()
        env.reset_state()
        self.clock = VirtualClock()
        self._stack = contextlib.ExitStack()
        self.addCleanup(self._stack.close)
        self.clock.install(self._stack)
        self._stack.enter_context(env.patched("_run", no_session_environment))
        self.launcher = TrayLauncher(self.clock, lambda n: CRASH)
        self._stack.enter_context(mock.patch.object(tray_bridge, "subprocess", self.launcher.module()))
        self.plugin = tray_plugin()

    def drive_until_starts(self, count, limit=5000):
        async def loop():
            end = self.clock.now + limit
            while len(self.launcher.starts) < count and self.clock.now < end:
                await self.plugin._ensure_tray_agent(dict(DESKTOP_MODE), reason="test")
                self.clock.advance(STEP)
        env.run(loop())
        self.assertGreaterEqual(len(self.launcher.starts), count,
                                f"only {len(self.launcher.starts)} tray starts in {limit} s "
                                f"(gaps {self.launcher.gaps()})")

    def assertGap(self, gap, want, what):
        self.assertGreaterEqual(gap, want, f"{what}: restarted {gap:g} s after it ended, the backoff is {want} s")
        self.assertLessEqual(gap, want + self.SLACK,
                             f"{what}: restarted {gap:g} s after it ended, the backoff is {want} s")

    def test_crashes_back_off_10_20_40_up_to_600(self):
        """SPEC-19.1: a tray agent that dies right after its start is restarted after 10, 20, 40, 80, 160,
        320 s, then every 600 s (the cap), not sooner and not later."""
        self.drive_until_starts(len(BACKOFF) + 1)
        for i, (gap, want) in enumerate(zip(self.launcher.gaps(), BACKOFF), 1):
            self.assertGap(gap, want, f"crash #{i}")

    def test_failed_start_counts_as_a_crash(self):
        """SPEC-19.1: a start that fails (Popen raises) counts like a crash: 10, 20, 40 … 600 s."""
        self.launcher.script = start_failure
        self.drive_until_starts(len(BACKOFF) + 1)
        for i, (gap, want) in enumerate(zip(self.launcher.gaps(), BACKOFF), 1):
            self.assertGap(gap, want, f"failed start #{i}")

    def test_crashes_and_failed_starts_share_one_count(self):
        """SPEC-19.1: crashes and failed starts count together: crash, failure, crash, failure -> 10, 20, 40, 80 s."""
        self.launcher.script = lambda n: CRASH if n % 2 else start_failure()
        self.drive_until_starts(5)
        for i, (gap, want) in enumerate(zip(self.launcher.gaps(), BACKOFF), 1):
            self.assertGap(gap, want, f"crash/failure #{i}")

    def test_under_60_seconds_is_a_crash(self):
        """SPEC-19.1: a tray agent that ended less than 60 s after its start crashed: the next start
        waits 10 s from its end."""
        for lifetime in (5, 30, 59):
            with self.subTest(lifetime=lifetime):
                self.fresh()
                self.launcher.script = lambda n, lifetime=lifetime: lifetime if n == 1 else None
                self.drive_until_starts(2)
                self.assertGap(self.launcher.gaps()[0], BACKOFF[0], f"a tray agent that lived {lifetime} s")

    def test_60_seconds_or_more_is_no_crash(self):
        """SPEC-19.1: a tray agent that ran 60 s or more did not crash: it is started again at once
        (the backoff is only for crashes)."""
        for lifetime in (CRASH_WINDOW, 61, 3600):
            with self.subTest(lifetime=lifetime):
                self.fresh()
                self.launcher.script = lambda n, lifetime=lifetime: lifetime if n == 1 else None
                self.drive_until_starts(2)
                gap = self.launcher.gaps()[0]
                self.assertLessEqual(gap, self.SLACK,
                                     f"a tray agent that ran {lifetime} s was restarted only {gap:g} s after it ended")

    def test_a_long_run_resets_the_count(self):
        """SPEC-19.1: three crashes (10, 20, 40 s), then a tray agent that runs 120 s: when the next one
        crashes, the delay starts again at 10 s."""
        self.launcher.script = lambda n: 120 if n == 4 else CRASH
        self.drive_until_starts(6)
        gaps = self.launcher.gaps()
        for i, (gap, want) in enumerate(zip(gaps[:3], BACKOFF), 1):
            self.assertGap(gap, want, f"crash #{i}")
        self.assertGap(gaps[4], BACKOFF[0], "the first crash after a 120 s run")


class TrayBackoffAndModeSwitch(HostTestCase):
    """SPEC-19.1 through the watchdog loop (3 s ticks): a Gaming/Desktop switch resets the backoff."""

    START_MODE = DESKTOP_MODE
    SLACK = 2 * 3 + CRASH
    SWITCH_TO_GAMING, BACK_TO_DESKTOP = 180, 210  # seconds into the run

    def new_plugin(self):
        return tray_plugin()

    def setUp(self):
        super().setUp()
        self.launcher = TrayLauncher(self.clock, lambda n: CRASH)
        stack = contextlib.ExitStack()
        self.addCleanup(stack.close)
        stack.enter_context(mock.patch.object(tray_bridge, "subprocess", self.launcher.module()))

    def test_mode_switch_resets_the_backoff(self):
        """SPEC-19.1: the tray agent keeps crashing (10, 20, 40, 80 s …). After a switch to Gaming Mode
        and back, it is started again right away, and its next crash waits 10 s again."""
        begin = self.clock.now
        gaming = (self.SWITCH_TO_GAMING, self.BACK_TO_DESKTOP)
        self.host.mode = lambda: GAMING_MODE if gaming[0] <= self.clock.now - begin < gaming[1] else DESKTOP_MODE
        self.run_watchdog(270, dict(DESKTOP_MODE))
        starts = self.launcher.starts
        before = [s for s in starts if s.at - begin < self.SWITCH_TO_GAMING]
        after = [s for s in starts if s.at - begin >= self.BACK_TO_DESKTOP]
        self.assertGreaterEqual(len(before), 5, f"precondition: crashes before the switch, gaps {self.launcher.gaps()}")
        for i, (gap, want) in enumerate(zip(self.launcher.gaps(before), BACKOFF), 1):
            self.assertGreaterEqual(gap, want, f"crash #{i} before the switch: restarted after {gap:g} s")
            self.assertLessEqual(gap, want + self.SLACK, f"crash #{i} before the switch: restarted after {gap:g} s")
        pending = before[-1].ended_at + BACKOFF[len(before) - 1] - begin
        self.assertGreater(pending, self.BACK_TO_DESKTOP + 30, "precondition: a long backoff is pending")
        self.assertTrue(after, f"no tray start after the return to Desktop Mode (starts at "
                               f"{[round(s.at - begin, 1) for s in starts]})")
        self.assertLessEqual(after[0].at - begin, self.BACK_TO_DESKTOP + 15,
                             f"after the switch the tray agent waited for the old backoff (due at {pending:g} s)")
        self.assertGreaterEqual(len(after), 2, "the tray agent was not restarted after its next crash")
        gap = self.launcher.gaps(after)[0]
        self.assertGreaterEqual(gap, BACKOFF[0], f"after the switch: restarted {gap:g} s after a crash")
        self.assertLessEqual(gap, BACKOFF[0] + self.SLACK,
                             f"after the switch the count was not reset: restarted {gap:g} s after a crash")


# ── debug.log helpers ────────────────────────────────────────────────────────

STAMP = re.compile(r"^\[(\d{2})-(\d{2}) (\d{2}):(\d{2}):(\d{2})\]")
MAX_LINES = 100


def log_lines():
    try:
        text = core._DEBUG_LOG_FILE.read_text(encoding="utf-8")
    except FileNotFoundError:
        return []
    lines = text.split("\n")
    if lines and lines[-1] == "":
        lines.pop()
    return lines


def marker(label):
    return f"{label}-{uuid.uuid4().hex[:12]}"


class CaptureWriter:
    def __init__(self):
        self.data = bytearray()

    def write(self, chunk):
        self.data += chunk

    async def drain(self):
        pass

    def close(self):
        pass

    def is_closing(self):
        return False

    async def wait_closed(self):
        pass

    def get_extra_info(self, name, default=None):
        return self if name == "socket" else default

    def getsockopt(self, *_):
        return struct.pack("3i", 123, os.getuid(), os.getgid())


def tray_log(plugin, event, details=None):
    """One {"action": "log"} request over the tray bridge, the way the tray agent sends it."""
    async def session():
        reader = asyncio.StreamReader()
        reader.feed_data((json.dumps({"action": "log", "event": event, "details": details or {}}) + "\n").encode())
        reader.feed_eof()
        writer = CaptureWriter()
        await asyncio.wait_for(plugin._handle_tray_client(reader, writer), timeout=10)
        return bytes(writer.data)
    return env.run(session())


# ── SPEC-19.2 ────────────────────────────────────────────────────────────────


class WatchdogErrorLoggedOnce(HostTestCase):
    """SPEC-19.2: watchdog passes fail; the error is looked for by a marker in its message."""

    def fault_schedule(self, *phases):
        """fault() -> the exception for this moment (or None): phases of (from, to, make) seconds into the run."""
        begin = self.clock.now

        def fault():
            now = self.clock.now - begin
            for start, end, make in phases:
                if start <= now < end:
                    return make() if make else None
            return None
        return fault

    def inject(self, where, fault):
        if where == "mode poll":
            def mode():
                exc = fault()
                if exc is not None:
                    raise exc
                return GAMING_MODE
            self.host.mode = mode
        else:
            original = self.plugin._watchdog_tunnel_step

            async def step():
                exc = fault()
                if exc is not None:
                    raise exc
                return await original()
            self.plugin._watchdog_tunnel_step = step

    @staticmethod
    def logged(text):
        return sum(text in line for line in log_lines())

    def test_a_repeating_error_is_logged_once(self):
        """SPEC-19.2: the same error on every pass for 10 minutes (200 passes) -> one line in debug.log."""
        for where in ("mode poll", "tunnel step"):
            with self.subTest(failing=where):
                self.fresh()
                tag = marker("fault")
                self.inject(where, self.fault_schedule(
                    (0, 600, lambda: PermissionError(errno.EACCES, "Permission denied", f"/run/{tag}"))))
                self.run_watchdog(600, dict(GAMING_MODE))
                self.assertEqual(self.logged(tag), 1, f"the repeating error ({where}) is not in debug.log once")

    def test_a_new_error_or_a_good_pass_logs_it_again(self):
        """SPEC-19.2: A for a minute, then B, then A again, then passes without errors, then A again:
        A is written 3 times, B once."""
        for where in ("mode poll", "tunnel step"):
            with self.subTest(failing=where):
                self.fresh()
                tag_a, tag_b = marker("fault-a"), marker("fault-b")
                error_a = lambda: PermissionError(errno.EACCES, "Permission denied", f"/run/{tag_a}")  # noqa: E731
                error_b = lambda: TimeoutError(f"{tag_b}: no answer")  # noqa: E731
                self.inject(where, self.fault_schedule(
                    (0, 60, error_a), (60, 120, error_b), (120, 150, error_a), (150, 180, None), (180, 240, error_a)))
                self.run_watchdog(240, dict(GAMING_MODE))
                self.assertEqual(self.logged(tag_b), 1, f"error B ({where})")
                self.assertEqual(self.logged(tag_a), 3,
                                 f"error A ({where}): once at first, once after B, once after the good passes")


# ── SPEC-19.3 ────────────────────────────────────────────────────────────────


def stamp_in_window(groups, windows):
    """Whether a [MM-DD HH:MM:SS] stamp names a moment inside one of the (before, after) windows."""
    month, day, hour, minute, second = map(int, groups)
    for before, after in windows:
        for year in {before.year, after.year}:
            try:
                moment = datetime(year, month, day, hour, minute, second)
            except ValueError:
                continue
            if before.replace(microsecond=0) <= moment <= after:
                return True
    return False


def now_both():
    """(local time, UTC) now, both naive: SPEC-19.3 does not say which clock the stamp uses."""
    return datetime.now(), datetime.now(timezone.utc).replace(tzinfo=None)


class DebugLog(unittest.TestCase):
    """SPEC-19.3: at most 100 lines, each starting with [MM-DD HH:MM:SS]."""

    def setUp(self):
        env.reset_state()
        self.plugin = env.make_plugin()

    def assertStamped(self, lines):
        bad = [line for line in lines if not STAMP.match(line)]
        self.assertEqual(bad[:5], [], f"{len(bad)} line(s) of debug.log do not start with [MM-DD HH:MM:SS]")
        for line in lines:
            month, day, hour, minute, second = map(int, STAMP.match(line).groups())
            self.assertTrue(1 <= month <= 12 and 1 <= day <= 31 and hour <= 23 and minute <= 59 and second <= 59,
                            f"not a date and time: {line[:20]!r}")

    def write_events(self, count, tag):
        """Events through the three writers: core._debug, the panel's debug_log, the tray's `log` action."""
        for i in range(count):
            kind = i % 3
            if kind == 0:
                core._debug("test.event", n=i, tag=tag)
            elif kind == 1:
                env.run(self.plugin.debug_log("test.event", {"n": i, "tag": tag}))
            else:
                tray_log(self.plugin, "test.event", {"n": i, "tag": tag})
            lines = log_lines()
            self.assertLessEqual(len(lines), MAX_LINES, f"debug.log has {len(lines)} lines after {i + 1} writes")

    def test_never_more_than_100_lines_and_the_newest_is_kept(self):
        """SPEC-19.3: debug.log never has more than 100 lines, and the newest entry is in it."""
        tag = marker("fill")
        self.write_events(250, tag)
        last = marker("last")
        core._debug("test.last", tag=last)
        lines = log_lines()
        self.assertLessEqual(len(lines), MAX_LINES)
        self.assertTrue(any(last in line for line in lines), "the newest entry is not in debug.log")
        self.assertStamped(lines)

    def test_every_line_starts_with_its_timestamp(self):
        """SPEC-19.3: each line starts with [MM-DD HH:MM:SS], the time it was written."""
        tag = marker("stamp")
        before = now_both()
        self.write_events(120, tag)
        after = now_both()
        lines = log_lines()
        self.assertTrue(lines, "debug.log is empty")
        self.assertStamped(lines)
        mine = [line for line in lines if tag in line]
        self.assertTrue(mine, "none of the new entries is in debug.log")
        windows = ((before[0], after[0]), (before[1], after[1]))
        wrong = [line[:17] for line in mine if not stamp_in_window(STAMP.match(line).groups(), windows)]
        self.assertEqual(wrong, [], f"stamps outside the time of writing ({before[0]:%m-%d %H:%M:%S} … "
                                    f"{after[0]:%m-%d %H:%M:%S} local)")

    def test_a_long_log_from_before_is_cut_on_the_first_write(self):
        """SPEC-19.3: a debug.log of 300 lines left by an older version is at most 100 lines once the
        plugin (a new process) writes to it."""
        tag = marker("upgrade")
        child = textwrap.dedent("""
            from tests.support import env  # noqa: F401  (must stay the first import)
            import shutil
            import sys
            from decky_vpn_core import core
            log = core._DEBUG_LOG_FILE
            log.parent.mkdir(parents=True, exist_ok=True)
            log.write_text("".join(f"[09-26 01:{i // 60:02d}:{i % 60:02d}] #{i} old.event: {{}}\\n"
                                   for i in range(300)), encoding="utf-8")
            core._debug("upgrade.first_event", tag=sys.argv[1])
            shutil.copyfile(log, sys.argv[2])
        """)
        with tempfile.TemporaryDirectory(prefix="deckyvpn-child-") as tmp:
            copy = Path(tmp) / "debug.log"
            done = subprocess.run([sys.executable, "-c", child, tag, str(copy)], cwd=str(env.PROJECT_DIR),
                                  capture_output=True, text=True, timeout=120)
            self.assertEqual(done.returncode, 0, f"the plugin process failed: {done.stderr[-2000:]}")
            text = copy.read_text(encoding="utf-8")
        lines = text.split("\n")
        if lines and lines[-1] == "":
            lines.pop()
        self.assertLessEqual(len(lines), MAX_LINES, f"debug.log has {len(lines)} lines after the first write")
        self.assertTrue(any(tag in line for line in lines), "the new entry is not in debug.log")
        self.assertStamped(lines)

    def plugin_process(self, script, *args):
        """Run `script` in a new plugin process (its own env.py temp dirs); fail on a non-zero exit."""
        child = "from tests.support import env  # noqa: F401  (must stay the first import)\n" + textwrap.dedent(script)
        done = subprocess.run([sys.executable, "-c", child, *map(str, args)], cwd=str(env.PROJECT_DIR),
                              capture_output=True, text=True, timeout=120)
        self.assertEqual(done.returncode, 0, f"the plugin process failed: {done.stderr[-2000:]}")

    def test_restart_keeps_every_line_stamped(self):
        """SPEC-19.3: after a restart the plugin goes on with the debug.log it wrote before, and every line
        still starts with its timestamp. The old log has an entry whose value (an imported file name)
        contains U+2028 LINE SEPARATOR, which JSON leaves as it is: a line is what ends in "\\n"."""
        tag = marker("restart")
        with tempfile.TemporaryDirectory(prefix="deckyvpn-child-") as tmp:
            before, after = Path(tmp) / "before.log", Path(tmp) / "after.log"
            self.plugin_process("""
                import shutil, sys
                from decky_vpn_core import core
                core._debug("ui.import.result", fileName="Дека\u2028дом.conf", ok=True)
                for i in range(98):
                    core._debug("ui.panel.visibility", visible=bool(i % 2))
                shutil.copyfile(core._DEBUG_LOG_FILE, sys.argv[1])
            """, before)
            self.plugin_process("""
                import shutil, sys
                from decky_vpn_core import core
                core._DEBUG_LOG_FILE.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(sys.argv[1], core._DEBUG_LOG_FILE)
                core._debug("backend.start", tag=sys.argv[3])
                shutil.copyfile(core._DEBUG_LOG_FILE, sys.argv[2])
            """, before, after, tag)
            old = before.read_text(encoding="utf-8").split("\n")[:-1]
            lines = after.read_text(encoding="utf-8").split("\n")[:-1]
        self.assertEqual(len(old), 99, "precondition: the first process wrote 99 lines")
        self.assertStamped(old)
        self.assertTrue(any(tag in line for line in lines), "the new entry is not in debug.log")
        self.assertLessEqual(len(lines), MAX_LINES)
        unstamped = [line for line in lines if not STAMP.match(line)]
        self.assertEqual(unstamped, [], "after the restart debug.log has lines without a timestamp")

    def test_event_names_cannot_add_lines(self):
        """SPEC-19.3: every line starts with its timestamp and there are at most 100, also when the
        event name a client sends (the panel's debug_log, the tray socket's `log` action) has a line break."""
        self.addCleanup(lambda: [core._debug("test.flush", n=i) for i in range(MAX_LINES + 10)])
        for i in range(60):
            env.run(self.plugin.debug_log(f"toggle.click\nsecond line {i}", {}))
            tray_log(self.plugin, f"menu.click\nsecond line {i}")
        lines = log_lines()
        unstamped = [line for line in lines if not STAMP.match(line)]
        self.assertTrue(not unstamped and len(lines) <= MAX_LINES,
                        f"debug.log has {len(lines)} lines, {len(unstamped)} of them without a timestamp, "
                        f"e.g. {unstamped[:2]}")


if __name__ == "__main__":
    unittest.main()

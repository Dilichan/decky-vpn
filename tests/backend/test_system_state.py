"""
System state read without starting processes: SPEC-17.1 ... SPEC-17.4
(tests/SPEC.md section 17).

tests/support/env.py points core._SYS_NET_DIR, core._UAPI_SOCKET_DIRS,
core._LOGIND_SESSIONS_DIR and core._PROC_DIR at empty temp dirs. The tests
here fill them the way the kernel and the daemons do:

* /sys/class/net/<if> is a symlink to the device directory (plain directories
  are tried too). Its `uevent` holds KEY=VALUE lines: DEVTYPE=wireguard for
  kernel WireGuard, DEVTYPE=amneziawg for the AmneziaWG module, DEVTYPE=tun for
  TUN devices (what wireguard-go/amneziawg-go, tailscale and OpenVPN use),
  DEVTYPE=wlan for Wi-Fi, DEVTYPE=bridge for bridges, and no DEVTYPE for lo or
  Ethernet. With the bonding driver loaded, the directory also has a regular
  file, `bonding_masters`.
* Userspace daemons listen on /var/run/wireguard/<if>.sock (wireguard-go) and
  /var/run/amneziawg/<if>.sock (amneziawg-go, ipc/uapi_unix.go).
* /run/systemd/sessions/<id> is written by logind's session_save()
  (src/login/logind-session.c, systemd v256): a "# This is private data. Do
  not parse." header, then KEY=VALUE lines (ACTIVE=1|0, STATE=, TYPE=, CLASS=,
  SERVICE=, DESKTOP= ...). <id>.ref is the session's FIFO
  (session_create_fifo: mkfifo). SteamOS Gaming Mode is the
  gamescope-wayland.desktop session (DesktopNames=gamescope gives
  DESKTOP=gamescope). Desktop Mode is Plasma (DesktopNames=KDE gives
  DESKTOP=KDE).
* UAPI (wireguard.com/xplatform): the request is "get=1\\n\\n". The reply is
  key=value lines (keys in lowercase hex: private_key=, preshared_key=; per
  peer public_key=, last_handshake_time_sec=, ...), then "errno=N" and an empty
  line. wireguard-go/amneziawg-go (device/uapi.go IpcHandle) leave the
  connection open after a reply and wait for the next operation. On errors,
  errno is a negative errno.h value (-EIO, -EPROTO, -EINVAL, -EADDRINUSE, -55).
  amneziawg-go v3 also sends header_protection_key= (a key, SPEC-4.2).

"No processes" (ProcessSpy) means:
* no core._run() call;
* nothing reaching the subprocess guard (env.BLOCKED_CALLS);
* no os.system/popen/spawn*/posix_spawn*/fork/exec*;
* no asyncio.create_subprocess_* from plugin code.
"""

from tests.support import env  # noqa: F401  (must stay the first import)

import contextlib
import hashlib
import json
import os
import shlex
import shutil
import socket
import tempfile
import threading
import time
import unittest
from pathlib import Path

from decky_vpn_core import core
from tests.support.fake_host import (
    AWG_CONF, PEER_PUBLIC_KEY, WG_CONF, VirtualClock, _ModuleProxy, quick_target, watchdog_for,
)

SYSTEM_DIRS = (env.SYS_NET_DIR, *env.UAPI_DIRS, env.SESSIONS_DIR, env.PROC_DIR)
WIREGUARD_DIR, AMNEZIAWG_DIR = env.UAPI_DIRS  # /var/run/wireguard, /var/run/amneziawg


def clear_system_dirs():
    """Empty the fake /sys/class/net, UAPI dirs, sessions dir and /proc (the dirs themselves stay)."""
    for directory in SYSTEM_DIRS:
        directory.mkdir(parents=True, exist_ok=True)
        for entry in os.scandir(directory):
            if entry.is_dir(follow_symlinks=False):
                shutil.rmtree(entry.path, ignore_errors=True)
            else:
                with contextlib.suppress(FileNotFoundError):
                    os.unlink(entry.path)


# ── "no processes" ───────────────────────────────────────────────────────────


class SpawnBlocked(RuntimeError):
    """Plugin code tried to start a process in a test that watches for it."""


def argv_of(cmd):
    if isinstance(cmd, (list, tuple)):
        return [str(part) for part in cmd]
    if isinstance(cmd, (str, bytes)):
        text = cmd.decode(errors="replace") if isinstance(cmd, bytes) else cmd
        try:
            return shlex.split(text)
        except ValueError:
            return [text]
    return [repr(cmd)]


class ProcessSpy:
    """Records every way plugin code could start a process (see the module docstring).

    core._run() is replaced by a recorder. It answers with `answer(argv)`, or,
    without one, fails like a blocked command (rc=-1). The other ways raise
    SpawnBlocked.
    """

    OS_SPAWNERS = (
        "system", "popen", "fork", "forkpty", "posix_spawn", "posix_spawnp",
        "spawnl", "spawnle", "spawnlp", "spawnlpe", "spawnv", "spawnve", "spawnvp", "spawnvpe",
        "execl", "execle", "execlp", "execlpe", "execv", "execve", "execvp", "execvpe",
    )
    ASYNCIO_SPAWNERS = ("create_subprocess_exec", "create_subprocess_shell")

    def __init__(self, answer=None):
        self.answer = answer
        self.runs = []    # argv of every core._run() call
        self.spawns = []  # (how, argv) of os/asyncio spawn attempts

    def install(self, stack):
        env.BLOCKED_CALLS.clear()
        stack.enter_context(env.patched("_run", self._run))
        stack.enter_context(env.patched("os", _ModuleProxy(core.os, **{
            name: self._blocked("os." + name) for name in self.OS_SPAWNERS if hasattr(os, name)})))
        stack.enter_context(env.patched("asyncio", _ModuleProxy(core.asyncio, **{
            name: self._blocked_async("asyncio." + name) for name in self.ASYNCIO_SPAWNERS})))
        return self

    def _run(self, cmd, *args, **kwargs):
        argv = argv_of(cmd)
        self.runs.append(argv)
        if self.answer is not None:
            return self.answer(argv)
        return -1, "", "blocked by the test"

    def _blocked(self, how):
        def blocked(*args, **kwargs):
            self.spawns.append((how, argv_of(args[0]) if args else []))
            raise SpawnBlocked(f"plugin code called {how}")
        return blocked

    def _blocked_async(self, how):
        async def blocked(*args, **kwargs):
            self.spawns.append((how, [str(arg) for arg in args]))
            raise SpawnBlocked(f"plugin code called {how}")
        return blocked

    def commands(self):
        return ([("core._run", argv) for argv in self.runs]
                + [("subprocess", argv_of(cmd)) for cmd in env.BLOCKED_CALLS]
                + list(self.spawns))

    def ran(self, tool):
        """Every recorded command whose program is `tool` (by basename)."""
        return [argv for _, argv in self.commands() if argv and os.path.basename(argv[0]) == tool]

    def clear(self):
        self.runs.clear()
        self.spawns.clear()
        env.BLOCKED_CALLS.clear()


def call_with_deadline(fn, seconds, unblock=None):
    """Run fn() in a worker thread. Returns (finished, value, error, elapsed seconds).

    If fn() is still running after `seconds`, unblock() is called so that the
    thread can end, and `finished` is False.
    """
    box = {}

    def target():
        started = time.monotonic()
        try:
            box["value"] = fn()
        except BaseException as e:  # reported to the test, not swallowed
            box["error"] = e
        finally:
            box["elapsed"] = time.monotonic() - started

    thread = threading.Thread(target=target, daemon=True)
    thread.start()
    thread.join(seconds)
    finished = not thread.is_alive()
    if not finished and unblock is not None:
        unblock()
        thread.join(5)
    return finished, box.get("value"), box.get("error"), box.get("elapsed")


# ── /sys/class/net ───────────────────────────────────────────────────────────


class FakeSysfs:
    """/sys/class/net as the kernel shows it: <if> -> ../<devices>/.../net/<if>, with a uevent inside."""

    def __init__(self):
        self.devices = Path(tempfile.mkdtemp(prefix="sys-devices-", dir=env.SYS_NET_DIR.parent))
        self.ifindex = 1

    def add(self, name, devtype=None, link=True):
        lines = ([f"DEVTYPE={devtype}"] if devtype else []) + [f"INTERFACE={name}", f"IFINDEX={self.ifindex}"]
        self.ifindex += 1
        entry = env.SYS_NET_DIR / name
        if link:
            device = self.devices / "virtual" / "net" / name
            shutil.rmtree(device, ignore_errors=True)
            device.mkdir(parents=True)
            (device / "uevent").write_text("\n".join(lines) + "\n")
            os.symlink(os.path.relpath(device, env.SYS_NET_DIR), entry)
        else:
            entry.mkdir()
            (entry / "uevent").write_text("\n".join(lines) + "\n")

    def add_file(self, name, text=""):
        """A regular file in the class dir (the bonding driver's bonding_masters)."""
        (env.SYS_NET_DIR / name).write_text(text)

    def remove(self, name):
        entry = env.SYS_NET_DIR / name
        if entry.is_symlink() or entry.is_file():
            entry.unlink()
        elif entry.exists():
            shutil.rmtree(entry)
        shutil.rmtree(self.devices / "virtual" / "net" / name, ignore_errors=True)

    def cleanup(self):
        shutil.rmtree(self.devices, ignore_errors=True)


# ── UAPI ─────────────────────────────────────────────────────────────────────


def hexkey(label):
    """A 32-byte key as UAPI prints keys: 64 lowercase hex characters (fake, derived from `label`)."""
    return hashlib.sha256(f"decky-vpn-tests:uapi:{label}".encode()).hexdigest()


PRIVATE_HEX = hexkey("interface-private")
PRESHARED_HEX = hexkey("peer-preshared")
HEADER_PROTECTION_HEX = hexkey("header-protection")
SECRETS = {"private_key": PRIVATE_HEX, "preshared_key": PRESHARED_HEX,
           "header_protection_key": HEADER_PROTECTION_HEX}

NEWEST = 1_790_000_250
PEERS = (
    # transfer counters bigger than any timestamp: only last_handshake_time_sec= may count
    {"key": hexkey("peer-1"), "endpoint": "192.0.2.44:443", "sec": 1_790_000_100, "nsec": 999_999_999,
     "tx": 12_345_678_901, "rx": 98_765_432_109},
    {"key": hexkey("peer-2"), "endpoint": "[2001:db8::7]:51820", "sec": NEWEST, "nsec": 5,
     "tx": 1_024, "rx": 2_048},
    {"key": hexkey("peer-3"), "endpoint": None, "sec": 0, "nsec": 0, "tx": 0, "rx": 0},  # never answered
)


def uapi_body(peers=PEERS, awg=True):
    """The key=value lines of a `get` reply, in the order device/uapi.go IpcGetOperation writes them."""
    lines = [f"private_key={PRIVATE_HEX}", "listen_port=51820"]
    if awg:
        lines += ["jc=4", "jmin=40", "jmax=70", "s1=0", "s2=0", "s3=0", "s4=0",
                  "h1=1", "h2=2", "h3=3", "h4=4", f"header_protection_key={HEADER_PROTECTION_HEX}"]
    for peer in peers:
        lines += [f"public_key={peer['key']}", f"preshared_key={PRESHARED_HEX}", "protocol_version=1"]
        if peer["endpoint"]:
            lines.append(f"endpoint={peer['endpoint']}")
        lines += [f"last_handshake_time_sec={peer['sec']}", f"last_handshake_time_nsec={peer['nsec']}",
                  f"tx_bytes={peer['tx']}", f"rx_bytes={peer['rx']}",
                  "persistent_keepalive_interval=25", "allowed_ip=0.0.0.0/0", "allowed_ip=::/0"]
    return "".join(line + "\n" for line in lines)


class FakeUapiDaemon:
    """The UAPI socket of a userspace WireGuard/AmneziaWG daemon, served like
    wireguard-go/amneziawg-go device/uapi.go IpcHandle.

    It reads an operation line. For "get=1\\n" the next byte must be "\\n",
    otherwise it answers errno=-22. A get is answered with the body lines plus
    "errno=N\\n\\n", and the connection stays open for the next operation. Any
    other operation closes the connection.

    mode:
      "answer"    as above;
      "silent"    reads the request and never answers (a hung daemon);
      "hangup"    reads the request and closes the connection;
      "truncate"  sends the body without the errno line, then closes.
    `cuts` splits the reply at these byte offsets, sent `pause` seconds apart.
    """

    def __init__(self, path, body="", errno=0, mode="answer", cuts=(), pause=0.03):
        self.path = Path(path)
        self.body = body
        self.errno = errno
        self.mode = mode
        self.cuts = tuple(cuts)
        self.pause = pause
        self.requests = []
        self._stop = threading.Event()
        self._lock = threading.Lock()
        self._conns = []
        self._threads = []
        self._listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self._listener.bind(str(self.path))
        self._listener.listen(16)
        self._listener.settimeout(0.05)
        self._spawn(self._accept_loop)

    def reply(self):
        body = self.body() if callable(self.body) else self.body
        return (body + f"errno={self.errno}\n\n").encode()

    def gets(self):
        with self._lock:
            return list(self.requests)

    def _spawn(self, target, *args):
        thread = threading.Thread(target=target, args=args, daemon=True)
        with self._lock:
            self._threads.append(thread)
        thread.start()

    def _accept_loop(self):
        while not self._stop.is_set():
            try:
                conn, _ = self._listener.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            conn.settimeout(None)
            with self._lock:
                self._conns.append(conn)
            self._spawn(self._serve, conn)

    def _serve(self, conn):
        reader = conn.makefile("rb")
        try:
            while not self._stop.is_set():
                op = reader.readline()
                if not op:
                    return  # the client closed the connection
                if op != b"get=1\n":
                    with self._lock:
                        self.requests.append(op)
                    return  # "invalid UAPI operation": the daemon closes the connection
                following = reader.read(1)
                with self._lock:
                    self.requests.append(op + following)
                if following != b"\n":
                    if not following:
                        return
                    conn.sendall(b"errno=-22\n\n")  # "trailing character in UAPI get"
                    continue
                if self.mode == "silent":
                    self._stop.wait()
                    return
                if self.mode == "hangup":
                    return
                data = self.reply()
                if self.mode == "truncate":
                    conn.sendall(data[:data.rindex(b"errno=")])
                    return
                self._send(conn, data)
        except OSError:
            return
        finally:
            with contextlib.suppress(OSError):
                reader.close()
            with contextlib.suppress(OSError):
                conn.close()

    def _send(self, conn, data):
        edges = [0, *sorted(cut for cut in self.cuts if 0 < cut < len(data)), len(data)]
        for i, (start, end) in enumerate(zip(edges, edges[1:])):
            if i:
                time.sleep(self.pause)
            conn.sendall(data[start:end])

    def stop(self):
        self._stop.set()
        with contextlib.suppress(OSError):
            self._listener.close()
        with self._lock:
            conns, threads = list(self._conns), list(self._threads)
        for conn in conns:
            with contextlib.suppress(OSError):
                conn.shutdown(socket.SHUT_RDWR)
        for thread in threads:
            thread.join(2)
        with contextlib.suppress(FileNotFoundError):
            self.path.unlink()


def stale_socket(path):
    """A UNIX socket inode nobody listens on (what a killed daemon leaves behind): connect() is refused."""
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        sock.bind(str(path))
    finally:
        sock.close()


# ── logind sessions, loginctl, /proc ─────────────────────────────────────────


def logind_session(sid, *, user="deck", uid=1000, cls="user", active=True, state=None, type_="wayland",
                   service="sddm-autologin", desktop=None, seat="seat0", tty="tty2", remote=False, leader=1203):
    """The KEY=VALUE fields of /run/systemd/sessions/<sid>, in the order session_save() writes them."""
    fields = {
        "UID": uid, "USER": user, "ACTIVE": "1" if active else "0", "IS_DISPLAY": "1" if active and seat else "0",
        "STATE": state or ("active" if active else "online"), "REMOTE": "1" if remote else "0",
        "LEADER_FD_SAVED": "1", "TYPE": type_, "ORIGINAL_TYPE": type_, "CLASS": cls,
        "SCOPE": f"session-{sid}.scope", "FIFO": f"/run/systemd/sessions/{sid}.ref",
    }
    if seat:
        fields["SEAT"] = seat
    if tty:
        fields["TTY"] = tty
        fields["TTY_VALIDITY"] = "from-pam"
    if remote:
        fields["REMOTE_HOST"] = "192.0.2.10"
    if service:
        fields["SERVICE"] = service
    if desktop is not None:
        fields["DESKTOP"] = desktop
    if seat:
        fields["VTNR"] = "2"
    fields.update({"LEADER": str(leader), "AUDIT": sid if sid.isdigit() else "4294967295",
                   "REALTIME": "1790000000123456", "MONOTONIC": "12345678"})
    return fields


def gamescope_session(sid="2", **overrides):
    """SteamOS Gaming Mode: SDDM autologin into gamescope-wayland.desktop (DesktopNames=gamescope)."""
    return logind_session(sid, **{"type_": "wayland", "desktop": "gamescope", **overrides})


def plasma_session(sid="3", **overrides):
    """SteamOS Desktop Mode: SDDM autologin into Plasma (DesktopNames=KDE)."""
    return logind_session(sid, **{"type_": "x11", "desktop": "KDE", "leader": 2300, **overrides})


def ssh_session(sid="5"):
    """An SSH login: no seat, so logind always counts it as active; no desktop."""
    return logind_session(sid, type_="tty", service="sshd", seat=None, tty="pts/0", remote=True, leader=3100)


def write_session(sid, fields, fifo=True):
    lines = ["# This is private data. Do not parse."] + [f"{key}={value}" for key, value in fields.items()]
    (env.SESSIONS_DIR / sid).write_text("\n".join(lines) + "\n")
    if fifo:
        os.mkfifo(env.SESSIONS_DIR / f"{sid}.ref", 0o600)


def unblock_fifo(path):
    """Let a reader stuck in open() on the FIFO go: open it for writing and close it (the reader sees EOF)."""
    with contextlib.suppress(OSError):
        os.close(os.open(path, os.O_WRONLY | os.O_NONBLOCK))


class FakeLoginctl:
    """loginctl(1) of systemd v256 for a fixed set of sessions; property names as `show-session` prints them."""

    ORDER = ("Id", "Name", "User", "Seat", "TTY", "Remote", "Service", "Desktop", "Scope",
             "Leader", "Type", "Class", "Active", "State")

    def __init__(self, *sessions):
        self.sessions = list(sessions)

    @staticmethod
    def session(sid, desktop, type_="wayland", cls="user", active=True, service="sddm-autologin"):
        return {"Id": sid, "Name": "deck", "User": 1000, "Seat": "seat0", "TTY": "tty2", "Remote": "no",
                "Service": service, "Desktop": desktop, "Scope": f"session-{sid}.scope", "Leader": 1203,
                "Type": type_, "Class": cls, "Active": "yes" if active else "no",
                "State": "active" if active else "online"}

    def __call__(self, argv):
        args, props, value_only, legend, output, words = argv[1:], [], False, True, "text", []
        i = 0
        while i < len(args):
            arg = args[i]
            if arg in ("-p", "--property", "-P") and i + 1 < len(args):
                props += args[i + 1].split(",")
                value_only |= arg == "-P"
                i += 2
                continue
            if arg.startswith("--property="):
                props += arg.split("=", 1)[1].split(",")
            elif arg.startswith("-p") and len(arg) > 2:
                props += arg[2:].split(",")
            elif arg == "--value":
                value_only = True
            elif arg == "--no-legend":
                legend = False
            elif arg in ("-o", "--output") and i + 1 < len(args):
                output = args[i + 1]
                i += 2
                continue
            elif arg.startswith("--output="):
                output = arg.split("=", 1)[1]
            elif arg == "-j" or arg.startswith("--json"):
                output = "json"
            elif not arg.startswith("-"):
                words.append(arg)
            i += 1
        verb, ids = (words[0], words[1:]) if words else ("list-sessions", [])
        if verb == "list-sessions":
            return self._list(legend, output)
        if verb == "show-session":
            return self._show(ids, props, value_only)
        return 1, "", f"Unknown command verb '{verb}'."

    def _list(self, legend, output):
        if output.startswith("json"):
            return 0, json.dumps([{"session": s["Id"], "uid": s["User"], "user": s["Name"], "seat": s["Seat"],
                                   "leader": s["Leader"], "class": s["Class"], "tty": s["TTY"],
                                   "idle": False, "since": None} for s in self.sessions]), ""
        lines = ["SESSION  UID USER SEAT  LEADER CLASS   TTY  IDLE SINCE"] if legend else []
        for s in self.sessions:
            lines.append(f"{s['Id']:>7} {s['User']:>4} {s['Name']:<4} {s['Seat']:<5} {s['Leader']:<6} "
                         f"{s['Class']:<7} {s['TTY']:<4} no   -")
        if legend:
            lines += ["", f"{len(self.sessions)} sessions listed."]
        return 0, "\n".join(lines) + "\n", ""

    def _show(self, ids, props, value_only):
        if not ids:
            return 1, "", "Failed to get session path: Caller does not belong to any known session."
        out = []
        for sid in ids:
            found = [s for s in self.sessions if s["Id"] == sid]
            if not found:
                return 1, "", f"Failed to get session path: No session '{sid}' known"
            for name in self.ORDER:
                if props and name not in props:
                    continue
                value = found[0].get(name, "")
                if not props and value in ("", None):
                    continue  # without --all, empty properties are left out
                out.append(str(value) if value_only else f"{name}={value}")
            if len(ids) > 1:
                out.append("")
        return 0, "\n".join(out) + "\n", ""


def loginctl_fails(argv):
    return 1, "", "Failed to connect to bus: No such file or directory"


def write_proc(*processes):
    """A fake /proc: <pid>/comm and <pid>/cmdline per (pid, comm, argv), plus the entries that are not processes."""
    for pid, comm, argv in processes:
        directory = env.PROC_DIR / str(pid)
        directory.mkdir()
        (directory / "comm").write_text(comm[:15] + "\n")  # TASK_COMM_LEN: 15 characters
        (directory / "cmdline").write_bytes(b"".join(arg.encode() + b"\0" for arg in argv))
    (env.PROC_DIR / "cpuinfo").write_text("processor\t: 0\n")
    (env.PROC_DIR / "sys").mkdir(exist_ok=True)
    with contextlib.suppress(FileExistsError):
        os.symlink(str(processes[0][0]) if processes else "1", env.PROC_DIR / "self")


GAMING_PROCESSES = (
    (1, "systemd", ["/sbin/init"]),
    (1150, "sddm", ["/usr/bin/sddm"]),
    (1203, "gamescope-session", ["/bin/bash", "/usr/bin/gamescope-session"]),
    (1310, "gamescope", ["/usr/bin/gamescope", "--steam", "--", "steam", "-gamepadui"]),
    (1400, "steam", ["/home/deck/.local/share/Steam/ubuntu12_32/steam", "-gamepadui"]),
)
DESKTOP_PROCESSES = (
    (1, "systemd", ["/sbin/init"]),
    (1150, "sddm", ["/usr/bin/sddm"]),
    (2300, "startplasma-x11", ["/usr/bin/startplasma-x11"]),
    (2400, "plasmashell", ["/usr/bin/plasmashell", "--no-respawn"]),
    (2410, "kwin_x11", ["/usr/bin/kwin_x11"]),
)


# ── test bases ───────────────────────────────────────────────────────────────


class SystemStateTest(unittest.TestCase):
    def setUp(self):
        env.reset_state()
        clear_system_dirs()
        self.addCleanup(clear_system_dirs)
        self.sysfs = FakeSysfs()
        self.addCleanup(self.sysfs.cleanup)
        self.daemons = []
        self.addCleanup(self._stop_daemons)

    def _stop_daemons(self):
        for daemon in self.daemons:
            daemon.stop()

    def daemon(self, iface, directory=AMNEZIAWG_DIR, **kwargs):
        daemon = FakeUapiDaemon(directory / f"{iface}.sock", **kwargs)
        self.daemons.append(daemon)
        return daemon

    def spy(self, answer=None):
        stack = contextlib.ExitStack()
        self.addCleanup(stack.close)
        return ProcessSpy(answer).install(stack)

    def assertNoProcesses(self, spy, what):
        self.assertEqual(spy.commands(), [], f"{what} started processes (SPEC-17)")


# ── SPEC-17.1 ────────────────────────────────────────────────────────────────


class InterfaceDetection(SystemStateTest):
    """SPEC-17.1: core._get_active_ifaces() from /sys/class/net and the UAPI socket dirs."""

    def detect(self, *args, **kwargs):
        spy = self.spy()
        result = core._get_active_ifaces(*args, **kwargs)
        self.assertNoProcesses(spy, f"_get_active_ifaces{args or ''}{kwargs or ''}")
        return result

    def test_vpn_like_names_count(self):
        """SPEC-17.1: an interface named wg*, awg*, amn*, amnezia* or vpn* counts, in any letter case."""
        names = ("wg0", "wg", "awg0", "amn0", "amnezia0", "vpn", "vpn-home", "WG1", "Amn1", "AmneziaVPN",
                 "Vpn.Office", "wg_a=b+c")
        for name in names:
            self.sysfs.add(name, devtype="tun")  # userspace TUN devices: only the name says VPN
        self.assertEqual(self.detect(), set(names))

    def test_kernel_wireguard_and_amneziawg_devices_count(self):
        """SPEC-17.1: DEVTYPE=wireguard or DEVTYPE=amneziawg in <if>/uevent counts, whatever the name
        (wg-quick names the interface after the config file: home.conf -> home)."""
        self.sysfs.add("home", devtype="wireguard")
        self.sysfs.add("office1", devtype="amneziawg")
        self.sysfs.add("____-8f8a79", devtype="amneziawg")  # a Cyrillic profile name (SPEC-5.4)
        self.assertEqual(self.detect(), {"home", "office1", "____-8f8a79"})

    def test_userspace_daemon_socket_counts(self):
        """SPEC-17.1: an interface with <if>.sock in one of the UAPI dirs counts (wireguard-go and
        amneziawg-go make a plain TUN device, DEVTYPE=tun, and serve it there)."""
        self.sysfs.add("home", devtype="tun")
        self.daemon("home", AMNEZIAWG_DIR, body=uapi_body())
        self.sysfs.add("work", devtype="tun")
        self.daemon("work", WIREGUARD_DIR, body=uapi_body(awg=False))
        self.assertEqual(self.detect(), {"home", "work"})

    def test_other_interfaces_do_not_count(self):
        """SPEC-17.1: lo, wlan0, tun0, tailscale0 (and Ethernet, bridges, bonding_masters) are not VPN interfaces."""
        self.sysfs.add("lo")
        self.sysfs.add("wlan0", devtype="wlan")
        self.sysfs.add("tun0", devtype="tun")
        self.sysfs.add("tailscale0", devtype="tun")
        self.sysfs.add("enp4s0f3u1u4")  # USB-C dock Ethernet: no DEVTYPE
        self.sysfs.add("docker0", devtype="bridge")
        self.sysfs.add("br-vpn", devtype="bridge")  # "vpn" in the name, but not at the start
        self.sysfs.add_file("bonding_masters", "\n")
        self.assertEqual(self.detect(), set())

    def test_socket_without_interface_does_not_count(self):
        """SPEC-17.1: a <name>.sock whose interface does not exist is not an interface, even with a
        VPN-like name; the same for a dead socket file."""
        self.sysfs.add("wlan0", devtype="wlan")
        self.daemon("ghost", AMNEZIAWG_DIR, body=uapi_body())
        self.daemon("wg9", WIREGUARD_DIR, body=uapi_body(awg=False))
        stale_socket(WIREGUARD_DIR / "stale.sock")
        self.assertEqual(self.detect(), set())

    def test_plain_directories_count_too(self):
        """SPEC-17.1: the interfaces are the subdirectories of _SYS_NET_DIR, whether symlinks to the device
        (as in sysfs) or plain directories."""
        self.sysfs.add("wg0", link=False)
        self.sysfs.add("home", devtype="wireguard", link=False)
        self.sysfs.add("lo", link=False)
        self.assertEqual(self.detect(), {"wg0", "home"})

    def test_result_does_not_depend_on_the_arguments(self):
        """SPEC-17.1: the same set for any timeout/include_tool_show, and no processes either way."""
        self.sysfs.add("lo")
        self.sysfs.add("wlan0", devtype="wlan")
        self.sysfs.add("tailscale0", devtype="tun")
        self.sysfs.add_file("bonding_masters", "\n")
        self.sysfs.add("amn0", devtype="tun")
        self.daemon("amn0", AMNEZIAWG_DIR, body=uapi_body())       # the AmneziaVPN app (userspace)
        self.sysfs.add("home", devtype="tun")
        self.daemon("home", AMNEZIAWG_DIR, body=uapi_body())       # the plugin's AWG profile (userspace)
        self.sysfs.add("office", devtype="wireguard")               # kernel WireGuard
        self.sysfs.add("____-8f8a79", devtype="amneziawg")          # kernel AmneziaWG
        self.daemon("ghost", WIREGUARD_DIR, body=uapi_body(awg=False))
        expected = {"amn0", "home", "office", "____-8f8a79"}
        calls = [((), {}), ((), {"timeout": 0}), ((), {"timeout": 0.001}), ((), {"timeout": 30}),
                 ((), {"include_tool_show": False}), ((), {"include_tool_show": True}),
                 ((1, False), {}), ((), {"timeout": 1, "include_tool_show": False})]
        for args, kwargs in calls:
            with self.subTest(args=args, kwargs=kwargs):
                self.assertEqual(self.detect(*args, **kwargs), expected)

    def test_no_sys_net_dir(self):
        """SPEC-17.1: no _SYS_NET_DIR -> an empty set (sockets alone are no interfaces), no processes."""
        self.daemon("wg0", WIREGUARD_DIR, body=uapi_body(awg=False))
        missing = env.SYS_NET_DIR.parent / "no-such-sys-class-net"
        with env.patched("_SYS_NET_DIR", missing):
            self.assertEqual(self.detect(), set())
            self.assertEqual(self.detect(timeout=1, include_tool_show=False), set())


# ── SPEC-17.2 ────────────────────────────────────────────────────────────────


class ModeFromSessionFiles(SystemStateTest):
    """SPEC-17.2: core._mode_evidence() from logind's session files, loginctl and /proc as fallbacks."""

    def evidence(self, answer=None, deadline=10):
        """(result, spy). Bounded in time: <id>.ref is a FIFO, and open() on it would block forever."""
        spy = self.spy(answer)
        fifos = list(env.SESSIONS_DIR.glob("*.ref"))
        finished, value, error, _ = call_with_deadline(
            core._mode_evidence, deadline, unblock=lambda: [unblock_fifo(f) for f in fifos])
        self.assertTrue(finished, f"_mode_evidence() did not return within {deadline} s "
                                  f"(blocked on a session FIFO {[f.name for f in fifos]}?)")
        if error is not None:
            raise error
        self.assertIsInstance(value, dict)
        return value, spy

    def assertGaming(self, result):
        self.assertIs(result.get("gaming"), True, f"not Gaming Mode: {result}")
        self.assertFalse(result.get("desktop"), f"Gaming Mode reported with a desktop: {result}")

    def assertDesktop(self, result):
        self.assertTrue(result.get("desktop"), f"not Desktop Mode (desktop is empty): {result}")
        self.assertFalse(result.get("gaming"), f"Desktop Mode reported as gaming: {result}")

    def assertAskedLoginctl(self, spy, what):
        self.assertTrue(spy.ran("loginctl"),
                        f"{what}: the session files say nothing decisive, but loginctl was not asked "
                        f"(commands: {spy.commands()})")

    # decisive files: no processes

    def test_gaming_session(self):
        """SPEC-17.2: an active user session with DESKTOP=gamescope -> gaming: True, no processes."""
        write_session("2", gamescope_session("2"))
        result, spy = self.evidence()
        self.assertGaming(result)
        self.assertNoProcesses(spy, "_mode_evidence() with a decisive Gaming session file")

    def test_desktop_session(self):
        """SPEC-17.2: an active user session with DESKTOP=KDE -> desktop not empty, no processes."""
        write_session("3", plasma_session("3"))
        result, spy = self.evidence()
        self.assertDesktop(result)
        self.assertNoProcesses(spy, "_mode_evidence() with a decisive Desktop session file")

    def test_desktop_type_and_service_fields(self):
        """SPEC-17.2: gamescope in DESKTOP, TYPE or SERVICE -> Gaming; kde or plasma -> Desktop."""
        cases = {
            "DESKTOP=gamescope": (gamescope_session("7"), self.assertGaming),
            "SERVICE=gamescope-session, no DESKTOP": (
                logind_session("7", service="gamescope-session"), self.assertGaming),
            "DESKTOP=KDE": (plasma_session("7"), self.assertDesktop),
            "DESKTOP=plasma": (logind_session("7", type_="wayland", desktop="plasma"), self.assertDesktop),
        }
        for label, (fields, check) in cases.items():
            with self.subTest(label):
                clear_system_dirs()
                write_session("7", fields)
                result, spy = self.evidence()
                check(result)
                self.assertNoProcesses(spy, f"_mode_evidence() with {label}")

    def test_active_flag_or_state_active(self):
        """SPEC-17.2: a user session counts with ACTIVE=1 or with STATE=active: STATE=active without an
        ACTIVE line, and ACTIVE=1 while the session is already closing (session_get_state() says
        "closing" before it stops being the seat's active session)."""
        no_flag = gamescope_session("2")
        del no_flag["ACTIVE"]
        cases = {"STATE=active, no ACTIVE": no_flag,
                 "ACTIVE=1, STATE=closing": gamescope_session("2", state="closing")}
        for label, fields in cases.items():
            with self.subTest(label):
                clear_system_dirs()
                write_session("2", fields)
                result, spy = self.evidence()
                self.assertGaming(result)
                self.assertNoProcesses(spy, f"_mode_evidence() with {label}")

    def test_inactive_sessions_do_not_count(self):
        """SPEC-17.2: only active sessions count. While the mode switches, the old session can linger
        (ACTIVE=0, STATE=closing/online) next to the new active one."""
        with self.subTest("to Desktop Mode"):
            write_session("2", gamescope_session("2", active=False, state="closing"))
            write_session("3", plasma_session("3"))
            result, spy = self.evidence()
            self.assertDesktop(result)
            self.assertNoProcesses(spy, "_mode_evidence() with an active Desktop session")
        with self.subTest("to Gaming Mode"):
            clear_system_dirs()
            write_session("3", plasma_session("3", active=False, state="online"))
            write_session("4", gamescope_session("4"))
            result, spy = self.evidence()
            self.assertGaming(result)
            self.assertNoProcesses(spy, "_mode_evidence() with an active Gaming session")

    def test_ssh_session_next_to_gaming_session(self):
        """SPEC-17.2: an SSH session (an active user session without a desktop) does not hide the Gaming session."""
        write_session("5", ssh_session("5"))
        write_session("2", gamescope_session("2"))
        result, spy = self.evidence()
        self.assertGaming(result)
        self.assertNoProcesses(spy, "_mode_evidence() with SSH + Gaming sessions")

    def test_session_fifo_does_not_block(self):
        """SPEC-17.2: <id>.ref (logind's session FIFO) is skipped: reading it would block."""
        write_session("2", gamescope_session("2"))
        write_session("3", plasma_session("3", active=False, state="online"))
        result, spy = self.evidence(deadline=5)
        self.assertGaming(result)
        self.assertNoProcesses(spy, "_mode_evidence() with session FIFOs present")

    # not decisive: loginctl

    def test_nothing_decisive_asks_loginctl(self):
        """SPEC-17.2: with no session saying Gaming or Desktop, loginctl is asked."""
        cases = {
            "no session files": lambda: None,
            "only an inactive Gaming session": lambda: write_session(
                "2", gamescope_session("2", active=False, state="online")),
            "only an SSH session": lambda: write_session("5", ssh_session("5")),
        }
        for label, prepare in cases.items():
            with self.subTest(label):
                clear_system_dirs()
                prepare()
                _, spy = self.evidence(answer=loginctl_fails)
                self.assertAskedLoginctl(spy, label)

    def test_no_sessions_dir_asks_loginctl(self):
        """SPEC-17.2: no _LOGIND_SESSIONS_DIR at all -> loginctl is asked."""
        with env.patched("_LOGIND_SESSIONS_DIR", env.SESSIONS_DIR.parent / "no-such-sessions-dir"):
            _, spy = self.evidence(answer=loginctl_fails)
        self.assertAskedLoginctl(spy, "missing sessions dir")

    def test_other_session_classes_do_not_count(self):
        """SPEC-17.2: only CLASS=user sessions count. The fields of these sessions are made to look
        decisive (gamescope / Plasma), so that counting them would show."""
        cases = {
            "greeter": ("c1", logind_session("c1", user="sddm", uid=969, cls="greeter", type_="wayland",
                                             service="plasmalogin-greeter", desktop="KDE", leader=1100)),
            "manager": ("c2", logind_session("c2", cls="manager", type_="unspecified", service="systemd-user",
                                             desktop="gamescope", seat=None, tty=None, leader=1000)),
            "background": ("c3", logind_session("c3", cls="background", type_="unspecified", service="crond",
                                                desktop="KDE", seat=None, tty=None, leader=1500)),
        }
        for cls, (sid, fields) in cases.items():
            with self.subTest(cls=cls):
                clear_system_dirs()
                write_session(sid, fields)
                _, spy = self.evidence(answer=loginctl_fails)
                self.assertAskedLoginctl(spy, f"only a CLASS={cls} session")

    def test_ref_files_are_not_sessions(self):
        """SPEC-17.2: <id>.ref is not a session file. Here it is a regular file whose text would say Gaming
        Mode, so that reading it would show."""
        lines = ["# This is private data. Do not parse."] + [
            f"{key}={value}" for key, value in gamescope_session("2").items()]
        (env.SESSIONS_DIR / "2.ref").write_text("\n".join(lines) + "\n")
        _, spy = self.evidence(answer=loginctl_fails)
        self.assertAskedLoginctl(spy, "only a .ref file")

    # what the fallbacks find

    def test_loginctl_answer_decides(self):
        """SPEC-17.2: without decisive session files, loginctl's sessions decide the mode
        (and a nested gamescope process in Desktop Mode does not override it)."""
        cases = {
            "Gaming": (FakeLoginctl(FakeLoginctl.session("2", "gamescope")), self.assertGaming, ()),
            "Desktop": (FakeLoginctl(FakeLoginctl.session("3", "KDE", type_="x11")), self.assertDesktop, ()),
            "Desktop, gamescope running in it": (
                FakeLoginctl(FakeLoginctl.session("3", "KDE", type_="x11")), self.assertDesktop,
                DESKTOP_PROCESSES + ((3333, "gamescope", ["/usr/bin/gamescope", "--", "%command%"]),)),
        }
        for label, (loginctl, check, processes) in cases.items():
            with self.subTest(label):
                clear_system_dirs()
                if processes:
                    write_proc(*processes)
                result, spy = self.evidence(answer=lambda argv, fake=loginctl: (
                    fake(argv) if os.path.basename(argv[0]) == "loginctl" else (-1, "", "blocked by the test")))
                check(result)
                self.assertAskedLoginctl(spy, label)

    def test_proc_scan_after_loginctl(self):
        """SPEC-17.2: when loginctl is not decisive either (here it fails), the processes in _PROC_DIR
        decide: gamescope -> Gaming Mode, Plasma -> Desktop Mode."""
        for label, processes, check in (("Gaming", GAMING_PROCESSES, self.assertGaming),
                                        ("Desktop", DESKTOP_PROCESSES, self.assertDesktop)):
            with self.subTest(label):
                clear_system_dirs()
                write_proc(*processes)
                result, spy = self.evidence(answer=loginctl_fails)
                self.assertAskedLoginctl(spy, label)
                check(result)


# ── SPEC-17.3 ────────────────────────────────────────────────────────────────


class UapiHandshake(SystemStateTest):
    """SPEC-17.3: core._latest_handshake(iface, tool) over the daemon's UAPI socket. The bundled
    wg/awg count as installed (as in bin/), so that any fallback to them would show."""

    def setUp(self):
        super().setUp()
        stack = contextlib.ExitStack()
        self.addCleanup(stack.close)
        stack.enter_context(env.patched("_tool_available", lambda name: True))

    def handshake(self, iface, tool, deadline=10, answer=None):
        """(result, spy, elapsed seconds); fails if the call does not return within `deadline`."""
        spy = self.spy(answer)
        finished, value, error, elapsed = call_with_deadline(
            lambda: core._latest_handshake(iface, tool), deadline, unblock=self._stop_daemons)
        self.assertTrue(finished, f"_latest_handshake({iface!r}, {tool!r}) did not return within {deadline} s")
        if error is not None:
            raise error
        return value, spy, elapsed

    def test_newest_handshake_over_all_peers(self):
        """SPEC-17.3: get=1 on <iface>.sock, read up to the empty line; the result is the biggest
        last_handshake_time_sec= (not a transfer counter, not the nsec part). No processes, whichever
        UAPI dir the socket is in."""
        cases = (("home", "awg", AMNEZIAWG_DIR, uapi_body(awg=True)),
                 ("work", "wg", WIREGUARD_DIR, uapi_body(awg=False)))
        for iface, tool, directory, body in cases:
            with self.subTest(socket=f"{directory.name}/{iface}.sock"):
                daemon = self.daemon(iface, directory, body=body)
                result, spy, elapsed = self.handshake(iface, tool)
                self.assertEqual(result, NEWEST)
                self.assertEqual(daemon.gets(), [b"get=1\n\n"], "the request is not exactly get=1\\n\\n")
                self.assertNoProcesses(spy, "_latest_handshake() with a UAPI socket")
                # The daemon leaves the connection open after the empty line (device/uapi.go): reading
                # "up to the empty line" means not waiting for the daemon to close it.
                self.assertLess(elapsed, 0.75, "the reply was complete, yet the call kept waiting")

    def test_reply_in_pieces(self):
        """SPEC-17.3: a reply that arrives in pieces (split inside the newest timestamp and between the
        two final newlines) is read up to the empty line."""
        data = (uapi_body() + "errno=0\n\n").encode()
        inside_value = data.index(f"last_handshake_time_sec={NEWEST}".encode()) + len("last_handshake_time_sec=1790")
        self.daemon("home", AMNEZIAWG_DIR, body=uapi_body(), cuts=(40, inside_value, len(data) - 1))
        result, spy, _ = self.handshake("home", "awg")
        self.assertEqual(result, NEWEST)
        self.assertNoProcesses(spy, "_latest_handshake() with a UAPI socket")

    def test_no_handshake_lines_is_zero(self):
        """SPEC-17.3: no last_handshake_time_sec= lines (no peers) -> 0; peers that never answered -> 0."""
        cases = {"no peers": uapi_body(peers=()),
                 "never answered": uapi_body(peers=(PEERS[2], {**PEERS[2], "key": hexkey("peer-4")}))}
        for label, body in cases.items():
            with self.subTest(label):
                self._stop_daemons()
                self.daemons.clear()
                self.daemon("home", AMNEZIAWG_DIR, body=body)
                result, spy, _ = self.handshake("home", "awg")
                self.assertEqual(result, 0)
                self.assertNoProcesses(spy, "_latest_handshake() with a UAPI socket")

    def test_errno_not_zero_is_none(self):
        """SPEC-17.3: errno other than 0 -> None (also when the reply has handshake lines), no processes."""
        cases = {"errno=-22, nothing else": ("", -22), "handshakes, then errno=-5": (uapi_body(), -5),
                 "errno=-55": ("", -55)}
        for label, (body, err) in cases.items():
            with self.subTest(label):
                self._stop_daemons()
                self.daemons.clear()
                self.daemon("home", AMNEZIAWG_DIR, body=body, errno=err)
                result, spy, _ = self.handshake("home", "awg")
                self.assertIsNone(result)
                self.assertNoProcesses(spy, "_latest_handshake() with a UAPI socket")

    def test_socket_errors_are_none(self):
        """SPEC-17.3: a socket error -> None and no fallback to a command: a socket nobody listens on
        (the daemon was killed), a daemon that hangs up, one that stops before errno=, one that never answers."""
        cases = {
            "connection refused": lambda: stale_socket(AMNEZIAWG_DIR / "home.sock"),
            "hangs up": lambda: self.daemon("home", AMNEZIAWG_DIR, body=uapi_body(), mode="hangup"),
            "no errno line": lambda: self.daemon("home", AMNEZIAWG_DIR, body=uapi_body(), mode="truncate"),
            "never answers": lambda: self.daemon("home", AMNEZIAWG_DIR, body=uapi_body(), mode="silent"),
        }
        for label, prepare in cases.items():
            with self.subTest(label):
                self._stop_daemons()
                self.daemons.clear()
                with contextlib.suppress(FileNotFoundError):
                    (AMNEZIAWG_DIR / "home.sock").unlink()
                prepare()
                result, spy, _ = self.handshake("home", "awg", deadline=10)
                self.assertIsNone(result)
                self.assertNoProcesses(spy, f"_latest_handshake() when the socket {label}")

    def test_reply_never_reaches_debug_log(self):
        """SPEC-17.3: the reply text (private, preshared and header protection keys) is not written to
        debug.log: not on success, not on errno != 0, not for a cut-off or odd reply."""
        variants = (
            {"body": uapi_body()},
            {"body": uapi_body(), "errno": -5},
            {"body": uapi_body(), "mode": "truncate"},
            {"body": uapi_body().replace(f"last_handshake_time_sec={NEWEST}", "last_handshake_time_sec=soon")},
            {"body": "this is not uapi\n" + uapi_body()},
        )
        for variant in variants:
            self._stop_daemons()
            self.daemons.clear()
            self.daemon("home", AMNEZIAWG_DIR, **variant)
            self.handshake("home", "awg")
        probe = "probe-" + hexkey("probe")[:16]
        core._debug("test.uapi.probe", probe=probe)
        text = core._DEBUG_LOG_FILE.read_text(encoding="utf-8")
        self.assertIn(probe, text, "precondition: debug.log is the plugin's live log")
        for name, secret in SECRETS.items():
            fragments = sorted({secret[i:i + 16] for i in range(len(secret) - 15) if secret[i:i + 16] in text})
            self.assertEqual(fragments, [], f"{name} from the UAPI reply is in debug.log")
        self.assertNotIn("private_key=", text)

    def test_without_socket_the_tool_is_asked(self):
        """SPEC-17.3: without <iface>.sock (a kernel interface; other interfaces' sockets do not count) the
        plugin runs `tool show IFACE latest-handshakes` and takes the newest of its `<key>\\t<time>` lines (wg(8))."""
        self.daemon("amn0", AMNEZIAWG_DIR, body=uapi_body())
        self.daemon("wg1", WIREGUARD_DIR, body=uapi_body(awg=False))
        output = (f"{PEER_PUBLIC_KEY}\t1790000100\n"
                  f"xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=\t{NEWEST}\n"
                  f"TrMvSoP4jYQlY6RIzBgbssQqY3vxI2Pi+y71lOWWXX0=\t0")
        for iface, tool in (("wg0", "wg"), ("home", "awg")):
            with self.subTest(iface=iface, tool=tool):
                def answer(argv, tool=tool, iface=iface):
                    if os.path.basename(argv[0]) == tool and argv[1:] == ["show", iface, "latest-handshakes"]:
                        return 0, output, ""
                    return 1, "", "Unable to access interface: No such device"
                result, spy, _ = self.handshake(iface, tool, answer=answer)
                shown = [argv for argv in spy.runs if argv and os.path.basename(argv[0]) == tool]
                self.assertEqual([argv[1:] for argv in shown], [["show", iface, "latest-handshakes"]],
                                 f"expected exactly `{tool} show {iface} latest-handshakes`, got {spy.runs}")
                self.assertEqual(result, NEWEST)


# ── SPEC-17.4 ────────────────────────────────────────────────────────────────


class AliveProcess:
    """A tray agent process that keeps running (poll() is None); never a real process."""
    pid = 4_194_304 + 17  # above Linux PID_MAX_LIMIT (2^22): cannot name a real process
    returncode = None

    def poll(self):
        return None

    def wait(self, timeout=None):
        return 0

    def terminate(self):
        pass

    kill = terminate


class UserspaceTunnels:
    """`wg-quick|awg-quick up|down FILE` without the kernel module. The userspace daemon
    (wireguard-go / amneziawg-go) makes a TUN interface and serves it on
    /var/run/wireguard|amneziawg/IFACE.sock, with a handshake 5 s old. FILE is
    resolved like wg-quick's parse_options (fake_host.quick_target)."""

    def __init__(self, sysfs, clock):
        self.sysfs = sysfs
        self.clock = clock
        self.daemons = {}

    def answer(self, argv):
        tool = os.path.basename(argv[0]) if argv else ""
        if tool in ("wg-quick", "awg-quick") and len(argv) >= 3 and argv[1] in ("up", "down"):
            path, iface = quick_target(tool, argv[2])
            if iface is None or not Path(path).is_file():
                return 1, "", f"{tool}: `{path}' does not exist"
            if argv[1] == "up":
                if iface in self.daemons:
                    return 1, "", f"{tool}: `{iface}' already exists"
                self.sysfs.add(iface, devtype="tun")
                env.simulate_quick_ownership(path, iface)
                directory = AMNEZIAWG_DIR if tool == "awg-quick" else WIREGUARD_DIR
                peer = {**PEERS[0], "sec": 0}
                body = lambda: uapi_body(peers=({**peer, "sec": int(self.clock.wall()) - 5},),  # noqa: E731
                                         awg=tool == "awg-quick")
                self.daemons[iface] = FakeUapiDaemon(directory / f"{iface}.sock", body=body)
                return 0, "", ""
            daemon = self.daemons.pop(iface, None)
            if daemon is None:
                return 1, "", f"{tool}: `{iface}' is not a WireGuard interface"
            daemon.stop()
            self.sysfs.remove(iface)
            return 0, "", ""
        return 0, "", ""

    def stop(self):
        for daemon in self.daemons.values():
            daemon.stop()
        self.daemons.clear()


async def _nothing(*args, **kwargs):
    return None


class SteadyState(SystemStateTest):
    """SPEC-17.4: switch on, a userspace daemon's tunnel up and answering over UAPI."""

    PROFILES = (("home.conf", AWG_CONF, "awg-quick"), ("work.conf", WG_CONF, "wg-quick"))

    @contextlib.contextmanager
    def connected(self, profile, content, sid, session):
        """A plugin whose VPN was switched on through vpn_on(), in the mode `session` says.

        Yields (plugin, spy, tunnels, clock). The spy is cleared after the
        connect: from then on it sees only the steady state.
        """
        env.reset_state()
        clear_system_dirs()
        # No <id>.ref FIFO here: vpn_on() reads the mode on this thread, and a reader that blocked on
        # the FIFO would hang the run (the FIFO is covered, under a deadline, by ModeFromSessionFiles).
        write_session(sid, session, fifo=False)
        with contextlib.ExitStack() as stack:
            clock = VirtualClock()
            clock.install(stack)
            tunnels = UserspaceTunnels(self.sysfs, clock)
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
            yield plugin, spy, tunnels, clock

    def test_watchdog_step_and_status_start_no_processes(self):
        """SPEC-17.4: in the steady state neither _watchdog_tunnel_step() nor get_status() starts a
        process (the handshake comes over UAPI), pass after pass."""
        for profile, content, tool in self.PROFILES:
            with self.subTest(profile=profile, tool=tool), \
                    self.connected(profile, content, "2", gamescope_session("2")) as (plugin, spy, tunnels, clock):
                (iface, daemon), = tunnels.daemons.items()
                for _ in range(10):
                    env.run(plugin._watchdog_tunnel_step())
                    status = env.run(plugin.get_status())
                    clock.advance(3)
                self.assertNoProcesses(spy, "the steady state (_watchdog_tunnel_step + get_status)")
                self.assertEqual(status["state"], "connected", status)
                self.assertEqual(status["active_ifaces"], [iface], status)
                self.assertIs(status["vpn_on"], True, status)
                self.assertTrue(daemon.gets(), "the handshake was not asked over UAPI")

    def test_watchdog_loop_starts_no_processes(self):
        """SPEC-17.4 (with SPEC-17.2): the whole 3 s watchdog loop in the steady state starts no process:
        in Gaming Mode, and in Desktop Mode with the tray agent already running."""
        modes = (("Gaming Mode", "2", gamescope_session("2"), None),
                 ("Desktop Mode", "3", plasma_session("3"), AliveProcess))
        for label, sid, session, tray in modes:
            with self.subTest(label), \
                    self.connected("home.conf", AWG_CONF, sid, session) as (plugin, spy, tunnels, clock):
                if tray:
                    plugin._tray_process = tray()
                    plugin._tray_server = object()
                env.run(watchdog_for(plugin, clock, 60))
                self.assertNoProcesses(spy, f"the watchdog loop in the steady state ({label})")
                self.assertEqual(env.run(plugin.get_status())["state"], "connected")
                self.assertTrue(tunnels.daemons, "the tunnel went down")


if __name__ == "__main__":
    unittest.main()

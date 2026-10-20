"""
File-system and process probes for the root-boundary tests (SPEC-6.9, 6.11-6.13,
8.9, 8.10, 18.1-18.3). Standard library only.

    from tests.support import env  # noqa: F401  (must stay the first import)
    from tests.support.fs_probes import FileWatch, file_size_limit, ...

  FileWatch(*dirs)        While active, every Python audit event raised in this
                          process (open, os.chmod, os.rename, os.remove,
                          tempfile.mkstemp ...; sys.addaudithook, PEP 578) takes a
                          snapshot of the entries of `dirs`. chmod/fchmod raise
                          their event *before* they act, so a file created with
                          the wrong mode is seen even if it is fixed a moment later.
  file_size_limit(n)      RLIMIT_FSIZE = n bytes (setrlimit(2)) for the duration:
                          a write past byte n fails with EFBIG, as on a full disk.
                          A writer that truncates the target first leaves it torn.
  call_with_timeout(...)  Runs a call in a daemon thread: a call that blocks (a FIFO
                          opened without O_NONBLOCK waits for a writer, fifo(7))
                          fails the test instead of hanging the run.
  SignalDummy             A python3 child of the test that traps every catchable
                          signal and reports it on stdout. SIGKILL shows as death,
                          SIGSTOP as no answer to the fence signal.
  start_exe_dummy(path)   A copy of sleep(1) at `path`, so /proc/<pid>/exe names that
                          path (proc(5): "the actual pathname of the executed command").
  amnezia_link(...)       vpn:// share link exactly as SPEC-6.4 describes it.
  wg_quick_entries(text)  [(section, key, value)] read the way parse_options in
                          wg-quick/linux.bash reads a config.
"""

from tests.support import env  # noqa: F401  (must stay the first import)

import base64
import contextlib
import json
import os
import re
import resource
import select
import shutil
import signal
import stat
import struct
import subprocess
import sys
import threading
import time
import unittest
import zlib
from pathlib import Path

CYRILLIC = re.compile("[А-Яа-яЁё]")

# ── audit-event file watch ────────────────────────────────────────────────────

_OBSERVERS: list = []
_LOCAL = threading.local()


def _audit_hook(event, args):
    if not _OBSERVERS or getattr(_LOCAL, "busy", False):
        return
    _LOCAL.busy = True  # the observers' own scandir() raises audit events too
    try:
        for observer in list(_OBSERVERS):
            try:
                observer(event, args)
            except Exception:
                pass  # an exception here would abort the plugin's own operation
    finally:
        _LOCAL.busy = False


sys.addaudithook(_audit_hook)  # permanent for the process; idle while no FileWatch is active


class FileWatch:
    """Snapshots of the entries of some directories at every audit event.

    created  {path: set of modes} for regular files that did not exist (same
             inode) when the watch started: every mode such a file was seen with.
    links    paths that were seen as a symlink at some moment.
    events   how many audit events were observed (a watch that saw none proves nothing).
    """

    def __init__(self, *dirs):
        self.dirs = [Path(d) for d in dirs]
        self.created = {}
        self.links = set()
        self.events = 0
        self.initial = {}

    def _entries(self):
        found = {}
        for directory in self.dirs:
            try:
                with os.scandir(directory) as it:
                    for entry in it:
                        try:
                            found[entry.path] = entry.stat(follow_symlinks=False)
                        except OSError:
                            continue
            except OSError:
                continue
        return found

    def observe(self, event=None, args=None):
        self.events += 1
        for path, info in self._entries().items():
            if stat.S_ISLNK(info.st_mode):
                self.links.add(path)
                continue
            if not stat.S_ISREG(info.st_mode):
                continue
            if self.initial.get(path) == info.st_ino:
                continue  # the file that was already there (it may be the one being replaced)
            self.created.setdefault(path, set()).add(stat.S_IMODE(info.st_mode))

    def __enter__(self):
        self.initial = {path: info.st_ino for path, info in self._entries().items()}
        _OBSERVERS.append(self.observe)
        return self

    def __exit__(self, *exc):
        _OBSERVERS.remove(self.observe)
        self.observe()  # the state the call left behind
        return False


# ── resource limits, umask, timeouts ──────────────────────────────────────────


@contextlib.contextmanager
def file_size_limit(limit):
    """No write of this process may go past byte `limit` of any file (EFBIG), like a full disk."""
    soft, hard = resource.getrlimit(resource.RLIMIT_FSIZE)
    if hard != resource.RLIM_INFINITY and hard < limit:
        raise unittest.SkipTest(f"RLIMIT_FSIZE hard limit {hard} is below {limit}")
    previous = signal.signal(signal.SIGXFSZ, signal.SIG_IGN)  # else SIGXFSZ ends the test run
    resource.setrlimit(resource.RLIMIT_FSIZE, (limit, hard))
    try:
        yield
    finally:
        resource.setrlimit(resource.RLIMIT_FSIZE, (soft, hard))
        signal.signal(signal.SIGXFSZ, previous)


@contextlib.contextmanager
def umask(mask):
    old = os.umask(mask)
    try:
        yield
    finally:
        os.umask(old)


def call_with_timeout(fn, timeout, unblock=None):
    """Run fn() in a daemon thread. Returns (finished in time, result, exception).

    If the call is still running after `timeout` seconds, unblock() is called
    (it should make the blocked call return) and the thread gets a few more
    seconds; the call still counts as not finished in time.
    """
    box = {}

    def target():
        try:
            box["result"] = fn()
        except BaseException as e:  # noqa: B902 - reported to the test
            box["error"] = e

    thread = threading.Thread(target=target, daemon=True)
    thread.start()
    thread.join(timeout)
    finished = not thread.is_alive()
    if not finished and unblock is not None:
        try:
            unblock()
        except Exception:
            pass
        thread.join(5)
    return finished, box.get("result"), box.get("error")


def release_fifo_reader(path):
    """Open and close the write end of a FIFO: a reader blocked in open() or read() returns (EOF).
    Does nothing if `path` is not a FIFO."""
    try:
        if not stat.S_ISFIFO(os.stat(path).st_mode):
            return
        fd = os.open(path, os.O_WRONLY | os.O_NONBLOCK)
    except OSError:
        return
    os.close(fd)


# ── harmless processes the test owns ──────────────────────────────────────────

_REPORTER = r"""
import os, signal, sys, time
def report(signum, frame):
    os.write(1, b"%d\n" % signum)
for number in range(1, signal.NSIG):
    if number in (signal.SIGKILL, signal.SIGSTOP):
        continue
    try:
        signal.signal(number, report)
    except (OSError, ValueError, RuntimeError):
        pass
os.write(1, b"ready\n")
end = time.monotonic() + float(sys.argv[1])
while time.monotonic() < end:
    time.sleep(0.05)
"""


class SignalDummy:
    """A child python3 that reports every catchable signal it receives.

    It runs in its own session (start_new_session), so even a killpg() of its
    process group reaches nothing but the dummy.
    """

    FENCE = signal.SIGRTMAX  # the highest signal: Python runs pending handlers in ascending order

    def __init__(self, lifetime=120):
        self.proc = subprocess.Popen(
            [sys.executable, "-I", "-c", _REPORTER, str(lifetime)],
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            start_new_session=True, close_fds=True,
        )
        self.pid = self.proc.pid
        reap_in_background(self.proc)
        self.lines = []
        self._buffer = b""
        self._wait_for(lambda: "ready" in self.lines, 20, "did not start")

    def _pump(self, timeout):
        fd = self.proc.stdout.fileno()
        ready, _, _ = select.select([fd], [], [], max(0.0, timeout))
        if not ready:
            return True
        chunk = os.read(fd, 4096)
        if not chunk:
            return False
        self._buffer += chunk
        *complete, self._buffer = self._buffer.split(b"\n")
        self.lines += [line.decode("ascii", "replace") for line in complete]
        return True

    def _wait_for(self, condition, timeout, what):
        deadline = time.monotonic() + timeout
        while not condition():
            remaining = deadline - time.monotonic()
            if remaining <= 0 or not self._pump(remaining):
                raise AssertionError(f"dummy process {self.pid} {what}")

    def alive(self):
        return process_alive(self.proc)

    def received(self):
        """Signal numbers delivered so far. A fence signal sent by the test is answered only
        after the handlers of all signals that were pending before it have reported."""
        fence = str(int(self.FENCE))
        before = self.lines.count(fence)
        os.kill(self.pid, self.FENCE)
        self._wait_for(lambda: self.lines.count(fence) > before, 10, "did not answer the fence signal (stopped?)")
        return [int(line) for line in self.lines if line.isdigit() and line != fence]

    def stop(self):
        try:
            stop_process(self.proc)
        finally:
            self.proc.stdout.close()


def start_exe_dummy(path, via=None):
    """sleep(1) copied to `path` and started (through the symlink `via`, if given), in its own session."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    if not path.exists():
        shutil.copy2(shutil.which("sleep") or "/usr/bin/sleep", path)
        os.chmod(path, 0o755)
    proc = subprocess.Popen(
        [str(via or path), "120"],
        stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        start_new_session=True, close_fds=True,
    )
    reap_in_background(proc)
    return proc


def reap_in_background(proc):
    """Reap the child as soon as it ends: an unreaped zombie still answers kill(pid, 0), so code
    under test that waits for "the process is gone" would wait its full timeout."""
    threading.Thread(target=proc.wait, daemon=True).start()


def process_alive(proc):
    """Running (or sleeping) and not a zombie; a reaped process has a returncode."""
    return proc.returncode is None and process_state(proc.pid) not in (None, "Z")


def process_state(pid):
    """The state letter of /proc/<pid>/stat (R, S, T for stopped, Z for zombie ...), None if gone."""
    try:
        text = Path(f"/proc/{pid}/stat").read_text()
    except OSError:
        return None
    return text.rsplit(")", 1)[1].split()[0]


def stop_process(proc):
    if proc.returncode is None:
        try:
            os.kill(proc.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
    try:
        proc.wait(5)
    except subprocess.TimeoutExpired:
        pass


# ── config text helpers ───────────────────────────────────────────────────────


def amnezia_link(document):
    """vpn:// + base64url without padding of Qt qCompress (4-byte big-endian length + zlib) over JSON (SPEC-6.4)."""
    raw = json.dumps(document).encode("utf-8")
    blob = struct.pack(">I", len(raw)) + zlib.compress(raw)
    return "vpn://" + base64.urlsafe_b64encode(blob).decode("ascii").rstrip("=")


def awg_document(ini_text):
    """An Amnezia export whose config sits in containers[].awg.last_config (a JSON string with `config`)."""
    return {
        "containers": [{
            "container": "amnezia-awg",
            "awg": {"last_config": json.dumps({"config": ini_text}), "port": "51820", "transport_proto": "udp"},
        }],
        "defaultContainer": "amnezia-awg",
        "description": "Test server",
        "hostName": "203.0.113.5",
    }


_KEY_LINE = re.compile(r"^\s*([A-Za-z0-9_]+)\s*=")


def config_keys(text):
    """Key names of all `Key = value` lines, in file order."""
    return [m.group(1) for line in text.splitlines() if (m := _KEY_LINE.match(line))]


def wg_quick_entries(text):
    """[(section, key, value)] for every `Key = value` line, read like wg-quick's parse_options:
    `#` starts a comment, section and key names compare case-insensitively, spaces around `=` go."""
    section = None
    entries = []
    for line in text.splitlines():
        stripped = line.split("#", 1)[0]
        key, sep, value = stripped.partition("=")
        key, value = key.strip(), value.strip()
        if key.startswith("["):
            section = key.lower()
            continue
        if sep:
            entries.append((section, key.lower(), value))
    return entries


def tree(path):
    """{relative path: (type, mode, bytes or link target)} of everything under `path` (symlinks not followed)."""
    path = Path(path)
    result = {}
    if not os.path.lexists(path):
        return result
    for dirpath, dirnames, filenames in os.walk(path):
        for name in dirnames + filenames:
            full = Path(dirpath) / name
            info = os.lstat(full)
            rel = str(full.relative_to(path))
            if stat.S_ISLNK(info.st_mode):
                result[rel] = ("link", None, os.readlink(full))
            elif stat.S_ISDIR(info.st_mode):
                result[rel] = ("dir", stat.S_IMODE(info.st_mode), None)
            elif stat.S_ISREG(info.st_mode):
                result[rel] = ("file", stat.S_IMODE(info.st_mode), full.read_bytes())
            else:
                result[rel] = ("other", stat.S_IMODE(info.st_mode), None)
    info = os.lstat(path)
    result["."] = ("dir" if stat.S_ISDIR(info.st_mode) else "other", stat.S_IMODE(info.st_mode), None)
    return result

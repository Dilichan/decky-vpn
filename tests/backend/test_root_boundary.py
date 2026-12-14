"""
Root and the desktop user's directories: SPEC-18.1, SPEC-18.2, SPEC-18.3
(tests/SPEC.md section 18; SPEC-18.4 is covered elsewhere).

Decky gives the plugin's data and settings dirs to the desktop user while the
plugin runs as root, so what root creates, changes or trusts lives in its own
state dir (DECKY_VPN_STATE_DIR; tests/support/env.py points it at a temp dir).

  18.1  state dir 0711, RUN_CONFIGS_DIR and PROXY_STATE_DIR in it 0700, the tray
        socket 0666; if one of these dirs is not this process's directory (a
        symlink, say), core._ensure_state_dirs() raises and nothing is created
        through it.
  18.2  _main removes run/, proxy/ and tray.sock that versions before 1.2.0
        kept in the data dir — entries removed, symlinks not followed — and
        sends no signal to any PID found in the old pidfiles.
  18.3  _stop_proxy_process(name) signals only a process whose /proc/<pid>/exe
        is hysteria or sing-box inside the plugin dir; otherwise it only
        removes the pidfile.

The only processes started are harmless dummies the test owns, each in its own
session (tests/support/fs_probes.py): a python3 that reports every catchable
signal it receives, and copies of sleep(1) named hysteria / sing-box. A pidfile
names one of them or a PID above the kernel's PID_MAX_LIMIT (it cannot exist).
"Inside the plugin dir" is a stand-in plugin dir in the temp area
(core._PLUGIN_DIR, _BIN_DIR and DECKY_PLUGIN_DIR point there for the test):
the real bin/ must not get a hysteria binary (SPEC-12.5).
"""

from tests.support import env  # noqa: F401  (must stay the first import)

import asyncio
import contextlib
import inspect
import os
import shutil
import socket
import stat
import subprocess
import sys
import unittest
from pathlib import Path

from decky_vpn_core import core
from tests.support.fake_host import AWG_CONF, WG_CONF, FakeHost, HostTestCase
from tests.support.fs_probes import (
    SignalDummy, process_alive, process_state, start_exe_dummy, stop_process, tree, umask,
)

STATE = Path(core._STATE_DIR)
RUN = Path(core.RUN_CONFIGS_DIR)
PROXY = Path(core.PROXY_STATE_DIR)
NO_SUCH_PID = 2 ** 22 + 4242  # above PID_MAX_LIMIT (2^22 on 64-bit Linux): no process can have it


def stop_proxy_process():
    """The plugin's _stop_proxy_process (SPEC-18.3 does not say which module holds it)."""
    for name in sorted(n for n in sys.modules if n == "decky_vpn_core" or n.startswith("decky_vpn_core.")):
        found = getattr(sys.modules[name], "_stop_proxy_process", None)
        if callable(found):
            return found
    raise AssertionError("no decky_vpn_core module has _stop_proxy_process")


async def _nothing(*args, **kwargs):
    return None


def clear_state_dir():
    """Back to "no state dir yet" (also undoing symlinks and files a test planted)."""
    if os.path.islink(STATE) or (os.path.lexists(STATE) and not os.path.isdir(STATE)):
        os.unlink(STATE)
    for path in (RUN, PROXY, Path(core._TRAY_SOCKET)):
        if os.path.islink(path) or (os.path.lexists(path) and not os.path.isdir(path)):
            os.unlink(path)
    if os.path.isdir(STATE):
        for dirpath, dirnames, _files in os.walk(STATE):
            for name in dirnames:
                with contextlib.suppress(OSError):
                    os.chmod(Path(dirpath) / name, 0o700)
        shutil.rmtree(STATE, ignore_errors=True)


def outside_dir(test, name):
    """A directory with one file in it, next to (not inside) the plugin's dirs; removed after the test."""
    path = env.RUNTIME_DIR.parent / f"outside-{test._testMethodName}-{name}"
    shutil.rmtree(path, ignore_errors=True)
    path.mkdir(parents=True)
    (path / "keep.txt").write_text("keep\n")
    os.chmod(path, 0o755)
    test.addCleanup(shutil.rmtree, path, True)
    return path


class FakePluginDir:
    """While active, the plugin dir is a fresh directory in the temp area (with an empty bin/)."""

    def __init__(self, test):
        self.root = env.RUNTIME_DIR.parent / f"spec18-{test._testMethodName}"
        shutil.rmtree(self.root, ignore_errors=True)
        self.dir = self.root / "plugin"
        (self.dir / "bin").mkdir(parents=True)
        test.addCleanup(shutil.rmtree, self.root, True)
        stack = contextlib.ExitStack()
        test.addCleanup(stack.close)
        stack.enter_context(env.patched("_PLUGIN_DIR", self.dir))
        with contextlib.suppress(AttributeError):
            stack.enter_context(env.patched("_BIN_DIR", self.dir / "bin"))
        saved = os.environ.get("DECKY_PLUGIN_DIR")
        os.environ["DECKY_PLUGIN_DIR"] = str(self.dir)

        def restore():
            if saved is None:
                os.environ.pop("DECKY_PLUGIN_DIR", None)
            else:
                os.environ["DECKY_PLUGIN_DIR"] = saved

        stack.callback(restore)


class ProcessHelpers:
    def mirror_proc_exe(self, pid):
        """The same /proc/<pid>/exe also in the fake proc tree env.py gives the plugin (core._PROC_DIR)."""
        entry = env.PROC_DIR / str(pid)
        entry.mkdir(parents=True, exist_ok=True)
        (entry / "exe").symlink_to(os.readlink(f"/proc/{pid}/exe"))
        self.addCleanup(shutil.rmtree, entry, True)

    def start_dummy(self, exe, via=None):
        """A sleep(1) copy at `exe` (started through the symlink `via` if given); checks what /proc/<pid>/exe says."""
        proc = start_exe_dummy(exe, via)
        self.addCleanup(stop_process, proc)
        shown = os.path.realpath(os.readlink(f"/proc/{proc.pid}/exe"))
        self.assertEqual(shown, os.path.realpath(exe), "precondition: /proc/<pid>/exe names the dummy's binary")
        self.mirror_proc_exe(proc.pid)
        return proc

    def signal_dummy(self):
        dummy = SignalDummy()
        self.addCleanup(dummy.stop)
        self.mirror_proc_exe(dummy.pid)
        return dummy

    def assert_untouched(self, proc):
        self.assertTrue(process_alive(proc), f"process {proc.pid} was killed")
        self.assertNotIn(process_state(proc.pid), ("T", "t"), f"process {proc.pid} was stopped")

    def assert_no_signal(self, dummy):
        self.assertTrue(dummy.alive(), f"process {dummy.pid} was killed")
        self.assertEqual(dummy.received(), [], f"process {dummy.pid} received signals")


# ── SPEC-18.1 ─────────────────────────────────────────────────────────────────


class StateDirTest(unittest.TestCase):
    def setUp(self):
        env.reset_state()
        clear_state_dir()
        self.addCleanup(clear_state_dir)

    @staticmethod
    def modes():
        found = {}
        for label, path in (("state", STATE), ("run", RUN), ("proxy", PROXY)):
            info = os.lstat(path)
            found[label] = (stat.S_ISDIR(info.st_mode), oct(stat.S_IMODE(info.st_mode)), info.st_uid == os.geteuid())
        return found

    EXPECTED = {"state": (True, "0o711", True), "run": (True, "0o700", True), "proxy": (True, "0o700", True)}


class StateDirModes(StateDirTest):
    def test_where_the_state_lives(self):
        """SPEC-18.1: core._STATE_DIR is DECKY_VPN_STATE_DIR; RUN_CONFIGS_DIR, PROXY_STATE_DIR and _TRAY_SOCKET are in it."""
        self.assertEqual(STATE, Path(os.environ["DECKY_VPN_STATE_DIR"]))
        for path in (RUN, PROXY, Path(core._TRAY_SOCKET)):
            self.assertEqual(path.parent, STATE, f"{path} is not in the state dir")

    def test_new_dirs_get_their_modes_whatever_the_umask(self):
        """SPEC-18.1: the state dir is created 0711, RUN_CONFIGS_DIR and PROXY_STATE_DIR 0700, owned by this process."""
        for mask in (0o022, 0o077, 0o000):
            with self.subTest(umask=oct(mask)):
                clear_state_dir()
                with umask(mask):
                    core._ensure_state_dirs()
                self.assertEqual(self.modes(), self.EXPECTED)

    def test_existing_dirs_with_other_modes_are_corrected(self):
        """SPEC-18.1: dirs that already exist with other modes end up 0711 / 0700 / 0700."""
        for path, mode in ((STATE, 0o777), (RUN, 0o755), (PROXY, 0o777)):
            path.mkdir()
            os.chmod(path, mode)
        core._ensure_state_dirs()
        self.assertEqual(self.modes(), self.EXPECTED)


class StateDirRefusesWhatIsNotItsOwnDir(StateDirTest):
    def plant(self, which, make):
        """Put make(path) in place of the state dir, run/ or proxy/ (for run/ and proxy/ the state dir is a proper one)."""
        if which != "state":
            STATE.mkdir(exist_ok=True)
            os.chmod(STATE, 0o711)
        path = {"state": STATE, "run": RUN, "proxy": PROXY}[which]
        make(path)
        return path

    def test_symlink_in_place_of_a_state_dir(self):
        """SPEC-18.1: a symlink in place of the state dir, run/ or proxy/ -> _ensure_state_dirs() raises; nothing is created through it."""
        for which in ("state", "run", "proxy"):
            with self.subTest(dir=which):
                clear_state_dir()
                target = outside_dir(self, which)
                before = tree(target)
                self.plant(which, lambda path: path.symlink_to(target))
                with self.assertRaises(Exception):
                    core._ensure_state_dirs()
                self.assertEqual(tree(target), before, "something was created or changed through the symlink")

    def test_symlink_to_a_state_dir_that_looks_right(self):
        """SPEC-18.1: a symlink is refused even if it points to a dir of this process that looks right (0711, run/ and proxy/ 0700)."""
        target = outside_dir(self, "looks-right")
        os.chmod(target, 0o711)
        for name in ("run", "proxy"):
            (target / name).mkdir()
            os.chmod(target / name, 0o700)
        before = tree(target)
        STATE.symlink_to(target)
        with self.assertRaises(Exception):
            core._ensure_state_dirs()
        self.assertEqual(tree(target), before)

    def test_dangling_symlink_in_place_of_the_state_dir(self):
        """SPEC-18.1: a dangling symlink in place of the state dir -> exception; the dir it names is not created."""
        nowhere = env.RUNTIME_DIR.parent / f"nowhere-{self._testMethodName}"
        shutil.rmtree(nowhere, ignore_errors=True)
        self.addCleanup(shutil.rmtree, nowhere, True)
        STATE.symlink_to(nowhere)
        with self.assertRaises(Exception):
            core._ensure_state_dirs()
        self.assertFalse(os.path.lexists(nowhere), "the symlink's target was created")

    def test_file_in_place_of_a_state_dir(self):
        """SPEC-18.1: a regular file in place of one of the dirs is not a directory -> exception; the file stays as it was."""
        for which in ("state", "run", "proxy"):
            with self.subTest(dir=which):
                clear_state_dir()
                path = self.plant(which, lambda p: p.write_text("not a directory\n"))
                with self.assertRaises(Exception):
                    core._ensure_state_dirs()
                self.assertEqual(path.read_text(), "not a directory\n")


class TraySocket(StateDirTest):
    def test_tray_socket_is_0666_in_the_0711_state_dir(self):
        """SPEC-18.1: the tray socket _TRAY_SOCKET is a socket with mode 0666 in the 0711 state dir, whatever the umask."""
        for mask in (0o022, 0o077):
            with self.subTest(umask=oct(mask)):
                clear_state_dir()
                plugin = env.make_plugin()

                async def start_and_look():
                    with umask(mask):
                        await plugin._start_tray_server()
                    try:
                        info = os.lstat(core._TRAY_SOCKET)
                    except OSError:
                        return "no socket"
                    finally:
                        await plugin._stop_tray_server()
                    return (stat.S_ISSOCK(info.st_mode), oct(stat.S_IMODE(info.st_mode)),
                            oct(stat.S_IMODE(os.lstat(STATE).st_mode)))

                self.assertEqual(env.run(start_and_look()), (True, "0o666", "0o711"))


class ProfileHooks(HostTestCase):
    def test_quick_never_receives_shell_hooks_from_saved_profiles(self):
        hooks = "\tPreUp = :\n pOsTuP = : # comment\nPreDown = :\nPOSTDOWN = :\n"
        for tool, conf in (("wg-quick", WG_CONF), ("awg-quick", AWG_CONF)):
            with self.subTest(tool=tool):
                original = conf.replace("[Interface]\n", "[Interface]\n" + hooks)
                saved = self.add(f"{tool}.conf", original)
                self.host.quick_calls.clear()
                self.assertTrue(env.run(self.plugin.vpn_up(saved))["ok"])
                self.assertTrue(env.run(self.plugin.vpn_down(saved))["ok"])
                self.assertEqual([call.action for call in self.host.quick_calls], ["up", "down"])
                for call in self.host.quick_calls:
                    hook_lines = [line for line in call.content.splitlines()
                                  if line.partition("=")[0].strip().lower() in ("preup", "postup", "predown", "postdown")]
                    self.assertEqual(hook_lines, [env.OWNERSHIP_HOOK] if call.action == "up" else [])
                    self.assertIn("[Peer]", call.content)
                self.assertEqual((core.CONFIGS_DIR / saved).read_text(), original)


class SymlinkedStateDirThroughThePlugin(HostTestCase):
    """SPEC-18.1 seen through the plugin's own operations."""

    def setUp(self):
        super().setUp()
        clear_state_dir()
        self.addCleanup(clear_state_dir)

    def test_vpn_up_writes_no_key_copy_through_a_symlinked_run_dir(self):
        """SPEC-18.1: with RUN_CONFIGS_DIR a symlink, vpn_up writes no copy of the profile through it and runs no wg-quick."""
        home = self.add("home.conf")
        target = outside_dir(self, "run")
        before = tree(target)
        STATE.mkdir()
        os.chmod(STATE, 0o711)
        RUN.symlink_to(target)
        mark = self.host.mark()
        try:
            env.run(self.plugin.vpn_up(home))
        except Exception:
            pass  # refusing with an exception is fine here
        self.assertEqual(tree(target), before, "the profile was written through the symlink")
        self.assertEqual(self.host.quick_calls[mark[1]:], [], "wg-quick ran without a private config file")

    def test_main_creates_nothing_through_a_symlinked_state_dir(self):
        """SPEC-18.1: _main with a symlink in place of the state dir creates nothing through it (no run/, proxy/, tray socket)."""
        target = outside_dir(self, "state")
        before = tree(target)
        STATE.symlink_to(target)
        plugin = env.make_plugin()
        plugin._ensure_tray_agent = _nothing  # the real tray server, no tray process

        async def start():
            await plugin._main()
            task = getattr(plugin, "_watchdog_task", None)
            if task is not None:
                task.cancel()
                await asyncio.gather(task, return_exceptions=True)
            after = tree(target)
            if getattr(plugin, "_tray_server", None):
                plugin._tray_server.close()
            return after

        self.assertEqual(env.run(start()), before, "_main created something through the symlinked state dir")


# ── SPEC-18.2 ─────────────────────────────────────────────────────────────────


class LegacyStateTest(ProcessHelpers, unittest.TestCase):
    def setUp(self):
        env.reset_state()
        self.data = Path(os.environ["DECKY_PLUGIN_RUNTIME_DIR"])
        self.host = FakeHost()
        stack = contextlib.ExitStack()
        self.addCleanup(stack.close)
        self.host.install(stack)
        self.plugin = env.make_plugin()
        self.plugin._ensure_tray_agent = _nothing
        self.plugin._start_tray_server = _nothing
        self.addCleanup(self.remove_leftovers)

    def remove_leftovers(self):
        for name in ("run", "proxy", "tray.sock"):
            path = self.data / name
            if os.path.islink(path) or (os.path.lexists(path) and not os.path.isdir(path)):
                os.unlink(path)
            elif os.path.isdir(path):
                shutil.rmtree(path, ignore_errors=True)

    def run_main(self):
        async def start():
            await self.plugin._main()
            task = getattr(self.plugin, "_watchdog_task", None)
            if task is not None:
                task.cancel()
                await asyncio.gather(task, return_exceptions=True)

        env.run(start())

    def legacy(self, *parts):
        path = self.data.joinpath(*parts)
        path.parent.mkdir(parents=True, exist_ok=True)
        return path

    def assert_legacy_gone(self):
        for name in ("run", "proxy", "tray.sock"):
            self.assertFalse(os.path.lexists(self.data / name), f"{name} is still in the data dir")


class LegacyStateIsRemoved(LegacyStateTest):
    def test_run_proxy_and_socket_are_removed_and_other_data_stays(self):
        """SPEC-18.2: _main removes run/, proxy/ and tray.sock from the data dir; profiles and other files stay."""
        res = env.run(self.plugin.add_config("home.conf", WG_CONF))
        self.assertIs(res.get("ok"), True, res)
        profile = core.CONFIGS_DIR / res["name"]
        profile_bytes = profile.read_bytes()
        self.legacy("run", "home.conf").write_text(WG_CONF)
        self.legacy("run", ".home.conf.tmp").write_text("partial\n")
        self.legacy("proxy", "hy2.pid").write_text("not-a-pid\n")
        self.legacy("proxy", "hy2.log").write_text("log\n")
        self.legacy("proxy", "hy2.yaml").write_text("server: hy2.example.com:443\n")
        old_socket = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        old_socket.bind(str(self.data / "tray.sock"))
        old_socket.close()  # the socket file stays, as after a crash
        self.legacy("notes.txt").write_text("keep\n")
        self.legacy("running", "keep.txt").write_text("keep\n")
        self.run_main()
        self.assert_legacy_gone()
        self.assertEqual(profile.read_bytes(), profile_bytes)
        self.assertEqual((self.data / "notes.txt").read_text(), "keep\n")
        self.assertEqual((self.data / "running" / "keep.txt").read_text(), "keep\n")

    def test_legacy_dirs_with_a_subdirectory_are_removed(self):
        """SPEC-18.2: run/ and proxy/ go even when they hold a subdirectory (their entries are removed)."""
        self.legacy("run", "sub", "home.conf").write_text(WG_CONF)
        self.legacy("proxy", "sub", "inner", "hy2.pid").write_text(f"{NO_SUCH_PID}\n")
        self.run_main()
        self.assert_legacy_gone()


class LegacyPidfilesAreNotActedOn(LegacyStateTest):
    def test_process_named_in_a_legacy_pidfile_gets_no_signal(self):
        """SPEC-18.2: no signal is sent to the PIDs found in the old pidfiles."""
        dummy = self.signal_dummy()
        self.legacy("proxy", "hy2.pid").write_text(f"{dummy.pid}\n")
        self.legacy("proxy", "sb.pid").write_text(f"{NO_SUCH_PID}\n")
        self.legacy("run", "home.pid").write_text(f"{dummy.pid}\n")
        self.run_main()
        self.assert_no_signal(dummy)
        self.assert_legacy_gone()

    def test_even_a_process_that_looks_like_the_plugins_proxy_gets_no_signal(self):
        """SPEC-18.2: no signal by an old pidfile even if the PID runs hysteria from the plugin dir."""
        plugin_dir = FakePluginDir(self).dir
        proxy = self.start_dummy(plugin_dir / "bin" / "hysteria")
        self.legacy("proxy", "hy2.pid").write_text(f"{proxy.pid}\n")
        self.run_main()
        self.assert_untouched(proxy)
        self.assert_legacy_gone()


class LegacySymlinksAreNotFollowed(LegacyStateTest):
    def test_symlinks_inside_the_legacy_dirs(self):
        """SPEC-18.2: entries of run/ and proxy/ (and tray.sock) are removed without following symlinks; their targets stay."""
        outside = outside_dir(self, "targets")
        victim = outside / "victim.conf"
        victim.write_text("VICTIM\n")
        os.chmod(victim, 0o644)
        folder = outside / "folder"
        folder.mkdir()
        (folder / "inner.txt").write_text("inner\n")
        before = tree(outside)
        self.legacy("run", "link.conf").symlink_to(victim)
        self.legacy("run", "dirlink").symlink_to(folder)
        self.legacy("proxy", "hy2.pid").symlink_to(victim)
        self.legacy("proxy", "dirlink").symlink_to(folder)
        (self.data / "tray.sock").symlink_to(victim)
        self.run_main()
        self.assertEqual(tree(outside), before, "a symlink's target was changed")
        self.assert_legacy_gone()

    def test_legacy_dir_that_is_a_symlink(self):
        """SPEC-18.2: run/ or proxy/ itself a symlink to another dir: that dir and its entries stay, the PID in it gets no
        signal, and the link is removed."""
        dummy = self.signal_dummy()
        outside = outside_dir(self, "dirs")
        (outside / "run-target").mkdir()
        (outside / "run-target" / "home.conf").write_text(WG_CONF)
        (outside / "proxy-target").mkdir()
        (outside / "proxy-target" / "hy2.pid").write_text(f"{dummy.pid}\n")
        before = tree(outside)
        (self.data / "run").symlink_to(outside / "run-target")
        (self.data / "proxy").symlink_to(outside / "proxy-target")
        self.run_main()
        self.assertEqual(tree(outside), before, "entries of the directory a legacy symlink points to were removed")
        self.assert_no_signal(dummy)
        self.assert_legacy_gone()


# ── SPEC-18.3 ─────────────────────────────────────────────────────────────────


class StopProxyProcess(ProcessHelpers, unittest.TestCase):
    def setUp(self):
        env.reset_state()
        PROXY.mkdir(parents=True, exist_ok=True)
        self.plugin_dir = FakePluginDir(self).dir
        self.elsewhere = self.plugin_dir.parent

    def pidfile(self, name, text):
        path = Path(core._proxy_pidfile(name))
        path.write_text(text)
        return path

    def stop(self, name):
        """_stop_proxy_process(name); a `reason` it requires beyond the spec's signature gets a test value."""
        function = stop_proxy_process()
        params = inspect.signature(function).parameters
        extra = {}
        if "reason" in params and params["reason"].default is inspect.Parameter.empty:
            extra["reason"] = "test.spec-18.3"
        return function(name, **extra)

    def test_called_with_the_name_alone(self):
        """SPEC-18.3 names the call `_stop_proxy_process(name)`: the profile name is all it takes."""
        try:
            stop_proxy_process()("nothing-running.yaml")
        except TypeError as e:
            self.fail(f"_stop_proxy_process(name) cannot be called with the name alone: {e}")

    def test_a_process_that_is_not_the_plugins_proxy_gets_no_signal(self):
        """SPEC-18.3: /proc/<pid>/exe is not hysteria/sing-box inside the plugin dir -> no signal, the pidfile is removed."""
        sleep = Path(shutil.which("sleep") or "/usr/bin/sleep")
        link = self.plugin_dir / "bin" / "hysteria"

        def via_link():
            link.symlink_to(sleep)
            return self.start_dummy(sleep, via=link)

        cases = {
            "hysteria outside the plugin dir": lambda: self.start_dummy(self.elsewhere / "elsewhere" / "bin" / "hysteria"),
            "sing-box outside the plugin dir": lambda: self.start_dummy(self.elsewhere / "elsewhere" / "bin" / "sing-box"),
            "hysteria in a dir whose name starts like the plugin dir":
                lambda: self.start_dummy(self.elsewhere / (self.plugin_dir.name + "-evil") / "bin" / "hysteria"),
            "another program in the plugin's bin/": lambda: self.start_dummy(self.plugin_dir / "bin" / "amneziawg-go"),
            "a name that only begins with hysteria": lambda: self.start_dummy(self.plugin_dir / "bin" / "hysteria2"),
            "sleep started through a symlink named hysteria in bin/": via_link,
        }
        for label, start in cases.items():
            with self.subTest(process=label):
                proc = start()
                pidfile = self.pidfile("hy2.yaml", f"{proc.pid}\n")
                self.stop("hy2.yaml")
                self.assert_untouched(proc)
                self.assertFalse(os.path.lexists(pidfile), "the pidfile was not removed")
                stop_process(proc)

    def test_an_unrelated_process_receives_no_signal_at_all(self):
        """SPEC-18.3: a python3 process named in the pidfile gets no signal of any kind; the pidfile is removed."""
        dummy = self.signal_dummy()
        pidfile = self.pidfile("sb.json", f"{dummy.pid}\n")
        self.stop("sb.json")
        self.assert_no_signal(dummy)
        self.assertFalse(os.path.lexists(pidfile), "the pidfile was not removed")

    def test_pidfile_without_a_live_process_is_only_removed(self):
        """SPEC-18.3: a pidfile that names no live process (impossible PID, garbage, empty) is removed, nothing raises."""
        for label, text in {"no such PID": f"{NO_SUCH_PID}\n", "garbage": "hysteria\n", "empty": ""}.items():
            with self.subTest(pidfile=label):
                pidfile = self.pidfile("hy2.yaml", text)
                self.stop("hy2.yaml")
                self.assertFalse(os.path.lexists(pidfile), "the pidfile was not removed")

    def test_the_plugins_own_proxy_is_stopped(self):
        """SPEC-18.3: /proc/<pid>/exe is hysteria or sing-box inside the plugin dir -> it gets a signal (it ends); the pidfile goes."""
        for exe in ("hysteria", "sing-box"):
            with self.subTest(exe=exe):
                proc = self.start_dummy(self.plugin_dir / "bin" / exe)
                pidfile = self.pidfile(f"{exe}.yaml", f"{proc.pid}\n")
                self.stop(f"{exe}.yaml")
                with contextlib.suppress(subprocess.TimeoutExpired):
                    proc.wait(15)
                self.assertIsNotNone(proc.returncode, "the plugin's own proxy process is still running")
                self.assertLess(proc.returncode, 0, "the process ended, but not by a signal")
                self.assertFalse(os.path.lexists(pidfile), "the pidfile was not removed")


if __name__ == "__main__":
    unittest.main()

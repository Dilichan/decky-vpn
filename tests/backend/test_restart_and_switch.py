"""
Tunnel commands and their config files: SPEC-8.9, SPEC-8.10, SPEC-15.1 (a
profile that is already up) and SPEC-15.3 (one hold of the tunnel lock).

SPEC-8.9: every wg-quick/awg-quick command gets its own regular file
RUN_CONFIGS_DIR/<interface>.conf, mode 0600, holding the profile text the
plugin read and checked (SPEC-6.11, 6.12); after the command the file is gone,
on success and on failure. The fake wg-quick (tests/support/fake_host.py) is
wrapped so that the file is examined at the moment the command runs: lstat,
mode, raw bytes (FakeHost itself reads with universal newlines, which hides
CRs) and what else lies in RUN_CONFIGS_DIR at that moment. For `home.conf` the
interface is `home` (SPEC-5.3).

SPEC-8.10: `wg-quick down` removes the tunnel's routing rules and firewall
table; `ip link delete` alone would leave them (del_if in wg-quick/linux.bash).
So vpn_up of a profile whose tunnel is up runs `down` with its config first,
while the interface still exists, and `up` after that.

SPEC-15.3: the switch attempt and the return to the previous profile run
under one hold of the tunnel lock. Checked twice: with a lock that records its
acquire/release next to the commands, and with a real watchdog pass
(Plugin._watchdog_tunnel_step, SPEC-15.4) queued on the lock while
select_profile runs.
"""

from tests.support import env  # noqa: F401  (must stay the first import)

import asyncio
import os
import stat
import unittest
from pathlib import Path
from types import SimpleNamespace

from decky_vpn_core import core
from tests.support.fake_host import AWG_CONF, WG_CONF, FakeHost, HostTestCase, quick_target, settle
from tests.support.fs_probes import wg_quick_entries

RUN = core.RUN_CONFIGS_DIR
PROFILES = (("home.conf", WG_CONF, "home", "wg-quick"), ("awghome.conf", AWG_CONF, "awghome", "awg-quick"))


def quick_for(argv, action, iface):
    """argv is `wg-quick|awg-quick ACTION ARG` naming `iface` (resolved like parse_options)."""
    if not FakeHost._is_quick(argv) or len(argv) < 3 or argv[1] != action:
        return False
    return quick_target(os.path.basename(argv[0]), argv[2])[1] == iface


def first_index(items, condition, message):
    for index, item in enumerate(items):
        if condition(item):
            return index
    raise AssertionError(message)


class RunConfigTest(HostTestCase):
    def setUp(self):
        super().setUp()
        self.seen = []
        real_quick = self.host._quick

        def quick(tool, action, arg):
            self.seen.append(self.examine(tool, action, arg))
            return real_quick(tool, action, arg)

        self.host._quick = quick

    def fresh(self):
        super().fresh()
        if hasattr(self, "seen"):
            self.seen.clear()

    @staticmethod
    def examine(tool, action, arg):
        path = Path(arg)
        rec = SimpleNamespace(tool=tool, action=action, arg=arg, path=path, info=None, data=None, run_dir=None)
        try:
            rec.info = os.lstat(path)
        except OSError:
            pass
        if rec.info is not None and stat.S_ISREG(rec.info.st_mode):
            rec.data = path.read_bytes()
        try:
            rec.run_dir = sorted(os.listdir(RUN))
        except OSError:
            pass
        return rec

    def profile_text(self, name):
        return (core.CONFIGS_DIR / name).read_text()

    def assert_private_copy(self, rec, iface, profile_text):
        what = f"{rec.tool} {rec.action} {rec.arg}"
        self.assertIsNotNone(rec.info, f"{what}: the config file does not exist")
        self.assertTrue(stat.S_ISREG(rec.info.st_mode), f"{what}: not a regular file")
        self.assertEqual(os.path.realpath(rec.path.parent), os.path.realpath(RUN), f"{what}: not in RUN_CONFIGS_DIR")
        self.assertEqual(rec.path.name, f"{iface}.conf", what)
        self.assertEqual(oct(stat.S_IMODE(rec.info.st_mode)), oct(0o600), what)
        self.assertEqual(rec.run_dir, [rec.path.name], f"{what}: RUN_CONFIGS_DIR held more than this command's file")
        text = rec.data.decode("utf-8")
        self.assertNotIn("\r", text, f"{what}: CR line ends")
        self.assertNotIn("﻿", text, f"{what}: a BOM")
        expected = wg_quick_entries(profile_text)
        # AWG `up` injects the official desktop default in the temporary
        # runtime config only. Explicit profile MTUs must be respected.
        if rec.tool == "awg-quick" and rec.action == "up" and not any(
                section == "[interface]" and key == "mtu" for section, key, _ in expected):
            expected = [("[interface]", "mtu", "1376"), *expected]
        if rec.action == "up":
            expected = [("[interface]", "preup", env.OWNERSHIP_HOOK.split(" = ", 1)[1]), *expected]
        self.assertEqual(wg_quick_entries(text), expected, f"{what}: unexpected runtime config")

    def assert_run_dir_empty(self, after):
        left = sorted(os.listdir(RUN)) if os.path.isdir(RUN) else []
        self.assertEqual(left, [], f"config files left in RUN_CONFIGS_DIR after {after}")

    def of(self, action):
        return [rec for rec in self.seen if rec.action == action]


# ── SPEC-8.9 ──────────────────────────────────────────────────────────────────


class OneFilePerCommand(RunConfigTest):
    def test_up(self):
        """SPEC-8.9: vpn_up's up gets a private regular 0600 file RUN_CONFIGS_DIR/<iface>.conf; it is gone afterwards."""
        for name, content, iface, tool in PROFILES:
            with self.subTest(profile=name):
                self.fresh()
                saved = self.add(name, content)
                res = env.run(self.plugin.vpn_up(saved))
                self.assertIs(res.get("ok"), True, res)
                self.assertTrue(self.of("up"), "precondition: up ran")
                self.assertEqual({rec.tool for rec in self.of("up")}, {tool})
                for rec in self.seen:
                    self.assert_private_copy(rec, iface, self.profile_text(saved))
                self.assert_run_dir_empty("vpn_up")

    def test_failed_up(self):
        """SPEC-8.9: also when up fails (server unreachable) the command had its private file, and it is gone afterwards."""
        for name, content, iface, _tool in PROFILES:
            with self.subTest(profile=name):
                self.fresh()
                saved = self.add(name, content)
                self.host.fail_up = {iface}
                res = env.run(self.plugin.vpn_up(saved))
                self.assertIs(res.get("ok"), False, res)
                self.assertTrue(self.of("up"), "precondition: up was tried")
                for rec in self.seen:
                    self.assert_private_copy(rec, iface, self.profile_text(saved))
                self.assert_run_dir_empty("a failed vpn_up")

    def test_down(self):
        """SPEC-8.9: vpn_down's down gets its own private file; it is gone afterwards."""
        for name, content, iface, _tool in PROFILES:
            with self.subTest(profile=name):
                self.fresh()
                saved = self.add(name, content)
                self.connect(saved)
                self.seen.clear()
                res = env.run(self.plugin.vpn_down(saved))
                self.assertIs(res.get("ok"), True, res)
                self.assertTrue(self.of("down"), "precondition: down ran")
                for rec in self.seen:
                    self.assert_private_copy(rec, iface, self.profile_text(saved))
                self.assert_run_dir_empty("vpn_down")

    def test_failed_down(self):
        """SPEC-8.9: when down fails (and the `ip link delete` fallback too) no copy of the profile stays."""
        for link_delete_fails in (False, True):
            with self.subTest(link_delete_fails=link_delete_fails):
                self.fresh()
                saved = self.add("home.conf")
                self.connect(saved)
                self.seen.clear()
                self.host.fail_down = True
                self.host.fail_link_delete = link_delete_fails
                env.run(self.plugin.vpn_down(saved))
                self.assertTrue(self.of("down"), "precondition: down was tried")
                for rec in self.seen:
                    self.assert_private_copy(rec, "home", self.profile_text(saved))
                self.assert_run_dir_empty("a failed vpn_down")

    def test_switching_profiles(self):
        """SPEC-8.9: down of the old profile and up of the new one each get their own file; nothing is left."""
        home = self.add("home.conf")
        work = self.add("work.conf", AWG_CONF)
        self.connect(home)
        self.seen.clear()
        res = env.run(self.plugin.vpn_up(work))
        self.assertIs(res.get("ok"), True, res)
        self.assertIn(("down", "home"), [(rec.action, rec.path.stem) for rec in self.seen], "precondition: home went down")
        self.assertIn(("up", "work"), [(rec.action, rec.path.stem) for rec in self.seen], "precondition: work came up")
        profiles = {"home": home, "work": work}
        for rec in self.seen:
            self.assertIn(rec.path.stem, profiles, f"{rec.tool} {rec.action} {rec.arg}: not a file of either profile")
            self.assert_private_copy(rec, rec.path.stem, self.profile_text(profiles[rec.path.stem]))
        self.assert_run_dir_empty("switching profiles")

    def test_teardown_paths(self):
        """SPEC-8.9: the downs of vpn_off, set_plugin_enabled(False) and _unload get private files too; none is left."""
        paths = {
            "vpn_off": lambda: env.run(self.plugin.vpn_off()),
            "set_plugin_enabled(False)": lambda: env.run(self.plugin.set_plugin_enabled(False)),
            "_unload": lambda: env.run(self.plugin._unload()),
        }
        for label, take_down in paths.items():
            with self.subTest(path=label):
                self.fresh()
                saved = self.add("home.conf")
                self.connect(saved)
                self.seen.clear()
                take_down()
                self.assertNotIn("home", self.host.ifaces, "precondition: the tunnel went down")
                self.assertTrue(self.of("down"), "precondition: down ran")
                for rec in self.seen:
                    self.assert_private_copy(rec, "home", self.profile_text(saved))
                self.assert_run_dir_empty(label)

    def test_command_runner_error(self):
        """SPEC-8.9: the file is gone afterwards also when running the command ends in an exception."""
        def explode(argv, rc):
            if FakeHost._is_quick(argv):
                raise RuntimeError("simulated crash while running wg-quick")

        for action in ("up", "down"):
            with self.subTest(action=action):
                self.fresh()
                saved = self.add("home.conf")
                if action == "down":
                    self.connect(saved)
                self.host.on_command = explode
                try:
                    env.run(self.plugin.vpn_up(saved) if action == "up" else self.plugin.vpn_down(saved))
                except RuntimeError:
                    pass
                finally:
                    self.host.on_command = None
                self.assertTrue(self.of(action), f"precondition: {action} was tried")
                self.assert_run_dir_empty(f"an exception in {action}")

    def test_stale_file_in_the_run_dir_is_not_used(self):
        """SPEC-8.9: a file left in RUN_CONFIGS_DIR (a crash) is not what the command gets: it gets the profile in a fresh 0600 file."""
        saved = self.add("home.conf")
        RUN.mkdir(parents=True, exist_ok=True)
        stale = RUN / "home.conf"
        stale.write_text("[Interface]\nPrivateKey = stale\nTable = 1234\n\n[Peer]\nPublicKey = stale\n")
        os.chmod(stale, 0o644)
        res = env.run(self.plugin.vpn_up(saved))
        self.assertIs(res.get("ok"), True, res)
        self.assertEqual(len(self.of("up")), 1)
        self.assert_private_copy(self.of("up")[0], "home", self.profile_text(saved))
        self.assert_run_dir_empty("vpn_up")

    def test_symlink_in_the_run_dir_is_not_followed(self):
        """SPEC-8.9: the command's file is a regular file even if a symlink sits at its path; the link's target stays as it was."""
        saved = self.add("home.conf")
        victim = env.RUNTIME_DIR.parent / "victim-spec-8.9.conf"
        victim.write_text("VICTIM\n")
        os.chmod(victim, 0o644)
        self.addCleanup(lambda: victim.unlink(missing_ok=True))
        RUN.mkdir(parents=True, exist_ok=True)
        (RUN / "home.conf").symlink_to(victim)
        res = env.run(self.plugin.vpn_up(saved))
        self.assertIs(res.get("ok"), True, res)
        self.assert_private_copy(self.of("up")[0], "home", self.profile_text(saved))
        self.assertEqual(victim.read_bytes(), b"VICTIM\n", "the profile was written through the symlink")
        self.assertEqual(oct(stat.S_IMODE(os.lstat(victim).st_mode)), oct(0o644))
        self.assert_run_dir_empty("vpn_up")

    def test_text_is_the_normalised_profile(self):
        """SPEC-8.9 with SPEC-6.11: wg-quick gets the profile as read and checked — LF, no BOM — for up and for down."""
        variants = {"CRLF": WG_CONF.replace("\n", "\r\n"), "BOM+CRLF": "﻿" + WG_CONF.replace("\n", "\r\n"),
                    "BOM": "﻿" + WG_CONF}
        for label, text in variants.items():
            with self.subTest(variant=label):
                self.fresh()
                profile = core.CONFIGS_DIR / "home.conf"
                profile.write_bytes(text.encode("utf-8"))
                os.chmod(profile, 0o600)
                res = env.run(self.plugin.vpn_up("home.conf"))
                self.assertIs(res.get("ok"), True, res)
                self.assert_private_copy(self.of("up")[0], "home", WG_CONF)
                profile.write_bytes(text.encode("utf-8"))  # copied over again while the tunnel is up
                self.seen.clear()
                res = env.run(self.plugin.vpn_down("home.conf"))
                self.assertIs(res.get("ok"), True, res)
                for rec in self.of("down"):
                    self.assert_private_copy(rec, "home", WG_CONF)


# ── SPEC-8.10 ─────────────────────────────────────────────────────────────────


class UpAgainRunsDownFirst(RunConfigTest):
    def check(self, bring_up):
        for name, content, iface, tool in PROFILES:
            with self.subTest(profile=name):
                self.fresh()
                saved = self.add(name, content)
                bring_up(saved, iface)
                self.assertIn(iface, self.host.ifaces, "precondition: the profile's tunnel is up")
                profile = self.profile_text(saved)
                mark = self.host.mark()
                self.seen.clear()
                res = env.run(self.plugin.vpn_up(saved))
                self.assertIs(res.get("ok"), True, res)
                commands = self.host.commands[mark[0]:]
                down = first_index(commands, lambda argv: quick_for(argv, "down", iface),
                                   f"no down for {iface} before the new up: {commands}")
                up = first_index(commands, lambda argv: quick_for(argv, "up", iface), f"no up for {iface}: {commands}")
                self.assertLess(down, up, f"up ran before down: {commands}")
                self.assertEqual(os.path.basename(commands[down][0]), tool)
                deleted_first = [argv for argv in commands[:down] if FakeHost._is_link_delete(argv) and iface in argv]
                self.assertEqual(deleted_first, [], "`ip link delete` ran before `down`")
                down_call = [c for c in self.host.quick_calls[mark[1]:] if c.action == "down" and c.iface == iface][0]
                self.assertEqual(down_call.rc, 0, "down ran when the interface was already gone")
                self.assert_private_copy(self.of("down")[0], iface, profile)  # "with its config"
                self.assertEqual(self.host.ifaces, {iface})

    def test_up_again_with_the_switch_on(self):
        """SPEC-8.10: vpn_up of the profile whose tunnel the plugin brought up: down with its config first, then up."""
        self.check(lambda saved, iface: self.connect(saved))

    def test_up_of_a_tunnel_found_up(self):
        """SPEC-8.10: the same for the profile's tunnel found up with the switch off (e.g. left from before a restart)."""
        def marked_tunnel(saved, iface):
            self.host.ifaces.add(iface)
            self.host.owned_ifaces.add(iface)

        self.check(marked_tunnel)


# ── SPEC-15.1 ─────────────────────────────────────────────────────────────────


class VpnOnForAProfileThatIsUp(HostTestCase):
    def test_vpn_on_for_the_connected_profile(self):
        """SPEC-15.1: the profile's tunnel is already up -> {"ok": True, "name": profile}, no tunnel commands (no restart)."""
        for name, content, iface, _tool in PROFILES:
            with self.subTest(profile=name):
                self.fresh()
                saved = self.add(name, content)
                self.add("work.conf")
                self.connect(saved)
                for label, call in (("vpn_on(name)", lambda: self.plugin.vpn_on(saved)),
                                    ("vpn_on()", lambda: self.plugin.vpn_on())):
                    mark = self.host.mark()
                    res = env.run(call())
                    self.assertIs(res.get("ok"), True, f"{label}: {res}")
                    self.assertEqual(res.get("name"), saved, label)
                    self.assertEqual(self.host.tunnel_commands(mark), [], f"{label} restarted the tunnel")
                    self.assertEqual(self.host.ifaces, {iface})
                st = self.status()
                self.assertIs(st["vpn_on"], True)
                self.assertEqual(st["profile"], saved)

    def test_vpn_on_over_a_tunnel_that_is_up_with_the_switch_off(self):
        """SPEC-15.1: the tunnel is up but the switch is off (found after a restart) -> success without tunnel commands; the switch is on."""
        saved = self.add("home.conf")
        self.host.ifaces = {"home"}
        self.host.owned_ifaces = {"home"}
        st = self.status()
        self.assertIs(st["connected"], True, "precondition: the plugin sees its tunnel")
        self.assertIs(st["vpn_on"], False, "precondition: the switch is off")
        mark = self.host.mark()
        res = env.run(self.plugin.vpn_on(saved))
        self.assertIs(res.get("ok"), True, res)
        self.assertEqual(res.get("name"), saved)
        self.assertEqual(self.host.tunnel_commands(mark), [], "vpn_on restarted the tunnel")
        self.assertEqual(self.host.ifaces, {"home"})
        self.assertIs(self.status()["vpn_on"], True)


# ── SPEC-15.3 ─────────────────────────────────────────────────────────────────


class RecordingLock(asyncio.Lock):
    """The tunnel lock, recording each acquire and release in a shared timeline."""

    def __init__(self, timeline):
        super().__init__()
        self.timeline = timeline

    async def acquire(self):
        got = await super().acquire()
        self.timeline.append(("acquire", None))
        return got

    def release(self):
        self.timeline.append(("release", None))
        super().release()


class SwitchAndFallbackUnderOneHold(HostTestCase):
    def setUp(self):
        super().setUp()
        self.home = self.add("home.conf")
        self.work = self.add("work.conf")
        self.connect(self.home)
        self.host.fail_up = {"work"}  # the new profile does not connect: the plugin returns to home

    def check_restored(self, res):
        self.assertIs(res.get("ok"), False, res)
        self.assertEqual(res.get("restored"), self.home, f"precondition: the previous profile came back: {res}")

    def test_the_lock_is_held_from_the_attempt_to_the_return(self):
        """SPEC-15.3: from the first tunnel command of the attempt to the restored up, the tunnel lock is held without a break."""
        timeline = []
        self.plugin._tunnel_lock = RecordingLock(timeline)
        self.host.on_command = lambda argv, rc: timeline.append(("cmd", (argv, rc)))
        self.check_restored(env.run(self.plugin.select_profile(self.work)))

        def tunnel(entry):
            return entry[0] == "cmd" and (FakeHost._is_quick(entry[1][0]) or FakeHost._is_link_delete(entry[1][0]))

        first = first_index(timeline, tunnel, f"no tunnel command: {timeline}")
        attempt = first_index(timeline, lambda e: e[0] == "cmd" and quick_for(e[1][0], "up", "work"),
                              "the new profile was not tried")
        restore = attempt + 1 + first_index(
            timeline[attempt + 1:], lambda e: e[0] == "cmd" and quick_for(e[1][0], "up", "home") and e[1][1] == 0,
            "the previous profile was not brought back up")
        depth = 0
        for entry in timeline[:first]:
            depth += {"acquire": 1, "release": -1}.get(entry[0], 0)
        self.assertGreaterEqual(depth, 1, "the switch started its tunnel commands without holding the tunnel lock")
        released = [i for i in range(first, restore) if timeline[i][0] == "release"]
        self.assertEqual(released, [], "the tunnel lock was released between the attempt and the return to the previous profile")

    def test_a_waiting_watchdog_pass_cannot_get_in_between(self):
        """SPEC-15.3: a watchdog pass that waits for the tunnel lock runs no command between the attempt and the return."""
        log = []

        def record(argv, rc):
            task = asyncio.current_task()
            log.append((task.get_name() if task else "?", argv, rc))

        self.host.on_command = record

        async def scenario():
            lock = self.plugin._get_tunnel_lock()
            await lock.acquire()  # the lock is busy for a moment (another action)
            switch = asyncio.create_task(self.plugin.select_profile(self.work), name="select_profile")
            await settle()  # select_profile now waits for the lock ...
            watchdog = asyncio.create_task(self.plugin._watchdog_tunnel_step(), name="watchdog")
            await settle()  # ... and so does a watchdog pass, if it wants to reconnect
            lock.release()
            res = await switch
            await asyncio.gather(watchdog, return_exceptions=True)
            return res

        self.check_restored(env.run(scenario()))
        attempt = first_index(log, lambda e: e[0] == "select_profile" and quick_for(e[1], "up", "work"),
                              f"select_profile did not try the new profile: {log}")
        restore = attempt + 1 + first_index(
            log[attempt + 1:], lambda e: e[0] == "select_profile" and quick_for(e[1], "up", "home") and e[2] == 0,
            f"select_profile did not bring the previous profile back: {log}")
        between = [(task, argv) for task, argv, rc in log[attempt:restore + 1] if task != "select_profile"]
        self.assertEqual(between, [], "a watchdog command ran between the failed attempt and the return")


if __name__ == "__main__":
    unittest.main()

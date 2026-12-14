"""
The VPN switch: SPEC-8.7, SPEC-15.1, SPEC-15.2, SPEC-15.3, SPEC-15.7.

The user only has the VPN switch, the profile choice and the plugin switch:
vpn_on(name=None), vpn_off(), select_profile(name); the backend does the
rest. The switch position is `vpn_on` in get_status() (SPEC-9.4), the
selected profile is `profile` there.

The host is simulated with wg-quick(8) semantics (tests/support/fake_host.py):
the interface of `home.conf` is `home` (SPEC-5.3); a profile listed in
FakeHost.fail_up does not connect (its `up` fails the way wg-quick does when
the server's name does not resolve). "The watchdog does not try by itself"
is checked by running the real watchdog loop on a virtual clock.
"""

from tests.support import env  # noqa: F401  (must stay the first import)

import unittest

from decky_vpn_core import core
from tests.support.fake_host import AWG_CONF, DESKTOP_MODE, GAMING_MODE, WG_CONF, FakeHost, HostTestCase

WATCH = 600  # virtual seconds of watchdog activity to look at


class SwitchTest(HostTestCase):
    def setUp(self):
        super().setUp()
        self.home = self.add("home.conf")
        self.work = self.add("work.conf")

    def vpn_on(self, *name):
        res = env.run(self.plugin.vpn_on(*name))
        self.assertIsInstance(res, dict)
        return res

    def vpn_off(self):
        res = env.run(self.plugin.vpn_off())
        self.assertIsInstance(res, dict)
        return res

    def select(self, name):
        res = env.run(self.plugin.select_profile(name))
        self.assertIsInstance(res, dict)
        return res

    def assert_watchdog_does_not_connect(self, mark, modes=(GAMING_MODE,)):
        for mode in modes:
            self.host.mode = mode
            self.run_watchdog(WATCH, dict(mode))
        self.assertEqual(self.host.ups_since(mark), [], "the watchdog tried to connect by itself")


class SwitchFollowsVpnUpDown(SwitchTest):
    def test_vpn_up_turns_switch_on_and_vpn_down_turns_it_off(self):
        """SPEC-8.7: a successful vpn_up sets vpn_on True, a successful vpn_down sets it False."""
        for name, content in (("home.conf", WG_CONF), ("awghome.conf", AWG_CONF)):
            with self.subTest(profile=name):
                self.fresh()
                saved = self.add(name, content)
                self.assertIs(self.status()["vpn_on"], False, "precondition: the switch starts off")
                res = env.run(self.plugin.vpn_up(saved))
                self.assertIs(res.get("ok"), True, res)
                self.assertIs(self.status()["vpn_on"], True)
                res = env.run(self.plugin.vpn_down(saved))
                self.assertIs(res.get("ok"), True, res)
                self.assertIs(self.status()["vpn_on"], False)


class VpnOn(SwitchTest):
    def check_connected(self, res, profile):
        self.assertIs(res.get("ok"), True, res)
        self.assertEqual(res.get("name"), profile, res)
        self.assertEqual(self.host.ifaces, {profile[:-len(".conf")]})
        st = self.status()
        self.assertIs(st["vpn_on"], True)
        self.assertEqual(st["profile"], profile)

    def test_without_name_connects_first_profile(self):
        """SPEC-15.1: no name, nothing chosen -> the profile chosen by SPEC-9.4 (first by list)."""
        self.check_connected(self.vpn_on(), self.home)

    def test_without_name_connects_selected_profile(self):
        """SPEC-15.1: no name -> the selected profile (SPEC-9.4)."""
        env.run(self.plugin.set_active_config(self.work))
        self.check_connected(self.vpn_on(), self.work)

    def test_with_name_connects_it_and_saves_the_choice(self):
        """SPEC-15.1: vpn_on(name) selects name, saves the choice and connects it."""
        env.run(self.plugin.set_active_config(self.home))
        self.check_connected(self.vpn_on(self.work), self.work)
        self.assertIs(self.vpn_off().get("ok"), True)
        self.assertEqual(self.status()["profile"], self.work, "the choice was not saved")

    def test_with_unknown_name_falls_back_to_selected_profile(self):
        """SPEC-15.1: a name that is not in the list -> the profile selected by SPEC-9.4."""
        env.run(self.plugin.set_active_config(self.work))
        self.check_connected(self.vpn_on("missing.conf"), self.work)

    def test_turns_a_disabled_plugin_on(self):
        """SPEC-15.1: with the plugin off, vpn_on turns it on (as set_plugin_enabled(True)) and connects."""
        env.run(self.plugin.set_plugin_enabled(False))
        self.check_connected(self.vpn_on(), self.home)
        self.assertIs(env.run(self.plugin.get_plugin_enabled())["enabled"], True)
        self.assertIs(self.status()["plugin_enabled"], True)

    def test_foreign_vpn_fails_and_stays_off(self):
        """SPEC-15.1: another VPN up -> ok False, Russian error, switch off, the watchdog does not try by itself."""
        self.host.ifaces = {"amn0"}
        mark = self.host.mark()
        res = self.vpn_on(self.work)
        self.assertIs(res.get("ok"), False, res)
        self.assert_russian(res.get("error"))
        st = self.status()
        self.assertIs(st["vpn_on"], False)
        self.assertEqual(st["profile"], self.work, "vpn_on(name) did not save the choice")
        self.assertEqual(self.host.ups_since(mark), [])
        self.assert_watchdog_does_not_connect(mark, (GAMING_MODE, DESKTOP_MODE))
        self.host.drop("amn0")  # the other VPN quits: still nothing by itself
        self.assert_watchdog_does_not_connect(mark, (GAMING_MODE, DESKTOP_MODE))
        self.assertEqual(self.host.touching("amn0"), [], "the plugin ran commands against amn0")

    def test_failed_connect_stays_off(self):
        """SPEC-15.1: the tunnel does not come up -> ok False, Russian error, switch off, no retries."""
        self.host.fail_up = {"home"}
        res = self.vpn_on(self.home)
        self.assertIs(res.get("ok"), False, res)
        self.assert_russian(res.get("error"))
        self.assertIs(self.status()["vpn_on"], False)
        mark = self.host.mark()
        self.host.fail_up = set()  # the server would answer now: still no attempt by itself
        self.assert_watchdog_does_not_connect(mark, (GAMING_MODE, DESKTOP_MODE))
        self.assertEqual(self.host.ifaces, set())

    def test_failure_turns_the_switch_off_even_if_it_was_on(self):
        """SPEC-15.1: a failed vpn_on leaves the switch off also when it was on before; no retries."""
        situations = {
            "connected to another profile": (lambda: self.connect(self.home), self.work, {"work"}),
            "reconnecting, server down": (lambda: self.host.drop(self.connect(self.home)), None, {"home"}),
        }
        for label, (prepare, name, failing) in situations.items():
            with self.subTest(situation=label):
                self.fresh()
                self.home, self.work = self.add("home.conf"), self.add("work.conf")
                prepare()
                self.assertIs(self.status()["vpn_on"], True, "precondition: the switch is on")
                self.host.fail_up = set(failing)
                res = self.vpn_on(*([name] if name else []))
                self.assertIs(res.get("ok"), False, res)
                self.assert_russian(res.get("error"))
                self.assertIs(self.status()["vpn_on"], False)
                mark = self.host.mark()
                self.host.fail_up = set()
                self.assert_watchdog_does_not_connect(mark, (GAMING_MODE, DESKTOP_MODE))

    def test_without_profiles_fails_without_tunnel_commands(self):
        """SPEC-15.1: no profiles -> ok False and no tunnel commands."""
        self.fresh()
        res = self.vpn_on()
        self.assertIs(res.get("ok"), False, res)
        self.assertEqual(self.host.tunnel_commands(), [])


class VpnOff(SwitchTest):
    def test_takes_tunnel_down_and_spares_foreign_vpn(self):
        """SPEC-15.2: switch off, the plugin's tunnel goes down, amn0 is not touched."""
        own = self.connect(self.home)
        self.host.ifaces.add("amn0")
        res = self.vpn_off()
        self.assertIs(res.get("ok"), True, res)
        self.assertNotIn(own, self.host.ifaces, "the plugin's tunnel was left up")
        self.assert_untouched("amn0")
        self.assertIs(self.status()["vpn_on"], False)

    def test_takes_down_a_tunnel_that_is_up_with_the_switch_off(self):
        """SPEC-15.2: vpn_off takes the plugin's tunnel down whenever it is up."""
        self.host.ifaces = {"home"}  # the plugin's interface (SPEC-5.3), not brought up by this instance
        self.host.owned_ifaces = {"home"}
        self.assertIs(self.vpn_off().get("ok"), True)
        self.assertEqual(self.host.ifaces, set())

    def test_switch_on_with_dropped_tunnel(self):
        """SPEC-15.2: the switch goes off even when the tunnel had dropped; the watchdog then leaves it off."""
        self.host.drop(self.connect(self.home))
        mark = self.host.mark()
        self.assertIs(self.vpn_off().get("ok"), True)
        self.assertIs(self.status()["vpn_on"], False)
        self.assert_watchdog_does_not_connect(mark)

    def check_already_off(self):
        mark = self.host.mark()
        res = self.vpn_off()
        self.assertEqual(res.get("ok"), True, res)
        self.assertEqual(self.host.tunnel_commands(mark), [], "wg-quick/awg-quick or ip link delete ran")
        self.assertEqual(self.host.not_read_only(mark), [], "commands other than read-only queries ran")
        self.assertIs(self.status()["vpn_on"], False)

    def test_already_off_runs_no_tunnel_commands(self):
        """SPEC-15.2: VPN already off -> {"ok": True} without wg-quick/awg-quick and ip link delete."""
        self.check_already_off()

    def test_already_off_after_disconnect(self):
        """SPEC-15.2: after vpn_up + vpn_down, another vpn_off runs no tunnel commands."""
        self.connect(self.home)
        self.assertIs(env.run(self.plugin.vpn_down(self.home)).get("ok"), True)
        self.check_already_off()

    def test_already_off_with_foreign_vpn_up(self):
        """SPEC-15.2: VPN off, another VPN up -> ok True, no tunnel commands, amn0 not touched."""
        self.host.ifaces = {"amn0"}
        self.check_already_off()
        self.assert_untouched("amn0")


class SelectProfile(SwitchTest):
    def test_unknown_profile_fails_and_keeps_selection(self):
        """SPEC-15.3: unknown profile -> ok False, the selection does not change."""
        env.run(self.plugin.set_active_config(self.work))
        outside = core.CONFIGS_DIR.parent / "outside.conf"
        outside.write_text(WG_CONF)
        self.addCleanup(lambda: outside.unlink(missing_ok=True))
        for name in ("nope.conf", "", str(outside)):
            with self.subTest(name=name):
                res = self.select(name)
                self.assertIs(res.get("ok"), False, res)
                self.assertEqual(self.status()["profile"], self.work)

    def test_switch_off_only_selects(self):
        """SPEC-15.3: switch off -> only the selection: ok True, switched False, the tunnel is not touched."""
        mark = self.host.mark()
        res = self.select(self.work)
        self.assertIs(res.get("ok"), True, res)
        self.assertIs(res.get("switched"), False, res)
        self.assertEqual(self.status()["profile"], self.work)
        self.assertEqual(self.host.tunnel_commands(mark), [])

    def test_switch_off_leaves_a_tunnel_that_is_up_alone(self):
        """SPEC-15.3: switch off -> "the tunnel is not touched", even if the plugin's tunnel is up."""
        self.host.ifaces = {"home"}  # up, but the switch is off
        self.host.owned_ifaces = {"home"}
        mark = self.host.mark()
        res = self.select(self.work)
        self.assertIs(res.get("ok"), True, res)
        self.assertIs(res.get("switched"), False, res)
        self.assertEqual(self.host.tunnel_commands(mark), [])
        self.assertEqual(self.host.ifaces, {"home"})

    def test_plugin_off_only_selects(self):
        """SPEC-15.3: plugin off -> only the selection: switched False, no tunnel commands."""
        env.run(self.plugin.set_plugin_enabled(False))
        mark = self.host.mark()
        res = self.select(self.work)
        self.assertIs(res.get("ok"), True, res)
        self.assertIs(res.get("switched"), False, res)
        self.assertEqual(self.status()["profile"], self.work)
        self.assertEqual(self.host.tunnel_commands(mark), [])
        self.assertEqual(self.host.ifaces, set())

    def test_switch_on_moves_the_tunnel(self):
        """SPEC-15.3: switch on -> the tunnel switches to the new profile; only its interface is up."""
        awg = self.add("awghome.conf", AWG_CONF)
        self.connect(self.home)
        for target, iface in ((self.work, "work"), (awg, "awghome"), (self.home, "home")):
            with self.subTest(target=target):
                res = self.select(target)
                self.assertIs(res.get("ok"), True, res)
                self.assertIs(res.get("switched"), True, res)
                self.assertEqual(self.host.ifaces, {iface})
                st = self.status()
                self.assertEqual(st["profile"], target)
                self.assertIs(st["vpn_on"], True)

    def test_switch_on_with_dropped_tunnel_connects_new_profile(self):
        """SPEC-15.3: the switch is on (tunnel dropped, reconnecting) -> the new profile is connected."""
        self.host.drop(self.connect(self.home))
        res = self.select(self.work)
        self.assertIs(res.get("ok"), True, res)
        self.assertIs(res.get("switched"), True, res)
        self.assertEqual(self.host.ifaces, {"work"})

    def test_failed_switch_restores_previous_profile(self):
        """SPEC-15.3: the new profile fails -> ok False, restored = previous; previous tunnel up and selected."""
        self.connect(self.home)
        self.host.fail_up = {"work"}
        res = self.select(self.work)
        self.assertIs(res.get("ok"), False, res)
        self.assertEqual(res.get("restored"), self.home, res)
        self.assertEqual(self.host.ifaces, {"home"})
        st = self.status()
        self.assertEqual(st["profile"], self.home)
        self.assertIs(st["vpn_on"], True, "the switch went off although the previous profile is back")

    def test_failed_switch_and_failed_restore_turn_switch_off(self):
        """SPEC-15.3: new and previous profile both fail -> ok False without restored, switch off."""
        self.connect(self.home)
        self.host.fail_up = {"work", "home"}
        res = self.select(self.work)
        self.assertIs(res.get("ok"), False, res)
        self.assertNotIn("restored", res)
        self.assertIs(self.status()["vpn_on"], False)
        self.assertEqual(self.host.ifaces, set())


class DeleteConfig(SwitchTest):
    def record_profile_presence(self, name):
        """For every command: did the profile file still exist when it ran?"""
        seen = []
        path = core.CONFIGS_DIR / name
        self.host.on_command = lambda argv, rc: seen.append((argv, rc, path.exists()))
        return seen

    def test_deleting_connected_profile_takes_tunnel_down_first(self):
        """SPEC-15.7: delete_config of the profile whose tunnel is up takes the tunnel down first."""
        own = self.connect(self.home)
        seen = self.record_profile_presence(self.home)
        res = env.run(self.plugin.delete_config(self.home))
        self.assertIs(res.get("ok"), True, res)
        self.assertNotIn(own, self.host.ifaces, "the deleted profile's tunnel was left up")
        self.assertFalse((core.CONFIGS_DIR / self.home).exists())
        took_down = [(argv, existed) for argv, rc, existed in seen if FakeHost.takes_down(argv, rc, own)]
        self.assertTrue(took_down, f"no command took {own} down: {[a for a, _, _ in seen]}")
        self.assertTrue(took_down[0][1], "the tunnel was taken down only after the profile was deleted")

    def test_deleting_selected_profile_turns_switch_off(self):
        """SPEC-15.7: deleting the selected (connected) profile turns the switch off."""
        self.connect(self.home)
        self.assertEqual(self.status()["profile"], self.home, "precondition: home is the selected profile")
        self.assertIs(env.run(self.plugin.delete_config(self.home)).get("ok"), True)
        st = self.status()
        self.assertIs(st["vpn_on"], False)
        self.assertNotEqual(st["profile"], self.home)

    def test_deleting_selected_profile_while_reconnecting(self):
        """SPEC-15.7: deleting the selected profile turns the switch off even if its tunnel had dropped."""
        self.host.drop(self.connect(self.home))
        env.run(self.plugin.set_active_config(self.home))
        mark = self.host.mark()
        self.assertIs(env.run(self.plugin.delete_config(self.home)).get("ok"), True)
        self.assertIs(self.status()["vpn_on"], False)
        self.assert_watchdog_does_not_connect(mark)

    def test_deleting_connected_profile_that_is_not_selected(self):
        """SPEC-15.7: the profile whose tunnel is up goes down first even when another profile is selected."""
        own = self.connect(self.home)
        env.run(self.plugin.set_active_config(self.work))
        self.assertIs(env.run(self.plugin.delete_config(self.home)).get("ok"), True)
        self.assertNotIn(own, self.host.ifaces, "the deleted profile's tunnel was left up")


if __name__ == "__main__":
    unittest.main()
